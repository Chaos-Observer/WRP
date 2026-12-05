//! 世界目录与世界检查点：让「某个区域属于某个世界」可被证明。
//!
//! ## 为什么需要它
//!
//! 区域检查点只能证明「这个区域在高度 H 的状态根是 X」。它证明不了
//! 「这个区域属于世界 W」——验证方要么信任来源，要么把每个区域的检查点都独立信任一遍。
//! 世界目录把 `RegionId → 区域检查点哈希` 压成一个 Merkle 根，
//! 于是一个 32 字节的世界根就能覆盖全部区域。
//!
//! ## 为什么不把世界根放进区域检查点
//!
//! `Checkpoint.region_directory_root` 至今恒为零，原因不是没实现，而是**结构上不该有**：
//! 世界根要求该区域的定序器知道所有其他区域的最新检查点，这会让区域失去
//! 「可独立运营」的性质——任何一个区域的出块都要全局协调。
//!
//! 所以本模块提供的是**独立的** [`WorldCheckpoint`]：它是世界级承诺，
//! 由世界级的根角色（`RootCluster`）签名，而不是由区域定序器产生。
//! 区域检查点里的那个字段退化为保留位，必须为零（见 `Checkpoint::has_world_root`）。
//!
//! ## 域分隔
//!
//! 目录叶用 `0x06`，与状态叶（`0x00`）、内部节点（`0x01`）、事件（`0x02`）、
//! 检查点（`0x03`）全部分开。否则一个状态包含证明可能被重放成目录证明。

use crate::merkle::{merkle_proof, merkle_root, verify_merkle_proof, MerkleProof};
use crate::{domain_hash, hash_bytes, Canon, GenesisId, Hash32, Reader, RegionId};

/// 目录叶域分隔字节。
pub const DIRECTORY_LEAF_DOMAIN: u8 = 0x06;
/// 世界检查点哈希域分隔字节。
pub const WORLD_CHECKPOINT_DOMAIN: u8 = 0x07;

/// 目录条目上界。区域数量远小于此；设限是为了拒绝病态输入而不是省内存。
const MAX_DIRECTORY_ENTRIES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// 同一区域出现两次。**不取最后一个也不取第一个**：两种选择都会让
    /// 「同一个根对应两份不同的目录内容」变得可能。
    DuplicateRegion { region: RegionId },
    TooManyEntries { count: usize },
}

impl std::fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateRegion { region } => write!(f, "region {} appears twice", region),
            Self::TooManyEntries { count } => write!(f, "directory has {} entries", count),
        }
    }
}

/// 目录叶 = H(0x06 || region || checkpoint_hash)。
///
/// `region` 参与哈希，所以「把 A 区的检查点挪到 B 区的槽位」必然换叶。
pub fn region_leaf(region: RegionId, checkpoint_hash: &Hash32) -> Hash32 {
    let mut c = Canon::new();
    c.u8(DIRECTORY_LEAF_DOMAIN).region(region).hash(checkpoint_hash);
    hash_bytes(&c.finish())
}

/// 一个区域目录：`RegionId → 区域检查点哈希`，按 region 升序。
///
/// 排序在构造时完成，根与证明都基于同一份有序叶序——
/// 否则「根对但证明验不过」这类错位只会在跨进程时才暴露。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionDirectory {
    entries: Vec<(RegionId, Hash32)>,
}

impl RegionDirectory {
    pub fn new(entries: &[(RegionId, Hash32)]) -> Result<Self, DirectoryError> {
        if entries.len() > MAX_DIRECTORY_ENTRIES {
            return Err(DirectoryError::TooManyEntries {
                count: entries.len(),
            });
        }
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|(region, _)| *region);
        for pair in sorted.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(DirectoryError::DuplicateRegion {
                    region: pair[0].0,
                });
            }
        }
        Ok(Self { entries: sorted })
    }

    pub fn empty() -> Self {
        Self { entries: Vec::new() }
    }

    pub fn entries(&self) -> &[(RegionId, Hash32)] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, region: RegionId) -> Option<Hash32> {
        self.entries
            .binary_search_by_key(&region, |(r, _)| *r)
            .ok()
            .map(|i| self.entries[i].1)
    }

    pub fn leaves(&self) -> Vec<Hash32> {
        self.entries
            .iter()
            .map(|(region, hash)| region_leaf(*region, hash))
            .collect()
    }

    /// 目录根。空目录得到全零（与空状态同义约定）。
    pub fn root(&self) -> Hash32 {
        merkle_root(&self.leaves())
    }

    /// 某区域的包含证明。区域不在目录里返回 `None`——
    /// 调用方必须把「不在目录」和「证明无效」当成两件事。
    pub fn proof(&self, region: RegionId) -> Option<RegionProof> {
        let leaves = self.leaves();
        let index = self
            .entries
            .binary_search_by_key(&region, |(r, _)| *r)
            .ok()?;
        let merkle = merkle_proof(&leaves, index)?;
        Some(RegionProof {
            region,
            checkpoint_hash: self.entries[index].1,
            merkle,
        })
    }
}

/// 「区域 R 在某个世界高度上的检查点哈希是 H」的包含证明。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionProof {
    pub region: RegionId,
    pub checkpoint_hash: Hash32,
    pub merkle: MerkleProof,
}

impl RegionProof {
    pub fn verify(&self, directory_root: &Hash32) -> bool {
        let leaf = region_leaf(self.region, &self.checkpoint_hash);
        verify_merkle_proof(leaf, &self.merkle, *directory_root)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.region(self.region)
            .hash(&self.checkpoint_hash)
            .blob(&self.merkle.canonical_bytes());
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let region = r.region()?;
        let checkpoint_hash = r.hash()?;
        let merkle = MerkleProof::from_bytes(r.blob(4096)?)?;
        r.finish()?;
        Some(Self {
            region,
            checkpoint_hash,
            merkle,
        })
    }
}

/// 世界检查点：对「此刻世界包含哪些区域、各自是什么检查点」的承诺。
///
/// **不含签名段**。签名用 `wrp_threshold::ThresholdAttestation`，`subject = hash()`。
/// 这是刻意的：`Checkpoint::hash` 覆盖签名字段，导致「同一内容、不同签名者」得到
/// 不同哈希，双签判定只能退而比较 `signing_payload`。世界检查点不重复这个自指。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorldCheckpoint {
    pub version: u16,
    /// 世界 tick（所有区域已推进到的高度下界）。
    pub height: u64,
    pub genesis_id: GenesisId,
    pub directory_root: Hash32,
    /// 上一个世界检查点的哈希；创世为全零。
    pub prev_world_checkpoint: Hash32,
}

impl WorldCheckpoint {
    pub const VERSION: u16 = 1;

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version)
            .u64(self.height)
            .hash(&self.genesis_id)
            .hash(&self.directory_root)
            .hash(&self.prev_world_checkpoint);
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u16()?;
        let height = r.u64()?;
        let genesis_id = r.hash()?;
        let directory_root = r.hash()?;
        let prev_world_checkpoint = r.hash()?;
        r.finish()?;
        Some(Self {
            version,
            height,
            genesis_id,
            directory_root,
            prev_world_checkpoint,
        })
    }

    /// 世界检查点哈希，域分隔于区域检查点。
    pub fn hash(&self) -> Hash32 {
        domain_hash(WORLD_CHECKPOINT_DOMAIN, &self.canonical_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(byte: u8) -> Hash32 {
        [byte; 32]
    }

    fn r(n: u64) -> RegionId {
        RegionId::from_raw(n)
    }

    fn directory() -> RegionDirectory {
        RegionDirectory::new(&[(r(7), h(7)), (r(1), h(1)), (r(42), h(42))]).expect("directory")
    }

    #[test]
    fn entries_are_sorted_regardless_of_input_order() {
        let d = directory();
        let regions: Vec<RegionId> = d.entries().iter().map(|(r, _)| *r).collect();
        assert_eq!(regions, vec![r(1), r(7), r(42)]);
    }

    #[test]
    fn root_is_stable_across_input_order() {
        let a = RegionDirectory::new(&[(r(1), h(1)), (r(7), h(7)), (r(42), h(42))]).unwrap();
        let b = RegionDirectory::new(&[(r(42), h(42)), (r(1), h(1)), (r(7), h(7))]).unwrap();
        assert_eq!(a.root(), b.root());
    }

    #[test]
    fn duplicate_region_is_rejected() {
        assert_eq!(
            RegionDirectory::new(&[(r(1), h(1)), (r(1), h(2))]),
            Err(DirectoryError::DuplicateRegion { region: r(1) })
        );
    }

    #[test]
    fn empty_directory_root_is_zero() {
        assert_eq!(RegionDirectory::empty().root(), [0u8; 32]);
    }

    #[test]
    fn every_region_has_a_verifiable_proof() {
        let d = directory();
        let root = d.root();
        for (region, hash) in d.entries() {
            let proof = d.proof(*region).expect("proof");
            assert_eq!(proof.checkpoint_hash, *hash);
            assert!(proof.verify(&root), "region {} 的证明必须能验证", region);
        }
    }

    #[test]
    fn proof_does_not_verify_against_another_directory() {
        let a = directory();
        let b = RegionDirectory::new(&[(r(1), h(1)), (r(7), h(8)), (r(42), h(42))]).unwrap();
        let proof = a.proof(r(7)).unwrap();
        assert!(!proof.verify(&b.root()), "改了一个区域的检查点，根必须变");
    }

    #[test]
    fn swapped_region_and_hash_is_rejected() {
        // 把 (r(7), h(7)) 的证明改成 (r(1), h(7))：叶哈希含 region，必然失败
        let d = directory();
        let mut proof = d.proof(r(1)).unwrap();
        proof.region = r(7);
        assert!(!proof.verify(&d.root()));
    }

    #[test]
    fn absent_region_yields_no_proof() {
        assert!(directory().proof(r(999)).is_none());
    }

    #[test]
    fn proof_roundtrips_through_bytes() {
        let d = directory();
        let proof = d.proof(r(7)).unwrap();
        let decoded = RegionProof::from_bytes(&proof.canonical_bytes()).expect("decode");
        assert_eq!(proof, decoded);
        assert!(decoded.verify(&d.root()));
    }

    #[test]
    fn proof_decoder_rejects_trailing_bytes() {
        let d = directory();
        let mut bytes = d.proof(r(7)).unwrap().canonical_bytes();
        bytes.push(0);
        assert!(RegionProof::from_bytes(&bytes).is_none());
    }

    #[test]
    fn world_checkpoint_roundtrips_and_hashes_stably() {
        let wc = WorldCheckpoint {
            version: WorldCheckpoint::VERSION,
            height: 9,
            genesis_id: h(0xaa),
            directory_root: directory().root(),
            prev_world_checkpoint: [0u8; 32],
        };
        let decoded = WorldCheckpoint::from_bytes(&wc.canonical_bytes()).expect("decode");
        assert_eq!(wc, decoded);
        assert_eq!(wc.hash(), decoded.hash());
    }

    #[test]
    fn world_checkpoint_hash_is_domain_separated_from_region_checkpoint() {
        // 同样的字节形状不应与区域检查点哈希同域：
        // 直接把世界检查点字节喂给通用的 domain_hash(0x03) 结果必然不同
        let wc = WorldCheckpoint {
            version: WorldCheckpoint::VERSION,
            height: 1,
            genesis_id: h(1),
            directory_root: h(2),
            prev_world_checkpoint: h(3),
        };
        let as_region = domain_hash(crate::CHECKPOINT_DOMAIN, &wc.canonical_bytes());
        assert_ne!(wc.hash(), as_region);
    }

    #[test]
    fn changing_height_changes_hash() {
        let base = WorldCheckpoint {
            version: WorldCheckpoint::VERSION,
            height: 1,
            genesis_id: h(1),
            directory_root: h(2),
            prev_world_checkpoint: h(3),
        };
        let mut next = base;
        next.height = 2;
        assert_ne!(base.hash(), next.hash());
    }
}
