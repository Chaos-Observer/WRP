//! Merkle 累加器：域分隔 + 奇数节点上提 + 可验证包含证明。
//!
//! 为什么不用「奇数节点复制左节点」：复制会让叶集合 `[a,b,c]` 与 `[a,b,c,c]`
//! 产生同一根，构成第二原像（CVE-2012-2459 同族）。这里改为把落单节点原样上提，
//! 并用 `LEAF_DOMAIN` / `INNER_DOMAIN` 做类型域分隔，保证叶哈希与内部节点哈希
//! 永不落进同一值域。
//!
//! 单叶树的根等于该叶哈希；空树根为全零，便于创世状态引用。

use crate::{hash_bytes, Canon, Hash32};

/// 叶节点域分隔字节。
pub const LEAF_DOMAIN: u8 = 0x00;
/// 内部节点域分隔字节。
pub const INNER_DOMAIN: u8 = 0x01;

/// 叶哈希 = H(0x00 || key || len || value)。
///
/// `key` 参与哈希，保证「同一个值挂在不同键下」得到不同叶，从而阻止
/// 实体搬迁攻击（把 A 的状态原样挪到 B 的槽位）。
pub fn leaf_hash(key: u64, value: &[u8]) -> Hash32 {
    let mut c = Canon::new();
    c.u8(LEAF_DOMAIN).u64(key).blob(value);
    hash_bytes(&c.finish())
}

/// 内部节点哈希 = H(0x01 || left || right)。
pub fn inner_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut c = Canon::new();
    c.u8(INNER_DOMAIN).hash(left).hash(right);
    hash_bytes(&c.finish())
}

/// 计算叶列表的 Merkle 根。输入顺序即叶序，调用方负责排序。
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => [0u8; 32],
        1 => leaves[0],
        _ => {
            let mut layer: Vec<Hash32> = leaves.to_vec();
            while layer.len() > 1 {
                layer = next_layer(&layer);
            }
            layer[0]
        }
    }
}

fn next_layer(layer: &[Hash32]) -> Vec<Hash32> {
    let n = layer.len();
    let mut next = Vec::with_capacity(n.div_ceil(2));
    let mut i = 0;
    while i + 1 < n {
        next.push(inner_hash(&layer[i], &layer[i + 1]));
        i += 2;
    }
    if i < n {
        // 落单节点原样上提，不复制。
        next.push(layer[i]);
    }
    next
}

/// 证明路径上的一步。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofNode {
    pub sibling: Hash32,
    /// true 表示兄弟在左，当前节点在右。
    pub is_left: bool,
}

impl ProofNode {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.hash(&self.sibling).u8(self.is_left as u8);
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = crate::Reader::new(bytes);
        let sibling = r.hash()?;
        let is_left = match r.u8()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        r.finish()?;
        Some(Self { sibling, is_left })
    }
}

/// 包含证明。`leaf_count` 必须一起传输，否则验证方无法重建树形。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub index: usize,
    pub leaf_count: usize,
    pub path: Vec<ProofNode>,
}

impl MerkleProof {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u32(self.index as u32).u32(self.leaf_count as u32);
        c.u32(self.path.len() as u32);
        for node in &self.path {
            c.hash(&node.sibling).u8(node.is_left as u8);
        }
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = crate::Reader::new(bytes);
        let index = r.u32()? as usize;
        let leaf_count = r.u32()? as usize;
        let count = r.u32()? as usize;
        // 路径长度上界：树高不超过 64，防御恶意超长路径导致的内存放大。
        if count > 64 {
            return None;
        }
        let mut path = Vec::with_capacity(count);
        for _ in 0..count {
            let sibling = r.hash()?;
            let is_left = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            path.push(ProofNode { sibling, is_left });
        }
        r.finish()?;
        if index >= leaf_count {
            return None;
        }
        Some(Self { index, leaf_count, path })
    }
}

/// 生成 index 处的包含证明。index 越界返回 None。
pub fn merkle_proof(leaves: &[Hash32], index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() {
        return None;
    }
    let leaf_count = leaves.len();
    let mut path = Vec::new();
    let mut layer: Vec<Hash32> = leaves.to_vec();
    let mut idx = index;

    while layer.len() > 1 {
        let n = layer.len();
        if n % 2 == 1 && idx == n - 1 {
            // 落单且被上提，本层不消耗兄弟。
            idx = n / 2;
        } else if idx.is_multiple_of(2) {
            path.push(ProofNode { sibling: layer[idx + 1], is_left: false });
            idx /= 2;
        } else {
            path.push(ProofNode { sibling: layer[idx - 1], is_left: true });
            idx /= 2;
        }
        layer = next_layer(&layer);
    }

    Some(MerkleProof { index, leaf_count, path })
}

/// 验证包含证明。只依赖叶子值与树形，不需要整棵树。
///
/// 注意：上提层不消耗路径节点，因此 `path.len()` **不大于**树高而非等于树高。
/// 截断由「路径游标越界」判定，填充由「游标耗尽后仍有残留」判定。
pub fn verify_merkle_proof(leaf: Hash32, proof: &MerkleProof, root: Hash32) -> bool {
    if proof.leaf_count == 0 || proof.index >= proof.leaf_count {
        return false;
    }
    if proof.path.len() > 64 {
        return false;
    }

    let mut computed = leaf;
    let mut idx = proof.index;
    let mut n = proof.leaf_count;
    let mut cursor = 0usize;

    while n > 1 {
        let promoted = n % 2 == 1 && idx == n - 1;
        if !promoted {
            let Some(node) = proof.path.get(cursor) else {
                return false;
            };
            cursor += 1;
            computed = if node.is_left {
                inner_hash(&node.sibling, &computed)
            } else {
                inner_hash(&computed, &node.sibling)
            };
        }
        idx /= 2;
        n = n.div_ceil(2);
    }

    cursor == proof.path.len() && computed == root
}

/// 与 `merkle_root` 的层归约保持一致的树高。
pub fn tree_height(leaf_count: usize) -> usize {
    if leaf_count <= 1 {
        return 0;
    }
    let mut n = leaf_count;
    let mut h = 0;
    while n > 1 {
        n = n.div_ceil(2);
        h += 1;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n).map(|i| leaf_hash(i as u64, format!("v{}", i).as_bytes())).collect()
    }

    #[test]
    fn empty_and_single() {
        assert_eq!(merkle_root(&[]), [0u8; 32]);
        let one = leaves(1);
        assert_eq!(merkle_root(&one), one[0]);
        assert_eq!(tree_height(0), 0);
        assert_eq!(tree_height(1), 0);
    }

    #[test]
    fn odd_promotion_differs_from_duplication() {
        // 核心安全性质：3 叶与「第 4 叶复制第 3 叶」的 4 叶必须不同根。
        let three = leaves(3);
        let mut four = three.clone();
        four.push(three[2]);
        assert_ne!(
            merkle_root(&three),
            merkle_root(&four),
            "duplicating the odd tail must not collide with the odd tree"
        );
    }

    #[test]
    fn leaf_and_inner_domains_are_separated() {
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let inner = inner_hash(&a, &b);
        // 构造一个「值恰好等于某内部哈希」的叶，其叶哈希仍必须不同。
        let forged = leaf_hash(0, &inner);
        assert_ne!(forged, inner);
    }

    #[test]
    fn proofs_verify_for_all_sizes_and_positions() {
        for n in 1..=33usize {
            let ls = leaves(n);
            let root = merkle_root(&ls);
            for i in 0..n {
                let proof = merkle_proof(&ls, i).expect("proof");
                assert!(verify_merkle_proof(ls[i], &proof, root), "n={} i={}", n, i);
            }
        }
    }

    #[test]
    fn proof_rejects_wrong_leaf_and_wrong_root() {
        let ls = leaves(7);
        let root = merkle_root(&ls);
        let proof = merkle_proof(&ls, 3).unwrap();
        assert!(!verify_merkle_proof(ls[4], &proof, root), "wrong leaf must fail");
        let mut bad_root = root;
        bad_root[0] ^= 0xff;
        assert!(!verify_merkle_proof(ls[3], &proof, bad_root), "wrong root must fail");
    }

    #[test]
    fn proof_rejects_truncated_path() {
        let ls = leaves(7);
        let root = merkle_root(&ls);
        let mut proof = merkle_proof(&ls, 0).unwrap();
        proof.path.pop();
        assert!(!verify_merkle_proof(ls[0], &proof, root));
    }

    #[test]
    fn proof_roundtrips_through_bytes() {
        let ls = leaves(9);
        let proof = merkle_proof(&ls, 5).unwrap();
        let decoded = MerkleProof::from_bytes(&proof.canonical_bytes()).unwrap();
        assert_eq!(proof, decoded);
        assert!(verify_merkle_proof(ls[5], &decoded, merkle_root(&ls)));
    }

    #[test]
    fn index_out_of_range_is_rejected() {
        let ls = leaves(4);
        assert!(merkle_proof(&ls, 4).is_none());
        let proof = MerkleProof { index: 9, leaf_count: 4, path: vec![] };
        assert!(!verify_merkle_proof(ls[0], &proof, merkle_root(&ls)));
    }
}
