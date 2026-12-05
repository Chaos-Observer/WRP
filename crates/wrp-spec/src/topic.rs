//! Topic 命名的**唯一**定义。
//!
//! ## 为什么放在 spec
//!
//! 同一个概念此前被定义了两遍：`wrp-net` 用「只含区域号的哈希」当 topic，
//! `wrp-p2p` 自己拼 `/wrp/<genesis>/region/<id>/checkpoint` 字符串。
//! 两者从不相等，也从没对过账。更糟的是决策层的哈希**不含创世**——
//! 两个世界的 1 号区域会落在同一个 topic 上。
//!
//! Topic 名是**协议常量**，不是某个 crate 的实现细节，所以放在这里：
//! - 名字给人看、给日志看、给配置看（字符串）
//! - 网格计算要的是定长标识（哈希），由 [`topic_id`] 从名字派生
//!
//! 这样两边永远对得上：改名字就同时改了哈希，不可能只改一半。
//!
//! ## 名字里带什么
//!
//! `/wrp/v1/<genesis>/...`：协议版本 + 创世。创世进名字是硬要求——
//! 没有它，跨世界注入只能靠应用层再校验一次，而 topic 层本该先挡住。

use crate::{domain_hash, hex, GenesisId, Hash32, RegionId};

/// Topic 名域的哈希分隔字节。
pub const TOPIC_DOMAIN: u8 = 0x30;
/// 名字格式版本。语义变更（不是格式变更）时递增。
pub const TOPIC_VERSION: &str = "v1";

/// 区域检查点 topic。
pub fn region_checkpoint(genesis: &GenesisId, region: RegionId) -> String {
    format!(
        "/wrp/{}/{}/region/{}/checkpoint",
        TOPIC_VERSION,
        hex(genesis),
        region
    )
}

/// 世界挑战（欺诈证据）topic。
pub fn challenge(genesis: &GenesisId) -> String {
    format!("/wrp/{}/{}/challenge", TOPIC_VERSION, hex(genesis))
}

/// 大区检查点 topic：精确 topic 超预算时的降级粒度。
pub fn super_region_checkpoint(genesis: &GenesisId, super_cell: (i32, i32)) -> String {
    format!(
        "/wrp/{}/{}/super/{},{}",
        TOPIC_VERSION,
        hex(genesis),
        super_cell.0,
        super_cell.1
    )
}

/// AOI 子 topic：大区内按 cell 分片。
pub fn cell_checkpoint(genesis: &GenesisId, region: RegionId, cell: (i32, i32)) -> String {
    format!(
        "/wrp/{}/{}/region/{}/cell/{},{}",
        TOPIC_VERSION,
        hex(genesis),
        region,
        cell.0,
        cell.1
    )
}

/// 区域 → 大区坐标（4×4 格一档）。
///
/// **只有网格区域有大区**：分裂产生的子区域没有空间坐标，返回 `None`。
/// 这一点必须由调用方显式处理——退化成「0 号大区」会让所有子区域挤进同一个
/// 大区 topic，和真实 0 号大区的检查点混在一起，谁也分不清。
pub fn super_cell_of(region: RegionId) -> Option<(i32, i32)> {
    region
        .cell_coords()
        .map(|(cx, cy)| (cx.div_euclid(4), cy.div_euclid(4)))
}

/// 名字 → 定长标识。网格计算、去重表用它。
///
/// 同一个名字永远得到同一个值；不同名字（含不同创世）不会相等。
pub fn topic_id(name: &str) -> Hash32 {
    domain_hash(TOPIC_DOMAIN, name.as_bytes())
}

/// 便捷组合：区域检查点的定长标识。
pub fn region_checkpoint_id(genesis: &GenesisId, region: RegionId) -> Hash32 {
    topic_id(&region_checkpoint(genesis, region))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis(byte: u8) -> GenesisId {
        [byte; 32]
    }

    fn region(n: u64) -> RegionId {
        RegionId::from_raw(n)
    }

    #[test]
    fn names_include_the_world() {
        let a = region_checkpoint(&genesis(1), region(7));
        let b = region_checkpoint(&genesis(2), region(7));
        assert_ne!(a, b, "同一区域号在不同世界必须是不同 topic");
        assert_ne!(
            region_checkpoint_id(&genesis(1), region(7)),
            region_checkpoint_id(&genesis(2), region(7)),
            "标识也必须随创世变化"
        );
    }

    #[test]
    fn region_and_challenge_never_collide() {
        assert_ne!(
            region_checkpoint(&genesis(1), region(0)),
            challenge(&genesis(1))
        );
        assert_ne!(
            region_checkpoint_id(&genesis(1), region(0)),
            topic_id(&challenge(&genesis(1)))
        );
    }

    #[test]
    fn names_are_stable() {
        assert_eq!(
            region_checkpoint(&genesis(0xab), region(42)),
            format!("/wrp/v1/{}/region/42/checkpoint", hex(&[0xab; 32]))
        );
        assert_eq!(topic_id("x"), topic_id("x"));
        assert_ne!(topic_id("x"), topic_id("y"));
    }

    #[test]
    fn super_and_cell_topics_are_distinct_from_region_topics() {
        let g = genesis(3);
        let names = [
            region_checkpoint(&g, region(1)),
            super_region_checkpoint(&g, (0, 0)),
            cell_checkpoint(&g, region(1), (0, 0)),
            challenge(&g),
        ];
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "四类 topic 名不得相撞");
    }
}
