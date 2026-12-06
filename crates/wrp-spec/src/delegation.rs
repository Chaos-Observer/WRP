//! 跨区域根委派：世界根把「为某些区域出块」的权利授给一个区域组根。
//!
//! ## 为什么需要它
//!
//! 全世界只有一份租约、一个门限根集群时，每个区域的检查点都要世界根合签。
//! 区域一多，根集群就是瓶颈——**这正是当初把世界根从区域检查点里拆出去想避免的事**。
//!
//! 委派把这个瓶颈切成两层：
//!
//! ```text
//! 世界根（创世锚定的门限公钥）
//!   └── 委派书：regions=[1..8], delegate_key=G, 窗口 [t0, t1]
//!         └── 区域组根（G 的 m-of-n）
//!               └── 区域检查点（BLS，用 G 签）
//! ```
//!
//! 验证方不需要联系世界根：委派书本身就是世界根的门限签名，
//! 加上创世锚定的公钥即可离线验证整条链。
//!
//! ## 三条不可省的检查
//!
//! 1. **委派书必须由创世锚定的世界根公钥签**——否则任何人都能自己写一份委派书。
//! 2. **区域必须在委派范围内**——否则一个组可以给任意区域出块。
//! 3. **高度必须在窗口内**——否则一份过期委派会变成永久授权。
//!
//! ## 边界
//!
//! - 没有撤销：窗口到期是唯一的收回手段。提前撤销需要世界根再签一份「撤销声明」，
//!   且验证方必须知道该声明存在——那是另一层传播问题，未做。
//! - 委派不限制**数量**：一个区域可以被多份委派同时覆盖。冲突（两份委派给出不同
//!   检查点）靠双签证据发现，不靠委派本身阻止。
//! - 区域组内部怎么选持有者、怎么轮换，不在委派语义里——那是组自己的根集群。

use crate::{domain_hash, Canon, GenesisId, Hash32, Reader, RegionId};

/// 委派书体域的哈希分隔字节。
pub const DELEGATION_DOMAIN: u8 = 0x08;

/// 单份委派书最多覆盖的区域数。防止一份委派书膨胀到无法校验。
pub const MAX_DELEGATED_REGIONS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegationError {
    /// 区域列表为空、未排序、有重复或超长。
    BadRegions(&'static str),
    /// 门限参数不合法（m=0 或 m>n）。
    BadThreshold { m: u16, n: u16 },
    /// 时间窗口非法（end <= start）。
    BadWindow { start: u64, end: u64 },
}

impl std::fmt::Display for DelegationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRegions(why) => write!(f, "bad delegated regions: {}", why),
            Self::BadThreshold { m, n } => {
                write!(f, "bad delegate threshold: {} of {}", m, n)
            }
            Self::BadWindow { start, end } => {
                write!(f, "bad delegation window: [{}, {}]", start, end)
            }
        }
    }
}

/// 一份委派书。
///
/// **区域列表必须排序去重**：否则同一组区域可以有多种写法，
/// 签出来的委派书哈希不同，验证方会以为是两份不同的授权。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub version: u16,
    pub genesis_id: GenesisId,
    /// 被授权的区域，升序且无重复。
    pub regions: Vec<RegionId>,
    /// 区域组根的门限公钥（BLS12-381 G1 压缩点）。
    pub delegate_key: [u8; 48],
    /// 区域组自己的门限参数。验证方据此判断「几份份额才算数」。
    pub delegate_m: u16,
    pub delegate_n: u16,
    /// 生效窗口（含端点）。
    pub start_tick: u64,
    pub end_tick: u64,
}

impl Delegation {
    pub const VERSION: u16 = 1;

    /// 构造并规范化：区域排序去重。拒绝空列表。
    pub fn new(
        genesis_id: GenesisId,
        mut regions: Vec<RegionId>,
        delegate_key: [u8; 48],
        delegate_m: u16,
        delegate_n: u16,
        start_tick: u64,
        end_tick: u64,
    ) -> Result<Self, DelegationError> {
        if regions.is_empty() {
            return Err(DelegationError::BadRegions("empty"));
        }
        regions.sort();
        regions.dedup();
        if regions.len() > MAX_DELEGATED_REGIONS {
            return Err(DelegationError::BadRegions("too many regions"));
        }
        let d = Self {
            version: Self::VERSION,
            genesis_id,
            regions,
            delegate_key,
            delegate_m,
            delegate_n,
            start_tick,
            end_tick,
        };
        d.validate()?;
        Ok(d)
    }

    pub fn validate(&self) -> Result<(), DelegationError> {
        if self.regions.is_empty() {
            return Err(DelegationError::BadRegions("empty"));
        }
        if self.regions.len() > MAX_DELEGATED_REGIONS {
            return Err(DelegationError::BadRegions("too many regions"));
        }
        if self.regions.windows(2).any(|w| w[0] >= w[1]) {
            return Err(DelegationError::BadRegions("not sorted or duplicated"));
        }
        if self.delegate_m == 0 || self.delegate_m > self.delegate_n {
            return Err(DelegationError::BadThreshold {
                m: self.delegate_m,
                n: self.delegate_n,
            });
        }
        if self.end_tick <= self.start_tick {
            return Err(DelegationError::BadWindow {
                start: self.start_tick,
                end: self.end_tick,
            });
        }
        Ok(())
    }

    /// 这份委派是否覆盖「该区域、该高度」。
    pub fn covers(&self, region: RegionId, tick: u64) -> bool {
        self.regions.binary_search(&region).is_ok()
            && tick >= self.start_tick
            && tick <= self.end_tick
    }

    pub fn body_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.u16(self.version).hash(&self.genesis_id);
        c.u32(self.regions.len() as u32);
        for r in &self.regions {
            c.region(*r);
        }
        c.blob(&self.delegate_key)
            .u16(self.delegate_m)
            .u16(self.delegate_n)
            .u64(self.start_tick)
            .u64(self.end_tick);
        c.finish()
    }

    /// 门限签名的对象：对**体**做域分隔哈希。
    ///
    /// 与检查点用同一套思路：签的是哈希，不是可变长结构本身，
    /// 这样签名长度固定、域也固定。
    pub fn signing_subject(&self) -> Hash32 {
        domain_hash(DELEGATION_DOMAIN, &self.body_bytes())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = self.body_bytes();
        let mut c = Canon::new();
        c.blob(&body).hash(&self.signing_subject());
        c.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let body = r.blob(64 * 1024)?;
        let expected = r.hash()?;
        r.finish()?;

        let mut b = Reader::new(body);
        let version = b.u16()?;
        let genesis_id = b.hash()?;
        let count = b.u32()? as usize;
        if count == 0 || count > MAX_DELEGATED_REGIONS {
            return None;
        }
        let mut regions = Vec::with_capacity(count);
        for _ in 0..count {
            regions.push(b.region()?);
        }
        let delegate_key: [u8; 48] = b.blob(48)?.try_into().ok()?;
        let delegate_m = b.u16()?;
        let delegate_n = b.u16()?;
        let start_tick = b.u64()?;
        let end_tick = b.u64()?;
        b.finish()?;

        let d = Self {
            version,
            genesis_id,
            regions,
            delegate_key,
            delegate_m,
            delegate_n,
            start_tick,
            end_tick,
        };
        // 解码后重算主体：编码与哈希不一致的字节必须被拒，否则
        // 攻击者可以保留旧签名、改掉体（哈希对不上就白改）。
        if d.signing_subject() != expected {
            return None;
        }
        d.validate().ok()?;
        Some(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: u64) -> RegionId {
        RegionId::from_raw(n)
    }

    fn delegation() -> Delegation {
        Delegation::new([7; 32], vec![r(3), r(1), r(2)], [9; 48], 2, 3, 10, 20).expect("valid")
    }

    #[test]
    fn regions_are_normalised_so_the_subject_is_canonical() {
        let a = Delegation::new([7; 32], vec![r(3), r(1), r(2)], [9; 48], 2, 3, 10, 20).unwrap();
        let b = Delegation::new([7; 32], vec![r(1), r(2), r(3)], [9; 48], 2, 3, 10, 20).unwrap();
        assert_eq!(a.regions, vec![r(1), r(2), r(3)]);
        assert_eq!(a.signing_subject(), b.signing_subject(), "同一组区域只能有一种签法");
    }

    #[test]
    fn duplicate_regions_are_collapsed() {
        let d = Delegation::new([7; 32], vec![r(1), r(1), r(2)], [9; 48], 2, 3, 10, 20).unwrap();
        assert_eq!(d.regions, vec![r(1), r(2)]);
    }

    #[test]
    fn an_empty_or_broken_window_is_rejected() {
        assert!(Delegation::new([7; 32], vec![], [9; 48], 2, 3, 10, 20).is_err());
        assert!(Delegation::new([7; 32], vec![r(1)], [9; 48], 0, 3, 10, 20).is_err());
        assert!(Delegation::new([7; 32], vec![r(1)], [9; 48], 4, 3, 10, 20).is_err());
        assert!(Delegation::new([7; 32], vec![r(1)], [9; 48], 1, 1, 10, 10).is_err());
    }

    #[test]
    fn coverage_is_region_and_tick_scoped() {
        let d = delegation();
        assert!(d.covers(r(1), 10));
        assert!(d.covers(r(3), 20));
        assert!(!d.covers(r(4), 15), "未授权区域");
        assert!(!d.covers(r(1), 9), "窗口之前");
        assert!(!d.covers(r(1), 21), "窗口之后");
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let d = delegation();
        let decoded = Delegation::from_bytes(&d.canonical_bytes()).expect("decode");
        assert_eq!(decoded, d);
    }

    #[test]
    fn a_tampered_body_is_rejected_by_the_subject() {
        // 保留原签名、改掉体：主体哈希对不上，必须拒绝。
        let d = delegation();
        let mut bytes = d.canonical_bytes();
        // 找到体里的某个字节改掉（区域计数之后的第一段）
        let pos = 4 + 2 + 32 + 4 + 8 + 8; // 粗略落在 delegate_key 附近
        bytes[pos] ^= 0xff;
        assert!(Delegation::from_bytes(&bytes).is_none());
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut bytes = delegation().canonical_bytes();
        bytes.push(0);
        assert!(Delegation::from_bytes(&bytes).is_none());
    }
}
