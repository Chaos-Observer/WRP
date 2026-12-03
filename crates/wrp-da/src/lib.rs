//! wrp-da — 检查点与日志的多副本存储，以及「从幸存副本重建」。
//!
//! ## 为什么这一层不能省
//!
//! 审计再严密，前提都是**数据还在**。检查点只存在于内存里时，进程一退，
//! 历史就没了——没人能审计一份不存在的历史。架构文档里那句
//! 「未发布到 ≥2 副本的检查点视为不存在」不是修辞，是准入门槛。
//!
//! ## 三个约束
//!
//! 1. **写前校验**（`put` 的结构检查）：创世/区域一致、高度不超出日志、
//!    检查点承诺的事件根等于日志在同一高度的事件根。
//!    这一条挡住「把 A 的检查点配 B 的日志一起存进去」——那种数据读出来也无法审计。
//! 2. **写必落盘**：临时文件 + fsync + rename。半截文件不会被当成副本。
//! 3. **读必校验**：文件自带内容哈希，逐字节校验后才返回；
//!    坏副本被跳过并报告，**不会冒充好副本**。
//!
//! ## 可用性判定
//!
//! `required` 是**读**的门槛：健康副本少于它，返回 `Unavailable` 而不是「尽力而为」。
//! 宁可明确说「现在读不到」，也不要返回一个可能不完整的副本——
//! 后者会让审计得出错误结论，比读不到更糟。
//!
//! ## 诚实边界
//!
//! - 副本在**同一台机器的不同目录**，不是异地冗余。磁盘坏了全没。
//! - 没有副本修复协议：坏掉的副本要由运维（或未来的后台任务）重建。
//! - 没有副本间的一致性协议：本层只保证「同一份 bundle 写了 N 份」，
//!   不保证不同副本处于同一高度（那是定序层的事）。
//! - 单文件上限 256 MiB（`MAX_BUNDLE`），超出的日志应分片，未实现。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use wrp_kernel::State;
use wrp_log::EventLog;
use wrp_spec::directory::DirectoryError;
use wrp_spec::{hash_bytes, Canon, Checkpoint, GenesisId, Hash32, Reader, RegionId};

/// bundle 文件魔数（含格式版本）。
const MAGIC: &[u8; 9] = b"WRPDA\0\0\0\x01";
/// 单份 bundle 上限。
pub const MAX_BUNDLE: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaError {
    BadConfig { replicas: usize, required: usize },
    Io(String),
    /// 写前校验失败：这份数据本身就不该被存进去。
    Invalid(&'static str),
    /// 健康副本不足，拒绝返回可能不完整的数据。
    Unavailable { healthy: usize, required: usize },
    NotFound { region: RegionId, height: u64 },
    Corrupt(String),
    Directory(DirectoryError),
}

impl std::fmt::Display for DaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadConfig { replicas, required } => {
                write!(f, "invalid da config: {} replicas, {} required", replicas, required)
            }
            Self::Io(e) => write!(f, "io: {}", e),
            Self::Invalid(what) => write!(f, "refusing to store: {}", what),
            Self::Unavailable { healthy, required } => {
                write!(f, "only {} healthy replicas, need {}", healthy, required)
            }
            Self::NotFound { region, height } => {
                write!(f, "no bundle for region {} height {}", region, height)
            }
            Self::Corrupt(e) => write!(f, "corrupt bundle: {}", e),
            Self::Directory(e) => write!(f, "region directory: {}", e),
        }
    }
}

/// 一份自包含的历史切片：检查点 + 它引用的那段日志。
///
/// 不派生 `Eq`：`EventLog` 不实现相等（它带内部去重集合）。
/// 需要比较两份 bundle 时，比 `checkpoint` 与 `log.encode()` 即可——
/// 后者是 canonical 字节，逐字节相等即语义相等。
#[derive(Clone, Debug)]
pub struct Bundle {
    pub checkpoint: Checkpoint,
    pub log: EventLog,
}

impl Bundle {
    pub fn height(&self) -> u64 {
        self.checkpoint.height
    }

    pub fn region(&self) -> RegionId {
        self.checkpoint.region_id
    }

    /// 结构自洽：这份 bundle 能不能拿去审计。
    ///
    /// 注意这里**不做状态重放**——重放属于审计层（`wrp-verify`），
    /// 存储层只保证「这两半说的是同一段历史」。混在一起会让存储承担规则的版本耦合。
    pub fn validate(&self) -> Result<(), DaError> {
        let cp = &self.checkpoint;
        let log = &self.log;
        if cp.genesis_id != log.genesis_id {
            return Err(DaError::Invalid("checkpoint and log have different genesis"));
        }
        if cp.region_id != log.region_id {
            return Err(DaError::Invalid("checkpoint and log have different region"));
        }
        let last = log.last_tick().unwrap_or(0);
        if cp.height > last {
            return Err(DaError::Invalid("checkpoint height exceeds log"));
        }
        if log.event_root_until(cp.height) != cp.event_root {
            return Err(DaError::Invalid("checkpoint event root does not match the log"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut c = Canon::new();
        c.blob(&self.checkpoint.canonical_bytes())
            .blob(&self.log.encode());
        let body = c.finish();

        let mut out = Vec::with_capacity(MAGIC.len() + 4 + body.len() + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&hash_bytes(&body));
        out
    }

    /// 解码并校验内容哈希。截断/改写都会在这里被拒。
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let header = MAGIC.len() + 4;
        if bytes.len() < header + 32 {
            return None;
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return None;
        }
        let len = u32::from_le_bytes([
            bytes[MAGIC.len()],
            bytes[MAGIC.len() + 1],
            bytes[MAGIC.len() + 2],
            bytes[MAGIC.len() + 3],
        ]) as usize;
        if len > MAX_BUNDLE {
            return None;
        }
        let body = &bytes[header..header + len];
        let tail = &bytes[header + len..];
        if tail.len() != 32 || tail != hash_bytes(body) {
            return None;
        }

        let mut r = Reader::new(body);
        let cp_bytes = r.blob(64 * 1024)?;
        let checkpoint = Checkpoint::from_bytes(cp_bytes)?;
        let log_bytes = r.blob(MAX_BUNDLE)?;
        let log = EventLog::decode(log_bytes)?;
        r.finish()?;

        let bundle = Self { checkpoint, log };
        bundle.validate().ok()?;
        Some(bundle)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaConfig {
    /// 写几份。
    pub replicas: usize,
    /// 读至少需要几份健康副本。
    pub required: usize,
}

impl DaConfig {
    pub fn new(replicas: usize, required: usize) -> Result<Self, DaError> {
        if replicas == 0 || required == 0 || required > replicas {
            return Err(DaError::BadConfig { replicas, required });
        }
        Ok(Self { replicas, required })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutReceipt {
    pub height: u64,
    pub written: Vec<usize>,
    pub failed: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaState {
    Ok,
    Missing,
    Corrupt,
}

#[derive(Clone, Debug)]
pub struct ReadReceipt {
    pub bundle: Bundle,
    pub source: usize,
    pub corrupt: Vec<usize>,
    pub healthy: usize,
}

/// 多副本存储。目录布局：`<root>/replica-<i>/<region>/<height>.wrp`。
pub struct ReplicaStore {
    root: PathBuf,
    config: DaConfig,
}

impl ReplicaStore {
    pub fn open(root: impl Into<PathBuf>, config: DaConfig) -> Result<Self, DaError> {
        if config.replicas == 0 || config.required == 0 || config.required > config.replicas {
            return Err(DaError::BadConfig {
                replicas: config.replicas,
                required: config.required,
            });
        }
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| DaError::Io(e.to_string()))?;
        for i in 0..config.replicas {
            fs::create_dir_all(root.join(format!("replica-{}", i)))
                .map_err(|e| DaError::Io(e.to_string()))?;
        }
        Ok(Self { root, config })
    }

    pub fn config(&self) -> DaConfig {
        self.config
    }

    pub fn replica_dir(&self, index: usize) -> PathBuf {
        self.root.join(format!("replica-{}", index))
    }

    fn path_of(&self, index: usize, region: RegionId, height: u64) -> PathBuf {
        self.replica_dir(index)
            .join(region.to_string())
            .join(format!("{}.wrp", height))
    }

    /// 写入一份历史切片。返回实际写成功的副本号。
    pub fn put(&self, bundle: &Bundle) -> Result<PutReceipt, DaError> {
        bundle.validate()?;
        let bytes = bundle.encode();
        let region = bundle.region();
        let height = bundle.height();

        let mut written = Vec::new();
        let mut failed = Vec::new();
        for index in 0..self.config.replicas {
            match write_atomic(&self.path_of(index, region, height), &bytes) {
                Ok(()) => written.push(index),
                Err(_) => failed.push(index),
            }
        }
        if written.len() < self.config.required {
            return Err(DaError::Unavailable {
                healthy: written.len(),
                required: self.config.required,
            });
        }
        Ok(PutReceipt { height, written, failed })
    }

    /// 读取并逐份校验。健康副本不足 `required` 时返回 `Unavailable`。
    pub fn get(&self, region: RegionId, height: u64) -> Result<ReadReceipt, DaError> {
        let mut corrupt = Vec::new();
        let mut healthy = 0usize;
        let mut first_good: Option<(usize, Bundle)> = None;

        for index in 0..self.config.replicas {
            match self.read_one(index, region, height) {
                ReplicaState::Ok => {
                    healthy += 1;
                    if first_good.is_none() {
                        let bytes = fs::read(self.path_of(index, region, height))
                            .map_err(|e| DaError::Io(e.to_string()))?;
                        let bundle = Bundle::decode(&bytes)
                            .ok_or_else(|| DaError::Corrupt(format!("replica {}", index)))?;
                        first_good = Some((index, bundle));
                    }
                }
                ReplicaState::Corrupt => corrupt.push(index),
                ReplicaState::Missing => {}
            }
        }

        if healthy < self.config.required {
            return Err(DaError::Unavailable {
                healthy,
                required: self.config.required,
            });
        }
        let (source, bundle) = first_good.ok_or(DaError::NotFound { region, height })?;
        Ok(ReadReceipt { bundle, source, corrupt, healthy })
    }

    /// 单份副本的状态。**读全部副本**，因为可用性判定必须知道真实健康数。
    pub fn read_one(&self, index: usize, region: RegionId, height: u64) -> ReplicaState {
        let path = self.path_of(index, region, height);
        match fs::read(&path) {
            Err(_) => ReplicaState::Missing,
            Ok(bytes) => match Bundle::decode(&bytes) {
                Some(_) => ReplicaState::Ok,
                None => ReplicaState::Corrupt,
            },
        }
    }

    pub fn health(&self, region: RegionId, height: u64) -> Vec<ReplicaState> {
        (0..self.config.replicas)
            .map(|i| self.read_one(i, region, height))
            .collect()
    }

    /// 该区域已存储的最高高度。
    pub fn latest(&self, region: RegionId) -> Option<u64> {
        let mut best = None;
        for index in 0..self.config.replicas {
            let dir = self.replica_dir(index).join(region.to_string());
            let Ok(entries) = fs::read_dir(dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if let Some(stem) = name.strip_suffix(".wrp") {
                    if let Ok(h) = stem.parse::<u64>() {
                        best = Some(best.map_or(h, |b: u64| b.max(h)));
                    }
                }
            }
        }
        best
    }

    /// 从幸存副本重建：读最高高度可用的 bundle，重放到检查点高度，核对状态根。
    ///
    /// 返回 `(bundle, state)`。调用方拿到 state 后可继续推进，或与自己的状态比对。
    pub fn rebuild(
        &self,
        region: RegionId,
        kernel: &dyn wrp_kernel::RuleKernel,
    ) -> Result<(Bundle, State), DaError> {
        let height = self
            .latest(region)
            .ok_or(DaError::NotFound { region, height: 0 })?;
        let receipt = self.get(region, height)?;
        let state = receipt
            .bundle
            .log
            .replay(kernel, &State::empty(), height)
            .map_err(|_| DaError::Corrupt("log does not replay".into()))?;
        if state.root() != receipt.bundle.checkpoint.state_root {
            return Err(DaError::Corrupt(
                "rebuilt state root does not match checkpoint".into(),
            ));
        }
        Ok((receipt.bundle, state))
    }

    /// 目录根：把该高度所有区域检查点压成一个承诺。用于与世界检查点对齐。
    pub fn directory_root(&self, height: u64, regions: &[RegionId]) -> Result<Hash32, DaError> {
        let mut entries = Vec::with_capacity(regions.len());
        for region in regions {
            let receipt = self.get(*region, height)?;
            entries.push((*region, receipt.bundle.checkpoint.hash()));
        }
        wrp_spec::directory::RegionDirectory::new(&entries)
            .map(|d| d.root())
            .map_err(DaError::Directory)
    }

    pub fn genesis_of(&self, region: RegionId) -> Option<GenesisId> {
        let height = self.latest(region)?;
        self.get(region, height).ok().map(|r| r.bundle.checkpoint.genesis_id)
    }
}

/// 原子写：临时文件 → fsync → rename。
///
/// 直接写目标文件的话，进程在写到一半时崩溃会留下半截文件；
/// 而半截文件**可能仍然解得出一个合法 bundle**（如果截断点恰好在边界上），
/// 于是「副本存在」和「副本可用」就不再等价。先写 tmp 再 rename 消除了这个窗口。
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    // Windows 上 rename 不能覆盖已存在目标，先删再改名。
    // 这个窗口里目标暂时缺失，读方会看到 Missing 而不是半截数据——可以接受。
    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use wrp_kernel::ReferenceKernel;
    use wrp_spec::CheckpointProof;

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "wrp-da-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    struct Fixture {
        root: PathBuf,
        kernel: ReferenceKernel,
        bundles: Vec<Bundle>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(tag: &str) -> Fixture {
        let (log, state, kernel) = EventLog::demo_scenario();
        let mut bundles = Vec::new();
        let mut prev = [0u8; 32];
        for height in 1..=3u64 {
            let s = log
                .replay(&kernel, &State::empty(), height)
                .expect("replay");
            let cp = Checkpoint {
                version: Checkpoint::VERSION,
                height,
                genesis_id: log.genesis_id,
                region_id: log.region_id,
                state_root: s.root(),
                event_root: log.event_root_until(height),
                region_directory_root: [0u8; 32],
                prev_checkpoint: prev,
                proof: CheckpointProof::Unsigned,
            };
            prev = cp.hash();
            bundles.push(Bundle { checkpoint: cp, log: log.clone() });
        }
        let _ = state;
        Fixture { root: temp_root(tag), kernel, bundles }
    }

    fn assert_bundle_eq(a: &Bundle, b: &Bundle) {
        assert_eq!(a.checkpoint, b.checkpoint, "checkpoint 必须一致");
        assert_eq!(a.log.encode(), b.log.encode(), "日志 canonical 字节必须一致");
    }

    fn store(fx: &Fixture, replicas: usize, required: usize) -> ReplicaStore {
        ReplicaStore::open(&fx.root, DaConfig::new(replicas, required).unwrap()).expect("store")
    }

    #[test]
    fn put_then_get_roundtrips() {
        let fx = fixture("roundtrip");
        let s = store(&fx, 3, 2);
        let receipt = s.put(&fx.bundles[2]).expect("put");
        assert_eq!(receipt.written.len(), 3);

        let read = s.get(fx.bundles[2].region(), 3).expect("get");
        assert_bundle_eq(&read.bundle, &fx.bundles[2]);
        assert!(read.corrupt.is_empty());
        assert_eq!(read.healthy, 3);
    }

    #[test]
    fn one_lost_replica_still_reads() {
        let fx = fixture("loss");
        let s = store(&fx, 3, 2);
        s.put(&fx.bundles[2]).expect("put");

        let path = s
            .replica_dir(0)
            .join(fx.bundles[2].region().to_string())
            .join("3.wrp");
        fs::remove_file(path).expect("delete replica");

        let read = s.get(fx.bundles[2].region(), 3).expect("get");
        assert_eq!(read.healthy, 2);
        assert_bundle_eq(&read.bundle, &fx.bundles[2]);
    }

    #[test]
    fn corrupt_replica_is_detected_and_skipped() {
        let fx = fixture("corrupt");
        let s = store(&fx, 3, 2);
        s.put(&fx.bundles[2]).expect("put");

        // 翻转副本 2 的最后一个字节（内容哈希处）
        let path = s
            .replica_dir(2)
            .join(fx.bundles[2].region().to_string())
            .join("3.wrp");
        let mut bytes = fs::read(&path).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&path, &bytes).expect("write");

        assert_eq!(s.read_one(2, fx.bundles[2].region(), 3), ReplicaState::Corrupt);
        let read = s.get(fx.bundles[2].region(), 3).expect("get");
        assert_eq!(read.corrupt, vec![2], "坏副本必须被报告，而不是静默当成好的");
        assert_eq!(read.healthy, 2);
    }

    #[test]
    fn losing_quorum_refuses_to_serve() {
        let fx = fixture("quorum");
        let s = store(&fx, 3, 2);
        s.put(&fx.bundles[2]).expect("put");

        for index in [0usize, 1] {
            let path = s
                .replica_dir(index)
                .join(fx.bundles[2].region().to_string())
                .join("3.wrp");
            fs::remove_file(path).expect("delete");
        }
        match s.get(fx.bundles[2].region(), 3) {
            Err(DaError::Unavailable { healthy: 1, required: 2 }) => {}
            other => panic!("应当拒绝服务，实际 {:?}", other.map(|r| r.healthy)),
        }
    }

    #[test]
    fn bundle_with_a_mismatched_event_root_is_not_stored() {
        let fx = fixture("mismatch");
        let s = store(&fx, 3, 2);
        let mut bad = fx.bundles[2].clone();
        bad.checkpoint.event_root = [0x99; 32];
        assert!(matches!(s.put(&bad), Err(DaError::Invalid(_))));
        assert_eq!(s.latest(bad.region()), None, "被拒的数据不该留下痕迹");
    }

    #[test]
    fn tampered_bytes_do_not_decode() {
        let fx = fixture("tamper");
        let mut bytes = fx.bundles[2].encode();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        assert!(Bundle::decode(&bytes).is_none(), "内容哈希必须拒绝改写");
    }

    #[test]
    fn truncated_file_does_not_decode() {
        let fx = fixture("truncate");
        let bytes = fx.bundles[2].encode();
        assert!(Bundle::decode(&bytes[..bytes.len() - 1]).is_none());
        assert!(Bundle::decode(&bytes[..16]).is_none());
    }

    #[test]
    fn rebuild_reproduces_the_checkpointed_state() {
        let fx = fixture("rebuild");
        let s = store(&fx, 3, 2);
        for b in &fx.bundles {
            s.put(b).expect("put");
        }
        let (bundle, state) = s.rebuild(fx.bundles[2].region(), &fx.kernel).expect("rebuild");
        assert_eq!(bundle.checkpoint.height, 3);
        assert_eq!(state.root(), bundle.checkpoint.state_root);
    }

    #[test]
    fn latest_tracks_the_highest_height() {
        let fx = fixture("latest");
        let s = store(&fx, 2, 1);
        assert_eq!(s.latest(fx.bundles[0].region()), None);
        s.put(&fx.bundles[0]).expect("put 1");
        s.put(&fx.bundles[2]).expect("put 3");
        assert_eq!(s.latest(fx.bundles[0].region()), Some(3));
    }

    #[test]
    fn bad_config_is_rejected() {
        let fx = fixture("config");
        assert!(DaConfig::new(0, 1).is_err());
        assert!(DaConfig::new(2, 0).is_err());
        assert!(DaConfig::new(2, 3).is_err());
        assert!(DaConfig::new(2, 2).is_ok());
        let _ = &fx;
    }

    #[test]
    fn directory_root_matches_the_directory_module() {
        let fx = fixture("dir");
        let s = store(&fx, 2, 1);
        s.put(&fx.bundles[2]).expect("put");
        let region = fx.bundles[2].region();
        let root = s.directory_root(3, &[region]).expect("root");
        assert_ne!(root, [0u8; 32]);
        let expected = wrp_spec::directory::RegionDirectory::new(&[(
            region,
            fx.bundles[2].checkpoint.hash(),
        )])
        .unwrap()
        .root();
        assert_eq!(root, expected);
    }

    #[test]
    fn genesis_is_recoverable_from_a_surviving_replica() {
        let fx = fixture("genesis");
        let s = store(&fx, 2, 1);
        s.put(&fx.bundles[2]).expect("put");
        fs::remove_file(
            s.replica_dir(0)
                .join(fx.bundles[2].region().to_string())
                .join("3.wrp"),
        )
        .expect("delete");
        assert_eq!(
            s.genesis_of(fx.bundles[2].region()),
            Some(fx.bundles[2].checkpoint.genesis_id)
        );
    }
}
