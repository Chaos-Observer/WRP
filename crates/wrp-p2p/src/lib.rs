//! wrp-p2p — 最小 libp2p 传输：只广播检查点与挑战。
//!
//! ## 范围（刻意很小）
//!
//! - 传输：TCP + Noise（加密与对端认证）+ Yamux
//! - 传播：Gossipsub，两条 topic —— 区域检查点、世界挑战
//! - 接收侧：解码前两级配额（对端 / 全局），超限丢弃并上报
//! - 不做：DHT、relay、NAT 打洞、peer discovery、连接管理策略、持久黑名单
//!
//! 这些不是「忘了」，是**故意留在外面**：先证明「检查点与证据能跨进程到达对端」，
//! 再谈发现与穿透。把 NAT 和 DHT 一起塞进来，出问题时无法判断是传播错了还是路由错了。
//!
//! ## 入站校验
//!
//! 网络输入一律不可信，收到后按顺序做四件事，任一不符即丢弃并报告原因：
//!
//! 1. 配额判定（**先于解码**，见下节）
//! 2. 线上信封解码（magic/version/kind/长度）
//! 3. 创世必须与本地一致（防止跨世界注入）
//! 4. 检查点的区域必须与 topic 声明的区域一致
//!
//! ## 入站配额（T-32）
//!
//! 解码之前先按对端与全局两级计数（见 [`limit`]）。刷屏的成本几乎全在解码与审计，
//! 先解码再判配额等于让攻击者免费消耗一次 CPU。超限丢弃并上报，连续超限才断连。
//!
//! ## 诚实边界
//!
//! - 单机环回已验证；**跨 NAT / 跨公网未验证**，也没做地址发现。
//! - 配额是**固定窗口**，窗口边界处最多放过 2 倍瞬时量；不是令牌桶。
//! - Gossipsub 的 peer score 仍用默认值（未配置 topic 权重）。
//!   本层配额是应用级硬上限，与 peer score 互补：score 影响转发，配额影响接收。
//! - 消息只做传输，不做持久化；对端离线就收不到。

pub mod limit;
pub mod wire;

use std::collections::BTreeSet;
use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    gossipsub, identity::Keypair, noise, swarm::NetworkBehaviour, swarm::SwarmEvent, tcp, yamux,
    PeerId, Swarm, SwarmBuilder,
};

pub use libp2p::Multiaddr;
use wrp_spec::{GenesisId, RegionId};

pub use limit::{DropReason, FloodGuard, RateLimits, Verdict};
pub use wire::{Message, WireError};

/// 订阅粒度。
///
/// **必须是全网一致的约定，不能各节点自己选**：发布方按自己的粒度选 topic，
/// 订阅方按自己的粒度选 topic，两边不一致就谁也收不到谁。
/// 所以它由创世 + 区域集合算出来（[`Config::with_plan`]），而不是随机配置。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Granularity {
    /// 一区域一 topic。区域少时用它。
    Region,
    /// 4×4 格合并成一个大区 topic。区域多、精确 topic 超预算时降级。
    Super,
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    /// 订阅粒度。默认精确到区域。
    pub granularity: Granularity,
    /// Gossipsub 心跳。测试里调到 100ms，生产默认 1s。
    pub heartbeat: Duration,
    /// 单条线上消息的上限。显式设置，不用库的隐式默认值。
    ///
    /// 挑战携带整段日志，尺寸随高度线性增长，**这里是硬天花板**：
    /// 超过它的挑战发不出去，也收不进来。真实部署换「切片 + DA 引用」后才谈得上大历史。
    pub max_transmit_size: usize,
    /// 入站配额。
    pub limits: RateLimits,
}

impl Config {
    pub fn new(genesis_id: GenesisId, region_id: RegionId) -> Self {
        Self {
            genesis_id,
            region_id,
            heartbeat: Duration::from_secs(1),
            granularity: Granularity::Region,
            max_transmit_size: 1024 * 1024,
            limits: RateLimits::default(),
        }
    }

    pub fn with_granularity(mut self, granularity: Granularity) -> Self {
        self.granularity = granularity;
        self
    }

    /// 按决策层的 topic 预算选择粒度。
    ///
    /// 这是 `wrp-net::plan_topics` 与传输层之间**唯一**的接缝：
    /// 传输层不重复实现预算逻辑，只接受它的结论。
    pub fn with_plan(mut self, regions: &BTreeSet<RegionId>, budget: usize) -> Self {
        let plan = wrp_net::plan_topics(&self.genesis_id, regions, budget);
        self.granularity = match plan.level {
            wrp_net::TopicLevel::Region => Granularity::Region,
            wrp_net::TopicLevel::SuperRegion => Granularity::Super,
        };
        self
    }

    pub fn with_heartbeat(mut self, heartbeat: Duration) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    pub fn with_limits(mut self, limits: RateLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_max_transmit_size(mut self, bytes: usize) -> Self {
        self.max_transmit_size = bytes;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pError {
    Build(String),
    Listen(String),
    Dial(String),
    Publish(String),
    /// 入站消息被拒，附原因。
    Rejected(String),
    Timeout(&'static str),
}

impl std::fmt::Display for P2pError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Build(e) => write!(f, "build swarm: {}", e),
            Self::Listen(e) => write!(f, "listen: {}", e),
            Self::Dial(e) => write!(f, "dial: {}", e),
            Self::Publish(e) => write!(f, "publish: {}", e),
            Self::Rejected(e) => write!(f, "message rejected: {}", e),
            Self::Timeout(what) => write!(f, "timeout waiting for {}", what),
        }
    }
}

#[derive(Debug)]
pub enum NodeEvent {
    Listening(Multiaddr),
    PeerConnected(PeerId),
    /// 入站消息通过了全部校验。装箱：挑战带日志，不该让每个事件都背这个尺寸。
    Message(Box<Message>),
    /// 入站消息被拒。**不中断连接**——一条坏消息不该打断整个节点。
    Rejected(String),
    /// 入站消息超配额，已丢弃。
    ///
    /// 这是**安全信号**，不是噪声：调用方据此可以记日志、告警或把对端加入黑名单。
    /// 它和 `Rejected` 分开，因为原因不同——`Rejected` 是内容不对，`Flood` 是速率不对。
    Flood {
        peer: PeerId,
        reason: DropReason,
        /// 本条之后是否已断连。
        disconnected: bool,
    },
}

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "BehaviourEvent")]
struct Behaviour {
    gossipsub: gossipsub::Behaviour,
}

#[derive(Debug)]
enum BehaviourEvent {
    Gossipsub(gossipsub::Event),
}

impl From<gossipsub::Event> for BehaviourEvent {
    fn from(e: gossipsub::Event) -> Self {
        Self::Gossipsub(e)
    }
}

pub struct Node {
    swarm: Swarm<Behaviour>,
    config: Config,
    /// 已订阅的区域。入站校验按**订阅集合**判断，而不是只认 `config.region_id`：
    /// 一个节点托管多个区域是常态，只认一个区域会让其余区域的检查点全被拒。
    regions: BTreeSet<RegionId>,
    /// 粗粒度模式下已订阅的大区。大区 topic 覆盖它下面所有区域，
    /// 所以校验必须按大区判断，否则同一个 topic 上的邻居会被当成外人。
    supers: BTreeSet<(i32, i32)>,
    challenge_topic: gossipsub::IdentTopic,
    guard: FloodGuard,
    /// 打点句柄。`None` 表示没接观测——**不是错误**，是「这个节点不打算被观测」。
    ///
    /// 句柄在挂载时取一次并缓存：`Metrics::counter` 要拿锁，
    /// 放在每秒上万次的入站路径上会成为新的瓶颈。
    metrics: Option<NodeMetrics>,
}

/// 节点侧打点句柄。
struct NodeMetrics {
    accepted: wrp_obs::Counter,
    rejected: wrp_obs::Counter,
    flood_dropped: wrp_obs::Counter,
    flood_disconnected: wrp_obs::Counter,
}

impl Node {
    pub fn new(key: Keypair, config: Config) -> Result<Self, P2pError> {
        // topic 名由 spec 统一给出：传输层与决策层（wrp-net）必须看到同一个名字，
        // 否则两边各自演化，最后「订阅的」和「发布的」不是同一件东西。
        let challenge_topic =
            gossipsub::IdentTopic::new(wrp_spec::topic::challenge(&config.genesis_id));

        let gs_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(config.heartbeat)
            .validation_mode(gossipsub::ValidationMode::Strict)
            .max_transmit_size(config.max_transmit_size)
            .build()
            .map_err(|e| P2pError::Build(e.to_string()))?;

        let swarm = SwarmBuilder::with_existing_identity(key.clone())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| P2pError::Build(e.to_string()))?
            .with_behaviour(|key| {
                let gossipsub = gossipsub::Behaviour::new(
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gs_config,
                )?;
                Ok(Behaviour { gossipsub })
            })
            .map_err(|e| P2pError::Build(e.to_string()))?
            .build();

        Ok(Self {
            swarm,
            config,
            regions: BTreeSet::new(),
            supers: BTreeSet::new(),
            challenge_topic,
            guard: FloodGuard::new(config.limits),
            metrics: None,
        })
    }

    /// 用确定性种子生成节点身份。同一 seed 在网络里 PeerId 稳定。
    pub fn from_seed(seed: [u8; 32], config: Config) -> Result<Self, P2pError> {
        let key = Keypair::ed25519_from_bytes(seed)
            .map_err(|e| P2pError::Build(format!("identity: {}", e)))?;
        Self::new(key, config)
    }

    pub fn peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// 挂载指标注册表。必须在开始收发之前调用，否则早期事件不会被计数。
    ///
    /// 显式注入而不是全局单例：同一进程里可能有两个节点（双节点测试就是），
    /// 全局计数器会把它们的数加在一起，读到的运维数字是假的。
    pub fn attach_metrics(&mut self, metrics: &std::sync::Arc<wrp_obs::Metrics>) {
        self.metrics = Some(NodeMetrics {
            accepted: metrics.counter("p2p.messages.accepted"),
            rejected: metrics.counter("p2p.messages.rejected"),
            flood_dropped: metrics.counter("p2p.flood.dropped"),
            flood_disconnected: metrics.counter("p2p.flood.disconnected"),
        });
    }

    pub fn genesis_id(&self) -> GenesisId {
        self.config.genesis_id
    }

    /// 累计因超配额丢弃的入站条数。观测用，不参与判定。
    pub fn dropped_total(&self) -> u64 {
        self.guard.dropped_total()
    }

    /// 开始监听，返回实际地址（用 `/tcp/0` 时由系统分配端口）。
    pub async fn listen(&mut self, addr: Multiaddr) -> Result<Multiaddr, P2pError> {
        self.swarm
            .listen_on(addr)
            .map_err(|e| P2pError::Listen(e.to_string()))?;
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => return Ok(address),
                SwarmEvent::ListenerError { error, .. } => {
                    return Err(P2pError::Listen(error.to_string()))
                }
                _ => continue,
            }
        }
    }

    /// 订阅 `config.region_id` 与世界挑战 topic。
    pub fn subscribe(&mut self) -> Result<(), P2pError> {
        let region = self.config.region_id;
        self.subscribe_region(region)?;
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&self.challenge_topic)
            .map_err(|e| P2pError::Publish(e.to_string()))?;
        Ok(())
    }

    /// 该区域实际使用的 topic 名。粒度在这里落地，发布与订阅共用它。
    fn topic_name(&self, region: RegionId) -> String {
        match (self.config.granularity, region.is_child()) {
            // 子区域没有空间坐标，只能精确订阅：粗粒度覆盖不到它。
            (Granularity::Super, false) => {
                match wrp_spec::topic::super_cell_of(region) {
                    Some(cell) => {
                        wrp_spec::topic::super_region_checkpoint(&self.config.genesis_id, cell)
                    }
                    None => wrp_spec::topic::region_checkpoint(&self.config.genesis_id, region),
                }
            }
            _ => wrp_spec::topic::region_checkpoint(&self.config.genesis_id, region),
        }
    }

    /// 追加订阅一个区域。托管多区域的节点用它，而不是为每个区域起一个进程。
    ///
    /// 重复订阅是幂等的：gossipsub 自己会去重，这里也只在集合里记一次。
    pub fn subscribe_region(&mut self, region: RegionId) -> Result<(), P2pError> {
        let topic = gossipsub::IdentTopic::new(self.topic_name(region));
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic)
            .map_err(|e| P2pError::Publish(e.to_string()))?;
        self.regions.insert(region);
        if self.config.granularity == Granularity::Super {
            if let Some(cell) = wrp_spec::topic::super_cell_of(region) {
                self.supers.insert(cell);
            }
        }
        Ok(())
    }

    /// 入站检查点是否落在本节点的订阅范围内。
    fn accepts(&self, region: RegionId) -> bool {
        if self.regions.contains(&region) {
            return true;
        }
        // 粗粒度：同一个大区下的邻居也属于订阅范围——这正是降级的代价与收益。
        match (self.config.granularity, wrp_spec::topic::super_cell_of(region)) {
            (Granularity::Super, Some(cell)) => self.supers.contains(&cell),
            _ => false,
        }
    }

    /// 已订阅的区域（入站校验的依据）。
    pub fn subscribed_regions(&self) -> Vec<RegionId> {
        self.regions.iter().copied().collect()
    }

    pub async fn dial(&mut self, addr: Multiaddr) -> Result<(), P2pError> {
        // 拨自己会静默失败（libp2p 直接丢弃），对调用方表现为「连不上」。
        // 这种错误必须当场说清楚，否则会去查网络配置。
        let self_id = self.peer_id();
        if addr
            .iter()
            .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(id) if id == self_id))
        {
            return Err(P2pError::Dial("refusing to dial self".into()));
        }
        self.swarm
            .dial(addr)
            .map_err(|e| P2pError::Dial(e.to_string()))
    }

    pub fn publish(&mut self, message: &Message) -> Result<(), P2pError> {
        // topic 由**消息自己**决定，不由节点配置决定：
        // 一个节点可能同时服务多个区域，用固定 topic 会把别的区域的检查点发错地方。
        let (topic, bytes) = match message {
            Message::Checkpoint(cp) => (
                gossipsub::IdentTopic::new(self.topic_name(cp.region_id)),
                wire::encode_checkpoint(cp),
            ),
            Message::Challenge(ch) => (self.challenge_topic.clone(), wire::encode_challenge(ch)),
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, bytes)
            .map(|_| ())
            .map_err(|e| P2pError::Publish(e.to_string()))
    }

    /// 取下一条通过校验的事件。入站坏消息以 [`NodeEvent::Rejected`] 出现。
    pub async fn next_event(&mut self) -> Option<NodeEvent> {
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => {
                    return Some(NodeEvent::Listening(address))
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    return Some(NodeEvent::PeerConnected(peer_id))
                }
                SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                    message,
                    ..
                })) => {
                    // 配额判定必须在解码**之前**：解码与审计是攻击者想让我们付的成本。
                    let Some(peer) = message.source else {
                        if let Some(m) = &self.metrics {
                            m.rejected.inc();
                        }
                        return Some(NodeEvent::Rejected("unsigned message".into()));
                    };
                    match self.guard.record(peer, message.data.len(), std::time::Instant::now()) {
                        Verdict::Allow => {}
                        Verdict::Drop(reason) => {
                            if let Some(m) = &self.metrics {
                                m.flood_dropped.inc();
                            }
                            return Some(NodeEvent::Flood { peer, reason, disconnected: false });
                        }
                        Verdict::DropAndDisconnect(reason) => {
                            // 断连失败不算错误：对端可能已经自行断开。
                            let disconnected = self.swarm.disconnect_peer_id(peer).is_ok();
                            if let Some(m) = &self.metrics {
                                m.flood_dropped.inc();
                                if disconnected {
                                    m.flood_disconnected.inc();
                                }
                            }
                            return Some(NodeEvent::Flood { peer, reason, disconnected });
                        }
                    }
                    match wire::decode(&message.data) {
                        Err(e) => {
                            if let Some(m) = &self.metrics {
                                m.rejected.inc();
                            }
                            return Some(NodeEvent::Rejected(e.to_string()));
                        }
                        Ok(msg) => match self.validate(&msg) {
                            Ok(()) => {
                                if let Some(m) = &self.metrics {
                                    m.accepted.inc();
                                }
                                return Some(NodeEvent::Message(Box::new(msg)));
                            }
                            Err(e) => {
                                if let Some(m) = &self.metrics {
                                    m.rejected.inc();
                                }
                                return Some(NodeEvent::Rejected(e.to_string()));
                            }
                        },
                    }
                }
                _ => continue,
            }
        }
    }

    /// 入站校验：世界与区域必须与本地一致。
    ///
    /// 没有这一层，任何一个连上来的节点都能往 topic 里灌别的世界（或别的区域）的检查点，
    /// 接收方会把它当成自己的历史。topic 名字含创世标签只是**约定**，不是强制。
    fn validate(&self, message: &Message) -> Result<(), P2pError> {
        match message {
            Message::Checkpoint(cp) => {
                if cp.genesis_id != self.config.genesis_id {
                    return Err(P2pError::Rejected("checkpoint from another world".into()));
                }
                if !self.accepts(cp.region_id) {
                    return Err(P2pError::Rejected(format!(
                        "checkpoint for unsubscribed region {}",
                        cp.region_id
                    )));
                }
                Ok(())
            }
            Message::Challenge(ch) => {
                if ch.checkpoint.genesis_id != self.config.genesis_id {
                    return Err(P2pError::Rejected("challenge from another world".into()));
                }
                Ok(())
            }
        }
    }

    /// 等待第一条通过校验的消息，超时返回 `None`。
    pub async fn wait_message(&mut self, timeout: Duration) -> Option<Message> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match tokio::time::timeout(remaining, self.next_event()).await {
                Err(_) => return None,
                Ok(None) => return None,
                Ok(Some(NodeEvent::Message(m))) => return Some(*m),
                Ok(Some(_)) => continue,
            }
        }
    }

    /// 空转一段时间，保持 swarm 被轮询（握手与 gossip 心跳都要靠轮询推进），
    /// 返回这段时间里的**全部**事件。
    ///
    /// 为什么要有事件级接口：`Rejected` 是安全信号，被 `drive_for` 过滤掉就看不见了。
    /// 「坏消息被丢弃」和「坏消息没来过」在日志上必须能区分。
    pub async fn drive_events_for(&mut self, duration: Duration) -> Vec<NodeEvent> {
        let deadline = tokio::time::Instant::now() + duration;
        let mut out = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return out;
            }
            match tokio::time::timeout(remaining, self.next_event()).await {
                Err(_) => return out,
                Ok(None) => return out,
                Ok(Some(event)) => out.push(event),
            }
        }
    }

    /// 同上，只保留通过校验的消息。
    pub async fn drive_for(&mut self, duration: Duration) -> Vec<Message> {
        self.drive_events_for(duration)
            .await
            .into_iter()
            .filter_map(|event| match event {
                NodeEvent::Message(m) => Some(*m),
                _ => None,
            })
            .collect()
    }
}

/// 本机环回监听地址。
pub fn loopback(port: u16) -> Multiaddr {
    format!("/ip4/127.0.0.1/tcp/{}", port)
        .parse()
        .expect("valid multiaddr")
}

/// 解析命令行传入的 multiaddr。
pub fn parse_addr(text: &str) -> Result<Multiaddr, P2pError> {
    text.trim()
        .parse()
        .map_err(|e: libp2p::multiaddr::Error| P2pError::Dial(e.to_string()))
}

/// 给监听地址补上 PeerId，得到可直接拨号的完整地址。
pub fn with_peer(mut addr: Multiaddr, peer: PeerId) -> Multiaddr {
    addr.push(libp2p::multiaddr::Protocol::P2p(peer));
    addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use wrp_log::EventLog;
    use wrp_spec::{Checkpoint, CheckpointProof};

    const FAST: Duration = Duration::from_millis(100);

    fn config(genesis: GenesisId, region: RegionId) -> Config {
        Config::new(genesis, region).with_heartbeat(FAST)
    }

    fn checkpoint(log: &EventLog, state_root: [u8; 32]) -> Checkpoint {
        let height = log.last_tick().unwrap_or(0);
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root,
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    /// 同时驱动两个节点：握手和 gossip 心跳都靠轮询推进，
    /// 单独驱动一个会让另一个停在半路。
    async fn pump(a: &mut Node, b: &mut Node, d: Duration) -> Vec<Message> {
        tokio::join!(a.drive_for(d), b.drive_for(d)).1
    }

    async fn pair() -> (Node, Node, EventLog) {
        let (log, state, _) = EventLog::demo_scenario();
        let cfg = config(log.genesis_id, log.region_id);

        let mut a = Node::from_seed([0x11; 32], cfg).expect("node a");
        let mut b = Node::from_seed([0x22; 32], cfg).expect("node b");
        a.subscribe().expect("subscribe a");
        b.subscribe().expect("subscribe b");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");

        // 握手 + 订阅传播 + mesh 形成
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;
        let _ = state;
        (a, b, log)
    }

    #[tokio::test]
    async fn checkpoint_reaches_a_peer_over_real_tcp() {
        let (mut a, mut b, log) = pair().await;
        let cp = checkpoint(&log, [0x33; 32]);
        let want = Message::Checkpoint(cp.clone());

        // mesh 可能还没 graft 完，publish 会报 InsufficientPeers；重试并保持轮询
        let mut received = Vec::new();
        let mut published = false;
        for _ in 0..40 {
            if a.publish(&want).is_ok() {
                published = true;
                break;
            }
            received.extend(pump(&mut a, &mut b, FAST).await);
        }
        assert!(published, "始终没有可用对端，mesh 没形成");

        for _ in 0..60 {
            received.extend(pump(&mut a, &mut b, FAST).await);
            if received.contains(&want) {
                break;
            }
        }
        assert!(
            received.contains(&want),
            "检查点必须经真实 TCP + gossipsub 到达对端，实际收到 {:?}",
            received
        );
    }

    #[tokio::test]
    async fn a_checkpoint_from_another_world_is_rejected() {
        let (mut a, mut b, log) = pair().await;

        // 同一个 topic 上灌一个「别的世界」的检查点
        let mut foreign = checkpoint(&log, [0x44; 32]);
        foreign.genesis_id = [0x99; 32];
        let want = Message::Checkpoint(foreign);

        let mut rejected = 0usize;
        let mut delivered = false;
        for _ in 0..40 {
            let _ = a.publish(&want);
            let events = tokio::join!(a.drive_events_for(FAST), b.drive_events_for(FAST)).1;
            for event in events {
                match event {
                    NodeEvent::Message(m) if *m == want => delivered = true,
                    NodeEvent::Rejected(_) => rejected += 1,
                    _ => {}
                }
            }
            if delivered || rejected > 0 {
                break;
            }
        }

        assert!(
            !delivered,
            "跨世界的检查点绝不能被当成有效消息交付"
        );
        assert!(rejected > 0, "跨世界注入必须被显式拒绝并报告原因");
    }

    #[tokio::test]
    async fn challenge_reaches_a_peer() {
        let (mut a, mut b, log) = pair().await;
        let cp = checkpoint(&log, [0x55; 32]);
        let challenge = wrp_verify::Challenge::new(&cp, &log);
        let want = Message::Challenge(challenge);

        let mut received = Vec::new();
        for _ in 0..40 {
            let _ = a.publish(&want);
            received.extend(pump(&mut a, &mut b, FAST).await);
            if received.contains(&want) {
                break;
            }
        }
        assert!(
            received.contains(&want),
            "欺诈证据必须能跨节点传播，实际收到 {:?}",
            received
        );
    }

    // ------------------------------------------------------------ 配额（T-32）

    /// 造一堆**内容互不相同**的检查点。gossipsub 按内容哈希去重，
    /// 用同一个对象刷屏会在传播层就被合并，测不到本层配额。
    fn distinct_checkpoints(log: &EventLog, count: u64) -> Vec<Message> {
        let last = log.last_tick().unwrap_or(0);
        (0..count)
            .map(|k| {
                Message::Checkpoint(Checkpoint {
                    version: Checkpoint::VERSION,
                    height: 1_000 + k,
                    genesis_id: log.genesis_id,
                    region_id: log.region_id,
                    state_root: [0x5a; 32],
                    event_root: log.event_root_until(last),
                    region_directory_root: [0u8; 32],
                    prev_checkpoint: [0u8; 32],
                    proof: CheckpointProof::Unsigned,
                })
            })
            .collect()
    }

    async fn limited_pair(limits: RateLimits) -> (Node, Node, EventLog) {
        let (log, _, _) = EventLog::demo_scenario();
        let cfg = config(log.genesis_id, log.region_id).with_limits(limits);
        let mut victim = Node::from_seed([0x51; 32], cfg).expect("victim");
        let mut attacker = Node::from_seed([0x52; 32], cfg).expect("attacker");
        victim.subscribe().expect("subscribe");
        attacker.subscribe().expect("subscribe");
        let addr = victim.listen(loopback(0)).await.expect("listen");
        attacker
            .dial(with_peer(addr, victim.peer_id()))
            .await
            .expect("dial");
        let _ = pump(&mut attacker, &mut victim, Duration::from_millis(400)).await;
        (victim, attacker, log)
    }

    struct Tally {
        delivered: usize,
        flooded: usize,
        disconnected: bool,
    }

    fn tally(events: Vec<NodeEvent>) -> Tally {
        let mut t = Tally { delivered: 0, flooded: 0, disconnected: false };
        for e in events {
            match e {
                NodeEvent::Message(_) => t.delivered += 1,
                NodeEvent::Flood { disconnected, .. } => {
                    t.flooded += 1;
                    t.disconnected |= disconnected;
                }
                _ => {}
            }
        }
        t
    }

    #[tokio::test]
    async fn a_flood_is_capped_hard_within_one_window() {
        // 窗口设得远大于测试时长，保证 40 条全落在同一个窗口里，
        // 这样「上限」才是可以被断言的确切数字，而不是一个随时序漂移的估计。
        let limits = RateLimits {
            window: Duration::from_secs(30),
            max_messages_per_peer: 4,
            max_bytes_per_peer: 1 << 20,
            max_messages_total: 10_000,
            max_bytes_total: 64 << 20,
            strikes_before_disconnect: 1_000,
        };
        let (mut victim, mut attacker, log) = limited_pair(limits).await;
        let flood = distinct_checkpoints(&log, 40);

        let mut t = Tally { delivered: 0, flooded: 0, disconnected: false };
        for chunk in flood.chunks(5) {
            for m in chunk {
                let _ = attacker.publish(m);
            }
            let (_, events) = tokio::join!(
                attacker.drive_events_for(Duration::from_millis(80)),
                victim.drive_events_for(Duration::from_millis(80))
            );
            let part = tally(events);
            t.delivered += part.delivered;
            t.flooded += part.flooded;
            t.disconnected |= part.disconnected;
        }
        let _ = pump(&mut attacker, &mut victim, Duration::from_millis(300)).await;

        assert!(t.delivered >= 1, "配额不该把合法流量也封死");
        assert!(
            t.delivered <= 4,
            "单窗口内放行数必须不超过配额 4，实际 {}",
            t.delivered
        );
        assert!(
            t.flooded >= 30,
            "超配额的部分必须被显式上报，实际只有 {} 条",
            t.flooded
        );
        assert_eq!(victim.dropped_total() as usize, t.flooded, "丢弃计数必须与事件数一致");
    }

    #[tokio::test]
    async fn traffic_resumes_after_the_window_rolls() {
        // 这里要证明的是「配额是速率限制，不是永久封禁」。
        let limits = RateLimits {
            window: Duration::from_millis(200),
            max_messages_per_peer: 2,
            max_bytes_per_peer: 1 << 20,
            max_messages_total: 10_000,
            max_bytes_total: 64 << 20,
            strikes_before_disconnect: 1_000,
        };
        let (mut victim, mut attacker, log) = limited_pair(limits).await;
        let flood = distinct_checkpoints(&log, 20);

        for m in &flood {
            let _ = attacker.publish(m);
        }
        let burst = tally(
            tokio::join!(
                attacker.drive_events_for(Duration::from_millis(250)),
                victim.drive_events_for(Duration::from_millis(250))
            )
            .1,
        );
        assert!(burst.flooded > 0, "这一轮必须触发配额，否则测试没有意义");

        // 等窗口滚过，再发一条：必须能收到。
        let _ = pump(&mut attacker, &mut victim, Duration::from_millis(300)).await;
        let tail = flood.last().expect("non-empty").clone();
        let mut received = false;
        for _ in 0..20 {
            let _ = attacker.publish(&tail);
            let events = pump(&mut attacker, &mut victim, FAST).await;
            if events.contains(&tail) {
                received = true;
                break;
            }
        }
        assert!(received, "新窗口必须恢复放行，否则配额就变成永久封禁");
    }

    #[tokio::test]
    async fn a_persistent_flooder_is_disconnected() {
        let limits = RateLimits {
            window: Duration::from_millis(120),
            max_messages_per_peer: 2,
            max_bytes_per_peer: 1 << 20,
            max_messages_total: 10_000,
            max_bytes_total: 64 << 20,
            strikes_before_disconnect: 2,
        };
        let (mut victim, mut attacker, log) = limited_pair(limits).await;
        let flood = distinct_checkpoints(&log, 60);

        let mut disconnected = false;
        for chunk in flood.chunks(6) {
            for m in chunk {
                let _ = attacker.publish(m);
            }
            let events = tokio::join!(
                attacker.drive_events_for(Duration::from_millis(140)),
                victim.drive_events_for(Duration::from_millis(140))
            )
            .1;
            disconnected |= tally(events).disconnected;
            if disconnected {
                break;
            }
        }
        assert!(
            disconnected,
            "连续多个窗口超限的对端必须被断连，不能留着持续消耗"
        );
    }

    // ------------------------------------------------------------ 多区域

    fn checkpoint_in(log: &EventLog, region: RegionId, root: [u8; 32]) -> Checkpoint {
        let height = log.last_tick().unwrap_or(0);
        Checkpoint {
            version: Checkpoint::VERSION,
            height,
            genesis_id: log.genesis_id,
            region_id: region,
            state_root: root,
            event_root: log.event_root_until(height),
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    #[tokio::test]
    async fn one_node_serves_several_regions() {
        let (log, _, _) = EventLog::demo_scenario();
        let cfg = config(log.genesis_id, RegionId::from_raw(1));

        let mut a = Node::from_seed([0x71; 32], cfg).expect("a");
        let mut b = Node::from_seed([0x72; 32], cfg).expect("b");
        a.subscribe().expect("subscribe a");
        a.subscribe_region(RegionId::from_raw(2)).expect("a serves region 2");
        b.subscribe().expect("subscribe b");
        b.subscribe_region(RegionId::from_raw(2)).expect("b publishes to region 2");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;

        assert_eq!(
            a.subscribed_regions(),
            vec![RegionId::from_raw(1), RegionId::from_raw(2)],
            "订阅集合必须包含两个区域"
        );

        let want1 = Message::Checkpoint(checkpoint_in(&log, RegionId::from_raw(1), [0x01; 32]));
        let want2 = Message::Checkpoint(checkpoint_in(&log, RegionId::from_raw(2), [0x02; 32]));

        let mut got1 = false;
        let mut got2 = false;
        for _ in 0..40 {
            let _ = b.publish(&want1);
            let _ = b.publish(&want2);
            // 注意 `pump(publisher, receiver)` 返回的是**第二个**节点的消息。
            for m in pump(&mut b, &mut a, FAST).await {
                if m == want1 {
                    got1 = true;
                }
                if m == want2 {
                    got2 = true;
                }
            }
            if got1 && got2 {
                break;
            }
        }
        assert!(got1, "1 号区域的检查点必须到达");
        assert!(got2, "2 号区域的检查点也必须到达：单区域节点是部署硬限制");
    }

    #[tokio::test]
    async fn a_region_the_node_did_not_subscribe_stays_out() {
        let (log, _, _) = EventLog::demo_scenario();
        let cfg = config(log.genesis_id, RegionId::from_raw(1));

        let mut a = Node::from_seed([0x73; 32], cfg).expect("a");
        let mut b = Node::from_seed([0x74; 32], cfg).expect("b");
        a.subscribe().expect("subscribe a");
        b.subscribe().expect("subscribe b");
        b.subscribe_region(RegionId::from_raw(9)).expect("b also publishes region 9");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;

        let stray = Message::Checkpoint(checkpoint_in(&log, RegionId::from_raw(9), [0x09; 32]));
        let mut received = false;
        for _ in 0..20 {
            let _ = b.publish(&stray);
            for m in pump(&mut b, &mut a, FAST).await {
                if m == stray {
                    received = true;
                }
            }
        }
        assert!(!received, "没订阅的区域不能收到，否则多区域托管就失去隔离");
    }

    // ------------------------------------------------------------ 订阅预算

    #[tokio::test]
    async fn coarse_mode_reaches_neighbours_in_the_same_super_cell() {
        // 降级的意义：一个大区 topic 覆盖它下面所有区域。
        // 代价是邻居的流量也会进来——这正是「省 topic」换来的。
        let (log, _, _) = EventLog::demo_scenario();
        let regions: BTreeSet<RegionId> = (0..30)
            .flat_map(|cx| (0..30).filter_map(move |cy| RegionId::cell(cx, cy)))
            .collect();
        // 预算 100 < 900，必然降级
        let cfg = Config::new(log.genesis_id, RegionId::cell(1, 1).expect("cell"))
            .with_heartbeat(FAST)
            .with_plan(&regions, 100);
        assert_eq!(cfg.granularity, Granularity::Super);

        let mut a = Node::from_seed([0x81; 32], cfg).expect("a");
        let mut b = Node::from_seed([0x82; 32], cfg).expect("b");
        a.subscribe().expect("subscribe a");
        b.subscribe().expect("subscribe b");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;

        // 2 号区域与 1 号在同一个 4×4 大区里（0..3），大区 topic 相同
        let neighbour = Message::Checkpoint(checkpoint_in(&log, RegionId::cell(2, 2).expect("cell"), [0x21; 32]));
        let mut got = false;
        for _ in 0..40 {
            let _ = b.publish(&neighbour);
            for m in pump(&mut b, &mut a, FAST).await {
                if m == neighbour {
                    got = true;
                }
            }
            if got {
                break;
            }
        }
        assert!(got, "同一大区的邻居检查点必须能到达：这是降级换来的覆盖");
    }

    #[tokio::test]
    async fn coarse_mode_still_excludes_other_super_cells() {
        let (log, _, _) = EventLog::demo_scenario();
        let regions: BTreeSet<RegionId> = (0..30)
            .flat_map(|cx| (0..30).filter_map(move |cy| RegionId::cell(cx, cy)))
            .collect();
        let cfg = Config::new(log.genesis_id, RegionId::cell(1, 1).expect("cell"))
            .with_heartbeat(FAST)
            .with_plan(&regions, 100);

        let mut a = Node::from_seed([0x83; 32], cfg).expect("a");
        let mut b = Node::from_seed([0x84; 32], cfg).expect("b");
        a.subscribe().expect("subscribe a");
        // b 额外订阅一个远处的大区
        b.subscribe_region(RegionId::cell(20, 20).expect("cell")).expect("far");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;

        let far = Message::Checkpoint(checkpoint_in(&log, RegionId::cell(21, 21).expect("cell"), [0x22; 32]));
        let mut received = false;
        for _ in 0..20 {
            let _ = b.publish(&far);
            for m in pump(&mut b, &mut a, FAST).await {
                if m == far {
                    received = true;
                }
            }
        }
        assert!(!received, "不同大区不能互相收到，否则降级等于取消隔离");
    }

    #[tokio::test]
    async fn a_child_region_is_still_subscribed_exactly() {
        // 子区域没有空间坐标，粗粒度覆盖不到它，必须精确订阅。
        let (log, _, _) = EventLog::demo_scenario();
        let child = RegionId::child(3);
        assert!(wrp_spec::topic::super_cell_of(child).is_none(), "前提：子区域无大区");

        let cfg = Config::new(log.genesis_id, child)
            .with_heartbeat(FAST)
            .with_granularity(Granularity::Super);
        let mut a = Node::from_seed([0x85; 32], cfg).expect("a");
        let mut b = Node::from_seed([0x86; 32], cfg).expect("b");
        a.subscribe().expect("subscribe a");
        b.subscribe().expect("subscribe b");

        let addr = a.listen(loopback(0)).await.expect("listen");
        b.dial(with_peer(addr, a.peer_id())).await.expect("dial");
        let _ = pump(&mut a, &mut b, Duration::from_millis(400)).await;

        let want = Message::Checkpoint(checkpoint_in(&log, child, [0x23; 32]));
        let mut got = false;
        for _ in 0..40 {
            let _ = b.publish(&want);
            for m in pump(&mut b, &mut a, FAST).await {
                if m == want {
                    got = true;
                }
            }
            if got {
                break;
            }
        }
        assert!(got, "子区域在粗粒度模式下也必须能收到自己的检查点");
    }

    // ------------------------------------------------------------ 指标

    #[tokio::test]
    async fn flood_metrics_land_on_the_victims_registry_only() {
        // 同一进程里两个节点各有各的注册表——这是「不用全局单例」的实际理由。
        // 全局计数器会把两个节点的数加在一起，运维读到的是假数字。
        let (log, _, _) = EventLog::demo_scenario();
        // 收紧配额并拉长窗口：40 条必须落在同一个窗口里，才谈得上「被限住」。
        // 默认是 64 条/秒，40 条根本不会触发。
        let cfg = config(log.genesis_id, RegionId::from_raw(1)).with_limits(RateLimits {
            window: Duration::from_secs(5),
            max_messages_per_peer: 2,
            strikes_before_disconnect: 100,
            ..RateLimits::default()
        });
        let victim_metrics = std::sync::Arc::new(wrp_obs::Metrics::new());
        let attacker_metrics = std::sync::Arc::new(wrp_obs::Metrics::new());

        let mut victim = Node::from_seed([0x91; 32], cfg).expect("victim");
        let mut attacker = Node::from_seed([0x92; 32], cfg).expect("attacker");
        victim.attach_metrics(&victim_metrics);
        attacker.attach_metrics(&attacker_metrics);
        victim.subscribe().expect("subscribe victim");
        attacker.subscribe().expect("subscribe attacker");

        let addr = victim.listen(loopback(0)).await.expect("listen");
        attacker.dial(with_peer(addr, victim.peer_id())).await.expect("dial");
        let _ = pump(&mut attacker, &mut victim, Duration::from_millis(400)).await;

        for i in 0..40u8 {
            let cp = Message::Checkpoint(checkpoint_in(&log, RegionId::from_raw(1), [i; 32]));
            let _ = attacker.publish(&cp);
            let _ = pump(&mut attacker, &mut victim, FAST).await;
        }

        let victim_snap = victim_metrics.snapshot();
        assert!(
            victim_snap.require("p2p.flood.dropped").expect("registered") > 0,
            "配额丢弃必须真的被计数，否则「有指标」只是有钩子"
        );
        assert!(victim_snap.require("p2p.messages.accepted").expect("registered") > 0);

        let attacker_snap = attacker_metrics.snapshot();
        assert_eq!(
            attacker_snap.get("p2p.flood.dropped"),
            Some(0),
            "攻击者的账本里不该出现受害者的丢弃"
        );
    }
}
