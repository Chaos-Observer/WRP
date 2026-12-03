//! wrp-p2p — 最小 libp2p 传输：只广播检查点与挑战。
//!
//! ## 范围（刻意很小）
//!
//! - 传输：TCP + Noise（加密与对端认证）+ Yamux
//! - 传播：Gossipsub，两条 topic —— 区域检查点、世界挑战
//! - 不做：DHT、relay、NAT 打洞、peer discovery、连接管理策略、限流
//!
//! 这些不是「忘了」，是**故意留在外面**：先证明「检查点与证据能跨进程到达对端」，
//! 再谈发现与穿透。把 NAT 和 DHT 一起塞进来，出问题时无法判断是传播错了还是路由错了。
//!
//! ## 入站校验
//!
//! 网络输入一律不可信，收到后先做三件事，任一不符即丢弃并报告原因：
//!
//! 1. 线上信封解码（magic/version/kind/长度）
//! 2. 创世必须与本地一致（防止跨世界注入）
//! 3. 检查点的区域必须与 topic 声明的区域一致
//!
//! ## 诚实边界
//!
//! - 单机环回已验证；**跨 NAT / 跨公网未验证**，也没做地址发现。
//! - Gossipsub 的 peer score 用默认值；恶意节点刷消息的防护未做（T-32）。
//! - 消息只做传输，不做持久化；对端离线就收不到。

pub mod wire;

use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    gossipsub, identity::Keypair, noise, swarm::NetworkBehaviour, swarm::SwarmEvent, tcp, yamux,
    PeerId, Swarm, SwarmBuilder,
};

pub use libp2p::Multiaddr;
use wrp_spec::{GenesisId, RegionId};

pub use wire::{Message, WireError};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub genesis_id: GenesisId,
    pub region_id: RegionId,
    /// Gossipsub 心跳。测试里调到 100ms，生产默认 1s。
    pub heartbeat: Duration,
}

impl Config {
    pub fn new(genesis_id: GenesisId, region_id: RegionId) -> Self {
        Self { genesis_id, region_id, heartbeat: Duration::from_secs(1) }
    }

    pub fn with_heartbeat(mut self, heartbeat: Duration) -> Self {
        self.heartbeat = heartbeat;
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
    region_topic: gossipsub::IdentTopic,
    challenge_topic: gossipsub::IdentTopic,
}

impl Node {
    pub fn new(key: Keypair, config: Config) -> Result<Self, P2pError> {
        // topic 名由 spec 统一给出：传输层与决策层（wrp-net）必须看到同一个名字，
        // 否则两边各自演化，最后「订阅的」和「发布的」不是同一件东西。
        let region_topic = gossipsub::IdentTopic::new(wrp_spec::topic::region_checkpoint(
            &config.genesis_id,
            config.region_id,
        ));
        let challenge_topic =
            gossipsub::IdentTopic::new(wrp_spec::topic::challenge(&config.genesis_id));

        let gs_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(config.heartbeat)
            .validation_mode(gossipsub::ValidationMode::Strict)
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

        Ok(Self { swarm, config, region_topic, challenge_topic })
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

    pub fn genesis_id(&self) -> GenesisId {
        self.config.genesis_id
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

    pub fn subscribe(&mut self) -> Result<(), P2pError> {
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&self.region_topic)
            .map_err(|e| P2pError::Publish(e.to_string()))?;
        self.swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&self.challenge_topic)
            .map_err(|e| P2pError::Publish(e.to_string()))?;
        Ok(())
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
        let (topic, bytes) = match message {
            Message::Checkpoint(cp) => (&self.region_topic, wire::encode_checkpoint(cp)),
            Message::Challenge(ch) => (&self.challenge_topic, wire::encode_challenge(ch)),
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), bytes)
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
                })) => match wire::decode(&message.data) {
                    Err(e) => return Some(NodeEvent::Rejected(e.to_string())),
                    Ok(msg) => match self.validate(&msg) {
                        Ok(()) => return Some(NodeEvent::Message(Box::new(msg))),
                        Err(e) => return Some(NodeEvent::Rejected(e.to_string())),
                    },
                },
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
                if cp.region_id != self.config.region_id {
                    return Err(P2pError::Rejected(format!(
                        "checkpoint for region {}, expected {}",
                        cp.region_id, self.config.region_id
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
}
