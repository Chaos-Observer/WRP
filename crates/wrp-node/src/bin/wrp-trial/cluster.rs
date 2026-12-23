//! Ephemeral enrollment for one independent fixed-membership service group.
use crate::service::{self, identity, Service};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::{sleep, timeout},
};
use wrp_node::Result;

const DEADLINE: Duration = Duration::from_secs(18);
const MEMBER_COUNT: u8 = 3;

pub struct Cluster {
    service: Service,
    race: bool,
    folder: PathBuf,
    programs: PathBuf,
    bind: SocketAddr,
    world: [u8; 32],
    processes: BTreeMap<u8, Child>,
    endpoints: BTreeMap<u8, SocketAddr>,
    enrollment: Option<[u8; 32]>,
}

pub fn choose_interface(ip: Option<IpAddr>) -> Result<SocketAddr> {
    let choices = [
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    ];
    for candidate in choices {
        let bind = SocketAddr::new(candidate, 0);
        if ip.is_none_or(|value| value == candidate) && UdpSocket::bind(bind).is_ok() {
            return Ok(bind);
        }
    }
    Err("loopback_unavailable".into())
}

impl Cluster {
    pub fn prepare(folder: &Path, bind: SocketAddr, service: Service, race: bool) -> Result<Self> {
        if race && service != Service::Helios {
            return Err("unexpected_race_service".into());
        }
        if !bind.ip().is_loopback() || bind.port() != 0 {
            return Err("loopback_required".into());
        }
        let mut world = [0_u8; 32];
        getrandom::getrandom(&mut world).map_err(|_| "randomness_unavailable")?;
        let mut reservations = Vec::new();
        let mut members = Vec::new();
        let mut common = service.configure(folder, world)?;
        if race {
            identity(folder, "user-3")?;
            common["clients"]
                .as_array_mut()
                .ok_or("missing_clients")?
                .push(json!({"certificate":"user-3.cert.der","actor":vec![3;32]}));
        }
        for id in 1..=MEMBER_COUNT {
            let socket = UdpSocket::bind(bind)?;
            identity(folder, &format!("voter-{id}"))?;
            members.push(json!({
                "id":id, "certificate":format!("voter-{id}.cert.der"),
                "address":socket.local_addr()?, "server_name":"localhost"
            }));
            reservations.push(socket);
        }
        for id in 1..=MEMBER_COUNT {
            let mut config = json!({
                "member":id,"replica_bind":members[usize::from(id-1)]["address"],
                "client_bind":bind,"database":format!("member-{id}.sqlite"),
                "certificate":format!("voter-{id}.cert.der"),"private_key":format!("voter-{id}.key.der"),
                "members":members
            });
            config
                .as_object_mut()
                .ok_or("invalid_config")?
                .extend(common.as_object().ok_or("invalid_service")?.clone());
            fs::write(
                folder.join(format!("member-{id}.json")),
                serde_json::to_vec(&config)?,
            )?;
        }
        let programs = std::env::current_exe()?
            .parent()
            .ok_or("missing_binary_folder")?
            .to_owned();
        Ok(Self {
            service,
            race,
            folder: folder.to_owned(),
            programs,
            bind,
            world,
            processes: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            enrollment: None,
        })
    }

    fn program(&self, name: &str) -> Command {
        let path = self
            .programs
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        let mut command = Command::new(path);
        command
            .current_dir(&self.folder)
            .env("TOKIO_WORKER_THREADS", "2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    pub async fn start(&mut self, initialize: bool) -> Result<()> {
        if !self.processes.is_empty() {
            return Err("cluster_still_running".into());
        }
        self.endpoints.clear();
        for id in [2, 3, 1] {
            let mut command = self.program(&format!("wrp-{}-replica", self.service.program()));
            command.arg(format!("member-{id}.json"));
            if initialize && id == 1 {
                command.arg("--initialize");
            }
            let mut child = command.arg("--supervised").spawn()?;
            let stdout = child.stdout.take().ok_or("missing_startup_pipe")?;
            self.processes.insert(id, child);
            let mut reader = BufReader::new(stdout.take(8193));
            let mut line = String::new();
            timeout(DEADLINE, reader.read_line(&mut line)).await??;
            if line.len() > 8192 || !line.ends_with('\n') {
                return Err("incomplete_startup_reply".into());
            }
            let ready: Value = serde_json::from_str(&line)?;
            let address: SocketAddr = serde_json::from_value(ready["client_address"].clone())?;
            let policy: [u8; 32] = serde_json::from_value(ready["enrollment_policy"].clone())?;
            if ready["ready"] != true
                || ready["readiness"] != "listeners_bound"
                || ready["profile"] != self.service.profiles().0
                || ready["replica_profile"] != self.service.profiles().1
                || ready["member"] != id
                || self.enrollment.is_some_and(|expected| expected != policy)
                || address.ip() != self.bind.ip()
                || address.port() == 0
            {
                return Err("unexpected_replica".into());
            }
            self.enrollment = Some(policy);
            self.endpoints.insert(id, address);
            if !self.race {
                continue;
            }
            for actor in 1..=MEMBER_COUNT {
                let config = self.client_config(id, actor)?;
                fs::write(
                    self.folder.join(format!("client-{id}-{actor}.json")),
                    serde_json::to_vec(&config)?,
                )?;
            }
        }
        Ok(())
    }

    fn target(&self, id: u8) -> Result<Value> {
        Ok(json!({
            "server_address":self.endpoints.get(&id).ok_or("missing_voter")?,
            "server_name":"localhost","server_certificate":format!("voter-{id}.cert.der")
        }))
    }

    fn client_config(&self, id: u8, actor: u8) -> Result<Value> {
        let mut config = self.target(id)?;
        config["actor"] = json!(vec![actor; 32]);
        config["world"] = json!(self.world);
        config["bind"] = json!(self.bind);
        config["certificate"] = json!(format!("user-{actor}.cert.der"));
        config["private_key"] = json!(format!("user-{actor}.key.der"));
        Ok(config)
    }

    pub fn companion_config(&self, primary: u8, actor: u8) -> Result<PathBuf> {
        let mut config = self.client_config(primary, actor)?;
        let alternates = (1..=MEMBER_COUNT)
            .filter(|id| *id != primary)
            .map(|id| self.target(id))
            .collect::<Result<Vec<_>>>()?;
        config["replica_group"] = json!({
            "enrollment_policy":self.enrollment.ok_or("no_enrollment")?,
            "alternates":alternates
        });
        if self.service != Service::Helios {
            config["replica_group"]["host_profile"] = json!(self.service.profiles().0);
        }
        let path = self.folder.join(format!("companion-{actor}.json"));
        fs::write(&path, serde_json::to_vec(&config)?)?;
        Ok(path)
    }

    pub async fn request(&self, id: u8, actor: u8, input: &Value) -> Result<Value> {
        let path = self.folder.join(format!("client-{id}-{actor}.json"));
        self.run_client(&path, input).await
    }

    pub fn service(&self) -> Service {
        self.service
    }

    async fn run_client(&self, path: &Path, input: &Value) -> Result<Value> {
        let mut child = self
            .program(&format!("wrp-{}-client", self.service.program()))
            .arg(path)
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("client_stdin")?;
        stdin.write_all(&serde_json::to_vec(input)?).await?;
        drop(stdin);
        let output = timeout(DEADLINE, child.wait_with_output()).await??;
        if !output.status.success() || output.stdout.len() > 65536 {
            return Err("client_unavailable".into());
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    pub async fn prepare_sessions(&self) -> Result<[PathBuf; 2]> {
        let configs = [self.companion_config(1, 1)?, self.companion_config(1, 2)?];
        let wait = async {
            let probe = self.service.probe();
            loop {
                if let Ok(reply) = self.run_client(&configs[0], &probe).await {
                    if self.service.ready(&reply) {
                        break;
                    }
                }
                sleep(Duration::from_millis(250)).await;
            }
        };
        timeout(Duration::from_secs(45), wait)
            .await
            .map_err(|_| "quorum_read_timeout")?;
        if matches!(self.service, Service::Pelagos | Service::Assets) {
            for (index, config) in configs.iter().enumerate() {
                let actor = index as u8 + 1;
                let mut controller: Value = serde_json::from_slice(&fs::read(config)?)?;
                controller["certificate"] = json!(format!("user-{actor}-controller.cert.der"));
                controller["private_key"] = json!(format!("user-{actor}-controller.key.der"));
                let path = self.folder.join(format!("controller-{actor}.json"));
                fs::write(&path, serde_json::to_vec(&controller)?)?;
                let grant = service::enroll_device(self.service, &self.folder, actor)?;
                let reply = self.run_client(&path, &grant).await?;
                let active = if self.service == Service::Assets {
                    let live = self.run_client(config, &json!("Access")).await?;
                    let access = &live["Access"];
                    reply["Controlled"]["outcome"] == "DeviceAdded"
                        && access["account"] == json!(vec![actor; 32])
                        && access["grant"]["device"] == json!(vec![actor; 32])
                        && access["grant"]["enrollment"] == json!(vec![actor; 16])
                        && access["read"] == true
                        && access["spend"] == true
                        && access["issue"] == (actor == 1)
                } else {
                    reply["Decision"]["Controlled"]["outcome"] == "DeviceAdded"
                        && self.run_client(config, &json!("Snapshot")).await?["Snapshot"]
                            .is_object()
                };
                if !active {
                    return Err("device_enrollment_failed".into());
                }
            }
        }
        Ok(configs)
    }

    pub async fn snapshot(&self, id: u8) -> Result<Value> {
        self.request(
            id,
            1,
            &json!({"operation":vec![200;16],"request":"Snapshot"}),
        )
        .await
    }

    pub async fn leader(&self) -> Result<(u8, Value)> {
        let deadline = Instant::now() + Duration::from_secs(40);
        while Instant::now() < deadline {
            for &id in self.processes.keys() {
                let view = self.snapshot(id).await?;
                if view.get("Snapshot").is_some() {
                    return Ok((id, view));
                }
            }
            sleep(Duration::from_millis(120)).await;
        }
        Err("quorum_read_timeout".into())
    }

    pub async fn crash(&mut self, id: u8) -> Result<()> {
        let mut child = self.processes.remove(&id).ok_or("no_voter")?;
        // Simulate process loss, including loss of any unflushed memory.
        child.kill().await?;
        Ok(())
    }

    pub async fn stop(&mut self) -> Result<()> {
        let mut failed = false;
        let mut children = std::mem::take(&mut self.processes);
        for child in children.values_mut() {
            drop(child.stdin.take());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for child in children.values_mut() {
            let stopped = tokio::time::timeout_at(deadline, child.wait()).await;
            if !matches!(stopped, Ok(Ok(_))) && child.kill().await.is_err() {
                failed = true;
            }
        }
        if failed {
            return Err("stop_voter_failed".into());
        }
        Ok(())
    }
}
