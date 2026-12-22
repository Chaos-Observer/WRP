//! Two independently enrolled Pelagos workers and one verifying participant.
//! A job is data for one fixed pure computation. No executable or path on wire.
use crate::{
    Result, input, random,
    transport::{self, DEADLINE, Invite, Mode, route},
};
use iroh::{Endpoint, endpoint::Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::time::timeout;
use wrp_core::{IdentityId, OperationId};
use wrp_world::pelagos::{self, Action, Intent, Survey};

const ALPN: &[u8] = b"wrp/pelagos-replicated-job/1";
const PREFIX: &str = "survey1-";
const MAX: usize = 16 * 1024;
type Hash = [u8; 32];

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Job {
    seed: u32,
    site: u8,
    sample: OperationId,
    restore: OperationId,
}

impl Job {
    fn generate(self, actor: IdentityId) -> Result<Vec<u8>> {
        let step = |operation, action, expected_revision| Intent {
            seed: self.seed,
            actor,
            site: self.site,
            operation,
            action,
            expected_revision,
        };
        let inputs = [
            step(self.sample, Action::Sample, 0),
            step(self.restore, Action::Restore, 1),
        ];
        let survey = Survey::restore(self.seed, &inputs).map_err(|_| "invalid survey history")?;
        #[derive(Serialize)]
        struct Checkpoint<'a> {
            profile: &'static str,
            actor: IdentityId,
            job: Job,
            history: &'a [Intent],
            scene: pelagos::Scene,
        }
        let bytes = serde_json::to_vec(&Checkpoint {
            profile: "wrp-pelagos-checkpoint/1",
            actor,
            job: self,
            history: survey.history(),
            scene: pelagos::generate(self.seed),
        })?;
        if bytes.len() > MAX {
            return Err("checkpoint exceeds budget".into());
        }
        Ok(bytes)
    }
}

fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_verified(path: &Path, expected: Hash) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take((MAX + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX || digest(&data) != expected {
        return Err("checkpoint verification failed".into());
    }
    Ok(data)
}

// Each opt-in run owns one fresh private directory. A partial write can never
// replace an earlier successful run or be acknowledged as a complete result.
fn save(bytes: &[u8]) -> Result<PathBuf> {
    if bytes.is_empty() || bytes.len() > MAX {
        return Err("checkpoint size outside budget".into());
    }
    let dir = PathBuf::from(format!("wrp-survey-{}", hex(&random()?)));
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700).create(&dir)?;
    }
    #[cfg(not(unix))]
    builder.create(&dir)?;
    let path = dir.join("checkpoint.json");
    let tmp = dir.join("writing.tmp");
    {
        let mut f = File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    #[cfg(unix)]
    File::open(&dir)?.sync_all()?;
    read_verified(&path, digest(bytes))?;
    Ok(path)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Compute(Job),
    Fetch(Hash),
}

async fn rpc(conn: &Connection, req: Request) -> Result<Vec<u8>> {
    transport::exchange_bounded(conn, &serde_json::to_vec(&req)?, MAX).await
}

async fn serve(conn: Connection) -> Result<()> {
    let actor = IdentityId(*conn.remote_id().as_bytes());
    let mut committed: Option<(Job, Hash, PathBuf)> = None;
    for _ in 0..8 {
        let (mut tx, mut rx) = match timeout(Duration::from_secs(120), conn.accept_bi()).await? {
            Ok(pair) => pair,
            Err(_) if committed.is_some() => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let bytes = timeout(DEADLINE, rx.read_to_end(1024)).await??;
        let req: Request = serde_json::from_slice(&bytes)?;
        let reply = match req {
            Request::Compute(job) => {
                if let Some((prior, id, path)) = &committed {
                    if job != *prior {
                        return Err("worker budget already committed".into());
                    }
                    read_verified(path, *id)?;
                    id.to_vec()
                } else {
                    let bytes = job.generate(actor)?;
                    let id = digest(&bytes);
                    let path = save(&bytes)?;
                    println!("WRP_STORED {} {}", hex(&id), path.display());
                    committed = Some((job, id, path));
                    id.to_vec()
                }
            }
            Request::Fetch(id) => {
                let (_, stored, path) = committed.as_ref().ok_or("no accepted job")?;
                if id != *stored {
                    return Err("unrecognized content id".into());
                }
                read_verified(path, id)?
            }
        };
        timeout(DEADLINE, tx.write_all(&reply)).await??;
        tx.finish()?;
    }
    Ok(())
}

async fn authenticate(conn: &Connection, invite: &Invite) -> Result<()> {
    let (mut tx, mut rx) = conn.accept_bi().await?;
    let token = rx.read_to_end(16).await?;
    if !bool::from(invite.token.ct_eq(&token)) {
        return Err("invalid ticket".into());
    }
    tx.write_all(b"ok").await?;
    tx.finish()?;
    Ok(())
}

async fn worker(ep: &Endpoint, mode: Mode) -> Result<()> {
    let invite = Invite::create(ep, mode).await?;
    println!("本次自愿提供一次 Pelagos 计算及最多 16 KiB 存储。私下分享下方邀请码，有效期十分钟。");
    println!("{}{}", PREFIX, invite.encode()?);
    std::io::stdout().flush()?;
    let conn = timeout(Duration::from_secs(600), async {
        loop {
            let Some(incoming) = ep.accept().await else {
                return Err("endpoint closed");
            };
            if let Ok(Ok(conn)) = timeout(DEADLINE, incoming).await
                && matches!(
                    timeout(DEADLINE, authenticate(&conn, &invite)).await,
                    Ok(Ok(()))
                )
            {
                return Ok(conn);
            }
        }
    })
    .await??;
    serve(conn).await
}

fn parse(s: &str) -> Result<Invite> {
    Invite::decode(s.strip_prefix(PREFIX).ok_or("需要独立计算节点的邀请")?)
}

async fn coordinate(ep: &Endpoint, a: Invite, b: Invite) -> Result<()> {
    if a.addr.id == b.addr.id || a.addr.id == ep.id() || b.addr.id == ep.id() {
        return Err("需要两个不同的远程身份".into());
    }
    let (first, second) = tokio::try_join!(
        transport::dial_with(ep, &a, ALPN),
        transport::dial_with(ep, &b, ALPN)
    )?;
    let job = Job {
        seed: getrandom::u32().map_err(|_| "seed unavailable")?,
        site: 1,
        sample: OperationId(random()?),
        restore: OperationId(random()?),
    };
    let expected = job.generate(IdentityId(*ep.id().as_bytes()))?;
    let id = digest(&expected);
    let (x, y) = tokio::try_join!(
        rpc(&first, Request::Compute(job)),
        rpc(&second, Request::Compute(job))
    )?;
    if x != id || y != id {
        return Err("independent results disagree".into());
    }
    println!(
        "WRP_REPLICATED sha256={} bytes={} first={} second={}",
        hex(&id),
        expected.len(),
        route(&first),
        route(&second)
    );
    // Stop using the first transport completely. Recovery only consumes the
    // bytes read back from the second disk, never the local prediction.
    first.close(0u32.into(), b"release first worker");
    drop(first);
    drop(expected);
    let restored = rpc(&second, Request::Fetch(id)).await?;
    if digest(&restored) != id {
        return Err("replica returned different bytes".into());
    }
    let path = save(&restored)?;
    println!(
        "WRP_RECOVERED sha256={} source=second path={}",
        hex(&id),
        path.display()
    );
    second.close(0u32.into(), b"verified");
    Ok(())
}

pub async fn run(role: &str, args: Vec<String>) -> Result<()> {
    if role == "--survey-verify" {
        let [path, id] = args.as_slice() else {
            return Err("expected checkpoint path and trusted SHA-256".into());
        };
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad digest".into());
        }
        let mut expected = [0u8; 32];
        for (i, b) in expected.iter_mut().enumerate() {
            *b = u8::from_str_radix(&id[2 * i..2 * i + 2], 16)?;
        }
        let data = read_verified(Path::new(path), expected)?;
        #[derive(Deserialize)]
        struct Header {
            job: Job,
            actor: IdentityId,
        }
        let h: Header = serde_json::from_slice(&data)?;
        if data != h.job.generate(h.actor)? {
            return Err("replay mismatch".into());
        }
        println!("WRP_REPLAY_OK sha256={}", hex(&expected));
        return Ok(());
    }
    let mode = match args.as_slice() {
        [] => Mode::Auto,
        [flag] if flag == "--relay-only" => Mode::RelayTest,
        _ => return Err("only --relay-only is supported".into()),
    };
    let is_node = role == "--survey-node";
    let ep = transport::bind(mode, is_node.then_some(ALPN)).await?;
    let result = if is_node {
        worker(&ep, mode).await
    } else {
        println!("依次粘贴两个节点的 survey1 邀请，每条按回车。");
        let a = parse(&input()?)?;
        let b = parse(&input()?)?;
        coordinate(&ep, a, b).await
    };
    ep.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn job() -> Job {
        Job {
            seed: 20261222,
            site: 1,
            sample: OperationId([1; 16]),
            restore: OperationId([2; 16]),
        }
    }
    #[test]
    fn replay_is_deterministic_and_actor_bound() {
        let a = IdentityId([1; 32]);
        let first = job().generate(a).unwrap();
        assert_eq!(first, job().generate(a).unwrap());
        assert_ne!(first, job().generate(IdentityId([2; 32])).unwrap());
        assert!(first.len() <= MAX);
    }
    #[test]
    fn invalid_jobs_fail_before_storage() {
        let mut bad = job();
        bad.restore = bad.sample;
        assert!(bad.generate(IdentityId([1; 32])).is_err());
        bad = job();
        bad.site = 3;
        assert!(bad.generate(IdentityId([1; 32])).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"Compute":{"seed":1,"path":"job"}}"#).is_err());
        assert!(save(&vec![0; MAX + 1]).is_err());
    }
    #[test]
    fn damaged_checkpoint_cannot_be_returned() {
        let data = job().generate(IdentityId([1; 32])).unwrap();
        let path = save(&data).unwrap();
        assert_eq!(read_verified(&path, digest(&data)).unwrap(), data);
        fs::write(&path, &data[..10]).unwrap();
        assert!(read_verified(&path, digest(&data)).is_err());
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
    }
    #[tokio::test]
    async fn duplicate_endpoint_cannot_count_as_two_workers() {
        let ep = transport::endpoint(Mode::LocalTest, false).await.unwrap();
        let other = transport::endpoint(Mode::LocalTest, true).await.unwrap();
        let a = Invite::create(&other, Mode::LocalTest).await.unwrap();
        let b = Invite::create(&other, Mode::LocalTest).await.unwrap();
        assert!(
            coordinate(&ep, a, b)
                .await
                .unwrap_err()
                .to_string()
                .contains("不同")
        );
    }
}
