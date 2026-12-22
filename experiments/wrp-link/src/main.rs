mod diagnostics;
mod room;
mod survey;
mod transport;

use iroh::{Endpoint, endpoint::Connection};
use room::{Outcome, Request, Room, State};
use std::{
    io::{self, BufRead, Read, Write},
    sync::{Arc, Mutex},
};
use transport::{Invite, Mode, dial, endpoint, exchange, route};
use wrp_core::{IdentityId, OperationId};
use wrp_world::Command;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn random() -> Result<[u8; 16]> {
    let mut data = [0; 16];
    getrandom::fill(&mut data).map_err(|_| "无法获取系统随机数")?;
    Ok(data)
}

fn input() -> Result<String> {
    io::stdout().flush()?;
    let mut line = String::new();
    let n = io::stdin().lock().take(256).read_line(&mut line)?;
    if n == 0 {
        return Ok("q".into());
    }
    if n >= 256 {
        return Err("输入过长".into());
    }
    Ok(line.trim().to_string())
}

fn command() -> Result<Option<Request>> {
    loop {
        let action = match input()?.to_ascii_lowercase().as_str() {
            "q" => return Ok(None),
            "" => return Ok(Some(Request::View)),
            "w" => Command::Move { x: 0, z: -1 },
            "s" => Command::Move { x: 0, z: 1 },
            "a" => Command::Move { x: -1, z: 0 },
            "d" => Command::Move { x: 1, z: 0 },
            "1" => Command::Gather { resource: 0 },
            "2" => Command::Gather { resource: 1 },
            "3" => Command::Gather { resource: 2 },
            "b" => Command::BuildBeacon,
            _ => {
                println!("{HELP}");
                continue;
            }
        };
        return Ok(Some(Request::Apply(OperationId(random()?), action)));
    }
}

const HELP: &str = "W/A/S/D 移动，1/2/3 采集，B 建信标，回车刷新，Q 离开。每条指令按回车确认。
资源点 (3000,0)、(0,-4000)、(-3500,1000)，每步 250 mm。";

async fn send(conn: &Connection, req: &Request) -> Result<State> {
    let data = exchange(conn, &serde_json::to_vec(req)?).await?;
    Ok(serde_json::from_slice(&data)?)
}

async fn play(ep: &Endpoint, invite: &Invite) -> Result<()> {
    let mut conn = dial(ep, invite).await?;
    println!("已连接  {}\n{HELP}", route(&conn));
    let mut next = Some(Request::Apply(OperationId(random()?), Command::Join));
    while let Some(req) = next {
        let state = match send(&conn, &req).await {
            Ok(state) => state,
            Err(_) => {
                let read = match req {
                    Request::Apply(key, _) => {
                        eprintln!(
                            "写入结果未知，正在重连并查询原操作 {:?}，不会重新提交。",
                            key
                        );
                        Request::Lookup(key)
                    }
                    other => other,
                };
                conn.close(0u32.into(), b"reconnect");
                conn = dial(ep, invite).await?;
                send(&conn, &read).await?
            }
        };
        state.display();
        if state.outcome == Outcome::Unknown {
            return Err("未确认原操作，已停止发送。".into());
        }
        println!("路径 {}", route(&conn));
        next = command()?;
    }
    Ok(())
}

async fn host(ep: &Endpoint, mode: Mode) -> Result<()> {
    let invite = Invite::create(ep, mode).await?;
    let room = Arc::new(Mutex::new(Room::new(&invite)?));
    let task = tokio::spawn(room::serve(ep.clone(), room.clone()));
    println!("私下分享下方邀请码，10 分钟内限一位访客绑定。关闭程序即结束本次世界。");
    println!("{}\n{HELP}", invite.encode()?);
    while let Some(req) = command()? {
        room.lock()
            .unwrap()
            .apply(IdentityId(*ep.id().as_bytes()), req)?
            .display();
    }
    task.abort();
    Ok(())
}

async fn check(mode: Mode) -> Result<()> {
    let host = endpoint(mode, true).await?;
    let client = endpoint(mode, false).await?;
    let invite = Invite::create(&host, mode).await?;
    let room = Arc::new(Mutex::new(Room::new(&invite)?));
    let task = tokio::spawn(room::serve(host.clone(), room));
    let target = if mode == Mode::LocalTest {
        invite
    } else {
        Invite::decode(&invite.encode()?)?
    };
    let conn = dial(&client, &target).await?;
    let key = OperationId(random()?);
    let joined = send(&conn, &Request::Apply(key, Command::Join)).await?;
    if joined.outcome != Outcome::Committed(2) || joined.players.len() != 2 {
        return Err("加入失败".into());
    }
    let path = route(&conn);
    conn.close(0u32.into(), b"simulate reconnect");
    let conn = dial(&client, &target).await?;
    let recovered = send(&conn, &Request::Lookup(key)).await?;
    if recovered.outcome != joined.outcome || recovered.revision != 2 {
        return Err("原操作查询失败".into());
    }
    let moved = send(
        &conn,
        &Request::Apply(OperationId(random()?), Command::Move { x: 1, z: 0 }),
    )
    .await?;
    if moved.outcome != Outcome::Committed(3) || moved.players.get(1).is_none_or(|p| p.0.x != 250) {
        return Err("移动验证失败".into());
    }
    if mode == Mode::RelayTest && (path != "relay" || route(&conn) != "relay") {
        return Err("没有确认中继路径".into());
    }
    println!(
        "WRP_LINK_OK scope=single-machine first={path} reconnected={} revision=3",
        route(&conn)
    );
    client.close().await;
    task.abort();
    host.close().await;
    Ok(())
}

async fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if matches!(
        first.as_deref(),
        Some("--survey" | "--survey-node" | "--survey-verify")
    ) {
        return survey::run(first.as_deref().unwrap(), args.collect()).await;
    }
    let mode = match first.as_deref() {
        Some("--diagnose") => return diagnostics::run().await,
        Some("--check-local") => return check(Mode::LocalTest).await,
        Some("--check-relay") => return check(Mode::RelayTest).await,
        Some("--check-auto") => return check(Mode::Auto).await,
        Some("--relay-only") => Mode::RelayTest,
        Some(_) => return Err("直接启动程序，在提示后粘贴邀请。".into()),
        None => Mode::Auto,
    };
    if mode == Mode::RelayTest {
        println!("诊断模式：仅走中继，禁用局域网发现与 IP 直连。");
    }
    println!(
        "WRP  ·  Helios 双人试用\n使用临时身份和预置中继（默认为 n0 公共中继）。自动模式还启用局域网发现与 IP 直连，参与者可能看到彼此 IP。\n按回车创建世界，或粘贴好友的邀请码加入。Q 退出。"
    );
    let line = input()?;
    if line.eq_ignore_ascii_case("q") {
        return Ok(());
    }
    let invite = if line.is_empty() {
        None
    } else {
        Some(Invite::decode(&line)?)
    };
    println!("正在建立连接…");
    let ep = endpoint(mode, invite.is_none()).await?;
    let result = match invite {
        Some(ticket) => play(&ep, &ticket).await,
        None => host(&ep, mode).await,
    };
    ep.close().await;
    result
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("WRP Link 失败  {e}");
        if std::env::args().len() == 1 {
            println!("按回车退出");
            let _ = input();
        }
        std::process::exit(1)
    }
}
