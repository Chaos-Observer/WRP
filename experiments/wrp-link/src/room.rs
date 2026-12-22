use crate::{
    Result,
    transport::{DEADLINE, Invite, route},
};
use iroh::{Endpoint, endpoint::Connection};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{sync::Semaphore, time::timeout};
use wrp_core::{IdentityId, OperationId};
use wrp_world::{Command, Point, TICK_MS, World};

const VALIDITY: Duration = Duration::from_secs(600);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    Apply(OperationId, Command),
    Lookup(OperationId),
    View,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Outcome {
    View,
    Committed(u64),
    Rejected(wrp_world::Error),
    Unknown,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub outcome: Outcome,
    pub revision: u64,
    pub players: Vec<(Point, u8)>,
    pub beacon: bool,
}

impl State {
    pub fn display(&self) {
        println!(
            "Helios #{}  {:?}  信标 {}",
            self.revision,
            self.outcome,
            if self.beacon {
                "已点亮"
            } else {
                "未建造"
            }
        );
        for (index, (pos, materials)) in self.players.iter().enumerate() {
            println!(
                "  {}  ({}, {}) mm   材料 {}",
                if index == 0 { "房主" } else { "访客" },
                pos.x,
                pos.z,
                materials
            );
        }
    }
}

pub struct Room {
    start: Instant,
    host: IdentityId,
    guest: Option<IdentityId>,
    token: [u8; 16],
    world: World,
}

impl Room {
    pub fn new(invite: &Invite) -> Result<Self> {
        let host = IdentityId(*invite.addr.id.as_bytes());
        let mut world = World::default();
        world
            .admit(host, OperationId(crate::random()?), Command::Join)
            .map_err(|_| "创建世界失败")?;
        Ok(Self {
            start: Instant::now(),
            host,
            guest: None,
            token: invite.token,
            world,
        })
    }
    fn accept(&mut self, actor: IdentityId, token: &[u8]) -> bool {
        if actor == self.host || !bool::from(self.token.ct_eq(token)) {
            return false;
        }
        match self.guest {
            Some(key) => key == actor,
            None if self.start.elapsed() < VALIDITY => {
                self.guest = Some(actor);
                true
            }
            None => false,
        }
    }
    pub fn apply(&mut self, actor: IdentityId, req: Request) -> Result<State> {
        if actor != self.host && Some(actor) != self.guest {
            return Err("未加入房间".into());
        }
        let tick = self.start.elapsed().as_millis() as u64 / TICK_MS;
        self.world
            .advance_to_tick(tick)
            .map_err(|_| "世界时钟异常")?;
        let outcome = match req {
            Request::Apply(key, cmd) => match self.world.admit(actor, key, cmd) {
                Ok(d) => Outcome::Committed(d.revision),
                Err(err) => Outcome::Rejected(err),
            },
            Request::Lookup(key) => self
                .world
                .lookup(actor, key)
                .map_or(Outcome::Unknown, |d| Outcome::Committed(d.revision)),
            Request::View => Outcome::View,
        };
        let players = [Some(self.host), self.guest]
            .into_iter()
            .flatten()
            .filter_map(|id| self.world.player(id).map(|p| (p.position, p.materials)))
            .collect();
        Ok(State {
            outcome,
            revision: self.world.revision(),
            players,
            beacon: self.world.beacon(),
        })
    }
}

pub type SharedRoom = Arc<Mutex<Room>>;

async fn visit(room: SharedRoom, conn: Connection) -> Result<()> {
    let actor = IdentityId(*conn.remote_id().as_bytes());
    let (mut tx, mut rx) = timeout(DEADLINE, conn.accept_bi()).await??;
    let token = timeout(DEADLINE, rx.read_to_end(16)).await??;
    let ok = room.lock().unwrap().accept(actor, &token);
    tx.write_all(if ok { b"ok" } else { b"no" }).await?;
    tx.finish()?;
    if !ok {
        let _ = timeout(Duration::from_secs(1), conn.closed()).await;
        return Ok(());
    }
    println!("已接通访客  {}", route(&conn));
    loop {
        let (mut tx, mut rx) = conn.accept_bi().await?;
        let data = timeout(DEADLINE, rx.read_to_end(512)).await??;
        let req: Request = serde_json::from_slice(&data)?;
        let write = matches!(req, Request::Apply(..));
        let state = room.lock().unwrap().apply(actor, req)?;
        if write {
            state.display();
        }
        timeout(DEADLINE, tx.write_all(&serde_json::to_vec(&state)?)).await??;
        tx.finish()?;
    }
}

pub async fn serve(ep: Endpoint, room: SharedRoom) {
    let slots = Arc::new(Semaphore::new(8));
    while let Some(incoming) = ep.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let room = room.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(conn)) = timeout(DEADLINE, incoming).await {
                let _ = visit(room, conn).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room() -> Room {
        let mut room = Room::new(&Invite {
            addr: iroh::EndpointAddr::new(iroh::SecretKey::generate().public()),
            token: [9; 16],
        })
        .unwrap();
        room.start = Instant::now();
        room
    }

    #[test]
    fn only_first_authenticated_guest_can_bind_or_reconnect() {
        let mut r = room();
        let guest = IdentityId([2; 32]);
        let stranger = IdentityId([3; 32]);
        assert!(r.apply(guest, Request::View).is_err());
        assert!(!r.accept(guest, &[0; 16]));
        assert!(!r.accept(r.host, &[9; 16]));
        assert!(r.accept(guest, &[9; 16]));
        assert!(!r.accept(stranger, &[9; 16]));
        assert!(r.apply(stranger, Request::View).is_err());
        r.start -= VALIDITY;
        assert!(r.accept(guest, &[9; 16]));
        assert!(!r.accept(guest, &[0; 16]));
    }

    #[test]
    fn unclaimed_invitation_expires() {
        let mut r = room();
        r.start -= VALIDITY;
        assert!(!r.accept(IdentityId([2; 32]), &[9; 16]));
    }

    #[test]
    fn original_key_is_actor_bound_and_lookup_does_not_mutate() {
        let mut r = room();
        let guest = IdentityId([2; 32]);
        let key = OperationId([5; 16]);
        assert!(r.accept(guest, &[9; 16]));
        assert_eq!(
            r.apply(guest, Request::Apply(key, Command::Join))
                .unwrap()
                .revision,
            2
        );
        assert_eq!(
            r.apply(guest, Request::Lookup(key)).unwrap().outcome,
            Outcome::Committed(2)
        );
        assert_eq!(
            r.apply(r.host, Request::Lookup(key)).unwrap().outcome,
            Outcome::Unknown
        );
        let reply = r
            .apply(guest, Request::Apply(key, Command::BuildBeacon))
            .unwrap();
        assert_eq!(reply.outcome, Outcome::Rejected(wrp_world::Error::Conflict));
        assert_eq!(reply.revision, 2);
    }
}
