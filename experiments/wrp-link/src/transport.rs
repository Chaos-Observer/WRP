//! The ticket is a private, short-lived admission capability for a fresh lab
//! session. Only the issuing process can redeem it, for one authenticated key.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl,
    endpoint::{Connection, presets},
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use std::time::Duration;
use tokio::time::timeout;

use crate::Result;

pub const ALPN: &[u8] = b"wrp/helios-visit/1";
pub const DEADLINE: Duration = Duration::from_secs(10);
const PREFIX: &str = "wrp1-";
// Stable wire codes, never accept an arbitrary URL or socket from an invite.
const RELAYS: [&str; 4] = [
    "https://use1-1.relay.n0.iroh.link./",
    "https://usw1-1.relay.n0.iroh.link./",
    "https://euc1-1.relay.n0.iroh.link./",
    "https://aps1-1.relay.n0.iroh.link./",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Auto,
    LocalTest,
    RelayTest,
}

pub async fn endpoint(mode: Mode, host: bool) -> Result<Endpoint> {
    bind(mode, host.then_some(ALPN)).await
}

pub async fn bind(mode: Mode, protocol: Option<&[u8]>) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::Minimal).transport_config(
        iroh::endpoint::QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(4u32.into())
            .keep_alive_interval(Duration::from_secs(5))
            .build(),
    );
    if let Some(alpn) = protocol {
        builder = builder.alpns(vec![alpn.to_vec()]);
    }
    match mode {
        Mode::Auto => {
            builder = builder.relay_mode(RelayMode::Default);
        }
        Mode::RelayTest => {
            builder = builder.clear_ip_transports().relay_mode(RelayMode::Default);
        }
        Mode::LocalTest => {
            builder = builder.clear_ip_transports().bind_addr("127.0.0.1:0")?;
        }
    }
    let ep = builder.bind().await?;
    if mode == Mode::Auto {
        // A machine with no multicast support must still be able to use relays.
        if let Ok(mdns) = MdnsAddressLookup::builder()
            .service_name("wrpvisit1")
            .advertise(protocol.is_some())
            .build(ep.id())
        {
            ep.address_lookup()?.add(mdns);
        }
    }
    Ok(ep)
}

pub struct Invite {
    pub addr: EndpointAddr,
    pub token: [u8; 16],
}

impl Invite {
    pub async fn create(ep: &Endpoint, mode: Mode) -> Result<Self> {
        let mut addr = EndpointAddr::new(ep.id());
        if mode == Mode::LocalTest {
            addr = addr.with_ip_addr(ep.bound_sockets()[0]);
        } else {
            let _ = timeout(Duration::from_secs(15), ep.online()).await;
            if let Some(url) = ep.addr().relay_urls().next() {
                addr = addr.with_relay_url(url.clone());
            } else if mode == Mode::RelayTest {
                return Err("公共中继不可达，未建立中继连接".into());
            } else {
                eprintln!("公共中继暂不可达。本次邀请码仅能尝试局域网发现。");
            }
        }
        Ok(Self {
            addr,
            token: crate::random()?,
        })
    }

    pub fn encode(&self) -> Result<String> {
        let mut data = Vec::from(self.addr.id.as_bytes());
        data.extend(self.token);
        let code = match self.addr.relay_urls().next() {
            None => 0,
            Some(url) => {
                1 + RELAYS
                    .iter()
                    .position(|s| s.parse::<RelayUrl>().is_ok_and(|v| &v == url))
                    .ok_or("未知中继，无法生成邀请")? as u8
            }
        };
        data.push(code);
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(data)))
    }

    pub fn decode(text: &str) -> Result<Self> {
        let raw = text
            .strip_prefix(PREFIX)
            .filter(|s| s.len() == 66)
            .ok_or("邀请码长度或版本错误")?;
        let mut data = [0u8; 49];
        if URL_SAFE_NO_PAD.decode_slice(raw, &mut data)? != data.len() {
            return Err("邀请码格式错误".into());
        }
        let mut addr = EndpointAddr::new(EndpointId::from_bytes(data[..32].try_into()?)?);
        if data[48] != 0 {
            let relay: RelayUrl = RELAYS
                .get(data[48] as usize - 1)
                .ok_or("未知中继编号")?
                .parse()?;
            if !RelayMode::Default.relay_map().contains(&relay) {
                return Err("未启用该中继".into());
            }
            addr = addr.with_relay_url(relay);
        }
        Ok(Self {
            addr,
            token: data[32..48].try_into()?,
        })
    }
}

pub fn route(conn: &Connection) -> &'static str {
    for path in conn.paths().iter() {
        if path.is_selected() {
            if path.is_relay() {
                return "relay";
            }
            if path.is_ip() {
                return "direct";
            }
        }
    }
    "unknown"
}

pub async fn dial(ep: &Endpoint, invite: &Invite) -> Result<Connection> {
    dial_with(ep, invite, ALPN).await
}

pub async fn dial_with(ep: &Endpoint, invite: &Invite, protocol: &[u8]) -> Result<Connection> {
    let conn = timeout(
        Duration::from_secs(25),
        ep.connect(invite.addr.clone(), protocol),
    )
    .await??;
    if conn.remote_id() != invite.addr.id {
        return Err("对端身份不符".into());
    }
    let reply = exchange(&conn, &invite.token).await?;
    if reply != b"ok" {
        return Err("邀请已使用、无效或过期".into());
    }
    Ok(conn)
}

pub async fn exchange(conn: &Connection, bytes: &[u8]) -> Result<Vec<u8>> {
    exchange_bounded(conn, bytes, 4096).await
}

pub async fn exchange_bounded(conn: &Connection, bytes: &[u8], limit: usize) -> Result<Vec<u8>> {
    timeout(DEADLINE, async {
        let (mut tx, mut rx) = conn.open_bi().await?;
        tx.write_all(bytes).await?;
        tx.finish()?;
        Ok(rx.read_to_end(limit).await?)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_round_trips_allowlisted_relays_and_excludes_ip() {
        let id = iroh::SecretKey::generate().public();
        for url in RelayMode::Default.relay_map().urls::<Vec<_>>() {
            let addr = EndpointAddr::new(id)
                .with_relay_url(url.clone())
                .with_ip_addr("127.0.0.1:9000".parse().unwrap());
            let original = Invite {
                addr,
                token: [7; 16],
            };
            let encoded = original.encode().unwrap();
            let decoded = Invite::decode(&encoded).unwrap();
            assert_eq!(decoded.addr.id, id);
            assert_eq!(decoded.token, original.token);
            assert_eq!(decoded.addr.ip_addrs().count(), 0);
            assert_eq!(decoded.addr.relay_urls().next(), Some(&url));
            assert!(Invite::decode(&(encoded.clone() + "A")).is_err());
            assert!(Invite::decode(&encoded[1..]).is_err());
            let mut raw = URL_SAFE_NO_PAD.decode(&encoded[PREFIX.len()..]).unwrap();
            raw[48] = 255;
            assert!(Invite::decode(&format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))).is_err());
        }
    }

    #[tokio::test]
    async fn ipv4_loopback_visit_and_reconnect_without_any_relay() {
        crate::check(Mode::LocalTest).await.unwrap();
    }
}
