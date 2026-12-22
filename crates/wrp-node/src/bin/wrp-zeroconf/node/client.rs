//! Demonstration message exchange and bounded path probes. Not an account service.
use crate::common::{candidate_ok, hex_decode, hex_encode, sort_candidates, MAX_CONTROL_BYTES};
use ring::hmac;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

fn proof_ok(secret: &[u8], authority: &str, op_id: &str, record: &Value) -> bool {
    if record["type"] != "op_result" || record["op_id"] != op_id || record["authority"] != authority
    {
        return false;
    }
    let (Some(value), Some(proof)) = (record["value"].as_str(), record["proof"].as_str()) else {
        return false;
    };
    let Some(signature) = hex_decode(proof) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(
        &key,
        format!("{authority}|{op_id}|{value}").as_bytes(),
        &signature,
    )
    .is_ok()
}

pub(super) struct NodeCli {
    pub(super) id: String,
    pub(super) secret: Vec<u8>,
    pub(super) socket: UdpSocket,
    pub(super) port: u16,
    pub(super) results: BTreeMap<String, Value>,
}

impl NodeCli {
    pub(super) fn send(&self, value: &Value, addr: SocketAddr) {
        if let Ok(bytes) = serde_json::to_vec(value) {
            let _ = self.socket.send_to(&bytes, addr);
        }
    }

    pub(super) fn recv(&self, timeout: Duration) -> Option<(Value, SocketAddr)> {
        let deadline = Instant::now() + timeout;
        let mut buffer = [0u8; MAX_CONTROL_BYTES + 1];
        loop {
            let remaining = deadline.checked_duration_since(Instant::now())?;
            self.socket
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                .ok()?;
            match self.socket.recv_from(&mut buffer) {
                Ok((size, addr)) => {
                    if size == 0 || size > MAX_CONTROL_BYTES {
                        continue;
                    }
                    let Ok(value) = serde_json::from_slice::<Value>(&buffer[..size]) else {
                        continue;
                    };
                    if value.is_object() {
                        return Some((value, addr));
                    }
                }
                Err(_) => return None,
            }
        }
    }

    fn sign(&self, op_id: &str, value: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        let tag = hmac::sign(&key, format!("{}|{}|{}", self.id, op_id, value).as_bytes());
        hex_encode(tag.as_ref())
    }

    fn apply(&mut self, op_id: &str, payload: Option<&Value>) -> Value {
        if let Some(existing) = self.results.get(op_id) {
            return existing.clone();
        }
        let cmd = payload
            .and_then(|p| p.get("cmd"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let value = format!("{}:{cmd}", self.id);
        let proof = self.sign(op_id, &value);
        let result = json!({
            "type": "op_result",
            "op_id": op_id,
            "authority": self.id,
            "value": value,
            "proof": proof,
        });
        self.results.insert(op_id.to_owned(), result.clone());
        result
    }

    pub(super) fn handle_local(&mut self, msg: &Value, addr: SocketAddr) -> bool {
        match msg["type"].as_str() {
            Some("probe") => {
                self.send(
                    &json!({
                        "type": "probe_ack",
                        "nonce": msg["nonce"].clone(),
                        "node_id": self.id,
                    }),
                    addr,
                );
                true
            }
            Some("op") => {
                if let Some(op_id) = msg["op_id"].as_str() {
                    let reply = self.apply(op_id, msg.get("payload"));
                    self.send(&reply, addr);
                    true
                } else {
                    false
                }
            }
            Some("data") => {
                let payload = &msg["payload"];
                if payload["type"] == "op" {
                    if let Some(op_id) = payload["op_id"].as_str() {
                        let reply = self.apply(op_id, payload.get("payload"));
                        self.send(
                            &json!({
                                "type": "data",
                                "session": msg["session"].clone(),
                                "from": self.id,
                                "payload": reply,
                            }),
                            addr,
                        );
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    pub(super) fn wait_for<F>(
        &mut self,
        predicate: F,
        timeout: Duration,
    ) -> Option<(Value, SocketAddr)>
    where
        F: Fn(&Value, SocketAddr) -> bool,
    {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            let Some((msg, addr)) = self.recv(remaining) else {
                continue;
            };
            if self.handle_local(&msg, addr) {
                continue;
            }
            if predicate(&msg, addr) {
                return Some((msg, addr));
            }
        }
        None
    }

    pub(super) fn attach(&mut self, relay: SocketAddr) -> bool {
        let id = self.id.clone();
        self.send(&json!({"type": "attach", "node_id": id}), relay);
        self.wait_for(
            move |msg, source| {
                source == relay && msg["type"] == "attached" && msg["node_id"] == id.as_str()
            },
            Duration::from_secs(1),
        )
        .is_some()
    }

    pub(super) fn send_registration(
        &mut self,
        server: SocketAddr,
        message: &Value,
    ) -> Option<Value> {
        self.send(message, server);
        self.wait_for(
            |reply, source| {
                source == server && (reply["type"] == "registered" || reply["type"] == "error")
            },
            Duration::from_secs(1),
        )
        .map(|(msg, _)| msg)
        .filter(|reply| reply["type"] == "registered")
    }

    pub(super) fn perform(&mut self, record: &Value, peer_id: &str, text: &str) -> Value {
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for candidate in record["candidates"].as_array().cloned().unwrap_or_default() {
            if candidate_ok(&candidate) {
                accepted.push(candidate);
            } else {
                rejected.push(candidate);
            }
        }
        sort_candidates(&mut accepted);
        let mut op_bytes = [0u8; 8];
        if getrandom::getrandom(&mut op_bytes).is_err() {
            return json!({"status": "error", "error": "random source failed"});
        }
        let op_id = hex_encode(&op_bytes);

        for candidate in accepted.iter().filter(|c| c["scope"] != "relay") {
            let Ok(address) = candidate["address"]
                .as_str()
                .unwrap_or("")
                .parse::<IpAddr>()
            else {
                continue;
            };
            let Some(port) = candidate["port"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let addr = SocketAddr::new(address, port);
            let mut nonce_bytes = [0u8; 8];
            if getrandom::getrandom(&mut nonce_bytes).is_err() {
                continue;
            }
            let nonce = hex_encode(&nonce_bytes);
            self.send(&json!({"type": "probe", "nonce": nonce}), addr);
            let nonce_check = nonce.clone();
            let got_ack = self
                .wait_for(
                    move |msg, from| {
                        msg["type"] == "probe_ack"
                            && msg["nonce"] == nonce_check.as_str()
                            && from == addr
                    },
                    Duration::from_millis(250),
                )
                .is_some();
            if !got_ack {
                continue;
            }
            self.send(
                &json!({"type": "op", "op_id": op_id, "payload": {"cmd": text}}),
                addr,
            );
            let op_check = op_id.clone();
            let reply = self
                .wait_for(
                    move |msg, from| {
                        from == addr
                            && msg["type"] == "op_result"
                            && msg["op_id"] == op_check.as_str()
                    },
                    Duration::from_millis(1200),
                )
                .map(|(msg, _)| msg);
            match reply {
                None => {
                    return json!({
                        "status": "unknown",
                        "path": "direct",
                        "scope": candidate["scope"],
                        "rejected": rejected,
                    })
                }
                Some(reply) => {
                    if proof_ok(&self.secret, peer_id, &op_id, &reply) {
                        return json!({
                            "status": "ok",
                            "path": "direct",
                            "scope": candidate["scope"],
                            "result": reply,
                            "rejected": rejected,
                        });
                    }
                    return json!({
                        "status": "rejected",
                        "path": "direct",
                        "scope": candidate["scope"],
                        "rejected": rejected,
                    });
                }
            }
        }

        for candidate in accepted.iter().filter(|c| c["scope"] == "relay") {
            let Ok(address) = candidate["address"]
                .as_str()
                .unwrap_or("")
                .parse::<IpAddr>()
            else {
                continue;
            };
            let Some(port) = candidate["port"]
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
            else {
                continue;
            };
            let relay_addr = SocketAddr::new(address, port);
            let session = format!("{}.{}.relay", self.id, op_id);
            self.send(
                &json!({
                    "type": "allocate",
                    "session": session,
                    "initiator": self.id,
                    "peer": peer_id,
                    "quota_bytes": 65536,
                }),
                relay_addr,
            );
            let session_check = session.clone();
            let allocated = self
                .wait_for(
                    move |msg, source| {
                        source == relay_addr
                            && msg["session"] == session_check.as_str()
                            && (msg["type"] == "allocated" || msg["type"] == "error")
                    },
                    Duration::from_millis(500),
                )
                .map(|(msg, _)| msg);
            if !allocated.is_some_and(|msg| msg["type"] == "allocated") {
                continue;
            }
            self.send(
                &json!({
                    "type": "data",
                    "session": session,
                    "from": self.id,
                    "payload": {"type": "op", "op_id": op_id, "payload": {"cmd": text}},
                }),
                relay_addr,
            );
            let session_check = session.clone();
            let op_check = op_id.clone();
            let reply = self
                .wait_for(
                    move |msg, source| {
                        source == relay_addr
                            && msg["type"] == "data"
                            && msg["session"] == session_check.as_str()
                            && msg["payload"]["type"] == "op_result"
                            && msg["payload"]["op_id"] == op_check.as_str()
                    },
                    Duration::from_millis(1200),
                )
                .map(|(msg, _)| msg);
            match reply {
                None => return json!({"status": "unknown", "path": "relay", "rejected": rejected}),
                Some(reply) => {
                    let inner = reply["payload"].clone();
                    if proof_ok(&self.secret, peer_id, &op_id, &inner) {
                        return json!({
                            "status": "ok",
                            "path": "relay",
                            "result": inner,
                            "rejected": rejected,
                        });
                    }
                    return json!({"status": "rejected", "path": "relay", "rejected": rejected});
                }
            }
        }
        json!({"status": "unreachable", "path": Value::Null, "rejected": rejected})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proof_rejects_tampering_and_wrong_authority() {
        let mut node = NodeCli {
            id: "alice".into(),
            secret: b"secret".to_vec(),
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            port: 0,
            results: BTreeMap::new(),
        };
        let reply = node.apply("op1", Some(&json!({"cmd": "hi"})));
        assert!(proof_ok(b"secret", "alice", "op1", &reply));
        assert!(!proof_ok(b"other", "alice", "op1", &reply));
        let mut tampered = reply.clone();
        tampered["value"] = json!("alice:hacked");
        assert!(!proof_ok(b"secret", "alice", "op1", &tampered));
        assert!(!proof_ok(b"secret", "alice", "op2", &reply));
    }
}
