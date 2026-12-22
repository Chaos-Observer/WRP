//! Minimal STUN (RFC 5389) Binding request/response support used for active
//! server-reflexive address discovery on the zero-config rendezvous port.
//!
//! Scope: unauthenticated Binding requests carrying XOR-MAPPED-ADDRESS over
//! IPv4/IPv6. It is not a complete STUN agent (no ICE, authentication or
//! alternate-server handling). The rendezvous server multiplexes Binding
//! requests on its existing UDP control socket; `wrp-zeroconf stun-probe`
//! exposes one-shot active probing.
use crate::Result;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_BYTES: usize = 20;
const MAX_PACKET_BYTES: usize = 576;

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}

fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn encode_xor_address(address: SocketAddr, transaction: &[u8; 12]) -> Vec<u8> {
    let mut value = Vec::with_capacity(20);
    value.push(0);
    value.push(if address.is_ipv4() { 0x01 } else { 0x02 });
    write_u16(&mut value, address.port() ^ 0x2112);
    match address.ip() {
        IpAddr::V4(ip) => {
            let raw = u32::from_be_bytes(ip.octets()) ^ MAGIC_COOKIE;
            value.extend_from_slice(&raw.to_be_bytes());
        }
        IpAddr::V6(ip) => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction);
            for (byte, xor) in ip.octets().iter().zip(mask.iter()) {
                value.push(byte ^ xor);
            }
        }
    }
    value
}

fn decode_address(value: &[u8], transaction: &[u8; 12], xor: bool) -> Option<SocketAddr> {
    let family = *value.get(1)?;
    let raw_port = read_u16(value, 2)?;
    let port = if xor { raw_port ^ 0x2112 } else { raw_port };
    let ip = match family {
        0x01 => {
            let encoded = read_u32(value, 4)?;
            let raw = if xor { encoded ^ MAGIC_COOKIE } else { encoded };
            IpAddr::V4(Ipv4Addr::from(raw))
        }
        0x02 => {
            let raw: [u8; 16] = value.get(4..20)?.try_into().ok()?;
            let mut octets = [0u8; 16];
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(transaction);
                for (index, byte) in raw.iter().enumerate() {
                    octets[index] = byte ^ mask[index];
                }
            } else {
                octets = raw;
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Build a 20-byte STUN Binding request header.
pub fn binding_request(transaction: &[u8; 12]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_BYTES);
    write_u16(&mut packet, BINDING_REQUEST);
    write_u16(&mut packet, 0);
    write_u32(&mut packet, MAGIC_COOKIE);
    packet.extend_from_slice(transaction);
    packet
}

/// Return true when the datagram starts with a valid STUN Binding request
/// header for the shared zero-config UDP control socket.
pub fn is_binding_request(packet: &[u8]) -> bool {
    if packet.len() != HEADER_BYTES {
        return false;
    }
    read_u16(packet, 0) == Some(BINDING_REQUEST) && read_u32(packet, 4) == Some(MAGIC_COOKIE)
}

/// Answer one Binding request with XOR-MAPPED-ADDRESS of the observed source.
pub fn handle_binding_request(packet: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    if !is_binding_request(packet) {
        return None;
    }
    let transaction: [u8; 12] = packet.get(8..20)?.try_into().ok()?;
    let attribute = encode_xor_address(source, &transaction);
    let mut reply = Vec::with_capacity(HEADER_BYTES + 4 + attribute.len());
    write_u16(&mut reply, BINDING_SUCCESS);
    write_u16(&mut reply, (4 + attribute.len()) as u16);
    write_u32(&mut reply, MAGIC_COOKIE);
    reply.extend_from_slice(&transaction);
    write_u16(&mut reply, ATTR_XOR_MAPPED_ADDRESS);
    write_u16(&mut reply, attribute.len() as u16);
    reply.extend_from_slice(&attribute);
    Some(reply)
}

/// Parse a Binding success response matching `transaction` and return the
/// mapped transport address (XOR-MAPPED-ADDRESS, falling back to MAPPED).
pub fn parse_binding_success(packet: &[u8], transaction: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < HEADER_BYTES
        || packet.len() > MAX_PACKET_BYTES
        || read_u16(packet, 0) != Some(BINDING_SUCCESS)
        || read_u32(packet, 4) != Some(MAGIC_COOKIE)
        || packet.get(8..20)? != transaction
    {
        return None;
    }
    let declared = read_u16(packet, 2)? as usize;
    if declared + HEADER_BYTES > packet.len() || !declared.is_multiple_of(4) {
        return None;
    }
    let body = &packet[HEADER_BYTES..HEADER_BYTES + declared];
    let mut cursor = 0;
    let mut mapped = None;
    while cursor + 4 <= body.len() {
        let kind = read_u16(body, cursor)?;
        let length = read_u16(body, cursor + 2)? as usize;
        cursor += 4;
        let value = body.get(cursor..cursor + length)?;
        if kind == ATTR_XOR_MAPPED_ADDRESS {
            if let Some(address) = decode_address(value, transaction, true) {
                return Some(address);
            }
        } else if kind == ATTR_MAPPED_ADDRESS && mapped.is_none() {
            mapped = decode_address(value, transaction, false);
        }
        let padded = (length + 3) & !3;
        cursor += padded;
    }
    mapped
}

/// Actively query `server` for this host's server-reflexive mapping.
pub fn query(server: SocketAddr, timeout: Duration) -> Result<SocketAddr> {
    let bind = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut transaction = [0u8; 12];
    getrandom::getrandom(&mut transaction).map_err(|error| format!("stun random: {error}"))?;
    let request = binding_request(&transaction);
    socket.send_to(&request, server)?;
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; MAX_PACKET_BYTES];
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                if from != server {
                    continue;
                }
                if let Some(mapped) = parse_binding_success(&buffer[..size], &transaction) {
                    return Ok(mapped);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err("stun binding probe timed out".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn xor_mapped_address_round_trips_ipv4_and_ipv6() {
        let transaction = [7u8; 12];
        for address in [
            "203.0.113.9:42313".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:3478".parse::<SocketAddr>().unwrap(),
        ] {
            let encoded = encode_xor_address(address, &transaction);
            assert_eq!(decode_address(&encoded, &transaction, true), Some(address));
        }
    }

    #[test]
    fn binding_request_is_answered_with_observed_mapping() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let mut buffer = [0u8; 128];
            let (size, from) = server.recv_from(&mut buffer).unwrap();
            assert!(is_binding_request(&buffer[..size]));
            let reply = handle_binding_request(&buffer[..size], from).unwrap();
            server.send_to(&reply, from).unwrap();
        });
        let mapped = query(address, Duration::from_secs(2)).unwrap();
        assert_eq!(mapped.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(mapped.port() > 0);
        worker.join().unwrap();
    }

    #[test]
    fn non_binding_packets_and_wrong_transactions_are_rejected() {
        assert!(!is_binding_request(b"{\"type\":\"lookup\"}"));
        let transaction = [1u8; 12];
        let other = [2u8; 12];
        let mut reply = handle_binding_request(
            &binding_request(&transaction),
            "192.0.2.5:9000".parse().unwrap(),
        )
        .unwrap();
        assert!(parse_binding_success(&reply, &transaction).is_some());
        assert!(parse_binding_success(&reply, &other).is_none());
        reply[0] ^= 1;
        assert!(parse_binding_success(&reply, &transaction).is_none());
    }
}
