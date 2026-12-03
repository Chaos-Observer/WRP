//! 线上格式：两条 topic 共用一个信封，靠 `kind` 区分。
//!
//! 为什么不直接把 canonical 字节扔进 topic：两条 topic 的载荷结构不同，
//! 一旦有人往 checkpoint topic 里塞挑战字节，接收方只能靠「解码失败」猜，
//! 而失败原因会被误报成「检查点损坏」。显式信封把这个歧义消掉。
//!
//! 严格解码：magic / version / kind / 长度 任一不符即拒绝，且拒绝尾随字节。
//! 网络输入永远当不可信处理——一个畸形包不能让节点 panic。

use wrp_spec::Checkpoint;
use wrp_verify::Challenge;

pub const MAGIC: &[u8; 4] = b"WRPM";
pub const VERSION: u8 = 1;
/// 单条消息上限。检查点很小，挑战带日志，按 64 MiB 封顶。
pub const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Checkpoint = 1,
    Challenge = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    BadMagic,
    BadVersion { found: u8 },
    UnknownKind { tag: u8 },
    TooLarge { len: usize },
    TrailingBytes,
    MalformedBody,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "message shorter than header"),
            Self::BadMagic => write!(f, "bad magic"),
            Self::BadVersion { found } => write!(f, "unsupported wire version {}", found),
            Self::UnknownKind { tag } => write!(f, "unknown message kind {}", tag),
            Self::TooLarge { len } => write!(f, "body of {} bytes exceeds limit", len),
            Self::TrailingBytes => write!(f, "trailing bytes after body"),
            Self::MalformedBody => write!(f, "body does not decode"),
        }
    }
}

fn encode(kind: Kind, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + body.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// 解码后的消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Checkpoint(Checkpoint),
    Challenge(Challenge),
}

pub fn encode_checkpoint(cp: &Checkpoint) -> Vec<u8> {
    encode(Kind::Checkpoint, &cp.canonical_bytes())
}

pub fn encode_challenge(ch: &Challenge) -> Vec<u8> {
    encode(Kind::Challenge, &ch.encode())
}

pub fn decode(bytes: &[u8]) -> Result<Message, WireError> {
    if bytes.len() < 10 {
        return Err(WireError::TooShort);
    }
    if &bytes[0..4] != MAGIC {
        return Err(WireError::BadMagic);
    }
    let version = bytes[4];
    if version != VERSION {
        return Err(WireError::BadVersion { found: version });
    }
    let kind = match bytes[5] {
        1 => Kind::Checkpoint,
        2 => Kind::Challenge,
        tag => return Err(WireError::UnknownKind { tag }),
    };
    let len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if len > MAX_BODY {
        return Err(WireError::TooLarge { len });
    }
    let body = &bytes[10..];
    if body.len() != len {
        return Err(if body.len() < len {
            WireError::TooShort
        } else {
            WireError::TrailingBytes
        });
    }
    match kind {
        Kind::Checkpoint => Checkpoint::from_bytes(body)
            .map(Message::Checkpoint)
            .ok_or(WireError::MalformedBody),
        Kind::Challenge => Challenge::decode(body)
            .map(Message::Challenge)
            .ok_or(WireError::MalformedBody),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrp_log::EventLog;
    use wrp_spec::CheckpointProof;

    fn checkpoint() -> Checkpoint {
        let (log, state, _) = EventLog::demo_scenario();
        Checkpoint {
            version: Checkpoint::VERSION,
            height: log.last_tick().unwrap_or(0),
            genesis_id: log.genesis_id,
            region_id: log.region_id,
            state_root: state.root(),
            event_root: log.event_root_until(log.last_tick().unwrap_or(0)),
            region_directory_root: [0u8; 32],
            prev_checkpoint: [0u8; 32],
            proof: CheckpointProof::Unsigned,
        }
    }

    #[test]
    fn checkpoint_roundtrips() {
        let cp = checkpoint();
        let bytes = encode_checkpoint(&cp);
        assert_eq!(decode(&bytes), Ok(Message::Checkpoint(cp)));
    }

    #[test]
    fn challenge_roundtrips() {
        let (log, state, _) = EventLog::demo_scenario();
        let mut cp = checkpoint();
        cp.state_root = [0x11; 32];
        let _ = state;
        let challenge = Challenge::new(&cp, &log);
        let bytes = encode_challenge(&challenge);
        assert_eq!(decode(&bytes), Ok(Message::Challenge(challenge)));
    }

    #[test]
    fn bad_header_is_rejected() {
        assert_eq!(decode(b"WRM"), Err(WireError::TooShort));

        let mut bytes = encode_checkpoint(&checkpoint());
        bytes[0] = b'X';
        assert_eq!(decode(&bytes), Err(WireError::BadMagic));

        let mut bytes = encode_checkpoint(&checkpoint());
        bytes[4] = 9;
        assert_eq!(decode(&bytes), Err(WireError::BadVersion { found: 9 }));

        let mut bytes = encode_checkpoint(&checkpoint());
        bytes[5] = 7;
        assert_eq!(decode(&bytes), Err(WireError::UnknownKind { tag: 7 }));
    }

    #[test]
    fn length_mismatch_is_rejected() {
        let bytes = encode_checkpoint(&checkpoint());
        assert_eq!(decode(&bytes[..bytes.len() - 1]), Err(WireError::TooShort));

        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode(&longer), Err(WireError::TrailingBytes));
    }

    #[test]
    fn oversized_body_is_rejected_before_allocation() {
        let mut bytes = encode_checkpoint(&checkpoint());
        let huge = (MAX_BODY as u32 + 1).to_le_bytes();
        bytes[6..10].copy_from_slice(&huge);
        assert!(matches!(decode(&bytes), Err(WireError::TooLarge { .. })));
    }

    #[test]
    fn kind_mismatch_is_rejected() {
        // 把挑战的 body 贴上 checkpoint 标签：必须拒绝，而不是「尽力解析」
        let (log, _state, _) = EventLog::demo_scenario();
        let challenge = Challenge::new(&checkpoint(), &log);
        let mut bytes = encode_challenge(&challenge);
        bytes[5] = Kind::Checkpoint as u8;
        assert_eq!(decode(&bytes), Err(WireError::MalformedBody));
    }
}
