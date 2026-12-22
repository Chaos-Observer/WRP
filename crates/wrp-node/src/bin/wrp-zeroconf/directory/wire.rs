//! Validate signed JSON before reducing it to a map. Duplicate fields otherwise
//! disappear during conversion to serde_json::Value.
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use wrp_protocol::connectivity::{withdrawal, Advertisement};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalControl<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    withdrawal: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRegistration<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    advertisement: &'a RawValue,
}

/// Shape and encoding only. Admission and signature verification happen once
/// in register/withdraw, including for controls constructed by local adapters.
pub(super) fn decode_control(bytes: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    match value.get("type")?.as_str()? {
        "withdraw" | "withdraw_sync" => {
            let frame: WithdrawalControl = serde_json::from_slice(bytes).ok()?;
            let body = frame.withdrawal.get();
            if value["type"] != frame.kind
                || !body.starts_with('{')
                || body.len() > withdrawal::MAX_BYTES
            {
                return None;
            }
            serde_json::from_str::<withdrawal::Withdrawal>(body).ok()?;
        }
        "register" if value.get("advertisement").is_some() => {
            let frame: SignedRegistration = serde_json::from_slice(bytes).ok()?;
            if frame.kind != "register" {
                return None;
            }
            Advertisement::decode_json(frame.advertisement.get().as_bytes()).ok()?;
        }
        _ => {}
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_controls_have_one_bounded_body_and_one_type() {
        let w = withdrawal::Withdrawal::issue(&[11; 32], 1).unwrap();
        let valid = json!({"type":"withdraw","withdrawal":w}).to_string();
        assert!(decode_control(valid.as_bytes()).is_some());
        for malformed in [
            valid.replacen('{', r#"{"type":"withdraw","#, 1),
            valid.replace(r#""through":"1""#, r#""through":"2","through":"1""#),
            valid.replace(
                r#""through":"1""#,
                &format!(r#""through":{}"1""#, " ".repeat(512)),
            ),
            valid.replacen('{', r#"{"unexpected":1,"#, 1),
        ] {
            assert_ne!(malformed, valid);
            assert!(decode_control(malformed.as_bytes()).is_none());
        }
    }
}
