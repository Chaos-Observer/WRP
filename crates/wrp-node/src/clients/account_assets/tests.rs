//! Public vectors are also checked independently without Rust or a network.
use super::{journal::RecoveryFile, verify, *};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use wrp_core::OperationId;
use wrp_protocol::{MessageKind, WorldId};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    profile: String,
    context: Context,
    vectors: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    world: WorldId,
    account: AccountId,
    policy: [u8; 32],
    request: OperationId,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    expect: String,
    input: Option<Value>,
    file: Option<Value>,
    reply: Option<Value>,
    kind: Option<String>,
}

fn input(body: &Value, ctx: &Context) -> Result<Command> {
    let v: Input = decode(&serde_json::to_vec(body)?, MAX_INPUT)?;
    v.into_command(ctx.world, ctx.account, ctx.policy, ctx.request)
}

fn check_reply(body: &Command, value: &Value, kind: &str, ctx: &Context) -> Result<()> {
    let response: Response = decode(&serde_json::to_vec(value)?, MAX_OUTPUT)?;
    let expected = match kind {
        "Error" => MessageKind::Error,
        "Decision" => MessageKind::Decision,
        _ => return Err("unrecognized reply kind".into()),
    };
    if expected != response.kind() {
        return Err("wrong reply class".into());
    }
    verify::check(body, &response, ctx.account, ctx.world, ctx.policy)
}

fn verify_cases(bytes: &str, group: &str, expected: usize) {
    let Suite {
        profile,
        context: ctx,
        vectors,
    } = serde_json::from_str(bytes).unwrap();
    assert_eq!(profile, "wrp-account-asset-conformance/1");
    assert_eq!(vectors.len(), expected);
    let mut names = BTreeSet::new();
    for case in vectors {
        let name = &case.name;
        assert!(names.insert(name.clone()), "duplicate vector {name}");
        let accept = !case.expect.starts_with("reject-");
        assert_eq!(
            case.expect,
            if accept {
                group.to_string()
            } else {
                format!("reject-{group}")
            }
        );
        let result = match group {
            "request" => input(case.input.as_ref().unwrap(), &ctx).map(|_| ()),
            "reply" => {
                let body = input(case.input.as_ref().unwrap(), &ctx)
                    .unwrap_or_else(|e| panic!("{name} invalid input: {e}"));
                check_reply(
                    &body,
                    case.reply.as_ref().unwrap(),
                    case.kind.as_deref().unwrap(),
                    &ctx,
                )
            }
            "recovery" => {
                let bytes = serde_json::to_vec(case.file.as_ref().unwrap()).unwrap();
                RecoveryFile::parse(&bytes)
                    .and_then(|f| f.check_scope(ctx.world, ctx.account, ctx.policy))
            }
            _ => panic!("unknown group"),
        };
        assert_eq!(result.is_ok(), accept, "{name}: {result:?}");
    }
}

#[test]
fn public_requests() {
    verify_cases(
        include_str!("../../../../../specs/assets/account/vectors/requests.json"),
        "request",
        67,
    );
}

#[test]
fn public_replies() {
    verify_cases(
        include_str!("../../../../../specs/assets/account/vectors/replies.json"),
        "reply",
        53,
    );
}

#[test]
fn public_recovery_files() {
    verify_cases(
        include_str!("../../../../../specs/assets/account/vectors/recovery.json"),
        "recovery",
        11,
    );
}

#[test]
fn raw_limits_and_duplicate_fields_are_checked_before_projection() {
    let source = include_str!("../../../../../specs/assets/account/vectors/requests.json");
    let suite: Suite = serde_json::from_str(source).unwrap();
    let input = suite.vectors[0].input.as_ref().unwrap().to_string();
    let duplicate = format!(r#"{{"profile":"{PROFILE}",{}"#, &input[1..]);
    assert!(decode::<Input>(duplicate.as_bytes(), MAX_INPUT).is_err());
    let mut bytes = input.into_bytes();
    bytes.resize(MAX_INPUT, b' ');
    assert!(decode::<Input>(&bytes, MAX_INPUT).is_ok());
    bytes.push(b' ');
    assert!(decode::<Input>(&bytes, MAX_INPUT).is_err());
    assert!(decode::<Response>(
        br#"{"Rejected":"Forbidden","Rejected":"Forbidden"}"#,
        MAX_OUTPUT
    )
    .is_err());
    let page = format!(
        r#"{{"Inventory":{{"account":{},"revision":"1","items":[],"next":null}}}}"#,
        serde_json::to_string(&suite.context.account).unwrap()
    );
    assert!(decode::<Response>(page.as_bytes(), MAX_OUTPUT).is_ok());
    let duplicate = page.replace(r#""next":null"#, r#""next":null,"next":null"#);
    assert!(decode::<Response>(duplicate.as_bytes(), MAX_OUTPUT).is_err());
    assert!(decode::<Response>(&[0xff], MAX_OUTPUT).is_err());
    let mut bytes = br#""Unconfirmed""#.to_vec();
    bytes.resize(MAX_OUTPUT, b' ');
    assert!(decode::<Response>(&bytes, MAX_OUTPUT).is_ok());
    bytes.push(b' ');
    assert!(decode::<Response>(&bytes, MAX_OUTPUT).is_err());
}
