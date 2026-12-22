use super::*;
use wrp_core::{
    account::DeviceId,
    asset_instance::{AssetInstanceId, DomainId},
    OperationId,
};
use wrp_protocol::{FrameHeader, ProtocolVersion};
use wrp_world::workshop::Founder;

const WORLD: WorldId = WorldId([1; 32]);
const PEER: NodeId = NodeId([2; 32]);
const OWNER: IdentityId = IdentityId([3; 32]);
const POLICY: [u8; 32] = [4; 32];
const OP: OperationId = OperationId([5; 16]);

fn genesis() -> Genesis {
    Genesis {
        accounts: vec![Founder {
            account: AccountId([1; 32]),
            controller: OWNER,
            recovery: IdentityId([7; 32]),
        }],
        domain: DomainId(WORLD.0),
        recipe_digest: [8; 32],
        materials: vec![AssetInstanceId([9; 32]), AssetInstanceId([8; 32])],
    }
}

#[test]
fn governance_binds_domain_controller_and_ordered_supply() {
    let clients = BTreeMap::from([(PEER, OWNER)]);
    let mut reversed = genesis();
    reversed.materials.reverse();
    let canonical = validate_genesis(genesis(), WORLD, &clients).unwrap();
    assert_eq!(
        canonical,
        validate_genesis(reversed, WORLD, &clients).unwrap()
    );
    assert!(validate_genesis(genesis(), WorldId([2; 32]), &clients).is_err());
    let mut invalid = genesis();
    invalid.materials.push(invalid.materials[0]);
    assert!(validate_genesis(invalid, WORLD, &clients).is_err());
    assert!(validate_genesis(genesis(), WORLD, &BTreeMap::new()).is_err());
    let aliases = BTreeMap::from([(PEER, OWNER), (NodeId([9; 32]), OWNER)]);
    assert!(validate_genesis(genesis(), WORLD, &aliases).is_err());
}

#[test]
fn admission_rejects_host_fields_and_wrong_bindings() {
    let clients = BTreeMap::from([(PEER, OWNER)]);
    let mut frame = Frame::new(
        FrameHeader {
            protocol: ProtocolVersion::CURRENT,
            kind: MessageKind::Intent,
            request: OP,
            sender: PEER,
            world: WORLD,
            hop: 0,
            ttl_seconds: 5,
        },
        serde_json::to_vec(&Input {
            profile: PROFILE.into(),
            enrollment_policy: POLICY,
            command: Command::Submit(Intent {
                domain: DomainId(WORLD.0),
                account: AccountId([1; 32]),
                operation: OP,
                action: Action::Enroll {
                    device: DeviceId([9; 32]),
                    epoch: 0,
                    key: OWNER.0,
                    expires: 1000,
                },
            }),
        })
        .unwrap(),
    )
    .unwrap();
    let read = |f: &Frame| parse(f, PEER, WORLD, POLICY, &clients);
    assert!(read(&frame).is_ok());
    assert!(parse(&frame, NodeId([5; 32]), WORLD, POLICY, &clients).is_err());
    assert!(parse(&frame, PEER, WORLD, [2; 32], &clients).is_err());
    assert!(parse(&frame, PEER, WORLD, POLICY, &BTreeMap::new()).is_err());
    frame.header.request = OperationId([6; 16]);
    assert!(read(&frame).is_err());
    frame.header.request = OP;
    let original: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
    for field in ["actor", "peer", "at", "genesis"] {
        let mut input = original.clone();
        input["command"]["Submit"][field] = serde_json::json!(42);
        frame.payload = serde_json::to_vec(&input).unwrap();
        assert!(read(&frame).is_err());
    }
    let mut input = original;
    input["profile"] = serde_json::json!("alien/1");
    frame.payload = serde_json::to_vec(&input).unwrap();
    assert!(read(&frame).is_err());
    frame.payload = vec![0; MAX_INPUT + 1];
    assert!(read(&frame).is_err());
}
