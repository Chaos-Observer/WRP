use wrp_core::{
    role_directory::{RoleDirectoryCommand, RoleDirectoryIntent},
    OperationId,
};
use wrp_node::services::role_directory::Request;

fn operation(value: u8) -> OperationId {
    OperationId([value; 16])
}

#[test]
fn boxed_apply_intent_preserves_its_json_wire_shape() {
    let intent = RoleDirectoryIntent {
        operation: operation(8),
        expected_epoch: 2,
        effective_at_unix: 1,
        command: RoleDirectoryCommand::Approve {
            proposal: operation(3),
        },
    };
    let request = Request::Apply {
        intent: Box::new(intent.clone()),
    };
    let wire = serde_json::json!({ "Apply": { "intent": intent } });
    assert_eq!(serde_json::to_value(&request).unwrap(), wire);
    let decoded: Request = serde_json::from_value(wire).unwrap();
    assert!(matches!(decoded, Request::Apply { intent: got } if *got == intent));
    assert_eq!(
        serde_json::to_value(&Request::Probe).unwrap(),
        serde_json::json!("Probe")
    );
}
