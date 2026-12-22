//! Standalone deterministic example. No portal, network, agent model or live assets.
use wrp_core::{
    account::{AccountId, DeviceId},
    agent::AgentId,
    asset_instance::{AssetInstanceId, DomainId},
    IdentityId, OperationId,
};
use wrp_replication::{application::Application, workshop::WorkshopApplication as App};
use wrp_world::workshop::{
    Action, Entry, Founder, Genesis, Intent, Outcome, Refusal, Reply, Workshop,
};

fn main() -> std::io::Result<()> {
    let account = AccountId([1; 32]);
    let controller = IdentityId([2; 32]);
    let recovery = IdentityId([3; 32]);
    let device = DeviceId([4; 32]);
    let domain = DomainId([5; 32]);
    let stock = [AssetInstanceId([6; 32]), AssetInstanceId([7; 32])];
    let enrollment = OperationId([1; 16]);
    let grant = OperationId([2; 16]);
    let mut state = Workshop::default();
    let submit = |peer, key, action| Entry::Submit {
        peer: IdentityId([peer; 32]),
        at: 10,
        intent: Intent {
            domain,
            account,
            operation: OperationId([key; 16]),
            action,
        },
    };
    let open = Entry::Open(Genesis {
        domain,
        recipe_digest: [8; 32],
        accounts: vec![Founder {
            account,
            controller,
            recovery,
        }],
        materials: stock.to_vec(),
    });
    let enroll = submit(
        2,
        1,
        Action::Enroll {
            device,
            epoch: 0,
            key: [9; 32],
            expires: 100,
        },
    );
    let delegate = submit(
        9,
        2,
        Action::Delegate {
            device,
            epoch: 0,
            enrollment,
            agents: vec![AgentId([10; 32]), AgentId([11; 32])],
            uses: 1,
            expires: 80,
        },
    );
    assert_eq!(App::apply(&mut state, open), Reply::Ready);
    for step in [enroll, delegate] {
        assert!(matches!(
            App::apply(&mut state, step),
            Reply::Decided {
                replayed: false,
                ..
            }
        ));
    }
    let first = submit(
        10,
        3,
        Action::Craft {
            grant,
            material: stock[0],
        },
    );
    let other = submit(
        11,
        4,
        Action::Craft {
            grant,
            material: stock[1],
        },
    );
    // Drop the first reply. Restore into a new state from the application checkpoint.
    let _lost = App::apply(&mut state, first.clone());
    let bytes = App::encode_checkpoint(&state)?;
    drop(state);
    let mut resumed = App::decode_checkpoint(&bytes)?;
    let original = resumed.lookup(account, OperationId([3; 16]));
    assert_eq!(
        original,
        Some((
            4,
            Outcome::Crafted {
                item: stock[0],
                event: 1
            }
        ))
    );
    assert!(matches!(
        App::apply(&mut resumed, first),
        Reply::Decided { replayed: true, .. }
    ));
    assert!(matches!(
        App::apply(&mut resumed, other),
        Reply::Decided {
            outcome: Outcome::Exhausted,
            ..
        }
    ));
    let revoke = submit(2, 5, Action::RevokeDevice { device, epoch: 0 });
    assert!(matches!(
        App::apply(&mut resumed, revoke),
        Reply::Decided {
            outcome: Outcome::DeviceRevoked,
            ..
        }
    ));
    let late = submit(
        11,
        6,
        Action::Craft {
            grant,
            material: stock[1],
        },
    );
    assert_eq!(
        App::apply(&mut resumed, late),
        Reply::Refused(Refusal::Unauthorized)
    );
    assert_eq!(resumed.remaining(account, grant), Some(0));
    assert_eq!(resumed.events_after(0).unwrap().len(), 1);
    assert!(resumed.item(stock[0]).is_some() && resumed.item(stock[1]).is_none());
    println!("WRP_WORKSHOP_OK scope=offline actors=2 shared_uses=1 crafted=1 replayed=1 remaining=0 events=1 revoked=denied");
    Ok(())
}
