#[path = "support/quic.rs"]
mod quic;
use std::collections::BTreeSet;
use wrp_core::{asset_instance::DomainId, IdentityId, OperationId};
use wrp_replication::{self as runtime, application::Application, community::Boards as App};
use wrp_social::{community::*, RoomId, RoomRole};

const OWNER: IdentityId = IdentityId([1; 32]);
const AUTHOR: IdentityId = IdentityId([2; 32]);
const BOARD: Board = Board {
    domain: DomainId([11; 32]),
    room: RoomId([9; 16]),
    owner: OWNER,
    policy: [51; 32],
};
fn op(n: u8) -> OperationId {
    OperationId([n; 16])
}
fn change(actor: IdentityId, n: u8, admission: u64, action: Action) -> Entry {
    Entry::Submit(Change {
        board: BOARD,
        actor,
        admission,
        operation: op(n),
        action,
    })
}
fn post(n: u8) -> PostRef {
    PostRef {
        author: AUTHOR,
        operation: op(n),
    }
}
fn publish(n: u8) -> Entry {
    change(AUTHOR, n, 2, Action::Publish { content: [n; 32] })
}
fn genesis() -> Vec<Entry> {
    vec![
        Entry::Open {
            board: BOARD,
            operation: op(1),
        },
        change(OWNER, 2, 1, Action::Invite(AUTHOR)),
        change(AUTHOR, 3, 0, Action::Accept { invitation: op(2) }),
        publish(4),
        publish(5),
    ]
}
fn record(s: &mut Community, e: Entry) {
    assert_eq!(App::apply(s, e), Reply::Accepted { replayed: false });
}
fn reject(s: &mut Community, e: Entry, error: Error) {
    let prior = s.clone();
    assert_eq!(App::apply(s, e), Reply::Refused(error));
    assert_eq!(*s, prior);
}
fn initial() -> Community {
    let mut s = Community::default();
    for entry in genesis() {
        record(&mut s, entry);
    }
    s
}
fn read<'a>(s: &'a Community, allowed: &'a BTreeSet<[u8; 32]>) -> Read<'a> {
    Read {
        source: s,
        board: BOARD,
        reader: OWNER,
        admission: 1,
        authorization: [32; 32],
        allowed,
        at: 50,
        expires: 60,
    }
}
fn hide(n: u8) -> Entry {
    change(
        OWNER,
        n,
        1,
        Action::Moderate {
            post: post(4),
            expected: 1,
            hide: true,
            reason: [91; 32],
        },
    )
}

#[test]
fn visible_pages_recheck_block_membership_device_grant_and_content_permission() {
    let mut s = initial();
    let allowed = BTreeSet::from([[4; 32], [5; 32]]);
    let restricted = BTreeSet::from([[5; 32]]);
    let page = fetch_community(&read(&s, &allowed), None, 1).unwrap();
    let (visible, more) = page.present_community(&read(&s, &allowed)).unwrap();
    assert_eq!(visible.role, RoomRole::Owner);
    assert_eq!(visible.posts.len(), 1);
    assert_eq!(visible.posts[0].post, post(4));
    assert!(visible.more);
    let next = fetch_community(&read(&s, &allowed), more.as_ref(), 1).unwrap();
    let second = next.present_community(&read(&s, &allowed)).unwrap().0;
    assert_eq!(second.posts[0].post, post(5));
    assert!(!second.more);
    let public = serde_json::to_string(&second).unwrap();
    for field in [
        "admission",
        "history",
        "invited",
        "members",
        "authorization",
        "hidden",
        "reason",
        "envelope",
        "blocks",
    ] {
        assert!(!public.contains(field));
    }
    assert_eq!(
        page.present_community(&read(&s, &restricted)).err(),
        Some(Error::Stale)
    );
    let hidden = fetch_community(&read(&s, &restricted), None, 1).unwrap();
    let filtered = hidden.present_community(&read(&s, &restricted)).unwrap().0;
    assert_eq!(filtered, second);
    for n in 0..6 {
        let mut changed = read(&s, &allowed);
        match n {
            0 => changed.authorization = [8; 32],
            1 => changed.at = 60,
            2 => changed.at = 49,
            3 => changed.admission = 2,
            4 => changed.board.domain = DomainId([3; 32]),
            _ => changed.reader = AUTHOR,
        }
        assert!(page.present_community(&changed).is_err());
    }
    record(&mut s, change(AUTHOR, 6, 2, Action::Block(OWNER)));
    assert!(fetch_community(&read(&s, &allowed), more.as_ref(), 1).is_err());
    assert!(page.present_community(&read(&s, &allowed)).is_err());
    let r = read(&s, &allowed);
    assert!(fetch_community(&r, None, 3)
        .unwrap()
        .present_community(&r)
        .unwrap()
        .0
        .posts
        .is_empty());
    reject(&mut s, publish(7), Error::Denied);
}

#[test]
fn moderation_and_author_withdrawal_remain_distinct_after_replay() {
    let mut s = initial();
    let allowed = BTreeSet::from([[4; 32], [5; 32]]);
    let mut unauthorized = hide(6);
    if let Entry::Submit(c) = &mut unauthorized {
        c.actor = AUTHOR;
        c.admission = 2;
    }
    reject(&mut s, unauthorized, Error::Denied);
    let mut wrong = hide(6);
    if let Entry::Submit(c) = &mut wrong {
        c.board.policy = [14; 32];
    }
    reject(&mut s, wrong, Error::Denied);
    record(&mut s, hide(6));
    assert_eq!(
        App::apply(&mut s, hide(6)),
        Reply::Accepted { replayed: true }
    );
    reject(&mut s, hide(7), Error::Stale);
    let restore = |n| {
        change(
            OWNER,
            n,
            1,
            Action::Moderate {
                post: post(4),
                expected: 2,
                hide: false,
                reason: [92; 32],
            },
        )
    };
    reject(
        &mut s,
        change(OWNER, 7, 0, Action::Withdraw(post(4))),
        Error::Denied,
    );
    record(&mut s, change(AUTHOR, 7, 0, Action::Withdraw(post(4))));
    s = App::decode_validate(&App::encode(&s).unwrap()).unwrap();
    reject(&mut s, restore(8), Error::Stale);
    assert_eq!(
        App::apply(&mut s, publish(4)),
        Reply::Accepted { replayed: true }
    );
    let r = read(&s, &allowed);
    let p = fetch_community(&r, None, 8)
        .unwrap()
        .present_community(&r)
        .unwrap()
        .0;
    assert_eq!(p.posts.len(), 1);
    assert_eq!(p.posts[0].post, post(5));
}

#[test]
fn renewed_membership_does_not_revive_old_posts_or_prior_invitations() {
    let mut s = initial();
    let allowed = BTreeSet::from([[4; 32], [5; 32]]);
    record(
        &mut s,
        change(
            OWNER,
            6,
            1,
            Action::Remove {
                member: AUTHOR,
                admission: 2,
            },
        ),
    );
    record(&mut s, change(OWNER, 7, 1, Action::Invite(AUTHOR)));
    record(
        &mut s,
        change(
            OWNER,
            8,
            1,
            Action::CancelInvite {
                member: AUTHOR,
                invitation: op(7),
            },
        ),
    );
    record(&mut s, change(OWNER, 9, 1, Action::Invite(AUTHOR)));
    reject(
        &mut s,
        change(AUTHOR, 10, 0, Action::Accept { invitation: op(7) }),
        Error::Denied,
    );
    record(
        &mut s,
        change(AUTHOR, 10, 0, Action::Accept { invitation: op(9) }),
    );
    reject(&mut s, publish(11), Error::Denied);
    assert_eq!(s.admission(AUTHOR), Some(3));
    for reader in [OWNER, AUTHOR] {
        let r = Read {
            reader,
            admission: s.admission(reader).unwrap(),
            ..read(&s, &allowed)
        };
        assert!(fetch_community(&r, None, 2)
            .unwrap()
            .present_community(&r)
            .unwrap()
            .0
            .posts
            .is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn concurrent_moderation_cannot_restore_an_author_withdrawal_in_the_replicated_board() {
    let withdrawal = change(AUTHOR, 7, 0, Action::Withdraw(post(4)));
    let mut batches: Vec<_> = genesis().into_iter().map(|e| vec![e]).collect();
    batches.push(vec![hide(6), withdrawal]);
    batches.push(vec![change(
        OWNER,
        8,
        1,
        Action::Moderate {
            post: post(4),
            expected: 2,
            hide: false,
            reason: [92; 32],
        },
    )]);
    batches.push(vec![withdrawal]);
    let replies = quic::exercise_batches::<App>(batches).await;
    assert_eq!(replies[7], Reply::Refused(Error::Stale));
    assert_eq!(replies[8], Reply::Accepted { replayed: true });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn removing_a_member_survives_replica_restore_and_an_old_publish_retry() {
    let mut entries = genesis();
    entries.extend([
        change(
            OWNER,
            6,
            1,
            Action::Remove {
                member: AUTHOR,
                admission: 2,
            },
        ),
        publish(4),
        publish(8),
        change(AUTHOR, 9, 0, Action::Withdraw(post(5))),
    ]);
    quic::exercise::<App>(entries).await;
}
