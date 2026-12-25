use super::*;
use crate::Command;
fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn room(n: u8) -> RoomId {
    RoomId([n; 16])
}
fn submit(s: &mut SocialState, who: u8, c: Command) {
    s.submit(id(who), OperationId([s.revision() as u8 + 1; 16]), c)
        .unwrap();
}
fn setup() -> (SocialState, Consent) {
    use Command::*;
    let mut s = SocialState::default();
    for (actor, command) in [
        (1, Follow(id(2))),
        (2, Follow(id(1))),
        (1, Follow(id(3))),
        (3, Follow(id(1))),
        (1, Follow(id(4))),
        (5, Follow(id(1))),
        (
            1,
            Direct {
                to: id(2),
                envelope: b"not exported".to_vec(),
            },
        ),
        (1, Block(id(6))),
        (3, CreateRoom(room(1))),
        (
            3,
            Invite {
                room: room(1),
                member: id(1),
            },
        ),
        (1, AcceptInvite(room(1))),
        (3, CreateRoom(room(2))),
        (
            3,
            Invite {
                room: room(2),
                member: id(1),
            },
        ),
        (1, CreateRoom(room(3))),
    ] {
        submit(&mut s, actor, command);
    }
    let c = Consent {
        source: DomainId([9; 32]),
        subject: id(1),
        request: OperationId([9; 16]),
        source_revision: s.revision(),
        epoch: 2,
        starts: 10,
        expires: 100,
        contacts: [id(2), id(4), id(5), id(6)].into(),
        memberships: [room(1), room(2)].into(),
    };
    (s, c)
}
fn read<'a>(s: &'a SocialState, c: &'a Consent) -> Read<'a> {
    Read {
        source: c.source,
        actor: id(1),
        now: 20,
        state: s,
        consent: Some(c),
    }
}

#[test]
fn export_is_bilateral_bounded_and_excludes_invitations_rosters_and_private_mail() {
    let (state, c) = setup();
    let s = SocialState::decode_checkpoint(&state.encode_checkpoint().unwrap()).unwrap();
    let r = read(&s, &c);
    let mut export = Export::begin(&r).unwrap();
    for limit in [0, MAX_PAGE + 1] {
        assert_eq!(export.page(&r, limit), Err(Error::Limit));
    }
    let first = export.page(&r, 1).unwrap();
    assert_eq!(
        first,
        Page {
            subject: id(1),
            items: vec![Edge::Contact(id(2))],
            more: true
        }
    );
    let last = export.page(&r, 1).unwrap();
    assert_eq!(
        last,
        Page {
            subject: id(1),
            items: vec![Edge::Member(room(1))],
            more: false
        }
    );
    assert_eq!(export.page(&r, 1), Err(Error::Closed));
    let wire = serde_json::to_value([first, last]).unwrap();
    assert_eq!(
        wire,
        serde_json::json!([
            {"subject":id(1),"items":[{"Contact":id(2)}],"more":true},
            {"subject":id(1),"items":[{"Member":room(1)}],"more":false}
        ])
    );
    assert_eq!(s, state);
}

#[test]
fn expired_changed_foreign_or_missing_consent_permanently_closes_the_cursor() {
    let (state, c) = setup();
    let r = read(&state, &c);
    for n in 0..7 {
        let mut export = Export::begin(&r).unwrap();
        assert!(export.page(&r, 1).unwrap().more);
        let mut changed = c.clone();
        let mut other = read(&state, &c);
        match n {
            0 => other.actor = id(2),
            1 => other.source = DomainId([5; 32]),
            2 => other.now = 100,
            3 => other.now = 19,
            4 => other.consent = None,
            5 => {
                changed.epoch += 1;
                other.consent = Some(&changed);
            }
            _ => {
                changed.memberships.clear();
                other.consent = Some(&changed);
            }
        }
        assert_eq!(export.page(&other, 1), Err(Error::Restart));
        assert_eq!(export.page(&r, 1), Err(Error::Closed));
        if n < 3 || n == 4 {
            assert!(matches!(Export::begin(&other), Err(Error::Denied)));
        }
    }
}

#[test]
fn block_and_room_readmission_require_a_new_authorized_graph() {
    let (mut s, mut c) = setup();
    let mut export = Export::begin(&read(&s, &c)).unwrap();
    export.page(&read(&s, &c), 1).unwrap();
    submit(&mut s, 2, Command::Block(id(1)));
    assert_eq!(export.page(&read(&s, &c), 1), Err(Error::Restart));
    submit(&mut s, 1, Command::LeaveRoom(room(1)));
    submit(
        &mut s,
        3,
        Command::Invite {
            room: room(1),
            member: id(1),
        },
    );
    submit(&mut s, 1, Command::AcceptInvite(room(1)));
    assert!(matches!(Export::begin(&read(&s, &c)), Err(Error::Denied)));
    c.source_revision = s.revision();
    c.epoch += 1;
    c.memberships.clear();
    let r = read(&s, &c);
    assert!(Export::begin(&r)
        .unwrap()
        .page(&r, 4)
        .unwrap()
        .items
        .is_empty());
}
