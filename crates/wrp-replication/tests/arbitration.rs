//! Synthetic, pre-approved jurisdiction through the public application interface.
use wrp_replication as runtime;
#[path = "support/quic.rs"]
mod quic;

use runtime::{application::Application, arbitration::Arbitration as App};
use wrp_core::{arbitration::*, asset_instance::DomainId, IdentityId, OperationId};

fn actor(n: u8) -> IdentityId {
    IdentityId([n; 32])
}
fn mandate() -> Mandate {
    Mandate {
        scope: Scope {
            case: OperationId([1; 16]),
            review_domain: DomainId([2; 32]),
            target_domain: DomainId([3; 32]),
            procedure: [4; 32],
            original_decision: [5; 32],
        },
        parties: [actor(1), actor(2)],
        first_panel: [actor(3), actor(4), actor(5)],
        appeal_panel: [actor(6), actor(7), actor(8)],
        max_units: 10,
    }
}
fn submit(who: u8, rev: u8, action: Action) -> Entry {
    Entry::Submit(Intent {
        scope: mandate().scope,
        actor: actor(who),
        operation: OperationId([rev; 16]),
        expected_revision: u64::from(rev),
        action,
    })
}
fn evidence(reference: u8) -> Action {
    Action::SubmitEvidence {
        reference: [reference; 32],
        disclosure: Disclosure::SubmitterAndPanel,
    }
}
fn award(units: u64) -> Remedy {
    Remedy::Compensation {
        beneficiary: actor(1),
        units,
    }
}

fn trace() -> Vec<Entry> {
    use Action::*;
    vec![
        Entry::Register(mandate()),
        submit(1, 1, Consent),
        submit(2, 2, Consent),
        submit(1, 3, evidence(11)),
        submit(3, 4, Vote(award(10))),
        submit(3, 5, Recuse),
        submit(4, 6, Vote(award(10))),
        submit(5, 7, Vote(award(10))),
        submit(2, 8, Appeal),
        submit(2, 9, evidence(12)),
        submit(6, 10, Vote(award(4))),
        submit(7, 11, Vote(award(4))),
        submit(1, 12, ProposeRepair),
    ]
}

fn apply(entries: &[Entry]) -> CaseFile {
    let mut case = CaseFile::default();
    for &entry in entries {
        assert!(matches!(
            case.apply(entry),
            Reply::Recorded {
                replayed: false,
                ..
            }
        ));
    }
    case
}

fn reject(case: &mut CaseFile, entry: Entry, error: Refusal) {
    let before = case.clone();
    assert_eq!(case.apply(entry), Reply::Refused(error));
    assert_eq!(case, &before);
}

#[test]
fn rejects_conflicting_jurisdiction_missing_consent_and_unauthorized_disclosure() {
    use Action::*;
    use Refusal::*;
    for field in 0..6 {
        let mut m = mandate();
        match field {
            0 => m.first_panel[0] = m.parties[0],
            1 => m.appeal_panel[0] = m.first_panel[0],
            2 => m.parties[1] = m.parties[0],
            3 => m.scope.procedure = [0; 32],
            4 => m.max_units = 0,
            _ => m.scope.original_decision = [0; 32],
        }
        reject(&mut CaseFile::default(), Entry::Register(m), Jurisdiction);
    }
    let entries = trace();
    let mut case = apply(&entries[..2]);
    reject(&mut case, submit(1, 2, evidence(22)), WrongStage);
    reject(&mut case, submit(1, 2, Consent), Conflict);
    reject(&mut case, submit(3, 2, Consent), Unauthorized);
    let Entry::Submit(mut foreign) = entries[2] else {
        panic!()
    };
    foreign.scope.target_domain = DomainId([90; 32]);
    reject(&mut case, Entry::Submit(foreign), Jurisdiction);
    let mut case = apply(&entries[..3]);
    reject(&mut case, submit(3, 3, Vote(award(1))), InvalidEvidence);
    let case = apply(&entries[..4]);
    assert_eq!(case.visible_evidence(actor(1)).unwrap(), vec![[11; 32]]);
    assert!(case.visible_evidence(actor(2)).unwrap().is_empty());
    assert_eq!(case.visible_evidence(actor(3)).unwrap(), vec![[11; 32]]);
    assert_eq!(case.visible_evidence(actor(7)), Err(Unauthorized));
    assert_eq!(case.visible_evidence(actor(9)), Err(Unauthorized));
}

#[test]
fn recusal_never_lowers_threshold_and_appeal_is_independent() {
    use Action::*;
    use Refusal::*;
    let entries = trace();
    let mut case = apply(&entries[..4]);
    reject(&mut case, submit(3, 4, Vote(award(11))), OutsideRemedy);
    reject(&mut case, submit(1, 4, Vote(award(5))), Unauthorized);
    let mut case = apply(&entries[..5]);
    reject(&mut case, submit(1, 5, evidence(12)), WrongStage);
    reject(&mut case, submit(3, 5, Vote(award(5))), Conflict);
    let mut case = apply(&entries[..6]);
    assert_eq!(case.visible_evidence(actor(3)), Err(Unauthorized));
    reject(&mut case, submit(3, 6, Vote(award(10))), Unauthorized);
    let mut case = apply(&entries[..7]);
    reject(&mut case, submit(2, 7, Appeal), WrongStage);
    let mut case = apply(&entries[..8]);
    reject(&mut case, submit(1, 8, ProposeRepair), WrongStage);
    let mut case = apply(&entries[..9]);
    reject(&mut case, submit(4, 9, Vote(award(4))), Unauthorized);
    assert_eq!(case.visible_evidence(actor(4)), Err(Unauthorized));
    let mut case = apply(&entries[..12]);
    reject(&mut case, submit(2, 12, Appeal), WrongStage);
    reject(&mut case, submit(2, 12, ProposeRepair), Unauthorized);
}

#[test]
fn bilateral_acceptance_and_capacity_leave_room_to_close_the_case() {
    use Action::*;
    let mut case = apply(&trace()[..3]);
    for n in 0..8 {
        assert!(matches!(
            case.apply(submit(1, 3 + n, evidence(n + 1))),
            Reply::Recorded { .. }
        ));
    }
    reject(&mut case, submit(1, 11, evidence(9)), Refusal::Capacity);
    for cmd in [
        submit(3, 11, Vote(award(1))),
        submit(4, 12, Vote(award(1))),
        submit(1, 13, Accept),
    ] {
        assert!(matches!(case.apply(cmd), Reply::Recorded { .. }));
    }
    reject(&mut case, submit(1, 14, Appeal), Refusal::Unauthorized);
    assert!(matches!(
        case.apply(submit(2, 14, Accept)),
        Reply::Recorded { receipt, .. } if matches!(receipt.stage, Stage::Final(_)) && !receipt.appeal
    ));
    assert!(matches!(
        case.apply(submit(1, 15, ProposeRepair)),
        Reply::Recorded { .. }
    ));
}

#[test]
fn replay_preserves_original_proposal_and_rejects_malformed_history() {
    let entries = trace();
    let case = apply(&entries);
    let bytes = App::encode(&case).unwrap();
    let mut restored = App::decode_validate(&bytes).unwrap();
    let reply = restored.apply(entries[12]);
    let Reply::Recorded {
        receipt,
        replayed: true,
    } = reply
    else {
        panic!()
    };
    let proposal = receipt.proposal.unwrap();
    assert_eq!(proposal.scope, mandate().scope);
    assert_eq!(proposal.units, 4);
    assert_eq!(proposal.beneficiary, actor(1));
    assert_eq!(restored, case);
    reject(
        &mut restored,
        submit(1, 13, Action::ProposeRepair),
        Refusal::Conflict,
    );
    reject(
        &mut restored,
        submit(1, 12, Action::Appeal),
        Refusal::Conflict,
    );
    assert!(!App::extends_history(&apply(&entries[..12]), &case));
    let mut duplicate = entries.clone();
    duplicate.push(entries[12]);
    let mut departed = entries.clone();
    departed[3] = submit(9, 3, evidence(11));
    for malformed in [
        postcard::to_stdvec(&(App::PROFILE, duplicate)).unwrap(),
        postcard::to_stdvec(&(App::PROFILE, departed)).unwrap(),
        postcard::to_stdvec(&("foreign", entries)).unwrap(),
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.as_slice(), &[1]].concat(),
    ] {
        assert!(App::decode_validate(&malformed).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn real_quic_voters_recover_the_same_appeal_and_one_repair_proposal() {
    let entries = trace();
    let mut batches: Vec<_> = entries[..12].iter().map(|&entry| vec![entry]).collect();
    batches.push(vec![entries[12], entries[12]]);
    batches.push(vec![submit(1, 13, Action::ProposeRepair)]);
    let results = quic::exercise_batches::<App>(batches).await;
    assert_eq!(results.len(), 15);
    let Reply::Recorded {
        receipt,
        replayed: false,
    } = &results[12]
    else {
        panic!()
    };
    assert_eq!(
        results[13],
        Reply::Recorded {
            receipt: receipt.clone(),
            replayed: true
        }
    );
    assert_eq!(results[14], Reply::Refused(Refusal::Conflict));
    assert_eq!(receipt.proposal.unwrap().units, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn minority_of_one_reviewer_cannot_turn_recusals_into_finality() {
    use Action::*;
    let mut entries = trace()[..4].to_vec();
    entries.extend([
        submit(3, 4, Recuse),
        submit(4, 5, Recuse),
        submit(5, 6, Vote(award(5))),
        submit(1, 7, ProposeRepair),
    ]);
    let mut case = apply(&entries[..7]);
    reject(&mut case, entries[7], Refusal::WrongStage);
    quic::exercise::<App>(entries).await;
}

#[test]
fn registration_is_idempotent_and_repair_is_bound_to_one_target_decision() {
    let entries = trace();
    let mut case = apply(&entries);
    let before = case.clone();
    assert!(matches!(
        case.apply(entries[0]),
        Reply::Recorded {replayed:true, receipt} if receipt.revision==1 && receipt.stage==Stage::AwaitingConsent && receipt.proposal.is_none()
    ));
    assert_eq!(before, case);
    let mut alternate = mandate();
    alternate.scope.case = OperationId([101; 16]);
    reject(&mut case, Entry::Register(alternate), Refusal::Jurisdiction);
    let Reply::Recorded { receipt, .. } = case.apply(entries[12]) else {
        panic!()
    };
    let p = receipt.proposal.unwrap();
    let target = mandate().scope.target_domain;
    let key = p.check_target(target, &mandate(), &receipt).unwrap();
    assert_eq!(
        p.check_target(mandate().scope.review_domain, &mandate(), &receipt),
        Err(Refusal::Jurisdiction)
    );
    assert_eq!(
        p.check_target(target, &alternate, &receipt),
        Err(Refusal::Jurisdiction)
    );
    let mut changed = p;
    changed.units += 1;
    assert_eq!(
        changed.check_target(target, &mandate(), &receipt),
        Err(Refusal::Conflict)
    );
    changed.units = 11;
    assert_eq!(
        changed.check_target(target, &mandate(), &receipt),
        Err(Refusal::OutsideRemedy)
    );
    let mut later_case = p;
    later_case.scope = alternate.scope;
    let latter = Receipt {
        proposal: Some(later_case),
        ..*receipt
    };
    assert_eq!(
        later_case
            .check_target(target, &alternate, &latter)
            .unwrap(),
        key
    );
}
