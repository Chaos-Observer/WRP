//! Responses are never evidence merely because they have the right JSON tag.
use crate::{
    asset_service::{decimal, ErrorView},
    clients::asset_client::decision_matches,
    services::account_assets::{Command, Response, PROFILE},
    Result,
};
use wrp_core::account::{AccountCommand as Control, AccountId, AccountOutcome as Outcome};
use wrp_protocol::WorldId;
use wrp_replication::account_assets::MAX_EVENTS;

fn outcome(c: &Control) -> Outcome {
    match c {
        Control::AddDevice { .. } => Outcome::DeviceAdded,
        Control::RevokeDevice { .. } => Outcome::DeviceRevoked,
        Control::ProposeRecovery { .. } => Outcome::RecoveryProposed,
        Control::ApproveRecovery { .. } => Outcome::RecoveryApproved,
        Control::CommitRecovery { .. } => Outcome::RecoveryCommitted,
        Control::CancelRecovery { .. } => Outcome::RecoveryCancelled,
    }
}

pub(super) fn check(
    body: &Command,
    reply: &Response,
    account: AccountId,
    world: WorldId,
    policy: [u8; 32],
) -> Result<()> {
    let valid = match (body, reply) {
        (_, Response::Invalid | Response::Unavailable) => true,
        (_, Response::Rejected(ErrorView::Stale { expected, actual })) => {
            let at = match body {
                Command::Submit(s) => Some(&s.expected_revision),
                Command::Inventory {
                    cursor: Some(c), ..
                } => Some(&c.revision),
                _ => None,
            };
            at == Some(expected)
                && decimal(actual)? <= MAX_EVENTS as u64
                && decimal(expected)? != decimal(actual)?
        }
        (_, Response::Rejected(_)) => true,
        (
            Command::Probe,
            Response::Leader {
                profile,
                world: w,
                account: id,
                policy: p,
            },
        ) => profile == PROFILE && *w == world && *id == account && *p == policy,
        (Command::Access, Response::Access(a)) => {
            a.account == account
                && (a.read || a.spend || a.issue)
                && a.grant.device.0 != [0; 32]
                && a.grant.enrollment.0 != [0; 16]
                && a.grant.epoch <= MAX_EVENTS as u64
        }
        (Command::Control { intent, .. }, Response::Controlled(d)) => {
            let increment = u64::from(matches!(intent.command, Control::CommitRecovery { .. }));
            d.operation == intent.operation
                && d.epoch <= MAX_EVENTS as u64
                && d.outcome == outcome(&intent.command)
                && intent.expected_epoch.checked_add(increment) == Some(d.epoch)
        }
        (Command::Submit(s) | Command::Lookup(s), Response::Confirmed { original, decision }) => {
            s == original.as_ref()
                && s.can_be_confirmed()
                && decimal(&decision.revision)? <= MAX_EVENTS as u64
                && (!matches!(body, Command::Lookup(_)) || decision.replayed)
                && decision_matches(decision, s.operation, &s.expected_revision, &s.action)?
        }
        (Command::Lookup(_), Response::Unconfirmed) => true,
        (Command::Balance { item }, Response::Balance(b)) => {
            b.actor.0 == account.0
                && b.item == *item
                && decimal(&b.revision)? <= MAX_EVENTS as u64
                && decimal(&b.available)?
                    .checked_add(decimal(&b.reserved)?)
                    .is_some()
        }
        (
            Command::Inventory { limit, cursor },
            Response::Inventory {
                account: id,
                revision,
                items,
                next,
            },
        ) => {
            let mut ok = *id == account
                && items.len() <= usize::from(*limit)
                && decimal(revision)? <= MAX_EVENTS as u64
                && items.windows(2).all(|p| p[0].item < p[1].item)
                && cursor.as_ref().is_none_or(|c| {
                    c.revision == *revision && items.first().is_none_or(|i| i.item > c.after)
                });
            for item in items {
                ok &= decimal(&item.available)?
                    .checked_add(decimal(&item.reserved)?)
                    .is_some_and(|sum| sum > 0);
            }
            ok && next.as_ref().is_none_or(|c| {
                c.revision == *revision
                    && c.world == world
                    && c.account == account
                    && c.policy == policy
                    && items.len() == usize::from(*limit)
                    && items.last().is_some_and(|i| i.item == c.after)
            })
        }
        _ => false,
    };
    if !valid {
        return Err("account assets reply does not match request".into());
    }
    Ok(())
}
