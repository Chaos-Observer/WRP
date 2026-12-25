//! Reproducible crossing through two separate ordered histories. The local
//! driver simulates a courier, not a trusted global transaction coordinator.
mod authority;
use super::quorum::Decisions;
use authority::{Authority, ReadIndex};
use serde_json::json;
use std::{
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use wrp_core::{
    asset_instance::DomainId,
    transfer::{Phase, Receipt},
    IdentityId, OperationId,
};
use wrp_node::Result;
use wrp_replication::seam::{Error as GateError, Handoff, Regions};
use wrp_world::{
    seam::{Action, Entry, Error, Map, Region, Reply, Side},
    BOUNDARY_MM,
};
const ACTOR: IdentityId = IdentityId([9; 32]);
type Group = Decisions<Regions>;

fn layout() -> Map {
    let region = |n: u8| Region {
        domain: DomainId([n; 32]),
        configuration: [n + 10; 32],
        scene: [n + 20; 32],
        capacity: 2,
    };
    Map {
        world: DomainId([60; 32]),
        rules: [70; 32],
        west: region(1),
        east: region(2),
    }
}

fn step(side: Side, n: u8, generation: u64, sequence: u64) -> Entry {
    Entry::Input {
        domain: layout().region(side).domain,
        actor: ACTOR,
        op: OperationId([n; 16]),
        tick: u64::from(n),
        action: Action::Step {
            generation,
            sequence,
            x: 1,
            z: 0,
        },
    }
}
async fn accept(group: &mut Group, entry: Entry) -> Result<()> {
    match group.apply(entry).await? {
        Reply::Recorded {
            replayed: false,
            receipt: None,
            ..
        } => Ok(()),
        _ => Err("region_input_not_recorded".into()),
    }
}
async fn advance(group: &mut Group, entry: Entry, phase: Phase) -> Result<Receipt> {
    match group.apply(entry).await? {
        Reply::Recorded {
            replayed: false,
            receipt: Some(r),
            ..
        } if r.phase == phase => Ok(*r),
        _ => Err("crossing_not_recorded".into()),
    }
}
async fn fenced(group: &mut Group, entry: Entry) -> Result<()> {
    if group.apply(entry).await? != Reply::Refused(Error::Fenced) {
        return Err("duplicate_authority".into());
    }
    Ok(())
}

async fn cross(
    west: &mut Group,
    east: &mut Group,
    source: &Authority,
    target: &Authority,
    cancel: bool,
) -> Result<()> {
    let exit = west.state.active(ACTOR).ok_or("missing_source_avatar")?;
    let transfer = OperationId([if cancel { 31 } else { 32 }; 16]);
    let agreement = source.review(target, layout(), exit, transfer)?;
    let pair = agreement.terms().domains;
    let handoff = Handoff::review(&agreement, layout(), exit).map_err(|_| "wrong_mapping")?;
    let lock = handoff
        .lock(&west.state, ACTOR, pair, 10)
        .map_err(|_| "lock_refused")?;
    let locked = advance(west, lock, Phase::Locked).await?;
    fenced(
        west,
        step(Side::West, 11, exit.generation, exit.sequence + 1),
    )
    .await?;
    let proof = source.attest(locked, &west.state)?;
    let prepare = handoff
        .advance(
            &east.state,
            &proof,
            Some(pair),
            12,
            &ReadIndex(Some(&west.state)),
        )
        .map_err(|_| "prepare_refused")?;
    let prepared = advance(east, prepare, Phase::Prepared).await?;
    if east.state.occupied() != 1 || east.state.active(ACTOR).is_some() {
        return Err("bad_reservation".into());
    }
    fenced(east, step(Side::East, 13, 2, exit.sequence + 1)).await?;
    let approval = target.attest(prepared, &east.state)?;
    let finalize = handoff
        .advance(
            &west.state,
            &approval,
            Some(pair),
            14,
            &ReadIndex(Some(&east.state)),
        )
        .map_err(|_| "export_refused")?;
    if cancel {
        let abort = handoff
            .abort(&west.state, ACTOR)
            .map_err(|_| "cancel_refused")?;
        let aborted = advance(west, abort, Phase::Aborted).await?;
        if west.apply(finalize).await? != Reply::Refused(Error::Phase) {
            return Err("late_export".into());
        }
        let proof = source.attest(aborted, &west.state)?;
        let release = handoff
            .advance(
                &east.state,
                &proof,
                None,
                101,
                &ReadIndex(Some(&west.state)),
            )
            .map_err(|_| "release_refused")?;
        advance(east, release, Phase::Released).await?;
        if west.state.active(ACTOR).is_none() || east.state.occupied() != 0 {
            return Err("release_failed".into());
        }
        return Ok(());
    }
    advance(west, finalize, Phase::Exported).await?;
    // Simulate a lost final reply. No new writes to the source are needed.
    west.replace_leader().await?;
    let final_record = west
        .state
        .transfers()
        .get(transfer)
        .ok_or("missing_export")?
        .clone();
    let proof = source.attest(final_record, &west.state)?;
    if !matches!(
        handoff.advance(&east.state, &proof, None, 110, &ReadIndex(None)),
        Err(GateError::MissingFinality)
    ) || west.state.active(ACTOR).is_some()
        || east.state.active(ACTOR).is_some()
    {
        return Err("missing_evidence_not_fenced".into());
    }
    let activation = handoff
        .advance(
            &east.state,
            &proof,
            None,
            110,
            &ReadIndex(Some(&west.state)),
        )
        .map_err(|_| "activation_refused")?;
    let active = advance(east, activation.clone(), Phase::Active).await?;
    if !matches!(east.apply(activation).await?,Reply::Recorded{receipt:Some(old),replayed:true,..} if *old==active)
    {
        return Err("duplicate_activation".into());
    }
    let entered = east.state.active(ACTOR).ok_or("missing_target_avatar")?;
    if entered.position.x != -BOUNDARY_MM
        || entered.position.z != exit.position.z
        || entered.generation != exit.generation + 1
        || entered.sequence != exit.sequence
    {
        return Err("coordinate_mapping".into());
    }
    if east
        .apply(step(Side::East, 15, 1, exit.sequence + 1))
        .await?
        != Reply::Refused(Error::Stale)
    {
        return Err("old_generation".into());
    }
    accept(east, step(Side::East, 16, 2, exit.sequence + 1)).await
}

async fn exercise(bind: Option<SocketAddr>) -> Result<serde_json::Value> {
    let temp = super::workspace("wrp-cross-")?;
    let map = layout();
    let source = Authority::new(map.west, map.rules)?;
    let target = Authority::new(map.east, map.rules)?;
    let catalog = wrp_node::runtime::assembly::catalog()?;
    let workflow = catalog
        .workflows()
        .find(|w| w.id == "region-handoff")
        .ok_or("missing_handoff_workflow")?;
    let assignments =
        [("source", &source), ("destination", &target)].map(|(participant, authority)| {
            wrp_framework::DomainAssignment {
                participant,
                domain: "primary",
                scope: wrp_framework::lifecycle::DomainScope {
                    domain: authority.domain.id.0,
                    configuration_epoch: authority.domain.epoch,
                    rules_version: 1,
                    storage_version: 1,
                },
            }
        });
    workflow.verify_domains(&assignments)?;
    let mut west = Group::open(bind, map.west.domain.0, temp.path()).await?;
    let mut east = Group::open(bind, map.east.domain.0, temp.path()).await?;
    for (group, side) in [(&mut west, Side::West), (&mut east, Side::East)] {
        accept(
            group,
            Entry::Open {
                layout: Box::new(map),
                side,
            },
        )
        .await?;
    }
    accept(
        &mut west,
        Entry::Input {
            domain: map.west.domain,
            actor: ACTOR,
            op: OperationId([1; 16]),
            tick: 1,
            action: Action::Enter,
        },
    )
    .await?;
    accept(&mut west, step(Side::West, 2, 1, 1)).await?;
    for cancel in [true, false] {
        Box::pin(cross(&mut west, &mut east, &source, &target, cancel)).await?;
        west.checkpoint()?;
        east.checkpoint()?;
    }
    if west.state.occupied() != 0
        || east.state.occupied() != 1
        || east.state.active(ACTOR).is_none()
    {
        return Err("custody_failed".into());
    }
    west.finish().await?;
    east.finish().await?;
    temp.close()?;
    Ok(json!({
        "schema":"wrp-region-crossing/1-candidate",
        "scope":if bind.is_some(){"single_process_loopback_quorums"}else{"single_process_synthetic"},
        "physical_hosts":1,"operators":1,"portal_required":false,"public_reachability_tested":false,
        "replication":bind.map(|address|json!({"family":if address.is_ipv6(){"ipv6"}else{"ipv4"},
            "transport":"QUIC","domains":2,"voters":6,"source_leader_replaced":true,"stores_reopened":6})),
        "domain_scopes_checked":true,"cancelled_and_released":true,"late_export_rejected":true,"missing_finality_fenced":true,
        "completed_after_expiry":true,"active_regions":1,"generation":2,
        "activation_replay_checked":true,"old_generation_rejected":true,
        "limits":["synthetic_governance","in_process_evidence","one_way_adjacent_regions","no_inventory_transfer"]
    }))
}

pub(super) async fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let ip = match args.next() {
        Some(s) if s == "--quorum-ipv6" => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Some(s) if s == "--quorum-ipv4" => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        None => None,
        _ => return Err("invalid_options".into()),
    };
    if args.next().is_some() {
        return Err("invalid_options".into());
    }
    let bind = ip
        .map(|ip| super::cluster::choose_interface(Some(ip)))
        .transpose()?;
    let outcome = tokio::time::timeout(Duration::from_secs(120), Box::pin(exercise(bind)))
        .await
        .map_err(|_| "cross_timeout")??;
    println!("{outcome}");
    Ok(())
}
