//! One Helios region per replicated application. The two regions must be
//! independent groups. Only trusted admission may construct cross entries.
//! Attestor signatures alone never replace a source-final checkpoint.
use crate::application::Application;
use sha2::{Digest, Sha256};
use std::io;
use wrp_core::{
    asset_instance::{AssetInstanceId, DomainId},
    transfer::{Command, Phase, Receipt},
    IdentityId,
};
use wrp_protocol::{
    interop::{Agreement, Pair},
    transfer_proof::SignedTransferReceipt,
};
use wrp_world::{
    seam::{Avatar, Crossing, Entry, Map, Reply, Side, Zone, MAX_ENTRIES},
    BOUNDARY_MM, STEP_MM, TICK_MS,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct Regions;
impl Application for Regions {
    type Request = Entry;
    type Response = Reply;
    type State = Zone;
    const PROFILE: &'static str = "wrp-helios-seam-application/1-candidate";
    const REPLICATION_PROFILE: &'static str = "wrp-helios-seam-raft-quic-alpha/1";
    const DATABASE_ID: i64 = 0x57525244;
    fn apply(state: &mut Zone, entry: Entry) -> Reply {
        state.apply(entry)
    }
    fn noop() -> Reply {
        Reply::Noop
    }
    fn encode(state: &Zone) -> io::Result<Vec<u8>> {
        crate::journal::encode(Self::PROFILE, state.history(), MAX_ENTRIES)
    }
    fn decode_validate(bytes: &[u8]) -> io::Result<Zone> {
        crate::journal::replay(
            bytes,
            Self::PROFILE,
            MAX_ENTRIES,
            |s, e| {
                matches!(
                    Self::apply(s, e),
                    Reply::Recorded {
                        replayed: false,
                        ..
                    }
                )
            },
            Zone::history,
        )
    }
    fn extends_history(state: &Zone, previous: &Zone) -> bool {
        state.history().starts_with(previous.history())
    }
}

pub fn object(a: Avatar) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"wrp-helios-avatar/1-candidate\0");
    hash.update(a.actor.0);
    hash.update(a.position.x.to_be_bytes());
    hash.update(a.position.z.to_be_bytes());
    hash.update(a.generation.to_be_bytes());
    hash.update(a.sequence.to_be_bytes());
    hash.update(a.last_tick.to_be_bytes());
    hash.finalize().into()
}
pub fn mapping(map: Map) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"wrp-helios-west-east/1-candidate\0");
    hash.update(map.world.0);
    hash.update(map.rules);
    hash.update(TICK_MS.to_be_bytes());
    hash.update(BOUNDARY_MM.to_be_bytes());
    hash.update(STEP_MM.to_be_bytes());
    for region in [map.west, map.east] {
        hash.update(region.domain.0);
        hash.update(region.configuration);
        hash.update(region.scene);
        hash.update(region.capacity.to_be_bytes());
    }
    hash.finalize().into()
}
pub fn permission() -> [u8; 32] {
    Sha256::digest(b"wrp-helios-one-avatar-no-inventory/1-candidate").into()
}
pub fn remedy() -> [u8; 32] {
    Sha256::digest(b"wrp-helios-source-abort-before-export/1-candidate").into()
}

pub fn checkpoint(state: &Zone) -> io::Result<[u8; 32]> {
    Ok(Sha256::digest(Regions::encode_checkpoint(state)?).into())
}

/// This is a locally trusted historical read provider, independent of the
/// party delivering a receipt. It must establish finality for the named
/// domain, exact configuration and state under the agreed fault model.
pub trait Finality {
    fn confirmed(
        &self,
        domain: DomainId,
        configuration: [u8; 32],
        checkpoint: [u8; 32],
    ) -> Option<&Zone>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Binding,
    Authority,
    Freshness,
    Evidence,
    MissingFinality,
}

pub struct Handoff<'a> {
    terms: &'a Agreement,
    layout: Map,
    snapshot: Avatar,
}

impl<'a> Handoff<'a> {
    pub fn review(terms: &'a Agreement, layout: Map, snapshot: Avatar) -> Result<Self, Error> {
        let t = terms.terms();
        let c = terms.contract();
        if !layout.valid()
            || c.source != layout.west.domain
            || c.target != layout.east.domain
            || c.source_configuration != layout.west.configuration
            || c.target_configuration != layout.east.configuration
            || t.domains.source.rules != layout.rules
            || t.domains.target.rules != layout.rules
            || c.asset != AssetInstanceId(snapshot.actor.0)
            || c.beneficiary != snapshot.actor
            || snapshot.position.x != BOUNDARY_MM
            || !(-BOUNDARY_MM..=BOUNDARY_MM).contains(&snapshot.position.z)
            || snapshot.generation != 1
            || snapshot.generation != c.generation
            || snapshot.sequence == 0
            || t.object != object(snapshot)
            || t.mapping != mapping(layout)
            || t.permissions != permission()
            || t.remedy != remedy()
        {
            return Err(Error::Binding);
        }
        Ok(Self {
            terms,
            layout,
            snapshot,
        })
    }
    fn entry(&self, change: Command) -> Entry {
        Entry::Cross(Box::new(Crossing {
            snapshot: self.snapshot,
            change,
        }))
    }

    /// Actor is authenticated by the source. Admission must order the
    /// generated entry through this exact domain's current replicated group.
    pub fn lock(
        &self,
        source: &Zone,
        actor: IdentityId,
        current: Pair,
        now: u64,
    ) -> Result<Entry, Error> {
        if source.layout() != Some((self.layout, Side::West))
            || actor != self.snapshot.actor
            || source.active(actor) != Some(self.snapshot)
        {
            return Err(Error::Authority);
        }
        let c = self
            .terms
            .lock(current, now)
            .map_err(|_| Error::Freshness)?;
        Ok(self.entry(c))
    }

    pub fn abort(&self, source: &Zone, actor: IdentityId) -> Result<Entry, Error> {
        if source.layout() != Some((self.layout, Side::West)) || actor != self.snapshot.actor {
            return Err(Error::Authority);
        }
        let c = self
            .terms
            .abort(source.transfers())
            .map_err(|_| Error::Authority)?;
        Ok(self.entry(c))
    }

    fn remote(&self, r: &Receipt) -> Result<(Side, Side), Error> {
        if r.contract != *self.terms.contract() {
            return Err(Error::Binding);
        }
        match r.phase {
            Phase::Locked | Phase::Exported | Phase::Aborted => Ok((Side::West, Side::East)),
            Phase::Prepared => Ok((Side::East, Side::West)),
            _ => Err(Error::Evidence),
        }
    }

    /// Validate the approved mapping, signed phase and independently pinned
    /// final prefix. If any evidence is unavailable there is no new command.
    pub fn advance(
        &self,
        local: &Zone,
        proof: &SignedTransferReceipt,
        current: Option<Pair>,
        now: u64,
        finality: &dyn Finality,
    ) -> Result<Entry, Error> {
        let r = &proof.receipt;
        let (from, to) = self.remote(r)?;
        if local.layout() != Some((self.layout, to)) {
            return Err(Error::Binding);
        }
        let region = self.layout.region(from);
        let change = self
            .terms
            .advance(local.transfers(), proof, proof.checkpoint, current, now)
            .map_err(|_| Error::Evidence)?;
        let state = finality
            .confirmed(region.domain, region.configuration, proof.checkpoint)
            .ok_or(Error::MissingFinality)?;
        if state.layout() != Some((self.layout, from))
            || checkpoint(state).ok() != Some(proof.checkpoint)
            || state.transfers().get(r.contract.transfer) != Some(r)
            || !state.history().iter().any(|e| {
                matches!(e,Entry::Cross(c) if c.snapshot==self.snapshot &&
                match &c.change {
                    Command::Lock(contract)=>contract==&r.contract,
                    Command::Prepare(prior)=>prior.contract==r.contract,
                    _=>false
                })
            })
        {
            return Err(Error::Evidence);
        }
        Ok(self.entry(change))
    }
}
