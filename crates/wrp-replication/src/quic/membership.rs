//! Opt-in, bounded crash-fault membership over a fixed authenticated peer pool.
//! Enrollment allows receipt of private replica data. Only the installed Raft
//! membership grants a vote. Neither role is a user or an operator credential.
//! Existing fixed-membership service policies are never upgraded implicitly.
use super::{ApplicationNetwork, ApplicationNode};
use crate::{application::Application, invalid, store::ApplicationStore, LogId};
use openraft::async_runtime::WatchReceiver;
use openraft::{raft::ReadPolicy, BasicNode, ChangeMembers, Config, Precondition};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use wrp_protocol::membership::{Edit, Governors, Position, Signature, Statement};

pub type Seats = BTreeSet<u64>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enrollment {
    /// Pinned reference to the operator-approved governance verifier/terms.
    pub governance: Governors,
    pub genesis: Seats,
}

/// Separate network policy, tied to the application, cluster, enrolled
/// certificates, initial voters and governance. Both endpoint directions
/// must use the same policy.
#[derive(Clone)]
pub struct ManagedNetwork<A: Application> {
    network: ApplicationNetwork<A>,
    enrollment: Enrollment,
}

impl<A: Application> ManagedNetwork<A> {
    pub fn new(network: ApplicationNetwork<A>, enrollment: Enrollment) -> io::Result<Self> {
        if network.cluster == [0; 32]
            || enrollment.genesis.len() < 3
            || !enrollment
                .genesis
                .iter()
                .all(|id| network.peers.contains_key(id))
        {
            return Err(invalid("invalid managed membership genesis"));
        }
        let profile = crate::encode(&(
            "wrp-managed-seats/1-candidate",
            A::PROFILE,
            A::REPLICATION_PROFILE,
            network.cluster,
            enrollment.governance.commitment(),
            &enrollment.genesis,
        ))?;
        Ok(Self {
            network: network.with_governance_policy(&profile)?,
            enrollment,
        })
    }

    pub async fn start(
        &self,
        config: Arc<Config>,
        store: ApplicationStore<A>,
    ) -> io::Result<Group<A>> {
        let raft = self.network.start(config, store).await?;
        Ok(Group {
            raft,
            network: self.clone(),
        })
    }

    pub async fn serve(&self, group: &Group<A>) -> io::Result<()> {
        if self.network.source != group.network.network.source
            || self.network.policy != group.network.network.policy
            || self.network.cluster != group.network.network.cluster
        {
            return Err(invalid("managed instance mismatch"));
        }
        self.network.serve(group.raft.clone()).await
    }
}

#[derive(Clone)]
pub struct Group<A: Application> {
    raft: ApplicationNode<A>,
    network: ManagedNetwork<A>,
}

/// Latest locally applied membership confirmed by a majority read. The full
/// membership log ID identifies the configuration, including its leader term.
/// A joint membership retains both voter sets in their committed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub domain: [u8; 32],
    pub policy: [u8; 32],
    pub epoch: LogId,
    pub voters: Vec<Seats>,
    pub nodes: Seats,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub configuration: Configuration,
    pub applied: LogId,
}

/// One learner addition, or one replacement with that learner. Demotion
/// removes voting rights only. The departing peer remains an authorized
/// private-data replica. Transport removal needs separate re-enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    AddLearner(u64),
    Replace { outgoing: u64, incoming: u64 },
    FinishJoint,
}

/// Input from the trusted governance handler. It must authenticate this full
/// structure, the enrolled policy, exact applied prefix and validity window.
/// Approval is not inferred from the presence of a nonzero reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub reference: [u8; 32],
    pub base: Observation,
    pub change: Change,
}

/// The approved period bounds admission, not the time needed to replicate
/// an admitted change. Operators must maintain a trusted clock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    pub not_before: u64,
    pub expires: u64,
    pub signatures: Vec<Signature>,
}

fn position(log: LogId) -> Position {
    Position {
        term: log.leader_id.term,
        leader: log.leader_id.node_id,
        index: log.index,
    }
}

impl Proposal {
    pub fn statement(&self, not_before: u64, expires: u64) -> Statement {
        let c = &self.base.configuration;
        Statement {
            reference: self.reference,
            domain: c.domain,
            policy: c.policy,
            epoch: position(c.epoch),
            applied: position(self.base.applied),
            voters: c.voters.clone(),
            nodes: c.nodes.clone(),
            edit: match self.change {
                Change::AddLearner(id) => Edit::Learner(id),
                Change::Replace { outgoing, incoming } => Edit::Replace { outgoing, incoming },
                Change::FinishJoint => Edit::FinishJoint,
            },
            not_before,
            expires,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Scope,
    NotApproved,
    Unavailable,
    Stale,
    Unstable,
    NotCaughtUp,
    /// An admitted change could already have committed, including a joint
    /// prefix. Query the original group before considering any further edit.
    Unknown,
}

type Result<T> = std::result::Result<T, Error>;
const DEADLINE: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    proposal: Proposal,
    target: ConfigurationTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigurationTarget {
    pub voters: Seats,
    pub nodes: Seats,
}

impl Prepared {
    pub fn proposal(&self) -> &Proposal {
        &self.proposal
    }
    pub fn target(&self) -> &ConfigurationTarget {
        &self.target
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub proposal: [u8; 32],
    pub previous_epoch: LogId,
    pub activation: LogId,
    pub target: ConfigurationTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    BaseOnly,
    Joint,
    TargetObserved,
    Different,
}

impl Prepared {
    /// Presence of the proposed state says nothing about which caller caused
    /// it. A response lost in transit is not a second authority to change it.
    pub fn observe(&self, current: &Configuration) -> Resolution {
        let base = &self.proposal.base.configuration;
        if base == current {
            return Resolution::BaseOnly;
        }
        if current.domain != base.domain
            || current.policy != base.policy
            || current.epoch.index <= base.epoch.index
            || current.nodes != self.target.nodes
        {
            return Resolution::Different;
        }
        if current.voters.as_slice() == std::slice::from_ref(&self.target.voters) {
            Resolution::TargetObserved
        } else if current.voters.len() == 2
            && matches!(self.proposal.change, Change::Replace { .. })
            && current.voters.first() == base.voters.first()
            && current.voters[1] == self.target.voters
        {
            Resolution::Joint
        } else {
            Resolution::Different
        }
    }
}

impl<A: Application> Group<A> {
    /// Only call at first enrollment on one selected genesis voter. Rejoining
    /// nodes resume their original storage and never reset their history.
    pub async fn initialize_genesis(&self) -> Result<()> {
        let initial = &self.network.enrollment.genesis;
        if !initial.contains(&self.network.network.source) {
            return Err(Error::Scope);
        }
        let nodes: BTreeMap<_, _> = initial
            .iter()
            .map(|id| (*id, BasicNode::default()))
            .collect();
        timeout(DEADLINE, self.raft.initialize(nodes))
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)
    }

    pub fn leader_hint(&self) -> bool {
        self.raft.is_leader()
    }

    /// Enrolled, local application ingress only. The host authenticates the
    /// actor and must use the application's original key for unknown results.
    pub async fn submit(&self, request: A::Request) -> Result<A::Response> {
        let result = timeout(DEADLINE, self.raft.client_write(request))
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?;
        Ok(result.data)
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.raft.shutdown().await.map_err(|_| Error::Unavailable)
    }

    pub async fn observe(&self) -> Result<Observation> {
        let barrier = timeout(
            DEADLINE,
            self.raft.ensure_linearizable(ReadPolicy::ReadIndex),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)?;
        let metrics = self.raft.metrics().borrow_watched().clone();
        let membership = &metrics.committed_membership_config;
        let epoch = (*membership.log_id()).ok_or(Error::Unstable)?;
        let applied = metrics.last_applied.ok_or(Error::Unstable)?;
        if !self.raft.is_leader()
            || metrics.membership_config != *membership
            || applied.index < epoch.index
            || applied.index < barrier.index()
            || applied.leader_id != *barrier.committed_leader_id()
        {
            return Err(Error::Unstable);
        }
        Ok(Observation {
            configuration: Configuration {
                domain: self.network.network.cluster,
                policy: self.network.network.policy,
                epoch,
                voters: membership.get_joint_config().clone(),
                nodes: membership.nodes().map(|(id, _)| *id).collect(),
            },
            applied,
        })
    }

    fn authorized(&self, p: &Proposal, approval: &Approval) -> bool {
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        self.network.enrollment.governance.verify(
            &p.statement(approval.not_before, approval.expires),
            &approval.signatures,
            now.as_secs(),
        )
    }

    fn target(&self, p: &Proposal) -> Result<ConfigurationTarget> {
        let base = &p.base.configuration;
        let net = &self.network.network;
        if base.domain != net.cluster || base.policy != net.policy {
            return Err(Error::Scope);
        }
        if p.reference == [0; 32]
            || base.epoch.index > p.base.applied.index
            || base.voters.is_empty()
            || base.voters.len() > 2
            || base.nodes.len() > net.peers.len()
            || !base.nodes.iter().all(|id| net.peers.contains_key(id))
            || !base
                .voters
                .iter()
                .all(|v| v.len() >= 3 && v.is_subset(&base.nodes))
        {
            return Err(Error::Invalid);
        }
        let mut nodes = base.nodes.clone();
        let mut voters = base.voters[0].clone();
        match p.change {
            Change::AddLearner(id)
                if base.voters.len() == 1 && net.peers.contains_key(&id) && nodes.insert(id) => {}
            Change::Replace { outgoing, incoming }
                if base.voters.len() == 1
                    && nodes.contains(&incoming)
                    && outgoing != incoming
                    && voters.remove(&outgoing)
                    && voters.insert(incoming) => {}
            Change::FinishJoint if base.voters.len() == 2 => {
                let target = &base.voters[1];
                if voters.difference(target).count() != 1 || target.difference(&voters).count() != 1
                {
                    return Err(Error::Invalid);
                }
                voters = target.clone();
            }
            _ => return Err(Error::Invalid),
        }
        Ok(ConfigurationTarget { nodes, voters })
    }

    /// Build a local plan against an exact observed prefix. No RPC writes.
    pub fn prepare(&self, proposal: Proposal, approval: &Approval) -> Result<Prepared> {
        let target = self.target(&proposal)?;
        if !self.authorized(&proposal, approval) {
            return Err(Error::NotApproved);
        }
        Ok(Prepared { proposal, target })
    }

    /// Serialize races with OpenRaft membership and log preconditions, not a
    /// local mutex. The joint and uniform entries are produced by OpenRaft.
    /// Any ambiguous result requires another read barrier, never empty genesis.
    pub async fn activate(&self, prepared: &Prepared, approval: &Approval) -> Result<Applied> {
        let p = &prepared.proposal;
        let target = self.target(p)?;
        if target != prepared.target {
            return Err(Error::Scope);
        }
        let current = self.observe().await?;
        if current != p.base {
            return Err(Error::Stale);
        }
        let base = &current.configuration;
        let edit = match p.change {
            Change::AddLearner(id) => {
                ChangeMembers::AddNodes(BTreeMap::from([(id, BasicNode::default())]))
            }
            Change::Replace { incoming, .. } => {
                let metrics = self.raft.metrics().borrow_watched().clone();
                let matched = metrics
                    .replication
                    .as_ref()
                    .and_then(|r| r.get(&incoming))
                    .copied()
                    .flatten();
                // Exact match pins both the log index and its originating term.
                if matched != Some(current.applied) {
                    return Err(Error::NotCaughtUp);
                }
                ChangeMembers::ReplaceAllVoters(target.voters.clone())
            }
            Change::FinishJoint => ChangeMembers::ReplaceAllVoters(target.voters.clone()),
        };
        if !self.authorized(p, approval) {
            return Err(Error::NotApproved);
        }
        let guard = [
            Precondition::CommittedLeaderId {
                committed_leader_id: current.applied.leader_id,
            },
            Precondition::LastMembershipLogId {
                last_membership_log_id: Some(base.epoch),
            },
            Precondition::LastLogId {
                last_log_id: Some(current.applied),
            },
        ];
        let response = timeout(DEADLINE, self.raft.change_membership_if(edit, true, guard))
            .await
            .map_err(|_| Error::Unknown)?
            .map_err(|_| Error::Unknown)?;
        if response.log_id.index <= current.applied.index {
            return Err(Error::Unknown);
        }
        Ok(Applied {
            proposal: p.reference,
            previous_epoch: base.epoch,
            activation: response.log_id,
            target,
        })
    }
}
