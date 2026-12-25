//! In-memory consent and opaque-envelope model. The host MUST authenticate the
//! actor before apply/read, verify protocol envelopes and persist decisions.
//! This crate implements no encryption, MLS, signatures, federation or delivery.
pub mod checkpoint;
pub mod community;
pub mod export;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub use wrp_core::IdentityId;
use wrp_core::OperationId;

pub const MAX_OPERATIONS: usize = 4096;
pub const MAX_RELATIONSHIPS: usize = 4096;
pub const MAX_ROOMS: usize = 64;
pub const MAX_ROOM_MEMBERS: usize = 64;
pub const MAX_MESSAGES: usize = 1024;
pub const MAX_ENVELOPE_BYTES: usize = 65536;
pub const MAX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PAGE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct RoomId(pub [u8; 16]);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    Follow(IdentityId),
    Unfollow(IdentityId),
    Block(IdentityId),
    Unblock(IdentityId),
    CreateRoom(RoomId),
    Invite { room: RoomId, member: IdentityId },
    AcceptInvite(RoomId),
    LeaveRoom(RoomId),
    RemoveMember { room: RoomId, member: IdentityId },
    Direct { to: IdentityId, envelope: Vec<u8> },
    Post { room: RoomId, envelope: Vec<u8> },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub operation: OperationId,
    pub actor: IdentityId,
    pub expected_revision: u64,
    pub command: Command,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub revision: u64,
    pub message_cursor: Option<u64>,
    pub replayed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Error {
    Conflict,
    StaleRevision,
    Capacity,
    Forbidden,
    MissingRoom,
    DuplicateRoom,
    InvalidEnvelope,
    InvalidCursor,
    PageTooLarge,
    InvalidAction,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Audience {
    Direct(IdentityId),
    Room(RoomId),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub cursor: u64,
    pub sender: IdentityId,
    pub audience: Audience,
    pub envelope: Vec<u8>,
}

/// Cursor tracks examined records, including records filtered for privacy.
/// It is a local queue position, never a delivery/read receipt or global clock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub cursor: u64,
    pub messages: Vec<Message>,
    pub bytes: usize,
}

/// A mailbox scope is authenticated by the host's actor binding, never by a
/// caller-supplied identity alone. Room generations change on every admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MailboxScope {
    Direct,
    Room(RoomId),
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxCursor {
    pub actor: IdentityId,
    pub scope: MailboxScope,
    pub generation: u64,
    pub position: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxMessage {
    pub position: u64,
    pub sender: IdentityId,
    pub audience: Audience,
    pub envelope: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxPage {
    pub cursor: MailboxCursor,
    pub messages: Vec<MailboxMessage>,
    pub bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Membership {
    admitted_after: u64,
    generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Room {
    owner: IdentityId,
    generation: u64,
    members: BTreeMap<IdentityId, Membership>,
    invited: BTreeSet<IdentityId>,
}

/// Actor-private projection. The caller must authenticate the actor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipView {
    pub target: IdentityId,
    pub following: bool,
    pub blocked: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RoomRole {
    Owner,
    Member,
    Invited,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SocialState {
    revision: u64,
    follows: BTreeSet<(IdentityId, IdentityId)>,
    blocks: BTreeSet<(IdentityId, IdentityId)>,
    rooms: BTreeMap<RoomId, Room>,
    messages: Vec<Message>,
    queued_bytes: usize,
    operations: BTreeMap<(IdentityId, OperationId), (Intent, Decision)>,
}

impl SocialState {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Only use after binding actor to an authenticated device. The returned
    /// internal revision and global message cursor are local diagnostics.
    pub fn lookup(&self, actor: IdentityId, operation: OperationId) -> Option<Decision> {
        self.operations
            .get(&(actor, operation))
            .map(|(_, decision)| decision.clone())
    }
    pub fn accepted_intent(&self, revision: u64) -> Option<Intent> {
        self.operations
            .values()
            .find(|(_, decision)| decision.revision == revision)
            .map(|(intent, _)| intent.clone())
    }
    /// Admission-ordered social commands do not need a caller-visible global
    /// revision. Identical retries reuse the original intent's revision.
    /// Object-conditional changes need a separately versioned API.
    pub fn submit(
        &mut self,
        actor: IdentityId,
        operation: OperationId,
        command: Command,
    ) -> Result<Decision, Error> {
        let expected_revision = self
            .operations
            .get(&(actor, operation))
            .map_or(self.revision, |(intent, _)| intent.expected_revision);
        self.apply(Intent {
            actor,
            operation,
            expected_revision,
            command,
        })
    }
    pub fn follows(&self, actor: IdentityId, target: IdentityId) -> bool {
        self.follows.contains(&(actor, target))
    }
    pub fn is_member(&self, room: RoomId, actor: IdentityId) -> bool {
        self.rooms
            .get(&room)
            .is_some_and(|room| room.members.contains_key(&actor))
    }
    /// Reveals only the actor's outgoing choices, never the target's choices.
    pub fn relationship(&self, actor: IdentityId, target: IdentityId) -> RelationshipView {
        RelationshipView {
            target,
            following: self.follows.contains(&(actor, target)),
            blocked: self.blocks.contains(&(actor, target)),
        }
    }
    /// Missing and inaccessible rooms share one error to prevent enumeration.
    pub fn room_role(&self, actor: IdentityId, id: RoomId) -> Result<RoomRole, Error> {
        let room = self.rooms.get(&id).ok_or(Error::Forbidden)?;
        if actor == room.owner {
            Ok(RoomRole::Owner)
        } else if room.members.contains_key(&actor) {
            Ok(RoomRole::Member)
        } else if room.invited.contains(&actor) && !self.blocked(actor, room.owner) {
            Ok(RoomRole::Invited)
        } else {
            Err(Error::Forbidden)
        }
    }
    fn blocked(&self, a: IdentityId, b: IdentityId) -> bool {
        self.blocks.contains(&(a, b)) || self.blocks.contains(&(b, a))
    }

    pub fn apply(&mut self, intent: Intent) -> Result<Decision, Error> {
        let key = (intent.actor, intent.operation);
        if let Some((previous, decision)) = self.operations.get(&key) {
            if previous != &intent {
                return Err(Error::Conflict);
            }
            let mut replay = decision.clone();
            replay.replayed = true;
            return Ok(replay);
        }
        if intent.expected_revision != self.revision {
            return Err(Error::StaleRevision);
        }
        if self.operations.len() >= MAX_OPERATIONS {
            return Err(Error::Capacity);
        }
        let mut candidate = self.clone();
        let cursor = candidate.execute(intent.actor, &intent.command)?;
        candidate.revision = candidate.revision.checked_add(1).ok_or(Error::Capacity)?;
        let decision = Decision {
            revision: candidate.revision,
            message_cursor: cursor,
            replayed: false,
        };
        candidate.operations.insert(key, (intent, decision.clone()));
        *self = candidate;
        Ok(decision)
    }

    fn execute(&mut self, actor: IdentityId, command: &Command) -> Result<Option<u64>, Error> {
        match command {
            Command::Follow(target) => {
                if actor == *target {
                    return Err(Error::InvalidAction);
                }
                if self.blocked(actor, *target) {
                    return Err(Error::Forbidden);
                }
                if !self.follows.contains(&(actor, *target))
                    && self.follows.len() >= MAX_RELATIONSHIPS
                {
                    return Err(Error::Capacity);
                }
                self.follows.insert((actor, *target));
            }
            Command::Unfollow(target) => {
                self.follows.remove(&(actor, *target));
            }
            Command::Block(target) => {
                if actor == *target {
                    return Err(Error::InvalidAction);
                }
                if !self.blocks.contains(&(actor, *target))
                    && self.blocks.len() >= MAX_RELATIONSHIPS
                {
                    return Err(Error::Capacity);
                }
                self.blocks.insert((actor, *target));
                self.follows.remove(&(actor, *target));
                self.follows.remove(&(*target, actor));
            }
            Command::Unblock(target) => {
                self.blocks.remove(&(actor, *target));
            }
            Command::CreateRoom(id) => {
                if self.rooms.contains_key(id) {
                    return Err(Error::DuplicateRoom);
                }
                if self.rooms.len() >= MAX_ROOMS {
                    return Err(Error::Capacity);
                }
                self.rooms.insert(
                    *id,
                    Room {
                        owner: actor,
                        generation: 1,
                        members: BTreeMap::from([(
                            actor,
                            Membership {
                                admitted_after: self.messages.len() as u64,
                                generation: 1,
                            },
                        )]),
                        invited: BTreeSet::new(),
                    },
                );
            }
            Command::Invite { room, member } => {
                if self.blocked(actor, *member) {
                    return Err(Error::Forbidden);
                }
                let room = self.rooms.get_mut(room).ok_or(Error::MissingRoom)?;
                if room.owner != actor {
                    return Err(Error::Forbidden);
                }
                if room.members.contains_key(member) {
                    return Err(Error::InvalidAction);
                }
                if !room.invited.contains(member)
                    && room.invited.len() + room.members.len() >= MAX_ROOM_MEMBERS
                {
                    return Err(Error::Capacity);
                }
                room.invited.insert(*member);
            }
            Command::AcceptInvite(id) => {
                let room = self.rooms.get(id).ok_or(Error::MissingRoom)?;
                if self.blocked(actor, room.owner) {
                    return Err(Error::Forbidden);
                }
                let room = self.rooms.get_mut(id).ok_or(Error::MissingRoom)?;
                if !room.invited.remove(&actor) {
                    return Err(Error::Forbidden);
                }
                room.generation = room.generation.checked_add(1).ok_or(Error::Capacity)?;
                room.members.insert(
                    actor,
                    Membership {
                        admitted_after: self.messages.len() as u64,
                        generation: room.generation,
                    },
                );
            }
            Command::LeaveRoom(id) => {
                let room = self.rooms.get_mut(id).ok_or(Error::MissingRoom)?;
                if actor == room.owner {
                    return Err(Error::InvalidAction);
                }
                if room.members.remove(&actor).is_none() && !room.invited.remove(&actor) {
                    return Err(Error::Forbidden);
                }
            }
            Command::RemoveMember { room, member } => {
                let room = self.rooms.get_mut(room).ok_or(Error::MissingRoom)?;
                if room.owner != actor || *member == actor {
                    return Err(Error::Forbidden);
                }
                room.members.remove(member);
                room.invited.remove(member);
            }
            Command::Direct { to, envelope } => {
                if self.blocked(actor, *to) || !self.follows(*to, actor) {
                    return Err(Error::Forbidden);
                }
                return self.enqueue(actor, Audience::Direct(*to), envelope);
            }
            Command::Post { room, envelope } => {
                if !self.is_member(*room, actor) {
                    return Err(Error::Forbidden);
                }
                return self.enqueue(actor, Audience::Room(*room), envelope);
            }
        }
        Ok(None)
    }

    fn enqueue(
        &mut self,
        sender: IdentityId,
        audience: Audience,
        envelope: &[u8],
    ) -> Result<Option<u64>, Error> {
        if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::InvalidEnvelope);
        }
        if self.messages.len() >= MAX_MESSAGES
            || self.queued_bytes + envelope.len() > MAX_QUEUE_BYTES
        {
            return Err(Error::Capacity);
        }
        let cursor = self.messages.len() as u64 + 1;
        self.messages.push(Message {
            cursor,
            sender,
            audience,
            envelope: envelope.to_vec(),
        });
        self.queued_bytes += envelope.len();
        Ok(Some(cursor))
    }

    /// Read a mailbox without exposing global queue offsets. Limits count
    /// only records in this actor's direct mailbox or current room admission.
    /// Authentication and cursor confidentiality are the host's responsibility.
    pub fn read_mailbox(
        &self,
        actor: IdentityId,
        scope: MailboxScope,
        cursor: Option<&MailboxCursor>,
        limit: usize,
    ) -> Result<MailboxPage, Error> {
        if limit == 0 || limit > 100 {
            return Err(Error::InvalidCursor);
        }
        let membership = match scope {
            MailboxScope::Direct => None,
            MailboxScope::Room(id) => Some(
                self.rooms
                    .get(&id)
                    .and_then(|room| room.members.get(&actor))
                    .ok_or(Error::Forbidden)?,
            ),
        };
        let generation = membership.map_or(0, |member| member.generation);
        let after = if let Some(cursor) = cursor {
            if cursor.actor != actor || cursor.scope != scope || cursor.generation != generation {
                return Err(Error::InvalidCursor);
            }
            cursor.position
        } else {
            0
        };
        let messages: Vec<_> = self
            .messages
            .iter()
            .filter(|message| match (&message.audience, scope) {
                (Audience::Direct(to), MailboxScope::Direct) => {
                    *to == actor || message.sender == actor
                }
                (Audience::Room(id), MailboxScope::Room(room)) => {
                    *id == room
                        && message.cursor
                            > membership
                                .expect("room membership was checked")
                                .admitted_after
                }
                _ => false,
            })
            .collect();
        if after > messages.len() as u64 {
            return Err(Error::InvalidCursor);
        }
        let mut page = MailboxPage {
            cursor: MailboxCursor {
                actor,
                scope,
                generation,
                position: after,
            },
            messages: Vec::new(),
            bytes: 0,
        };
        for (offset, message) in messages.iter().enumerate().skip(after as usize).take(limit) {
            let position = offset as u64 + 1;
            if !self.blocked(actor, message.sender) {
                if page.bytes + message.envelope.len() > MAX_PAGE_BYTES {
                    break;
                }
                page.bytes += message.envelope.len();
                page.messages.push(MailboxMessage {
                    position,
                    sender: message.sender,
                    audience: message.audience.clone(),
                    envelope: message.envelope.clone(),
                });
            }
            page.cursor.position = position;
        }
        Ok(page)
    }

    /// Current authorization is enforced on every call. A removed member cannot
    /// fetch history. New and returning members start after their latest admission.
    /// This cannot erase plaintext or keys already held by devices. The global
    /// scan cursor leaks aggregate activity and is not a public inbox contract.
    pub fn read(
        &self,
        actor: IdentityId,
        room: Option<RoomId>,
        after: u64,
        limit: usize,
    ) -> Result<Page, Error> {
        if limit == 0 || limit > 100 || after > self.messages.len() as u64 {
            return Err(Error::InvalidCursor);
        }
        let admitted_after = if let Some(room) = room {
            Some(
                self.rooms
                    .get(&room)
                    .and_then(|room| room.members.get(&actor))
                    .ok_or(Error::Forbidden)?
                    .admitted_after,
            )
        } else {
            None
        };
        let mut page = Page {
            cursor: after,
            messages: Vec::new(),
            bytes: 0,
        };
        for message in self.messages.iter().skip(after as usize).take(limit) {
            let visible = match (&message.audience, room) {
                (Audience::Direct(to), None) => *to == actor || message.sender == actor,
                (Audience::Room(id), Some(room)) => {
                    *id == room && message.cursor > admitted_after.unwrap_or(u64::MAX)
                }
                _ => false,
            };
            if visible && !self.blocked(actor, message.sender) {
                if page.bytes + message.envelope.len() > MAX_PAGE_BYTES {
                    break;
                }
                page.bytes += message.envelope.len();
                page.messages.push(message.clone());
            }
            page.cursor = message.cursor;
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(value: u8) -> IdentityId {
        IdentityId([value; 32])
    }
    fn room() -> RoomId {
        RoomId([1; 16])
    }
    fn request(state: &SocialState, op: u8, actor: u8, command: Command) -> Intent {
        Intent {
            operation: OperationId([op; 16]),
            actor: id(actor),
            expected_revision: state.revision(),
            command,
        }
    }
    fn apply(
        state: &mut SocialState,
        op: u8,
        actor: u8,
        command: Command,
    ) -> Result<Decision, Error> {
        state.apply(request(state, op, actor, command))
    }
    #[test]
    fn direct_message_requires_recipient_consent_and_blocks_apply_immediately() {
        let mut state = SocialState::default();
        let message = Command::Direct {
            to: id(2),
            envelope: vec![1, 2, 3],
        };
        assert_eq!(
            apply(&mut state, 1, 1, message.clone()),
            Err(Error::Forbidden)
        );
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        let send = request(&state, 2, 1, message.clone());
        state.apply(send.clone()).unwrap();
        assert_eq!(state.read(id(2), None, 0, 10).unwrap().messages.len(), 1);
        apply(&mut state, 2, 2, Command::Block(id(1))).unwrap();
        assert!(!state.follows(id(2), id(1)));
        assert!(state.read(id(2), None, 0, 10).unwrap().messages.is_empty());
        assert!(state.apply(send).unwrap().replayed);
        assert_eq!(apply(&mut state, 3, 1, message), Err(Error::Forbidden));
        apply(&mut state, 3, 2, Command::Unblock(id(1))).unwrap();
        assert!(!state.follows(id(2), id(1)));
    }
    #[test]
    fn invitations_require_acceptance_and_removed_members_cannot_read_or_post() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 1, Command::CreateRoom(room())).unwrap();
        apply(
            &mut state,
            2,
            1,
            Command::Invite {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        assert!(!state.is_member(room(), id(2)));
        assert_eq!(
            state.read(id(2), Some(room()), 0, 10),
            Err(Error::Forbidden)
        );
        apply(&mut state, 1, 2, Command::AcceptInvite(room())).unwrap();
        apply(
            &mut state,
            2,
            2,
            Command::Post {
                room: room(),
                envelope: vec![7],
            },
        )
        .unwrap();
        apply(
            &mut state,
            3,
            1,
            Command::RemoveMember {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        assert_eq!(
            state.read(id(2), Some(room()), 0, 10),
            Err(Error::Forbidden)
        );
        assert_eq!(
            apply(
                &mut state,
                3,
                2,
                Command::Post {
                    room: room(),
                    envelope: vec![8]
                }
            ),
            Err(Error::Forbidden)
        );
    }
    #[test]
    fn operation_keys_are_scoped_to_actor_and_payload_is_immutable() {
        let mut state = SocialState::default();
        let first = request(&state, 1, 1, Command::Follow(id(2)));
        state.apply(first.clone()).unwrap();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        assert!(state.apply(first.clone()).unwrap().replayed);
        let before = state.clone();
        let mut changed = first;
        changed.command = Command::Block(id(2));
        assert_eq!(state.apply(changed), Err(Error::Conflict));
        assert_eq!(state, before);
    }
    #[test]
    fn filtered_pages_advance_cursor_without_exposing_other_conversations() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        apply(&mut state, 1, 3, Command::Follow(id(1))).unwrap();
        apply(
            &mut state,
            1,
            1,
            Command::Direct {
                to: id(3),
                envelope: vec![1],
            },
        )
        .unwrap();
        apply(
            &mut state,
            2,
            1,
            Command::Direct {
                to: id(2),
                envelope: vec![2],
            },
        )
        .unwrap();
        let first = state.read(id(2), None, 0, 1).unwrap();
        assert_eq!(first.cursor, 1);
        assert!(first.messages.is_empty());
        let next = state.read(id(2), None, first.cursor, 1).unwrap();
        assert_eq!(next.cursor, 2);
        assert_eq!(next.messages.len(), 1);
    }
    #[test]
    fn invalid_envelope_leaves_entire_state_unchanged() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 1, Command::CreateRoom(room())).unwrap();
        let before = state.clone();
        assert_eq!(
            apply(
                &mut state,
                2,
                1,
                Command::Post {
                    room: room(),
                    envelope: vec![0; MAX_ENVELOPE_BYTES + 1]
                }
            ),
            Err(Error::InvalidEnvelope)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn read_page_has_a_byte_budget_and_resume_cursor() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        for operation in 2..=7 {
            apply(
                &mut state,
                operation,
                1,
                Command::Direct {
                    to: id(2),
                    envelope: vec![operation; MAX_ENVELOPE_BYTES * 3 / 4],
                },
            )
            .unwrap();
        }
        let first = state.read(id(2), None, 0, 100).unwrap();
        assert!(first.bytes <= MAX_PAGE_BYTES);
        assert!(first.messages.len() < 6);
        assert!(first.cursor < 6);
        let second = state.read(id(2), None, first.cursor, 100).unwrap();
        assert_eq!(second.messages.len(), 6 - first.messages.len());
        assert_eq!(second.cursor, 6);
    }
    #[test]
    fn joining_and_rejoining_never_grant_previous_room_history() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 1, Command::CreateRoom(room())).unwrap();
        apply(
            &mut state,
            2,
            1,
            Command::Post {
                room: room(),
                envelope: vec![1],
            },
        )
        .unwrap();
        apply(
            &mut state,
            3,
            1,
            Command::Invite {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        apply(&mut state, 1, 2, Command::AcceptInvite(room())).unwrap();
        assert!(state
            .read(id(2), Some(room()), 0, 100)
            .unwrap()
            .messages
            .is_empty());
        apply(
            &mut state,
            4,
            1,
            Command::Post {
                room: room(),
                envelope: vec![2],
            },
        )
        .unwrap();
        assert_eq!(
            state.read(id(2), Some(room()), 0, 100).unwrap().messages[0].envelope,
            vec![2]
        );
        apply(&mut state, 2, 2, Command::LeaveRoom(room())).unwrap();
        assert_eq!(
            state.read(id(2), Some(room()), 0, 100),
            Err(Error::Forbidden)
        );
        apply(
            &mut state,
            5,
            1,
            Command::Post {
                room: room(),
                envelope: vec![3],
            },
        )
        .unwrap();
        apply(
            &mut state,
            6,
            1,
            Command::Invite {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        apply(&mut state, 3, 2, Command::AcceptInvite(room())).unwrap();
        assert!(state
            .read(id(2), Some(room()), 0, 100)
            .unwrap()
            .messages
            .is_empty());
        apply(
            &mut state,
            7,
            1,
            Command::Post {
                room: room(),
                envelope: vec![4],
            },
        )
        .unwrap();
        let page = state.read(id(2), Some(room()), 0, 100).unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].envelope, vec![4]);
        assert_eq!(
            state
                .read(id(1), Some(room()), 0, 100)
                .unwrap()
                .messages
                .len(),
            4
        );
    }
    #[test]
    fn private_mailbox_positions_never_count_unrelated_conversations() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        apply(&mut state, 1, 3, Command::Follow(id(1))).unwrap();
        apply(
            &mut state,
            1,
            1,
            Command::Direct {
                to: id(3),
                envelope: vec![1],
            },
        )
        .unwrap();
        let empty = state
            .read_mailbox(id(2), MailboxScope::Direct, None, 100)
            .unwrap();
        assert_eq!(empty.cursor.position, 0);
        assert_eq!(empty.cursor.generation, 0);
        apply(
            &mut state,
            2,
            1,
            Command::Direct {
                to: id(2),
                envelope: vec![2],
            },
        )
        .unwrap();
        apply(
            &mut state,
            3,
            1,
            Command::Direct {
                to: id(3),
                envelope: vec![3],
            },
        )
        .unwrap();
        let page = state
            .read_mailbox(id(2), MailboxScope::Direct, Some(&empty.cursor), 100)
            .unwrap();
        assert_eq!(page.cursor.position, 1);
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].position, 1);
        assert_eq!(page.messages[0].envelope, vec![2]);
        apply(
            &mut state,
            4,
            1,
            Command::Direct {
                to: id(3),
                envelope: vec![4],
            },
        )
        .unwrap();
        assert_eq!(
            state
                .read_mailbox(id(2), MailboxScope::Direct, Some(&page.cursor), 100)
                .unwrap()
                .cursor,
            page.cursor
        );
    }
    #[test]
    fn room_mailbox_cursor_binds_latest_admission_even_without_intervening_posts() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 1, Command::CreateRoom(room())).unwrap();
        apply(
            &mut state,
            2,
            1,
            Command::Post {
                room: room(),
                envelope: vec![1],
            },
        )
        .unwrap();
        apply(
            &mut state,
            3,
            1,
            Command::Invite {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        apply(&mut state, 1, 2, Command::AcceptInvite(room())).unwrap();
        let first = state
            .read_mailbox(id(2), MailboxScope::Room(room()), None, 100)
            .unwrap();
        assert_eq!(first.cursor.position, 0);
        assert!(first.messages.is_empty());
        apply(&mut state, 2, 2, Command::LeaveRoom(room())).unwrap();
        assert_eq!(
            state.read_mailbox(id(2), MailboxScope::Room(room()), None, 100),
            Err(Error::Forbidden)
        );
        apply(
            &mut state,
            4,
            1,
            Command::Invite {
                room: room(),
                member: id(2),
            },
        )
        .unwrap();
        apply(&mut state, 3, 2, Command::AcceptInvite(room())).unwrap();
        assert_eq!(
            state.read_mailbox(id(2), MailboxScope::Room(room()), Some(&first.cursor), 100),
            Err(Error::InvalidCursor)
        );
        let next = state
            .read_mailbox(id(2), MailboxScope::Room(room()), None, 100)
            .unwrap();
        assert_eq!(next.cursor.generation, first.cursor.generation + 1);
        apply(
            &mut state,
            5,
            1,
            Command::Post {
                room: room(),
                envelope: vec![2],
            },
        )
        .unwrap();
        let page = state
            .read_mailbox(id(2), MailboxScope::Room(room()), Some(&next.cursor), 100)
            .unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].position, 1);
        assert_eq!(page.messages[0].envelope, vec![2]);
    }
    #[test]
    fn private_mailbox_rejects_wrong_actor_scope_generation_and_future_positions() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 1, Command::CreateRoom(room())).unwrap();
        let cursor = state
            .read_mailbox(id(1), MailboxScope::Direct, None, 100)
            .unwrap()
            .cursor;
        for changed in [
            MailboxCursor {
                actor: id(2),
                ..cursor.clone()
            },
            MailboxCursor {
                scope: MailboxScope::Room(room()),
                ..cursor.clone()
            },
            MailboxCursor {
                generation: 99,
                ..cursor.clone()
            },
            MailboxCursor {
                position: 1,
                ..cursor.clone()
            },
        ] {
            assert_eq!(
                state.read_mailbox(id(1), MailboxScope::Direct, Some(&changed), 100),
                Err(Error::InvalidCursor)
            );
        }
        for limit in [0, 101] {
            assert_eq!(
                state.read_mailbox(id(1), MailboxScope::Direct, None, limit),
                Err(Error::InvalidCursor)
            );
        }
    }
    #[test]
    fn private_mailbox_byte_pages_resume_without_loss_or_global_offsets() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        for key in 1..=6 {
            apply(
                &mut state,
                key,
                1,
                Command::Direct {
                    to: id(2),
                    envelope: vec![key; MAX_ENVELOPE_BYTES * 3 / 4],
                },
            )
            .unwrap();
        }
        let first = state
            .read_mailbox(id(2), MailboxScope::Direct, None, 100)
            .unwrap();
        assert_eq!(first.cursor.position, 5);
        assert_eq!(first.messages.len(), 5);
        assert!(first.bytes <= MAX_PAGE_BYTES);
        let last = state
            .read_mailbox(id(2), MailboxScope::Direct, Some(&first.cursor), 100)
            .unwrap();
        assert_eq!(last.cursor.position, 6);
        assert_eq!(last.messages.len(), 1);
        assert_eq!(last.messages[0].position, 6);
    }
    #[test]
    fn blocked_messages_advance_only_the_selected_private_mailbox_position() {
        let mut state = SocialState::default();
        apply(&mut state, 1, 2, Command::Follow(id(1))).unwrap();
        apply(
            &mut state,
            1,
            1,
            Command::Direct {
                to: id(2),
                envelope: vec![1],
            },
        )
        .unwrap();
        apply(&mut state, 2, 2, Command::Block(id(1))).unwrap();
        let page = state
            .read_mailbox(id(2), MailboxScope::Direct, None, 100)
            .unwrap();
        assert!(page.messages.is_empty());
        assert_eq!(page.cursor.position, 1);
        let unrelated = state
            .read_mailbox(id(3), MailboxScope::Direct, None, 100)
            .unwrap();
        assert_eq!(unrelated.cursor.position, 0);
    }
}
