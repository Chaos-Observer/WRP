//! One invite-only board per candidate group. The admission service supplies
//! authenticated actors and a reviewed content reference, never private IM
//! envelopes. Publication does not grant a right to retrieve the content.
use crate::{Command, IdentityId, RoomId, SocialState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wrp_core::{asset_instance::DomainId, OperationId};

mod view;
pub use view::{fetch_community, Cursor, Page, Presentation, Publication, Read, MAX_PAGE};
pub const MAX_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Board {
    pub domain: DomainId,
    pub room: RoomId,
    pub owner: IdentityId,
    pub policy: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostRef {
    pub author: IdentityId,
    pub operation: OperationId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Invite(IdentityId),
    Accept {
        invitation: OperationId,
    },
    CancelInvite {
        member: IdentityId,
        invitation: OperationId,
    },
    Leave,
    Remove {
        member: IdentityId,
        admission: u64,
    },
    Block(IdentityId),
    Unblock(IdentityId),
    Publish {
        content: [u8; 32],
    },
    Moderate {
        post: PostRef,
        expected: u64,
        hide: bool,
        reason: [u8; 32],
    },
    Withdraw(PostRef),
}

/// Admission is a per-membership generation, not a count of public posts.
/// Accept uses generation zero and an exact outstanding invitation.
/// A former author may withdraw their own particular post with generation zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub board: Board,
    pub actor: IdentityId,
    pub admission: u64,
    pub operation: OperationId,
    pub action: Action,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entry {
    Open {
        board: Board,
        operation: OperationId,
    },
    Submit(Change),
}
impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("board entry")
    }
}
impl Entry {
    fn key(&self) -> (IdentityId, OperationId) {
        match self {
            Self::Open { board, operation } => (board.owner, *operation),
            Self::Submit(c) => (c.actor, c.operation),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Error {
    Invalid,
    Denied,
    Conflict,
    Capacity,
    Stale,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Accepted { replayed: bool },
    Refused(Error),
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Post {
    id: PostRef,
    author_epoch: u64,
    content: [u8; 32],
    revision: u64,
    position: usize,
    hidden: bool,
    withdrawn: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Community {
    history: Vec<Entry>,
    social: SocialState,
    invitations: BTreeMap<IdentityId, OperationId>,
    joined: BTreeMap<IdentityId, usize>,
    posts: Vec<Post>,
}

impl Community {
    pub fn history(&self) -> &[Entry] {
        &self.history
    }
    pub fn board(&self) -> Option<Board> {
        match self.history.first()? {
            Entry::Open { board, .. } => Some(*board),
            _ => None,
        }
    }
    /// Service-private enrollment lookup, only after authentication.
    pub fn admission(&self, actor: IdentityId) -> Option<u64> {
        self.social
            .rooms
            .get(&self.board()?.room)?
            .members
            .get(&actor)
            .map(|m| m.generation)
    }

    pub fn apply(&mut self, e: Entry) -> Reply {
        let (actor, op) = e.key();
        if actor.0 == [0; 32] || op.0 == [0; 16] {
            return Reply::Refused(Error::Invalid);
        }
        if let Some(old) = self.history.iter().find(|item| item.key() == e.key()) {
            return if *old == e {
                Reply::Accepted { replayed: true }
            } else {
                Reply::Refused(Error::Conflict)
            };
        }
        let mut next = self.clone();
        if let Err(err) = next.change(e) {
            return Reply::Refused(err);
        }
        // Reserve removal and author-withdrawal space even when new posts
        // or repeated moderator actions would otherwise exhaust the journal.
        let reserved = next.joined.len().saturating_sub(1)
            + next.invitations.len()
            + next.posts.iter().filter(|p| !p.withdrawn).count();
        if self.history.len() + 1 + reserved > MAX_ENTRIES {
            return Reply::Refused(Error::Capacity);
        }
        next.history.push(e);
        *self = next;
        Reply::Accepted { replayed: false }
    }

    fn change(&mut self, e: Entry) -> Result<(), Error> {
        let c = match e {
            Entry::Open { board, operation } => {
                if !self.history.is_empty()
                    || board.room.0 == [0; 16]
                    || board.domain.0 == [0; 32]
                    || board.policy == [0; 32]
                {
                    return Err(Error::Invalid);
                }
                self.social
                    .submit(board.owner, operation, Command::CreateRoom(board.room))
                    .map_err(|_| Error::Denied)?;
                self.joined.insert(board.owner, 0);
                return Ok(());
            }
            Entry::Submit(c) => c,
        };
        if self.board() != Some(c.board) {
            return Err(Error::Denied);
        }
        let member = self.admission(c.actor);
        match c.action {
            Action::Accept { .. } | Action::Withdraw(_) if c.admission == 0 => {}
            Action::Accept { .. } | Action::Withdraw(_) => return Err(Error::Stale),
            _ if member != Some(c.admission) => return Err(Error::Denied),
            _ => {}
        }
        let room = c.board.room;
        let command = match c.action {
            Action::Invite(target) => {
                if target.0 == [0; 32] || self.invitations.contains_key(&target) {
                    return Err(Error::Invalid);
                }
                self.invitations.insert(target, c.operation);
                Command::Invite {
                    room,
                    member: target,
                }
            }
            Action::CancelInvite { member, invitation } => {
                if self.invitations.remove(&member) != Some(invitation) {
                    return Err(Error::Denied);
                }
                Command::RemoveMember { room, member }
            }
            Action::Accept { invitation } => {
                if self.invitations.remove(&c.actor) != Some(invitation) {
                    return Err(Error::Denied);
                }
                self.joined.insert(c.actor, self.history.len());
                Command::AcceptInvite(room)
            }
            Action::Leave => {
                self.joined.remove(&c.actor);
                Command::LeaveRoom(room)
            }
            Action::Remove { member, admission } => {
                if self.admission(member) != Some(admission) {
                    return Err(Error::Denied);
                }
                self.joined.remove(&member);
                Command::RemoveMember { room, member }
            }
            Action::Block(who) | Action::Unblock(who) => {
                if who == c.actor || who.0 == [0; 32] {
                    return Err(Error::Invalid);
                }
                if matches!(c.action, Action::Block(_)) {
                    Command::Block(who)
                } else {
                    Command::Unblock(who)
                }
            }
            Action::Publish { content } => {
                if content == [0; 32] || self.social.blocked(c.actor, c.board.owner) {
                    return Err(Error::Denied);
                }
                self.posts.push(Post {
                    id: PostRef {
                        author: c.actor,
                        operation: c.operation,
                    },
                    author_epoch: c.admission,
                    content,
                    revision: 1,
                    position: self.history.len(),
                    hidden: false,
                    withdrawn: false,
                });
                return Ok(());
            }
            Action::Moderate {
                post,
                expected,
                hide,
                reason,
            } => {
                if c.actor != c.board.owner || reason == [0; 32] {
                    return Err(Error::Denied);
                }
                let p = self
                    .posts
                    .iter_mut()
                    .find(|p| p.id == post)
                    .ok_or(Error::Denied)?;
                if p.withdrawn || p.hidden == hide || expected != p.revision {
                    return Err(Error::Stale);
                }
                p.hidden = hide;
                p.revision += 1;
                return Ok(());
            }
            Action::Withdraw(post) => {
                if post.author != c.actor {
                    return Err(Error::Denied);
                }
                let p = self
                    .posts
                    .iter_mut()
                    .find(|p| p.id == post)
                    .ok_or(Error::Denied)?;
                if p.withdrawn {
                    return Err(Error::Stale);
                }
                p.withdrawn = true;
                return Ok(());
            }
        };
        self.social
            .submit(c.actor, c.operation, command)
            .map_err(|_| Error::Denied)?;
        Ok(())
    }
}
