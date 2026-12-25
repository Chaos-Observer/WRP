//! Local authorized projection. Keep membership generation, device grants,
//! filtered indices and log positions inside the trusted reader. Re-read
//! before presentation. Filtering happens before pagination.
use super::{Board, Community, Error, PostRef, MAX_ENTRIES};
use crate::{IdentityId, RoomRole};
use serde::Serialize;
use std::collections::BTreeSet;
pub const MAX_PAGE: usize = 32;

/// Authenticated scope and current content policy after a fresh read barrier.
/// An allowed reference is still not a token to fetch its content.
pub struct Read<'a> {
    pub source: &'a Community,
    pub board: Board,
    pub reader: IdentityId,
    pub admission: u64,
    pub authorization: [u8; 32],
    pub allowed: &'a BTreeSet<[u8; 32]>,
    pub at: u64,
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Publication {
    pub post: PostRef,
    pub content: [u8; 32],
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Presentation {
    pub source: Board,
    pub role: RoomRole,
    pub posts: Vec<Publication>,
    pub more: bool,
    pub as_of: u64,
}

/// Source-side page state. Do not expose the underlying unfiltered offsets.
#[derive(Clone, PartialEq, Eq)]
pub struct Cursor {
    board: Board,
    reader: IdentityId,
    admission: u64,
    authorization: [u8; 32],
    position: usize,
    observed: u64,
    expires: u64,
    offset: usize,
    visible: Vec<Publication>,
}

impl Read<'_> {
    fn current(&self) -> Result<Cursor, Error> {
        if self.source.board() != Some(self.board)
            || self.reader.0 == [0; 32]
            || self.source.admission(self.reader) != Some(self.admission)
            || self.authorization == [0; 32]
            || self.at == 0
            || self.at >= self.expires
            || self.allowed.len() > MAX_ENTRIES
            || self.allowed.contains(&[0; 32])
        {
            return Err(Error::Denied);
        }
        let start = *self.source.joined.get(&self.reader).ok_or(Error::Denied)?;
        let visible = self
            .source
            .posts
            .iter()
            .filter(|p| {
                p.position > start
                    && !p.withdrawn
                    && !p.hidden
                    && self.allowed.contains(&p.content)
                    && self.source.admission(p.id.author) == Some(p.author_epoch)
                    && !self.source.social.blocked(self.reader, p.id.author)
            })
            .map(|p| Publication {
                post: p.id,
                content: p.content,
                revision: p.revision,
            })
            .collect();
        Ok(Cursor {
            board: self.board,
            reader: self.reader,
            admission: self.admission,
            authorization: self.authorization,
            position: self.source.history.len(),
            observed: self.at,
            expires: self.expires,
            offset: 0,
            visible,
        })
    }
}

pub struct Page {
    start: Cursor,
    limit: usize,
}

impl Cursor {
    fn recheck(&self, current: &Read<'_>) -> Result<(), Error> {
        let mut fresh = current.current()?;
        if fresh.observed < self.observed {
            return Err(Error::Stale);
        }
        fresh.observed = self.observed;
        fresh.offset = self.offset;
        if fresh != *self {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

pub fn fetch_community(
    read: &Read<'_>,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Page, Error> {
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(Error::Invalid);
    }
    let start = if let Some(last) = cursor {
        last.recheck(read)?;
        let mut start = last.clone();
        start.observed = read.at;
        start
    } else {
        read.current()?
    };
    Ok(Page { start, limit })
}

impl Page {
    pub fn present_community(
        &self,
        current: &Read<'_>,
    ) -> Result<(Presentation, Option<Cursor>), Error> {
        self.start.recheck(current)?;
        let role = current
            .source
            .social
            .room_role(current.reader, current.board.room)
            .map_err(|_| Error::Denied)?;
        let from = self.start.offset;
        let end = self.start.visible.len().min(from + self.limit);
        let more = end < self.start.visible.len();
        let next = more.then(|| Cursor {
            offset: end,
            observed: current.at,
            ..self.start.clone()
        });
        Ok((
            Presentation {
                source: current.board,
                role,
                posts: self.start.visible[from..end].to_vec(),
                more,
                as_of: current.at,
            },
            next,
        ))
    }
}
