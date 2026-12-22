//! Account-scoped reads. A host must perform a fresh read barrier before
//! obtaining this state. A cursor is only a position within one revision.
use super::*;
use wrp_core::{IdentityId, ItemName, Position};

pub const MAX_PAGE: u8 = 16;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub account: AccountId,
    pub grant: Grant,
    pub read: bool,
    pub spend: bool,
    pub issue: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub revision: u64,
    pub items: Vec<(ItemName, Position)>,
    pub next: Option<ItemName>,
}

impl State {
    pub fn access(&self, account: AccountId, peer: NodeId, now: u64) -> Option<Access> {
        if now == 0 || now < self.last_accepted_unix {
            return None;
        }
        let g = self.genesis()?;
        if !g.enrolled(account, peer) {
            return None;
        }
        let permitted = |capability| self.directory.access(account, peer, now, capability);
        let read = permitted(READ);
        let spend = permitted(SPEND);
        let issue = permitted(ISSUE).filter(|_| g.issuers.binary_search(&account).is_ok());
        let (device, epoch, enrollment) = read.or(spend).or(issue)?;
        Some(Access {
            account,
            grant: Grant {
                device,
                epoch,
                enrollment,
            },
            read: read.is_some(),
            spend: spend.is_some(),
            issue: issue.is_some(),
        })
    }

    fn reader(&self, account: AccountId, peer: NodeId, now: u64) -> Result<Access, Error> {
        self.access(account, peer, now)
            .filter(|a| a.read)
            .ok_or(Error::Forbidden)
    }

    pub fn balance(
        &self,
        account: AccountId,
        peer: NodeId,
        now: u64,
        item: &ItemName,
    ) -> Result<(u64, Position, bool), Error> {
        let access = self.reader(account, peer, now)?;
        Ok((
            self.ledger.revision(),
            self.ledger.position(item, IdentityId(account.0)),
            access.issue,
        ))
    }

    /// Recheck the current reader independently of the historical signing device.
    pub fn lookup(
        &self,
        peer: NodeId,
        now: u64,
        original: &Change,
    ) -> Result<Option<Decision>, Error> {
        self.reader(original.account, peer, now)?;
        self.check_original(original)
    }

    pub fn inventory(
        &self,
        account: AccountId,
        peer: NodeId,
        now: u64,
        limit: u8,
        cursor: Option<(u64, &ItemName)>,
    ) -> Result<Page, Error> {
        self.reader(account, peer, now)?;
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Error::Capacity);
        }
        let owner = IdentityId(account.0);
        let revision = self.ledger.revision();
        if let Some((expected, after)) = cursor {
            if expected != revision {
                return Err(Error::Stale {
                    expected,
                    actual: revision,
                });
            }
            if self.ledger.position(after, owner) == Position::default() {
                return Err(Error::Forbidden);
            }
        }
        let mut remaining = self
            .ledger
            .positions_for(owner)
            .filter(|(item, _)| cursor.is_none_or(|(_, after)| *item > after));
        let items: Vec<_> = remaining
            .by_ref()
            .take(usize::from(limit))
            .map(|(item, position)| (item.clone(), position))
            .collect();
        let next = if remaining.next().is_some() {
            items.last().map(|(item, _)| item.clone())
        } else {
            None
        };
        Ok(Page {
            revision,
            items,
            next,
        })
    }
}
