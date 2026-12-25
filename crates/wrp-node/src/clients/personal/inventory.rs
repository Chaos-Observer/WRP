use super::{Approval, ControlVerifier, Denied, Purpose, Source, Subject};
use wrp_core::{IdentityId, ItemName, Position as Balance};
use wrp_framework::lifecycle::{DomainScope, Position};
use wrp_replication::account_assets::Page;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PageScope {
    subject: Subject,
    position: Position,
    recipient: IdentityId,
    policy_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    scope: PageScope,
    revision: u64,
    after: ItemName,
}

/// Internal, non-serializable, unrendered page. No debit or replay rights.
pub struct PendingInventory {
    scope: PageScope,
    page: Page,
    observed: u64,
}

/// Never flatten different issuers' balances, even for identical item names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub source: DomainScope,
    pub accepted_at: Position,
    pub revision: u64,
    pub as_of: u64,
    pub items: Vec<(ItemName, Balance)>,
    pub next: Option<Cursor>,
}

impl ControlVerifier {
    pub fn refresh_inventory(
        &mut self,
        source: &dyn Source,
        approval: Approval<'_>,
        cursor: Option<&Cursor>,
        limit: u8,
    ) -> Result<PendingInventory, Denied> {
        let current = self.fetch_control(source)?;
        approval.allow_disclosure(&current, Purpose::Inventory)?;
        let scope = PageScope {
            subject: current.subject,
            position: current.position,
            recipient: approval.recipient,
            policy_version: approval.current_version,
        };
        if cursor.is_some_and(|c| c.scope != scope) {
            return Err(Denied::Changed);
        }
        let page = current
            .state
            .inventory(
                current.subject.account,
                current.subject.peer,
                current.at,
                limit,
                cursor.map(|c| (c.revision, &c.after)),
            )
            .map_err(|_| Denied::Invalid)?;
        Ok(PendingInventory {
            scope,
            page,
            observed: current.at,
        })
    }

    /// Repeat authorization and compare the exact prefix before disclosing
    /// local balances. A changed page or reader must start over.
    pub fn present_inventory(
        &mut self,
        source: &dyn Source,
        approval: Approval<'_>,
        pending: &PendingInventory,
    ) -> Result<Inventory, Denied> {
        let current = self.fetch_control(source)?;
        approval.allow_disclosure(&current, Purpose::Inventory)?;
        let scope = PageScope {
            subject: current.subject,
            position: current.position,
            recipient: approval.recipient,
            policy_version: approval.current_version,
        };
        if pending.scope != scope || pending.observed > current.at {
            return Err(Denied::Changed);
        }
        let p = &pending.page;
        Ok(Inventory {
            source: current.subject.authority,
            accepted_at: current.position,
            revision: p.revision,
            as_of: current.at,
            items: p.items.clone(),
            next: p.next.clone().map(|after| Cursor {
                scope,
                revision: p.revision,
                after,
            }),
        })
    }
}
