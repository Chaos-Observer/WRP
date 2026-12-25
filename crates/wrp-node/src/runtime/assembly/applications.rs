//! Inventory for the reference implementation only. A deterministic application
//! can run inside a different host. Its presence grants no admission interface.
use crate::runtime::{group::Registration, migration::BoundApplication};
use serde::Serialize;
use std::collections::BTreeSet;
use wrp_framework::{Catalog, Exposure, Role, RoleScope};
use wrp_replication::{
    accounts::Accounts,
    agent::{shared::SharedAgents, Agents},
    application::Application,
    arbitration::Arbitration,
    community::Boards,
    compute::PelagosJobs,
    control_migration::ControlMigrationApplication,
    im::EncryptedMailbox,
    instances::Instances,
    pelagos::Pelagos,
    publication::Publications,
    seam::Regions,
    things::Things,
    transfers::TransferApplication,
};

type RoleRef = (&'static str, &'static str);

#[derive(Clone, Debug, Serialize)]
pub struct ApplicationInfo {
    pub application_profile: &'static str,
    pub replication_profile: &'static str,
    pub database_id: i64,
    pub related_roles: Vec<RoleRef>,
    /// The suffix used by the reference wrp-*-replica program, if present.
    pub program: Option<&'static str>,
    pub host_profile: Option<&'static str>,
    /// A local, synthetic exercise, never a server entry point.
    pub trial: Option<&'static str>,
    pub offline_migration_reader: bool,
    pub scope: &'static str,
}

impl ApplicationInfo {
    fn native(r: &Registration) -> Self {
        Self {
            application_profile: r.application_profile,
            replication_profile: r.replication_profile,
            database_id: r.database_id,
            related_roles: r.related_roles.to_vec(),
            program: Some(r.program),
            host_profile: Some(r.host_profile),
            trial: None,
            offline_migration_reader: false,
            scope: r.scope,
        }
    }
    fn embedded<A: Application>(role: RoleRef, scope: &'static str) -> Self {
        Self {
            application_profile: A::PROFILE,
            replication_profile: A::REPLICATION_PROFILE,
            database_id: A::DATABASE_ID,
            related_roles: vec![role],
            program: None,
            host_profile: None,
            trial: None,
            offline_migration_reader: false,
            scope,
        }
    }
    fn bound<A: BoundApplication>(trial: Option<&'static str>, scope: &'static str) -> Self {
        Self {
            offline_migration_reader: true,
            trial,
            ..Self::embedded::<A>(A::ROLE, scope)
        }
    }
}

/// Combine the native registrations and embeddable adapters. Multiple adapters
/// can implement different subsets of a role. Never select a writer just from
/// the role name or assume that applications share storage or replay semantics.
pub fn applications(catalog: &Catalog) -> crate::Result<Vec<ApplicationInfo>> {
    let mut rows: Vec<_> = super::registered_services(catalog)?
        .iter()
        .map(ApplicationInfo::native)
        .collect();
    rows.extend([
        ApplicationInfo::embedded::<Accounts>(
            ("Identity", "authority_service"),
            "Account control and recovery. Host verifies signatures",
        ),
        ApplicationInfo::embedded::<ControlMigrationApplication>(
            ("Identity", "authority_service"),
            "Bilateral control migration with quorum-bound receipt signing. Host supplies controller authorization and inter-domain delivery",
        ),
        ApplicationInfo::embedded::<Agents>(
            ("Agent", "domain_service"),
            "Bounded task lifecycle for a single delegation",
        ),
        ApplicationInfo::embedded::<Instances>(
            ("Things", "domain_service"),
            "Unique asset instances and container relationships",
        ),
        ApplicationInfo::embedded::<TransferApplication>(
            ("Asset", "domain_service"),
            "Source-final transfer coordination. The host must bind inventory and capacity",
        ),
        ApplicationInfo::embedded::<Pelagos>(
            ("World", "region_service"),
            "Seed and accepted survey changes without an account service",
        ),
        ApplicationInfo::bound::<SharedAgents>(
            Some("create"),
            "Shared delegation with attempts, revocation, budget and receipts",
        ),
        ApplicationInfo::embedded::<EncryptedMailbox>(
            ("IM", "mailbox_service"),
            "One experimental encrypted conversation. Separate from the native social replica",
        ),
        ApplicationInfo::bound::<Arbitration>(
            None,
            "One dispute with review and a remedy proposal, no automatic payment",
        ),
        ApplicationInfo::bound::<PelagosJobs>(
            Some("create"),
            "Leased, metered Pelagos generation with deterministic verification",
        ),
        ApplicationInfo::bound::<Publications>(
            Some("create"),
            "Governed publication history, custody commitments and player actions",
        ),
        ApplicationInfo::bound::<Things>(None, "Versioned labels and lights on unique items"),
        ApplicationInfo::bound::<Boards>(
            None,
            "Invitation-only community references and moderation",
        ),
        ApplicationInfo::bound::<Regions>(
            Some("cross"),
            "One side of a bilateral Helios avatar transfer without inventory",
        ),
    ]);
    validate(catalog, &rows)?;
    rows.sort_by_key(|r| r.application_profile);
    Ok(rows)
}

fn validate(catalog: &Catalog, rows: &[ApplicationInfo]) -> crate::Result<()> {
    let mut profiles = BTreeSet::new();
    let mut databases = BTreeSet::new();
    for row in rows {
        if row.application_profile.is_empty()
            || row.replication_profile.is_empty()
            || !profiles.insert(row.application_profile)
            || !profiles.insert(row.replication_profile)
            || row.host_profile.is_some_and(|p| !profiles.insert(p))
            || row.database_id <= 0
            || !databases.insert(row.database_id)
            || row.related_roles.is_empty()
        {
            return Err("invalid_application_registration".into());
        }
        for &(module, role) in &row.related_roles {
            if catalog.role_interface(&Role::new(module, role))?
                != (RoleScope::Domain, Exposure::DomainApi)
            {
                return Err("invalid_application_role".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn application_identity_conflicts_and_non_authority_roles_fail_closed() {
        let catalog = super::super::catalog().unwrap();
        let mut rows = applications(&catalog).unwrap();
        let original = rows[0].clone();
        rows[0].database_id = rows[1].database_id;
        assert!(validate(&catalog, &rows).is_err());
        rows[0] = original.clone();
        rows[0].replication_profile = rows[1].application_profile;
        assert!(validate(&catalog, &rows).is_err());
        rows[0] = original;
        rows[0].related_roles = vec![("IM", "client_session")];
        assert!(validate(&catalog, &rows).is_err());
    }
}
