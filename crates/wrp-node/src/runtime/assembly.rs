//! Offline composition for the reference node. Only the application supplies
//! the catalog. Operator files can select roles but cannot redefine them.

mod applications;
pub use applications::{applications, ApplicationInfo};

use std::path::Path;
use wrp_framework::{AssemblyPlan, Catalog, MAX_PROFILE_BYTES};

const CONTRACTS: &[u8] =
    include_bytes!("../../../../specs/architecture/module-contracts-v2-candidate.json");

pub fn catalog() -> Result<Catalog, wrp_framework::Error> {
    Catalog::from_json(CONTRACTS)
}

/// Read a bounded local template. No registration, storage opening or networking.
pub fn plan_file(catalog: &Catalog, path: &Path) -> crate::Result<AssemblyPlan> {
    let data = super::config::read_bounded(path, MAX_PROFILE_BYTES as u64)
        .map_err(|_| "invalid_template_file")?;
    Ok(catalog.plan_custom(&data)?)
}

/// Show how the already compiled services relate to the candidate contracts.
/// This view is informational. Native startup uses its type-specific registration
/// even if an operator has no catalog file or cannot reach any external directory.
pub fn registered_services(
    catalog: &Catalog,
) -> crate::Result<&'static [super::group::Registration]> {
    use std::collections::BTreeSet;
    use wrp_framework::{Exposure, Role, RoleScope};
    let mut programs = BTreeSet::new();
    let mut profiles = BTreeSet::new();
    let mut databases = BTreeSet::new();
    for registration in &super::group::REGISTRATIONS {
        if !programs.insert(registration.program)
            || !profiles.insert(registration.host_profile)
            || !profiles.insert(registration.application_profile)
            || !profiles.insert(registration.replication_profile)
            || !databases.insert(registration.database_id)
            || registration.related_roles.is_empty()
        {
            return Err("invalid_service_registration".into());
        }
        let mut roles = BTreeSet::new();
        for &(module, role) in registration.related_roles {
            let pair = Role::new(module, role);
            if catalog.role_interface(&pair)? != (RoleScope::Domain, Exposure::DomainApi)
                || !roles.insert(pair)
            {
                return Err("invalid_service_role".into());
            }
        }
    }
    Ok(&super::group::REGISTRATIONS)
}

/// Architecture concepts and their relationships are documentation, not
/// loadable providers. Read them from the same embedded, reviewed source.
pub fn architecture() -> crate::Result<serde_json::Value> {
    let source: serde_json::Value = serde_json::from_slice(CONTRACTS)?;
    Ok(serde_json::json!({
        "schema":source["schema"], "status":source["design_status"],
        "entities":source["entities"], "model":source["architecture_model"],
        "kinds":source["kinds"], "module_aliases":source["module_aliases"],
        "delivery_stages":source["delivery_stages"]
    }))
}
