use crate::{check_id, unique, Catalog, Error, Exposure, Result, RoleScope};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub module: String,
    pub role: String,
}

impl Role {
    pub fn new(module: &str, role: &str) -> Self {
        Self {
            module: module.into(),
            role: role.into(),
        }
    }
}

// A missing field must not turn a domain-specific binding into a node default.
pub(crate) fn nullable_id<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalDomain {
    pub id: String,
    pub role: String,
    pub module_roles: Vec<Role>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Remote {
    pub id: String,
    pub binding_role: String,
    #[serde(deserialize_with = "nullable_id")]
    pub for_domain: Option<String>,
    pub module_roles: Vec<Role>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Template {
    pub id: String,
    #[serde(deserialize_with = "nullable_id")]
    pub extends: Option<String>,
    purpose: String,
    local_modules: Vec<String>,
    optional_modules: Vec<String>,
    module_roles: Vec<Role>,
    local_domains: Vec<LocalDomain>,
    remote_domains: Vec<Remote>,
    role_constraints: Vec<String>,
    acceptance: Vec<String>,
}

fn text(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().count() > 4096 {
        return Err(Error::InvalidTemplate);
    }
    Ok(())
}

impl Template {
    pub fn validate(&self, catalog: &Catalog) -> Result<()> {
        check_id(&self.id)?;
        if let Some(parent) = &self.extends {
            check_id(parent)?;
        }
        text(&self.purpose)?;
        for items in [&self.role_constraints, &self.acceptance] {
            if items.is_empty() {
                return Err(Error::InvalidTemplate);
            }
            unique(items)?;
            for item in items {
                text(item)?;
            }
        }
        unique(&self.local_modules)?;
        unique(&self.optional_modules)?;
        for name in self.local_modules.iter().chain(&self.optional_modules) {
            if !catalog.modules.contains_key(name) {
                return Err(Error::UnknownModule);
            }
            if name == "Examples"
                || (self.local_modules.contains(name) && self.optional_modules.contains(name))
            {
                return Err(Error::RoleSelection);
            }
        }
        unique(&self.module_roles)?;
        for role in &self.module_roles {
            catalog.role(role)?;
        }
        unique(&self.local_domains.iter().map(|d| &d.id).collect::<Vec<_>>())?;
        unique(
            &self
                .remote_domains
                .iter()
                .map(|d| &d.id)
                .collect::<Vec<_>>(),
        )?;
        for domain in &self.local_domains {
            check_id(&domain.id)?;
            if domain.id == "node" || domain.module_roles.is_empty() {
                return Err(Error::DomainBinding);
            }
            unique(&domain.module_roles)?;
            for role in &domain.module_roles {
                if catalog.role(role)?.scope != RoleScope::Domain {
                    return Err(Error::DomainBinding);
                }
            }
        }
        for remote in &self.remote_domains {
            check_id(&remote.id)?;
            check_id(&remote.binding_role)?;
            if let Some(domain) = &remote.for_domain {
                check_id(domain)?;
            }
            if remote.module_roles.is_empty() {
                return Err(Error::RemoteBinding);
            }
            unique(&remote.module_roles)?;
            for role in &remote.module_roles {
                if catalog.role(role)?.exposure != Exposure::DomainApi {
                    return Err(Error::RemoteBinding);
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Effective {
    pub local: BTreeSet<String>,
    pub optional: BTreeSet<String>,
    pub roles: BTreeSet<Role>,
    pub domains: BTreeMap<String, LocalDomain>,
    pub remote: BTreeMap<String, Remote>,
}

fn extend_roles(target: &mut Vec<Role>, extra: &[Role]) {
    target.extend_from_slice(extra);
    target.sort();
    target.dedup();
}

impl Effective {
    pub fn merge(&mut self, template: &Template) -> Result<()> {
        self.local.extend(template.local_modules.iter().cloned());
        self.optional
            .extend(template.optional_modules.iter().cloned());
        self.optional.retain(|name| !self.local.contains(name));
        self.roles.extend(template.module_roles.iter().cloned());
        for item in &template.local_domains {
            if let Some(prior) = self.domains.get_mut(&item.id) {
                if prior.role != item.role {
                    return Err(Error::InheritedIdentity);
                }
                extend_roles(&mut prior.module_roles, &item.module_roles);
            } else {
                self.domains.insert(item.id.clone(), item.clone());
            }
        }
        for item in &template.remote_domains {
            if let Some(prior) = self.remote.get_mut(&item.id) {
                if prior.binding_role != item.binding_role || prior.for_domain != item.for_domain {
                    return Err(Error::InheritedIdentity);
                }
                extend_roles(&mut prior.module_roles, &item.module_roles);
            } else {
                self.remote.insert(item.id.clone(), item.clone());
            }
        }
        if self.domains.len() + self.remote.len() > 64 || self.roles.len() > 256 {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
