//! The reference binary's fixed-membership service registrations. Third-party
//! implementations do not need this table. It maps concrete running profiles
//! to related WRP contracts without claiming that every operation is present.

use serde::Serialize;
use wrp_replication::{
    account_assets::AccountAssets,
    account_region::AccountRegion,
    alpine::Alpine,
    application::{Application, SocialApplication, WorldApplication},
    assets::Assets,
    directory::Directories,
    workshop::WorkshopApplication,
};

/// An installed registration is selected by the application type, never by
/// fields of a client request. The identifier is a suffix of wrp-*-replica.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Registration {
    pub program: &'static str,
    pub host_profile: &'static str,
    pub application_profile: &'static str,
    pub replication_profile: &'static str,
    pub database_id: i64,
    pub related_roles: &'static [(&'static str, &'static str)],
    pub scope: &'static str,
}

impl Registration {
    const fn new<A: Application>(
        program: &'static str,
        host_profile: &'static str,
        roles: &'static [(&'static str, &'static str)],
        scope: &'static str,
    ) -> Self {
        Self {
            program,
            host_profile,
            application_profile: A::PROFILE,
            replication_profile: A::REPLICATION_PROFILE,
            database_id: A::DATABASE_ID,
            related_roles: roles,
            scope,
        }
    }
}

/// Only the reference node chooses this fixed set of service implementations.
/// Application itself stays open to alternative runtimes and third-party nodes.
pub(crate) trait Registered: Application {
    const REGISTRATION: Registration;
}

const WORLD: (&str, &str) = ("World", "region_service");
const INTERACTION: (&str, &str) = ("Interaction", "domain_service");
const IDENTITY: (&str, &str) = ("Identity", "authority_service");
const AUTHORIZATION: (&str, &str) = ("Authorization", "domain_instance");
const ASSET: (&str, &str) = ("Asset", "domain_service");

impl Registered for WorldApplication {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "world",
        crate::replicated_world::PROFILE,
        &[WORLD, INTERACTION],
        "Helios ticks and cooperative actions with scenario-local materials",
    );
}
impl Registered for Alpine {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "alpine",
        crate::alpine::PROFILE,
        &[WORLD, INTERACTION],
        "Alpine station coordination with simulated instruments",
    );
}
impl Registered for AccountRegion {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "account",
        crate::account_region::PROFILE,
        &[IDENTITY, AUTHORIZATION, WORLD],
        "Device-authorized Pelagos actions within the account region",
    );
}
impl Registered for Directories {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "directory",
        crate::services::directory::PROFILE,
        &[IDENTITY, AUTHORIZATION],
        "One account or role directory with fixed identities and quorum-confirmed reads",
    );
}
impl Registered for Assets {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "asset",
        crate::asset_service::PROFILE,
        &[ASSET],
        "Static issuer and actor bindings for a single inventory domain",
    );
}
impl Registered for AccountAssets {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "account-assets",
        crate::services::account_assets::PROFILE,
        &[IDENTITY, AUTHORIZATION, ASSET],
        "Account control and inventory ordered in one log",
    );
}
impl Registered for SocialApplication {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "social",
        crate::replicated_social::PROFILE,
        &[("Social", "domain_service"), ("IM", "mailbox_service")],
        "Community permissions and synthetic envelopes only, no production private messaging",
    );
}
impl Registered for WorkshopApplication {
    const REGISTRATION: Registration = Registration::new::<Self>(
        "workshop",
        crate::workshop::PROFILE,
        &[
            AUTHORIZATION,
            ("Agent", "domain_service"),
            INTERACTION,
            ("Event", "domain_instance"),
        ],
        "Fixed delegated workshop operations and per-account event recovery",
    );
}

pub const REGISTRATIONS: [Registration; 8] = [
    Directories::REGISTRATION,
    WorldApplication::REGISTRATION,
    Alpine::REGISTRATION,
    AccountRegion::REGISTRATION,
    Assets::REGISTRATION,
    AccountAssets::REGISTRATION,
    SocialApplication::REGISTRATION,
    WorkshopApplication::REGISTRATION,
];
