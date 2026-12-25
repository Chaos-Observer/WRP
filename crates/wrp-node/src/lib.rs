//! Node composition for explicit service enrollment and trusted CFT groups.
//! Public modules are grouped by their role. Pre-existing flat imports remain
//! available for clients built against the alpha SDK.
pub mod clients;
pub mod connection;
pub mod runtime;
pub mod services;

pub const MAX_ENROLLED_PEERS: usize = 64;
type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) use clients::pinned_group;
pub use clients::{account_client, asset_client, social_client, workshop_client, world_client};
pub use connection::{discovery, stun, tunnel, turn_relay};
pub use runtime::{companion, config, replica_runtime};
pub(crate) use services::world::validate_world_request;
pub use services::world::{
    DecisionView, PlayerView, Rejection, ServiceDescription, WorldHost, WorldReply, WorldRequest,
    WorldView, HOST_PROFILE,
};
pub use services::{
    account_directory,
    account_region, alpine, asset_service, replicated_social, replicated_world, social_service,
    role_directory, workshop,
};
