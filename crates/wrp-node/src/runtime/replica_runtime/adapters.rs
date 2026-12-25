//! The application type determines its genesis, logical clock and handler.
//! Neither an operator file nor a received message can replace an adapter.
use super::{ReplicatedHost, Result, TickAdvance};
use crate::runtime::group::Registered;
use std::future::Future;
use wrp_replication::{
    account_region::AccountRegion,
    alpine::Alpine,
    application::{Application, SocialApplication, WorldApplication},
    assets::Assets,
    workshop::WorkshopApplication,
};

pub trait Bootstrapped: Application {
    const HOST_PROFILE: &'static str;
    const HAS_CLOCK: bool = false;
    fn bootstrap(_host: &ReplicatedHost<Self>) -> impl Future<Output = Result<()>> + Send {
        std::future::ready(Ok(()))
    }
    fn tick(_host: &ReplicatedHost<Self>) -> impl Future<Output = Result<TickAdvance>> + Send {
        std::future::ready(Err("logical clock not implemented".into()))
    }
    fn serve_once(
        host: &ReplicatedHost<Self>,
        connection: &quinn::Connection,
    ) -> impl Future<Output = Result<()>> + Send;
}
impl Bootstrapped for wrp_replication::account_assets::AccountAssets {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_account_assets().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for wrp_replication::directory::Directories {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_directory().await
    }
    // A ticket must live for the entire connection. Unlike a stateless
    // adapter, this handler must never rebind it between streams.
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_directory_session(connection).await
    }
}
impl Bootstrapped for AccountRegion {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_accounts().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for WorkshopApplication {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_workshop().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}

impl Bootstrapped for Assets {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;

    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        let issuers = host
            .genesis
            .issuers()
            .ok_or("missing asset issuers")?
            .to_vec();
        host.initialize_assets(issuers).await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}

impl Bootstrapped for SocialApplication {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for WorldApplication {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    const HAS_CLOCK: bool = true;
    async fn tick(host: &ReplicatedHost<Self>) -> Result<TickAdvance> {
        host.advance_tick().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for Alpine {
    const HOST_PROFILE: &'static str = Self::REGISTRATION.host_profile;
    const HAS_CLOCK: bool = true;
    async fn tick(host: &ReplicatedHost<Self>) -> Result<TickAdvance> {
        host.advance_tick().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
