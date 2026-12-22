//! Lifecycle shared by services with a replicated genesis and bounded sessions.
use crate::{
    replicated_world::{ReplicatedHost, Running},
    Result,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use wrp_replication::{
    account_region::AccountRegion, application::Application, workshop::WorkshopApplication,
};

pub trait Bootstrapped: Application {
    const HOST_PROFILE: &'static str;
    fn bootstrap(host: &ReplicatedHost<Self>) -> impl Future<Output = Result<()>> + Send;
    fn serve_once(
        host: &ReplicatedHost<Self>,
        connection: &quinn::Connection,
    ) -> impl Future<Output = Result<()>> + Send;
}
impl Bootstrapped for wrp_replication::account_assets::AccountAssets {
    const HOST_PROFILE: &'static str = crate::services::account_assets::PROFILE;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_account_assets().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for AccountRegion {
    const HOST_PROFILE: &'static str = crate::account_region::PROFILE;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_accounts().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}
impl Bootstrapped for WorkshopApplication {
    const HOST_PROFILE: &'static str = crate::workshop::PROFILE;
    async fn bootstrap(host: &ReplicatedHost<Self>) -> Result<()> {
        host.initialize_workshop().await
    }
    async fn serve_once(host: &ReplicatedHost<Self>, connection: &quinn::Connection) -> Result<()> {
        host.serve_once(connection).await
    }
}

pub async fn serve<A: Bootstrapped>(running: Running<A>, initialize: bool) -> Result<()> {
    let raft = running.host.raft.clone();
    if initialize {
        if running.members.keys().next() != Some(&running.member) {
            return Err("initialize only on the lowest enrolled member".into());
        }
        // Never turn an ordinary restart into implicit cluster formation.
        raft.initialize(running.members).await?;
    }
    let enrollment_policy = running.replica_network.policy_id();
    let serving = raft.clone();
    let mut replicas = tokio::spawn(async move { running.replica_network.serve(serving).await });
    let host = running.host.clone();
    let mut bootstrap = tokio::spawn(async move { A::bootstrap(&host).await });
    println!(
        "{}",
        serde_json::json!({"ready":true,"readiness":"listeners_bound",
        "profile":A::HOST_PROFILE,"member":running.member,
        "replica_profile":A::REPLICATION_PROFILE,"enrollment_policy":enrollment_policy,
        "client_address":running.client_endpoint.local_addr()?.to_string(),
        "replica_address":running.replica_endpoint.local_addr()?.to_string()})
    );
    let admission = Arc::new(Semaphore::new(16));
    let mut requests = JoinSet::new();
    let stopping = tokio::signal::ctrl_c();
    tokio::pin!(stopping);
    let mut replica_joined = false;
    let mut bootstrap_joined = false;
    let result = loop {
        tokio::select! {
            signal = &mut stopping => { break signal.map_err(Into::into); }
            result = &mut replicas => { replica_joined = true; break Err(format!("replica listener stopped {result:?}").into()); }
            result = &mut bootstrap, if !bootstrap_joined => {
                bootstrap_joined = true;
                match result {
                    Ok(Ok(())) => {},
                    other => break Err(format!("service genesis initialization failed {other:?}").into()),
                }
            }
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            incoming = running.client_endpoint.accept() => {
                let Some(incoming) = incoming else { break Err("client listener closed".into()); };
                let Ok(permit) = admission.clone().try_acquire_owned() else { incoming.refuse(); continue; };
                let host = running.host.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(connection)) = timeout(Duration::from_secs(5), incoming).await {
                        while A::serve_once(&host,&connection).await.is_ok() {}
                        connection.close(0_u32.into(), b"world session ended");
                    }
                });
            }
        }
    };
    running
        .client_endpoint
        .close(0_u32.into(), b"operator shutdown");
    running
        .replica_endpoint
        .close(0_u32.into(), b"operator shutdown");
    bootstrap.abort();
    replicas.abort();
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    if !bootstrap_joined {
        let _ = bootstrap.await;
    }
    if !replica_joined {
        let _ = replicas.await;
    }
    timeout(Duration::from_secs(5), raft.shutdown()).await??;
    result
}
