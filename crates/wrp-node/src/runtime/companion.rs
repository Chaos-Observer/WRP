//! A bounded loopback browser bridge for one operator-configured QUIC identity.
//! The bearer grants this configured actor's alpha world actions. Keep it in
//! browser memory only. No private key or arbitrary proxy destination is exposed.
use crate::{
    config::{open_client, Client},
    social_service::{SocialReply, SocialRequest, SOCIAL_PROFILE},
    Result, WorldReply, WorldRequest,
};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use wrp_core::OperationId;

mod account_assets;

pub const SESSION_SECONDS: u64 = 1800;
pub const MAX_REQUEST_BYTES: usize = 8192;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserRequest {
    pub operation: OperationId,
    pub request: WorldRequest,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SocialBrowserRequest {
    pub operation: OperationId,
    pub request: SocialRequest,
}
#[derive(Clone, Copy)]
enum Service {
    Account,
    AccountAssets,
    Assets,
    Alpine,
    World,
    Social,
}
struct Bridge {
    inventory: Option<account_assets::Binding>,
    survey_grant: Option<crate::account_region::View>,
    service: Service,
    client: Client,
    access: Access,
    capacity: Semaphore,
}

struct Access {
    origin: String,
    host: String,
    token: String,
    started: Instant,
}

/// At most 32 live loopback HTTP connections. Each connection has one absolute
/// 30-second lifetime, including incomplete headers and idle keepalive time.
pub struct BoundedListener {
    inner: tokio::net::TcpListener,
    admission: Arc<Semaphore>,
    lifetime: Duration,
}
impl BoundedListener {
    pub fn new(inner: tokio::net::TcpListener) -> Self {
        Self::with_limits(inner, 32, Duration::from_secs(30))
    }
    fn with_limits(inner: tokio::net::TcpListener, capacity: usize, lifetime: Duration) -> Self {
        Self {
            inner,
            admission: Arc::new(Semaphore::new(capacity)),
            lifetime,
        }
    }
}
pub struct BoundedIo {
    inner: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
}
impl BoundedIo {
    fn expired(&mut self, context: &mut std::task::Context<'_>) -> bool {
        use std::future::Future;
        self.deadline.as_mut().poll(context).is_ready()
    }
}
impl tokio::io::AsyncRead for BoundedIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.expired(context) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(context, bytes)
    }
}
impl tokio::io::AsyncWrite for BoundedIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.expired(context) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(context, bytes)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.expired(context) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.expired(context) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
        }
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
impl axum::serve::Listener for BoundedListener {
    type Io = BoundedIo;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let permit = self
                .admission
                .clone()
                .acquire_owned()
                .await
                .expect("admission remains open");
            match self.inner.accept().await {
                Ok((inner, address)) => {
                    return (
                        BoundedIo {
                            inner,
                            _permit: permit,
                            deadline: Box::pin(tokio::time::sleep(self.lifetime)),
                        },
                        address,
                    )
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// The session capability is returned to the interactive caller once. It must
/// never be included in a captured log, URL, report or persisted browser store.
pub async fn bind(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::World).await
}
/// The social capability is separate from every world companion capability.
pub async fn bind_social(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::Social).await
}
pub async fn bind_account(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::Account).await
}
pub async fn bind_alpine(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::Alpine).await
}
pub async fn bind_assets(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::Assets).await
}
/// Device-authorized account inventory. Never exposes account administration.
pub async fn bind_account_assets(
    config: &Path,
    origin: &str,
    address: SocketAddr,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    bind_service(config, origin, address, Service::AccountAssets).await
}
async fn bind_service(
    config: &Path,
    origin: &str,
    address: SocketAddr,
    service: Service,
) -> Result<(tokio::net::TcpListener, Router, String)> {
    if !address.ip().is_loopback() {
        return Err("companion must bind a numeric loopback address".into());
    }
    validate_origin(origin)?;
    let client = match service {
        Service::Account => crate::account_client::open_client(config)?,
        Service::Assets => crate::asset_service::open_client(config)?,
        Service::AccountAssets => crate::clients::account_assets::open_client(config)?,
        Service::World => open_client(config)?,
        Service::Alpine => crate::alpine::open_client(config)?,
        Service::Social => crate::config::open_social_client(config)?,
    };
    if client.config.actor.is_none() {
        return Err("companion requires configured scenario actor".into());
    }
    let listener = tokio::net::TcpListener::bind(address).await?;
    let host = listener.local_addr()?.to_string();
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| "session random source unavailable")?;
    use std::fmt::Write;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        write!(&mut token, "{byte:02x}").expect("writing to string");
    }
    // Pin the original grant at launch. A later re-enrollment requires a new
    // local bridge even if the TLS key and account have stayed the same.
    let survey_grant = if matches!(service, Service::Account) {
        let crate::account_region::Response::Snapshot(view) =
            crate::account_client::execute(&client, &crate::account_region::Command::Snapshot)
                .await?
        else {
            return Err("no authorized survey device".into());
        };
        Some(view)
    } else {
        None
    };
    let inventory = if matches!(service, Service::AccountAssets) {
        Some(account_assets::Binding::pin(&client).await?)
    } else {
        None
    };
    let state = Arc::new(Bridge {
        inventory,
        survey_grant,
        service,
        client,
        access: Access {
            origin: origin.into(),
            host,
            token: token.clone(),
            started: Instant::now(),
        },
        capacity: Semaphore::new(8),
    });
    let router = Router::new()
        .route("/session", get(session).options(preflight))
        .route("/request", post(forward).options(preflight))
        .layer(DefaultBodyLimit::max(match service {
            Service::World | Service::Alpine | Service::Assets | Service::Account => {
                MAX_REQUEST_BYTES
            }
            Service::AccountAssets => crate::services::account_assets::MAX_INPUT,
            Service::Social => crate::social_service::MAX_REQUEST_BYTES,
        }))
        .layer(axum::middleware::from_fn_with_state(state.clone(), protect))
        .with_state(state);
    Ok((listener, router, token))
}
fn validate_origin(origin: &str) -> Result<()> {
    let uri: Uri = origin.parse()?;
    let scheme = uri.scheme_str().ok_or("origin requires scheme")?;
    let authority = uri.authority().ok_or("origin requires authority")?;
    if !matches!(scheme, "http" | "https")
        || authority.as_str().contains('@')
        || format!("{scheme}://{authority}") != origin
    {
        return Err("expected exact HTTP or HTTPS origin without path or credentials".into());
    }
    if scheme == "http" {
        let host = uri.host().ok_or("missing origin host")?;
        let numeric = host.trim_start_matches('[').trim_end_matches(']');
        if host != "localhost"
            && !numeric
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return Err("remote web origin requires HTTPS".into());
        }
    }
    Ok(())
}
fn authorized(state: &Access, headers: &HeaderMap, bearer: bool) -> bool {
    if [header::HOST, header::ORIGIN]
        .iter()
        .any(|name| headers.get_all(name).iter().count() != 1)
        || (bearer && headers.get_all(header::AUTHORIZATION).iter().count() != 1)
        || state.started.elapsed() >= Duration::from_secs(SESSION_SECONDS)
        || headers.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(state.host.as_str())
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(state.origin.as_str())
    {
        return false;
    }
    if !bearer {
        return true;
    }
    let expected = format!("Bearer {}", state.token);
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes())))
}
async fn protect(
    State(state): State<Arc<Bridge>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let is_preflight = request.method() == Method::OPTIONS;
    if !authorized(&state.access, request.headers(), !is_preflight) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Includes body extraction, so a slow body cannot extend its admission.
    let mut response = match tokio::time::timeout(Duration::from_secs(15), next.run(request)).await
    {
        Ok(response) => response,
        Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_str(&state.access.origin).expect("validated origin"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
    headers.insert(
        header::HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    response
}
async fn preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}
async fn survey_request(state: &Bridge, command: crate::account_region::Command) -> Response {
    use crate::account_region::{Command, Response as Answer};
    let Some(grant) = &state.survey_grant else {
        return StatusCode::FORBIDDEN.into_response();
    };
    match &command {
        Command::Snapshot => {}
        Command::Submit(change)
            if change.account == grant.account
                && change.device == grant.device
                && change.epoch == grant.epoch
                && change.enrollment == grant.enrollment
                && change.seed == grant.seed => {}
        _ => return StatusCode::FORBIDDEN.into_response(),
    }
    match crate::account_client::execute(&state.client, &command).await {
        Ok(Answer::Snapshot(view))
            if view.account != grant.account
                || view.device != grant.device
                || view.epoch != grant.epoch
                || view.enrollment != grant.enrollment
                || view.seed != grant.seed =>
        {
            StatusCode::FORBIDDEN.into_response()
        }
        Ok(reply) => Json(reply).into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}
async fn session(State(state): State<Arc<Bridge>>) -> Response {
    let Ok(_permit) = state.capacity.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if let Some(binding) = &state.inventory {
        return binding.session(&state.client).await;
    }
    if matches!(state.service, Service::Account) {
        return survey_request(&state, crate::account_region::Command::Snapshot).await;
    }
    let mut operation = [0; 16];
    if getrandom::getrandom(&mut operation).is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if matches!(state.service, Service::Assets) {
        let Ok(crate::asset_service::Reply::Description(description)) =
            crate::asset_service::execute(
                &state.client,
                OperationId(operation),
                &crate::asset_service::Request::Describe,
            )
            .await
        else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        return Json(description).into_response();
    }
    if matches!(state.service, Service::Alpine) {
        let Ok(crate::alpine::Reply::Description(d)) = crate::alpine::execute(
            &state.client,
            OperationId(operation),
            &crate::alpine::Request::Describe,
        )
        .await
        else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        return Json(d).into_response();
    }
    if matches!(state.service, Service::Social) {
        let result = remote_social_request(
            &state.client,
            SocialBrowserRequest {
                operation: OperationId(operation),
                request: SocialRequest::Describe {
                    profile: if state.client.replicas.is_some() {
                        crate::replicated_social::PROFILE
                    } else {
                        SOCIAL_PROFILE
                    }
                    .into(),
                },
            },
        )
        .await;
        let description = match result {
            Ok(SocialReply::Description(d)) => serde_json::json!(d),
            Ok(SocialReply::ReplicaDescription(d)) => serde_json::json!(d),
            _ => return StatusCode::BAD_GATEWAY.into_response(),
        };
        return Json(serde_json::json!({
            "profile": "wrp-social-companion/1", "description": description,
            "expires_in_seconds": SESSION_SECONDS.saturating_sub(state.access.started.elapsed().as_secs()),
        })).into_response();
    }
    let reply = remote_request(
        &state.client,
        BrowserRequest {
            operation: OperationId(operation),
            request: WorldRequest::Describe,
        },
    )
    .await;
    let Ok(WorldReply::Description(description)) = reply else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if !description.validate(state.client.config.world) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(serde_json::json!({"profile":"wrp-browser-companion/1","world":state.client.config.world,
        "actor":state.client.config.actor,"host_profile":description.host_profile,
        "expires_in_seconds":SESSION_SECONDS.saturating_sub(state.access.started.elapsed().as_secs())})).into_response()
}
async fn forward(State(state): State<Arc<Bridge>>, bytes: Bytes) -> Response {
    let Ok(_permit) = state.capacity.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if let Some(binding) = &state.inventory {
        return binding.forward(&state.client, &bytes).await;
    }
    if matches!(state.service, Service::Account) {
        let Ok(command) = serde_json::from_slice(&bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return survey_request(&state, command).await;
    }
    if matches!(state.service, Service::Assets) {
        let Ok(input) = serde_json::from_slice::<crate::asset_service::Input>(&bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return match crate::asset_service::execute(&state.client, input.operation, &input.request)
            .await
        {
            Ok(reply) => Json(reply).into_response(),
            Err(_) => StatusCode::BAD_GATEWAY.into_response(),
        };
    }
    if matches!(state.service, Service::Alpine) {
        let Ok(input) = serde_json::from_slice::<crate::alpine::Input>(&bytes) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return match crate::alpine::execute(&state.client, input.operation, &input.request).await {
            Ok(reply) => Json(reply).into_response(),
            Err(_) => StatusCode::BAD_GATEWAY.into_response(),
        };
    }
    if matches!(state.service, Service::Social) {
        let input: SocialBrowserRequest = match serde_json::from_slice(&bytes) {
            Ok(input) => input,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        if let SocialRequest::Submit { operation, .. } = &input.request {
            if *operation != input.operation {
                return StatusCode::BAD_REQUEST.into_response();
            }
        }
        return match remote_social_request(&state.client, input).await {
            Ok(reply) => Json(reply).into_response(),
            Err(_) => (StatusCode::BAD_GATEWAY, Json(SocialReply::Unavailable)).into_response(),
        };
    }
    let input: BrowserRequest = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    if let WorldRequest::Submit { intent } = &input.request {
        if Some(intent.actor) != state.client.config.actor || intent.operation != input.operation {
            return StatusCode::BAD_REQUEST.into_response();
        }
    }
    if let WorldRequest::Admit { operation, .. } = &input.request {
        if *operation != input.operation {
            return StatusCode::BAD_REQUEST.into_response();
        }
    }
    let result = remote_request(&state.client, input).await;
    match result {
        Ok(reply) => Json(reply).into_response(),
        // Connection failure and timeout leave application outcome unknown.
        _ => (StatusCode::BAD_GATEWAY, Json(WorldReply::Unavailable)).into_response(),
    }
}

async fn remote_request(client: &Client, input: BrowserRequest) -> Result<WorldReply> {
    crate::world_client::execute(client, input.operation, &input.request).await
}

async fn remote_social_request(
    client: &Client,
    input: SocialBrowserRequest,
) -> Result<SocialReply> {
    crate::social_client::execute(client, input.operation, &input.request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowed_origin_must_be_an_exact_secure_origin() {
        for origin in [
            "http://127.0.0.1:4180",
            "http://localhost:4180",
            "https://world.example",
            "http://[::1]:4180",
        ] {
            assert!(validate_origin(origin).is_ok(), "{origin}");
        }
        for origin in [
            "http://example.com",
            "https://world.example/",
            "https://user@world.example",
            "null",
            "file:///world",
            "https://world.example/path",
            "https://world.example?token=x",
        ] {
            assert!(validate_origin(origin).is_err(), "{origin}");
        }
    }
    #[test]
    fn session_expiry_and_duplicate_headers_are_fail_closed() {
        let mut access = Access {
            origin: "http://127.0.0.1:4180".into(),
            host: "127.0.0.1:9000".into(),
            token: "a".repeat(64),
            started: Instant::now(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:9000"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:4180"),
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", access.token)).unwrap(),
        );
        assert!(authorized(&access, &headers, true));
        for name in [header::HOST, header::ORIGIN, header::AUTHORIZATION] {
            let mut duplicate = headers.clone();
            duplicate.append(name.clone(), headers.get(&name).unwrap().clone());
            assert!(!authorized(&access, &duplicate, true));
        }
        let mut preflight = headers.clone();
        preflight.remove(header::AUTHORIZATION);
        assert!(authorized(&access, &preflight, false));
        assert!(!authorized(&access, &preflight, true));
        access.started = Instant::now() - Duration::from_secs(SESSION_SECONDS);
        assert!(!authorized(&access, &headers, true));
        assert!(!authorized(&access, &preflight, false));
    }

    #[tokio::test]
    async fn connection_admission_releases_permit_only_when_io_is_dropped() {
        use axum::serve::Listener;
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut listener = BoundedListener::with_limits(socket, 1, Duration::from_secs(5));
        let _one = tokio::net::TcpStream::connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await;
        assert_eq!(listener.admission.available_permits(), 0);
        let _two = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        drop(accepted);
        let (second, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap();
        assert_eq!(listener.admission.available_permits(), 0);
        drop(second);
        assert_eq!(listener.admission.available_permits(), 1);
    }

    #[tokio::test]
    async fn connection_deadline_is_absolute_across_partial_reads_and_writes() {
        use axum::serve::Listener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut listener = BoundedListener::with_limits(socket, 1, Duration::from_millis(100));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (mut accepted, _) = listener.accept().await;
        client.write_all(b"a").await.unwrap();
        let mut byte = [0];
        accepted.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [b'a']);
        let error = tokio::time::timeout(Duration::from_secs(2), accepted.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            accepted.write_all(b"b").await.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(
            accepted.flush().await.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(
            accepted.shutdown().await.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }
}
