//! Optional local preview of a bundled static site. The native client remains independent.
//! Only synthetic identities from this process can be selected by its own loopback page.
use crate::cluster::Cluster;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet};
use wrp_node::{companion, Result};

const ASSET_LIMIT: usize = 2 * 1024 * 1024;
const SITE_LIMIT: usize = 16 * ASSET_LIMIT;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' http://127.0.0.1:*; worker-src 'self'; manifest-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'";

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    files: Vec<File>,
}

#[derive(Deserialize)]
struct File {
    path: String,
    bytes: usize,
    sha256: String,
}

type Files = BTreeMap<String, Bytes>;

struct Site {
    host: String,
    origin: String,
    files: Files,
    players: Vec<(SocketAddr, String)>,
}

fn valid_file(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.split('/').all(|segment| {
            !segment.is_empty()
                && segment.len() <= 96
                && !segment.starts_with('.')
                && !segment.ends_with('.')
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

fn read_bounded(root: &Path, name: &str, max: usize) -> Result<Vec<u8>> {
    if !valid_file(name) {
        return Err("invalid_web_name".into());
    }
    let path = root.join(name);
    if !path.is_file() || path.canonicalize()? != path {
        return Err("invalid_web_path".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err("web_file_too_large".into());
    }
    Ok(bytes)
}

fn load(root: &Path) -> Result<Files> {
    let root = root.canonicalize()?;
    let raw = read_bounded(&root, "release-manifest.json", 128 * 1024)?;
    let manifest: Manifest = serde_json::from_slice(&raw)?;
    if manifest.schema != "wrp-static-web-release/1" || manifest.files.len() > 256 {
        return Err("unknown_web_manifest".into());
    }
    let mut files = Files::new();
    let mut total = 0;
    for item in manifest.files {
        let bytes = read_bounded(&root, &item.path, ASSET_LIMIT)?;
        total += bytes.len();
        let hash: String = digest(&SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if total > SITE_LIMIT
            || item.bytes != bytes.len()
            || hash != item.sha256
            || files
                .insert(format!("/{}", item.path), Bytes::from(bytes))
                .is_some()
        {
            return Err("web_inventory_mismatch".into());
        }
    }
    if !["/index.html", "/404.html", "/world/helios/index.html"]
        .iter()
        .all(|p| files.contains_key(*p))
    {
        return Err("incomplete_web_bundle".into());
    }
    // The in-memory map is immutable. A path supplied by a browser never reaches the disk.
    Ok(files)
}

fn content_type(path: &str) -> Option<&'static str> {
    Some(match path.rsplit('.').next()? {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "webmanifest" => "application/manifest+json",
        "xml" => "application/xml",
        "txt" => "text/plain; charset=utf-8",
        _ => return None,
    })
}

fn secure(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn matches_header(headers: &HeaderMap, key: &'static str, expected: &str) -> bool {
    let mut values = headers.get_all(key).iter();
    values.next().is_some_and(|value| value == expected) && values.next().is_none()
}

async fn page(
    State(site): State<Arc<Site>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Response {
    if !matches_header(&headers, "host", &site.host)
        || !matches!(method, Method::GET | Method::HEAD)
    {
        return secure(StatusCode::FORBIDDEN.into_response());
    }
    let path = uri.path();
    let index = format!("{}/index.html", path.trim_end_matches('/'));
    let (status, key) = if site.files.contains_key(&index) {
        (StatusCode::OK, index.as_str())
    } else if site.files.contains_key(path) && content_type(path).is_some() {
        (StatusCode::OK, path)
    } else {
        (StatusCode::NOT_FOUND, "/404.html")
    };
    secure(
        (
            status,
            [(
                header::CONTENT_TYPE,
                content_type(key).unwrap_or("application/octet-stream"),
            )],
            site.files[key].clone(),
        )
            .into_response(),
    )
}

async fn select_player(State(site): State<Arc<Site>>, headers: HeaderMap, body: Bytes) -> Response {
    if !matches_header(&headers, "host", &site.host)
        || !matches_header(&headers, "origin", &site.origin)
        || !matches_header(&headers, "sec-fetch-site", "same-origin")
        || !matches_header(&headers, "x-wrp-trial", "1")
    {
        return secure(StatusCode::FORBIDDEN.into_response());
    }
    let player = match body.as_ref() {
        b"1" => 0,
        b"2" => 1,
        _ => return secure(StatusCode::BAD_REQUEST.into_response()),
    };
    let (address, capability) = &site.players[player];
    secure(
        Json(json!({
            "profile":"wrp-local-trial/1","player":player+1,
            "address":format!("http://{address}"),"capability":capability
        }))
        .into_response(),
    )
}

pub async fn play(group: &mut Cluster, path: &Path) -> Result<()> {
    let files = load(path)?;
    group.start(true).await?;
    let (leader, _) = group.leader().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let mut players = Vec::new();
    let mut tasks = JoinSet::new();
    for actor in [1, 2] {
        let config = group.companion_config(leader, actor)?;
        let (socket, app, capability) =
            companion::bind(&config, &origin, (Ipv4Addr::LOCALHOST, 0).into()).await?;
        players.push((socket.local_addr()?, capability));
        tasks.spawn(async move { axum::serve(companion::BoundedListener::new(socket), app).await });
    }
    let url = format!("{origin}/world/helios?trial=1");
    let site = Arc::new(Site {
        host,
        origin,
        players,
        files,
    });
    let app = Router::new()
        .route("/__wrp_trial/session", post(select_player))
        .fallback(page)
        .layer(DefaultBodyLimit::max(16))
        .with_state(site);
    tasks.spawn(async move { axum::serve(companion::BoundedListener::new(listener), app).await });
    println!("{url}");
    std::io::stdout().flush()?;
    eprintln!("Open this local URL in two tabs and choose a different pilot in each.");
    eprintln!("Temporary synthetic world. Press Enter to stop all three voters. Sessions expire in 30 minutes.");
    let (done, mut closed) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = std::io::stdin().read(&mut [0_u8]);
        let _ = done.send(());
    });
    let result = tokio::select! {
        _=&mut closed=>Ok(()),
        _=tasks.join_next()=>Err("trial_listener_failed".into()),
        _=tokio::time::sleep(Duration::from_secs(companion::SESSION_SECONDS))=>Ok(()),
        _=tokio::signal::ctrl_c()=>Ok(()),
    };
    tasks.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_names_are_portable_and_bounded() {
        for name in [
            "index.html",
            "static/world-BxaQwX84.js",
            "_headers",
            "world/helios/index.html",
        ] {
            assert!(valid_file(name));
        }
        for name in [
            "",
            "../other",
            "/root",
            "C:/tmp",
            "bad\\name",
            "a//b",
            "a/b.",
            "a/.private",
            "a%2fb",
        ] {
            assert!(!valid_file(name));
        }
    }

    #[tokio::test]
    async fn player_selection_only_accepts_the_exact_loopback_origin() {
        let host = "127.0.0.1:3456";
        let origin = format!("http://{host}");
        let site = Arc::new(Site {
            host: host.into(),
            origin: origin.clone(),
            files: Files::new(),
            players: vec![((Ipv4Addr::LOCALHOST, 4567).into(), "test-only".into())],
        });
        let mut headers = HeaderMap::new();
        for (key, value) in [
            ("host", host),
            ("origin", &origin),
            ("sec-fetch-site", "same-origin"),
            ("x-wrp-trial", "1"),
        ] {
            headers.insert(key, HeaderValue::from_str(value).unwrap());
        }
        for name in ["host", "origin", "sec-fetch-site", "x-wrp-trial"] {
            let mut wrong = headers.clone();
            wrong.remove(name);
            let denied = select_player(State(site.clone()), wrong, Bytes::from_static(b"1")).await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }
        let response = select_player(State(site), headers, Bytes::from_static(b"1")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
