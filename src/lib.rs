use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
    Extension, Json, Router,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rand::{distributions::Alphanumeric, Rng};
use serde::Serialize;
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    fs,
    net::TcpListener,
    sync::{watch, Mutex, Semaphore},
};
use tower::ServiceExt;

pub const MAX_UPLOAD: usize = 5 * 1024 * 1024;
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
enum IpRange {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpRange {
    fn from_cidr(raw: &str) -> Result<Self, String> {
        if let Some((ip_str, prefix_str)) = raw.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|e| format!("invalid IP in trusted proxy {raw:?}: {e}"))?;
            let prefix: u32 = prefix_str
                .parse()
                .map_err(|e| format!("invalid CIDR prefix in trusted proxy {raw:?}: {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 CIDR prefix out of range in {raw:?}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Ok(Self::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 CIDR prefix out of range in {raw:?}"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Ok(Self::V6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = raw
                .parse()
                .map_err(|e| format!("invalid IP in trusted proxy {raw:?}: {e}"))?;
            Ok(match ip.to_canonical() {
                IpAddr::V4(v4) => Self::V4 {
                    net: u32::from(v4),
                    mask: !0u32,
                },
                IpAddr::V6(v6) => Self::V6 {
                    net: u128::from(v6),
                    mask: !0u128,
                },
            })
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match (self, ip, canonical) {
            (Self::V4 { net, mask }, _, IpAddr::V4(v4)) => (u32::from(v4) & mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6), _) => (u128::from(v6) & mask) == *net,
            (Self::V6 { net, mask }, _, IpAddr::V6(v6)) => (u128::from(v6) & mask) == *net,
            _ => false,
        }
    }
}

/// Set of reverse-proxy IPs/CIDRs trusted to supply `X-Forwarded-For` for rate limiting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    ranges: Vec<IpRange>,
}

impl TrustedProxies {
    pub fn none() -> Self {
        Self { ranges: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }
}

impl std::str::FromStr for TrustedProxies {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::none());
        }
        let mut ranges = Vec::new();
        for part in trimmed.split(',') {
            let item = part.trim();
            if item.is_empty() {
                return Err("empty entry in trusted proxy list".to_owned());
            }
            if item.eq_ignore_ascii_case("none") {
                return Err("'none' cannot be combined with other trusted proxy entries".to_owned());
            }
            if item.eq_ignore_ascii_case("loopback") {
                ranges.push(IpRange::from_cidr("127.0.0.0/8")?);
                ranges.push(IpRange::from_cidr("::1/128")?);
            } else {
                ranges.push(IpRange::from_cidr(item)?);
            }
        }
        Ok(Self { ranges })
    }
}

#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub admin_token: String,
    pub ttl: Duration,
    pub quota: u64,
    pub max_upload: usize,
    pub body_read_timeout: Duration,
    pub trusted_proxies: TrustedProxies,
}

#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub header_read_timeout: Duration,
    pub max_connections: usize,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}
#[derive(Clone)]
struct App {
    cfg: Config,
    lock: Arc<Mutex<()>>,
    rates: Arc<Mutex<HashMap<std::net::IpAddr, (u64, u32)>>>,
    in_flight: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
    permits: Arc<Semaphore>,
}

const MAX_CONCURRENT_PER_CLIENT: usize = 2;

struct InFlightGuard {
    map: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
    ip: std::net::IpAddr,
}

impl InFlightGuard {
    fn try_acquire(
        map: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
    ) -> Option<Self> {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_CONCURRENT_PER_CLIENT {
            return None;
        }
        *count += 1;
        drop(guard);
        Some(Self { map, ip })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}
#[derive(Serialize)]
struct Receipt {
    id: String,
    expires_at: u64,
}
fn valid_age(b: &[u8]) -> bool {
    let mut input = std::io::Cursor::new(b);
    age::Decryptor::new(&mut input).is_ok()
        && b.starts_with(b"age-encryption.org/v1\n")
        && b[..input.position() as usize]
            .split(|c| *c == b'\n')
            .any(|line| line.starts_with(b"-> X25519 "))
        && b.len().saturating_sub(input.position() as usize) >= 16
}
fn auth(h: &HeaderMap, token: &str) -> bool {
    let got = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    bool::from(got.as_bytes().ct_eq(token.as_bytes())) && !token.is_empty()
}
pub fn app(cfg: Config) -> Router {
    let max_upload = cfg.max_upload;
    let state = App {
        cfg,
        lock: Arc::new(Mutex::new(())),
        rates: Arc::new(Mutex::new(HashMap::new())),
        in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
        permits: Arc::new(Semaphore::new(8)),
    };
    let worker = state.clone();
    tokio::spawn(async move {
        loop {
            {
                let _guard = worker.lock.lock().await;
                let _ = prune(&worker.cfg.root).await;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/v1/logs",
            post(upload).route_layer(middleware::from_fn_with_state(state.clone(), admit)),
        )
        .route("/v1/admin/logs/{id}", get(fetch).delete(remove))
        .layer(DefaultBodyLimit::max(max_upload))
        .with_state(state)
}
/// Serve the HTTP/1.1 API with bounded header timeouts, total connection cap, and graceful shutdown.
pub async fn serve(
    listener: TcpListener,
    cfg: Config,
    opts: ServeOptions,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let router = app(cfg);
    let conn_permits = Arc::new(Semaphore::new(opts.max_connections.max(1)));
    let (signal_tx, signal_rx) = watch::channel(());
    tokio::spawn(async move {
        shutdown.await;
        drop(signal_rx);
    });
    let (close_tx, close_rx) = watch::channel(());

    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = signal_tx.closed() => break,
        };
        let (stream, remote_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                if !is_connection_error(&err) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
        };
        let Ok(conn_permit) = conn_permits.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let svc = router.clone().layer(Extension(ConnectInfo(remote_addr)));
        let hyper_service = TowerToHyperService::new(
            svc.map_request(|req: Request<hyper::body::Incoming>| req.map(axum::body::Body::new)),
        );
        let signal_tx = signal_tx.clone();
        let close_rx = close_rx.clone();
        let header_read_timeout = opts.header_read_timeout;
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            let _close_rx = close_rx;
            let io = TokioIo::new(stream);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout);
            let mut conn = pin!(builder.serve_connection(io, hyper_service));
            let mut shutting_down = false;
            loop {
                tokio::select! {
                    res = conn.as_mut() => {
                        let _ = res;
                        break;
                    }
                    _ = signal_tx.closed(), if !shutting_down => {
                        shutting_down = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
        });
    }

    drop(close_rx);
    drop(listener);
    close_tx.closed().await;
    Ok(())
}

fn is_connection_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

fn rate_limit_ip(trusted: &TrustedProxies, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    if trusted.is_empty() || !trusted.contains(peer) {
        return peer;
    }
    let mut hops = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        let Ok(s) = val.to_str() else {
            return peer;
        };
        for part in s.split(',') {
            hops.push(part.trim());
        }
    }
    if hops.is_empty() {
        return peer;
    }
    for hop in hops.into_iter().rev() {
        if hop.is_empty() {
            return peer;
        }
        let Ok(ip) = hop.parse::<IpAddr>() else {
            return peer;
        };
        let ip = ip.to_canonical();
        if !trusted.contains(ip) {
            return ip;
        }
    }
    peer
}

async fn admit(
    State(s): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> axum::response::Response {
    let client_ip = rate_limit_ip(&s.cfg.trusted_proxies, peer.ip(), req.headers());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    {
        let mut rates = s.rates.lock().await;
        rates.retain(|_, (start, _)| now.saturating_sub(*start) < 60);
        let entry = rates.entry(client_ip).or_insert((now, 0));
        if entry.1 >= 30 {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        entry.1 += 1;
    }
    let Some(_client_slot) = InFlightGuard::try_acquire(s.in_flight.clone(), client_ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let _permit = match s.permits.try_acquire() {
        Ok(p) => p,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    next.run(req).await
}
async fn upload(State(s): State<App>, req: Request) -> impl IntoResponse {
    let key = req
        .headers()
        .get("x-howl-key-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if key.is_empty()
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return (StatusCode::BAD_REQUEST, "invalid key ID").into_response();
    }
    let body =
        match tokio::time::timeout(s.cfg.body_read_timeout, Bytes::from_request(req, &s)).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(rejection)) => return rejection.into_response(),
            Err(_) => return (StatusCode::REQUEST_TIMEOUT, "request body timeout").into_response(),
        };
    if body.len() > s.cfg.max_upload {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
    }
    if !valid_age(&body) {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid age ciphertext").into_response();
    }
    let _g = s.lock.lock().await;
    if fs::create_dir_all(&s.cfg.root).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if prune(&s.cfg.root).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let mut rd = match fs::read_dir(&s.cfg.root).await {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut used = 0u64;
    let mut count = 0u64;
    loop {
        let e = match rd.next_entry().await {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        if e.path().extension().is_some_and(|x| x == "age") {
            let m = match e.metadata().await {
                Ok(m) => m,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            count += 1;
            used = used.saturating_add(m.len().saturating_add(16384))
        }
    }
    if count >= 10000 || used.saturating_add(body.len() as u64).saturating_add(16384) > s.cfg.quota
    {
        return (StatusCode::INSUFFICIENT_STORAGE, "quota exceeded").into_response();
    }
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(s.cfg.ttl.as_secs());
    for _ in 0..128 {
        let id = format!(
            "collie-log-{}",
            rand::thread_rng()
                .sample_iter(&Alphanumeric)
                .take(20)
                .map(char::from)
                .collect::<String>()
                .to_lowercase()
        );
        match store(&s.cfg.root, &id, expiry, &body).await {
            Ok(()) => {
                return (
                    StatusCode::CREATED,
                    Json(Receipt {
                        id,
                        expires_at: expiry,
                    }),
                )
                    .into_response()
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                eprintln!("upload storage failed: {e}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}
// The server exclusively locks the data directory. Publishing never replaces a file.
async fn store(root: &std::path::Path, id: &str, expiry: u64, body: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let tmp = root.join(format!(".{id}.tmp"));
    let dst = root.join(format!("{id}.age"));
    let exp = root.join(format!("{id}.expires"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await?;
    let mut owns_exp = false;
    let mut owns_dst = false;
    let result = async {
        match fs::symlink_metadata(&dst).await {
            Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut meta = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&exp)
            .await?;
        owns_exp = true;
        meta.write_all(expiry.to_string().as_bytes()).await?;
        meta.sync_all().await?;
        file.write_all(body).await?;
        file.sync_all().await?;
        fs::hard_link(&tmp, &dst).await?;
        owns_dst = true;
        fs::remove_file(&tmp).await?;
        fs::File::open(root).await?.sync_all().await?;
        Ok(())
    }
    .await;
    if let Err(original) = result {
        let mut failures = Vec::new();
        let blob_removed = if owns_dst {
            match remove_if_present(dst).await {
                Ok(()) => true,
                Err(e) => {
                    failures.push(format!("ciphertext cleanup: {e}"));
                    false
                }
            }
        } else {
            true
        };
        if let Err(e) = remove_if_present(tmp).await {
            failures.push(format!("temporary cleanup: {e}"));
        }
        if owns_exp && blob_removed {
            if let Err(e) = remove_if_present(exp).await {
                failures.push(format!("expiry cleanup: {e}"));
            }
        }
        match fs::File::open(root).await {
            Ok(dir) => {
                if let Err(e) = dir.sync_all().await {
                    failures.push(format!("directory sync: {e}"));
                }
            }
            Err(e) => failures.push(format!("directory open: {e}")),
        }
        if !failures.is_empty() {
            return Err(std::io::Error::other(format!(
                "{original}; {}",
                failures.join("; ")
            )));
        }
        return Err(original);
    }
    Ok(())
}
async fn fetch(State(s): State<App>, Path(id): Path<String>, h: HeaderMap) -> impl IntoResponse {
    if !auth(&h, &s.cfg.admin_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !safe_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let _g = s.lock.lock().await;
    let expiry = fs::read_to_string(s.cfg.root.join(format!("{id}.expires")))
        .await
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if expiry
        <= SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match fs::read(s.cfg.root.join(format!("{id}.age"))).await {
        Ok(b) => (
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            b,
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn remove(State(s): State<App>, Path(id): Path<String>, h: HeaderMap) -> impl IntoResponse {
    if !auth(&h, &s.cfg.admin_token) {
        return StatusCode::UNAUTHORIZED;
    }
    if !safe_id(&id) {
        return StatusCode::NOT_FOUND;
    }
    let _g = s.lock.lock().await;
    if remove_if_present(s.cfg.root.join(format!("{id}.age")))
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    if remove_if_present(s.cfg.root.join(format!("{id}.expires")))
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    match fs::File::open(&s.cfg.root).await {
        Ok(dir) => {
            if dir.sync_all().await.is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR,
    }
    StatusCode::NO_CONTENT
}
async fn remove_if_present(path: PathBuf) -> std::io::Result<()> {
    match fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
fn safe_id(s: &str) -> bool {
    s.starts_with("collie-log-")
        && s.len() == 31
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
pub fn cli_id_valid(s: &str) -> bool {
    safe_id(s)
}
pub async fn prune(root: &PathBuf) -> std::io::Result<usize> {
    let mut n = 0;
    let mut first_error = None;
    let mut entries = match fs::read_dir(root).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if !path.extension().is_some_and(|x| x == "expires") {
            continue;
        }
        let result = async {
            let value = fs::read_to_string(&path).await?;
            let expiry = value
                .parse::<u64>()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            if expiry
                <= SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            {
                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                remove_if_present(root.join(format!("{stem}.age"))).await?;
                remove_if_present(path).await?;
                return Ok::<bool, std::io::Error>(true);
            }
            Ok(false)
        }
        .await;
        match result {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }
    match first_error {
        Some(e) => Err(e),
        None => Ok(n),
    }
}

/// Acquire exclusive ownership of a data directory for the process lifetime.
pub fn lock_data(root: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(root)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".howl.lock"))?;
    file.try_lock()
        .map_err(|e| std::io::Error::other(format!("data directory is locked: {e}")))?;
    Ok(file)
}
/// Remove interrupted writes and records missing one half of their pair.
pub async fn recover(root: &PathBuf) -> std::io::Result<()> {
    let mut entries = fs::read_dir(root).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".tmp")) {
            if safe_id(id) {
                fs::remove_file(entry.path()).await?;
            }
        } else if let Some(id) = name.strip_suffix(".age") {
            if safe_id(id) && !root.join(format!("{id}.expires")).exists() {
                fs::remove_file(entry.path()).await?;
            }
        } else if let Some(id) = name.strip_suffix(".expires") {
            if safe_id(id) && !root.join(format!("{id}.age")).exists() {
                fs::remove_file(entry.path()).await?;
            }
        }
    }
    prune(root).await?;
    Ok(())
}

#[cfg(test)]
mod storage_tests {
    use super::*;
    #[tokio::test]
    async fn prune_continues_after_bad_expiry_and_preserves_record() {
        let root = std::env::temp_dir().join(format!(
            "howl-prune-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&root).await.unwrap();
        fs::write(root.join("bad.expires"), b"invalid")
            .await
            .unwrap();
        fs::write(root.join("bad.age"), b"preserve").await.unwrap();
        fs::write(root.join("expired.expires"), b"0").await.unwrap();
        fs::write(root.join("expired.age"), b"remove")
            .await
            .unwrap();
        assert!(prune(&root).await.is_err());
        assert!(root.join("bad.age").exists());
        assert!(root.join("bad.expires").exists());
        assert!(!root.join("expired.age").exists());
        assert!(!root.join("expired.expires").exists());
        fs::remove_dir_all(root).await.unwrap();
    }
    #[tokio::test]
    async fn collisions_preserve_existing_files_and_partial_reservations() {
        let root = std::env::temp_dir().join(format!(
            "howl-storage-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&root).await.unwrap();
        let id = "collie-log-abcdefghijklmnopqrst";
        let tmp = root.join(format!(".{id}.tmp"));
        let age = root.join(format!("{id}.age"));
        let exp = root.join(format!("{id}.expires"));
        fs::write(&tmp, b"existing temp").await.unwrap();
        assert_eq!(
            store(&root, id, 123, b"new").await.unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&tmp).await.unwrap(), b"existing temp");
        fs::remove_file(&tmp).await.unwrap();
        fs::write(&age, b"existing blob").await.unwrap();
        assert_eq!(
            store(&root, id, 123, b"new").await.unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&age).await.unwrap(), b"existing blob");
        assert!(!exp.exists());
        fs::remove_file(&age).await.unwrap();
        fs::write(&exp, b"existing expiry").await.unwrap();
        assert_eq!(
            store(&root, id, 123, b"new").await.unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&exp).await.unwrap(), b"existing expiry");
        assert!(!tmp.exists());
        fs::remove_file(&exp).await.unwrap();
        store(&root, id, 123, b"new").await.unwrap();
        assert_eq!(fs::read(&age).await.unwrap(), b"new");
        assert_eq!(fs::read(&exp).await.unwrap(), b"123");
        fs::remove_dir_all(root).await.unwrap();
    }

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn property_config() -> (u64, usize) {
        let seed = std::env::var("COLLIE_PROPERTY_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20261216);
        let runs = std::env::var("COLLIE_PROPERTY_RUNS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300);
        (seed, runs)
    }

    #[test]
    fn property_valid_age_rejects_arbitrary_non_age_bytes_without_panic() {
        let (seed, runs) = property_config();
        let mut rng = seed;
        for case in 0..runs {
            let len = (splitmix64(&mut rng) % 128) as usize;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                buf.push((splitmix64(&mut rng) & 0xFF) as u8);
            }
            assert!(
                !valid_age(&buf),
                "seed={seed} case={case}: random bytes unexpectedly passed valid_age"
            );
            // Prefix with age header banner but garbage recipient/body must still fail closed.
            let mut prefixed = b"age-encryption.org/v1\n".to_vec();
            prefixed.extend_from_slice(&buf);
            assert!(
                !valid_age(&prefixed),
                "seed={seed} case={case}: garbage age body unexpectedly passed valid_age"
            );
        }
    }

    #[test]
    fn property_auth_never_accepts_empty_or_mismatched_tokens() {
        let (seed, runs) = property_config();
        let mut rng = seed ^ 0xA5A5_5A5A;
        let mut empty_headers = HeaderMap::new();
        empty_headers.insert("authorization", "Bearer ".parse().unwrap());
        assert!(!auth(&empty_headers, ""));

        for case in 0..runs {
            let tok = format!("tok-{:016x}", splitmix64(&mut rng));
            let wrong = format!("tok-{:016x}", splitmix64(&mut rng) ^ 1);
            let mut h_good = HeaderMap::new();
            h_good.insert("authorization", format!("Bearer {tok}").parse().unwrap());
            assert!(auth(&h_good, &tok), "seed={seed} case={case}");
            if tok != wrong {
                assert!(!auth(&h_good, &wrong), "seed={seed} case={case}");
            }
            let mut h_scheme = HeaderMap::new();
            h_scheme.insert("authorization", format!("Basic {tok}").parse().unwrap());
            assert!(!auth(&h_scheme, &tok), "seed={seed} case={case}");
        }
    }

    #[test]
    fn trusted_proxies_parsing_and_xff_extraction() {
        let none: TrustedProxies = "none".parse().unwrap();
        assert!(none.is_empty());
        assert_eq!("".parse::<TrustedProxies>().unwrap(), none);
        assert_eq!("  NONE  ".parse::<TrustedProxies>().unwrap(), none);

        let lb: TrustedProxies = "loopback".parse().unwrap();
        assert!(lb.contains("127.0.0.1".parse().unwrap()));
        assert!(lb.contains("127.1.2.3".parse().unwrap()));
        assert!(lb.contains("::1".parse().unwrap()));
        assert!(lb.contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!lb.contains("10.0.0.1".parse().unwrap()));

        let custom: TrustedProxies = "loopback, 10.20.0.0/16, 2001:db8::/32".parse().unwrap();
        assert!(custom.contains("127.0.0.1".parse().unwrap()));
        assert!(custom.contains("10.20.5.6".parse().unwrap()));
        assert!(!custom.contains("10.21.5.6".parse().unwrap()));
        assert!(custom.contains("2001:db8::1".parse().unwrap()));
        assert!(!custom.contains("2001:db9::1".parse().unwrap()));

        assert!("none,127.0.0.1".parse::<TrustedProxies>().is_err());
        assert!("127.0.0.1,".parse::<TrustedProxies>().is_err());
        assert!("127.0.0.1/33".parse::<TrustedProxies>().is_err());
        assert!("::1/129".parse::<TrustedProxies>().is_err());
        assert!("not-an-ip".parse::<TrustedProxies>().is_err());

        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "garbage".parse().unwrap());
        headers.append(
            "x-forwarded-for",
            "198.51.100.7, 10.20.1.2".parse().unwrap(),
        );
        assert_eq!(
            rate_limit_ip(&custom, "127.0.0.1".parse().unwrap(), &headers),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        // Non-trusted peer ignores XFF even when trusted proxies are configured.
        assert_eq!(
            rate_limit_ip(&custom, "192.0.2.5".parse().unwrap(), &headers),
            "192.0.2.5".parse::<IpAddr>().unwrap()
        );
    }
}
