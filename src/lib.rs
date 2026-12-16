use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use rand::{distributions::Alphanumeric, Rng};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{
    fs,
    sync::{Mutex, Semaphore},
};
pub const MAX_UPLOAD: usize = 5 * 1024 * 1024;
#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub admin_token: String,
    pub ttl: Duration,
    pub quota: u64,
    pub max_upload: usize,
}
#[derive(Clone)]
struct App {
    cfg: Config,
    lock: Arc<Mutex<()>>,
    rates: Arc<Mutex<HashMap<std::net::IpAddr, (u64, u32)>>>,
    permits: Arc<Semaphore>,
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
async fn admit(
    State(s): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> axum::response::Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    {
        let mut rates = s.rates.lock().await;
        rates.retain(|_, (start, _)| now.saturating_sub(*start) < 60);
        let entry = rates.entry(peer.ip()).or_insert((now, 0));
        if entry.1 >= 30 {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        entry.1 += 1;
    }
    let _permit = match s.permits.try_acquire() {
        Ok(p) => p,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    next.run(req).await
}
async fn upload(State(s): State<App>, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let key = headers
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
}
