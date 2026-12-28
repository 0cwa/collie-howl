use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use collie_howl::{app, serve, Config, ServeOptions, TrustedProxies, DEFAULT_BODY_READ_TIMEOUT};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tower::ServiceExt;

#[tokio::test]
async fn rejects_non_age_and_requires_admin_auth() {
    let dir = std::env::temp_dir().join(format!("howl-test-{}", std::process::id()));
    let app = app(Config {
        root: dir,
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        trusted_proxies: TrustedProxies::none(),
    });
    let mut req = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("x-howl-key-id", "test")
        .body(Body::from("plaintext"))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let bad = app.clone().oneshot(req).await.unwrap();
    assert_eq!(bad.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let get = app
        .oneshot(
            Request::builder()
                .uri("/v1/admin/logs/collie-log-12345678901234567890")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::UNAUTHORIZED);
}

fn ciphertext() -> Vec<u8> {
    use std::io::Write;
    let recipient = age::x25519::Identity::generate().to_public();
    let mut out = Vec::new();
    let mut writer =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap()
            .wrap_output(&mut out)
            .unwrap();
    writer.write_all(b"test").unwrap();
    writer.finish().unwrap();
    out
}
fn upload(data: Vec<u8>, ip: &str, key: &str) -> Request<Body> {
    let mut r = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("x-howl-key-id", key)
        .body(Body::from(data))
        .unwrap();
    r.extensions_mut().insert(axum::extract::ConnectInfo(
        format!("{ip}:1234")
            .parse::<std::net::SocketAddr>()
            .unwrap(),
    ));
    r
}
#[tokio::test]
async fn storage_security_and_rate_limits() {
    let root = std::env::temp_dir().join(format!("howl-test-sec-{}", std::process::id()));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let body = ciphertext();
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: body.len() as u64 + 16384,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        trusted_proxies: TrustedProxies::none(),
    };
    let router = app(cfg.clone());
    assert_eq!(
        router
            .clone()
            .oneshot(upload(body.clone(), "127.0.0.1", "bad key"))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    let fake = [b"age-encryption.org/v1\n".as_slice(), &[b'x'; 100]].concat();
    assert_eq!(
        router
            .clone()
            .oneshot(upload(fake, "127.0.0.1", "key"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let (a, b) = tokio::join!(
        router
            .clone()
            .oneshot(upload(body.clone(), "127.0.0.1", "key")),
        router
            .clone()
            .oneshot(upload(body.clone(), "127.0.0.2", "key"))
    );
    let (ok, full) = if a.as_ref().unwrap().status() == StatusCode::CREATED {
        (a.unwrap(), b.unwrap())
    } else {
        (b.unwrap(), a.unwrap())
    };
    assert_eq!(ok.status(), StatusCode::CREATED);
    assert_eq!(full.status(), StatusCode::INSUFFICIENT_STORAGE);
    let receipt: serde_json::Value = serde_json::from_slice(
        &http_body_util::BodyExt::collect(ok.into_body())
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let id = receipt["id"].as_str().unwrap();
    let uri = format!("/v1/admin/logs/{id}");
    assert_eq!(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("authorization", "Bearer wrong")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/logs/{id}"))
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("authorization", "Bearer secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        body
    );
    tokio::fs::write(root.join(format!("{id}.expires")), "1")
        .await
        .unwrap();
    let restarted = app(cfg);
    assert_eq!(
        restarted
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    collie_howl::prune(&root).await.unwrap();
    assert!(!root.join(format!("{id}.age")).exists());
    for _ in 0..30 {
        assert_ne!(
            restarted
                .clone()
                .oneshot(upload(vec![], "127.0.0.3", "bad key"))
                .await
                .unwrap()
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        restarted
            .oneshot(upload(vec![], "127.0.0.3", "bad key"))
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn exclusive_lock_and_recovery() {
    let root = std::env::temp_dir().join(format!("howl-recovery-{}", std::process::id()));
    let lock = collie_howl::lock_data(&root).unwrap();
    assert!(collie_howl::lock_data(&root).is_err());
    let id = "collie-log-12345678901234567890";
    tokio::fs::write(root.join(format!(".{id}.tmp")), b"partial")
        .await
        .unwrap();
    tokio::fs::write(root.join(format!("{id}.age")), b"orphan")
        .await
        .unwrap();
    tokio::fs::write(root.join("unrelated.txt"), b"keep")
        .await
        .unwrap();
    collie_howl::recover(&root).await.unwrap();
    assert!(!root.join(format!(".{id}.tmp")).exists());
    assert!(!root.join(format!("{id}.age")).exists());
    assert!(root.join("unrelated.txt").exists());
    drop(lock);
    assert!(collie_howl::lock_data(&root).is_ok());
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn configured_upload_limit_is_enforced() {
    let body = ciphertext();
    let root = std::env::temp_dir().join(format!("howl-limit-{}", std::process::id()));
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 100000,
        max_upload: body.len() - 1,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        trusted_proxies: TrustedProxies::none(),
    };
    assert_eq!(
        app(cfg.clone())
            .oneshot(upload(body.clone(), "127.0.0.1", "key"))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let router = app(Config {
        max_upload: body.len(),
        ..cfg
    });
    assert_eq!(
        router
            .oneshot(upload(body, "127.0.0.1", "key"))
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn deletion_failure_preserves_expiry_and_absent_delete_is_idempotent() {
    let root = std::env::temp_dir().join(format!("howl-delete-{}", std::process::id()));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let id = "collie-log-12345678901234567890";
    let age = root.join(format!("{id}.age"));
    let expiry = root.join(format!("{id}.expires"));
    tokio::fs::create_dir(&age).await.unwrap();
    tokio::fs::write(&expiry, "1").await.unwrap();
    assert!(collie_howl::prune(&root).await.is_err());
    assert!(expiry.exists());
    let router = app(Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 100000,
        max_upload: 1024,
        body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
        trusted_proxies: TrustedProxies::none(),
    });
    let req = || {
        Request::builder()
            .method("DELETE")
            .uri(format!("/v1/admin/logs/{id}"))
            .header("authorization", "Bearer secret")
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        router.clone().oneshot(req()).await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(expiry.exists());
    tokio::fs::remove_dir(&age).await.unwrap();
    assert_eq!(
        router.clone().oneshot(req()).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        router.oneshot(req()).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    tokio::fs::remove_dir_all(root).await.unwrap();
}

async fn spawn_test_server(
    cfg: Config,
    opts: ServeOptions,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        serve(listener, cfg, opts, async move {
            let _ = rx.await;
        })
        .await
    });
    (addr, tx, handle)
}

async fn read_http_response_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk))
            .await
            .expect("timed out reading HTTP response")
            .unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn real_tcp_header_timeout_and_connection_cap_recover() {
    let root = std::env::temp_dir().join(format!(
        "howl-tcp-header-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 1024 * 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: Duration::from_secs(5),
        trusted_proxies: TrustedProxies::none(),
    };
    let opts = ServeOptions {
        header_read_timeout: Duration::from_millis(150),
        max_connections: 2,
    };
    let (addr, shutdown_tx, handle) = spawn_test_server(cfg, opts).await;

    // Hold both connection slots deterministically with keep-alive connections.
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    let keepalive_req = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    s1.write_all(keepalive_req).await.unwrap();
    s2.write_all(keepalive_req).await.unwrap();
    assert!(read_http_response_head(&mut s1)
        .await
        .starts_with("HTTP/1.1 200 OK"));
    assert!(read_http_response_head(&mut s2)
        .await
        .starts_with("HTTP/1.1 200 OK"));

    // A 3rd connection exceeds max_connections=2 and is dropped immediately.
    let mut s3 = TcpStream::connect(addr).await.unwrap();
    let _ = s3
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await;
    let mut excess_buf = Vec::new();
    let excess_read = tokio::time::timeout(Duration::from_secs(2), s3.read_to_end(&mut excess_buf))
        .await
        .expect("3rd connection did not close promptly");
    assert!(
        matches!(excess_read, Ok(0)) || excess_read.is_err(),
        "expected dropped connection at cap, got {excess_read:?} ({excess_buf:?})"
    );

    // Send an incomplete header on s1 and keep s2 idle; both must close at header_read_timeout.
    s1.write_all(b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    for (label, sock) in [("partial-header", &mut s1), ("idle-keepalive", &mut s2)] {
        let res = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect(label);
        assert!(
            matches!(res, Ok(0)) || res.is_err(),
            "{label}: expected connection close after header_read_timeout, got {res:?}"
        );
    }

    // Once timed-out connections release their slots, a legitimate upload succeeds.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/v1/logs"))
        .header("x-howl-key-id", "ok")
        .body(ciphertext())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let _ = shutdown_tx.send(());
    handle.await.unwrap().unwrap();
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn real_tcp_slowloris_body_timeout_releases_upload_permits() {
    let root = std::env::temp_dir().join(format!(
        "howl-tcp-body-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 1024 * 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: Duration::from_millis(350),
        trusted_proxies: TrustedProxies::none(),
    };
    let opts = ServeOptions {
        header_read_timeout: Duration::from_secs(5),
        max_connections: 64,
    };
    let (addr, shutdown_tx, handle) = spawn_test_server(cfg, opts).await;

    // Exhaust all 8 upload permits with slow body connections.
    let mut slow_sockets = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(
            b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nX-Howl-Key-Id: slow\r\nContent-Length: 1024\r\n\r\npartial",
        )
        .await
        .unwrap();
        sock.flush().await.unwrap();
        slow_sockets.push(sock);
    }

    // Give the 8 connections a moment to acquire the 8 Semaphore permits, well before 350ms timeout.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let client = reqwest::Client::new();
    let saturated = client
        .post(format!("http://{addr}/v1/logs"))
        .header("x-howl-key-id", "ok")
        .body(ciphertext())
        .send()
        .await
        .unwrap();
    assert_eq!(saturated.status(), StatusCode::SERVICE_UNAVAILABLE);

    // All 8 slowloris requests must time out with 408 and release their permits.
    for mut sock in slow_sockets {
        let head = read_http_response_head(&mut sock).await;
        assert!(
            head.starts_with("HTTP/1.1 408"),
            "expected 408 Request Timeout, got: {head:?}"
        );
    }

    // Legitimate upload now succeeds immediately.
    let recovered = client
        .post(format!("http://{addr}/v1/logs"))
        .header("x-howl-key-id", "ok")
        .body(ciphertext())
        .send()
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::CREATED);

    let _ = shutdown_tx.send(());
    handle.await.unwrap().unwrap();
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn real_tcp_trusted_proxy_loopback_isolates_clients_and_resists_spoofing() {
    let root = std::env::temp_dir().join(format!(
        "howl-tcp-xff-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 1024 * 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: Duration::from_secs(5),
        trusted_proxies: "loopback".parse().unwrap(),
    };
    let (addr, shutdown_tx, handle) = spawn_test_server(cfg, ServeOptions::default()).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/logs");

    // Exhaust client 198.51.100.10's bucket (30 requests).
    for _ in 0..30 {
        let resp = client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", "198.51.100.10")
            .send()
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", "198.51.100.10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // Prepending a spoofed leftmost IP cannot bypass 198.51.100.10's rate limit.
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", "198.51.100.99, 198.51.100.10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // A different client behind the same loopback proxy succeeds.
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "ok")
            .header("x-forwarded-for", "198.51.100.20")
            .body(ciphertext())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Rightmost trusted hop (127.0.0.1) is skipped so 198.51.100.30 is selected.
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "ok")
            .header("x-forwarded-for", "198.51.100.30, 127.0.0.1")
            .body(ciphertext())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Malformed rightmost XFF falls back to peer IP (127.0.0.1) rather than trusting 198.51.100.40.
    for _ in 0..30 {
        let resp = client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", "198.51.100.40, not-an-ip")
            .send()
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", "198.51.100.40, not-an-ip")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // 198.51.100.40 itself was never charged and still succeeds.
    assert_eq!(
        client
            .post(&url)
            .header("x-howl-key-id", "ok")
            .header("x-forwarded-for", "198.51.100.40")
            .body(ciphertext())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    let _ = shutdown_tx.send(());
    handle.await.unwrap().unwrap();
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn real_tcp_ignores_spoofed_xff_when_trusted_proxy_disabled() {
    let root = std::env::temp_dir().join(format!(
        "howl-tcp-noxff-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    tokio::fs::create_dir_all(&root).await.unwrap();
    let cfg = Config {
        root: root.clone(),
        admin_token: "secret".into(),
        ttl: Duration::from_secs(60),
        quota: 1024 * 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: Duration::from_secs(5),
        trusted_proxies: TrustedProxies::none(),
    };
    let (addr, shutdown_tx, handle) = spawn_test_server(cfg, ServeOptions::default()).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/logs");

    for i in 1..=30 {
        let resp = client
            .post(&url)
            .header("x-howl-key-id", "bad key")
            .header("x-forwarded-for", format!("203.0.113.{i}"))
            .send()
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let blocked = client
        .post(&url)
        .header("x-howl-key-id", "bad key")
        .header("x-forwarded-for", "203.0.113.31")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    let _ = shutdown_tx.send(());
    handle.await.unwrap().unwrap();
    tokio::fs::remove_dir_all(root).await.unwrap();
}
