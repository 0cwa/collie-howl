use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use collie_howl::{app, Config};
use std::time::Duration;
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
