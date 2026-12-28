use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use collie_howl::{app, Config};
use std::{io::Write, time::Duration};
use tower::ServiceExt;

#[tokio::test]
async fn accepts_age_ciphertext_with_multiple_recipients() {
    let first = age::x25519::Identity::generate().to_public();
    let second = age::x25519::Identity::generate().to_public();
    let recipients: [&dyn age::Recipient; 2] = [&first, &second];
    let mut ciphertext = Vec::new();
    let mut writer = age::Encryptor::with_recipients(recipients.into_iter())
        .unwrap()
        .wrap_output(&mut ciphertext)
        .unwrap();
    writer.write_all(b"multi recipient payload").unwrap();
    writer.finish().unwrap();
    let root = std::env::temp_dir().join(format!("howl-multi-recipient-{}", std::process::id()));
    let router = app(Config {
        root: root.clone(),
        admin_token: "test".into(),
        ttl: Duration::from_secs(60),
        quota: 1024 * 1024,
        max_upload: collie_howl::MAX_UPLOAD,
        body_read_timeout: collie_howl::DEFAULT_BODY_READ_TIMEOUT,
        trusted_proxies: collie_howl::TrustedProxies::none(),
    });
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/logs")
        .header("x-howl-key-id", "rotation")
        .body(Body::from(ciphertext))
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
    ));
    assert_eq!(
        router.oneshot(request).await.unwrap().status(),
        StatusCode::CREATED
    );
    tokio::fs::remove_dir_all(root).await.unwrap();
}
