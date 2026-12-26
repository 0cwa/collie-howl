use std::{
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_collie-howl")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "howl-it-{label}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn init_creates_private_state_is_idempotent_never_prints_token_and_serves() {
    let root = temp_dir("e2e");
    let cfg = root.join("cfg");
    let data = root.join("data");
    let xdg = root.join("xdg");
    std::fs::create_dir(&xdg).unwrap();
    std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();

    let listen = free_loopback_addr();

    // First run: creates config_dir, data_dir, token_file, and systemd_unit.
    let out1 = Command::new(bin())
        .args([
            "init",
            "--config-dir",
            cfg.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--listen",
            &listen,
            "--systemd-user",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "first init failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let stdout1 = String::from_utf8(out1.stdout).unwrap();
    let stderr1 = String::from_utf8(out1.stderr).unwrap();
    let json1: serde_json::Value = serde_json::from_str(&stdout1).unwrap();

    assert_eq!(json1["listen"].as_str().unwrap(), listen);
    assert!(json1["systemd_unit"].as_str().is_some());
    assert_eq!(
        json1["created"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["config_dir", "data_dir", "token_file", "systemd_unit"]
    );
    assert!(json1["kept"].as_array().unwrap().is_empty());

    assert_eq!(
        std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&data).unwrap().permissions().mode() & 0o7777,
        0o700
    );

    let token_path = Path::new(json1["token_file"].as_str().unwrap());
    assert_eq!(
        std::fs::metadata(token_path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let token_bytes = std::fs::read(token_path).unwrap();
    let token_str = std::str::from_utf8(&token_bytes)
        .unwrap()
        .trim_end_matches(['\r', '\n']);
    assert_eq!(token_str.len(), 64);
    assert!(token_str
        .chars()
        .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    assert!(!stdout1.contains(token_str), "stdout leaked admin token!");
    assert!(!stderr1.contains(token_str), "stderr leaked admin token!");

    let unit_path = Path::new(json1["systemd_unit"].as_str().unwrap());
    assert_eq!(
        std::fs::metadata(unit_path).unwrap().permissions().mode() & 0o7777,
        0o644
    );
    let unit_bytes = std::fs::read(unit_path).unwrap();

    // Second run: completely idempotent, keeps all resources unchanged.
    let out2 = Command::new(bin())
        .args([
            "init",
            "--config-dir",
            cfg.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--listen",
            &listen,
            "--systemd-user",
        ])
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "second init failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8(out2.stdout).unwrap();
    let stderr2 = String::from_utf8(out2.stderr).unwrap();
    let json2: serde_json::Value = serde_json::from_str(&stdout2).unwrap();
    assert!(json2["created"].as_array().unwrap().is_empty());
    assert_eq!(
        json2["kept"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["config_dir", "data_dir", "token_file", "systemd_unit"]
    );
    assert_eq!(std::fs::read(token_path).unwrap(), token_bytes);
    assert_eq!(std::fs::read(unit_path).unwrap(), unit_bytes);
    assert!(!stdout2.contains(token_str), "stdout leaked admin token!");
    assert!(!stderr2.contains(token_str), "stderr leaked admin token!");

    // Start `collie-howl serve` using HOWL_LISTEN, HOWL_DATA, HOWL_ADMIN_TOKEN_FILE.
    let serve_listen = free_loopback_addr();
    let child = Command::new(bin())
        .arg("serve")
        .env("HOWL_LISTEN", &serve_listen)
        .env("HOWL_DATA", json1["data_dir"].as_str().unwrap())
        .env("HOWL_ADMIN_TOKEN_FILE", token_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut _guard = ChildGuard(child);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let health_url = format!("http://{serve_listen}/healthz");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = _guard.0.try_wait().unwrap() {
            panic!("server exited early with {status}");
        }
        if let Ok(resp) = client.get(&health_url).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                assert_eq!(resp.text().await.unwrap(), "ok");
                break;
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for /healthz");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let admin_url = format!("http://{serve_listen}/v1/admin/logs/collie-log-12345678901234567890");
    let unauth = client.get(&admin_url).send().await.unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let auth = client
        .get(&admin_url)
        .bearer_auth(token_str)
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), reqwest::StatusCode::NOT_FOUND);

    drop(_guard);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn init_rejects_port_zero_and_overlapping_paths_without_creating_dirs() {
    let root = temp_dir("reject");
    let cfg = root.join("cfg");
    let data = root.join("data");

    let zero = Command::new(bin())
        .args([
            "init",
            "--config-dir",
            cfg.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .unwrap();
    assert!(!zero.status.success());
    assert!(!cfg.exists());
    assert!(!data.exists());

    let overlap = Command::new(bin())
        .args([
            "init",
            "--config-dir",
            cfg.to_str().unwrap(),
            "--data-dir",
            cfg.join("nested").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!overlap.status.success());
    assert!(!cfg.exists());

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn init_rejects_symlink_ancestors_even_with_missing_descendants() {
    let root = temp_dir("symlink");
    let real = root.join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    for field in ["config", "data", "systemd"] {
        let path = |name| {
            if field == name {
                alias.join(name)
            } else {
                root.join(name)
            }
        };
        let out = Command::new(bin())
            .args(["init", "--systemd-user", "--config-dir"])
            .arg(path("config"))
            .arg("--data-dir")
            .arg(path("data"))
            .env("XDG_CONFIG_HOME", path("systemd"))
            .output()
            .unwrap();
        assert!(!out.status.success(), "accepted {field} symlink");
        assert!(String::from_utf8_lossy(&out.stderr).contains("symlink"));
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }
    std::fs::remove_dir_all(root).unwrap();
}
