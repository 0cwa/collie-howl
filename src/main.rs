use clap::{Parser, Subcommand};
use std::{path::PathBuf, time::Duration};

mod init;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Serve {
        #[arg(long, env = "HOWL_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long, env = "HOWL_DATA", default_value = "./data")]
        data: PathBuf,
        #[arg(long, env = "HOWL_ADMIN_TOKEN_FILE")]
        token_file: PathBuf,
        #[arg(long, default_value_t = 1209600)]
        ttl: u64,
        #[arg(long,env="HOWL_MAX_UPLOAD",default_value_t=collie_howl::MAX_UPLOAD)]
        max_upload: usize,
        #[arg(long, default_value_t = 1073741824)]
        quota: u64,
        /// Trusted reverse-proxy addresses for X-Forwarded-For rate limiting ("none", "loopback", or comma-separated IPs/CIDRs).
        #[arg(long, env = "HOWL_TRUSTED_PROXY", default_value = "none")]
        trusted_proxy: collie_howl::TrustedProxies,
    },
    Prune {
        #[arg(long, env = "HOWL_DATA", default_value = "./data")]
        data: PathBuf,
    },
    Keygen,
    Seal {
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Pull {
        #[arg(long)]
        url: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Decrypt {
        #[arg(long)]
        identity_file: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Healthcheck {
        /// Override the health endpoint base URL derived from HOWL_LISTEN.
        #[arg(long)]
        url: Option<String>,
    },
    Init(init::InitArgs),
}
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("collie-howl: {e}");
        std::process::exit(1)
    }
}
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    use secrecy::ExposeSecret;
    use std::str::FromStr;
    match Cli::parse().cmd {
        Cmd::Serve {
            listen,
            data,
            token_file,
            ttl,
            quota,
            max_upload,
            trusted_proxy,
        } => {
            let token = read_secret(&token_file)?;
            if max_upload == 0 {
                return Err("max upload must be positive".into());
            }
            let _lock = collie_howl::lock_data(&data)?;
            collie_howl::recover(&data).await?;
            let l = tokio::net::TcpListener::bind(&listen).await?;
            eprintln!("collie-howl listening on {listen}");
            collie_howl::serve(
                l,
                collie_howl::Config {
                    root: data,
                    admin_token: token,
                    ttl: Duration::from_secs(ttl),
                    quota,
                    max_upload,
                    body_read_timeout: collie_howl::DEFAULT_BODY_READ_TIMEOUT,
                    trusted_proxies: trusted_proxy,
                },
                collie_howl::ServeOptions::default(),
                shutdown_signal(),
            )
            .await?
        }
        Cmd::Prune { data } => {
            let _lock = collie_howl::lock_data(&data)?;
            println!("{}", collie_howl::prune(&data).await?)
        }
        Cmd::Keygen => {
            let i = age::x25519::Identity::generate();
            println!(
                "identity: {}\nrecipient: {}\nkey_id: {}",
                i.to_string().expose_secret(),
                i.to_public(),
                i.to_public()
            );
        }
        Cmd::Seal {
            recipient,
            input,
            output,
        } => {
            let r = age::x25519::Recipient::from_str(&recipient)?;
            let mut src = std::fs::File::open(input)?;
            let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))?
                .wrap_output(std::fs::File::create(output)?)?;
            let mut gzip = flate2::write::GzEncoder::new(enc, flate2::Compression::default());
            std::io::copy(&mut src, &mut gzip)?;
            gzip.finish()?.finish()?;
        }
        Cmd::Decrypt {
            identity_file,
            input,
            output,
        } => {
            let identity = read_secret(&identity_file)?;
            let i = age::x25519::Identity::from_str(&identity)?;
            let dec = age::Decryptor::new(std::fs::File::open(input)?)?;
            let reader = dec.decrypt(std::iter::once(&i as &dyn age::Identity))?;
            let mut reader = flate2::read::GzDecoder::new(reader);
            let mut out = std::fs::File::create(output)?;
            std::io::copy(&mut reader, &mut out)?;
        }
        Cmd::Pull {
            url,
            id,
            token_file,
            output,
        } => {
            let token = read_secret(&token_file)?;
            if !collie_howl::cli_id_valid(&id) {
                return Err("invalid log ID".into());
            }
            let u = format!("{}/v1/admin/logs/{}", url.trim_end_matches('/'), id);
            let b = reqwest::Client::new()
                .get(u)
                .bearer_auth(token)
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            std::fs::write(output, b)?
        }
        Cmd::Healthcheck { url } => {
            let url = url.unwrap_or_else(|| {
                let listen =
                    std::env::var("HOWL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
                match listen.parse::<std::net::SocketAddr>() {
                    Ok(addr) if addr.ip().is_unspecified() => {
                        let host = if addr.is_ipv4() { "127.0.0.1" } else { "[::1]" };
                        format!("http://{host}:{}", addr.port())
                    }
                    _ => format!("http://{listen}"),
                }
            });
            reqwest::get(format!("{}/healthz", url.trim_end_matches('/')))
                .await?
                .error_for_status()?;
            println!("ok")
        }
        Cmd::Init(args) => init::run(args).await?,
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn read_secret(path: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    let value = std::fs::read_to_string(path)?;
    let value = value.trim_end_matches(['\r', '\n']);
    if value.is_empty() {
        return Err("secret file is empty".into());
    }
    Ok(value.to_owned())
}
