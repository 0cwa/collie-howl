use axum::{body::Bytes, extract::{ConnectInfo, DefaultBodyLimit, Path, State, Request}, middleware::{self, Next}, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::{get, post}, Json, Router};
use rand::{distributions::Alphanumeric, Rng};
use serde::Serialize;
use std::{path::PathBuf, sync::Arc, collections::HashMap, net::SocketAddr, time::{Duration, SystemTime, UNIX_EPOCH}};
use subtle::ConstantTimeEq;
use tokio::{fs, sync::{Mutex, Semaphore}};
pub const MAX_UPLOAD: usize = 5 * 1024 * 1024;
#[derive(Clone)] pub struct Config { pub root: PathBuf, pub admin_token: String, pub ttl: Duration, pub quota: u64, pub max_upload: usize }
#[derive(Clone)] struct App { cfg: Config, lock: Arc<Mutex<()>>, rates: Arc<Mutex<HashMap<std::net::IpAddr, (u64, u32)>>>, permits: Arc<Semaphore> }
#[derive(Serialize)] struct Receipt { id: String, expires_at: u64 }
fn valid_age(b:&[u8])->bool {
 let mut input = std::io::Cursor::new(b);
 age::Decryptor::new(&mut input).is_ok() && b.starts_with(b"age-encryption.org/v1\n") && b[..input.position() as usize].split(|c| *c == b'\n').any(|line| line.starts_with(b"-> X25519 ")) && b.len().saturating_sub(input.position() as usize) >= 16
}
fn auth(h:&HeaderMap, token:&str)->bool { let got=h.get("authorization").and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).unwrap_or(""); bool::from(got.as_bytes().ct_eq(token.as_bytes())) && !token.is_empty() }
pub fn app(cfg:Config)->Router { let max_upload=cfg.max_upload; let state=App{cfg,lock:Arc::new(Mutex::new(())),rates:Arc::new(Mutex::new(HashMap::new())),permits:Arc::new(Semaphore::new(8))}; let worker=state.clone(); tokio::spawn(async move { loop { { let _guard=worker.lock.lock().await; let _=prune(&worker.cfg.root).await; } tokio::time::sleep(Duration::from_secs(60)).await; } }); Router::new().route("/healthz",get(||async{"ok"})).route("/v1/logs",post(upload).route_layer(middleware::from_fn_with_state(state.clone(), admit))).route("/v1/admin/logs/{id}",get(fetch).delete(remove)).layer(DefaultBodyLimit::max(max_upload)).with_state(state) }
async fn admit(State(s):State<App>, ConnectInfo(peer):ConnectInfo<SocketAddr>, req:Request, next:Next)->axum::response::Response {
 let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
 { let mut rates=s.rates.lock().await; rates.retain(|_,(start,_)| now.saturating_sub(*start)<60); let entry=rates.entry(peer.ip()).or_insert((now,0)); if entry.1>=30 { return StatusCode::TOO_MANY_REQUESTS.into_response() } entry.1+=1; }
 let _permit=match s.permits.try_acquire(){Ok(p)=>p,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 next.run(req).await
}
async fn upload(State(s):State<App>, headers:HeaderMap, body:Bytes)->impl IntoResponse {
 let key = headers.get("x-howl-key-id").and_then(|v|v.to_str().ok()).unwrap_or(""); if key.is_empty() || key.len()>64 || !key.bytes().all(|b|b.is_ascii_alphanumeric() || b == b'-' || b == b'_') { return (StatusCode::BAD_REQUEST,"invalid key ID").into_response() }
 if body.len()>s.cfg.max_upload{return (StatusCode::PAYLOAD_TOO_LARGE,"too large").into_response()} if !valid_age(&body){return (StatusCode::UNSUPPORTED_MEDIA_TYPE,"invalid age ciphertext").into_response()}
 let _g=s.lock.lock().await; if fs::create_dir_all(&s.cfg.root).await.is_err(){return StatusCode::INTERNAL_SERVER_ERROR.into_response()}
 if prune(&s.cfg.root).await.is_err(){return StatusCode::INTERNAL_SERVER_ERROR.into_response()} let mut rd=match fs::read_dir(&s.cfg.root).await{Ok(v)=>v,Err(_)=>return StatusCode::INTERNAL_SERVER_ERROR.into_response()}; let mut used=0u64; let mut count=0u64; loop { let e=match rd.next_entry().await {Ok(Some(e))=>e,Ok(None)=>break,Err(_)=>return StatusCode::INTERNAL_SERVER_ERROR.into_response()}; if e.path().extension().is_some_and(|x|x=="age"){let m=match e.metadata().await{Ok(m)=>m,Err(_)=>return StatusCode::INTERNAL_SERVER_ERROR.into_response()};count+=1; used=used.saturating_add(m.len().saturating_add(16384))}}
 if count>=10000 || used.saturating_add(body.len() as u64).saturating_add(16384)>s.cfg.quota{return (StatusCode::INSUFFICIENT_STORAGE,"quota exceeded").into_response()}
 let id=format!("collie-log-{}",rand::thread_rng().sample_iter(&Alphanumeric).take(20).map(char::from).collect::<String>().to_lowercase()); let tmp=s.cfg.root.join(format!(".{id}.tmp"));let dst=s.cfg.root.join(format!("{id}.age"));
 let expiry=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().saturating_add(s.cfg.ttl.as_secs()); let exp=s.cfg.root.join(format!("{id}.expires"));
 let result=async { use tokio::io::AsyncWriteExt; let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&exp).await?; f.write_all(expiry.to_string().as_bytes()).await?; f.sync_all().await?; let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&tmp).await?; f.write_all(&body).await?; f.sync_all().await?; fs::rename(&tmp,&dst).await?; fs::File::open(&s.cfg.root).await?.sync_all().await?; Ok::<(),std::io::Error>(()) }.await;
 if result.is_err(){let _=fs::remove_file(&tmp).await; let _=fs::remove_file(&dst).await; let _=fs::remove_file(&exp).await; return StatusCode::INTERNAL_SERVER_ERROR.into_response()}; (StatusCode::CREATED,Json(Receipt{id,expires_at:expiry})).into_response()
}
async fn fetch(State(s):State<App>,Path(id):Path<String>,h:HeaderMap)->impl IntoResponse{if !auth(&h,&s.cfg.admin_token){return StatusCode::UNAUTHORIZED.into_response()}if !safe_id(&id){return StatusCode::NOT_FOUND.into_response()}let _g=s.lock.lock().await; let expiry=fs::read_to_string(s.cfg.root.join(format!("{id}.expires"))).await.ok().and_then(|v|v.parse::<u64>().ok()).unwrap_or(0); if expiry<=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(){return StatusCode::NOT_FOUND.into_response()} match fs::read(s.cfg.root.join(format!("{id}.age"))).await{Ok(b)=>([(axum::http::header::CONTENT_TYPE,"application/octet-stream")],b).into_response(),Err(_)=>StatusCode::NOT_FOUND.into_response()}}
async fn remove(State(s):State<App>,Path(id):Path<String>,h:HeaderMap)->impl IntoResponse{if !auth(&h,&s.cfg.admin_token){return StatusCode::UNAUTHORIZED}if !safe_id(&id){return StatusCode::NOT_FOUND}let _g=s.lock.lock().await;if remove_if_present(s.cfg.root.join(format!("{id}.age"))).await.is_err() {return StatusCode::INTERNAL_SERVER_ERROR} if remove_if_present(s.cfg.root.join(format!("{id}.expires"))).await.is_err(){return StatusCode::INTERNAL_SERVER_ERROR} StatusCode::NO_CONTENT}
async fn remove_if_present(path:PathBuf)->std::io::Result<()> { match fs::remove_file(path).await { Ok(())=>Ok(()), Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()), Err(e)=>Err(e) } }
fn safe_id(s:&str)->bool{s.starts_with("collie-log-")&&s.len()==31&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
pub fn cli_id_valid(s:&str)->bool{safe_id(s)}
pub async fn prune(root:&PathBuf)->std::io::Result<usize>{let mut n=0;let mut r=match fs::read_dir(root).await{Ok(r)=>r,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(0),Err(e)=>return Err(e)};while let Some(e)=r.next_entry().await?{let p=e.path();if p.extension().is_some_and(|x|x=="expires"){let expiry=fs::read_to_string(&p).await.unwrap_or_default().parse::<u64>().unwrap_or(0);if expiry<=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(){let stem=p.file_stem().unwrap_or_default().to_string_lossy();remove_if_present(root.join(format!("{stem}.age"))).await?;match fs::remove_file(p).await { Ok(())=>n+=1, Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{}, Err(e)=>return Err(e) }}}}Ok(n)}

/// Acquire exclusive ownership of a data directory for the process lifetime.
pub fn lock_data(root: &std::path::Path) -> std::io::Result<std::fs::File> {
 std::fs::create_dir_all(root)?;
 let file = std::fs::OpenOptions::new().read(true).write(true).create(true).open(root.join(".howl.lock"))?;
 file.try_lock().map_err(|e| std::io::Error::other(format!("data directory is locked: {e}")))?;
 Ok(file)
}
/// Remove interrupted writes and records missing one half of their pair.
pub async fn recover(root: &PathBuf) -> std::io::Result<()> {
 let mut entries = fs::read_dir(root).await?;
 while let Some(entry) = entries.next_entry().await? {
  let name = entry.file_name(); let name = name.to_string_lossy();
  if let Some(id) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".tmp")) {
   if safe_id(id) { fs::remove_file(entry.path()).await?; }
  } else if let Some(id) = name.strip_suffix(".age") {
   if safe_id(id) && !root.join(format!("{id}.expires")).exists() { fs::remove_file(entry.path()).await?; }
  } else if let Some(id) = name.strip_suffix(".expires") {
   if safe_id(id) && !root.join(format!("{id}.age")).exists() { fs::remove_file(entry.path()).await?; }
  }
 }
 prune(root).await?; Ok(())
}
