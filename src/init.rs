use clap::Args;
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use std::{
    ffi::CString,
    fmt::Write as _,
    fs::File,
    io::Read as _,
    io::Write as _,
    net::{IpAddr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};

const UNIT_NAME: &str = "collie-howl.service";
const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
const READY_ATTEMPTS: usize = 20;
const READY_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Args, Debug)]
pub struct InitArgs {
    #[arg(long)]
    pub config_dir: Option<PathBuf>,
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub listen: String,
    #[arg(long)]
    pub systemd_user: bool,
    #[arg(long, requires = "systemd_user")]
    pub enable: bool,
}

#[derive(Serialize)]
struct InitOutput {
    config_dir: String,
    data_dir: String,
    token_file: String,
    listen: String,
    created: Vec<String>,
    kept: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    systemd_unit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Created,
    Kept,
}

pub async fn run(args: InitArgs) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(unix))]
    {
        let _ = args;
        return Err("collie-howl init is only supported on Unix systems".into());
    }

    #[cfg(unix)]
    {
        let listen = parse_listen(&args.listen)?;
        let raw_config_dir = resolve_config_dir(args.config_dir)?;
        let raw_data_dir = resolve_data_dir(args.data_dir)?;
        let raw_systemd = if args.systemd_user {
            Some(resolve_systemd_user_paths()?)
        } else {
            None
        };

        validate_raw_path(&raw_config_dir, "config_dir")?;
        validate_raw_path(&raw_data_dir, "data_dir")?;
        if let Some(ref sd) = raw_systemd {
            validate_raw_path(&sd.unit_path, "systemd_unit")?;
        }

        // Keep the original components for the descriptor-relative O_NOFOLLOW walks.
        // Canonicalizing first would silently follow symlinked ancestors.
        let norm_config_dir = make_absolute_clean(&raw_config_dir)?;
        let norm_data_dir = make_absolute_clean(&raw_data_dir)?;
        let norm_token_file = norm_config_dir.join("admin.token");
        let norm_unit_path = raw_systemd.as_ref().map(|sd| sd.unit_path.as_path());

        check_path_overlaps(
            &norm_config_dir,
            &norm_data_dir,
            &norm_token_file,
            norm_unit_path,
        )?;

        let mut created = Vec::new();
        let mut kept = Vec::new();

        let (cfg_outcome, cfg_fd) = ensure_private_dir(&norm_config_dir)?;
        match cfg_outcome {
            Outcome::Created => created.push("config_dir".to_owned()),
            Outcome::Kept => kept.push("config_dir".to_owned()),
        }
        let (data_outcome, data_fd) = ensure_private_dir(&norm_data_dir)?;
        match data_outcome {
            Outcome::Created => created.push("data_dir".to_owned()),
            Outcome::Kept => kept.push("data_dir".to_owned()),
        }
        match ensure_admin_token(&cfg_fd, &norm_config_dir, &data_fd, &norm_data_dir)? {
            Outcome::Created => created.push("token_file".to_owned()),
            Outcome::Kept => kept.push("token_file".to_owned()),
        }

        let systemd_unit_out = if let Some(ref sd) = raw_systemd {
            let exe = std::env::current_exe()?;
            let exe_str = exe.to_str().ok_or("executable path is not valid UTF-8")?;
            validate_raw_path(&exe, "executable")?;

            let unit_content = render_systemd_user_unit(
                exe_str,
                &listen.to_string(),
                &norm_data_dir,
                &norm_token_file,
            )?;
            match ensure_systemd_user_unit(sd, &unit_content)? {
                Outcome::Created => created.push("systemd_unit".to_owned()),
                Outcome::Kept => kept.push("systemd_unit".to_owned()),
            }

            let expected_unit_path = &sd.unit_path;
            if args.enable {
                enable_and_verify_user_unit(
                    exe_str,
                    listen,
                    &norm_data_dir,
                    &norm_token_file,
                    sd,
                    &unit_content,
                )
                .await?;
            }

            Some(expected_unit_path.display().to_string())
        } else {
            None
        };

        let out = InitOutput {
            config_dir: norm_config_dir.display().to_string(),
            data_dir: norm_data_dir.display().to_string(),
            token_file: norm_token_file.display().to_string(),
            listen: listen.to_string(),
            created,
            kept,
            systemd_unit: systemd_unit_out,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        Ok(())
    }
}

fn parse_listen(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid --listen address {raw:?}: {e}"))?;
    if addr.port() == 0 {
        return Err("invalid --listen address: port must not be 0".to_owned());
    }
    Ok(addr)
}

fn non_empty_env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_config_dir(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = arg {
        return Ok(dir);
    }
    if let Some(xdg) = non_empty_env_path("XDG_CONFIG_HOME") {
        return Ok(xdg.join("collie-howl"));
    }
    if let Some(home) = non_empty_env_path("HOME") {
        return Ok(home.join(".config").join("collie-howl"));
    }
    Err("cannot determine config directory: set --config-dir, XDG_CONFIG_HOME, or HOME".to_owned())
}

fn resolve_data_dir(arg: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(dir) = arg {
        return Ok(dir);
    }
    if let Some(xdg) = non_empty_env_path("XDG_DATA_HOME") {
        return Ok(xdg.join("collie-howl"));
    }
    if let Some(home) = non_empty_env_path("HOME") {
        return Ok(home.join(".local").join("share").join("collie-howl"));
    }
    Err("cannot determine data directory: set --data-dir, XDG_DATA_HOME, or HOME".to_owned())
}

struct SystemdUserPaths {
    home_dir: Option<PathBuf>,
    config_base: PathBuf,
    systemd_dir: PathBuf,
    user_dir: PathBuf,
    unit_path: PathBuf,
}

fn resolve_systemd_user_paths() -> Result<SystemdUserPaths, String> {
    let (home_dir, config_base) = if let Some(xdg) = non_empty_env_path("XDG_CONFIG_HOME") {
        validate_raw_path(&xdg, "XDG_CONFIG_HOME")?;
        if !xdg.is_absolute() {
            return Err("XDG_CONFIG_HOME must be an absolute path".to_owned());
        }
        (None, make_absolute_clean(&xdg)?)
    } else if let Some(home) = non_empty_env_path("HOME") {
        validate_raw_path(&home, "HOME")?;
        if !home.is_absolute() {
            return Err("HOME must be an absolute path".to_owned());
        }
        let home_clean = make_absolute_clean(&home)?;
        let cfg = home_clean.join(".config");
        (Some(home_clean), cfg)
    } else {
        return Err(
            "cannot determine systemd user directory: set XDG_CONFIG_HOME or HOME".to_owned(),
        );
    };

    let systemd_dir = config_base.join("systemd");
    let user_dir = systemd_dir.join("user");
    let unit_path = user_dir.join(UNIT_NAME);
    Ok(SystemdUserPaths {
        home_dir,
        config_base,
        systemd_dir,
        user_dir,
        unit_path,
    })
}

fn validate_raw_path(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.iter().any(|&b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(format!("{label} path contains NUL or control characters"));
    }
    if let Some(s) = path.to_str() {
        if s.chars().any(|c| c.is_control()) {
            return Err(format!("{label} path contains control characters"));
        }
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} path must not contain '..'"));
    }
    Ok(())
}

fn make_absolute_clean(path: &Path) -> Result<PathBuf, String> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to read current directory: {e}"))?
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err("path must not contain '..'".to_owned());
            }
            other => out.push(other.as_os_str()),
        }
    }
    // Fedora Atomic uses a root-owned /home -> var/home. Substitute only
    // this fixed prefix before overlap checks and the no-follow directory
    // walks, which still verify /var, /var/home and every descendant.
    if let Ok(rest) = out.strip_prefix("/home") {
        if let Ok(meta) = std::fs::symlink_metadata("/home") {
            if meta.is_symlink() && meta.uid() == 0 {
                let target = std::fs::read_link("/home")
                    .map_err(|e| format!("failed to read /home link: {e}"))?;
                if matches!(target.as_os_str().as_bytes(), b"var/home" | b"/var/home") {
                    return Ok(Path::new("/var/home").join(rest));
                }
            }
        }
    }
    Ok(out)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn check_path_overlaps(
    config_dir: &Path,
    data_dir: &Path,
    token_file: &Path,
    systemd_unit: Option<&Path>,
) -> Result<(), String> {
    if paths_overlap(config_dir, data_dir) {
        return Err(format!(
            "config_dir ({}) and data_dir ({}) must not be equal or overlap",
            config_dir.display(),
            data_dir.display()
        ));
    }
    if paths_overlap(data_dir, token_file) {
        return Err(format!(
            "data_dir ({}) and token_file ({}) must not overlap",
            data_dir.display(),
            token_file.display()
        ));
    }
    if let Some(unit) = systemd_unit {
        for (label, other) in [
            ("config_dir", config_dir),
            ("data_dir", data_dir),
            ("token_file", token_file),
        ] {
            if paths_overlap(other, unit) {
                return Err(format!(
                    "{label} ({}) and systemd_unit ({}) must not be equal or overlap",
                    other.display(),
                    unit.display()
                ));
            }
        }
    }
    Ok(())
}

fn path_to_cstr(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains interior NUL byte: {}", path.display()))
}

fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn openat_fd(dir_fd: i32, name: &Path, flags: i32, mode: Option<u32>) -> std::io::Result<OwnedFd> {
    let c_name = path_to_cstr(name).map_err(std::io::Error::other)?;
    let raw = unsafe {
        match mode {
            Some(m) => libc::openat(dir_fd, c_name.as_ptr(), flags, m as libc::c_uint),
            None => libc::openat(dir_fd, c_name.as_ptr(), flags),
        }
    };
    if raw < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn fstat_fd(fd: &OwnedFd) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn fstatat_nofollow(dir_fd: &OwnedFd, name: &Path) -> std::io::Result<Option<libc::stat>> {
    let c_name = path_to_cstr(name).map_err(std::io::Error::other)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(Some(st))
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(err)
        }
    }
}

fn fchmod_fd(fd: &OwnedFd, mode: u32) -> std::io::Result<()> {
    if unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fsync_fd(fd: &OwnedFd) -> std::io::Result<()> {
    if unsafe { libc::fsync(fd.as_raw_fd()) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn mkdirat_fd(dir_fd: &OwnedFd, name: &Path, mode: u32) -> std::io::Result<()> {
    let c_name = path_to_cstr(name).map_err(std::io::Error::other)?;
    if unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_name.as_ptr(), mode as libc::mode_t) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn unlinkat_fd(dir_fd: &OwnedFd, name: &Path, flags: i32) -> std::io::Result<()> {
    let c_name = path_to_cstr(name).map_err(std::io::Error::other)?;
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn renameat_noreplace(
    old_dir: &OwnedFd,
    old_name: &Path,
    new_dir: &OwnedFd,
    new_name: &Path,
) -> std::io::Result<()> {
    let c_old = path_to_cstr(old_name).map_err(std::io::Error::other)?;
    let c_new = path_to_cstr(new_name).map_err(std::io::Error::other)?;

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_dir.as_raw_fd(),
                c_old.as_ptr(),
                new_dir.as_raw_fd(),
                c_new.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(
                old_dir.as_raw_fd(),
                c_old.as_ptr(),
                new_dir.as_raw_fd(),
                c_new.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (old_dir, c_old, new_dir, c_new);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic non-replacing rename is not supported on this platform",
        ))
    }
}

#[allow(clippy::unnecessary_cast)]
fn stat_mode(st: &libc::stat) -> u32 {
    st.st_mode as u32
}

#[allow(clippy::unnecessary_cast)]
fn sticky_bit() -> u32 {
    libc::S_ISVTX as u32
}

fn check_parent_dir_perms(st: &libc::stat, path: &Path) -> Result<(), String> {
    let euid = current_euid();
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("parent {} is not a directory", path.display()));
    }
    if st.st_uid != euid && st.st_uid != 0 {
        return Err(format!(
            "parent directory {} must be owned by current user ({euid}) or root, found uid {}",
            path.display(),
            st.st_uid
        ));
    }
    let mode = stat_mode(st);
    let writable_by_others = (mode & 0o022) != 0;
    let sticky = (mode & sticky_bit()) != 0;
    if writable_by_others && !sticky {
        return Err(format!(
            "parent directory {} has unsafe permissions {:04o} (group/world-writable without sticky bit)",
            path.display(),
            mode & 0o7777
        ));
    }
    Ok(())
}

fn verify_private_dir_stat(st: &libc::stat, path: &Path) -> Result<(), String> {
    let euid = current_euid();
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("{} is not a directory", path.display()));
    }
    if st.st_uid != euid {
        return Err(format!(
            "directory {} must be owned by uid {euid}, found uid {}",
            path.display(),
            st.st_uid
        ));
    }
    let perm = stat_mode(st) & 0o7777;
    if perm != 0o700 {
        return Err(format!(
            "directory {} must have exact mode 0700, found {:04o}",
            path.display(),
            perm
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum DirCheck {
    Ancestor,
    UserStrict,
    PrivateLeaf,
}

fn check_dir_stat(st: &libc::stat, path: &Path, check: DirCheck) -> Result<(), String> {
    match check {
        DirCheck::Ancestor => check_parent_dir_perms(st, path),
        DirCheck::UserStrict => verify_user_dir_strict(st, path),
        DirCheck::PrivateLeaf => verify_private_dir_stat(st, path),
    }
}

fn open_root_dir() -> Result<OwnedFd, String> {
    let root = Path::new("/");
    let fd = openat_fd(
        libc::AT_FDCWD,
        root,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        None,
    )
    .map_err(|e| format!("failed to open root directory /: {e}"))?;
    let st = fstat_fd(&fd).map_err(|e| format!("failed to stat root directory /: {e}"))?;
    check_parent_dir_perms(&st, root)?;
    Ok(fd)
}

fn symlink_refusal_msg(full_path: &Path, check: DirCheck) -> String {
    match check {
        DirCheck::PrivateLeaf => format!(
            "refusing symlink at private directory {}",
            full_path.display()
        ),
        DirCheck::UserStrict => {
            format!(
                "refusing symlink in systemd user directory tree: {}",
                full_path.display()
            )
        }
        DirCheck::Ancestor => format!(
            "refusing symlink in ancestor directory: {}",
            full_path.display()
        ),
    }
}

fn open_or_create_dir_component(
    parent_fd: &OwnedFd,
    name: &Path,
    full_path: &Path,
    check: DirCheck,
    allow_create: bool,
) -> Result<(Outcome, OwnedFd), String> {
    if let Some(st) = fstatat_nofollow(parent_fd, name)
        .map_err(|e| format!("failed to inspect {}: {e}", full_path.display()))?
    {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(symlink_refusal_msg(full_path, check));
        }
        let dir_fd = openat_fd(
            parent_fd.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        )
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                symlink_refusal_msg(full_path, check)
            } else {
                format!("failed to open directory {}: {e}", full_path.display())
            }
        })?;
        let dir_st = fstat_fd(&dir_fd)
            .map_err(|e| format!("failed to stat {}: {e}", full_path.display()))?;
        check_dir_stat(&dir_st, full_path, check)?;
        return Ok((Outcome::Kept, dir_fd));
    }

    if !allow_create {
        return Err(format!(
            "directory {} cannot be opened safely (missing)",
            full_path.display()
        ));
    }

    let tmp_name = create_temp_private_dir(parent_fd, full_path)?;
    let tmp_path = Path::new(&tmp_name);
    let tmp_fd = match openat_fd(
        parent_fd.as_raw_fd(),
        tmp_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        None,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = unlinkat_fd(parent_fd, tmp_path, libc::AT_REMOVEDIR);
            return Err(format!(
                "failed to open temporary directory for {}: {e}",
                full_path.display()
            ));
        }
    };
    let setup_res = (|| -> Result<(), String> {
        fchmod_fd(&tmp_fd, 0o700).map_err(|e| {
            format!(
                "failed to set 0700 mode on temporary directory for {}: {e}",
                full_path.display()
            )
        })?;
        let tmp_st = fstat_fd(&tmp_fd).map_err(|e| {
            format!(
                "failed to stat temporary directory for {}: {e}",
                full_path.display()
            )
        })?;
        verify_private_dir_stat(&tmp_st, full_path)
    })();
    if let Err(e) = setup_res {
        drop(tmp_fd);
        let _ = unlinkat_fd(parent_fd, tmp_path, libc::AT_REMOVEDIR);
        return Err(e);
    }

    match renameat_noreplace(parent_fd, tmp_path, parent_fd, name) {
        Ok(()) => {
            fsync_fd(parent_fd)
                .map_err(|e| format!("failed to sync parent of {}: {e}", full_path.display()))?;
            Ok((Outcome::Created, tmp_fd))
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            drop(tmp_fd);
            let _ = unlinkat_fd(parent_fd, tmp_path, libc::AT_REMOVEDIR);
            let dir_fd = openat_fd(
                parent_fd.as_raw_fd(),
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                None,
            )
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    symlink_refusal_msg(full_path, check)
                } else {
                    format!("failed to open existing {}: {e}", full_path.display())
                }
            })?;
            let dir_st = fstat_fd(&dir_fd)
                .map_err(|e| format!("failed to stat {}: {e}", full_path.display()))?;
            check_dir_stat(&dir_st, full_path, check)?;
            Ok((Outcome::Kept, dir_fd))
        }
        Err(e) => {
            drop(tmp_fd);
            let _ = unlinkat_fd(parent_fd, tmp_path, libc::AT_REMOVEDIR);
            Err(format!(
                "failed to publish directory {}: {e}",
                full_path.display()
            ))
        }
    }
}

fn normal_components(path: &Path) -> Result<Vec<&std::ffi::OsStr>, String> {
    if !path.is_absolute() {
        return Err(format!("path {} must be absolute", path.display()));
    }
    let mut comps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => comps.push(seg),
            _ => return Err(format!("invalid path component in {}", path.display())),
        }
    }
    if comps.is_empty() {
        return Err(format!("directory {} has no leaf name", path.display()));
    }
    Ok(comps)
}

fn ensure_private_dir(path: &Path) -> Result<(Outcome, OwnedFd), String> {
    let comps = normal_components(path)?;
    let (leaf, ancestors) = comps.split_last().expect("non-empty components");

    let mut cur_fd = open_root_dir()?;
    let mut cur_path = PathBuf::from("/");
    for seg in ancestors {
        cur_path.push(seg);
        let (_, next_fd) = open_or_create_dir_component(
            &cur_fd,
            Path::new(seg),
            &cur_path,
            DirCheck::Ancestor,
            true,
        )?;
        cur_fd = next_fd;
    }

    cur_path.push(leaf);
    open_or_create_dir_component(
        &cur_fd,
        Path::new(leaf),
        &cur_path,
        DirCheck::PrivateLeaf,
        true,
    )
}

fn create_temp_private_dir(parent_fd: &OwnedFd, target: &Path) -> Result<String, String> {
    for _ in 0..16 {
        let suffix: u64 = OsRng.next_u64();
        let name = format!(".collie-howl-tmp-{}-{suffix:016x}", std::process::id());
        match mkdirat_fd(parent_fd, Path::new(&name), 0o700) {
            Ok(()) => return Ok(name),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temporary directory for {}: {e}",
                    target.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted temporary directory names for {}",
        target.display()
    ))
}

fn verify_existing_token(cfg_fd: &OwnedFd, token_path: &Path) -> Result<(), String> {
    let tok_name = Path::new("admin.token");
    let st = fstatat_nofollow(cfg_fd, tok_name)
        .map_err(|e| format!("failed to inspect {}: {e}", token_path.display()))?
        .ok_or_else(|| format!("{} disappeared during verification", token_path.display()))?;
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(format!(
            "refusing symlink at admin token file {}",
            token_path.display()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "admin token path {} is not a regular file",
            token_path.display()
        ));
    }

    let fd = openat_fd(
        cfg_fd.as_raw_fd(),
        tok_name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        None,
    )
    .map_err(|e| format!("failed to open {}: {e}", token_path.display()))?;

    let fd_st =
        fstat_fd(&fd).map_err(|e| format!("failed to stat {}: {e}", token_path.display()))?;
    let euid = current_euid();
    if (fd_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "admin token path {} is not a regular file",
            token_path.display()
        ));
    }
    if fd_st.st_uid != euid {
        return Err(format!(
            "admin token file {} must be owned by uid {euid}, found uid {}",
            token_path.display(),
            fd_st.st_uid
        ));
    }
    if fd_st.st_nlink != 1 {
        return Err(format!(
            "admin token file {} must have exactly 1 hard link, found {}",
            token_path.display(),
            fd_st.st_nlink
        ));
    }
    let perm = stat_mode(&fd_st) & 0o7777;
    if perm != 0o600 {
        return Err(format!(
            "admin token file {} must have exact mode 0600, found {:04o}",
            token_path.display(),
            perm
        ));
    }

    let file = File::from(fd);
    let mut buf = Vec::new();
    file.take((MAX_TOKEN_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", token_path.display()))?;
    if buf.len() > MAX_TOKEN_FILE_BYTES {
        return Err(format!(
            "admin token file {} exceeds maximum size ({MAX_TOKEN_FILE_BYTES} bytes)",
            token_path.display()
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        format!(
            "admin token file {} is not valid UTF-8",
            token_path.display()
        )
    })?;
    if text.trim_end_matches(['\r', '\n']).is_empty() {
        return Err(format!(
            "existing admin token file {} is empty",
            token_path.display()
        ));
    }
    Ok(())
}

struct DirGuard(*mut libc::DIR);

impl Drop for DirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

fn dup_cloexec(fd: &OwnedFd) -> std::io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn clear_errno() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    unsafe {
        *libc::__error() = 0;
    }
}

fn data_dir_has_age_files(data_fd: &OwnedFd, data_dir: &Path) -> Result<bool, String> {
    let dup_fd = dup_cloexec(data_fd).map_err(|e| {
        format!(
            "failed to duplicate fd for data directory {}: {e}",
            data_dir.display()
        )
    })?;
    let dir_ptr = unsafe { libc::fdopendir(dup_fd.as_raw_fd()) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "failed to inspect data directory {}: {err}",
            data_dir.display()
        ));
    }
    std::mem::forget(dup_fd);
    let _dir = DirGuard(dir_ptr);
    unsafe {
        libc::rewinddir(dir_ptr);
    }

    loop {
        clear_errno();
        let entry = unsafe { libc::readdir(dir_ptr) };
        if entry.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) == 0 {
                break;
            }
            return Err(format!(
                "failed to read entry in data directory {}: {err}",
                data_dir.display()
            ));
        }
        let name_ptr = unsafe { (*entry).d_name.as_ptr() };
        let name_bytes = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if Path::new(std::ffi::OsStr::from_bytes(name_bytes))
            .extension()
            .is_some_and(|ext| ext == "age")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_admin_token(
    cfg_fd: &OwnedFd,
    config_dir: &Path,
    data_fd: &OwnedFd,
    data_dir: &Path,
) -> Result<Outcome, String> {
    let cfg_st = fstat_fd(cfg_fd).map_err(|e| {
        format!(
            "failed to stat config directory {}: {e}",
            config_dir.display()
        )
    })?;
    verify_private_dir_stat(&cfg_st, config_dir)?;

    let token_path = config_dir.join("admin.token");
    let tok_name = Path::new("admin.token");
    if fstatat_nofollow(cfg_fd, tok_name)
        .map_err(|e| format!("failed to inspect {}: {e}", token_path.display()))?
        .is_some()
    {
        verify_existing_token(cfg_fd, &token_path)?;
        return Ok(Outcome::Kept);
    }

    if data_dir_has_age_files(data_fd, data_dir)? {
        return Err(format!(
            "refusing to generate a new admin token at {} because data directory {} already contains .age log files; restore the original token or remove orphaned logs first",
            token_path.display(),
            data_dir.display()
        ));
    }

    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let mut token_line = String::with_capacity(65);
    for b in raw {
        let _ = write!(&mut token_line, "{b:02x}");
    }
    token_line.push('\n');

    let (tmp_name, tmp_fd) = create_temp_file(cfg_fd, ".admin.token.tmp", 0o600, &token_path)?;
    let tmp_path = Path::new(&tmp_name);

    let mut file = File::from(tmp_fd);
    let write_res = (|| -> Result<(), String> {
        let raw_fd = OwnedFd::from(
            file.try_clone()
                .map_err(|e| format!("failed to clone fd for {}: {e}", token_path.display()))?,
        );
        fchmod_fd(&raw_fd, 0o600).map_err(|e| {
            format!(
                "failed to set 0600 mode on temporary token file for {}: {e}",
                token_path.display()
            )
        })?;
        file.write_all(token_line.as_bytes())
            .map_err(|e| format!("failed to write temporary token file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temporary token file: {e}"))?;
        let st =
            fstat_fd(&raw_fd).map_err(|e| format!("failed to stat temporary token file: {e}"))?;
        let euid = current_euid();
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_uid != euid
            || st.st_nlink != 1
            || (stat_mode(&st) & 0o7777) != 0o600
        {
            return Err(format!(
                "temporary token file for {} failed metadata verification",
                token_path.display()
            ));
        }
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = unlinkat_fd(cfg_fd, tmp_path, 0);
        return Err(e);
    }

    match renameat_noreplace(cfg_fd, tmp_path, cfg_fd, tok_name) {
        Ok(()) => {
            fsync_fd(cfg_fd).map_err(|e| {
                format!(
                    "failed to sync config directory {}: {e}",
                    config_dir.display()
                )
            })?;
            Ok(Outcome::Created)
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let _ = unlinkat_fd(cfg_fd, tmp_path, 0);
            verify_existing_token(cfg_fd, &token_path)?;
            Ok(Outcome::Kept)
        }
        Err(e) => {
            let _ = unlinkat_fd(cfg_fd, tmp_path, 0);
            Err(format!("failed to publish {}: {e}", token_path.display()))
        }
    }
}

fn create_temp_file(
    dir_fd: &OwnedFd,
    prefix: &str,
    mode: u32,
    target: &Path,
) -> Result<(String, OwnedFd), String> {
    for _ in 0..16 {
        let suffix: u64 = OsRng.next_u64();
        let name = format!("{prefix}.{}.{suffix:016x}", std::process::id());
        match openat_fd(
            dir_fd.as_raw_fd(),
            Path::new(&name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            Some(mode),
        ) {
            Ok(fd) => return Ok((name, fd)),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temporary file for {}: {e}",
                    target.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted temporary file names for {}",
        target.display()
    ))
}

fn verify_user_dir_strict(st: &libc::stat, path: &Path) -> Result<(), String> {
    let euid = current_euid();
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("{} is not a directory", path.display()));
    }
    if st.st_uid != euid {
        return Err(format!(
            "systemd user directory {} must be owned by uid {euid}, found uid {}",
            path.display(),
            st.st_uid
        ));
    }
    let mode = stat_mode(st) & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(format!(
            "systemd user directory {} has unsafe group/world-writable permissions {:04o}",
            path.display(),
            mode
        ));
    }
    Ok(())
}

fn open_and_verify_systemd_user_dir(sd: &SystemdUserPaths) -> Result<OwnedFd, String> {
    let comps = normal_components(&sd.user_dir)?;
    let mut cur_fd = open_root_dir()?;
    let mut cur_path = PathBuf::from("/");

    for seg in comps {
        cur_path.push(seg);
        let (check, allow_create) = if sd.home_dir.as_ref().is_some_and(|h| cur_path == *h) {
            (DirCheck::UserStrict, false)
        } else if cur_path == sd.config_base
            || cur_path == sd.systemd_dir
            || cur_path == sd.user_dir
        {
            (DirCheck::UserStrict, true)
        } else {
            (DirCheck::Ancestor, true)
        };
        let (_, next_fd) =
            open_or_create_dir_component(&cur_fd, Path::new(seg), &cur_path, check, allow_create)?;
        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

fn escape_systemd_quoted(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("systemd argument must not be empty".to_owned());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("systemd argument contains control characters".to_owned());
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

fn render_systemd_user_unit(
    exe: &str,
    listen: &str,
    data_dir: &Path,
    token_file: &Path,
) -> Result<String, String> {
    let data_str = data_dir
        .to_str()
        .ok_or("data_dir path is not valid UTF-8")?;
    let token_str = token_file
        .to_str()
        .ok_or("token_file path is not valid UTF-8")?;
    let q_exe = escape_systemd_quoted(exe)?;
    let q_listen = escape_systemd_quoted(listen)?;
    let q_data = escape_systemd_quoted(data_str)?;
    let q_token = escape_systemd_quoted(token_str)?;

    Ok(format!(
        "[Unit]\n\
         Description=Collie Howl write-only encrypted debug-log drop box\n\
         After=network.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart=:{q_exe} serve --listen {q_listen} --data {q_data} --token-file {q_token}\n\
         Restart=on-failure\n\
         TimeoutStopSec=5\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         MemoryMax=512M\n\
         TasksMax=64\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

fn verify_existing_unit_file(user_dir_fd: &OwnedFd, unit_path: &Path) -> Result<File, String> {
    let unit_name = Path::new(UNIT_NAME);
    let st = fstatat_nofollow(user_dir_fd, unit_name)
        .map_err(|e| format!("failed to inspect {}: {e}", unit_path.display()))?
        .ok_or_else(|| format!("{} disappeared during verification", unit_path.display()))?;
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(format!(
            "refusing symlink at systemd unit {}",
            unit_path.display()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "systemd unit path {} is not a regular file",
            unit_path.display()
        ));
    }
    let fd = openat_fd(
        user_dir_fd.as_raw_fd(),
        unit_name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        None,
    )
    .map_err(|e| format!("failed to open {}: {e}", unit_path.display()))?;
    let fd_st =
        fstat_fd(&fd).map_err(|e| format!("failed to stat {}: {e}", unit_path.display()))?;
    let euid = current_euid();
    if (fd_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "systemd unit path {} is not a regular file",
            unit_path.display()
        ));
    }
    if fd_st.st_uid != euid {
        return Err(format!(
            "systemd unit {} must be owned by uid {euid}, found uid {}",
            unit_path.display(),
            fd_st.st_uid
        ));
    }
    if fd_st.st_nlink != 1 {
        return Err(format!(
            "systemd unit {} must have 1 hard link, found {}",
            unit_path.display(),
            fd_st.st_nlink
        ));
    }
    let mode = stat_mode(&fd_st) & 0o7777;
    if (mode & 0o7022) != 0 {
        return Err(format!(
            "systemd unit {} has unsafe permissions {:04o} (group/world-writable or special mode bits)",
            unit_path.display(),
            mode
        ));
    }
    Ok(File::from(fd))
}

fn verify_generated_unit(sd: &SystemdUserPaths, expected: &str) -> Result<(), String> {
    let dir = open_and_verify_systemd_user_dir(sd)?;
    let file = verify_existing_unit_file(&dir, &sd.unit_path)?;
    let mut actual = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut actual)
        .map_err(|e| format!("failed to read {UNIT_NAME}: {e}"))?;
    if actual != expected.as_bytes() {
        return Err(format!(
            "{UNIT_NAME} differs from the generated unit; refusing to enable/start"
        ));
    }
    Ok(())
}

fn ensure_systemd_user_unit(sd: &SystemdUserPaths, content: &str) -> Result<Outcome, String> {
    let user_dir_fd = open_and_verify_systemd_user_dir(sd)?;
    let unit_name = Path::new(UNIT_NAME);

    if fstatat_nofollow(&user_dir_fd, unit_name)
        .map_err(|e| format!("failed to inspect {}: {e}", sd.unit_path.display()))?
        .is_some()
    {
        verify_existing_unit_file(&user_dir_fd, &sd.unit_path)?;
        return Ok(Outcome::Kept);
    }

    let (tmp_name, tmp_fd) = create_temp_file(
        &user_dir_fd,
        ".collie-howl.service.tmp",
        0o644,
        &sd.unit_path,
    )?;
    let tmp_path = Path::new(&tmp_name);
    let mut file = File::from(tmp_fd);
    let write_res = (|| -> Result<(), String> {
        let raw_fd = OwnedFd::from(
            file.try_clone()
                .map_err(|e| format!("failed to clone fd for {}: {e}", sd.unit_path.display()))?,
        );
        fchmod_fd(&raw_fd, 0o644).map_err(|e| {
            format!(
                "failed to set 0644 mode on temporary unit file for {}: {e}",
                sd.unit_path.display()
            )
        })?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write temporary unit file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temporary unit file: {e}"))?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = unlinkat_fd(&user_dir_fd, tmp_path, 0);
        return Err(e);
    }

    match renameat_noreplace(&user_dir_fd, tmp_path, &user_dir_fd, unit_name) {
        Ok(()) => {
            fsync_fd(&user_dir_fd).map_err(|e| {
                format!(
                    "failed to sync systemd user directory {}: {e}",
                    sd.user_dir.display()
                )
            })?;
            Ok(Outcome::Created)
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let _ = unlinkat_fd(&user_dir_fd, tmp_path, 0);
            verify_existing_unit_file(&user_dir_fd, &sd.unit_path)?;
            Ok(Outcome::Kept)
        }
        Err(e) => {
            let _ = unlinkat_fd(&user_dir_fd, tmp_path, 0);
            Err(format!(
                "failed to publish systemd unit {}: {e}",
                sd.unit_path.display()
            ))
        }
    }
}

fn run_systemctl(args: &[&str]) -> Result<String, String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run systemctl {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, Default)]
struct UnitStatus {
    active_state: String,
    sub_state: String,
    main_pid: u32,
}

fn query_user_unit_status() -> Result<UnitStatus, String> {
    let stdout = run_systemctl(&[
        "--user",
        "show",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "MainPID",
        UNIT_NAME,
    ])?;
    let mut status = UnitStatus::default();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "ActiveState" => status.active_state = v.to_owned(),
                "SubState" => status.sub_state = v.to_owned(),
                "MainPID" => {
                    status.main_pid = v
                        .parse::<u32>()
                        .map_err(|e| format!("invalid MainPID {v:?} from systemctl show: {e}"))?;
                }
                _ => {}
            }
        }
    }
    Ok(status)
}

#[cfg(target_os = "linux")]
fn verify_proc_cmdline(pid: u32, data_dir: &Path, token_file: &Path) -> Result<(), String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map_err(|e| format!("failed to read /proc/{pid}/cmdline: {e}"))?;
    let args: Vec<&[u8]> = raw
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .collect();
    let has_pair = |flag: &[u8], expected: &[u8]| {
        args.windows(2)
            .any(|pair| pair[0] == flag && pair[1] == expected)
    };
    if !has_pair(b"--data", data_dir.as_os_str().as_bytes()) {
        return Err(format!(
            "running process {pid} cmdline does not reference --data {}",
            data_dir.display()
        ));
    }
    if !has_pair(b"--token-file", token_file.as_os_str().as_bytes()) {
        return Err(format!(
            "running process {pid} cmdline does not reference --token-file {}",
            token_file.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn format_proc_net_addr(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => {
            let word = u32::from_ne_bytes(ip.octets());
            format!("{word:08X}:{:04X}", addr.port())
        }
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            let mut hex = String::with_capacity(32);
            for chunk in octets.as_chunks::<4>().0 {
                let word = u32::from_ne_bytes(*chunk);
                let _ = write!(&mut hex, "{word:08X}");
            }
            format!("{hex}:{:04X}", addr.port())
        }
    }
}

#[cfg(target_os = "linux")]
fn find_listening_socket_inodes(proc_net_contents: &str, expected_local: &str) -> Vec<u64> {
    let mut inodes = Vec::new();
    for line in proc_net_contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        if fields[1].eq_ignore_ascii_case(expected_local) && fields[3] == "0A" {
            if let Ok(inode) = fields[9].parse::<u64>() {
                if inode > 0 {
                    inodes.push(inode);
                }
            }
        }
    }
    inodes
}

#[cfg(target_os = "linux")]
fn pid_owns_socket_inode(pid: u32, inode: u64) -> Result<bool, String> {
    let expected = format!("socket:[{inode}]");
    let fd_dir = format!("/proc/{pid}/fd");
    let entries =
        std::fs::read_dir(&fd_dir).map_err(|e| format!("failed to inspect {fd_dir}: {e}"))?;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        if let Ok(target) = std::fs::read_link(entry.path()) {
            if target.as_os_str().as_bytes() == expected.as_bytes() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn find_pid_listening_inode(pid: u32, listen: SocketAddr) -> Result<Option<u64>, String> {
    let proc_file = match listen {
        SocketAddr::V4(_) => "/proc/net/tcp",
        SocketAddr::V6(_) => "/proc/net/tcp6",
    };
    let contents = std::fs::read_to_string(proc_file)
        .map_err(|e| format!("failed to read {proc_file}: {e}"))?;
    let expected = format_proc_net_addr(listen);
    for inode in find_listening_socket_inodes(&contents, &expected) {
        if pid_owns_socket_inode(pid, inode)? {
            return Ok(Some(inode));
        }
    }
    Ok(None)
}

fn probe_addr_for_listen(listen: SocketAddr) -> SocketAddr {
    match listen {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

#[derive(Debug, Default)]
struct EffectiveUnitInfo {
    fragment_path: String,
    drop_in_paths: String,
    exec_start_lines: Vec<String>,
    active_state: String,
    unit_file_state: String,
}

fn query_effective_unit_info() -> Result<EffectiveUnitInfo, String> {
    let stdout = run_systemctl(&[
        "--user",
        "show",
        "-p",
        "FragmentPath",
        "-p",
        "DropInPaths",
        "-p",
        "ExecStart",
        "-p",
        "ActiveState",
        "-p",
        "UnitFileState",
        UNIT_NAME,
    ])?;
    Ok(parse_effective_unit_info(&stdout))
}

fn parse_effective_unit_info(stdout: &str) -> EffectiveUnitInfo {
    let mut info = EffectiveUnitInfo::default();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "FragmentPath" => info.fragment_path = v.to_owned(),
                "DropInPaths" => info.drop_in_paths = v.to_owned(),
                "ExecStart" => info.exec_start_lines.push(v.to_owned()),
                "ActiveState" => info.active_state = v.to_owned(),
                "UnitFileState" => info.unit_file_state = v.to_owned(),
                _ => {}
            }
        }
    }
    info
}

fn extract_exec_start_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let mut search_from = 0;
    let rest = loop {
        let rel = line[search_from..].find(&needle)?;
        let idx = search_from + rel;
        let prefix = &line[..idx];
        if prefix.is_empty() || prefix.ends_with("{ ") || prefix.ends_with("; ") {
            break &line[idx + needle.len()..];
        }
        search_from = idx + needle.len();
    };
    if let Some(end) = rest.find(" ; ") {
        Some(&rest[..end])
    } else if let Some(end) = rest.rfind(" }") {
        Some(&rest[..end])
    } else {
        Some(rest.trim_end_matches('}').trim())
    }
}

fn stock_timeout_directives(contents: &str) -> bool {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .eq(["[Service]", "TimeoutStopFailureMode=abort"])
}

fn allowed_drop_ins(paths: &str) -> bool {
    const FEDORA_TIMEOUT: &str = "/usr/lib/systemd/user/service.d/10-timeout-abort.conf";
    match paths.trim() {
        "" => true,
        FEDORA_TIMEOUT => std::fs::read_to_string(FEDORA_TIMEOUT)
            .is_ok_and(|text| stock_timeout_directives(&text)),
        _ => false,
    }
}

fn validate_effective_unit(
    info: &EffectiveUnitInfo,
    exe: &str,
    listen: SocketAddr,
    data_dir: &Path,
    token_file: &Path,
    expected_unit_path: &Path,
) -> Result<(), String> {
    if info.fragment_path.is_empty() {
        return Err(format!(
            "{UNIT_NAME} has empty FragmentPath in systemd; refusing to enable/start"
        ));
    }
    let fragment = Path::new(&info.fragment_path);
    if !fragment.is_absolute() || make_absolute_clean(fragment)? != expected_unit_path {
        return Err(format!(
            "{UNIT_NAME} FragmentPath {} does not match expected unit {}",
            info.fragment_path,
            expected_unit_path.display()
        ));
    }

    if !allowed_drop_ins(&info.drop_in_paths) {
        return Err(format!(
            "{UNIT_NAME} has unexpected DropInPaths ({}); refusing to enable/start",
            info.drop_in_paths.trim()
        ));
    }

    if info.exec_start_lines.len() != 1 {
        return Err(format!(
            "{UNIT_NAME} must have exactly 1 ExecStart entry, found {}",
            info.exec_start_lines.len()
        ));
    }
    let exec_line = &info.exec_start_lines[0];
    let path_val = extract_exec_start_field(exec_line, "path")
        .ok_or_else(|| format!("{UNIT_NAME} ExecStart missing path= in {exec_line}"))?;
    if path_val != exe {
        return Err(format!(
            "{UNIT_NAME} ExecStart path {path_val:?} does not match expected {exe:?}"
        ));
    }
    let argv_val = extract_exec_start_field(exec_line, "argv[]")
        .ok_or_else(|| format!("{UNIT_NAME} ExecStart missing argv[]= in {exec_line}"))?;
    let expected_argv = format!(
        "{exe} serve --listen {listen} --data {} --token-file {}",
        data_dir.display(),
        token_file.display()
    );
    if argv_val != expected_argv {
        return Err(format!(
            "{UNIT_NAME} ExecStart argv[]={argv_val:?} does not match expected {expected_argv:?}"
        ));
    }

    Ok(())
}

// The exact generated [Install] section has one WantedBy=default.target.
// Create just that link so rollback never removes other enablement or aliases.
struct EnableLink {
    dir: OwnedFd,
    created: libc::stat,
}

impl EnableLink {
    fn create(sd: &SystemdUserPaths) -> Result<Self, String> {
        let user = open_and_verify_systemd_user_dir(sd)?;
        let wants = Path::new("default.target.wants");
        let (_, dir) = open_or_create_dir_component(
            &user,
            wants,
            &sd.user_dir.join(wants),
            DirCheck::UserStrict,
            true,
        )?;
        let target = path_to_cstr(&sd.unit_path)?;
        let name = path_to_cstr(Path::new(UNIT_NAME))?;
        if unsafe { libc::symlinkat(target.as_ptr(), dir.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(format!(
                "cannot enable {UNIT_NAME}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let created = fstatat_nofollow(&dir, Path::new(UNIT_NAME))
            .map_err(|e| e.to_string())?
            .ok_or("enable link disappeared")?;
        Ok(Self { dir, created })
    }

    fn rollback(self) -> Result<(), String> {
        let name = Path::new(UNIT_NAME);
        let current = fstatat_nofollow(&self.dir, name).map_err(|e| e.to_string())?;
        if current.is_some_and(|st| {
            st.st_dev == self.created.st_dev
                && st.st_ino == self.created.st_ino
                && st.st_mode & libc::S_IFMT == libc::S_IFLNK
        }) {
            unlinkat_fd(&self.dir, name, 0)
                .map_err(|e| format!("cannot roll back enable link: {e}"))?;
        }
        Ok(())
    }
}

async fn enable_and_verify_user_unit(
    exe: &str,
    listen: SocketAddr,
    data_dir: &Path,
    token_file: &Path,
    sd: &SystemdUserPaths,
    expected: &str,
) -> Result<(), String> {
    let reload_and_check = || -> Result<EffectiveUnitInfo, String> {
        verify_generated_unit(sd, expected)?;
        run_systemctl(&["--user", "daemon-reload"])?;
        let info = query_effective_unit_info()?;
        validate_effective_unit(&info, exe, listen, data_dir, token_file, &sd.unit_path)?;
        Ok(info)
    };
    let info = reload_and_check()?;
    let link = if info.unit_file_state == "enabled" {
        None
    } else {
        Some(EnableLink::create(sd)?)
    };
    let mut did_start = false;
    let result = async {
        let info = if link.is_some() {
            reload_and_check()?
        } else {
            info
        };
        if info.active_state != "active" {
            run_systemctl(&["--user", "start", UNIT_NAME])?;
            did_start = true;
        }
        verify_user_unit_ready(listen, data_dir, token_file).await
    }
    .await;
    if let Err(err) = result {
        if did_start {
            let _ = run_systemctl(&["--user", "stop", UNIT_NAME]);
        }
        if let Some(link) = link {
            link.rollback()
                .and_then(|_| run_systemctl(&["--user", "daemon-reload"]))
                .map_err(|rollback| format!("{err}; rollback failed: {rollback}"))?;
        }
        return Err(err);
    }
    Ok(())
}

async fn verify_user_unit_ready(
    listen: SocketAddr,
    data_dir: &Path,
    token_file: &Path,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("failed to build healthz HTTP client: {e}"))?;

    let probe_url = format!("http://{}/healthz", probe_addr_for_listen(listen));
    let mut last_err = String::from("service did not become ready");

    for attempt in 0..READY_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(READY_INTERVAL).await;
        }
        let status = match query_user_unit_status() {
            Ok(s) => s,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if status.active_state == "failed" {
            return Err(format!(
                "{UNIT_NAME} entered failed state (SubState={})",
                status.sub_state
            ));
        }
        if status.active_state != "active" || status.sub_state != "running" || status.main_pid == 0
        {
            last_err = format!(
                "{UNIT_NAME} not active/running yet (ActiveState={}, SubState={}, MainPID={})",
                status.active_state, status.sub_state, status.main_pid
            );
            continue;
        }

        let pid = status.main_pid;

        #[cfg(target_os = "linux")]
        let socket_inode = {
            if let Err(e) = verify_proc_cmdline(pid, data_dir, token_file) {
                last_err = e;
                continue;
            }
            match find_pid_listening_inode(pid, listen) {
                Ok(Some(inode)) => inode,
                Ok(None) => {
                    last_err =
                        format!("PID {pid} is not yet listening on {listen} in /proc/net/tcp*");
                    continue;
                }
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = (data_dir, token_file);

        let resp = match client.get(&probe_url).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("healthz request to {probe_url} failed: {e}");
                continue;
            }
        };
        if resp.status() != reqwest::StatusCode::OK {
            last_err = format!("healthz returned status {}", resp.status());
            continue;
        }
        let body = match resp.text().await {
            Ok(b) => b,
            Err(e) => {
                last_err = format!("failed reading healthz body: {e}");
                continue;
            }
        };
        if body != "ok" {
            last_err = format!("unexpected healthz body {body:?}");
            continue;
        }

        let recheck = query_user_unit_status()?;
        if recheck.active_state != "active"
            || recheck.sub_state != "running"
            || recheck.main_pid != pid
        {
            last_err = format!(
                "{UNIT_NAME} PID changed during verification ({pid} -> {})",
                recheck.main_pid
            );
            continue;
        }

        #[cfg(target_os = "linux")]
        {
            if !pid_owns_socket_inode(pid, socket_inode)? {
                last_err =
                    format!("PID {pid} no longer owns listening socket inode {socket_inode}");
                continue;
            }
        }

        return Ok(());
    }

    Err(format!(
        "timed out waiting for {UNIT_NAME} readiness: {last_err}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "howl-init-test-{label}-{}-{:016x}",
            std::process::id(),
            OsRng.next_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn rejects_invalid_listen_addresses() {
        assert!(parse_listen("127.0.0.1:0").is_err());
        assert!(parse_listen("[::1]:0").is_err());
        assert!(parse_listen("not-an-addr").is_err());
        assert_eq!(
            parse_listen("127.0.0.1:8080").unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn rejects_bad_raw_paths() {
        assert!(validate_raw_path(Path::new(""), "cfg").is_err());
        assert!(validate_raw_path(Path::new("/tmp/../evil"), "cfg").is_err());
        assert!(validate_raw_path(Path::new("a/b/../c"), "cfg").is_err());
        assert!(validate_raw_path(Path::new("/tmp/has\nnewline"), "cfg").is_err());
        assert!(validate_raw_path(Path::new("/tmp/has\x7fdel"), "cfg").is_err());
    }

    #[test]
    fn rejects_overlapping_and_ancestor_paths_before_mutation() {
        let root = test_temp_dir("overlap");
        let cfg = root.join("cfg");
        let data = root.join("data");
        let tok = cfg.join("admin.token");

        assert!(check_path_overlaps(&cfg, &cfg, &tok, None).is_err());
        assert!(check_path_overlaps(&cfg, &cfg.join("sub"), &tok, None).is_err());
        assert!(check_path_overlaps(
            &data.join("sub"),
            &data,
            &data.join("sub/admin.token"),
            None
        )
        .is_err());
        assert!(check_path_overlaps(
            &cfg,
            &data,
            &tok,
            Some(&cfg.join("systemd/user/collie-howl.service"))
        )
        .is_err());
        assert!(
            check_path_overlaps(&cfg, &data, &tok, Some(&data.join("collie-howl.service")))
                .is_err()
        );

        let unit = root.join("xdg/systemd/user/collie-howl.service");
        assert!(check_path_overlaps(&cfg, &data, &tok, Some(&unit)).is_ok());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_world_writable_and_group_writable_parent() {
        let root = test_temp_dir("parent-perm");
        let parent = root.join("ww");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        let target = parent.join("cfg");
        let err = ensure_private_dir(&target).unwrap_err();
        assert!(err.contains("unsafe permissions"), "{err}");
        assert!(!target.exists());

        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = ensure_private_dir(&target).unwrap_err();
        assert!(err.contains("unsafe permissions"), "{err}");
        assert!(!target.exists());

        // Sticky bit + world-writable (like /tmp) is accepted.
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(ensure_private_dir(&target).unwrap().0, Outcome::Created);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o700
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_writable_distant_ancestor_before_creating_subdirectories() {
        let root = test_temp_dir("distant-anc");
        let bad_anc = root.join("bad_anc");
        std::fs::create_dir(&bad_anc).unwrap();
        std::fs::set_permissions(&bad_anc, std::fs::Permissions::from_mode(0o777)).unwrap();

        let target = bad_anc.join("missing_mid/cfg");
        let err = ensure_private_dir(&target).unwrap_err();
        assert!(err.contains("unsafe permissions"), "{err}");
        assert!(!bad_anc.join("missing_mid").exists());

        std::fs::set_permissions(&bad_anc, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_0755_and_2700_and_symlink_directories() {
        let root = test_temp_dir("dir-modes");

        let d755 = root.join("d755");
        std::fs::create_dir(&d755).unwrap();
        std::fs::set_permissions(&d755, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = ensure_private_dir(&d755).unwrap_err();
        assert!(err.contains("0700"), "{err}");

        let d2700 = root.join("d2700");
        std::fs::create_dir(&d2700).unwrap();
        std::fs::set_permissions(&d2700, std::fs::Permissions::from_mode(0o2700)).unwrap();
        let err = ensure_private_dir(&d2700).unwrap_err();
        assert!(err.contains("0700"), "{err}");

        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sym = root.join("sym");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        let err = ensure_private_dir(&sym).unwrap_err();
        assert!(err.contains("symlink"), "{err}");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_symlink_and_bad_mode_on_token_file() {
        let root = test_temp_dir("tok-sec");
        let cfg = root.join("cfg");
        let data = root.join("data");
        let (cfg_out, cfg_fd) = ensure_private_dir(&cfg).unwrap();
        let (data_out, data_fd) = ensure_private_dir(&data).unwrap();
        assert_eq!(cfg_out, Outcome::Created);
        assert_eq!(data_out, Outcome::Created);

        let tok = cfg.join("admin.token");
        // Dangling symlink at admin.token must be rejected.
        std::os::unix::fs::symlink(root.join("nonexistent"), &tok).unwrap();
        let err = ensure_admin_token(&cfg_fd, &cfg, &data_fd, &data).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        std::fs::remove_file(&tok).unwrap();

        // 0644 admin.token must be rejected.
        std::fs::write(&tok, "existing-token\n").unwrap();
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ensure_admin_token(&cfg_fd, &cfg, &data_fd, &data).unwrap_err();
        assert!(err.contains("0600"), "{err}");
        std::fs::remove_file(&tok).unwrap();

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_new_token_when_age_files_exist_in_data_dir() {
        let root = test_temp_dir("orphan-age");
        let cfg = root.join("cfg");
        let data = root.join("data");
        let (cfg_out, cfg_fd) = ensure_private_dir(&cfg).unwrap();
        let (data_out, data_fd) = ensure_private_dir(&data).unwrap();
        assert_eq!(cfg_out, Outcome::Created);
        assert_eq!(data_out, Outcome::Created);

        // Scan once when empty (verifies rewinddir when data_fd is reused).
        assert!(!data_dir_has_age_files(&data_fd, &data).unwrap());

        std::fs::write(data.join("collie-log-12345678901234567890.age"), b"cipher").unwrap();
        let err = ensure_admin_token(&cfg_fd, &cfg, &data_fd, &data).unwrap_err();
        assert!(err.contains(".age"), "{err}");
        assert!(!cfg.join("admin.token").exists());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn systemd_unit_escaping_handles_special_chars_and_rejects_control_chars() {
        assert_eq!(
            escape_systemd_quoted(r#"/opt/a"b\c%d$ENV"#).unwrap(),
            r#""/opt/a\"b\\c%%d$ENV""#
        );
        assert!(escape_systemd_quoted("bad\nline").is_err());
        assert!(escape_systemd_quoted("bad\rline").is_err());
        assert!(escape_systemd_quoted("bad\x00nul").is_err());
        assert!(escape_systemd_quoted("").is_err());

        let rendered = render_systemd_user_unit(
            "/usr/local/bin/collie-howl",
            "127.0.0.1:8080",
            Path::new("/var/lib/howl%$dir\"q"),
            Path::new("/etc/howl\\tok"),
        )
        .unwrap();
        assert!(rendered.contains(
            r#"ExecStart=:"/usr/local/bin/collie-howl" serve --listen "127.0.0.1:8080" --data "/var/lib/howl%%$dir\"q" --token-file "/etc/howl\\tok""#
        ));
        assert!(rendered.contains("UMask=0077"));
        assert!(rendered.contains("NoNewPrivileges=yes"));
        assert!(rendered.contains("MemoryMax=512M"));
        assert!(rendered.contains("TasksMax=64"));
        assert!(rendered.contains("WantedBy=default.target"));
    }

    #[test]
    fn systemd_unit_creation_is_idempotent_and_rejects_unsafe_dirs() {
        let root = test_temp_dir("systemd-unit");
        let xdg = root.join("xdg");
        std::fs::create_dir(&xdg).unwrap();
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sd = SystemdUserPaths {
            home_dir: None,
            config_base: xdg.clone(),
            systemd_dir: xdg.join("systemd"),
            user_dir: xdg.join("systemd/user"),
            unit_path: xdg.join("systemd/user").join(UNIT_NAME),
        };
        let unit_v1 = "[Unit]\nDescription=v1\n";
        let unit_v2 = "[Unit]\nDescription=v2\n";
        assert_eq!(
            ensure_systemd_user_unit(&sd, unit_v1).unwrap(),
            Outcome::Created
        );
        assert_eq!(
            std::fs::metadata(&sd.unit_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );
        assert_eq!(
            ensure_systemd_user_unit(&sd, unit_v2).unwrap(),
            Outcome::Kept
        );
        assert_eq!(std::fs::read_to_string(&sd.unit_path).unwrap(), unit_v1);

        // Group-writable or special-mode existing unit file must be refused.
        for bad_mode in [0o664, 0o642, 0o2644, 0o4644, 0o1644] {
            std::fs::set_permissions(&sd.unit_path, std::fs::Permissions::from_mode(bad_mode))
                .unwrap();
            let err = ensure_systemd_user_unit(&sd, unit_v2).unwrap_err();
            assert!(
                err.contains("unsafe permissions"),
                "mode {bad_mode:04o}: {err}"
            );
        }
        std::fs::set_permissions(&sd.unit_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Group-writable systemd/user dir must be refused.
        std::fs::set_permissions(&sd.user_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = ensure_systemd_user_unit(&sd, unit_v2).unwrap_err();
        assert!(err.contains("unsafe group/world-writable"), "{err}");

        std::fs::set_permissions(&sd.user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn enable_checks_complete_fragment_and_rollback_preserves_other_links() {
        let root = test_temp_dir("enable");
        let sd = SystemdUserPaths {
            home_dir: None,
            config_base: root.clone(),
            systemd_dir: root.join("systemd"),
            user_dir: root.join("systemd/user"),
            unit_path: root.join("systemd/user").join(UNIT_NAME),
        };
        let unit = render_systemd_user_unit(
            "/usr/bin/collie-howl",
            "127.0.0.1:8080",
            &root.join("data"),
            &root.join("config/admin.token"),
        )
        .unwrap();
        ensure_systemd_user_unit(&sd, &unit).unwrap();
        verify_generated_unit(&sd, &unit).unwrap();
        std::fs::write(
            &sd.unit_path,
            format!("{unit}\n[Service]\nExecStartPre=/bin/false\n"),
        )
        .unwrap();
        assert!(verify_generated_unit(&sd, &unit).is_err());
        std::fs::write(&sd.unit_path, unit).unwrap();

        let other = sd.user_dir.join("other.target.wants");
        std::fs::create_dir(&other).unwrap();
        let other_link = other.join(UNIT_NAME);
        std::os::unix::fs::symlink(&sd.unit_path, &other_link).unwrap();
        let link = EnableLink::create(&sd).unwrap();
        let wanted = sd.user_dir.join("default.target.wants").join(UNIT_NAME);
        assert_eq!(std::fs::read_link(&wanted).unwrap(), sd.unit_path);
        assert!(EnableLink::create(&sd).is_err());
        link.rollback().unwrap();
        assert!(!wanted.is_symlink());
        assert_eq!(std::fs::read_link(other_link).unwrap(), sd.unit_path);

        let link = EnableLink::create(&sd).unwrap();
        std::fs::rename(&wanted, root.join("original")).unwrap();
        std::os::unix::fs::symlink("replacement", &wanted).unwrap();
        link.rollback().unwrap();
        assert_eq!(
            std::fs::read_link(wanted).unwrap(),
            Path::new("replacement")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_stock_fedora_timeout_directives_are_allowed() {
        let stock = "# This file is part of the systemd package.\n\n[Service]\nTimeoutStopFailureMode=abort\n";
        assert!(stock_timeout_directives(stock));
        assert!(!stock_timeout_directives(&format!(
            "{stock}ExecStartPre=/bin/false\n"
        )));
        assert!(!stock_timeout_directives(
            "[Service]\nTimeoutStopFailureMode=kill"
        ));
        assert!(!allowed_drop_ins(
            "/etc/systemd/user/service.d/10-timeout-abort.conf"
        ));
        assert!(!allowed_drop_ins(
            "/usr/lib/systemd/user/service.d/10-timeout-abort.conf /etc/override.conf"
        ));
    }

    #[test]
    fn effective_unit_validation_rejects_shadowing_dropins_and_mismatched_args() {
        let root = test_temp_dir("eff-unit");
        let unit_file = root.join(UNIT_NAME);
        let other_unit = root.join("other.service");
        std::fs::write(&unit_file, "[Unit]\n").unwrap();
        std::fs::write(&other_unit, "[Unit]\n").unwrap();

        let exe = "/usr/local/bin/collie-howl";
        let listen: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let data = root.join("data");
        let tok = root.join("cfg/admin.token");

        let ok_out = format!(
            "FragmentPath={}\n\
             DropInPaths=\n\
             UnitFileState=disabled\n\
             ActiveState=inactive\n\
             ExecStart={{ path={exe} ; argv[]={exe} serve --listen 127.0.0.1:8080 --data {} --token-file {} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n",
            unit_file.display(),
            data.display(),
            tok.display()
        );
        let ok_info = parse_effective_unit_info(&ok_out);
        validate_effective_unit(&ok_info, exe, listen, &data, &tok, &unit_file).unwrap();

        let mut bad_frag = parse_effective_unit_info(&ok_out);
        bad_frag.fragment_path = other_unit.display().to_string();
        assert!(validate_effective_unit(&bad_frag, exe, listen, &data, &tok, &unit_file).is_err());

        let alias = root.join("alias.service");
        std::os::unix::fs::symlink(&unit_file, &alias).unwrap();
        bad_frag.fragment_path = alias.display().to_string();
        assert!(validate_effective_unit(&bad_frag, exe, listen, &data, &tok, &unit_file).is_err());

        let mut bad_dropin = parse_effective_unit_info(&ok_out);
        bad_dropin.drop_in_paths =
            "/etc/systemd/user/collie-howl.service.d/override.conf".to_owned();
        assert!(
            validate_effective_unit(&bad_dropin, exe, listen, &data, &tok, &unit_file).is_err()
        );

        let mut bad_exec = parse_effective_unit_info(&ok_out);
        bad_exec.exec_start_lines[0] = format!(
            "{{ path={exe} ; argv[]={exe} serve --listen 0.0.0.0:8080 --data {} --token-file {} ; ignore_errors=no }}",
            data.display(),
            tok.display()
        );
        assert!(validate_effective_unit(&bad_exec, exe, listen, &data, &tok, &unit_file).is_err());

        let mut multi_exec = parse_effective_unit_info(&ok_out);
        multi_exec
            .exec_start_lines
            .push(ok_info.exec_start_lines[0].clone());
        assert!(
            validate_effective_unit(&multi_exec, exe, listen, &data, &tok, &unit_file).is_err()
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_net_parser_matches_ipv4_and_ipv6_listen_sockets() {
        let v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let expected_v4 = format_proc_net_addr(v4);
        let sample_v4 = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {expected_v4} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 987654 1 00000000 100 0 0 10 0\n\
               1: {expected_v4} 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 111111 1 00000000 100 0 0 10 0\n"
        );
        assert_eq!(
            find_listening_socket_inodes(&sample_v4, &expected_v4),
            vec![987654]
        );

        let v6: SocketAddr = "[::1]:8443".parse().unwrap();
        let expected_v6 = format_proc_net_addr(v6);
        let sample_v6 = format!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {expected_v6} 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555666 1 00000000 100 0 0 10 0\n"
        );
        assert_eq!(
            find_listening_socket_inodes(&sample_v6, &expected_v6),
            vec![555666]
        );
    }
}
