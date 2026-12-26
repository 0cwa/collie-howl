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

        let abs_config_dir = make_absolute_clean(&raw_config_dir)?;
        let abs_data_dir = make_absolute_clean(&raw_data_dir)?;
        let abs_unit_path = raw_systemd
            .as_ref()
            .map(|sd| make_absolute_clean(&sd.unit_path))
            .transpose()?;

        let norm_config_dir = normalize_through_existing_ancestor(&abs_config_dir)?;
        let norm_data_dir = normalize_through_existing_ancestor(&abs_data_dir)?;
        let norm_token_file = norm_config_dir.join("admin.token");
        let norm_unit_path = abs_unit_path
            .as_ref()
            .map(|p| normalize_through_existing_ancestor(p))
            .transpose()?;

        check_path_overlaps(
            &norm_config_dir,
            &norm_data_dir,
            &norm_token_file,
            norm_unit_path.as_deref(),
        )?;

        let mut created = Vec::new();
        let mut kept = Vec::new();

        match ensure_private_dir(&abs_config_dir)? {
            Outcome::Created => created.push("config_dir".to_owned()),
            Outcome::Kept => kept.push("config_dir".to_owned()),
        }
        match ensure_private_dir(&abs_data_dir)? {
            Outcome::Created => created.push("data_dir".to_owned()),
            Outcome::Kept => kept.push("data_dir".to_owned()),
        }
        match ensure_admin_token(&abs_config_dir, &abs_data_dir)? {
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

            if args.enable {
                enable_and_verify_user_unit(listen, &norm_data_dir, &norm_token_file).await?;
            }

            Some(
                norm_unit_path
                    .as_ref()
                    .expect("systemd unit path present")
                    .display()
                    .to_string(),
            )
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
    Ok(out)
}

fn normalize_through_existing_ancestor(abs_path: &Path) -> Result<PathBuf, String> {
    let mut cur = abs_path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if cur == abs_path && meta.file_type().is_symlink() {
                    if let Some(parent) = cur.parent() {
                        let name = cur
                            .file_name()
                            .ok_or_else(|| format!("invalid path: {}", cur.display()))?;
                        let canon_parent = std::fs::canonicalize(parent).map_err(|e| {
                            format!("failed to normalize parent of {}: {e}", cur.display())
                        })?;
                        return Ok(canon_parent.join(name));
                    }
                }
                let canon = std::fs::canonicalize(&cur)
                    .map_err(|e| format!("failed to canonicalize {}: {e}", cur.display()))?;
                let mut res = canon;
                for seg in tail.into_iter().rev() {
                    res.push(seg);
                }
                return Ok(res);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = cur
                    .file_name()
                    .ok_or_else(|| format!("no existing ancestor for {}", abs_path.display()))?
                    .to_os_string();
                tail.push(name);
                if !cur.pop() {
                    return Err(format!("no existing ancestor for {}", abs_path.display()));
                }
            }
            Err(e) => {
                return Err(format!("failed to inspect {}: {e}", cur.display()));
            }
        }
    }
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
    #[cfg(not(target_os = "linux"))]
    {
        if fstatat_nofollow(new_dir, new_name)?.is_some() {
            return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
        }
        let rc = unsafe {
            libc::renameat(
                old_dir.as_raw_fd(),
                c_old.as_ptr(),
                new_dir.as_raw_fd(),
                c_new.as_ptr(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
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

fn open_or_create_parent_dir(parent: &Path) -> Result<OwnedFd, String> {
    let mut missing_segments: Vec<std::ffi::OsString> = Vec::new();
    let mut ancestor = parent.to_path_buf();
    loop {
        match openat_fd(
            libc::AT_FDCWD,
            &ancestor,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        ) {
            Ok(fd) => {
                let st = fstat_fd(&fd).map_err(|e| {
                    format!(
                        "failed to stat parent directory {}: {e}",
                        ancestor.display()
                    )
                })?;
                check_parent_dir_perms(&st, &ancestor)?;
                let mut cur_fd = fd;
                let mut cur_path = ancestor;
                for seg in missing_segments.into_iter().rev() {
                    cur_path.push(&seg);
                    let seg_path = Path::new(&seg);
                    let created_here = match mkdirat_fd(&cur_fd, seg_path, 0o700) {
                        Ok(()) => true,
                        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => false,
                        Err(e) => {
                            return Err(format!(
                                "failed to create parent directory {}: {e}",
                                cur_path.display()
                            ));
                        }
                    };
                    let next_fd = openat_fd(
                        cur_fd.as_raw_fd(),
                        seg_path,
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        None,
                    )
                    .map_err(|e| {
                        format!(
                            "failed to open parent directory {} safely: {e}",
                            cur_path.display()
                        )
                    })?;
                    if created_here {
                        fchmod_fd(&next_fd, 0o700).map_err(|e| {
                            format!("failed to set mode 0700 on {}: {e}", cur_path.display())
                        })?;
                    }
                    let next_st = fstat_fd(&next_fd)
                        .map_err(|e| format!("failed to stat {}: {e}", cur_path.display()))?;
                    check_parent_dir_perms(&next_st, &cur_path)?;
                    cur_fd = next_fd;
                }
                return Ok(cur_fd);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                let name = ancestor
                    .file_name()
                    .ok_or_else(|| format!("missing parent directory: {}", parent.display()))?
                    .to_os_string();
                missing_segments.push(name);
                if !ancestor.pop() {
                    return Err(format!("missing parent directory: {}", parent.display()));
                }
            }
            Err(e) => {
                return Err(format!(
                    "parent directory {} cannot be opened safely (symlink or invalid directory): {e}",
                    ancestor.display()
                ));
            }
        }
    }
}

fn ensure_private_dir(path: &Path) -> Result<Outcome, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("directory {} has no parent", path.display()))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| format!("directory {} has no leaf name", path.display()))?;
    let leaf_path = Path::new(leaf);

    let parent_fd = open_or_create_parent_dir(parent)?;

    if let Some(st) = fstatat_nofollow(&parent_fd, leaf_path)
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?
    {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(format!(
                "refusing symlink at private directory {}",
                path.display()
            ));
        }
        let dir_fd = openat_fd(
            parent_fd.as_raw_fd(),
            leaf_path,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        )
        .map_err(|e| format!("failed to open directory {}: {e}", path.display()))?;
        let dir_st =
            fstat_fd(&dir_fd).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        verify_private_dir_stat(&dir_st, path)?;
        return Ok(Outcome::Kept);
    }

    let tmp_name = create_temp_private_dir(&parent_fd, path)?;
    let tmp_path = Path::new(&tmp_name);
    let tmp_fd = match openat_fd(
        parent_fd.as_raw_fd(),
        tmp_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        None,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
            return Err(format!(
                "failed to open temporary directory for {}: {e}",
                path.display()
            ));
        }
    };
    if let Err(e) = fchmod_fd(&tmp_fd, 0o700) {
        drop(tmp_fd);
        let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
        return Err(format!(
            "failed to set 0700 mode on temporary directory for {}: {e}",
            path.display()
        ));
    }
    let tmp_st = match fstat_fd(&tmp_fd) {
        Ok(st) => st,
        Err(e) => {
            drop(tmp_fd);
            let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
            return Err(format!(
                "failed to stat temporary directory for {}: {e}",
                path.display()
            ));
        }
    };
    if let Err(e) = verify_private_dir_stat(&tmp_st, path) {
        drop(tmp_fd);
        let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
        return Err(e);
    }
    drop(tmp_fd);

    match renameat_noreplace(&parent_fd, tmp_path, &parent_fd, leaf_path) {
        Ok(()) => {
            fsync_fd(&parent_fd)
                .map_err(|e| format!("failed to sync parent of {}: {e}", path.display()))?;
            Ok(Outcome::Created)
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
            let dir_fd = openat_fd(
                parent_fd.as_raw_fd(),
                leaf_path,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                None,
            )
            .map_err(|e| format!("failed to open existing {}: {e}", path.display()))?;
            let dir_st =
                fstat_fd(&dir_fd).map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
            verify_private_dir_stat(&dir_st, path)?;
            Ok(Outcome::Kept)
        }
        Err(e) => {
            let _ = unlinkat_fd(&parent_fd, tmp_path, libc::AT_REMOVEDIR);
            Err(format!(
                "failed to publish directory {}: {e}",
                path.display()
            ))
        }
    }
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

fn data_dir_has_age_files(data_dir: &Path) -> Result<bool, String> {
    let entries = std::fs::read_dir(data_dir).map_err(|e| {
        format!(
            "failed to inspect data directory {}: {e}",
            data_dir.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "failed to read entry in data directory {}: {e}",
                data_dir.display()
            )
        })?;
        if entry.path().extension().is_some_and(|ext| ext == "age") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_admin_token(config_dir: &Path, data_dir: &Path) -> Result<Outcome, String> {
    let cfg_fd = openat_fd(
        libc::AT_FDCWD,
        config_dir,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        None,
    )
    .map_err(|e| {
        format!(
            "failed to open config directory {}: {e}",
            config_dir.display()
        )
    })?;
    let cfg_st = fstat_fd(&cfg_fd).map_err(|e| {
        format!(
            "failed to stat config directory {}: {e}",
            config_dir.display()
        )
    })?;
    verify_private_dir_stat(&cfg_st, config_dir)?;

    let token_path = config_dir.join("admin.token");
    let tok_name = Path::new("admin.token");
    if fstatat_nofollow(&cfg_fd, tok_name)
        .map_err(|e| format!("failed to inspect {}: {e}", token_path.display()))?
        .is_some()
    {
        verify_existing_token(&cfg_fd, &token_path)?;
        return Ok(Outcome::Kept);
    }

    if data_dir_has_age_files(data_dir)? {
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

    let (tmp_name, tmp_fd) = create_temp_file(&cfg_fd, ".admin.token.tmp", 0o600, &token_path)?;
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
        let _ = unlinkat_fd(&cfg_fd, tmp_path, 0);
        return Err(e);
    }

    match renameat_noreplace(&cfg_fd, tmp_path, &cfg_fd, tok_name) {
        Ok(()) => {
            fsync_fd(&cfg_fd).map_err(|e| {
                format!(
                    "failed to sync config directory {}: {e}",
                    config_dir.display()
                )
            })?;
            Ok(Outcome::Created)
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            let _ = unlinkat_fd(&cfg_fd, tmp_path, 0);
            verify_existing_token(&cfg_fd, &token_path)?;
            Ok(Outcome::Kept)
        }
        Err(e) => {
            let _ = unlinkat_fd(&cfg_fd, tmp_path, 0);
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

fn open_or_create_user_subdir(
    parent_fd: &OwnedFd,
    name: &Path,
    full_path: &Path,
) -> Result<OwnedFd, String> {
    if let Some(st) = fstatat_nofollow(parent_fd, name)
        .map_err(|e| format!("failed to inspect {}: {e}", full_path.display()))?
    {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(format!(
                "refusing symlink in systemd user directory tree: {}",
                full_path.display()
            ));
        }
        let fd = openat_fd(
            parent_fd.as_raw_fd(),
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        )
        .map_err(|e| format!("failed to open {}: {e}", full_path.display()))?;
        let dir_st =
            fstat_fd(&fd).map_err(|e| format!("failed to stat {}: {e}", full_path.display()))?;
        verify_user_dir_strict(&dir_st, full_path)?;
        return Ok(fd);
    }

    match mkdirat_fd(parent_fd, name, 0o700) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
        Err(e) => {
            return Err(format!(
                "failed to create systemd user directory {}: {e}",
                full_path.display()
            ));
        }
    }
    let fd = openat_fd(
        parent_fd.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        None,
    )
    .map_err(|e| format!("failed to open {}: {e}", full_path.display()))?;
    fchmod_fd(&fd, 0o700)
        .map_err(|e| format!("failed to set mode 0700 on {}: {e}", full_path.display()))?;
    let dir_st =
        fstat_fd(&fd).map_err(|e| format!("failed to stat {}: {e}", full_path.display()))?;
    verify_user_dir_strict(&dir_st, full_path)?;
    Ok(fd)
}

fn open_and_verify_systemd_user_dir(sd: &SystemdUserPaths) -> Result<OwnedFd, String> {
    let config_base_fd = if let Some(ref home_dir) = sd.home_dir {
        let home_fd = openat_fd(
            libc::AT_FDCWD,
            home_dir,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            None,
        )
        .map_err(|e| {
            format!(
                "HOME directory {} cannot be opened safely (missing or symlink): {e}",
                home_dir.display()
            )
        })?;
        let home_st = fstat_fd(&home_fd)
            .map_err(|e| format!("failed to stat {}: {e}", home_dir.display()))?;
        verify_user_dir_strict(&home_st, home_dir)?;
        open_or_create_user_subdir(&home_fd, Path::new(".config"), &sd.config_base)?
    } else {
        let parent = sd
            .config_base
            .parent()
            .ok_or_else(|| format!("XDG_CONFIG_HOME {} has no parent", sd.config_base.display()))?;
        let leaf = sd.config_base.file_name().ok_or_else(|| {
            format!(
                "XDG_CONFIG_HOME {} has no leaf name",
                sd.config_base.display()
            )
        })?;
        let parent_fd = open_or_create_parent_dir(parent)?;
        open_or_create_user_subdir(&parent_fd, Path::new(leaf), &sd.config_base)?
    };
    let systemd_fd =
        open_or_create_user_subdir(&config_base_fd, Path::new("systemd"), &sd.systemd_dir)?;
    open_or_create_user_subdir(&systemd_fd, Path::new("user"), &sd.user_dir)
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

fn verify_existing_unit_file(user_dir_fd: &OwnedFd, unit_path: &Path) -> Result<(), String> {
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

async fn enable_and_verify_user_unit(
    listen: SocketAddr,
    data_dir: &Path,
    token_file: &Path,
) -> Result<(), String> {
    run_systemctl(&["--user", "daemon-reload"])?;
    run_systemctl(&["--user", "enable", "--now", UNIT_NAME])?;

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
        dir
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
        assert_eq!(ensure_private_dir(&target).unwrap(), Outcome::Created);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o700
        );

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
        assert_eq!(ensure_private_dir(&cfg).unwrap(), Outcome::Created);
        assert_eq!(ensure_private_dir(&data).unwrap(), Outcome::Created);

        let tok = cfg.join("admin.token");
        // Dangling symlink at admin.token must be rejected.
        std::os::unix::fs::symlink(root.join("nonexistent"), &tok).unwrap();
        let err = ensure_admin_token(&cfg, &data).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        std::fs::remove_file(&tok).unwrap();

        // 0644 admin.token must be rejected.
        std::fs::write(&tok, "existing-token\n").unwrap();
        std::fs::set_permissions(&tok, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ensure_admin_token(&cfg, &data).unwrap_err();
        assert!(err.contains("0600"), "{err}");
        std::fs::remove_file(&tok).unwrap();

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_new_token_when_age_files_exist_in_data_dir() {
        let root = test_temp_dir("orphan-age");
        let cfg = root.join("cfg");
        let data = root.join("data");
        assert_eq!(ensure_private_dir(&cfg).unwrap(), Outcome::Created);
        assert_eq!(ensure_private_dir(&data).unwrap(), Outcome::Created);

        std::fs::write(data.join("collie-log-12345678901234567890.age"), b"cipher").unwrap();
        let err = ensure_admin_token(&cfg, &data).unwrap_err();
        assert!(err.contains(".age"), "{err}");
        assert!(!cfg.join("admin.token").exists());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn idempotent_rerun_keeps_existing_token_byte_for_byte() {
        let root = test_temp_dir("idempotent");
        let cfg = root.join("cfg");
        let data = root.join("data");

        assert_eq!(ensure_private_dir(&cfg).unwrap(), Outcome::Created);
        assert_eq!(ensure_private_dir(&data).unwrap(), Outcome::Created);
        assert_eq!(ensure_admin_token(&cfg, &data).unwrap(), Outcome::Created);

        let tok_path = cfg.join("admin.token");
        let first_bytes = std::fs::read(&tok_path).unwrap();
        assert_eq!(first_bytes.len(), 65);
        assert!(first_bytes.ends_with(b"\n"));
        assert!(first_bytes[..64]
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(
            std::fs::metadata(&tok_path).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        assert_eq!(ensure_private_dir(&cfg).unwrap(), Outcome::Kept);
        assert_eq!(ensure_private_dir(&data).unwrap(), Outcome::Kept);
        assert_eq!(ensure_admin_token(&cfg, &data).unwrap(), Outcome::Kept);
        assert_eq!(std::fs::read(&tok_path).unwrap(), first_bytes);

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

        // Group-writable systemd/user dir must be refused.
        std::fs::set_permissions(&sd.user_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = ensure_systemd_user_unit(&sd, unit_v2).unwrap_err();
        assert!(err.contains("unsafe group/world-writable"), "{err}");

        std::fs::set_permissions(&sd.user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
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
