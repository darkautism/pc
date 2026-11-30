use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const EXEC_ARG: &str = "__pc-sandbox-exec";
const SPEC_ENV: &str = "PC_SANDBOX_SPEC";

pub(crate) const PROTECTED_HOME_RELATIVES: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".config/gcloud",
    ".config/pc",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".docker/config.json",
    ".kube/config",
];

const PROTECTED_HOST_SECRETS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".config/gcloud",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".docker/config.json",
    ".kube/config",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct SandboxLayout {
    temp_dir: PathBuf,
    home_dir: PathBuf,
    tasks_dir: PathBuf,
    namespace_root_base: PathBuf,
}

impl SandboxLayout {
    fn from_pc_home(pc_home: &Path) -> Self {
        let temp_dir = pc_home.join("tmp");
        let home_dir = temp_dir.join("home");
        let tasks_dir = pc_home.join("tasks");
        let namespace_root_base = pc_home.join("sandbox-roots");
        Self {
            temp_dir,
            home_dir,
            tasks_dir,
            namespace_root_base,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SandboxSpec {
    read_only: Vec<PathBuf>,
    read_write: Vec<PathBuf>,
    working_dir: PathBuf,
    namespace_root_base: PathBuf,
    network: bool,
}

#[derive(Debug)]
pub struct SafeSandbox {
    workspace: PathBuf,
    temp_dir: PathBuf,
    home_dir: PathBuf,
    namespace_root_base: PathBuf,
    read_only: Vec<PathBuf>,
    path: OsString,
    rustup_home: Option<PathBuf>,
    network: bool,
}

impl SafeSandbox {
    pub async fn start(
        workspace: &Path,
        pc_home: &Path,
        network: bool,
        protect_secrets: bool,
    ) -> anyhow::Result<Self> {
        let workspace = canonical_dir(workspace).context("canonicalize pc workspace")?;
        tokio::fs::create_dir_all(pc_home)
            .await
            .with_context(|| format!("create pc home {}", pc_home.display()))?;
        set_private_dir(pc_home).await?;
        let pc_home = canonical_dir(pc_home).context("canonicalize pc home")?;

        let host_home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
            .map(PathBuf::from)
            .and_then(|path| std::fs::canonicalize(path).ok());
        validate_safe_workspace(&workspace, &pc_home, host_home.as_deref(), protect_secrets)?;

        let layout = SandboxLayout::from_pc_home(&pc_home);
        match tokio::fs::symlink_metadata(&layout.namespace_root_base).await {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!(
                        "sandbox namespace root base must not be a symlink: {}",
                        layout.namespace_root_base.display()
                    );
                }
                tokio::fs::remove_dir_all(&layout.namespace_root_base).await?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        for dir in [
            &layout.temp_dir,
            &layout.home_dir,
            &layout.tasks_dir,
            &layout.namespace_root_base,
        ] {
            tokio::fs::create_dir_all(dir).await?;
            let metadata = tokio::fs::symlink_metadata(dir).await?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("sandbox directory {} must be a real directory", dir.display());
            }
            set_private_dir(dir).await?;
        }

        let temp_dir = canonical_dir(&layout.temp_dir).context("canonicalize pc sandbox temp")?;
        let home_dir = canonical_dir(&layout.home_dir).context("canonicalize pc sandbox home")?;
        let tasks_dir = canonical_dir(&layout.tasks_dir).context("canonicalize pc sandbox tasks")?;
        let namespace_root_base = canonical_dir(&layout.namespace_root_base)
            .context("canonicalize pc sandbox namespace root base")?;

        let host_path = std::env::var_os("PATH")
            .unwrap_or_else(|| OsString::from("/usr/local/bin:/usr/bin:/bin"));
        let mut read_only = BTreeSet::new();
        read_only.insert(tasks_dir);

        for path in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
            if let Ok(path) = std::fs::canonicalize(path) {
                read_only.insert(path);
            }
        }
        for path in [
            "/etc/ld.so.cache",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
        ] {
            if let Ok(path) = std::fs::canonicalize(path) {
                read_only.insert(path);
            }
        }

        for dir in std::env::split_paths(&host_path) {
            if let Ok(dir) = std::fs::canonicalize(dir) {
                let broad_home = host_home
                    .as_ref()
                    .is_some_and(|home| dir == *home || home.starts_with(&dir));
                let overlaps_pc_home =
                    pc_home == dir || pc_home.starts_with(&dir) || dir.starts_with(&pc_home);
                if !broad_home && !overlaps_pc_home {
                    read_only.insert(dir);
                }
            }
        }

        let rustup_home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".rustup")))
            .filter(|path| path.exists())
            .and_then(|path| std::fs::canonicalize(path).ok());
        if let Some(path) = &rustup_home {
            read_only.insert(path.clone());
        }

        if !protect_secrets
            && let Some(home) = host_home.as_ref()
        {
            for relative in PROTECTED_HOST_SECRETS {
                let path = home.join(relative);
                if path.exists()
                    && let Ok(path) = std::fs::canonicalize(path)
                    && path != pc_home
                    && !path.starts_with(&pc_home)
                {
                    read_only.insert(path);
                }
            }
        }

        let sandbox = Self {
            workspace,
            temp_dir,
            home_dir,
            namespace_root_base,
            read_only: read_only.into_iter().collect(),
            path: host_path,
            rustup_home,
            network,
        };
        sandbox.probe().await?;
        Ok(sandbox)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn temp_dir(&self) -> &Path {
        &self.temp_dir
    }

    pub fn visible_path(&self, raw: &str) -> PathBuf {
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            path
        } else {
            self.workspace.join(path)
        }
    }

    pub fn command(&self, program: &str) -> anyhow::Result<Command> {
        let mut read_write = vec![
            self.workspace.clone(),
            self.temp_dir.clone(),
            self.home_dir.clone(),
        ];
        for device in [
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
        ] {
            if let Ok(path) = std::fs::canonicalize(device) {
                read_write.push(path);
            }
        }

        let spec = SandboxSpec {
            read_only: self.read_only.clone(),
            read_write,
            working_dir: self.workspace.clone(),
            namespace_root_base: self.namespace_root_base.clone(),
            network: self.network,
        };

        let mut command = Command::new(std::env::current_exe().context("resolve pc executable")?);
        command.arg(EXEC_ARG).arg(program);
        command.current_dir(&self.workspace);
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        command.env_clear();
        command.env(SPEC_ENV, serde_json::to_string(&spec)?);
        command.env("PATH", &self.path);
        command.env("HOME", &self.home_dir);
        command.env("TMPDIR", &self.temp_dir);
        command.env("GIT_TERMINAL_PROMPT", "0");
        command.env("GIT_ASKPASS", "/bin/false");
        command.env("SSH_ASKPASS", "/bin/false");
        if let Some(rustup_home) = &self.rustup_home {
            command.env("RUSTUP_HOME", rustup_home);
        }
        for key in [
            "LANG",
            "LC_ALL",
            "TERM",
            "TZ",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        Ok(command)
    }

    pub fn bash_command(&self, command: &str) -> anyhow::Result<Command> {
        let mut child = self.command("/bin/bash")?;
        child.arg("-lc").arg(command);
        Ok(child)
    }

    pub async fn read_file(&self, raw: &str, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
        let path = self.visible_path(raw);
        let limit = max_bytes.saturating_add(1);
        let mut command = self.command("/bin/sh")?;
        command
            .args([
                "-c",
                "if [ ! -f \"$1\" ]; then echo 'not a regular file' >&2; exit 1; fi; exec head -c \"$2\" -- \"$1\"",
                "pc-read",
            ])
            .arg(&path)
            .arg(limit.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .with_context(|| format!("sandbox read {}", path.display()))?;
        let stdout = child
            .stdout
            .take()
            .context("sandbox read stdout unavailable")?;
        let stderr = child
            .stderr
            .take()
            .context("sandbox read stderr unavailable")?;

        let read_stdout = async {
            let mut buf = Vec::new();
            stdout.take(limit as u64).read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let read_stderr = async {
            let mut buf = Vec::new();
            stderr.take(16 * 1024).read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };

        let (bytes, stderr_bytes) = tokio::try_join!(read_stdout, read_stderr)
            .with_context(|| format!("sandbox read {}", path.display()))?;

        if bytes.len() > max_bytes {
            let _ = child.kill().await;
            let _ = child.wait().await;
            bail!(
                "sandbox read {}: file exceeds {} MiB limit",
                path.display(),
                max_bytes / (1024 * 1024)
            );
        }

        let status = child
            .wait()
            .await
            .with_context(|| format!("wait for sandbox read {}", path.display()))?;
        if !status.success() {
            bail!(
                "sandbox read {}: {}",
                path.display(),
                String::from_utf8_lossy(&stderr_bytes).trim()
            );
        }
        Ok(bytes)
    }

    pub async fn write_file(&self, raw: &str, content: &[u8]) -> anyhow::Result<()> {
        let path = self.visible_path(raw);
        let mut child = self.command("/bin/sh")?;
        child
            .args([
                "-c",
                "mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1\"",
                "pc-write",
            ])
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = child
            .spawn()
            .with_context(|| format!("sandbox write {}", path.display()))?;
        child
            .stdin
            .take()
            .context("sandbox write stdin unavailable")?
            .write_all(content)
            .await
            .with_context(|| format!("sandbox write {}", path.display()))?;
        let output = child
            .wait_with_output()
            .await
            .with_context(|| format!("wait for sandbox write {}", path.display()))?;
        if !output.status.success() {
            bail!(
                "sandbox write {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    async fn probe(&self) -> anyhow::Result<()> {
        let output = self
            .command("/bin/true")?
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .await
            .context("spawn embedded pc sandbox probe")?;
        if !output.status.success() {
            bail!(
                "pc safe sandbox unavailable (fail-closed): {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }
}

pub fn maybe_handle_entrypoint() -> Option<anyhow::Result<()>> {
    let mut args = std::env::args_os();
    let _ = args.next();
    let mode = args.next()?;
    if mode == OsStr::new(EXEC_ARG) {
        return Some(sandbox_exec(args.collect()));
    }
    None
}

fn sandbox_exec(mut args: Vec<OsString>) -> anyhow::Result<()> {
    if args.is_empty() {
        bail!("pc sandbox helper missing program");
    }
    let program = args.remove(0);
    let raw = std::env::var(SPEC_ENV).context("pc sandbox helper missing policy")?;
    let spec: SandboxSpec = serde_json::from_str(&raw).context("parse pc sandbox policy")?;

    #[cfg(target_os = "linux")]
    if !spec.network {
        isolate_network()?;
    }

    enable_no_new_privs()?;
    apply_policy(&spec)?;
    drop_capabilities()?;
    #[cfg(target_os = "linux")]
    apply_resource_limits()?;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new(program);
        command.args(args).env_remove(SPEC_ENV);
        let error = command.exec();
        Err(error).context("exec sandboxed pc command")
    }
    #[cfg(not(unix))]
    {
        let _ = (program, args);
        bail!("embedded pc sandbox is only supported on Unix")
    }
}

#[cfg(target_os = "linux")]
fn prepare_gid_mapping(context: &str) -> anyhow::Result<bool> {
    let path = Path::new("/proc/self/setgroups");
    if !path.exists() {
        return Ok(true);
    }
    let current = std::fs::read_to_string(path)
        .with_context(|| format!("read setgroups state for {context}"))?;
    match current.trim() {
        "deny" => Ok(true),
        "allow" => match std::fs::write(path, b"deny\n") {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
            Err(error) => Err(error).with_context(|| format!("disable setgroups for {context}")),
        },
        other => bail!("unexpected setgroups state for {context}: {other}"),
    }
}

#[cfg(target_os = "linux")]
fn root_in_noninitial_user_namespace() -> anyhow::Result<bool> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(false);
    }
    let uid_map = std::fs::read_to_string("/proc/self/uid_map")
        .context("read current user namespace uid_map")?;
    let mut fields = uid_map
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let inside = fields.next().and_then(|value| value.parse::<u64>().ok());
    let outside = fields.next().and_then(|value| value.parse::<u64>().ok());
    let length = fields.next().and_then(|value| value.parse::<u64>().ok());
    Ok(
        matches!((inside, outside, length), (Some(0), Some(host), Some(span)) if host != 0 || span != u32::MAX as u64),
    )
}

#[cfg(target_os = "linux")]
fn enter_rootless_user_namespace(context: &str) -> anyhow::Result<()> {
    use std::fs;

    if root_in_noninitial_user_namespace()? {
        return Ok(());
    }

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        bail!(
            "unshare {context} user namespace failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let map_gid = prepare_gid_mapping(context)?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))
        .with_context(|| format!("write {context} uid_map"))?;
    if map_gid {
        fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))
            .with_context(|| format!("write {context} gid_map"))?;
        if unsafe { libc::setresgid(0, 0, 0) } != 0 {
            bail!(
                "setresgid inside {context} failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    if unsafe { libc::setresuid(0, 0, 0) } != 0 {
        bail!(
            "setresuid inside {context} failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn isolate_network() -> anyhow::Result<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0 {
        return Ok(());
    }
    enter_rootless_user_namespace("network namespace")?;
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        bail!(
            "unshare network namespace failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn enable_no_new_privs() -> anyhow::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        bail!(
            "set pc sandbox no_new_privs failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn enable_no_new_privs() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_capabilities() -> anyhow::Result<()> {
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_mut_ptr()) } != 0 {
        bail!(
            "drop pc sandbox capabilities failed: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINVAL) {
            bail!("clear pc sandbox ambient capabilities failed: {error}");
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn drop_capabilities() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_policy(spec: &SandboxSpec) -> anyhow::Result<()> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, path_beneath_rules,
    };

    let abi = ABI::V3;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(
            &spec.read_only,
            AccessFs::from_read(abi),
        ))?
        .add_rules(path_beneath_rules(
            &spec.read_write,
            AccessFs::from_all(abi),
        ))?
        .set_compatibility(CompatLevel::HardRequirement)
        .restrict_self()
        .context("apply Landlock filesystem policy")?;

    match status.ruleset {
        RulesetStatus::FullyEnforced if status.no_new_privs => {}
        RulesetStatus::NotEnforced => apply_namespace_fs_policy(spec)
            .context("Landlock unavailable and rootless namespace fallback failed")?,
        _ => bail!(
            "Landlock policy was only partially enforced; refusing ambiguous sandbox: {status:?}"
        ),
    }

    install_seccomp_denylist()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_namespace_fs_policy(spec: &SandboxSpec) -> anyhow::Result<()> {
    use std::{ffi::CString, fs, os::unix::ffi::OsStrExt, ptr};

    enter_rootless_user_namespace("filesystem namespace")?;

    let root = spec
        .namespace_root_base
        .join(format!("{}", unsafe { libc::getpid() }));
    if root.exists() {
        fs::remove_dir_all(&root)
            .with_context(|| format!("clear namespace root {}", root.display()))?;
    }
    fs::create_dir_all(&root)
        .with_context(|| format!("create namespace root {}", root.display()))?;

    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        bail!(
            "unshare mount namespace failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let slash = CString::new("/")?;
    if unsafe {
        libc::mount(
            ptr::null(),
            slash.as_ptr(),
            ptr::null(),
            (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong,
            ptr::null(),
        )
    } != 0
    {
        bail!(
            "make mount namespace private failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let root_c = c_path(&root)?;
    let tmpfs = CString::new("tmpfs")?;
    let data = CString::new("mode=0755,size=64m")?;
    if unsafe {
        libc::mount(
            tmpfs.as_ptr(),
            root_c.as_ptr(),
            tmpfs.as_ptr(),
            (libc::MS_NOSUID | libc::MS_NODEV) as libc::c_ulong,
            data.as_ptr().cast(),
        )
    } != 0
    {
        bail!(
            "mount sandbox tmpfs root failed: {}",
            std::io::Error::last_os_error()
        );
    }

    for source in &spec.read_only {
        bind_into_root(&root, source, true)?;
    }
    for source in &spec.read_write {
        bind_into_root(&root, source, false)?;
    }
    mirror_root_symlinks(&root)?;

    let old_root = root.join(".oldroot");
    fs::create_dir_all(&old_root)?;
    std::env::set_current_dir(&root).context("chdir to namespace root")?;
    let dot = CString::new(".")?;
    let old = CString::new(".oldroot")?;
    if unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), old.as_ptr()) } != 0 {
        bail!("pivot_root failed: {}", std::io::Error::last_os_error());
    }
    std::env::set_current_dir("/").context("chdir after pivot_root")?;
    let old_abs = CString::new("/.oldroot")?;
    if unsafe { libc::umount2(old_abs.as_ptr(), libc::MNT_DETACH) } != 0 {
        bail!(
            "detach old root failed: {}",
            std::io::Error::last_os_error()
        );
    }
    fs::remove_dir("/.oldroot").context("remove detached old root mountpoint")?;
    std::env::set_current_dir(&spec.working_dir)
        .with_context(|| format!("enter sandbox workspace {}", spec.working_dir.display()))?;
    return Ok(());

    fn c_path(path: &Path) -> anyhow::Result<CString> {
        CString::new(path.as_os_str().as_bytes()).context("sandbox path contains NUL")
    }

    fn mirror_root_symlinks(root: &Path) -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;
        for name in ["bin", "sbin", "lib", "lib64"] {
            let host = Path::new("/").join(name);
            let metadata = match fs::symlink_metadata(&host) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("stat root alias {}", host.display()));
                }
            };
            if !metadata.file_type().is_symlink() {
                continue;
            }
            let target = fs::read_link(&host)
                .with_context(|| format!("read root alias {}", host.display()))?;
            let destination = root.join(name);
            if destination.exists() || fs::symlink_metadata(&destination).is_ok() {
                fs::remove_file(&destination)
                    .with_context(|| format!("replace root alias {}", destination.display()))?;
            }
            symlink(&target, &destination).with_context(|| {
                format!(
                    "mirror root alias {} -> {}",
                    destination.display(),
                    target.display()
                )
            })?;
        }
        Ok(())
    }

    fn bind_into_root(root: &Path, source: &Path, read_only: bool) -> anyhow::Result<()> {
        let metadata = fs::metadata(source)
            .with_context(|| format!("stat sandbox path {}", source.display()))?;
        let relative = source
            .strip_prefix("/")
            .with_context(|| format!("sandbox path must be absolute: {}", source.display()))?;
        let destination = root.join(relative);
        if metadata.is_dir() {
            fs::create_dir_all(&destination)?;
        } else {
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            if !destination.exists() {
                fs::File::create(&destination)?;
            }
        }
        let source_c = c_path(source)?;
        let destination_c = c_path(&destination)?;
        let bind_flags = if metadata.is_dir() {
            libc::MS_BIND | libc::MS_REC
        } else {
            libc::MS_BIND
        };
        if unsafe {
            libc::mount(
                source_c.as_ptr(),
                destination_c.as_ptr(),
                std::ptr::null(),
                bind_flags as libc::c_ulong,
                std::ptr::null(),
            )
        } != 0
        {
            bail!(
                "bind mount {} -> {} failed: {}",
                source.display(),
                destination.display(),
                std::io::Error::last_os_error()
            );
        }

        if read_only {
            let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(destination_c.as_ptr(), &mut vfs) } != 0 {
                bail!(
                    "statvfs read-only sandbox path {} failed: {}",
                    source.display(),
                    std::io::Error::last_os_error()
                );
            }
            const ST_RELATIME_FLAG: libc::c_ulong = 4096;
            let f_flag = vfs.f_flag as libc::c_ulong;
            let mut preserved: libc::c_ulong = 0;
            if (f_flag & libc::ST_NOSUID) != 0 {
                preserved |= libc::MS_NOSUID;
            }
            if (f_flag & libc::ST_NODEV) != 0 {
                preserved |= libc::MS_NODEV;
            }
            if (f_flag & libc::ST_NOEXEC) != 0 {
                preserved |= libc::MS_NOEXEC;
            }
            if (f_flag & libc::ST_NOATIME) != 0 {
                preserved |= libc::MS_NOATIME;
            }
            if (f_flag & libc::ST_NODIRATIME) != 0 {
                preserved |= libc::MS_NODIRATIME;
            }
            if (f_flag & ST_RELATIME_FLAG) != 0 {
                preserved |= libc::MS_RELATIME;
            }

            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    destination_c.as_ptr(),
                    std::ptr::null(),
                    (libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY) as libc::c_ulong
                        | preserved,
                    std::ptr::null(),
                )
            } != 0
            {
                bail!(
                    "remount read-only sandbox path {} failed: {}",
                    source.display(),
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn apply_resource_limits() -> anyhow::Result<()> {
    const MAX_FSIZE_BYTES: libc::rlim_t = 512 * 1024 * 1024;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } != 0 {
        bail!(
            "get RLIMIT_FSIZE failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let target = if limit.rlim_max == libc::RLIM_INFINITY {
        MAX_FSIZE_BYTES
    } else {
        limit.rlim_max.min(MAX_FSIZE_BYTES)
    };
    let cur = if limit.rlim_cur == libc::RLIM_INFINITY {
        target
    } else {
        limit.rlim_cur.min(target)
    };
    let updated = libc::rlimit {
        rlim_cur: cur,
        rlim_max: target,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &updated) } != 0 {
        bail!(
            "set RLIMIT_FSIZE failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_seccomp_denylist() -> anyhow::Result<()> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, apply_filter,
    };
    use std::convert::TryInto;

    let denied = [
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_tgkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_getfd,
        libc::SYS_pidfd_send_signal,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_kcmp,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
    ];
    let rules: BTreeSet<_> = denied.into_iter().collect();
    let mut rules = rules
        .into_iter()
        .map(|syscall| (syscall, vec![]))
        .collect::<std::collections::BTreeMap<i64, Vec<SeccompRule>>>();

    let namespace_clone_flags = [
        libc::CLONE_NEWNS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
    ];
    let mut clone_rules = Vec::with_capacity(namespace_clone_flags.len());
    for flag in namespace_clone_flags {
        clone_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(flag as u64),
            flag as u64,
        )?])?);
    }
    rules.insert(libc::SYS_clone, clone_rules);

    let arch: seccompiler::TargetArch = std::env::consts::ARCH.try_into().map_err(|_| {
        anyhow::anyhow!(
            "unsupported seccomp architecture {}",
            std::env::consts::ARCH
        )
    })?;
    let eperm_filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )?
    .try_into()?;
    apply_filter(&eperm_filter).context("install seccomp filter")?;

    // Deny clone3 with ENOSYS (not EPERM) so glibc falls back cleanly to clone(2).
    let clone3_rules = std::iter::once((libc::SYS_clone3, vec![])).collect();
    let clone3_filter: BpfProgram = SeccompFilter::new(
        clone3_rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )?
    .try_into()?;
    apply_filter(&clone3_filter).context("install seccomp clone3 filter")?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_policy(_spec: &SandboxSpec) -> anyhow::Result<()> {
    bail!("pc safe sandbox requires Linux; refusing to run unsandboxed")
}

fn validate_safe_workspace(
    workspace: &Path,
    pc_home: &Path,
    host_home: Option<&Path>,
    protect_secrets: bool,
) -> anyhow::Result<()> {
    if pc_home == workspace || pc_home.starts_with(workspace) {
        bail!(
            "safe mode workspace {} must not contain pc home directory {}",
            workspace.display(),
            pc_home.display()
        );
    }
    if !protect_secrets {
        return Ok(());
    }
    let Some(home) = host_home else {
        return Ok(());
    };
    if home == workspace || home.starts_with(workspace) {
        bail!(
            "safe mode workspace {} must not be or contain home directory {} when protect_secrets is enabled",
            workspace.display(),
            home.display()
        );
    }
    for relative in PROTECTED_HOME_RELATIVES {
        let raw_secret = home.join(relative);
        let candidates = [
            Some(raw_secret.clone()),
            std::fs::canonicalize(&raw_secret).ok(),
        ];
        for secret in candidates.into_iter().flatten() {
            if secret == workspace
                || secret.starts_with(workspace)
                || workspace.starts_with(&secret)
            {
                bail!(
                    "safe mode workspace {} overlaps protected secret path {} when protect_secrets is enabled",
                    workspace.display(),
                    secret.display()
                );
            }
        }
    }
    Ok(())
}

fn canonical_dir(path: &Path) -> anyhow::Result<PathBuf> {
    std::fs::canonicalize(path).with_context(|| format!("canonicalize {}", path.display()))
}

#[cfg(unix)]
async fn set_private_dir(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
    Ok(())
}

#[cfg(not(unix))]
async fn set_private_dir(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_layout_keeps_tasks_and_namespace_roots_outside_temp_dir() {
        let pc_home = Path::new("/tmp/pc-home");
        let layout = SandboxLayout::from_pc_home(pc_home);
        assert_eq!(layout.temp_dir, pc_home.join("tmp"));
        assert_eq!(layout.home_dir, layout.temp_dir.join("home"));
        assert_eq!(layout.tasks_dir, pc_home.join("tasks"));
        assert_eq!(layout.namespace_root_base, pc_home.join("sandbox-roots"));
        assert!(!layout.tasks_dir.starts_with(&layout.temp_dir));
        assert!(!layout.namespace_root_base.starts_with(&layout.temp_dir));
    }

    #[test]
    fn validate_safe_workspace_blocks_pc_home_home_and_secret_ancestors() {
        let home = Path::new("/home/tester");
        let pc_home = Path::new("/home/tester/.config/pc");
        let project = Path::new("/home/tester/project");

        assert!(validate_safe_workspace(project, pc_home, Some(home), true).is_ok());
        assert!(validate_safe_workspace(home, pc_home, Some(home), true).is_err());
        assert!(validate_safe_workspace(Path::new("/"), pc_home, Some(home), true).is_err());
        assert!(
            validate_safe_workspace(&home.join(".config"), pc_home, Some(home), true).is_err()
        );
        assert!(validate_safe_workspace(&home.join(".ssh"), pc_home, Some(home), true).is_err());
        assert!(validate_safe_workspace(pc_home, pc_home, Some(home), false).is_err());
        assert!(validate_safe_workspace(home, pc_home, Some(home), false).is_err());
        assert!(validate_safe_workspace(project, pc_home, Some(home), false).is_ok());
    }
}
