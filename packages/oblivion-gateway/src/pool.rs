//! Shared-gateway pool supervisor. One gateway VM carries up to four isolated
//! cells. Each cell owns a fresh network namespace, a fresh tmpfs, a delegated
//! cgroup, distinct service UIDs and its own Tor process. The host broker
//! resets a cell's virtio NIC pair through QMP before reusing it.

use crate::cell::{cgroup_path, open_netns, CellEnv};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const BASE: &str = "/run/oblivion-pool";
const CGROUP_BASE: &str = "/sys/fs/cgroup";
const CELL_MEMORY_BYTES: u64 = 160 * 1024 * 1024;
const CELL_TASKS_MAX: u32 = 64;

static CELL_CGROUPS: OnceLock<[PathBuf; 4]> = OnceLock::new();

struct CellRuntime {
    holder: Child,
    root: PathBuf,
    cgroup: PathBuf,
    mounted: bool,
}

fn runtimes() -> &'static Mutex<Vec<Option<CellRuntime>>> {
    static RUNTIMES: OnceLock<Mutex<Vec<Option<CellRuntime>>>> = OnceLock::new();
    RUNTIMES.get_or_init(|| Mutex::new((0..4).map(|_| None).collect()))
}

pub fn run(cells: u8) -> io::Result<()> {
    if !(1..=4).contains(&cells) {
        return Err(io::Error::other("invalid_pool_cells"));
    }
    fs::create_dir_all(format!("{BASE}/cells"))?;
    // Traverse-only for the cell service UIDs: each cell's own tmpfs root is
    // 0700 and owned by that cell's Tor identity, so no other cell can list or
    // enter it while Tor can reach its private configuration.
    fs::set_permissions(BASE, fs::Permissions::from_mode(0o711))?;
    fs::set_permissions(format!("{BASE}/cells"), fs::Permissions::from_mode(0o711))?;
    let groups = prepare_cgroups()?;
    let _ = CELL_CGROUPS.set(groups);
    quarantine_root()?;
    for cell in 0..cells {
        let index = cell;
        std::thread::spawn(move || {
            let port = format!("/dev/virtio-ports/oblivion.gateway.{index}");
            let env = CellEnv::placeholder(index);
            let _ = crate::supervisor::run_pool_cell(&port, env);
            // A cell supervisor never exits normally. Losing one cell must
            // fail the whole pool VM closed instead of leaving it half-served.
            std::process::exit(1);
        });
    }
    loop {
        std::thread::park();
    }
}

fn own_cgroup() -> io::Result<PathBuf> {
    let text = fs::read_to_string("/proc/self/cgroup")?;
    let relative = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| io::Error::other("cell_setup_failed"))?
        .trim();
    if relative.is_empty() || relative == "/" {
        return Err(io::Error::other("cell_setup_failed"));
    }
    let path = PathBuf::from(CGROUP_BASE).join(relative.trim_start_matches('/'));
    if !path.starts_with(CGROUP_BASE) {
        return Err(io::Error::other("cell_setup_failed"));
    }
    Ok(path)
}

fn cleanup_cgroups(paths: &[PathBuf]) -> io::Result<()> {
    for path in paths {
        if !path.exists() {
            continue;
        }
        let _ = fs::write(path.join("cgroup.kill"), "1\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let populated = fs::read_to_string(path.join("cgroup.events"))
                .ok()
                .and_then(|text| text.lines().find_map(|line| line.strip_prefix("populated ").map(str::to_owned)))
                .is_some_and(|value| value.trim() == "1");
            if !populated || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if populated_still(path) {
            return Err(io::Error::other("cell_cleanup_failed"));
        }
        if fs::remove_dir(path).is_err() && path.exists() {
            return Err(io::Error::other("cell_cleanup_failed"));
        }
    }
    Ok(())
}

fn populated_still(path: &Path) -> bool {
    fs::read_to_string(path.join("cgroup.events"))
        .ok()
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("populated ").map(str::to_owned)))
        .is_some_and(|value| value.trim() == "1")
}

fn enable_controllers(base: &Path) -> io::Result<()> {
    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")?;
    for wanted in ["memory", "pids", "cpu"] {
        if !controllers.split_whitespace().any(|item| item == wanted) {
            return Err(io::Error::other("cell_setup_failed"));
        }
    }
    let current = fs::read_to_string(base.join("cgroup.subtree_control")).unwrap_or_default();
    let mut add = String::new();
    for wanted in ["memory", "pids", "cpu"] {
        if !current.split_whitespace().any(|item| item == wanted) {
            add.push('+');
            add.push_str(wanted);
            add.push(' ');
        }
    }
    if !add.is_empty() {
        fs::write(base.join("cgroup.subtree_control"), format!("{}\n", add.trim()))?;
    }
    Ok(())
}

fn prepare_cgroups() -> io::Result<[PathBuf; 4]> {
    let root = PathBuf::from(CGROUP_BASE);
    if let Ok(own) = own_cgroup() {
        if own != root {
            // Move the single-threaded supervisor into a leaf cgroup so the
            // service cgroup itself is free to delegate domain controllers.
            let supervisor = own.join("supervisor");
            let moved = (|| -> io::Result<()> {
                if !supervisor.exists() {
                    fs::create_dir(&supervisor)?;
                }
                let pid = std::process::id().to_string();
                let already = fs::read_to_string(own.join("cgroup.procs"))
                    .unwrap_or_default()
                    .lines()
                    .any(|line| line.trim() == pid);
                if !already {
                    fs::write(supervisor.join("cgroup.procs"), format!("{pid}\n"))?;
                }
                enable_controllers(&own)?;
                Ok(())
            })();
            if moved.is_ok() {
                let paths = [
                    own.join("cell-0"),
                    own.join("cell-1"),
                    own.join("cell-2"),
                    own.join("cell-3"),
                ];
                cleanup_cgroups(&paths)?;
                return Ok(paths);
            }
        }
    }
    // Fallback: root cgroup children pool. The service runs with
    // ProtectControlGroups disabled and root can create these directly.
    enable_controllers(&root)?;
    let paths = [
        root.join("oblivion-pool-cell-0"),
        root.join("oblivion-pool-cell-1"),
        root.join("oblivion-pool-cell-2"),
        root.join("oblivion-pool-cell-3"),
    ];
    cleanup_cgroups(&paths)?;
    Ok(paths)
}

fn quarantine_root() -> io::Result<()> {
    let policy = "table inet oblivion_root {\n\
        chain input { type filter hook input priority -10; policy drop;\n\
            iifname \"lo\" accept\n\
            ct state established,related accept\n\
        }\n\
        chain forward { type filter hook forward priority -10; policy drop; }\n\
        chain output { type filter hook output priority -10; policy drop;\n\
            oifname \"lo\" accept\n\
        }\n\
    }\n";
    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    use std::io::Write;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(policy.as_bytes())?;
    }
    if !child.wait()?.success() {
        return Err(io::Error::other("network_policy_failed"));
    }
    Ok(())
}

pub fn empty_cell(index: u8) -> CellEnv {
    CellEnv::placeholder(index)
}

fn run_command(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("cell_setup_failed"));
    }
    Ok(())
}

fn in_netns(env: &CellEnv, program: &str, args: &[&str]) -> io::Result<()> {
    let netns = open_netns(env)?;
    let mut command = Command::new(program);
    command.args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if let Some(fd) = netns.as_ref() {
                if libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other("cell_setup_failed"));
    }
    Ok(())
}

fn read_addresses() -> io::Result<Vec<(String, String)>> {
    let mut result = Vec::new();
    for entry in fs::read_dir("/sys/class/net")?.flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        if let Ok(address) = fs::read_to_string(entry.path().join("address")) {
            result.push((name, address.trim().to_ascii_lowercase()));
        }
    }
    Ok(result)
}

fn find_mac(mac: &str, deadline: Instant) -> io::Result<String> {
    loop {
        let found: Vec<_> = read_addresses()?
            .into_iter()
            .filter(|(name, address)| name != "lo" && address == mac)
            .collect();
        match found.as_slice() {
            [(name, _)] => return Ok(name.clone()),
            [] if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            [] => return Err(io::Error::other("pool_network_missing")),
            _ => return Err(io::Error::other("pool_network_ambiguous")),
        }
    }
}

fn create_cgroup(path: &Path) -> io::Result<()> {
    if path.exists() {
        let _ = fs::remove_dir(path);
    }
    fs::create_dir(path)?;
    fs::write(path.join("memory.max"), format!("{CELL_MEMORY_BYTES}\n"))?;
    fs::write(path.join("memory.high"), format!("{}\n", CELL_MEMORY_BYTES * 3 / 4))?;
    fs::write(path.join("pids.max"), format!("{CELL_TASKS_MAX}\n"))?;
    let _ = fs::write(path.join("cpu.weight"), "100\n");
    Ok(())
}

fn mount_tmpfs(root: &Path) -> io::Result<()> {
    let source = CString::new("tmpfs").unwrap();
    let target = CString::new(root.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("cell_setup_failed"))?;
    let options = CString::new("size=96M,mode=0700").unwrap();
    let result = unsafe {
        libc::mount(source.as_ptr(), target.as_ptr(), source.as_ptr(), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, options.as_ptr().cast())
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_torrc(env: &CellEnv) -> io::Result<()> {
    let config = env.tor_config.as_ref().ok_or_else(|| io::Error::other("cell_setup_failed"))?;
    let data = env.tor_data.as_ref().ok_or_else(|| io::Error::other("cell_setup_failed"))?;
    let control = env.tor_control.as_ref().ok_or_else(|| io::Error::other("cell_setup_failed"))?;
    let cookie = env.tor_cookie.as_ref().ok_or_else(|| io::Error::other("cell_setup_failed"))?;
    let mut torrc = include_str!("../guest/torrc")
        .replace("DataDirectory /var/lib/tor", &format!("DataDirectory {}", data.display()))
        .replace("ControlSocket /run/tor/control", &format!("ControlSocket {}", control.display()))
        .replace("CookieAuthFile /run/tor/control.authcookie", &format!("CookieAuthFile {}", cookie.display()));
    // No systemd service or fixed directory remains in a pooled cell.
    torrc.push('\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(config)?;
    use std::io::Write;
    file.write_all(torrc.as_bytes())?;
    file.sync_all()?;
    if unsafe { libc::fchown(file.as_raw_fd(), env.uids.tor, env.uids.tor) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn spawn_holder(cgroup: &Path) -> io::Result<Child> {
    let cgroup_c = CString::new(cgroup.join("cgroup.procs").as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("cell_setup_failed"))?;
    let parent = std::process::id() as libc::pid_t;
    let mut command = Command::new("/bin/sleep");
    command
        .arg("3600")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            crate::cell::enter_namespace_and_cgroup(None, Some(&cgroup_c))?;
            if libc::unshare(libc::CLONE_NEWNET) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut empty = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            if libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != parent
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

pub fn initialize_cell(index: u8, generation: u32, inside_mac: &str, outside_mac: &str) -> io::Result<CellEnv> {
    if index >= 4 {
        return Err(io::Error::other("invalid_pool_cells"));
    }
    {
        let guard = runtimes().lock().map_err(|_| io::Error::other("cell_setup_failed"))?;
        if guard.get(index as usize).and_then(Option::as_ref).is_some() {
            return Err(io::Error::other("cell_already_initialized"));
        }
    }
    let inside_mac = inside_mac.to_ascii_lowercase();
    let outside_mac = outside_mac.to_ascii_lowercase();
    let deadline = Instant::now() + Duration::from_secs(10);
    let inside = find_mac(&inside_mac, deadline)?;
    let outside = find_mac(&outside_mac, deadline)?;
    if inside == outside {
        return Err(io::Error::other("pool_network_ambiguous"));
    }
    let root = PathBuf::from(format!("{BASE}/cells/{index}"));
    let cgroup = CELL_CGROUPS
        .get()
        .and_then(|paths| paths.get(index as usize).cloned())
        .ok_or_else(|| io::Error::other("cell_setup_failed"))?;
    // Remove a leftover directory from an interrupted generation.
    if root.exists() {
        let _ = fs::remove_dir_all(&root);
    }
    fs::create_dir_all(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    create_cgroup(&cgroup)?;
    mount_tmpfs(&root)?;
    let tor_uid = crate::cell::Uids::cell(index).tor;
    let c_root = CString::new(root.as_os_str().as_encoded_bytes()).map_err(|_| io::Error::other("cell_setup_failed"))?;
    if unsafe { libc::chown(c_root.as_ptr(), tor_uid, tor_uid) } != 0 {
        let _ = fs::remove_dir(&cgroup);
        return Err(io::Error::last_os_error());
    }
    let holder = match spawn_holder_for(&cgroup) {
        Ok(holder) => holder,
        Err(error) => {
            let _ = unsafe { libc::umount2(c_root.as_ptr(), libc::MNT_DETACH) };
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir(&cgroup);
            return Err(error);
        }
    };
    let mut runtime = CellRuntime { holder, root: root.clone(), cgroup: cgroup.clone(), mounted: true };
    let netns = PathBuf::from(format!("/proc/{}/ns/net", runtime.holder.id()));
    let result = (|| -> io::Result<CellEnv> {
        let tor = root.join("tor");
        fs::create_dir(&tor)?;
        fs::set_permissions(&tor, fs::Permissions::from_mode(0o700))?;
        let c_tor = CString::new(tor.as_os_str().as_encoded_bytes()).map_err(|_| io::Error::other("cell_setup_failed"))?;
        if unsafe { libc::chown(c_tor.as_ptr(), crate::cell::Uids::cell(index).tor, crate::cell::Uids::cell(index).tor) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let data = tor.join("data");
        fs::create_dir(&data)?;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700))?;
        let c_data = CString::new(data.as_os_str().as_encoded_bytes()).map_err(|_| io::Error::other("cell_setup_failed"))?;
        if unsafe { libc::chown(c_data.as_ptr(), crate::cell::Uids::cell(index).tor, crate::cell::Uids::cell(index).tor) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let env = CellEnv::cell(index, netns.clone(), cgroup.clone(), root.clone());
        write_torrc(&env)?;
        // Move the freshly hotplugged pair out of the root namespace.
        run_command("/usr/sbin/ip", &["link", "set", "dev", &inside, "down"])?;
        run_command("/usr/sbin/ip", &["link", "set", "dev", &outside, "down"])?;
        run_command("/usr/sbin/ip", &["link", "set", "dev", &inside, "netns", &runtime.holder.id().to_string()])?;
        run_command("/usr/sbin/ip", &["link", "set", "dev", &outside, "netns", &runtime.holder.id().to_string()])?;
        in_netns(&env, "/usr/sbin/ip", &["link", "set", "dev", &inside, "name", "inside0"])?;
        in_netns(&env, "/usr/sbin/ip", &["link", "set", "dev", &outside, "name", "outside0"])?;
        crate::network::offline(&env)?;
        crate::network::write_sysctls(&env)?;
        in_netns(&env, "/usr/sbin/ip", &["address", "replace", "10.88.0.1/30", "dev", "inside0"])?;
        in_netns(&env, "/usr/sbin/ip", &["address", "replace", "10.0.2.15/24", "dev", "outside0"])?;
        in_netns(&env, "/usr/sbin/ip", &["link", "set", "lo", "up"])?;
        in_netns(&env, "/usr/sbin/ip", &["link", "set", "inside0", "up"])?;
        in_netns(&env, "/usr/sbin/ip", &["link", "set", "outside0", "up"])?;
        in_netns(&env, "/usr/sbin/ip", &["route", "replace", "default", "via", "10.0.2.2", "dev", "outside0"])?;
        let _ = generation;
        Ok(env)
    })();
    match result {
        Ok(env) => {
            let mut guard = runtimes().lock().map_err(|_| io::Error::other("cell_setup_failed"))?;
            guard[index as usize] = Some(runtime);
            Ok(env)
        }
        Err(error) => {
            let _ = cleanup_runtime(&mut runtime);
            Err(error)
        }
    }
}

fn spawn_holder_for(cgroup: &Path) -> io::Result<Child> {
    spawn_holder(cgroup)
}

fn cleanup_runtime(runtime: &mut CellRuntime) -> io::Result<()> {
    // Kill every process in the cell cgroup before destroying its namespace.
    if let Ok(procs) = fs::read_to_string(runtime.cgroup.join("cgroup.procs")) {
        for line in procs.lines() {
            if let Ok(pid) = line.trim().parse::<libc::pid_t>() {
                if pid > 1 {
                    unsafe { libc::kill(pid, libc::SIGKILL); }
                }
            }
        }
    }
    let _ = fs::write(runtime.cgroup.join("cgroup.kill"), "1\n");
    let deadline = Instant::now() + Duration::from_secs(5);
    while populated_still(&runtime.cgroup) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if populated_still(&runtime.cgroup) {
        return Err(io::Error::other("cell_cleanup_failed"));
    }
    let _ = runtime.holder.kill();
    let _ = runtime.holder.wait();
    // The namespace dies with the holder. The broker deletes the link pair
    // through QMP after this acknowledgement.
    if runtime.mounted {
        let target = CString::new(runtime.root.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::other("cell_cleanup_failed"))?;
        let result = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        if result != 0 && runtime.root.exists() {
            return Err(io::Error::other("cell_cleanup_failed"));
        }
        runtime.mounted = false;
    }
    if fs::remove_dir_all(&runtime.root).is_err() && runtime.root.exists() {
        return Err(io::Error::other("cell_cleanup_failed"));
    }
    if fs::remove_dir(&runtime.cgroup).is_err() && runtime.cgroup.exists() {
        return Err(io::Error::other("cell_cleanup_failed"));
    }
    Ok(())
}

pub fn destroy_cell(env: &CellEnv) -> io::Result<()> {
    let index = env.cell.ok_or_else(|| io::Error::other("invalid_pool_operation"))? as usize;
    let runtime = {
        let mut guard = runtimes().lock().map_err(|_| io::Error::other("cell_cleanup_failed"))?;
        guard.get_mut(index).and_then(Option::take)
    };
    if let Some(mut runtime) = runtime {
        cleanup_runtime(&mut runtime)?;
    }
    Ok(())
}
