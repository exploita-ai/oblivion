//! Native process intents are bound to one runtime generation. Backend signals
//! are authorized only by the supervisor's unreaped Child, never these records.
use super::{
    Cleanup, PrivateLock, Removal, Settings, identity, private_directory, private_lock, random_id, sidecar,
    try_lock, write_record,
};
use crate::control::Result;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MANAGER: &str = "OBLIVION_MANAGER_OWNER";
static INTENT: OnceLock<Intent> = OnceLock::new();
static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn terminated(_: libc::c_int) {
    TERMINATED.store(true, Ordering::Relaxed);
}

/// A status request that found the runtime still stopping after its wait.
const STILL_STOPPING: &str = "Oblivion is stopping. Run oblivion status again in a moment.";
/// Maintenance of a running runtime, the same words Windows gives.
const RUNNING: &str = "Oblivion is running. Run oblivion lock, then oblivion runtime stop, and try again.";

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Command,
    Observation,
    /// A status request on a desktop. It only looks: it never starts the
    /// runtime, and finds a stopped runtime stopped.
    Look,
    Manager,
    Resident,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Phase {
    Starting,
    Ready,
    Quiescing,
    Recovery,
    StopRequested,
    Stopping,
}

impl Phase {
    fn admitting(self) -> Result<()> {
        match self {
            Self::Starting | Self::Ready => Ok(()),
            Self::Quiescing | Self::StopRequested => Err("Oblivion is closing. Wait a few seconds, then run the command again. If it keeps saying this, run oblivion runtime stop, then oblivion runtime recover.".into()),
            Self::Recovery => Err("Oblivion could not confirm that its last stop finished. Run oblivion runtime stop, then oblivion runtime recover, then run the command again.".into()),
            Self::Stopping => Err("Oblivion is still stopping. Wait a few seconds, then run the command again. If it keeps saying this, run oblivion runtime recover.".into()),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    version: u8,
    id: String,
    runtime_id: String,
    supervisor: Option<identity::Identity>,
    phase: Phase,
    resident: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    version: u8,
    generation: String,
    process: identity::Identity,
    depends_on: Vec<identity::Identity>,
    manager: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    version: u8,
    runtime_id: String,
    creator: identity::Identity,
    process: Option<identity::Identity>,
}

impl Owner {
    fn alive(&self) -> Result<bool> {
        if !self.process.alive()? {
            return Ok(false);
        }
        if self.depends_on.len() > 2 {
            return Err("invalid_runtime_owner_dependencies".into());
        }
        for parent in &self.depends_on {
            if !parent.alive()? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct Intent {
    registry: PathBuf,
    generation: String,
    path: PathBuf,
    inode: u64,
    resident: bool,
}

struct Registry {
    root: PathBuf,
    socket: PathBuf,
    runtime_id: String,
}

impl Registry {
    fn new(settings: &Settings) -> Result<Self> {
        let root = sidecar(&settings.control_socket, ".lifecycle");
        private_directory(&root)?;
        Ok(Self {
            root,
            socket: settings.control_socket.clone(),
            runtime_id: settings.runtime_id.clone(),
        })
    }

    fn lock(&self) -> Result<PrivateLock> {
        let file = private_lock(&self.root.join("lock"))?;
        if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(file)
    }

    fn generation(&self) -> Result<Option<Generation>> {
        let path = self.root.join("generation.json");
        let value: Generation = match read(&path) {
            Ok(value) => value,
            Err(error)
                if !path.exists()
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if value.version != 1 || !super::hex(&value.id, 32) || value.runtime_id != self.runtime_id {
            return Err("invalid_runtime_generation".into());
        }
        Ok(Some(value))
    }

    fn save(&self, value: &Generation) -> Result<()> {
        write_record(&self.root, "generation.json", value)
    }

    fn owners(&self, generation: &str) -> Result<Vec<(String, Owner)>> {
        let directory = self.root.join(generation);
        private_directory(&directory)?;
        let mut owners = Vec::new();
        let mut count = 0;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid_runtime_owner")?;
            if name.starts_with("runtime-") && name.ends_with(".pending") {
                fs::remove_file(entry.path())?;
                continue;
            }
            count += 1;
            if count > 512 || !super::hex(&name, 32) {
                return Err("invalid_runtime_owner".into());
            }
            let owner: Owner = read(&entry.path())?;
            if owner.version != 1 || owner.generation != generation {
                return Err("invalid_runtime_owner".into());
            }
            if owner.alive()? {
                owners.push((name, owner));
            } else {
                fs::remove_file(entry.path())?;
                if owner.manager {
                    let path = self.root.join("managers").join(&name);
                    match fs::remove_file(path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        Ok(owners)
    }

    /// A closing backend normally exits within seconds. Wait for that exit, so
    /// a command typed right after the previous one starts instead of failing.
    /// Waiting never lifts a fence: active() still decides what is admitted.
    /// The current generation's supervisor runs, or a new generation waits
    /// for its first supervisor while another process that is not a manager
    /// waits for it. The caller holds the lock.
    fn running(&self) -> Result<bool> {
        let Some(generation) = self.generation()? else {
            return Ok(false);
        };
        if let Some(supervisor) = &generation.supervisor {
            return supervisor.alive();
        }
        let current = identity::current()?;
        Ok(generation.phase == Phase::Starting
            && self
                .owners(&generation.id)?
                .iter()
                .any(|(_, owner)| !owner.manager && owner.process != current))
    }

    fn settled(&self, budget: Duration) -> Result<PrivateLock> {
        let deadline = Instant::now() + budget;
        loop {
            let lock = self.lock()?;
            let closing = match self.generation()? {
                Some(current) if current.phase.admitting().is_err() => current
                    .supervisor
                    .as_ref()
                    .map(identity::Identity::alive)
                    .transpose()?
                    .unwrap_or(false),
                _ => false,
            };
            if !closing || Instant::now() >= deadline {
                return Ok(lock);
            }
            drop(lock);
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// A look at a runtime that may be stopping, as right after Lock and
    /// exit or a backing repair: wait up to `budget` for the stop to finish.
    /// None when no runtime runs. A stop that is still running is said as
    /// such, not as something to recover.
    fn look(&self, budget: Duration) -> Result<Option<PrivateLock>> {
        let lock = self.settled(budget)?;
        if !self.running()? {
            return Ok(None);
        }
        if self.generation()?.is_some_and(|current| {
            matches!(
                current.phase,
                Phase::Quiescing | Phase::StopRequested | Phase::Stopping
            )
        }) {
            return Err(STILL_STOPPING.into());
        }
        Ok(Some(lock))
    }

    /// Whether the runtime ended inside a stop fence without the end its
    /// supervisor records, as after kill -9: only oblivion runtime recover
    /// lifts that fence, since no supervisor is left to (L-501). The caller
    /// holds the lock.
    fn fenced_without_supervisor(&self) -> Result<bool> {
        let Some(current) = self.generation()? else {
            return Ok(false);
        };
        Ok(matches!(
            current.phase,
            Phase::Quiescing | Phase::Recovery | Phase::StopRequested
        ) && !current
            .supervisor
            .as_ref()
            .map(identity::Identity::alive)
            .transpose()?
            .unwrap_or(false))
    }

    fn active(&self) -> Result<Generation> {
        let previous = self.generation()?;
        if let Some(current) = &previous {
            if current
                .supervisor
                .as_ref()
                .map(identity::Identity::alive)
                .transpose()?
                .unwrap_or(false)
            {
                current.phase.admitting()?;
                return Ok(current.clone());
            }
            if matches!(
                current.phase,
                Phase::Quiescing | Phase::Recovery | Phase::StopRequested
            ) {
                current.phase.admitting()?;
            }
            if current.supervisor.is_none() && current.phase == Phase::Starting {
                return Ok(current.clone());
            }
        }
        let helper = private_lock(&sidecar(&self.socket, ".lock"))?;
        if !try_lock(&helper)? {
            return Err("runtime_owner_recovery_required".into());
        }
        let value = Generation {
            version: 1,
            id: random_id()?,
            runtime_id: self.runtime_id.clone(),
            supervisor: None,
            phase: Phase::Starting,
            resident: false,
        };
        private_directory(&self.root.join(&value.id))?;
        if let Some(previous) = previous {
            for (name, mut owner) in self.owners(&previous.id)? {
                if !owner.manager {
                    continue;
                }
                owner.generation.clone_from(&value.id);
                write_record(&self.root.join(&value.id), &name, &owner)?;
            }
        }
        self.save(&value)?;
        // Leftovers never block a start; the next generation retries them.
        let _ = self.sweep(&value.id);
        Ok(value)
    }

    /// Each start makes a generation folder in /tmp. An earlier one is removed
    /// once no process it recorded is still running.
    fn sweep(&self, current: &str) -> Result<()> {
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name != current
                && super::hex(&name, 32)
                && entry.file_type()?.is_dir()
                && self.owners(&name)?.is_empty()
            {
                fs::remove_dir(entry.path())?;
            }
        }
        Ok(())
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::getuid() }
        || info.mode() & 0o077 != 0
        || info.nlink() != 1
        || info.len() > 65536
    {
        return Err("unsafe_runtime_owner_record".into());
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("invalid_runtime_owner_record".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn manager(
    registry: &Registry,
) -> Result<Option<(String, identity::Identity, identity::Identity)>> {
    let Some(value) = std::env::var_os(MANAGER) else {
        return Ok(None);
    };
    let token = value.to_str().ok_or("invalid_manager_owner")?;
    if !super::hex(token, 32) {
        return Err("invalid_manager_owner".into());
    }
    let parent = identity::parent()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let ticket: Ticket = {
            let _lock = registry.lock()?;
            read(&registry.root.join("managers").join(token))?
        };
        if ticket.version != 1 || ticket.runtime_id != registry.runtime_id {
            return Err("invalid_manager_owner".into());
        }
        if let Some(process) = ticket.process {
            if process != parent || identity::parent()? != parent {
                return Err("manager_owner_changed".into());
            }
            if !ticket.creator.alive()? {
                return Err("manager_handoff_abandoned".into());
            }
            return Ok(Some((token.into(), parent, ticket.creator)));
        }
        if !ticket.creator.alive()? {
            return Err("manager_handoff_abandoned".into());
        }
        if Instant::now() >= deadline {
            return Err("manager_handoff_not_ready".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Whether the runtime is stopped, found without starting it or recording
/// anything: None while it runs. A runtime that stops right after still lets
/// a command start it. Some(true) when no start can succeed before oblivion
/// runtime recover: the runtime ended inside a stop fence, or `left` finds
/// what its backend left behind (L-501).
pub(super) fn found_stopped(
    settings: &Settings,
    left: impl FnOnce() -> bool,
) -> Result<Option<bool>> {
    let registry = Registry::new(settings)?;
    if registry.look(Duration::from_secs(10))?.is_some() {
        return Ok(None);
    }
    // Looked at again under the lock that every start takes, so that what is
    // left is never a start that has just begun.
    let _lock = registry.lock()?;
    if registry.running()? {
        return Ok(None);
    }
    Ok(Some(registry.fenced_without_supervisor()? || left()))
}

/// Runs `change` on a stopped runtime under the lock every start takes, so
/// that no start begins before it returns. A runtime that runs, or that needs
/// oblivion runtime recover first, is left as it is.
pub(super) fn change_stopped<T>(
    settings: &Settings,
    left: impl FnOnce() -> bool,
    change: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let helper = private_lock(&sidecar(&settings.control_socket, ".lock"))?;
    if registry.running()? || !try_lock(&helper)? {
        return Err(RUNNING.into());
    }
    if registry.fenced_without_supervisor()? || left() {
        return Err(oblivion_cli::controller::RECOVER_RUNTIME.into());
    }
    change()
}

/// Returns false, and records nothing, when a look finds the runtime stopped.
pub(super) fn register(settings: &Settings, kind: Kind) -> Result<bool> {
    if INTENT.get().is_some() {
        return Ok(true);
    }
    let registry = Registry::new(settings)?;
    let parent = manager(&registry)?;
    let observing = matches!(kind, Kind::Observation | Kind::Look);
    // Status polling reports a closing runtime; real work waits for it, and
    // a status typed by a person waits a little for a stop to finish.
    let _lock = match kind {
        Kind::Look => match registry.look(Duration::from_secs(10))? {
            Some(lock) => lock,
            None => return Ok(false),
        },
        Kind::Observation => registry.settled(Duration::ZERO)?,
        Kind::Command | Kind::Manager | Kind::Resident => {
            registry.settled(Duration::from_secs(15))?
        }
    };
    // Its own texts would ask to stop a runtime that no longer runs.
    if registry.fenced_without_supervisor()? {
        return Err(super::stopped_unexpectedly(settings).into());
    }
    let generation = registry.active()?;
    let process = identity::current()?;
    let directory = registry.root.join(&generation.id);
    if let Some((token, parent, creator)) = &parent {
        let owner = Owner {
            version: 1,
            generation: generation.id.clone(),
            process: parent.clone(),
            depends_on: if parent == creator {
                Vec::new()
            } else {
                vec![creator.clone()]
            },
            manager: true,
        };
        write_record(&directory, token, &owner)?;
    }
    let is_manager = matches!(kind, Kind::Manager);
    let owner = Owner {
        version: 1,
        generation: generation.id.clone(),
        process: process.clone(),
        depends_on: if observing {
            parent
                .map(|(_, process, creator)| {
                    if process == creator {
                        vec![process]
                    } else {
                        vec![process, creator]
                    }
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        manager: is_manager,
    };
    let name = random_id()?;
    write_record(&directory, &name, &owner)?;
    if is_manager {
        let managers = registry.root.join("managers");
        private_directory(&managers)?;
        write_record(
            &managers,
            &name,
            &Ticket {
                version: 1,
                runtime_id: settings.runtime_id.clone(),
                creator: process.clone(),
                process: Some(process),
            },
        )?;
        unsafe {
            std::env::set_var(MANAGER, &name);
        }
    }
    let path = directory.join(name);
    let intent = Intent {
        registry: registry.root,
        generation: generation.id,
        inode: fs::symlink_metadata(&path)?.ino(),
        path,
        resident: matches!(kind, Kind::Resident),
    };
    INTENT
        .set(intent)
        .map_err(|_| "runtime_owner_already_registered")?;
    Ok(true)
}

/// An overlay's creator reserves this before spawn, then binds the exact Child
/// birth. Queries cannot turn a pending or inherited unrelated ticket into work.
pub(super) struct Handoff {
    registry: Registry,
    token: String,
    process: Option<identity::Identity>,
}

impl Handoff {
    pub(super) fn new(settings: &Settings, command: &mut Command) -> Result<Self> {
        let registry = Registry::new(settings)?;
        let _lock = registry.lock()?;
        let directory = registry.root.join("managers");
        private_directory(&directory)?;
        let token = random_id()?;
        write_record(
            &directory,
            &token,
            &Ticket {
                version: 1,
                runtime_id: settings.runtime_id.clone(),
                creator: identity::current()?,
                process: None,
            },
        )?;
        command.env(MANAGER, &token);
        Ok(Self {
            registry,
            token,
            process: None,
        })
    }

    pub(super) fn bind(&mut self, child: &Child) -> Result<()> {
        let process = identity::observe(child.id())?.ok_or("manager_handoff_child_exited")?;
        let _lock = self.registry.lock()?;
        let path = self.registry.root.join("managers").join(&self.token);
        let mut ticket: Ticket = read(&path)?;
        if ticket.version != 1
            || ticket.runtime_id != self.registry.runtime_id
            || ticket.creator != identity::current()?
            || ticket.process.is_some()
        {
            return Err("manager_handoff_changed".into());
        }
        self.process = Some(process.clone());
        let generation = self
            .registry
            .generation()?
            .ok_or("runtime_generation_missing")?;
        generation.phase.admitting()?;
        ticket.process = Some(process.clone());
        write_record(&self.registry.root.join("managers"), &self.token, &ticket)?;
        write_record(
            &self.registry.root.join(&generation.id),
            &self.token,
            &Owner {
                version: 1,
                generation: generation.id.clone(),
                process: process.clone(),
                depends_on: vec![ticket.creator.clone()],
                manager: true,
            },
        )?;
        Ok(())
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            if !matches!(process.alive(), Ok(false)) {
                return;
            }
        }
        let Ok(_lock) = self.registry.lock() else {
            return;
        };
        let path = self.registry.root.join("managers").join(&self.token);
        let Ok(ticket) = read::<Ticket>(&path) else {
            return;
        };
        if identity::current().ok().as_ref() != Some(&ticket.creator)
            || ticket.process.is_some() && ticket.process != self.process
        {
            return;
        }
        let _ = fs::remove_file(path);
        if let Ok(Some(generation)) = self.registry.generation() {
            let _ = fs::remove_file(self.registry.root.join(generation.id).join(&self.token));
        }
    }
}

/// The manager runs its own commands and locks on quit; its openings end with it.
pub(super) fn from_manager() -> bool {
    std::env::var_os(MANAGER).is_some()
}

pub(super) fn release() -> Result<()> {
    let Some(intent) = INTENT.get() else {
        return Ok(());
    };
    let lock = private_lock(&intent.registry.join("lock"))?;
    if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    match fs::symlink_metadata(&intent.path) {
        Ok(info) => {
            if info.ino() != intent.inode || !info.is_file() {
                return Err("runtime_owner_changed".into());
            }
            let owner: Owner = read(&intent.path)?;
            fs::remove_file(&intent.path)?;
            if owner.manager {
                let token = intent.path.file_name().ok_or("invalid_manager_owner")?;
                match fs::remove_file(intent.registry.join("managers").join(token)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn own_intent(generation: &Generation) -> Result<bool> {
    let intent = INTENT.get().ok_or("runtime_owner_missing")?;
    if intent.generation != generation.id {
        return Ok(false);
    }
    let owner: Owner = read(&intent.path)?;
    owner.alive()
}

/// Whether the runtime runs, or another command is starting it.
pub(super) fn running(settings: &Settings) -> Result<bool> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    registry.running()
}

pub(super) fn owner_alive(settings: &Settings) -> Result<bool> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let generation = registry.generation()?.ok_or("runtime_generation_missing")?;
    generation.phase.admitting()?;
    own_intent(&generation)
}

/// No guest mutation is admitted until this generation is known to be ready.
/// The same lock protects a last-owner shutdown from a concurrent new client.
pub(super) fn admit(settings: &Settings) -> Result<()> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
    generation.phase.admitting()?;
    if !own_intent(&generation)? {
        return Err("runtime_owner_lost".into());
    }
    if !generation
        .supervisor
        .as_ref()
        .map(identity::Identity::alive)
        .transpose()?
        .unwrap_or(false)
    {
        return Err("runtime_supervisor_unavailable".into());
    }
    generation.phase = Phase::Ready;
    // A failed explicit start must not leave a resident intent behind.
    if INTENT.get().is_some_and(|intent| intent.resident) {
        generation.resident = true;
    }
    registry.save(&generation)?;
    Ok(())
}

/// The election owner starts a supervisor, not an unowned backend process.
pub(super) fn launch(
    settings: &Settings,
    prepare: impl FnOnce() -> Result<()>,
) -> Result<Option<Child>> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
    generation.phase.admitting()?;
    if !own_intent(&generation)? {
        return Err("runtime_owner_lost".into());
    }
    if generation
        .supervisor
        .as_ref()
        .map(identity::Identity::alive)
        .transpose()?
        .unwrap_or(false)
    {
        return Ok(None);
    }
    let helper = private_lock(&sidecar(&settings.control_socket, ".lock"))?;
    if !try_lock(&helper)? {
        return Err("runtime_owner_recovery_required".into());
    }
    prepare()?;
    let mut command = Command::new(crate::desktop_bundle::launcher_path()?);
    command
        .args(["runtime", "supervise", &generation.id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    generation.supervisor =
        Some(identity::observe(child.id())?.ok_or("runtime_supervisor_start_failed")?);
    registry.save(&generation)?;
    Ok(Some(child))
}

struct Backend {
    child: Child,
    lifetime: Option<UnixStream>,
}

impl Backend {
    fn start(mut command: Command) -> Result<Self> {
        let (owner, inherited) = UnixStream::pair()?;
        let descriptor = inherited.as_raw_fd();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Both pair endpoints are CLOEXEC. Only the helper's reader survives
        // this one exec; it marks fd3 CLOEXEC before creating any VM child.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(descriptor, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(inherited);
        Ok(Self {
            child,
            lifetime: Some(owner),
        })
    }

    fn stop(&mut self) -> Result<()> {
        self.lifetime.take();
        let deadline = Instant::now() + Duration::from_secs(50);
        loop {
            if self.child.try_wait()?.is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                // This is the supervisor's own unreaped Child. PID files and
                // observed owner PIDs never authorize this emergency signal.
                self.child.kill()?;
                self.child.wait()?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn supervise_backend(
    registry: &Registry,
    identity: &identity::Identity,
    generation_id: &str,
    command: Command,
    terminated: &AtomicBool,
) -> Result<()> {
    let mut backend = {
        let _lock = registry.lock()?;
        let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
        if generation.id != generation_id || generation.supervisor.as_ref() != Some(identity) {
            return Err("runtime_supervisor_changed".into());
        }
        if generation.phase.admitting().is_err()
            || !generation.resident && registry.owners(&generation.id)?.is_empty()
        {
            generation.phase = Phase::Stopping;
            generation.supervisor = None;
            registry.save(&generation)?;
            return Ok(());
        }
        Backend::start(command)?
    };
    let mut idle = false;
    let mut leaving = false;
    loop {
        let mut pause = Duration::from_millis(250);
        if backend.child.try_wait()?.is_some() {
            break;
        }
        if !leaving && terminated.load(Ordering::Relaxed) {
            leaving = true;
            // The computer is shutting down. Dropping the lifetime here would
            // cut the power of every open Safe. The helper turns this signal
            // into a guest shutdown, which saves and locks them, and it ends
            // by itself within its own time limit.
            unsafe { libc::kill(backend.child.id() as libc::pid_t, libc::SIGTERM) };
            let _lock = registry.lock()?;
            if let Some(mut generation) = registry.generation()? {
                if generation.id == generation_id && generation.phase != Phase::Stopping {
                    generation.phase = Phase::StopRequested;
                    registry.save(&generation)?;
                }
            }
        }
        let decision = (|| -> Result<Decision> {
            let _lock = registry.lock()?;
            let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
            if generation.id != generation_id || generation.supervisor.as_ref() != Some(identity) {
                return Err("runtime_supervisor_changed".into());
            }
            if generation.phase == Phase::Stopping {
                return Ok(Decision::Stop);
            }
            if matches!(
                generation.phase,
                Phase::Quiescing | Phase::Recovery | Phase::StopRequested
            ) {
                return Ok(Decision::Wait);
            }
            if generation.resident || !registry.owners(&generation.id)?.is_empty() {
                return Ok(Decision::Wait);
            }
            if generation.phase == Phase::Starting {
                generation.phase = Phase::Stopping;
                registry.save(&generation)?;
                return Ok(Decision::Stop);
            }
            if !idle {
                return Ok(Decision::Check);
            }
            // Fence admission before dropping the registry lock. A slow guest
            // RPC cannot hold up other clients or race a newly admitted one.
            generation.phase = Phase::Quiescing;
            registry.save(&generation)?;
            Ok(Decision::Quiesce)
        })();
        if matches!(decision, Ok(Decision::Stop)) {
            backend.stop()?;
            break;
        }
        idle = false;
        if matches!(decision, Ok(Decision::Check)) {
            // Work can stay open for hours without a client. Ask about it
            // without a fence, so a slow answer never requires a recovery.
            idle = crate::remote_control::request_with_budget(
                &registry.socket,
                "idle-check",
                None,
                &[],
                None,
                Duration::from_secs(2),
            )
            .is_ok();
            if idle {
                continue;
            }
            pause = Duration::from_secs(1);
        }
        if matches!(decision, Ok(Decision::Quiesce)) {
            // Open/pinned Safes, jobs and transfers remain work. No reply or
            // an unknown outcome is fenced permanently until explicit recovery:
            // a later busy reply cannot disprove an older in-flight shutdown.
            let result = crate::remote_control::request_with_budget(
                &registry.socket,
                "shutdown-idle",
                None,
                &[],
                None,
                Duration::from_secs(2),
            );
            let _lock = registry.lock()?;
            let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
            if generation.id != generation_id || generation.supervisor.as_ref() != Some(identity) {
                return Err("runtime_supervisor_changed".into());
            }
            // An explicit stop may have taken over while the RPC was pending.
            if generation.phase == Phase::Quiescing {
                generation.phase = match result {
                    Ok(_) => Phase::Stopping,
                    Err(error)
                        if matches!(
                            error.to_string().as_str(),
                            "runtime_busy" | "controller_busy"
                        ) =>
                    {
                        Phase::Ready
                    }
                    Err(_) => Phase::Recovery,
                };
                registry.save(&generation)?;
            }
        }
        // Observation errors retain the owned runtime for recovery; they do
        // not reinterpret unknown ownership or work as idle.
        std::thread::sleep(pause);
    }
    let _lock = registry.lock()?;
    if let Some(mut generation) = registry.generation()? {
        if generation.id == generation_id && generation.supervisor.as_ref() == Some(identity) {
            generation.phase = Phase::Stopping;
            generation.resident = false;
            generation.supervisor = None;
            registry.save(&generation)?;
        }
    }
    Ok(())
}

pub(super) fn supervise(settings: &Settings, generation_id: &str) -> Result<()> {
    if !super::hex(generation_id, 32) {
        return Err("invalid_runtime_generation".into());
    }
    let registry = Registry::new(settings)?;
    let identity = identity::current()?;
    // The creator records this exact child identity before it can start a VM.
    // If the creator dies first, this process owns no backend and expires.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        {
            let _lock = registry.lock()?;
            let generation = registry.generation()?.ok_or("runtime_generation_missing")?;
            if generation.id != generation_id {
                return Err("runtime_generation_changed".into());
            }
            if let Some(owner) = &generation.supervisor {
                if owner != &identity {
                    return Err("runtime_supervisor_changed".into());
                }
                break;
            }
        }
        if Instant::now() >= deadline {
            return Err("runtime_supervisor_not_adopted".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut command = Command::new(super::helper()?);
    command
        .args(["run", "--config"])
        .arg(super::directory()?.join("vm.json"))
        .args(["--lifetime-fd", "3"]);
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(signal, terminated as *const () as libc::sighandler_t) };
    }
    supervise_backend(&registry, &identity, generation_id, command, &TERMINATED)
}

enum Decision {
    Wait,
    Check,
    Quiesce,
    Stop,
}

/// Explicit stop is also fenced before guest RPCs. An error never restores
/// admission or permits killing the backend on the strength of a timeout.
pub(super) fn begin_stop(settings: &Settings) -> Result<String> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let mut generation = registry.generation()?.ok_or(
        "Runtime is not owned. Run oblivion runtime recover to inspect disconnected state.",
    )?;
    if generation.phase != Phase::Stopping {
        generation.phase = Phase::StopRequested;
        registry.save(&generation)?;
    }
    Ok(generation.id)
}

pub(super) fn stop_disconnected(settings: &Settings, generation_id: &str) -> Result<bool> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let generation = registry.generation()?.ok_or("runtime_generation_missing")?;
    if generation.id != generation_id {
        return Err("runtime_generation_changed".into());
    }
    if generation.phase != Phase::Stopping || generation.supervisor.is_some() {
        return Ok(false);
    }
    let helper = private_lock(&sidecar(&registry.socket, ".lock"))?;
    if !try_lock(&helper)? {
        return Ok(false);
    }
    match crate::remote_control::connect_peer(&registry.socket, Duration::from_millis(100)) {
        Ok(_) => Ok(false),
        Err(error) if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused)
        }) => Ok(true),
        Err(error) => Err(error),
    }
}

pub(super) fn stopped(settings: &Settings, generation_id: &str) -> Result<()> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    let mut generation = registry.generation()?.ok_or("runtime_generation_missing")?;
    if generation.id != generation_id {
        return Err("runtime_generation_changed".into());
    }
    generation.resident = false;
    generation.phase = Phase::Stopping;
    registry.save(&generation)
}

pub(super) fn recovering(settings: &Settings) -> Result<()> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    if let Some(generation) = registry.generation()? {
        if generation
            .supervisor
            .as_ref()
            .map(identity::Identity::alive)
            .transpose()?
            .unwrap_or(false)
        {
            return Err("Runtime supervisor is still active. Run oblivion runtime stop and wait for it to exit before oblivion runtime recover.".into());
        }
    }
    Ok(())
}

pub(super) fn recovered(settings: &Settings) -> Result<()> {
    let registry = Registry::new(settings)?;
    let _lock = registry.lock()?;
    if let Some(mut generation) = registry.generation()? {
        if generation
            .supervisor
            .as_ref()
            .map(identity::Identity::alive)
            .transpose()?
            .unwrap_or(false)
        {
            return Err("runtime_supervisor_still_active".into());
        }
        generation.resident = false;
        generation.phase = Phase::Stopping;
        generation.supervisor = None;
        registry.save(&generation)?;
    }
    Ok(())
}

/// Atomic removal holds the startup and backend locks before taking this
/// inventory. Keep the registry lock inode so old callers cannot split it.
pub(super) struct AtomicCleanup {
    _lock: Option<PrivateLock>,
    plan: Cleanup,
}

impl AtomicCleanup {
    pub(super) fn prepare(settings: &Settings) -> Result<Self> {
        let path = sidecar(&settings.control_socket, ".lifecycle");
        if !path.try_exists()? {
            return Ok(Self { _lock: None, plan: Cleanup::default() });
        }
        let registry = Registry::new(settings)?;
        let lock = registry.lock()?;
        let mut plan = Cleanup::default();
        if let Some(generation) = registry.generation()? {
            if generation.supervisor.as_ref().map(identity::Identity::alive).transpose()?.unwrap_or(false) {
                return Err("Oblivion is still running. Run oblivion runtime stop, then try again.".into());
            }
            plan.files.push(Removal::file(path.join("generation.json"))?);
        }
        for (index, entry) in fs::read_dir(&path)?.enumerate() {
            if index >= 256 { return Err("runtime_cleanup_inventory_limit".into()); }
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { plan.retained += 1; continue };
            if matches!(name, "generation.json" | "lock") { continue; }
            if (name != "managers" && !super::hex(name, 32)) || !entry.file_type()?.is_dir() {
                plan.retained += 1;
                continue;
            }
            private_directory(&entry.path())?;
            let retained = plan.retained;
            for (index, child) in fs::read_dir(entry.path())?.enumerate() {
                if index >= 512 { return Err("runtime_cleanup_inventory_limit".into()); }
                let child = child?;
                if !child.file_name().to_str().is_some_and(|name| super::hex(name, 32)) {
                    plan.retained += 1;
                    continue;
                }
                if name == "managers" {
                    let ticket: Ticket = read(&child.path())?;
                    if ticket.version != 1 || ticket.runtime_id != settings.runtime_id {
                        return Err("invalid_manager_owner".into());
                    }
                    if ticket.creator.alive()? || ticket.process.as_ref().map(identity::Identity::alive).transpose()?.unwrap_or(false) {
                        return Err("Close the Oblivion manager before Atomic removal".into());
                    }
                } else {
                    let owner: Owner = read(&child.path())?;
                    if owner.version != 1 || owner.generation != name {
                        return Err("invalid_runtime_owner".into());
                    }
                    if owner.alive()? {
                        return Err("Close all Oblivion clients before Atomic removal".into());
                    }
                }
                plan.files.push(Removal::file(child.path())?);
            }
            if retained == plan.retained {
                plan.directories.insert(entry.path());
            }
        }
        Ok(Self { _lock: Some(lock), plan })
    }

    pub(super) fn retained(&self) -> usize {
        self.plan.retained
    }

    pub(super) fn remove(self) -> Result<()> {
        self.plan.remove()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use std::thread;

    struct Fixture {
        root: PathBuf,
        registry: Registry,
        generation: Generation,
    }
    impl Fixture {
        fn new(phase: Phase) -> Self {
            let root = PathBuf::from("/tmp").join(format!("ob-lifecycle-{}", random_id().unwrap()));
            private_directory(&root).unwrap();
            let settings = super::super::tests::settings(&root);
            let registry = Registry::new(&settings).unwrap();
            let generation = Generation {
                version: 1,
                id: random_id().unwrap(),
                runtime_id: settings.runtime_id,
                supervisor: Some(identity::current().unwrap()),
                phase,
                resident: false,
            };
            private_directory(&registry.root.join(&generation.id)).unwrap();
            registry.save(&generation).unwrap();
            Self {
                root,
                registry,
                generation,
            }
        }
        fn settings(&self) -> Settings {
            super::super::tests::settings(&self.root)
        }
        fn owner(
            &self,
            process: identity::Identity,
            depends_on: Option<identity::Identity>,
            manager: bool,
        ) -> String {
            let name = random_id().unwrap();
            let _lock = self.registry.lock().unwrap();
            self.registry.active().unwrap();
            write_record(
                &self.registry.root.join(&self.generation.id),
                &name,
                &Owner {
                    version: 1,
                    generation: self.generation.id.clone(),
                    process,
                    depends_on: depends_on.into_iter().collect(),
                    manager,
                },
            )
            .unwrap();
            name
        }
        fn start(&self) -> thread::JoinHandle<std::result::Result<(), String>> {
            let registry = Registry {
                root: self.registry.root.clone(),
                socket: self.registry.socket.clone(),
                runtime_id: self.registry.runtime_id.clone(),
            };
            let own = self.generation.supervisor.clone().unwrap();
            let generation = self.generation.id.clone();
            let marker = self.root.join("backend-started");
            let mut command = Command::new("/bin/sh");
            // A real backend process follows the exact inherited-fd contract,
            // without allocating a VM or exposing any user filesystem.
            command
                .args([
                    "-c",
                    "printf started > \"$1\"; read -r value <&3",
                    "backend",
                ])
                .arg(marker);
            thread::spawn(move || {
                supervise_backend(&registry, &own, &generation, command, &AtomicBool::new(false))
                    .map_err(|error| error.to_string())
            })
        }
        fn phase(&self) -> Phase {
            let _lock = self.registry.lock().unwrap();
            self.registry.generation().unwrap().unwrap().phase
        }
        fn wait_for(&self, condition: impl Fn() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !condition() {
                assert!(Instant::now() < deadline, "lifecycle fixture timed out");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    struct Client(Child);
    impl Client {
        fn new() -> Self {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "read -r value"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            Self(command.spawn().unwrap())
        }
        fn identity(&self) -> identity::Identity {
            identity::observe(self.0.id()).unwrap().unwrap()
        }
        fn close(&mut self) {
            self.0.stdin.take();
            self.0.wait().unwrap();
        }
    }
    impl Drop for Client {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn cold_boot_manager_loss_closes_owned_backend_despite_live_observation() {
        let fixture = Fixture::new(Phase::Starting);
        let mut manager = Client::new();
        let observer = Client::new();
        fixture.owner(manager.identity(), None, true);
        fixture.owner(observer.identity(), Some(manager.identity()), false);
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        manager.close();
        supervisor.join().unwrap().unwrap();
        assert!(observer.identity().alive().unwrap());
        assert!(
            fixture
                .registry
                .owners(&fixture.generation.id)
                .unwrap()
                .is_empty()
        );
        assert!(fixture.phase() == Phase::Stopping);
    }

    #[test]
    fn the_runtime_runs_only_while_its_supervisor_does() {
        let fixture = Fixture::new(Phase::Ready);
        let settings = fixture.settings();
        assert!(running(&settings).unwrap());
        let mut exited = Client::new();
        let mut generation = fixture.generation.clone();
        generation.supervisor = Some(exited.identity());
        fixture.registry.save(&generation).unwrap();
        assert!(running(&settings).unwrap());
        exited.close();
        assert!(!running(&settings).unwrap());
        fs::remove_file(fixture.registry.root.join("generation.json")).unwrap();
        assert!(!running(&settings).unwrap());
    }

    #[test]
    fn a_new_generation_runs_only_while_a_command_waits_for_it() {
        let fixture = Fixture::new(Phase::Starting);
        let settings = fixture.settings();
        let mut generation = fixture.generation.clone();
        generation.supervisor = None;
        fixture.registry.save(&generation).unwrap();
        // An open manager alone does not start the runtime.
        let manager = Client::new();
        fixture.owner(manager.identity(), None, true);
        assert!(!running(&settings).unwrap());
        // Nor does the status request that is asking.
        fixture.owner(identity::current().unwrap(), None, false);
        assert!(!running(&settings).unwrap());
        let mut command = Client::new();
        fixture.owner(command.identity(), None, false);
        assert!(running(&settings).unwrap());
        command.close();
        assert!(!running(&settings).unwrap());
    }

    #[test]
    fn a_new_generation_removes_earlier_folders_that_no_running_process_uses() {
        let fixture = Fixture::new(Phase::Stopping);
        let mut exited = Client::new();
        let running = Client::new();
        let dead = exited.identity();
        exited.close();
        let (old, used) = (random_id().unwrap(), random_id().unwrap());
        for (generation, process) in [(&old, dead.clone()), (&used, running.identity())] {
            let directory = fixture.registry.root.join(generation);
            private_directory(&directory).unwrap();
            let owner = Owner {
                version: 1,
                generation: generation.clone(),
                process,
                depends_on: Vec::new(),
                manager: false,
            };
            write_record(&directory, &random_id().unwrap(), &owner).unwrap();
        }
        let unrelated = fixture.registry.root.join("unrelated");
        private_directory(&unrelated).unwrap();
        let mut stopped = fixture.generation.clone();
        stopped.supervisor = Some(dead);
        fixture.registry.save(&stopped).unwrap();

        let current = {
            let _lock = fixture.registry.lock().unwrap();
            fixture.registry.active().unwrap()
        };
        assert_ne!(current.id, fixture.generation.id);
        assert!(fixture.registry.root.join(&current.id).is_dir());
        assert!(!fixture.registry.root.join(&fixture.generation.id).exists());
        assert!(!fixture.registry.root.join(&old).exists());
        assert_eq!(fixture.registry.owners(&used).unwrap().len(), 1);
        assert!(unrelated.is_dir());
    }

    #[test]
    fn concurrent_second_client_adopts_before_first_closes() {
        let fixture = Fixture::new(Phase::Starting);
        let mut first = Client::new();
        fixture.owner(first.identity(), None, false);
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        let mut second = Client::new();
        fixture.owner(second.identity(), None, false);
        first.close();
        fixture.wait_for(|| {
            fixture
                .registry
                .owners(&fixture.generation.id)
                .unwrap()
                .len()
                == 1
        });
        assert!(!supervisor.is_finished());
        second.close();
        supervisor.join().unwrap().unwrap();
        assert!(fixture.phase() == Phase::Stopping);
    }

    #[test]
    fn a_computer_shutdown_lets_the_backend_save_before_its_lifetime_ends() {
        let fixture = Fixture::new(Phase::Ready);
        let client = Client::new();
        fixture.owner(client.identity(), None, false);
        let registry = Registry {
            root: fixture.registry.root.clone(),
            socket: fixture.registry.socket.clone(),
            runtime_id: fixture.registry.runtime_id.clone(),
        };
        let identity = fixture.generation.supervisor.clone().unwrap();
        let generation = fixture.generation.id.clone();
        let mut command = Command::new("/bin/sh");
        // Losing the lifetime ends this backend at once, as it does a real VM.
        command.args(["-c", "trap 'sleep 0.6; printf saved > \"$2\"; kill $!; exit 0' TERM; me=$$; \
            (read -r value <&3; kill -KILL $me) & printf started > \"$1\"; while :; do sleep 0.01; done", "backend"])
            .arg(fixture.root.join("backend-started"))
            .arg(fixture.root.join("backend-saved"));
        let terminated = std::sync::Arc::new(AtomicBool::new(false));
        let signal = terminated.clone();
        let supervisor = thread::spawn(move || {
            supervise_backend(&registry, &identity, &generation, command, &signal)
                .map_err(|error| error.to_string())
        });
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        terminated.store(true, Ordering::Relaxed);
        fixture.wait_for(|| fixture.phase() == Phase::StopRequested);
        assert!(fixture.registry.active().is_err());
        supervisor.join().unwrap().unwrap();
        assert_eq!(fs::read(fixture.root.join("backend-saved")).unwrap(), b"saved");
        assert!(fixture.phase() == Phase::Stopping);
    }

    /// Accept one controller request and check its operation.
    fn expect(listener: &UnixListener, operation: &str) -> UnixStream {
        let (mut stream, _) = listener.accept().unwrap();
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix).unwrap();
        let mut header = vec![0; u32::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&header).unwrap()["operation"],
            operation
        );
        stream
    }

    fn reply(stream: &mut UnixStream, error: Option<&str>) {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "ok": error.is_none(), "output": "", "error": error,
        }))
        .unwrap();
        // The budget of a deliberately late reply can already be over.
        let _ = stream.write_all(&(bytes.len() as u32).to_be_bytes());
        let _ = stream.write_all(&bytes);
    }

    #[test]
    fn open_work_keeps_the_backend_without_ever_fencing_a_new_client() {
        let fixture = Fixture::new(Phase::Ready);
        let mut client = Client::new();
        fixture.owner(client.identity(), None, false);
        let listener = UnixListener::bind(&fixture.registry.socket).unwrap();
        fs::set_permissions(&fixture.registry.socket, fs::Permissions::from_mode(0o600)).unwrap();
        let remote = thread::spawn(move || {
            reply(&mut expect(&listener, "idle-check"), Some("runtime_busy"));
            // A suspended computer can answer after the budget.
            let mut late = expect(&listener, "idle-check");
            thread::sleep(Duration::from_millis(2300));
            reply(&mut late, None);
            reply(&mut expect(&listener, "idle-check"), None);
            reply(&mut expect(&listener, "shutdown-idle"), None);
        });
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        client.close();
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(3) {
            assert!(fixture.phase() == Phase::Ready);
            thread::sleep(Duration::from_millis(50));
        }
        remote.join().unwrap();
        supervisor.join().unwrap().unwrap();
        assert!(fixture.phase() == Phase::Stopping);
    }

    #[test]
    fn quiescing_rpc_releases_registry_lock_and_unknown_result_stays_fenced() {
        let fixture = Fixture::new(Phase::Ready);
        let mut client = Client::new();
        fixture.owner(client.identity(), None, false);
        let listener = UnixListener::bind(&fixture.registry.socket).unwrap();
        fs::set_permissions(&fixture.registry.socket, fs::Permissions::from_mode(0o600)).unwrap();
        let (arrived, received) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let remote = thread::spawn(move || {
            reply(&mut expect(&listener, "idle-check"), None);
            let mut stream = expect(&listener, "shutdown-idle");
            arrived.send(()).unwrap();
            wait.recv().unwrap();
            // This deliberately late busy response must not reopen admission.
            reply(&mut stream, Some("controller_busy"));
        });
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        client.close();
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        let began = Instant::now();
        {
            let _lock = fixture.registry.lock().unwrap();
            assert!(
                fixture
                    .registry
                    .active()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("runtime stop")
            );
        }
        assert!(
            began.elapsed() < Duration::from_millis(250),
            "RPC held lifecycle flock"
        );
        fixture.wait_for(|| fixture.phase() == Phase::Recovery);
        assert!(!supervisor.is_finished());
        release.send(()).unwrap();
        remote.join().unwrap();
        assert!(
            fixture
                .registry
                .active()
                .err()
                .unwrap()
                .to_string()
                .contains("runtime recover")
        );
        assert!(
            recovering(&fixture.settings())
                .unwrap_err()
                .to_string()
                .contains("runtime stop")
        );
        let generation = begin_stop(&fixture.settings()).unwrap();
        assert!(fixture.phase() == Phase::StopRequested);
        assert!(!supervisor.is_finished());
        stopped(&fixture.settings(), &generation).unwrap();
        supervisor.join().unwrap().unwrap();
    }

    #[test]
    fn a_status_look_waits_for_a_stop_and_never_sends_a_stop_to_recovery() {
        for phase in [Phase::Quiescing, Phase::StopRequested, Phase::Stopping] {
            // Still stopping after the wait: said plainly.
            let fixture = Fixture::new(phase);
            let error = fixture
                .registry
                .look(Duration::from_millis(200))
                .err()
                .unwrap()
                .to_string();
            assert_eq!(error, STILL_STOPPING);
            assert!(!error.contains("recover"));
            // A stop that ends during the wait leaves nothing running.
            let registry = Registry::new(&fixture.settings()).unwrap();
            let mut exited = fixture.generation.clone();
            let supervisor = thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                let _lock = registry.lock().unwrap();
                exited.phase = Phase::Stopping;
                exited.supervisor = None;
                registry.save(&exited).unwrap();
            });
            let began = Instant::now();
            assert!(
                fixture
                    .registry
                    .look(Duration::from_secs(10))
                    .unwrap()
                    .is_none()
            );
            assert!(began.elapsed() < Duration::from_secs(5));
            supervisor.join().unwrap();
        }
        // A running runtime is looked at at once.
        let fixture = Fixture::new(Phase::Ready);
        let began = Instant::now();
        assert!(
            fixture
                .registry
                .look(Duration::from_secs(10))
                .unwrap()
                .is_some()
        );
        assert!(began.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn new_work_waits_for_a_closing_backend_but_never_lifts_its_fence() {
        for phase in [Phase::Quiescing, Phase::Recovery, Phase::Stopping] {
            let fixture = Fixture::new(phase);
            let lock = fixture.registry.settled(Duration::from_millis(200)).unwrap();
            assert!(fixture.registry.active().is_err(), "a live backend stays fenced");
            drop(lock);
            let registry = Registry::new(&fixture.settings()).unwrap();
            let mut exited = fixture.generation.clone();
            let supervisor = thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                let _lock = registry.lock().unwrap();
                exited.phase = Phase::Stopping;
                exited.supervisor = None;
                registry.save(&exited).unwrap();
            });
            let began = Instant::now();
            let _lock = fixture.registry.settled(Duration::from_secs(10)).unwrap();
            assert!(began.elapsed() < Duration::from_secs(5));
            assert!(fixture.registry.active().unwrap().id != fixture.generation.id);
            supervisor.join().unwrap();
        }
    }

    #[test]
    fn confirmed_busy_restores_ready_and_new_owner_retains_backend() {
        let fixture = Fixture::new(Phase::Ready);
        let mut first = Client::new();
        fixture.owner(first.identity(), None, false);
        let listener = UnixListener::bind(&fixture.registry.socket).unwrap();
        fs::set_permissions(&fixture.registry.socket, fs::Permissions::from_mode(0o600)).unwrap();
        let (arrived, received) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let remote = thread::spawn(move || {
            reply(&mut expect(&listener, "idle-check"), None);
            let mut stream = expect(&listener, "shutdown-idle");
            arrived.send(()).unwrap();
            wait.recv().unwrap();
            reply(&mut stream, Some("runtime_busy"));
        });
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        first.close();
        received.recv_timeout(Duration::from_secs(3)).unwrap();
        release.send(()).unwrap();
        remote.join().unwrap();
        fixture.wait_for(|| fixture.phase() == Phase::Ready);
        let mut second = Client::new();
        fixture.owner(second.identity(), None, false);
        assert!(!supervisor.is_finished());
        let generation = begin_stop(&fixture.settings()).unwrap();
        assert!(fixture.registry.active().is_err());
        stopped(&fixture.settings(), &generation).unwrap();
        supervisor.join().unwrap().unwrap();
        second.close();
    }

    #[test]
    fn resident_start_is_not_owned_until_ready_and_explicit_stop_fences_it() {
        let fixture = Fixture::new(Phase::Starting);
        let mut client = Client::new();
        fixture.owner(client.identity(), None, false);
        let supervisor = fixture.start();
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        {
            let _lock = fixture.registry.lock().unwrap();
            let mut generation = fixture.registry.generation().unwrap().unwrap();
            generation.phase = Phase::Ready;
            generation.resident = true;
            fixture.registry.save(&generation).unwrap();
        }
        client.close();
        assert!(!supervisor.is_finished());
        let generation = begin_stop(&fixture.settings()).unwrap();
        assert!(fixture.phase() == Phase::StopRequested);
        stopped(&fixture.settings(), &generation).unwrap();
        supervisor.join().unwrap().unwrap();
        assert!(!fixture.registry.generation().unwrap().unwrap().resident);
    }

    #[test]
    fn explicit_stop_confirms_only_the_disconnected_generation() {
        let fixture = Fixture::new(Phase::Ready);
        let settings = fixture.settings();
        let generation_id = begin_stop(&settings).unwrap();
        assert!(!stop_disconnected(&settings, &generation_id).unwrap());

        {
            let _lock = fixture.registry.lock().unwrap();
            let mut generation = fixture.registry.generation().unwrap().unwrap();
            generation.phase = Phase::Stopping;
            generation.supervisor = None;
            fixture.registry.save(&generation).unwrap();
        }
        let helper = private_lock(&sidecar(&fixture.registry.socket, ".lock")).unwrap();
        assert!(try_lock(&helper).unwrap());
        assert!(!stop_disconnected(&settings, &generation_id).unwrap());
        drop(helper);

        let listener = UnixListener::bind(&fixture.registry.socket).unwrap();
        fs::set_permissions(&fixture.registry.socket, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!stop_disconnected(&settings, &generation_id).unwrap());
        drop(listener);
        // Parallel process fixtures can briefly retain close-on-exec descriptors
        // between fork and exec even after this thread drops the listener.
        fixture.wait_for(|| stop_disconnected(&settings, &generation_id).unwrap());
        assert_eq!(begin_stop(&settings).unwrap(), generation_id);
        assert!(fixture.phase() == Phase::Stopping);
        assert!(stop_disconnected(&settings, "different-generation").is_err());
    }

    #[test]
    fn explicit_stop_waits_for_owned_backend_after_idle_shutdown_interrupts_lock() {
        let fixture = Fixture::new(Phase::Ready);
        let mut owner = Client::new();
        fixture.owner(owner.identity(), None, false);
        let listener = UnixListener::bind(&fixture.registry.socket).unwrap();
        fs::set_permissions(&fixture.registry.socket, fs::Permissions::from_mode(0o600)).unwrap();
        let (idle_sent, idle_received) = mpsc::channel();
        let (lock_sent, lock_received) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let remote = thread::spawn(move || {
            reply(&mut expect(&listener, "idle-check"), None);
            let mut idle = expect(&listener, "shutdown-idle");
            idle_sent.send(()).unwrap();
            // The guest has accepted idle shutdown and closes the explicit
            // stop's lock request before returning any lock acknowledgement.
            drop(expect(&listener, "lock"));
            lock_sent.send(()).unwrap();
            wait.recv().unwrap();
            reply(&mut idle, None);
        });
        let registry = Registry {
            root: fixture.registry.root.clone(),
            socket: fixture.registry.socket.clone(),
            runtime_id: fixture.registry.runtime_id.clone(),
        };
        let identity = fixture.generation.supervisor.clone().unwrap();
        let generation = fixture.generation.id.clone();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf started > \"$1\"; while [ ! -f \"$2\" ]; do sleep 0.01; done", "backend"])
            .arg(fixture.root.join("backend-started"))
            .arg(fixture.root.join("backend-exit"));
        let supervisor = thread::spawn(move || {
            supervise_backend(&registry, &identity, &generation, command, &AtomicBool::new(false))
                .map_err(|error| error.to_string())
        });
        fixture.wait_for(|| fixture.root.join("backend-started").exists());
        owner.close();
        idle_received.recv_timeout(Duration::from_secs(3)).unwrap();
        let settings = fixture.settings();
        let (completed, completion) = mpsc::channel();
        let stopping = thread::spawn(move || {
            completed.send(super::super::stop_runtime(&settings).map_err(|error| error.to_string())).unwrap();
        });
        lock_received.recv_timeout(Duration::from_secs(3)).unwrap();
        let early = completion.recv_timeout(Duration::from_millis(150));
        assert!(fixture.registry.active().is_err());
        fs::write(fixture.root.join("backend-exit"), b"exit").unwrap();
        release.send(()).unwrap();
        remote.join().unwrap();
        supervisor.join().unwrap().unwrap();
        stopping.join().unwrap();
        assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)), "stop returned before owned backend exit: {early:?}");
        completion.recv_timeout(Duration::from_secs(3)).unwrap().unwrap();
        assert!(stop_disconnected(&fixture.settings(), &fixture.generation.id).unwrap());
    }

    /// L-501: a runtime whose supervisor ended without recording the stop,
    /// as after kill -9, is found stopped. Inside a stop fence, or when its
    /// backend left what oblivion runtime recover clears, it needs that
    /// command first, and recover alone lifts the fence: no stop is asked of
    /// a runtime that no longer runs.
    #[test]
    fn a_killed_runtime_is_found_stopped_and_needing_recover_only_when_it_does() {
        let killed = |fixture: &Fixture| {
            let mut supervisor = Client::new();
            let identity = supervisor.identity();
            supervisor.close();
            let _lock = fixture.registry.lock().unwrap();
            let mut generation = fixture.registry.generation().unwrap().unwrap();
            generation.supervisor = Some(identity);
            fixture.registry.save(&generation).unwrap();
        };
        let fixture = Fixture::new(Phase::Ready);
        let found = |left: bool| found_stopped(&fixture.settings(), move || left).unwrap();
        // Its supervisor runs: nothing is said, and nothing left is looked at.
        assert_eq!(
            found_stopped(&fixture.settings(), || unreachable!()).unwrap(),
            None
        );
        killed(&fixture);
        assert!(!fixture.registry.fenced_without_supervisor().unwrap());
        assert_eq!(found(false), Some(false));
        assert_eq!(found(true), Some(true));
        for phase in [Phase::Quiescing, Phase::Recovery, Phase::StopRequested] {
            let fixture = Fixture::new(phase);
            killed(&fixture);
            assert!(fixture.registry.fenced_without_supervisor().unwrap());
            assert_eq!(
                found_stopped(&fixture.settings(), || false).unwrap(),
                Some(true)
            );
            recovering(&fixture.settings()).unwrap();
            recovered(&fixture.settings()).unwrap();
            assert!(!fixture.registry.fenced_without_supervisor().unwrap());
            assert_eq!(
                found_stopped(&fixture.settings(), || false).unwrap(),
                Some(false)
            );
            assert_ne!(fixture.registry.active().unwrap().id, fixture.generation.id);
        }
    }

    /// Maintenance such as enlarging the disk changes only a runtime that is
    /// stopped and needs no recovery, and holds off every start meanwhile.
    #[test]
    fn a_stopped_runtime_alone_is_changed_and_no_start_begins_meanwhile() {
        let fixture = Fixture::new(Phase::Ready);
        let refused = |left: bool| {
            change_stopped(&fixture.settings(), move || left, || -> Result<()> { unreachable!() })
                .unwrap_err()
                .to_string()
        };
        assert_eq!(refused(false), RUNNING);
        let mut supervisor = Client::new();
        let identity = supervisor.identity();
        supervisor.close();
        {
            let _lock = fixture.registry.lock().unwrap();
            let mut generation = fixture.registry.generation().unwrap().unwrap();
            generation.supervisor = Some(identity);
            fixture.registry.save(&generation).unwrap();
        }
        assert_eq!(refused(true), oblivion_cli::controller::RECOVER_RUNTIME);
        // A helper that still holds its lock is a backend still running.
        let helper = private_lock(&sidecar(&fixture.settings().control_socket, ".lock")).unwrap();
        assert!(try_lock(&helper).unwrap());
        assert_eq!(refused(false), RUNNING);
        drop(helper);
        let changed = change_stopped(&fixture.settings(), || false, || {
            // The lock every start takes is held while the change runs.
            let start = OpenOptions::new()
                .read(true)
                .write(true)
                .open(fixture.registry.root.join("lock"))
                .unwrap();
            let free = unsafe { libc::flock(start.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            Ok(free)
        })
        .unwrap();
        assert_eq!(changed, -1);
        let fenced = Fixture::new(Phase::StopRequested);
        let mut supervisor = Client::new();
        let identity = supervisor.identity();
        supervisor.close();
        {
            let _lock = fenced.registry.lock().unwrap();
            let mut generation = fenced.registry.generation().unwrap().unwrap();
            generation.supervisor = Some(identity);
            fenced.registry.save(&generation).unwrap();
        }
        assert_eq!(
            change_stopped(&fenced.settings(), || false, || -> Result<()> { unreachable!() })
                .unwrap_err()
                .to_string(),
            oblivion_cli::controller::RECOVER_RUNTIME
        );
    }

    #[test]
    fn recovery_clears_unknown_generation_only_after_verified_supervisor_exit() {
        let fixture = Fixture::new(Phase::Recovery);
        assert!(fixture.registry.active().is_err());
        assert!(recovering(&fixture.settings()).is_err());
        {
            let _lock = fixture.registry.lock().unwrap();
            let mut generation = fixture.registry.generation().unwrap().unwrap();
            generation.supervisor = None;
            fixture.registry.save(&generation).unwrap();
        }
        recovering(&fixture.settings()).unwrap();
        recovered(&fixture.settings()).unwrap();
        assert_ne!(fixture.registry.active().unwrap().id, fixture.generation.id);
    }
    /// Subprocess roles exercise the actual parent/child and environment
    /// handoff. The fixture manager owns no VM, auth or user profile.
    #[test]
    #[ignore = "subprocess fixture, invoked by handoff tests"]
    fn manager_handoff_process() {
        let root = PathBuf::from(std::env::var_os("OBLIVION_LIFECYCLE_FIXTURE").unwrap());
        let settings = super::super::tests::settings(&root);
        let registry = Registry::new(&settings).unwrap();
        let role = std::env::var("OBLIVION_LIFECYCLE_ROLE").unwrap();
        if role == "query" {
            let response = manager(&registry)
                .map(|value| value.unwrap().0)
                .map_err(|error| error.to_string());
            // With one test thread, libtest prints the test name without a
            // newline before running this worker. Put the record on its own line.
            println!("\n{}", serde_json::to_string(&response).unwrap());
            return;
        }
        if role == "manager" {
            let listener = UnixListener::bind(root.join("overlay.sock")).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            loop {
                let mut action = [0];
                if stream.read_exact(&mut action).is_err() || action[0] == b'x' {
                    return;
                }
                assert_eq!(action[0], b'q');
                let output = fixture_process(&root, "query").output().unwrap();
                assert!(output.status.success());
                // The test runner also writes its footer; only this JSON line
                // is returned on our private fixture channel.
                let text = String::from_utf8(output.stdout).unwrap();
                let json = text
                    .lines()
                    .find(|line| line.starts_with("{\"Ok\"") || line.starts_with("{\"Err\""))
                    .unwrap();
                stream
                    .write_all(&(json.len() as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(json.as_bytes()).unwrap();
            }
        }
        assert_eq!(role, "creator");
        let generation = registry.generation().unwrap().unwrap();
        let own = random_id().unwrap();
        write_record(
            &registry.root.join(&generation.id),
            &own,
            &Owner {
                version: 1,
                generation: generation.id,
                process: identity::current().unwrap(),
                depends_on: Vec::new(),
                manager: false,
            },
        )
        .unwrap();
        let mut command = fixture_process(&root, "manager");
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut handoff = Handoff::new(&settings, &mut command).unwrap();
        let child = command.spawn().unwrap();
        handoff.bind(&child).unwrap();
        write_record(
            &root,
            "handoff.json",
            &serde_json::json!({"token": handoff.token, "pid": child.id()}),
        )
        .unwrap();
        let mut byte = [0];
        let _ = std::io::stdin().read(&mut byte);
        // Reproduce sudden bridge loss without running destructors. The
        // manager remains alive and must be rejected by its creator identity.
        std::process::exit(0);
    }

    fn fixture_process(root: &Path, role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "native_runtime::lifecycle::tests::manager_handoff_process",
                "--ignored",
                "--nocapture",
            ])
            .env("OBLIVION_LIFECYCLE_FIXTURE", root)
            .env("OBLIVION_LIFECYCLE_ROLE", role);
        command
    }

    fn handoff_chain(nested: bool) {
        let fixture = Fixture::new(Phase::Starting);
        let mut root_manager = if nested { Some(Client::new()) } else { None };
        let root_token = root_manager
            .as_ref()
            .map(|manager| fixture.owner(manager.identity(), None, true));
        let mut command = fixture_process(&fixture.root, "creator");
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        // A fresh child ticket must override even an unrelated inherited main
        // manager token, rather than validate that ancestor as its own parent.
        if let Some(token) = &root_token {
            command.env(MANAGER, token);
        }
        let mut creator = command.spawn().unwrap();
        fixture.wait_for(|| {
            fixture.root.join("handoff.json").exists() && fixture.root.join("overlay.sock").exists()
        });
        let handoff: serde_json::Value = read(&fixture.root.join("handoff.json")).unwrap();
        let token = handoff["token"].as_str().unwrap();
        if let Some(root) = &root_token {
            assert_ne!(root, token);
        }
        let process = identity::observe(handoff["pid"].as_u64().unwrap() as u32)
            .unwrap()
            .unwrap();
        let mut connection = UnixStream::connect(fixture.root.join("overlay.sock")).unwrap();
        connection
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let query = |stream: &mut UnixStream| -> serde_json::Value {
            stream.write_all(b"q").unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut bytes).unwrap();
            serde_json::from_slice(&bytes).unwrap()
        };
        assert_eq!(query(&mut connection)["Ok"], token);
        {
            let _lock = fixture.registry.lock().unwrap();
            let owners = fixture.registry.owners(&fixture.generation.id).unwrap();
            assert!(owners.iter().any(|(name, _)| name == token));
            if let Some(root) = &root_token {
                assert!(owners.iter().any(|(name, _)| name == root));
            }
        }
        creator.stdin.take();
        assert!(creator.wait().unwrap().success());
        assert!(
            process.alive().unwrap(),
            "fixture overlay did not outlive its creator"
        );
        assert_eq!(query(&mut connection)["Err"], "manager_handoff_abandoned");
        {
            let _lock = fixture.registry.lock().unwrap();
            let owners = fixture.registry.owners(&fixture.generation.id).unwrap();
            assert_eq!(owners.len(), usize::from(nested));
            if let Some(root) = &root_token {
                assert_eq!(&owners[0].0, root);
            }
        }
        connection.write_all(b"x").unwrap();
        drop(connection);
        fixture.wait_for(|| !process.alive().unwrap());
        if let Some(manager) = &mut root_manager {
            manager.close();
        }
    }

    #[test]
    fn direct_cli_overlay_handoff_follows_creator_lifetime() {
        handoff_chain(false);
    }

    #[test]
    fn nested_manager_agent_overlay_handoff_keeps_original_manager() {
        handoff_chain(true);
    }
}
