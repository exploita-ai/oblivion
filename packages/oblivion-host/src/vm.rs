use oblivion_host::safe_resources::Resources;
use oblivion_host::scope;
use crate::storage::{Error, Result, require};
use oblivion_host::channel::{self, Channel};
use oblivion_transport::policy::Tools;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DEVICE: &str = "/dev/mapper/oblivion-session";
/// Serial of the read-only disk with the first-use clients that the desktop
/// installer downloaded from their official registry. See install-agents.py.
const CLIENT_SERIAL: &str = "oblivion-clients";
pub const VM_UID: u32 = 1100;
pub const GATEWAY_UID: u32 = 1101;
pub const IMPORT_UID: u32 = 1102;
pub const EXPORT_UID: u32 = 1103;
pub const EXPORT_DEVICE: &str = "/dev/mapper/oblivion-export";
pub const IMPORT_DEVICE: &str = "/dev/mapper/oblivion-import";

/// Per-cell NIC MACs inside a pool VM. The cell byte keeps pairs unique and
/// the generation byte forces a fresh link identity after every reuse.
pub fn pool_mac(cell: u8, generation: u32, outside: bool) -> String {
    format!("52:54:00:{:02x}:{:02x}:{:02x}", if outside { 0x71 } else { 0x70 }, cell, (generation & 0xff) as u8)
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GatewayMode {
    #[default]
    Dedicated,
    Pooled,
}

fn default_pool_memory_mib() -> u32 { 1024 }
fn default_pool_cpus() -> u8 { 2 }
fn default_pool_max_vms() -> u8 { 4 }

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    #[serde(default = "default_pool_cells")]
    pub cells: u8,
    #[serde(default = "default_pool_memory_mib")]
    pub memory_mib: u32,
    #[serde(default = "default_pool_cpus")]
    pub cpus: u8,
    #[serde(default = "default_pool_max_vms")]
    pub max_vms: u8,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            cells: default_pool_cells(),
            memory_mib: default_pool_memory_mib(),
            cpus: default_pool_cpus(),
            max_vms: default_pool_max_vms(),
        }
    }
}

impl PoolConfig {
    pub fn validate(&self) -> Result<()> {
        require((1..=4).contains(&self.cells), "invalid_pool_cells")?;
        require((512..=4096).contains(&self.memory_mib), "invalid_pool_memory")?;
        require((1..=4).contains(&self.cpus), "invalid_pool_cpus")?;
        require((1..=8).contains(&self.max_vms), "invalid_pool_max_vms")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Session,
    Gateway,
    PoolGateway(u8),
    Import,
    Export,
    OnionUplink,
    OnionGateway,
    OnionFile,
}

impl Role {
    fn name(self) -> String {
        // Pool VMs belong to the controller-level broker, outside any slot.
        if let Self::PoolGateway(index) = self {
            return if index == 0 {
                "oblivion-gateway-pool-vm".to_owned()
            } else {
                format!("oblivion-gateway-pool-vm-{index}")
            };
        }
        scope::current().name(match self {
            Self::Session => "oblivion-session",
            Self::Gateway => "oblivion-gateway-vm",
            Self::Import => "oblivion-import-vm",
            Self::Export => "oblivion-export-vm",
            Self::OnionUplink => "oblivion-onion-uplink",
            Self::OnionGateway => oblivion_host::onion_vm::Kind::Gateway.name(),
            Self::OnionFile => oblivion_host::onion_vm::Kind::File.name(),
            Self::PoolGateway(_) => unreachable!(),
        })
    }

    fn uid(self) -> u32 {
        if matches!(self, Self::PoolGateway(_)) {
            return GATEWAY_UID;
        }
        scope::uid(match self {
            Self::Session => VM_UID,
            Self::Gateway => GATEWAY_UID,
            Self::Import => IMPORT_UID,
            Self::Export => EXPORT_UID,
            Self::OnionUplink => GATEWAY_UID,
            Self::OnionGateway => oblivion_host::onion_vm::GATEWAY_UID,
            Self::OnionFile => oblivion_host::onion_vm::FILE_UID,
            Self::PoolGateway(_) => unreachable!(),
        })
    }

    pub fn runtime(self) -> String {
        format!("/run/{}", self.name())
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Accelerator {
    #[default]
    Kvm,
    #[cfg(feature = "lab-emulation")]
    Tcg,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct DynamicMemory {
    #[serde(default)]
    enabled: bool,
    /// Memory the guest keeps outside the balloon in Documents mode.
    /// Agents always start fully deflated.
    #[serde(default = "default_documents_keep_mib")]
    documents_keep_mib: u32,
    #[serde(default = "default_true")]
    free_page_reporting: bool,
}

fn default_documents_keep_mib() -> u32 { 1024 }
fn default_pool_cells() -> u8 { 4 }
fn default_true() -> bool { true }

impl Default for DynamicMemory {
    fn default() -> Self {
        Self {
            enabled: false,
            documents_keep_mib: default_documents_keep_mib(),
            free_page_reporting: true,
        }
    }
}

impl DynamicMemory {
    fn validate(&self) -> Result<()> {
        require(
            (256..=32768).contains(&self.documents_keep_mib),
            "invalid_vm_dynamic_memory",
        )
    }

    fn documents_target_mib(&self, memory_mib: u32) -> u32 {
        if !self.enabled {
            return 0;
        }
        memory_mib.saturating_sub(self.documents_keep_mib)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    root: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
    filesystem: PathBuf,
    memory_mib: u32,
    cpus: u8,
    #[serde(default)]
    accelerator: Accelerator,
    #[serde(default)]
    dynamic_memory: DynamicMemory,
    #[serde(default = "default_pool_cells")]
    pool_cells: u8,
    #[cfg(feature = "lab-emulation")]
    #[serde(default)]
    guest_early_console: bool,
}

impl Config {
    pub fn reservation_mib(&self) -> u64 { u64::from(self.memory_mib) + 128 }

    /// What a Safe gets without its own choice.
    pub fn resources(&self) -> Resources {
        Resources { memory_mib: self.memory_mib, cpus: self.cpus }
    }

    /// A saved Safe's own RAM and processors, up to what this controller can
    /// give one Safe now. Every other VM, and every other Safe, gets the image's.
    fn size(&self, role: Role) -> Result<Resources> {
        let default = self.resources();
        if !matches!(role, Role::Session) {
            return Ok(default);
        }
        let Some(own) = crate::safe_resources_store::starting()? else {
            return Ok(default);
        };
        let maximum = crate::safe_resources_store::limits(default)?.maximum;
        Ok(Resources {
            memory_mib: own.memory_mib.min(maximum.memory_mib),
            cpus: own.cpus.min(maximum.cpus),
        })
    }

    pub fn validate(&self) -> Result<()> {
        require(
            (256..=32768).contains(&self.memory_mib),
            "invalid_vm_memory",
        )?;
        require((1..=16).contains(&self.cpus), "invalid_vm_cpus")?;
        require((1..=4).contains(&self.pool_cells), "invalid_pool_cells")?;
        self.dynamic_memory.validate()?;
        for path in [&self.root, &self.kernel, &self.initrd, &self.filesystem] {
            require(
                path.is_absolute()
                    && !path
                        .as_os_str()
                        .as_encoded_bytes()
                        .iter()
                        .any(|byte| b",:%".contains(byte) || byte.is_ascii_whitespace()),
                "invalid_vm_path",
            )?;
            let meta = fs::symlink_metadata(path).map_err(|_| Error("vm_image_missing"))?;
            require(
                meta.uid() == 0 && meta.mode() & 0o022 == 0 && !meta.file_type().is_symlink(),
                "unsafe_vm_image",
            )?;
            require(
                if path == &self.root {
                    meta.is_dir()
                } else {
                    meta.is_file()
                },
                "invalid_vm_image",
            )?;
        }
        if matches!(self.accelerator, Accelerator::Kvm) {
            let device = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/kvm")
                .map_err(|_| Error("kvm_required"))?;
            require(
                device
                    .metadata()
                    .map_err(|_| Error("kvm_required"))?
                    .file_type()
                    .is_char_device(),
                "kvm_required",
            )?;
            // KVM_GET_API_VERSION: checking a real usable device, not just CPU flags.
            // KVM rejects a nonzero argument, including an omitted vararg register.
            require(
                unsafe { libc::ioctl(device.as_raw_fd(), 0xae00, 0 as libc::c_ulong) } == 12,
                "kvm_api_unavailable",
            )?;
        }
        Ok(())
    }

    /// A shared gateway pool VM reuses the gateway image with its own size
    /// ceiling and a fixed number of isolated cell NIC pairs.
    pub fn for_pool(&self, cells: u8, memory_mib: u32, cpus: u8) -> Result<Config> {
        require((1..=4).contains(&cells), "invalid_pool_cells")?;
        let result = Config {
            root: self.root.clone(),
            kernel: self.kernel.clone(),
            initrd: self.initrd.clone(),
            filesystem: self.filesystem.clone(),
            memory_mib,
            cpus,
            accelerator: self.accelerator,
            dynamic_memory: DynamicMemory { enabled: true, documents_keep_mib: 1024, free_page_reporting: true },
            pool_cells: cells,
            #[cfg(feature = "lab-emulation")]
            guest_early_console: self.guest_early_console,
        };
        result.validate()?;
        Ok(result)
    }

    pub fn start_agent(&self, token: &str, web_access: &str, tools: Tools) -> Result<()> {
        require(matches!(web_access, "strict" | "open"), "invalid_web_access")?;
        self.launch(Role::Session, true, false, false, true, false, false)?;
        let stream = UnixStream::connect(scope::path("/run/oblivion-session/token.sock"))
            .map_err(|_| Error("session_channel_unavailable"))?;
        crate::gateway::peer(&stream, scope::uid(VM_UID))?;
        crate::gateway::grant(token, Some(tools))?;
        let mut channel = Channel::new(&stream, Duration::from_secs(60));
        qmp(Role::Session, "cont")?;
        let mut ready = [0; 6];
        channel.read_exact(&mut ready).map_err(|_| Error("session_channel_failed"))?;
        require(&ready == b"token\n", "invalid_session_ready")?;
        channel.write_all(format!("{token}native\n{web_access}\n").as_bytes())
            .map_err(|_| Error("session_channel_failed"))?;
        channel.read_exact(&mut ready).map_err(|_| Error("session_channel_failed"))?;
        require(&ready == b"ready\n", "invalid_session_ready")?;
        self.apply_balloon(0);
        Ok(())
    }

    pub fn start_role(&self, role: Role) -> Result<()> {
        self.launch(role, false, false, false, false, false, false)
    }

    pub fn start_pool(&self, index: u8) -> Result<()> {
        require(index < 8, "invalid_pool_index")?;
        self.launch(Role::PoolGateway(index), false, false, false, false, false, false)
    }

    pub fn start_live_export(&self) -> Result<()> {
        self.launch(Role::Export, false, false, false, false, false, true)
    }

    pub fn start_documents(&self) -> Result<()> {
        self.start_offline(false, false)
    }

    pub fn start_agent_offline(&self) -> Result<()> {
        self.start_offline(true, false)
    }

    pub fn start_share(&self) -> Result<()> {
        self.start_offline(false, true)
    }

    fn start_offline(&self, native: bool, share: bool) -> Result<()> {
        self.launch(Role::Session, false, true, false, native, share, false)?;
        let stream = UnixStream::connect(&scope::path("/run/oblivion-session/ready.sock"))
            .map_err(|_| Error("session_channel_unavailable"))?;
        crate::gateway::peer(&stream, scope::uid(VM_UID))?;
        let mut channel = Channel::new(&stream, Duration::from_secs(60));
        // Connect before boot so the guest's readiness marker cannot be lost.
        // QEMU running alone does not mean the vault or power-key handler is ready.
        qmp(Role::Session, "cont")?;
        let mut ready = [0u8; 6];
        if let Err(error) = channel.read_exact(&mut ready) {
            // Look before the caller stops the VM: a report must tell a VM that
            // stopped or paused from a guest that never became ready.
            let closed = error.kind() == std::io::ErrorKind::UnexpectedEof;
            return Err(Error(documents_failure(closed, &observe_session())));
        }
        match &ready {
            b"ready\n" => {
                let target = if native {
                    0
                } else {
                    self.dynamic_memory.documents_target_mib(self.size(Role::Session)?.memory_mib)
                };
                self.apply_balloon(target);
                Ok(())
            }
            // documents-ready.sh reports a vault preparation that failed.
            b"vault\n" => Err(Error("documents_vault_failed")),
            _ => Err(Error("invalid_session_ready")),
        }
    }

    pub fn resize_session(&self, target: u64) -> Result<()> {
        self.launch(Role::Session, false, false, true, false, false, false)?;
        let stream = UnixStream::connect(&scope::path("/run/oblivion-session/ready.sock"))
            .map_err(|_| Error("session_channel_unavailable"))?;
        crate::gateway::peer(&stream, scope::uid(VM_UID))?;
        let mut channel = Channel::new(&stream, Duration::from_secs(1200));
        qmp(Role::Session, "cont")?;
        let mut result = [0u8; 16];
        channel
            .read_exact(&mut result)
            .map_err(|_| Error("session_resize_failed"))?;
        let device = u64::from_be_bytes(result[..8].try_into().unwrap());
        let filesystem = u64::from_be_bytes(result[8..].try_into().unwrap());
        // resize.py reports which step failed in place of the sizes.
        if device == 0 {
            return Err(Error(match filesystem {
                1 | 3 => "session_filesystem_check_failed",
                2 => "session_filesystem_resize_failed",
                4 => "session_resize_incomplete",
                _ => "session_resize_failed",
            }));
        }
        require(
            oblivion_host::volume::resized(target, device, filesystem),
            "session_resize_failed",
        )?;
        self.apply_balloon(0);
        Ok(())
    }

    /// Best-effort dynamic memory policy. The device is optional: a QEMU
    /// without virtio-balloon, or a monitor that rejects the command, keeps
    /// the fixed-memory behaviour of the VM that is already running.
    fn apply_balloon(&self, target_mib: u32) {
        if !self.dynamic_memory.enabled {
            return;
        }
        let _ = qmp_arguments(
            Role::Session,
            "balloon",
            json!({"value": u64::from(target_mib) * 1024 * 1024}),
        );
    }

    fn launch(&self, role: Role, network: bool, documents: bool, resize: bool, native: bool, share: bool, live_export: bool) -> Result<()> {
        let size = self.size(role)?;
        // A Safe that runs agents reads the desktop's copy of the clients that
        // Oblivion may not ship. It holds public packages only, so every Safe
        // may read it and none may write it. Each Safe checks the SHA-512.
        let clients = if matches!(role, Role::Session) && native {
            let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
            client_copy(std::path::Path::new("/sys"), &cmdline).filter(|device| {
                fs::set_permissions(device, fs::Permissions::from_mode(0o444)).is_ok()
            })
        } else {
            None
        };
        require(!share || matches!(role, Role::Session) && documents && !network && !resize && !native, "invalid_share_launch")?;
        if matches!(role, Role::OnionUplink) {
            require(!network && !documents && !resize, "invalid_onion_launch")?;
            return self.launch_onion_uplink();
        }
        require(stopped_role(role)?, "vm_already_running")?;
        if matches!(role, Role::Session) {
            let device = fs::metadata(scope::path(DEVICE)).map_err(|_| Error("session_device_missing"))?;
            require(
                device.file_type().is_block_device(),
                "invalid_session_device",
            )?;
            unsafe {
                require(
                    libc::chown(std::ffi::CString::new(scope::path(DEVICE)).unwrap().as_ptr(), scope::uid(VM_UID), scope::uid(VM_UID)) == 0,
                    "device_owner_failed",
                )?;
            }
        }
        let mut args = vec![
            "--quiet".to_owned(),
            "--collect".to_owned(),
            format!("--unit={}", role.name()),
            format!("--description=Oblivion isolated {}", role.name()),
            "--service-type=exec".to_owned(),
        ];
        let properties = vec![
            format!("User={}", role.uid()),
            format!("Group={}", role.uid()),
            "UMask=0077".to_owned(),
            format!("RootDirectory={}", self.root.display()),
            format!(
                "BindReadOnlyPaths={}:/kernel {}:/initrd {}:/root.squashfs",
                self.kernel.display(),
                self.initrd.display(),
                self.filesystem.display()
            ),
            format!("RuntimeDirectory={}", role.name()),
            "RuntimeDirectoryMode=0700".to_owned(),
            format!("ReadWritePaths={}", role.runtime()),
            "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=32M".to_owned(),
            "PrivateDevices=yes".to_owned(),
            format!(
                "PrivateNetwork={}",
                if !matches!(role, Role::Gateway | Role::PoolGateway(_)) {
                    "yes"
                } else {
                    "no"
                }
            ),
            format!(
                "RestrictAddressFamilies={}",
                if !matches!(role, Role::Gateway | Role::PoolGateway(_)) {
                    "AF_UNIX"
                } else {
                    "AF_UNIX AF_INET"
                }
            ),
            "ProtectSystem=strict".to_owned(),
            "ProtectHome=yes".to_owned(),
            "ProtectProc=invisible".to_owned(),
            "ProcSubset=pid".to_owned(),
            "ProtectKernelTunables=yes".to_owned(),
            "ProtectKernelModules=yes".to_owned(),
            "ProtectKernelLogs=yes".to_owned(),
            "ProtectControlGroups=yes".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
            "CapabilityBoundingSet=".to_owned(),
            "RestrictSUIDSGID=yes".to_owned(),
            "LockPersonality=yes".to_owned(),
            "LimitCORE=0".to_owned(),
            "StandardOutput=null".to_owned(),
            if cfg!(feature = "lab-emulation") {
                "StandardError=journal"
            } else {
                "StandardError=null"
            }
            .to_owned(),
            "KillMode=control-group".to_owned(),
            "TimeoutStopSec=5".to_owned(),
            "SendSIGKILL=yes".to_owned(),
            "Restart=no".to_owned(),
            "TasksMax=256".to_owned(),
            format!("MemoryMax={}M", size.memory_mib + 512),
            "MemorySwapMax=0".to_owned(),
        ];
        args.extend(
            properties
                .into_iter()
                .map(|property| format!("--property={property}")),
        );
        if matches!(role, Role::Session) {
            args.extend([
                // When the computer shuts down, the controller's ExecStopPost
                // lets this Safe save its files before anything stops its VM.
                // That cleanup must signal the VM: a stop job would wait for
                // the controller to finish and deadlock verified recovery.
                "--property=Before=oblivion-controller.service".to_owned(),
                format!("--property=BindPaths={DEVICE}:/dev/oblivion-session"),
                format!("--property=DeviceAllow={DEVICE} rw"),
            ]);
        }
        if let Some(device) = &clients {
            args.extend([
                format!("--property=BindReadOnlyPaths={}:/dev/oblivion-clients", device.display()),
                format!("--property=DeviceAllow={} r", device.display()),
            ]);
        }
        if matches!(role, Role::Gateway) {
            // No ordering dependency: the owner's ExecStopPost waits for this
            // VM, so Before=owner/controller would deadlock their stop jobs.
            args.push("--property=BindsTo=oblivion-gateway-host.service".to_owned());
        }
        if matches!(role, Role::PoolGateway(_)) {
            // The controller-level pool owner stops all pool VMs when it stops.
            args.push("--property=BindsTo=oblivion-gateway-pool.service".to_owned());
        }
        if matches!(role, Role::OnionGateway | Role::OnionFile) {
            // The owner waits for cleanup; adding Before=owner would deadlock
            // its ExecStopPost, as with the existing model gateway lifecycle.
            args.push(format!(
                "--property=BindsTo={}",
                oblivion_host::onion_vm::OWNER
            ));
            args.push("--property=RestrictNamespaces=yes".into());
            args.push("--property=PrivatePIDs=yes".into());
            let source = if matches!(role, Role::OnionGateway) {
                prepare_onion_wire(
                    Role::OnionUplink,
                    "network.sock",
                    scope::uid(oblivion_host::onion_vm::GATEWAY_UID),
                )?
            } else {
                prepare_onion_wire(
                    Role::OnionGateway,
                    "inside.sock",
                    scope::uid(oblivion_host::onion_vm::FILE_UID),
                )?
            };
            args.push(format!(
                "--property=BindReadOnlyPaths={source}:{}/{}",
                role.runtime(),
                if matches!(role, Role::OnionGateway) {
                    "uplink.sock"
                } else {
                    "network.sock"
                }
            ));
        }
        if matches!(role, Role::Import) {
            args.extend([
                "--property=BindsTo=oblivion-transfer-host.service".to_owned(),
                format!("--property=BindReadOnlyPaths={IMPORT_DEVICE}:/dev/oblivion-import"),
                format!("--property=DeviceAllow={IMPORT_DEVICE} r"),
            ]);
        }
        if matches!(role, Role::Export) {
            args.extend([
                "--property=BindsTo=oblivion-transfer-host.service".to_owned(),
                format!("--property=BindPaths={EXPORT_DEVICE}:/dev/oblivion-export"),
                format!("--property=DeviceAllow={EXPORT_DEVICE} rw"),
            ]);
        }
        if network {
            let source = if crate::gateway::pooled() {
                crate::gateway::pool_inside_socket()?
            } else {
                "/run/oblivion-gateway-vm/inside.sock".to_owned()
            };
            args.push(format!("--property=BindReadOnlyPaths={source}:/run/oblivion-session/network.sock"));
        }
        if matches!(self.accelerator, Accelerator::Kvm) {
            args.extend([
                "--property=BindPaths=/dev/kvm".to_owned(),
                "--property=DeviceAllow=/dev/kvm rw".to_owned(),
                "--property=SupplementaryGroups=kvm".to_owned(),
            ]);
        }
        let (binary, machine, uart) = if cfg!(target_arch = "aarch64") {
            ("/usr/bin/qemu-system-aarch64", "virt", "ttyAMA0")
        } else {
            ("/usr/bin/qemu-system-x86_64", "q35", "ttyS0")
        };
        // Safe and gateway guests report free pages to the host. Only the Safe
        // has a Documents balloon target; the gateway keeps its configured RAM.
        let balloon = if self.dynamic_memory.enabled
            && matches!(role, Role::Session | Role::Gateway | Role::PoolGateway(_))
        {
            balloon_device(binary, self.dynamic_memory.free_page_reporting)
        } else {
            None
        };
        let console = if matches!(role, Role::Session) {
            "hvc0"
        } else {
            uart
        };
        let serial = if !matches!(role, Role::Session) && cfg!(feature = "lab-emulation") {
            format!("unix:{}/console.sock,server=on,wait=off", role.runtime())
        } else { "null".to_owned() };
        let logging = format!("console={console} quiet loglevel=0 systemd.show_status=false");
        // The Safe's own advice differs for RAM-only storage, which cannot grow.
        let ram = matches!(role, Role::Session) && crate::storage::ephemeral_session()?;
        #[cfg(feature = "lab-emulation")]
        let (serial, logging) = if self.guest_early_console && matches!(role, Role::Session) {
            let earlycon = if cfg!(target_arch = "aarch64") { "pl011,mmio32,0x09000000" } else { "uart8250,io,0x3f8,115200" };
            (
                format!("unix:{}/early.sock,server=on,wait=off", role.runtime()),
                format!("console=hvc0 console={uart},115200 earlycon={earlycon} loglevel=7 systemd.show_status=true"),
            )
        } else { (serial, logging) };
        let (accelerator, cpu) = match self.accelerator {
            Accelerator::Kvm => ("kvm", "host"),
            #[cfg(feature = "lab-emulation")]
            Accelerator::Tcg => (
                "tcg",
                if cfg!(target_arch = "aarch64") {
                    "cortex-a72"
                } else {
                    "max"
                },
            ),
        };
        args.extend([
            binary.to_owned(), "-machine".to_owned(), format!("{machine},dump-guest-core=off,mem-merge=off"),
            "-accel".to_owned(), accelerator.to_owned(), "-cpu".to_owned(), cpu.to_owned(),
            "-m".to_owned(), size.memory_mib.to_string(), "-smp".to_owned(), size.cpus.to_string(),
            "-nodefaults".to_owned(), "-no-reboot".to_owned(), "-display".to_owned(), "none".to_owned(),
            "-monitor".to_owned(), "none".to_owned(), "-nic".to_owned(), "none".to_owned(),
            "-object".to_owned(), "rng-random,filename=/dev/urandom,id=rng".to_owned(),
            "-device".to_owned(), "virtio-rng-pci,rng=rng".to_owned(),
            "-sandbox".to_owned(), "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny".to_owned(),
            "-qmp".to_owned(), format!("unix:{}/qmp.sock,server=on,wait=off", role.runtime()),
            // Diagnostic UARTs exist only in the laboratory binary. Production
            // has no guest_early_console field and rejects that configuration.
            "-serial".to_owned(), serial,
            "-kernel".to_owned(), "/kernel".to_owned(), "-initrd".to_owned(), "/initrd".to_owned(),
            "-append".to_owned(), format!("root=/dev/vda ro rootfstype=squashfs {logging} panic=-1{}{}{}{}{}{}{}{}", if network { " oblivion.network=1" } else { "" }, if documents { " oblivion.documents=1" } else { "" }, if resize { " oblivion.resize=1" } else { "" }, if native { " oblivion.native=1" } else { "" }, if share { " oblivion.share=1" } else { "" }, if live_export { " oblivion.live-export=1" } else { "" }, if ram { " oblivion.ram=1" } else { "" }, if let Role::PoolGateway(_) = role { format!(" oblivion.pool={}", self.pool_cells) } else { String::new() }),
            "-drive".to_owned(), "file=/root.squashfs,format=raw,if=none,id=root,readonly=on".to_owned(),
            "-device".to_owned(), "virtio-blk-pci,drive=root,serial=oblivion-root".to_owned(),
        ]);
        if matches!(role, Role::Session) {
            args.extend([
                "-device".to_owned(),
                "virtio-serial-pci,id=oblivion-serial".to_owned(),
                // The kernel console is separate from dynamically attached
                // native-agent and workspace streams.
                "-chardev".to_owned(),
                "socket,id=console,path=/run/oblivion-session/console.sock,server=on,wait=off"
                    .to_owned(),
                "-device".to_owned(),
                "virtconsole,chardev=console,bus=oblivion-serial.0,name=oblivion.console"
                    .to_owned(),
                "-drive".to_owned(),
                "file=/dev/oblivion-session,format=raw,if=none,id=vault,cache=none".to_owned(),
                "-device".to_owned(),
                "virtio-blk-pci,drive=vault,serial=oblivion-vault".to_owned(),
            ]);
            args.extend(
                oblivion_host::onion_vm::session_lifetime(std::path::Path::new(&role.runtime()))
                    .map_err(Error)?,
            );
            if native {
                args.extend([
                    "-chardev".to_owned(),
                    "socket,id=safe-tools,path=/run/oblivion-session/safe-tools.sock,server=on,wait=off".to_owned(),
                    "-device".to_owned(),
                    "virtserialport,chardev=safe-tools,bus=oblivion-serial.0,name=oblivion.safe-tools".to_owned(),
                ]);
            }
            if clients.is_some() {
                // After the vault, so the vault stays /dev/vdb in the Safe.
                args.extend([
                    "-drive".to_owned(),
                    "file=/dev/oblivion-clients,format=raw,if=none,id=clients,readonly=on".to_owned(),
                    "-device".to_owned(),
                    format!("virtio-blk-pci,drive=clients,serial={CLIENT_SERIAL}"),
                ]);
            }
        }
        if let Some(device) = balloon {
            args.extend(["-device".to_owned(), device]);
        }
        if matches!(role, Role::Import) {
            args.extend([
                "-S".to_owned(),
                "-device".to_owned(),
                "virtio-serial-pci".to_owned(),
                "-drive".to_owned(),
                "file=/dev/oblivion-import,format=raw,if=none,id=source,readonly=on,cache=none"
                    .to_owned(),
                "-device".to_owned(),
                "virtio-blk-pci,drive=source,serial=oblivion-import".to_owned(),
                "-chardev".to_owned(),
                "socket,id=copy,path=/run/oblivion-import-vm/copy.sock,server=on,wait=off"
                    .to_owned(),
                "-device".to_owned(),
                "virtserialport,chardev=copy,name=oblivion.import".to_owned(),
            ]);
        }
        if matches!(role, Role::Export) {
            args.extend([
                "-S".to_owned(),
                "-device".to_owned(),
                "virtio-serial-pci".to_owned(),
                "-drive".to_owned(),
                "file=/dev/oblivion-export,format=raw,if=none,id=destination,cache=none".to_owned(),
                "-device".to_owned(),
                "virtio-blk-pci,drive=destination,serial=oblivion-export".to_owned(),
                "-chardev".to_owned(),
                "socket,id=copy,path=/run/oblivion-export-vm/copy.sock,server=on,wait=off"
                    .to_owned(),
                "-device".to_owned(),
                "virtserialport,chardev=copy,name=oblivion.export".to_owned(),
            ]);
            if live_export {
                args.extend([
                    "-chardev".to_owned(),
                    "socket,id=export-proof,path=/run/oblivion-export-vm/proof.sock,server=on,wait=off".to_owned(),
                    "-device".to_owned(),
                    "virtserialport,chardev=export-proof,name=oblivion.export-proof".to_owned(),
                ]);
            }
        }
        if matches!(role, Role::Gateway) {
            // Connect the private control channel before the guest opens its
            // virtio port. No secret is part of QEMU's command line or files.
            args.extend([
                "-S".to_owned(),
                "-device".to_owned(),
                "virtio-serial-pci".to_owned(),
                "-chardev".to_owned(),
                format!(
                    "socket,id=control,path={}/control.sock,server=on,wait=off",
                    role.runtime()
                ),
                "-device".to_owned(),
                "virtserialport,chardev=control,name=oblivion.gateway".to_owned(),
                "-netdev".to_owned(),
                format!(
                    "stream,id=inside,server=on,addr.type=unix,addr.path={}/inside.sock",
                    role.runtime()
                ),
                "-device".to_owned(),
                "virtio-net-pci,netdev=inside,mac=52:54:00:6f:00:01,romfile=".to_owned(),
                "-netdev".to_owned(),
                "user,id=outside,ipv6=off".to_owned(),
                "-device".to_owned(),
                "virtio-net-pci,netdev=outside,mac=52:54:00:6f:00:02,romfile=".to_owned(),
            ]);
        }
        if let Role::PoolGateway(index) = role {
            require(index < 8, "invalid_pool_index")?;
            args.extend([
                "-S".to_owned(),
                "-device".to_owned(),
                "virtio-serial-pci,id=oblivion-pool-serial".to_owned(),
            ]);
            // Q35 does not allow hotplugging devices directly on pcie.0.
            // Each cell pair owns two root ports so its NICs can be removed
            // and recreated with a fresh generation through QMP.
            for cell in 0..self.pool_cells {
                for (offset, kind) in ["inside", "outside"].into_iter().enumerate() {
                    let port = 1 + cell * 2 + offset as u8;
                    let port_id = match kind {
                        "inside" => format!("rpc{cell}in"),
                        _ => format!("rpc{cell}out"),
                    };
                    args.extend([
                        "-device".to_owned(),
                        format!("pcie-root-port,id={port_id},bus=pcie.0,addr=0x{:x},chassis={port},slot={port}", port + 15),
                    ]);
                }
            }
            for cell in 0..self.pool_cells {
                for kind in ["inside", "outside"] {
                    let id = if kind == "inside" { format!("pin{cell}") } else { format!("pout{cell}") };
                    let mac = pool_mac(cell, 0, kind == "outside");
                    let bus = if kind == "inside" { format!("rpc{cell}in") } else { format!("rpc{cell}out") };
                    if kind == "inside" {
                        args.extend([
                            "-netdev".to_owned(),
                            format!("stream,id={id},server=on,addr.type=unix,addr.path={}/in-{cell}-0.sock", role.runtime()),
                            "-device".to_owned(),
                            format!("virtio-net-pci,id={id}d,netdev={id},mac={mac},romfile=,bus={bus}"),
                        ]);
                    } else {
                        args.extend([
                            "-netdev".to_owned(),
                            format!("user,id={id},ipv6=off"),
                            "-device".to_owned(),
                            format!("virtio-net-pci,id={id}d,netdev={id},mac={mac},romfile=,bus={bus}"),
                        ]);
                    }
                }
                args.extend([
                    "-chardev".to_owned(),
                    format!("socket,id=control{cell},path={}/control-{cell}.sock,server=on,wait=off", role.runtime()),
                    "-device".to_owned(),
                    format!("virtserialport,chardev=control{cell},bus=oblivion-pool-serial.0,name=oblivion.gateway.{cell}"),
                ]);
            }
        }
        if matches!(role, Role::OnionGateway | Role::OnionFile) {
            require(!network && !documents && !resize, "invalid_onion_launch")?;
            args.extend(
                if matches!(role, Role::OnionGateway) {
                    oblivion_host::onion_vm::Kind::Gateway
                } else {
                    oblivion_host::onion_vm::Kind::File
                }
                .arguments(std::path::Path::new(&role.runtime()))
                .map_err(Error)?,
            );
        }
        if documents || resize {
            args.extend([
                "-S".to_owned(),
                "-chardev".to_owned(),
                "socket,id=ready,path=/run/oblivion-session/ready.sock,server=on,wait=off"
                    .to_owned(),
                "-device".to_owned(),
                format!(
                    "virtserialport,chardev=ready,bus=oblivion-serial.0,name=oblivion.{}",
                    if resize { "resize" } else { "documents" }
                ),
            ]);
        }
        if network {
            args.extend([
                "-S".to_owned(),
                "-chardev".to_owned(), "socket,id=token,path=/run/oblivion-session/token.sock,server=on,wait=off".to_owned(),
                "-device".to_owned(), "virtserialport,chardev=token,name=oblivion.session".to_owned(),
                "-netdev".to_owned(), "stream,id=inside,server=off,addr.type=unix,addr.path=/run/oblivion-session/network.sock,reconnect-ms=0".to_owned(),
                "-device".to_owned(), "virtio-net-pci,netdev=inside,mac=52:54:00:6f:00:03,romfile=".to_owned(),
            ]);
        }
        start_command(role, &args)
    }

    fn launch_onion_uplink(&self) -> Result<()> {
        let role = Role::OnionUplink;
        require(stopped_role(role)?, "vm_already_running")?;
        let mut args = vec![
            "--quiet".into(),
            "--collect".into(),
            format!("--unit={}", role.name()),
            "--service-type=exec".into(),
        ];
        args.extend(
            [
                format!("User={}", scope::uid(GATEWAY_UID)),
                format!("Group={}", scope::uid(GATEWAY_UID)),
                format!("RootDirectory={}", self.root.display()),
                format!("RuntimeDirectory={}", role.name()),
                "RuntimeDirectoryMode=0700".into(),
                format!("ReadWritePaths={}", role.runtime()),
                format!("BindsTo={}", oblivion_host::onion_vm::OWNER),
                "UMask=0077".into(),
                "PrivateDevices=yes".into(),
                "PrivateNetwork=no".into(),
                "PrivatePIDs=yes".into(),
                "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=16M".into(),
                "RestrictAddressFamilies=AF_UNIX AF_INET".into(),
                "ProtectSystem=strict".into(),
                "ProtectHome=yes".into(),
                "ProtectProc=invisible".into(),
                "ProcSubset=pid".into(),
                "ProtectKernelTunables=yes".into(),
                "ProtectKernelModules=yes".into(),
                "ProtectKernelLogs=yes".into(),
                "ProtectControlGroups=yes".into(),
                "NoNewPrivileges=yes".into(),
                "CapabilityBoundingSet=".into(),
                "RestrictNamespaces=yes".into(),
                "RestrictSUIDSGID=yes".into(),
                "LockPersonality=yes".into(),
                "LimitCORE=0".into(),
                "MemorySwapMax=0".into(),
                "MemoryMax=128M".into(),
                "TasksMax=32".into(),
                "KillMode=control-group".into(),
                "TimeoutStopSec=5".into(),
                "SendSIGKILL=yes".into(),
                "StandardInput=null".into(),
                "StandardOutput=null".into(),
                "StandardError=null".into(),
                "Restart=no".into(),
            ]
            .into_iter()
            .map(|value| format!("--property={value}")),
        );
        args.push(
            if cfg!(target_arch = "aarch64") {
                "/usr/bin/qemu-system-aarch64"
            } else {
                "/usr/bin/qemu-system-x86_64"
            }
            .into(),
        );
        args.extend(
            oblivion_host::onion_uplink::arguments(std::path::Path::new(&role.runtime()))
                .map_err(Error)?,
        );
        start_command(role, &args)
    }
}

/// Find the desktop's read-only client disk. Anything else is not attached,
/// and a Safe then downloads its client through its own network. Apple
/// Virtualization and QEMU name the disk with a virtio serial. Hyper-V SCSI has
/// none, so the Windows runtime attaches it at LUN 2 of the controller that the
/// runtime id pins, the controller runtime-prepare.py takes LUN 1 from.
fn client_copy(sysfs: &std::path::Path, cmdline: &str) -> Option<PathBuf> {
    let parameter = |name: &str| {
        let mut values = cmdline
            .split_whitespace()
            .filter_map(|value| value.strip_prefix(name));
        values.next().filter(|_| values.next().is_none())
    };
    if parameter("oblivion.runtime-backend=") == Some("hcs-hyperv") {
        return hyperv_client_copy(sysfs, parameter("oblivion.runtime-id=")?);
    }
    let mut found = None;
    for entry in fs::read_dir(sysfs.join("class/block")).ok()?.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
        let Ok(disk) = fs::canonicalize(entry.path()) else { continue };
        if !fs::read_to_string(disk.join("serial")).is_ok_and(|value| value.trim() == CLIENT_SERIAL) {
            continue;
        }
        let virtio_block = disk.ancestors().any(|device| {
            fs::read_link(device.join("driver")).is_ok_and(|link| link.ends_with("virtio_blk"))
        });
        let whole = name.strip_prefix("vd").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_lowercase())
        }) && !disk.join("partition").exists();
        if found.is_some()
            || !virtio_block
            || !whole
            || !fs::read_to_string(disk.join("ro")).is_ok_and(|value| value.trim() == "1")
        {
            return None;
        }
        found = Some(PathBuf::from("/dev").join(name));
    }
    found
}

/// The whole read-only disk at H:0:0:2 under the hv_storvsc controller whose
/// VMBus instance is the runtime id, exactly one, or none at all.
fn hyperv_client_copy(sysfs: &std::path::Path, runtime_id: &str) -> Option<PathBuf> {
    const SCSI_CLASS: &str = "{ba6163d9-04a1-4d29-b605-72e2ffb1dc7f}";
    if runtime_id.len() != 32
        || !runtime_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let id = runtime_id;
    let guid = format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    );
    let text = |path: PathBuf| {
        fs::read_to_string(path)
            .ok()
            .map(|value| value.trim().to_owned())
    };
    let controller = fs::canonicalize(sysfs.join("bus/vmbus/devices").join(&guid)).ok()?;
    if text(controller.join("device_id"))? != format!("{{{guid}}}")
        || text(controller.join("class_id"))? != SCSI_CLASS
        || fs::canonicalize(controller.join("driver")).ok()?
            != fs::canonicalize(sysfs.join("bus/vmbus/drivers/hv_storvsc")).ok()?
    {
        return None;
    }
    let mut found = None;
    for entry in fs::read_dir(sysfs.join("class/block")).ok()?.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.strip_prefix("sd").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_lowercase())
        }) {
            continue;
        }
        let (Ok(disk), Ok(scsi)) = (
            fs::canonicalize(entry.path()),
            fs::canonicalize(entry.path().join("device")),
        ) else {
            continue;
        };
        let Some(host) = scsi
            .file_name()
            .and_then(|value| value.to_str()?.strip_suffix(":0:0:2"))
        else {
            continue;
        };
        let target = scsi.parent()?;
        if host.is_empty()
            || !host.bytes().all(|byte| byte.is_ascii_digit())
            || target.file_name()?.to_str()? != format!("target{host}:0:0")
            || target.parent()?.file_name()?.to_str()? != format!("host{host}")
            || target.parent()?.parent()? != controller
        {
            continue;
        }
        if found.is_some()
            || disk != scsi.join("block").join(&name)
            || disk.join("partition").exists()
            || text(scsi.join("type")).as_deref() != Some("0")
            || text(disk.join("ro")).as_deref() != Some("1")
        {
            return None;
        }
        found = Some(PathBuf::from("/dev").join(name));
    }
    found
}

#[cfg(test)]
mod client_copy_tests {
    use super::*;

    const VIRTIO: &str = "boot=live oblivion.runtime=1 oblivion.runtime-backend=qemu-kvm oblivion.runtime-id=00112233445566778899aabbccddeeff";
    const HYPERV: &str = "boot=live oblivion.runtime=1 oblivion.runtime-backend=hcs-hyperv oblivion.runtime-id=00112233445566778899aabbccddeeff";
    const CONTROLLER: &str = "00112233-4455-6677-8899-aabbccddeeff";

    fn disk(sysfs: &std::path::Path, name: &str, serial: &str, read_only: &str, driver: &str) {
        let device = sysfs.join("devices/pci0000:00").join(format!("virtio-{name}"));
        let block = device.join("block").join(name);
        fs::create_dir_all(&block).unwrap();
        fs::create_dir_all(sysfs.join("bus/virtio/drivers").join(driver)).unwrap();
        std::os::unix::fs::symlink(sysfs.join("bus/virtio/drivers").join(driver), device.join("driver")).unwrap();
        fs::write(block.join("serial"), format!("{serial}\n")).unwrap();
        fs::write(block.join("ro"), format!("{read_only}\n")).unwrap();
        fs::create_dir_all(sysfs.join("class/block")).unwrap();
        std::os::unix::fs::symlink(&block, sysfs.join("class/block").join(name)).unwrap();
    }

    fn sysfs(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("oblivion-client-copy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// A Hyper-V storvsc controller as Linux shows it: the same layout as the
    /// Sysfs fixture in tests/native-runtime.py.
    fn controller(sysfs: &std::path::Path, instance: &str, driver: &str) -> PathBuf {
        let device = sysfs.join("devices/platform/VMBUS:00").join(instance);
        fs::create_dir_all(&device).unwrap();
        fs::create_dir_all(sysfs.join("bus/vmbus/drivers").join(driver)).unwrap();
        fs::create_dir_all(sysfs.join("bus/vmbus/devices")).unwrap();
        std::os::unix::fs::symlink(&device, sysfs.join("bus/vmbus/devices").join(instance))
            .unwrap();
        std::os::unix::fs::symlink(
            sysfs.join("bus/vmbus/drivers").join(driver),
            device.join("driver"),
        )
        .unwrap();
        fs::write(
            device.join("class_id"),
            "{ba6163d9-04a1-4d29-b605-72e2ffb1dc7f}\n",
        )
        .unwrap();
        fs::write(device.join("device_id"), format!("{{{instance}}}\n")).unwrap();
        device
    }

    fn scsi_disk(
        sysfs: &std::path::Path,
        controller: &std::path::Path,
        name: &str,
        host: u32,
        lun: u32,
        read_only: &str,
        kind: &str,
    ) {
        let scsi = controller.join(format!("host{host}/target{host}:0:0/{host}:0:0:{lun}"));
        let block = scsi.join("block").join(name);
        fs::create_dir_all(&block).unwrap();
        fs::write(scsi.join("type"), format!("{kind}\n")).unwrap();
        std::os::unix::fs::symlink(&scsi, block.join("device")).unwrap();
        fs::write(block.join("ro"), format!("{read_only}\n")).unwrap();
        fs::create_dir_all(sysfs.join("class/block")).unwrap();
        std::os::unix::fs::symlink(&block, sysfs.join("class/block").join(name)).unwrap();
    }

    #[test]
    fn only_one_whole_read_only_virtio_disk_is_the_client_copy() {
        let root = sysfs("valid");
        assert_eq!(client_copy(&root, VIRTIO), None);
        disk(&root, "vda", "oblivion-root", "1", "virtio_blk");
        disk(&root, "vdb", "", "0", "virtio_blk");
        assert_eq!(client_copy(&root, VIRTIO), None);
        disk(&root, "vdc", CLIENT_SERIAL, "1", "virtio_blk");
        assert_eq!(client_copy(&root, VIRTIO), Some(PathBuf::from("/dev/vdc")));
        assert_eq!(client_copy(&root, ""), Some(PathBuf::from("/dev/vdc")));
        // A Hyper-V runtime never takes a disk by its serial.
        assert_eq!(client_copy(&root, HYPERV), None);
        disk(&root, "vdd", CLIENT_SERIAL, "1", "virtio_blk");
        assert_eq!(client_copy(&root, VIRTIO), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_writable_or_foreign_disk_is_not_attached() {
        for (name, read_only, driver) in [("vdc", "0", "virtio_blk"), ("sda", "1", "virtio_blk"), ("vdc", "1", "nvme")] {
            let root = sysfs(&format!("{name}-{read_only}-{driver}"));
            disk(&root, name, CLIENT_SERIAL, read_only, driver);
            assert_eq!(
                client_copy(&root, VIRTIO),
                None,
                "{name} {read_only} {driver}"
            );
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn hyperv_takes_only_the_read_only_lun_2_of_the_pinned_controller() {
        let root = sysfs("hyperv");
        let pinned = controller(&root, CONTROLLER, "hv_storvsc");
        scsi_disk(&root, &pinned, "sdb", 0, 1, "0", "0"); // The runtime's data disk.
        assert_eq!(client_copy(&root, HYPERV), None);
        // Any sd name: the address decides, as for the data disk.
        scsi_disk(&root, &pinned, "sdaa", 0, 2, "1", "0");
        assert_eq!(client_copy(&root, HYPERV), Some(PathBuf::from("/dev/sdaa")));
        // The same disk on another backend is not a virtio client disk.
        assert_eq!(client_copy(&root, VIRTIO), None);
        let other = HYPERV.replace(
            "00112233445566778899aabbccddeeff",
            "10112233445566778899aabbccddeeff",
        );
        assert_eq!(client_copy(&root, &other), None);
        assert_eq!(
            client_copy(
                &root,
                &format!("{HYPERV} oblivion.runtime-id=00112233445566778899aabbccddeeff")
            ),
            None
        );
        // Other LUNs and other controllers are ignored.
        scsi_disk(&root, &pinned, "sdd", 0, 3, "1", "0");
        let foreign = controller(&root, "ffffffff-4455-6677-8899-aabbccddeeff", "hv_storvsc");
        scsi_disk(&root, &foreign, "sde", 1, 2, "1", "0");
        assert_eq!(client_copy(&root, HYPERV), Some(PathBuf::from("/dev/sdaa")));
        // Two disks at LUN 2 of the pinned controller: neither is attached.
        scsi_disk(&root, &pinned, "sdf", 2, 2, "1", "0");
        assert_eq!(client_copy(&root, HYPERV), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hyperv_rejects_a_writable_non_disk_or_unpinned_lun_2() {
        for case in ["writable", "cdrom", "driver", "class"] {
            let root = sysfs(&format!("hyperv-{case}"));
            let pinned = controller(
                &root,
                CONTROLLER,
                if case == "driver" {
                    "hv_netvsc"
                } else {
                    "hv_storvsc"
                },
            );
            if case == "class" {
                fs::write(
                    pinned.join("class_id"),
                    "{00000000-0000-0000-0000-000000000001}\n",
                )
                .unwrap();
            }
            scsi_disk(
                &root,
                &pinned,
                "sdc",
                0,
                2,
                if case == "writable" { "0" } else { "1" },
                if case == "cdrom" { "5" } else { "0" },
            );
            assert_eq!(client_copy(&root, HYPERV), None, "{case}");
            fs::remove_dir_all(&root).unwrap();
        }
    }
}

/// Virtio-balloon is probed once per launch. `free-page-reporting=on` lets the
/// guest return free and page-cache pages proactively; an older QEMU that
/// lacks the property still gets a plain balloon, and a QEMU without the
/// device keeps the fixed-memory path.
fn balloon_device(binary: &str, free_page_reporting: bool) -> Option<String> {
    let output = Command::new(binary)
        .args(["-device", "virtio-balloon-pci,help"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let help = String::from_utf8_lossy(&output.stdout);
    Some(balloon_device_from_help(&help, free_page_reporting))
}

fn balloon_device_from_help(help: &str, free_page_reporting: bool) -> String {
    if free_page_reporting && help.contains("free-page-reporting") {
        "virtio-balloon-pci,free-page-reporting=on".to_owned()
    } else {
        "virtio-balloon-pci".to_owned()
    }
}

fn start_command(role: Role, args: &[String]) -> Result<()> {
    let args: Vec<_> = args.iter().map(|value| scope::wire(value)).collect();
    execute("/usr/bin/systemd-run", &args)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if stopped_role(role)? {
            return Err(Error("vm_start_failed"));
        }
        if PathBuf::from(role.runtime()).join("qmp.sock").exists() {
            qmp(role, "query-status")?;
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(Error("vm_start_timeout"))
}

fn prepare_onion_wire(role: Role, name: &str, group: u32) -> Result<String> {
    require(state_role(role)? == "active", "onion_network_unavailable")?;
    let path = PathBuf::from(role.runtime()).join(name);
    let metadata = fs::symlink_metadata(&path).map_err(|_| Error("onion_network_unavailable"))?;
    require(
        metadata.file_type().is_socket()
            && metadata.uid() == role.uid()
            && metadata.mode() & 7 == 0,
        "unsafe_onion_network",
    )?;
    let text = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| Error("invalid_vm_path"))?;
    require(
        unsafe { libc::chown(text.as_ptr(), role.uid(), group) } == 0,
        "onion_network_unavailable",
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))
        .map_err(|_| Error("onion_network_unavailable"))?;
    Ok(path.to_str().ok_or(Error("invalid_vm_path"))?.into())
}

/// What the host could see of a session VM whose guest did not report ready.
#[derive(Debug)]
enum Observed {
    Stopped,
    Status(String),
    Unknown,
}

fn observe_session() -> Observed {
    match stopped() {
        Ok(true) => return Observed::Stopped,
        Ok(false) => {}
        Err(_) => return Observed::Unknown,
    }
    qmp(Role::Session, "query-status")
        .ok()
        .and_then(|value| {
            value
                .get("return")?
                .get("status")?
                .as_str()
                .map(str::to_owned)
        })
        .map_or(Observed::Unknown, Observed::Status)
}

/// One code per failure point of an offline start. Each still means the Safe
/// did not finish starting; the code says where it stopped.
fn documents_failure(closed: bool, observed: &Observed) -> &'static str {
    match observed {
        Observed::Stopped => "documents_vm_exited",
        Observed::Status(status) => match status.as_str() {
            // QEMU and the guest run, but the guest never wrote its marker.
            "running" if closed => "documents_channel_closed",
            "running" => "documents_guest_not_ready",
            // The host could not read or write the vault: QEMU paused the VM.
            "io-error" => "documents_vm_io_error",
            "guest-panicked" | "internal-error" | "shutdown" | "watchdog" => "documents_vm_failed",
            _ => "documents_vm_paused",
        },
        // QEMU closed the channel and its monitor no longer answers.
        Observed::Unknown if closed => "documents_vm_exited",
        Observed::Unknown => "documents_not_ready",
    }
}

#[cfg(test)]
mod documents_failure_tests {
    use super::*;

    #[test]
    fn each_failure_point_has_its_own_code() {
        let status = |value: &str| Observed::Status(value.to_owned());
        let cases = [
            (false, Observed::Stopped, "documents_vm_exited"),
            (true, Observed::Stopped, "documents_vm_exited"),
            (false, status("io-error"), "documents_vm_io_error"),
            (false, status("paused"), "documents_vm_paused"),
            (false, status("prelaunch"), "documents_vm_paused"),
            (false, status("internal-error"), "documents_vm_failed"),
            (true, status("guest-panicked"), "documents_vm_failed"),
            (false, status("running"), "documents_guest_not_ready"),
            (true, status("running"), "documents_channel_closed"),
            (true, Observed::Unknown, "documents_vm_exited"),
            (false, Observed::Unknown, "documents_not_ready"),
        ];
        for (closed, observed, code) in cases {
            assert_eq!(documents_failure(closed, &observed), code, "{observed:?}");
        }
    }
}

pub fn state() -> Result<String> {
    state_role(Role::Session)
}

/// This second monitor does not contend with either console or short QMP
/// operations. SO_PEERPIDFD pins the actual session process, without a numeric
/// PID lookup or any guest output. Only the host owner can access its parent.
pub fn session_owner() -> Result<OwnedFd> {
    let socket = channel::connect(
        std::path::Path::new(&scope::path("/run/oblivion-session/lifetime.sock")),
        Duration::from_secs(2),
    )
    .map_err(|_| Error("session_watch_unavailable"))?;
    crate::gateway::peer(&socket, scope::uid(VM_UID))?;
    let file = std::fs::File::from(OwnedFd::from(socket));
    oblivion_transfer::relay::peer_process(&file).map_err(|_| Error("session_watch_unavailable"))
}

pub fn network_devices() -> Result<usize> {
    qmp(Role::Session, "query-rx-filter")?
        .get("return")
        .and_then(Value::as_array)
        .map(Vec::len)
        .ok_or(Error("invalid_vm_response"))
}

pub fn state_role(role: Role) -> Result<String> {
    unit_state(&format!("{}.service", role.name()))
}

pub fn unit_state(unit: &str) -> Result<String> {
    let output = Command::new("/usr/bin/systemctl")
        .args(["show", unit, "--property=ActiveState", "--value"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| Error("vm_state_unavailable"))?;
    require(output.status.success(), "vm_state_unavailable")?;
    let value = String::from_utf8(output.stdout).map_err(|_| Error("invalid_vm_state"))?;
    let state = value.trim();
    require(
        matches!(
            state,
            "active" | "inactive" | "failed" | "activating" | "deactivating"
        ),
        "invalid_vm_state",
    )?;
    Ok(state.to_owned())
}

pub fn stopped() -> Result<bool> {
    stopped_role(Role::Session)
}

pub fn stopped_role(role: Role) -> Result<bool> {
    Ok(matches!(state_role(role)?.as_str(), "inactive" | "failed"))
}

pub fn stop(force: bool) -> Result<()> {
    stop_role(Role::Session, force)
}

/// Ask the guest to save its files and power off, without waiting for it.
pub fn power_down() -> Result<()> {
    qmp(Role::Session, "system_powerdown").map(drop)
}

pub fn stop_role(role: Role, force: bool) -> Result<()> {
    if stopped_role(role)? {
        return Ok(());
    }
    if force && matches!(role, Role::Session) {
        for signal in ["SIGTERM", "SIGKILL"] {
            let sent = execute(
                "/usr/bin/systemctl",
                &["kill".to_owned(), "--kill-whom=all".to_owned(), format!("--signal={signal}"), format!("{}.service", role.name())],
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while sent.is_ok() && Instant::now() < deadline {
                if stopped_role(role)? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        return require(stopped_role(role)?, "vm_still_running");
    }
    if force {
        execute(
            "/usr/bin/systemctl",
            &["stop".to_owned(), format!("{}.service", role.name())],
        )?;
        require(stopped_role(role)?, "vm_still_running")?;
        return Ok(());
    }
    match qmp(role, "system_powerdown") {
        Ok(_) => {}
        // The unit can finish stopping and remove its monitor after the first check.
        Err(Error("vm_control_unavailable")) if stopped_role(role).unwrap_or(false) => return Ok(()),
        Err(error) => return Err(error),
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if stopped_role(role)? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // A forced stop is a separate explicit action; a timeout is not a locked vault.
    Err(Error("vm_shutdown_timeout"))
}

pub fn execute(program: &str, args: &[String]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| Error("vm_command_failed"))?;
    require(status.success(), "vm_command_failed")
}

pub fn resume_gateway() -> Result<()> {
    qmp(Role::Gateway, "cont")?;
    Ok(())
}

pub fn pool_cont(index: u8) -> Result<()> {
    qmp(Role::PoolGateway(index), "cont")?;
    Ok(())
}

fn qmp_optional(role: Role, operation: &str, arguments: Value) -> Result<Value> {
    qmp_descriptor_full(role, operation, arguments, None, true)
}

/// Remove one old cell link pair from a shared pool VM. QEMU unplugs the
/// frontend asynchronously, so netdev removal is retried while the guest
/// finishes releasing the device.
pub fn pool_remove_pair(index: u8, cell: u8) -> Result<()> {
    let role = Role::PoolGateway(index);
    let inside = format!("pin{cell}");
    let outside = format!("pout{cell}");
    for id in [&inside, &outside] {
        let _ = qmp_optional(role, "device_del", json!({"id": format!("{id}d")}));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    for id in [&inside, &outside] {
        loop {
            let response = qmp_optional(role, "netdev_del", json!({"id": id}))?;
            if response != Value::Null {
                break;
            }
            // A missing netdev is already removed. Probe with a harmless
            // query through the human monitor when the retry deadline passes.
            if Instant::now() >= deadline {
                let text = qmp_optional(role, "human-monitor-command", json!({"command-line": "info network"}))?;
                let listed = text.get("return").and_then(Value::as_str)
                    .is_some_and(|value| value.lines().any(|line| line.split_whitespace().any(|part| part == id)));
                if listed { return Err(Error("vm_control_rejected")); }
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    // netdev_del can be accepted before the frontend disappears from the
    // machine. The next generation reuses the pair's device IDs and root
    // ports, so wait for QEMU to finish unrealizing both NICs; otherwise
    // device_add fails with a duplicate ID or an occupied slot.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let tree = qmp_optional(
            role,
            "human-monitor-command",
            json!({"command-line": "info qtree"}),
        )?;
        let text = tree
            .get("return")
            .and_then(Value::as_str)
            .ok_or(Error("vm_control_rejected"))?;
        let inside_gone = !text.contains(&format!("id \"{inside}d\""));
        let outside_gone = !text.contains(&format!("id \"{outside}d\""));
        if inside_gone && outside_gone {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Error("vm_control_rejected"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}

/// Add a fresh cell pair with a new generation identity and socket path.
pub fn pool_add_pair(index: u8, cell: u8, generation: u32) -> Result<()> {
    let role = Role::PoolGateway(index);
    let runtime = role.runtime();
    let inside = format!("pin{cell}");
    let outside = format!("pout{cell}");
    let inside_socket = format!("{runtime}/in-{cell}-{generation}.sock");
    // Never leave a stale Unix socket from an interrupted reset in place.
    let _ = fs::remove_file(&inside_socket);
    let inside_netdev = qmp_optional(role, "netdev_add", json!({
        "type": "stream", "id": inside, "server": true,
        "addr": {"type": "unix", "path": inside_socket}
    }))?;
    require(inside_netdev != Value::Null, "vm_control_rejected")?;
    let inside_device = qmp_optional(role, "device_add", json!({
        "driver": "virtio-net-pci", "id": format!("{inside}d"), "netdev": inside,
        "mac": pool_mac(cell, generation, false), "romfile": "", "bus": format!("rpc{cell}in")
    }))?;
    require(inside_device != Value::Null, "vm_control_rejected")?;
    let outside_netdev = qmp_optional(role, "netdev_add", json!({
        "type": "user", "id": outside, "ipv6": false
    }))?;
    require(outside_netdev != Value::Null, "vm_control_rejected")?;
    let outside_device = qmp_optional(role, "device_add", json!({
        "driver": "virtio-net-pci", "id": format!("{outside}d"), "netdev": outside,
        "mac": pool_mac(cell, generation, true), "romfile": "", "bus": format!("rpc{cell}out")
    }))?;
    require(outside_device != Value::Null, "vm_control_rejected")?;
    Ok(())
}

pub fn pool_inside_socket(index: u8, cell: u8, generation: u32) -> String {
    format!("{}/in-{cell}-{generation}.sock", Role::PoolGateway(index).runtime())
}

pub fn resume_transfer(role: Role) -> Result<()> {
    qmp(role, "cont")?;
    Ok(())
}

/// A fresh channel per transfer. Connect its host side before hotplugging the
/// guest port so the guest's readiness marker cannot be discarded by QEMU.
pub fn copy_port(id: &str, export: bool) -> Result<UnixStream> {
    session_port(id, if export { "export" } else { "copy" })
}

pub fn file_port(id: &str) -> Result<UnixStream> {
    session_port(id, "file")
}

pub fn agent_port(id: &str) -> Result<UnixStream> {
    session_port(id, "agent")
}

pub fn safe_admin_port(id: &str) -> Result<UnixStream> {
    session_port(id, "admin")
}

pub fn share_port(id: &str, import: bool) -> Result<UnixStream> {
    session_port(id, if import { "share-import" } else { "share-export" })
}

/// A fresh channel for an online filesystem expansion inside the running Safe.
pub fn grow_port(id: &str) -> Result<UnixStream> {
    session_port(id, "grow")
}

/// Refresh the running VM's view of the enlarged vault block device. QEMU
/// accepts the same size as a no-op, so an interrupted grow can be retried.
pub fn resize_vault(bytes: u64) -> Result<()> {
    qmp_arguments(
        Role::Session,
        "block_resize",
        json!({"device":"vault","size":bytes}),
    )
    .map(drop)
}

fn session_port(id: &str, role: &str) -> Result<UnixStream> {
    require(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid_transfer_id",
    )?;
    let name = format!("copy-{id}");
    let path = scope::path(&format!("/run/oblivion-session/{name}.sock"));
    qmp_arguments(
        Role::Session,
        "chardev-add",
        json!({"id":name,"backend":{"type":"socket","data":{"addr":{"type":"unix","data":{"path":path}},"server":true,"wait":false}}}),
    )?;
    let stream = UnixStream::connect(&path).map_err(|_| Error("transfer_port_unavailable"))?;
    crate::gateway::peer(&stream, scope::uid(VM_UID))?;
    qmp_arguments(
        Role::Session,
        "device_add",
        json!({"driver":"virtserialport","id":name,"chardev":name,"bus":"oblivion-serial.0","name":format!("oblivion.{role}.{id}")}),
    )?;
    Ok(stream)
}

pub fn remove_copy_port(id: &str) -> Result<()> {
    require(
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid_transfer_id",
    )?;
    if stopped()? {
        return Ok(());
    }
    let name = format!("copy-{id}");
    // Query first: startup may have failed before creating either frontend or
    // backend. Never interpret an arbitrary QMP failure as successful cleanup.
    let devices = qmp(Role::Session, "query-chardev")?;
    let exists = devices
        .get("return")
        .and_then(Value::as_array)
        .ok_or(Error("invalid_vm_response"))?
        .iter()
        .any(|entry| entry.get("label").and_then(Value::as_str) == Some(&name));
    if !exists {
        return Ok(());
    }
    // An absent frontend is harmless; chardev-remove is the authoritative check
    // that no device still owns the backend after a partial startup.
    let _ = qmp_arguments(Role::Session, "device_del", json!({"id":name}));
    // device_del acknowledges the request before the guest has finished
    // unplugging its port. QEMU rejects chardev-remove while it is still in use.
    // The real manager cancellation test exercises this asynchronous interval.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match qmp_arguments(Role::Session, "chardev-remove", json!({"id":name})) {
            Ok(_) => break,
            Err(Error("vm_control_rejected")) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
    let path = scope::path(&format!("/run/oblivion-session/{name}.sock"));
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error("transfer_port_cleanup_failed")),
    }
}

fn qmp(role: Role, operation: &str) -> Result<Value> {
    qmp_arguments(role, operation, json!({}))
}

fn qmp_arguments(role: Role, operation: &str, arguments: Value) -> Result<Value> {
    qmp_descriptor(role, operation, arguments, None)
}

/// Give only the already-open, read-only ciphertext to the file hypervisor.
/// No general-vault directory or unlocked mapping enters its namespace.
pub fn attach_onion_backup(file: &std::fs::File) -> Result<()> {
    let mut header = [0u8; 8];
    std::os::unix::fs::FileExt::read_exact_at(file, &mut header, 0)
        .map_err(|_| Error("invalid_backup_volume"))?;
    let bytes = file
        .metadata()
        .map_err(|_| Error("invalid_backup_volume"))?
        .len();
    require(
        header == *b"LUKS\xba\xbe\0\x02"
            && (32 * 1024 * 1024..=oblivion_transfer::MAX_ENCRYPTED_VOLUME_BYTES).contains(&bytes),
        "invalid_backup_volume",
    )?;
    require(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE == libc::O_RDONLY,
        "backup_must_be_read_only",
    )?;
    qmp_descriptor(Role::OnionFile, "add-fd", json!({"fdset-id":1}), Some(file))?;
    qmp_arguments(
        Role::OnionFile,
        "blockdev-add",
        json!({"driver":"raw","node-name":"oblivion-backup","read-only":true,"file":{"driver":"file","filename":"/dev/fdset/1","read-only":true}}),
    )?;
    qmp_arguments(
        Role::OnionFile,
        "device_add",
        json!({"driver":"virtio-blk-pci","drive":"oblivion-backup","id":"backup","serial":"oblivion-backup","bus":"oblivion-backup-port"}),
    )?;
    Ok(())
}

fn qmp_descriptor(
    role: Role,
    operation: &str,
    arguments: Value,
    descriptor: Option<&std::fs::File>,
) -> Result<Value> {
    qmp_descriptor_full(role, operation, arguments, descriptor, false)
}

fn qmp_descriptor_full(
    role: Role,
    operation: &str,
    arguments: Value,
    descriptor: Option<&std::fs::File>,
    optional: bool,
) -> Result<Value> {
    // Copy hotplug/cleanup runs outside the foreground storage request. QEMU's
    // Unix monitor accepts one client: serialize those callers per VM rather
    // than allowing a directory refresh to consume an unrelated monitor frame.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("/run/oblivion/qmp-{}.lock", role.name()))
        .map_err(|_| Error("vm_control_lock_failed"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        require(
            std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
                && Instant::now() < deadline,
            "vm_control_busy",
        )?;
        std::thread::sleep(Duration::from_millis(10));
    }
    let stream = channel::connect(
        &PathBuf::from(format!("{}/qmp.sock", role.runtime())),
        Duration::from_secs(5),
    )
    .map_err(|_| Error("vm_control_unavailable"))?;
    crate::gateway::peer(&stream, role.uid())?;
    let mut reader = BufReader::new(Channel::new(&stream, Duration::from_secs(5)));
    loop {
        let greeting = read_qmp(&mut reader)?;
        if greeting.get("event").is_some() {
            continue;
        }
        require(greeting.get("QMP").is_some(), "invalid_vm_greeting")?;
        break;
    }
    for command in ["qmp_capabilities", operation] {
        if command == operation {
            if let Some(file) = descriptor {
                reader
                    .get_ref()
                    .prepare_write()
                    .map_err(|_| Error("vm_control_failed"))?;
                let mut control = [0usize; 8];
                let mut byte = b' ';
                let mut data = libc::iovec {
                    iov_base: (&mut byte as *mut u8).cast(),
                    iov_len: 1,
                };
                let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
                message.msg_iov = &mut data;
                message.msg_iovlen = 1;
                message.msg_control = control.as_mut_ptr().cast();
                message.msg_controllen =
                    unsafe { libc::CMSG_SPACE(size_of::<i32>() as u32) as usize };
                unsafe {
                    let header = libc::CMSG_FIRSTHDR(&message);
                    (*header).cmsg_level = libc::SOL_SOCKET;
                    (*header).cmsg_type = libc::SCM_RIGHTS;
                    (*header).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as usize;
                    std::ptr::write_unaligned(
                        libc::CMSG_DATA(header).cast::<i32>(),
                        file.as_raw_fd(),
                    );
                    require(
                        libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL) == 1,
                        "vm_control_failed",
                    )?;
                }
            }
        }
        reader
            .get_mut()
            .write_all(format!("{}\n", json!({"execute": command, "arguments": if command == operation { arguments.clone() } else { json!({}) }})).as_bytes())
            .map_err(|_| Error("vm_control_failed"))?;
        loop {
            let response = read_qmp(&mut reader)?;
            if response.get("event").is_some() {
                continue;
            }
            if optional && response.get("error").is_some() && command == operation {
                return Ok(Value::Null);
            }
            require(
                response.get("error").is_none() && response.get("return").is_some(),
                "vm_control_rejected",
            )?;
            if command == operation {
                return Ok(response);
            }
            break;
        }
    }
    Err(Error("vm_control_failed"))
}

fn read_qmp(reader: &mut BufReader<Channel<'_>>) -> Result<Value> {
    let mut bytes = Vec::new();
    loop {
        // Buffered events must not bypass the overall QMP deadline either.
        reader
            .get_ref()
            .remaining()
            .map_err(|_| Error("vm_control_failed"))?;
        let available = reader.fill_buf().map_err(|_| Error("vm_control_failed"))?;
        require(!available.is_empty(), "vm_control_closed")?;
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        require(bytes.len() + count <= 65536, "vm_response_too_large")?;
        bytes.extend_from_slice(&available[..count]);
        reader.consume(count);
        if bytes.last() == Some(&b'\n') {
            break;
        }
    }
    serde_json::from_slice(&bytes).map_err(|_| Error("invalid_vm_response"))
}

#[cfg(test)]
mod dynamic_memory_tests {
    use super::*;

    const BASE: &str = r#"{
        "root":"/unused", "kernel":"/unused/kernel", "initrd":"/unused/initrd",
        "filesystem":"/unused/root.squashfs", "memory_mib":4096, "cpus":1
    }"#;

    fn config(extra: &str) -> Config {
        let text = BASE.replacen("}", &format!(",\"dynamic_memory\":{extra}}}"), 1);
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn existing_configuration_keeps_fixed_memory_by_default() {
        let vm: Config = serde_json::from_str(BASE).unwrap();
        assert!(!vm.dynamic_memory.enabled);
        assert_eq!(vm.dynamic_memory.documents_target_mib(vm.memory_mib), 0);
        assert_eq!(vm.dynamic_memory.documents_keep_mib, 1024);
        assert!(vm.dynamic_memory.free_page_reporting);
    }

    #[test]
    fn documents_keep_a_working_set_and_agents_start_deflated() {
        let vm = config(r#"{"enabled":true}"#);
        assert_eq!(vm.dynamic_memory.documents_target_mib(4096), 3072);
        assert_eq!(vm.dynamic_memory.documents_target_mib(1920), 896);
        assert_eq!(vm.dynamic_memory.documents_target_mib(1024), 0);
        assert_eq!(vm.dynamic_memory.documents_target_mib(768), 0);
        let vm = config(r#"{"enabled":true,"documents_keep_mib":2048}"#);
        assert_eq!(vm.dynamic_memory.documents_target_mib(4096), 2048);
        let vm = config(r#"{"enabled":true,"documents_keep_mib":8192}"#);
        assert_eq!(vm.dynamic_memory.documents_target_mib(4096), 0);
    }

    #[test]
    fn gateway_accepts_free_page_reporting_without_a_documents_target() {
        let gateway: Config = serde_json::from_str(
            r#"{"root":"/unused","kernel":"/unused/kernel","initrd":"/unused/initrd",
                "filesystem":"/unused/root.squashfs","memory_mib":768,"cpus":1,
                "dynamic_memory":{"enabled":true,"free_page_reporting":true}}"#,
        )
        .unwrap();
        assert!(gateway.dynamic_memory.enabled);
        assert!(gateway.dynamic_memory.free_page_reporting);
        assert_eq!(gateway.dynamic_memory.documents_target_mib(gateway.memory_mib), 0);
    }

    #[test]
    fn unknown_or_unsafe_dynamic_settings_are_rejected() {
        assert!(serde_json::from_str::<Config>(&BASE.replacen("}", r#","dynamic_memory":{"enabled":true,"other":1}}"#, 1)).is_err());
        assert!(serde_json::from_str::<Config>(&BASE.replacen("}", r#","dynamic_memory":true}"#, 1)).is_err());
        assert_eq!(config(r#"{"enabled":true,"documents_keep_mib":0}"#).dynamic_memory.validate().err().unwrap().0, "invalid_vm_dynamic_memory");
        assert_eq!(config(r#"{"enabled":true,"documents_keep_mib":65536}"#).dynamic_memory.validate().err().unwrap().0, "invalid_vm_dynamic_memory");
        assert!(config(r#"{"enabled":true,"documents_keep_mib":256}"#).dynamic_memory.validate().is_ok());
    }

    #[test]
    fn qemu_capabilities_choose_balloon_with_fallback() {
        let modern = "virtio-balloon-pci.free-page-reporting bool (defaults: off)\nvirtio-balloon-pci.deflate-on-oom bool\n";
        assert_eq!(balloon_device_from_help(modern, true), "virtio-balloon-pci,free-page-reporting=on");
        assert_eq!(balloon_device_from_help(modern, false), "virtio-balloon-pci");
        assert_eq!(balloon_device_from_help("virtio-balloon-pci.deflate-on-oom bool\n", true), "virtio-balloon-pci");
        let missing = Command::new("/definitely/not/qemu").args(["-device", "virtio-balloon-pci,help"]).output();
        assert!(missing.is_err());
    }
}

#[cfg(test)]
mod pool_configuration_tests {
    use super::*;

    #[test]
    fn pool_configuration_defaults_and_strict_validation() {
        let pool = PoolConfig::default();
        assert_eq!((pool.cells, pool.memory_mib, pool.cpus, pool.max_vms), (4, 1024, 2, 4));
        assert!(pool.validate().is_ok());
        let custom: PoolConfig = serde_json::from_str(r#"{"cells":2,"memory_mib":768,"cpus":1,"max_vms":3}"#).unwrap();
        assert!(custom.validate().is_ok());
        assert!(serde_json::from_str::<PoolConfig>(r#"{"cells":4,"unknown":1}"#).is_err());
        assert!(serde_json::from_str::<PoolConfig>(r#"{"cells":0}"#).unwrap().validate().is_err());
        assert!(serde_json::from_str::<PoolConfig>(r#"{"cells":5}"#).unwrap().validate().is_err());
        assert!(serde_json::from_str::<PoolConfig>(r#"{"memory_mib":511}"#).unwrap().validate().is_err());
        assert!(serde_json::from_str::<PoolConfig>(r#"{"max_vms":9}"#).unwrap().validate().is_err());
    }

    #[test]
    fn gateway_mode_parses_only_the_two_modes() {
        assert!(matches!(serde_json::from_str::<GatewayMode>("\"dedicated\"").unwrap(), GatewayMode::Dedicated));
        assert!(matches!(serde_json::from_str::<GatewayMode>("\"pooled\"").unwrap(), GatewayMode::Pooled));
        assert!(serde_json::from_str::<GatewayMode>("\"shared\"").is_err());
    }

    #[test]
    fn pool_macs_identify_cell_generation_and_side() {
        assert_eq!(pool_mac(0, 0, false), "52:54:00:70:00:00");
        assert_eq!(pool_mac(0, 0, true), "52:54:00:71:00:00");
        assert_eq!(pool_mac(3, 7, false), "52:54:00:70:03:07");
        assert_ne!(pool_mac(1, 1, false), pool_mac(1, 1, true));
        assert_ne!(pool_mac(1, 1, false), pool_mac(1, 2, false));
    }
}
