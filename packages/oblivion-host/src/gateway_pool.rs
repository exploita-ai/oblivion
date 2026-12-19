//! Controller-level broker for pooled gateway VMs. It owns pool VM lifecycles,
//! cell leases, QMP nic/netdev resets and the raw frame proxy between a slot
//! gateway owner and its isolated guest cell.

use crate::storage::{Error, Result, trusted_file, require};
use crate::vm::{self, PoolConfig, Role};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SOCKET: &str = "/run/oblivion/gateway-pool.sock";
const STATE: &str = "/run/oblivion/gateway-pool-state.json";
const FRAME_LIMIT: usize = 512 * 1024;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) struct PoolState {
    pub cells: u8,
    pub max_vms: u8,
    pub active_vms: u8,
    pub busy_cells: u8,
}

impl PoolState {
    pub(crate) fn read(config: &PoolConfig) -> Result<Self> {
        let path = Path::new(STATE);
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self { cells: config.cells, max_vms: config.max_vms, active_vms: 0, busy_cells: 0 });
            }
            Err(_) => return Err(Error("gateway_pool_state_unavailable")),
            Ok(_) => {}
        }
        let file = trusted_file(path).map_err(|_| Error("gateway_pool_state_unavailable"))?;
        let state: Self = serde_json::from_reader(file)
            .map_err(|_| Error("gateway_pool_state_unavailable"))?;
        require(state.cells == config.cells && state.max_vms == config.max_vms,
            "gateway_pool_state_unavailable")?;
        Ok(state)
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum BrokerRequest {
    Lease { slot: u8 },
}

#[derive(Serialize)]
struct LeaseOk {
    ok: bool,
    vm: u8,
    cell: u8,
    generation: u32,
    inside_socket: String,
}

#[derive(Serialize)]
struct BrokerError {
    ok: bool,
    error: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseReply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    vm: Option<u8>,
    #[serde(default)]
    cell: Option<u8>,
    #[serde(default)]
    generation: Option<u32>,
    #[serde(default)]
    inside_socket: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestReply {
    ok: bool,
    #[serde(default)]
    configured: Option<bool>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    ready: bool,
    version: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseReply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

pub(crate) struct Lease {
    pub stream: UnixStream,
    pub vm: u8,
    pub cell: u8,
    pub generation: u32,
    pub inside_socket: String,
}

fn mapped(code: Option<&str>) -> Error {
    Error(match code {
        Some("gateway_pool_full") => "gateway_pool_full",
        Some("gateway_already_running") => "gateway_already_running",
        Some("gateway_pool_start_failed") => "gateway_pool_start_failed",
        Some("gateway_pool_init_failed") => "gateway_pool_init_failed",
        Some("gateway_pool_cell_failed") => "gateway_pool_cell_failed",
        Some("gateway_pool_state_invalid") => "gateway_pool_state_invalid",
        Some("gateway_pool_stop_failed") => "gateway_pool_stop_failed",
        Some("gateway_pool_release_failed") => "gateway_pool_release_failed",
        _ => "gateway_pool_unavailable",
    })
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(None),
        Err(error) => return Err(error),
    }
    let size = u32::from_be_bytes(header) as usize;
    if size > FRAME_LIMIT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame_too_large"));
    }
    if size == 0 {
        return Ok(Some(Vec::new()));
    }
    let mut bytes = vec![0u8; size];
    reader.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

fn write_frame<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(bytes)
}

fn send_json<T: Serialize>(stream: &UnixStream, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    let mut writer = stream;
    write_frame(&mut writer, &bytes)
}

fn read_json<T: for<'de> Deserialize<'de>>(stream: &UnixStream) -> io::Result<T> {
    let mut reader = stream;
    let bytes = read_frame(&mut reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

pub(crate) fn lease(slot: u8) -> Result<Lease> {
    let stream = UnixStream::connect(SOCKET).map_err(|_| Error("gateway_pool_unavailable"))?;
    crate::gateway::peer(&stream, 0)?;
    stream.set_read_timeout(Some(Duration::from_secs(90))).map_err(|_| Error("gateway_pool_unavailable"))?;
    stream.set_write_timeout(Some(Duration::from_secs(30))).map_err(|_| Error("gateway_pool_unavailable"))?;
    send_json(&stream, &json!({"operation":"lease","slot":slot}))
        .map_err(|_| Error("gateway_pool_unavailable"))?;
    let reply: LeaseReply = read_json(&stream).map_err(|_| Error("gateway_pool_unavailable"))?;
    if !reply.ok {
        return Err(mapped(reply.error.as_deref()));
    }
    let vm = reply.vm.ok_or(Error("gateway_pool_unavailable"))?;
    let cell = reply.cell.ok_or(Error("gateway_pool_unavailable"))?;
    let generation = reply.generation.ok_or(Error("gateway_pool_unavailable"))?;
    let inside_socket = reply.inside_socket.ok_or(Error("gateway_pool_unavailable"))?;
    stream.set_read_timeout(None).map_err(|_| Error("gateway_pool_unavailable"))?;
    Ok(Lease { stream, vm, cell, generation, inside_socket })
}

pub(crate) fn release(stream: &UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(35))).map_err(|_| Error("gateway_pool_release_failed"))?;
    stream.set_write_timeout(Some(Duration::from_secs(10))).map_err(|_| Error("gateway_pool_release_failed"))?;
    let mut writer = stream;
    writer.write_all(&[0u8; 4]).map_err(|_| Error("gateway_pool_release_failed"))?;
    let reply: ReleaseReply = read_json(stream).map_err(|_| Error("gateway_pool_release_failed"))?;
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    if !reply.ok {
        return Err(mapped(reply.error.as_deref()));
    }
    Ok(())
}

pub(crate) fn lease_record(slot: u8) -> PathBuf {
    if slot == 0 { PathBuf::from("/run/oblivion/pool-lease.json") }
    else { PathBuf::from(format!("/run/oblivion/slots/{slot}/pool-lease.json")) }
}

fn remove_lease_record(slot: u8) {
    let path = lease_record(slot);
    match fs::symlink_metadata(&path) {
        Ok(_) => { let _ = fs::remove_file(path); }
        Err(_) => {}
    }
}

struct CellState {
    generation: u32,
    busy: Option<u8>,
    stream: Option<UnixStream>,
}

struct PoolVm {
    cells: Vec<CellState>,
}

struct Broker {
    base: vm::Config,
    pool: PoolConfig,
    vms: Vec<Option<PoolVm>>,
}

impl Broker {
    fn busy_cells(&self) -> u8 {
        self.vms.iter().flatten().map(|vm| vm.cells.iter().filter(|cell| cell.busy.is_some()).count() as u8).sum()
    }
    fn active_vms(&self) -> u8 {
        self.vms.iter().flatten().count() as u8
    }
    fn snapshot(&self) -> PoolState {
        PoolState { cells: self.pool.cells, max_vms: self.pool.max_vms, active_vms: self.active_vms(), busy_cells: self.busy_cells() }
    }
}

fn write_state(state: &PoolState) -> Result<()> {
    let pending = Path::new("/run/oblivion/gateway-pool-state.json.pending");
    match fs::symlink_metadata(pending) {
        Ok(_) => { let _ = fs::remove_file(pending); }
        Err(_) => {}
    }
    let mut file = OpenOptions::new()
        .write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(pending).map_err(|_| Error("gateway_pool_state_unavailable"))?;
    let bytes = serde_json::to_vec(state).map_err(|_| Error("gateway_pool_state_unavailable"))?;
    file.write_all(&bytes).map_err(|_| Error("gateway_pool_state_unavailable"))?;
    file.sync_all().map_err(|_| Error("gateway_pool_state_unavailable"))?;
    fs::rename(pending, STATE).map_err(|_| Error("gateway_pool_state_unavailable"))
}

fn stop_vm(index: u8) -> Result<()> {
    let result = vm::stop_role(Role::PoolGateway(index), true);
    if result.is_err() {
        let _ = vm::stop_role(Role::PoolGateway(index), true);
        if vm::stopped_role(Role::PoolGateway(index)).unwrap_or(false) {
            return Ok(());
        }
    } else if vm::stopped_role(Role::PoolGateway(index))? {
        return Ok(());
    }
    // An unconfirmed pool VM stop must never leave network cells running.
    std::process::exit(1);
}

fn connect_control(index: u8, cell: u8, deadline: Instant) -> Result<UnixStream> {
    let path = format!("{}/control-{cell}.sock", Role::PoolGateway(index).runtime());
    loop {
        match UnixStream::connect(&path) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => return Err(Error("gateway_pool_start_failed")),
        }
    }
}

fn start_vm(base: &vm::Config, pool: &PoolConfig, index: u8) -> Result<PoolVm> {
    let _ = vm::stop_role(Role::PoolGateway(index), true);
    if base.start_pool(index).is_err() {
        let _ = stop_vm(index);
        return Err(Error("gateway_pool_start_failed"));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut streams = Vec::new();
    let result = (|| -> Result<()> {
        for cell in 0..pool.cells {
            let stream = connect_control(index, cell, deadline)?;
            stream.set_read_timeout(Some(Duration::from_secs(60)))
                .map_err(|_| Error("gateway_pool_start_failed"))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|_| Error("gateway_pool_start_failed"))?;
            streams.push(stream);
        }
        vm::pool_cont(index).map_err(|_| Error("gateway_pool_start_failed"))?;
        for stream in &streams {
            let ready: Ready = read_json(stream).map_err(|_| Error("gateway_pool_start_failed"))?;
            if !ready.ready || ready.version != 1 {
                return Err(Error("gateway_pool_start_failed"));
            }
            stream.set_read_timeout(Some(Duration::from_secs(300)))
                .map_err(|_| Error("gateway_pool_start_failed"))?;
            stream.set_write_timeout(Some(Duration::from_secs(30)))
                .map_err(|_| Error("gateway_pool_start_failed"))?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        drop(streams);
        let _ = stop_vm(index);
        return Err(error);
    }
    Ok(PoolVm {
        cells: streams.into_iter().map(|stream| CellState { generation: 0, busy: None, stream: Some(stream) }).collect(),
    })
}

fn fail_vm(broker: &mut Broker, index: u8) {
    let mut slots = Vec::new();
    if let Some(vm) = broker.vms.get_mut(index as usize).and_then(Option::take) {
        for cell in vm.cells {
            if let Some(slot) = cell.busy { slots.push(slot); }
            drop(cell.stream);
        }
    }
    let _ = stop_vm(index);
    for slot in slots { remove_lease_record(slot); }
    let _ = write_state(&broker.snapshot());
}

enum ProxyEnd {
    Released,
    ClientClosed,
    Failure,
}

fn proxy(client: &UnixStream, guest: &UnixStream) -> ProxyEnd {
    let mut client_reader = client;
    let mut guest_writer = guest;
    loop {
        let frame = match read_frame(&mut client_reader) {
            Ok(Some(frame)) if frame.is_empty() => return ProxyEnd::Released,
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => return ProxyEnd::ClientClosed,
        };
        if write_frame(&mut guest_writer, &frame).is_err() {
            return ProxyEnd::Failure;
        }
        let reply = match read_frame(&mut guest_writer) {
            Ok(Some(reply)) if !reply.is_empty() => reply,
            _ => return ProxyEnd::Failure,
        };
        let mut client_writer = client;
        if write_frame(&mut client_writer, &reply).is_err() {
            return ProxyEnd::ClientClosed;
        }
    }
}

fn allocate(broker: &mut Broker, slot: u8) -> Result<(u8, u8, u32, UnixStream)> {
    if broker.vms.iter().flatten().any(|vm| vm.cells.iter().any(|cell| cell.busy == Some(slot))) {
        return Err(Error("gateway_already_running"));
    }
    let candidate = broker.vms.iter().enumerate().find_map(|(index, vm)| {
        let vm = vm.as_ref()?;
        vm.cells.iter().enumerate()
            .find(|(_, cell)| cell.busy.is_none() && cell.stream.is_some())
            .map(|(cell, _)| (index as u8, cell as u8))
    });
    let (index, cell) = match candidate {
        Some((index, cell)) => (index, cell),
        None => {
            let index = broker.vms.iter().position(Option::is_none)
                .ok_or(Error("gateway_pool_full"))? as u8;
            let vm = start_vm(&broker.base, &broker.pool, index)?;
            broker.vms[index as usize] = Some(vm);
            write_state(&broker.snapshot())?;
            (index, 0)
        }
    };
    let vm = broker.vms.get_mut(index as usize).and_then(Option::as_mut)
        .ok_or(Error("gateway_pool_state_invalid"))?;
    let state = vm.cells.get_mut(cell as usize).ok_or(Error("gateway_pool_state_invalid"))?;
    let generation = state.generation;
    let guest = state.stream.take().ok_or(Error("gateway_pool_state_invalid"))?;
    state.busy = Some(slot);
    let init = json!({
        "operation": "pool-init",
        "cell": cell,
        "generation": generation,
        "inside_mac": vm::pool_mac(cell, generation, false),
        "outside_mac": vm::pool_mac(cell, generation, true),
    });
    let result = (|| -> Result<()> {
        send_json(&guest, &init).map_err(|_| Error("gateway_pool_init_failed"))?;
        let reply: GuestReply = read_json(&guest).map_err(|_| Error("gateway_pool_init_failed"))?;
        if !reply.ok || reply.configured == Some(true) || reply.active == Some(true) {
            return Err(Error("gateway_pool_init_failed"));
        }
        Ok(())
    })();
    if let Err(error) = result {
        drop(guest);
        fail_vm(broker, index);
        return Err(error);
    }
    write_state(&broker.snapshot())?;
    Ok((index, cell, generation, guest))
}

fn release_cell(shared: &Arc<Mutex<Broker>>, index: u8, cell: u8, slot: u8, guest: UnixStream) -> Result<()> {
    // Ask the guest cell to stop every worker and destroy its namespace,
    // tmpfs, cgroup and Tor state before any reuse.
    let _ = guest.set_read_timeout(Some(Duration::from_secs(30)));
    let destroyed = (|| -> Result<()> {
        send_json(&guest, &json!({"operation":"pool-destroy"}))
            .map_err(|_| Error("gateway_pool_release_failed"))?;
        let reply: GuestReply = read_json(&guest).map_err(|_| Error("gateway_pool_release_failed"))?;
        if !reply.ok || reply.configured == Some(true) || reply.active == Some(true) {
            return Err(Error("gateway_pool_release_failed"));
        }
        Ok(())
    })();
    if let Err(error) = destroyed {
        let mut broker = shared.lock().unwrap_or_else(|e| e.into_inner());
        drop(guest);
        fail_vm(&mut broker, index);
        remove_lease_record(slot);
        return Err(error);
    }
    let mut broker = shared.lock().unwrap_or_else(|e| e.into_inner());
    if broker.vms.get(index as usize).and_then(Option::as_ref).is_none() {
        // Another failure already tore down this VM; its cells are gone.
        drop(guest);
        remove_lease_record(slot);
        let _ = write_state(&broker.snapshot());
        return Ok(());
    }
    let other_busy = broker.vms[index as usize].as_ref().is_some_and(|vm| {
        vm.cells.iter().enumerate().any(|(i, c)| i != cell as usize && c.busy.is_some())
    });
    if !other_busy {
        // Last lease on this VM: stop it immediately so its RAM is reclaimed.
        let stopped = stop_vm(index);
        broker.vms[index as usize] = None;
        drop(guest);
        remove_lease_record(slot);
        let _ = write_state(&broker.snapshot());
        return stopped.map_err(|_| Error("gateway_pool_stop_failed"));
    }
    if vm::pool_remove_pair(index, cell).is_err() {
        drop(guest);
        fail_vm(&mut broker, index);
        remove_lease_record(slot);
        return Err(Error("gateway_pool_cell_failed"));
    }
    let generation = broker.vms[index as usize].as_ref()
        .and_then(|vm| vm.cells.get(cell as usize))
        .map(|cell| cell.generation.wrapping_add(1))
        .ok_or(Error("gateway_pool_state_invalid"))?;
    if vm::pool_add_pair(index, cell, generation).is_err() {
        drop(guest);
        fail_vm(&mut broker, index);
        remove_lease_record(slot);
        return Err(Error("gateway_pool_cell_failed"));
    }
    if let Some(state) = broker.vms[index as usize].as_mut().and_then(|vm| vm.cells.get_mut(cell as usize)) {
        state.generation = generation;
        state.busy = None;
        state.stream = Some(guest);
    }
    remove_lease_record(slot);
    write_state(&broker.snapshot())?;
    Ok(())
}

fn handle_client(stream: UnixStream, shared: Arc<Mutex<Broker>>) {
    if crate::gateway::peer(&stream, 0).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let request: BrokerRequest = match read_json(&stream) {
        Ok(request) => request,
        Err(_) => return,
    };
    let BrokerRequest::Lease { slot } = request;
    if slot >= 32 {
        let _ = send_json(&stream, &BrokerError { ok: false, error: "gateway_pool_unavailable" });
        return;
    }
    let result = {
        let mut broker = shared.lock().unwrap_or_else(|e| e.into_inner());
        allocate(&mut broker, slot)
    };
    let (index, cell, generation, guest) = match result {
        Ok(value) => value,
        Err(error) => {
            let _ = send_json(&stream, &BrokerError { ok: false, error: error.0 });
            return;
        }
    };
    let inside_socket = vm::pool_inside_socket(index, cell, generation);
    if send_json(&stream, &LeaseOk { ok: true, vm: index, cell, generation, inside_socket })
        .and_then(|()| {
            let mut writer = &stream;
            write_frame(&mut writer, b"{\"ready\":true,\"version\":1}")
        })
        .is_err()
    {
        let _ = release_cell(&shared, index, cell, slot, guest);
        return;
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let ended = proxy(&stream, &guest);
    match ended {
        ProxyEnd::Released => match release_cell(&shared, index, cell, slot, guest) {
            Ok(()) => { let _ = send_json(&stream, &ReleaseReply { ok: true, error: None }); }
            Err(error) => { let _ = send_json(&stream, &ReleaseReply { ok: false, error: Some(error.0.to_owned()) }); }
        },
        ProxyEnd::ClientClosed => { let _ = release_cell(&shared, index, cell, slot, guest); }
        ProxyEnd::Failure => {
            drop(guest);
            let mut broker = shared.lock().unwrap_or_else(|e| e.into_inner());
            fail_vm(&mut broker, index);
            remove_lease_record(slot);
        }
    }
}

pub(crate) fn serve(base: &vm::Config, pool: &PoolConfig) -> Result<()> {
    pool.validate()?;
    let base = base.for_pool(pool.cells, pool.memory_mib, pool.cpus)
        .map_err(|_| Error("gateway_pool_start_failed"))?;
    write_state(&PoolState { cells: pool.cells, max_vms: pool.max_vms, active_vms: 0, busy_cells: 0 })?;
    // Controller restart: no old pool VM may survive into a new broker epoch.
    // An unconfirmed stop must fail the broker closed rather than leave a VM
    // whose cells could keep traffic or hold a stale lease record.
    for index in 0..pool.max_vms {
        stop_vm(index)?;
    }
    for slot in 0..32u8 {
        remove_lease_record(slot);
    }
    match fs::symlink_metadata(SOCKET) {
        Ok(meta) => {
            require(meta.file_type().is_socket(), "gateway_pool_socket_invalid")?;
            fs::remove_file(SOCKET).map_err(|_| Error("gateway_pool_socket_failed"))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error("gateway_pool_socket_failed")),
    }
    let listener = UnixListener::bind(SOCKET).map_err(|_| Error("gateway_pool_socket_failed"))?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))
        .map_err(|_| Error("gateway_pool_socket_failed"))?;
    let shared = Arc::new(Mutex::new(Broker {
        base,
        pool: pool.clone(),
        vms: (0..pool.max_vms).map(|_| None).collect(),
    }));
    let monitor = Arc::clone(&shared);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let mut broker = monitor.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for index in 0..broker.vms.len() {
            if broker.vms[index].is_none() { continue; }
            if vm::stopped_role(Role::PoolGateway(index as u8)).unwrap_or(false) {
                let mut slots = Vec::new();
                if let Some(vm) = broker.vms[index].take() {
                    for cell in vm.cells {
                        if let Some(slot) = cell.busy { slots.push(slot); }
                    }
                }
                for slot in slots { remove_lease_record(slot); }
                changed = true;
            }
        }
        if changed { let _ = write_state(&broker.snapshot()); }
    });
    crate::ipc::notify_ready()?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || handle_client(stream, shared));
    }
    Err(Error("gateway_pool_listener_failed"))
}
