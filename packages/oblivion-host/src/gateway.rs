use crate::storage::{Error, Result, lock_named, require};
use crate::vm::{self, Role};
use oblivion_host::channel::Channel;
use oblivion_transport::Transport;
use oblivion_transport::policy::Tools;
use oblivion_transport::rules::{REFUSED_LIMIT, Refused};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn unit() -> String { oblivion_host::scope::owner("oblivion-gateway-host") }

static POOL_MODE: AtomicBool = AtomicBool::new(false);
static POOL_CONFIG: Mutex<Option<vm::PoolConfig>> = Mutex::new(None);

pub(crate) fn configure_mode(mode: vm::GatewayMode, config: vm::PoolConfig) {
    POOL_MODE.store(mode == vm::GatewayMode::Pooled, Ordering::Relaxed);
    if let Ok(mut current) = POOL_CONFIG.lock() {
        *current = Some(config);
    }
}

pub(crate) fn pooled() -> bool {
    POOL_MODE.load(Ordering::Relaxed)
}

pub(crate) fn pool_config() -> Option<vm::PoolConfig> {
    POOL_CONFIG.lock().ok().and_then(|current| current.clone())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PoolLease {
    vm: u8,
    cell: u8,
    generation: u32,
    inside_socket: String,
}

pub(crate) fn pool_inside_socket() -> Result<String> {
    let file = crate::storage::trusted_file(&crate::storage::runtime_record("pool-lease.json"))?;
    let lease: PoolLease = serde_json::from_reader(file)
        .map_err(|_| Error("gateway_pool_lease_invalid"))?;
    require(lease.vm < 8 && lease.cell < 4, "gateway_pool_lease_invalid")?;
    let expected = vm::pool_inside_socket(lease.vm, lease.cell, lease.generation);
    require(
        lease.inside_socket == expected
            && lease.inside_socket.starts_with("/run/oblivion-gateway-pool-vm")
            && lease.inside_socket.ends_with(".sock")
            && !lease.inside_socket.bytes().any(|byte| {
                byte == b',' || byte == b':' || byte == b'%' || byte.is_ascii_whitespace()
            }),
        "gateway_pool_lease_invalid",
    )?;
    Ok(lease.inside_socket)
}
fn socket() -> String { oblivion_host::scope::path("/run/oblivion/gateway-control.sock") }

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Request<'a> {
    Grant {
        token: &'a str,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools: Option<Tools>,
        rotation_allowed: bool,
    },
    RotationAllowed { allowed: bool },
    Revoke {},
    Policy {
        tools: Tools,
    },
    TransportChange {
        transport: Transport,
    },
    Check {},
    Observe {},
    Refused {},
    Stop {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    ready: bool,
    version: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    ok: bool,
    configured: bool,
    active: bool,
    /// The proxy answered and refused the configured login.
    #[serde(default)]
    refused: bool,
    /// The proxy accepted the connection and did not answer.
    #[serde(default)]
    silent: bool,
    /// The gateway's fixed code for a failed transport change.
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub ready: bool,
    pub isolated: bool,
    pub tor: bool,
    pub age_ms: u64,
    pub tor_progress: Option<u8>,
    #[serde(default)]
    pub proxy_refused: bool,
    #[serde(default)]
    pub proxy_silent: bool,
    /// A transport change failed: the gateway holds this Safe's route shut
    /// until another change succeeds. Nothing is waiting to connect.
    #[serde(default)]
    pub blocked: bool,
    /// The gateway's code for that failure, for diagnostics only (W-503).
    #[serde(default)]
    pub change_error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    ready: bool,
    isolated: bool,
    #[serde(default)]
    tor_progress: Option<u8>,
    #[serde(default)]
    proxy_refused: bool,
    #[serde(default)]
    proxy_silent: bool,
}

pub fn observation() -> Result<Observation> {
    let stream = UnixStream::connect(&socket()).map_err(|_| Error("gateway_unavailable"))?;
    peer(&stream, 0)?;
    let mut channel = Channel::new(&stream, Duration::from_secs(4));
    send(&mut channel, b"{\"operation\":\"observe\"}")?;
    serde_json::from_slice(&receive(&mut channel)?)
        .map_err(|_| Error("invalid_gateway_observation"))
}

/// Destinations this Safe's gateway refused for want of an allow rule. The
/// gateway keeps them only in memory; nothing here writes or logs them.
pub fn refused() -> Result<Vec<Refused>> {
    let stream = UnixStream::connect(&socket()).map_err(|_| Error("gateway_unavailable"))?;
    peer(&stream, 0)?;
    let mut channel = Channel::new(&stream, Duration::from_secs(4));
    send(&mut channel, b"{\"operation\":\"refused\"}")?;
    let report: oblivion_transport::rules::Blocked = serde_json::from_slice(&receive(&mut channel)?)
        .map_err(|_| Error("invalid_gateway_refusals"))?;
    Ok(report.refused)
}

fn observe(stream: &UnixStream) -> Result<Observed> {
    let mut channel = Channel::new(stream, Duration::from_secs(4));
    send(&mut channel, b"{\"operation\":\"observe\"}")?;
    serde_json::from_slice(&receive(&mut channel)?)
        .map_err(|_| Error("invalid_gateway_observation"))
}

pub fn state() -> Result<String> {
    vm::unit_state(&unit())
}

pub fn start(wait: bool) -> Result<()> {
    require(
        matches!(state()?.as_str(), "inactive" | "failed"),
        "gateway_already_running",
    )?;
    if pooled() {
        let broker = "oblivion-gateway-pool.service";
        let current = vm::unit_state(broker).map_err(|_| Error("gateway_pool_start_failed"))?;
        if current == "failed" {
            let _ = vm::execute("/usr/bin/systemctl", &["reset-failed".to_owned(), broker.to_owned()]);
        }
        if matches!(vm::unit_state(broker).map_err(|_| Error("gateway_pool_start_failed"))?.as_str(), "inactive" | "failed") {
            vm::execute("/usr/bin/systemctl", &["start".to_owned(), broker.to_owned()])
                .map_err(|_| Error("gateway_pool_start_failed"))?;
        }
        require(
            vm::unit_state(broker).map_err(|_| Error("gateway_pool_start_failed"))? == "active",
            "gateway_pool_start_failed",
        )?;
    }
    let arguments = if wait {
        vec!["start".to_owned(), unit()]
    } else {
        vec!["start".to_owned(), "--no-block".to_owned(), unit()]
    };
    vm::execute("/usr/bin/systemctl", &arguments).map_err(|_| Error("gateway_start_failed"))?;
    require(!wait || state()? == "active", "gateway_start_failed")
}

pub fn stop() -> Result<()> {
    require(shutdown()?, "gateway_shutdown_unconfirmed")
}

/// The checkpoint result is advisory only after both gateway units are stopped.
/// Global locking must still close the session and vault if checkpointing fails.
pub fn shutdown() -> Result<bool> {
    let checkpoint = if state()? == "active" {
        request(&Request::Stop {}, false)
    } else {
        Ok(())
    };
    destroy()?;
    Ok(checkpoint.is_ok())
}

pub(crate) fn destroy() -> Result<()> {
    // Always inspect both units: the host process may have died before its
    // ExecStopPost, or a previous cleanup may have been interrupted.
    if !matches!(state()?.as_str(), "inactive" | "failed") {
        vm::execute("/usr/bin/systemctl", &["stop".to_owned(), unit()])?;
    }
    if pooled() {
        let record = crate::storage::runtime_record("pool-lease.json");
        let deadline = Instant::now() + Duration::from_secs(35);
        while record.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if record.exists() {
            // The release or reset was not confirmed: fail all pool cells shut
            // before allowing this Safe or any other to continue.
            for index in 0..8u8 {
                let _ = vm::stop_role(Role::PoolGateway(index), true);
            }
            if fs::symlink_metadata(&record).is_ok_and(|meta| meta.is_file()) {
                let _ = fs::remove_file(&record);
            }
            require(!record.exists(), "gateway_shutdown_unconfirmed")?;
        }
    }
    vm::stop_role(Role::Gateway, true)?;
    if state()? == "failed" {
        vm::execute(
            "/usr/bin/systemctl",
            &["reset-failed".to_owned(), unit()],
        )?;
    }
    require(state()? == "inactive", "gateway_still_running")
}

pub fn prepare() -> Result<Zeroizing<String>> {
    require(state()? == "active", "gateway_unavailable")?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(bytes.as_mut()))
        .map_err(|_| Error("random_failed"))?;
    let token = Zeroizing::new(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    // Only the point-to-point Ethernet socket is accessible to the session VM.
    // Its parent remains private to UID 1101; systemd binds this one socket.
    let inside = if pooled() {
        pool_inside_socket()?
    } else {
        oblivion_host::scope::path("/run/oblivion-gateway-vm/inside.sock")
    };
    let path = std::ffi::CString::new(inside.as_bytes())
        .map_err(|_| Error("gateway_network_unavailable"))?;
    let owner = if pooled() { vm::GATEWAY_UID } else { oblivion_host::scope::uid(vm::GATEWAY_UID) };
    require(
        unsafe { libc::chown(path.as_ptr(), owner, oblivion_host::scope::uid(vm::VM_UID)) } == 0,
        "gateway_network_unavailable",
    )?;
    fs::set_permissions(
        Path::new(&inside),
        fs::Permissions::from_mode(0o660),
    )
    .map_err(|_| Error("gateway_network_unavailable"))?;
    Ok(token)
}

pub fn grant(token: &str, tools: Option<Tools>) -> Result<()> {
    require(!crate::onion_host::prepared()?, "transfer_active")?;
    request(&Request::Grant { token, tools, rotation_allowed: true }, true)
}

// OnionShare has its own Tor gateway. Serialize its lifecycle with rotation
// before starting any external transfer; an unacknowledged interlock fails shut.
pub fn rotation_allowed(allowed: bool) -> Result<()> {
    if crate::storage::session_info()?.is_some_and(|(_, mode)| mode == "agent") && state()? == "active" {
        if let Err(error) = request(&Request::RotationAllowed { allowed }, true) {
            destroy()?;
            return Err(error);
        }
    }
    Ok(())
}

pub fn revoke() -> Result<()> {
    if state()? == "active" && request(&Request::Revoke {}, false).is_ok() {
        return Ok(());
    }
    // A missing acknowledgement is not a successful revocation. Destroy the
    // entire gateway before allowing storage closure or another session.
    destroy()
}

pub fn policy(tools: Tools) -> Result<()> {
    if let Err(error) = request(&Request::Policy { tools }, true) {
        // Never keep an old, more permissive grant after an unconfirmed change.
        destroy()?;
        return Err(error);
    }
    Ok(())
}

/// Reconfigure this Safe's existing gateway without replacing its Ethernet
/// socket or the running agent VM. A confirmed failure leaves the route blocked
/// and retryable. An ambiguous acknowledgement destroys the gateway.
pub fn change_transport(transport: &Transport) -> Result<()> {
    transport.validate().map_err(Error)?;
    require(!crate::onion_host::prepared()?, "transfer_active")?;
    require(state()? == "active", "gateway_unavailable")?;
    let active = crate::storage::session_info()?.is_some_and(|(_, mode)| mode == "agent");
    #[derive(Serialize)]
    struct Change<'a> { operation: &'static str, transport: &'a Transport }
    let bytes = Zeroizing::new(serde_json::to_vec(&Change { operation: "transport-change", transport })
        .map_err(|_| Error("gateway_encode_failed"))?);
    let result = (|| {
        let stream = UnixStream::connect(&socket()).map_err(|_| Error("gateway_unavailable"))?;
        peer(&stream, 0)?;
        let mut channel = Channel::new(&stream, Duration::from_secs(180));
        send(&mut channel, &bytes)?;
        let status: Status = serde_json::from_slice(&receive(&mut channel)?)
            .map_err(|_| Error("invalid_gateway_status"))?;
        require(status.configured && status.active == active, "gateway_state_mismatch")?;
        require(status.ok || !status.refused, "proxy_login_refused")?;
        require(status.ok || !status.silent, "proxy_not_answering")?;
        Ok(status)
    })();
    match result {
        Ok(status) if status.ok => Ok(()),
        Err(Error(code @ ("proxy_login_refused" | "proxy_not_answering"))) => Err(Error(code)),
        Ok(status) => Err(Error(failed_change(status.error.as_deref(), matches!(transport, Transport::Tor {})))),
        Err(error) => { destroy()?; Err(error) }
    }
}

/// A change the gateway confirmed as failed: its route stays shut and the
/// change can be retried. It names the transport that was chosen, since a
/// Tor that failed is not a proxy to check, and only Tor's own deadline is a
/// timeout (W-503). The gateway's code itself goes to network status only.
fn failed_change(error: Option<&str>, tor: bool) -> &'static str {
    match (tor, error) {
        (true, Some("transport_bootstrap_timeout")) => "tor_change_timeout",
        (true, _) => "tor_change_failed",
        (false, _) => "transport_change_blocked",
    }
}

/// Accept only a short fixed-alphabet code from the gateway VM, never text.
fn change_code(error: Option<String>) -> Option<String> {
    error.filter(|code| (1..=64).contains(&code.len())
        && code.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'))
}

pub fn ready() -> Result<()> {
    match state()?.as_str() {
        "active" => request(&Request::Check {}, false),
        // Only an explicit new run should restart a failed unit after cleanup.
        "failed" => Err(Error("gateway_start_failed")),
        _ => Err(Error("gateway_not_ready")),
    }
}

fn request(request: &Request<'_>, active: bool) -> Result<()> {
    let stream = UnixStream::connect(&socket()).map_err(|_| Error("gateway_unavailable"))?;
    peer(&stream, 0)?;
    let mut channel = Channel::new(
        &stream,
        Duration::from_secs(if matches!(request, Request::Stop {}) {
            30
        } else {
            10
        }),
    );
    let bytes =
        Zeroizing::new(serde_json::to_vec(request).map_err(|_| Error("gateway_encode_failed"))?);
    send(&mut channel, &bytes)?;
    configured(&mut channel, active)
}

pub fn serve(
    config: &vm::Config,
    transport: Transport,
    network: bool,
) -> Result<()> {
    require(
        network || matches!(transport, Transport::Tor {}),
        "external_proxy_requires_network",
    )?;
    let _lock = lock_named("gateway.lock")?;
    config.validate()?;
    config.start_role(Role::Gateway)?;
    let result = connected(transport, network);
    let stopped = vm::stop_role(Role::Gateway, true);
    result?;
    stopped
}

pub fn serve_pool(
    config: &vm::Config,
    transport: Transport,
    network: bool,
) -> Result<()> {
    require(
        network || matches!(transport, Transport::Tor {}),
        "external_proxy_requires_network",
    )?;
    let _lock = lock_named("gateway.lock")?;
    config.validate()?;
    let slot = oblivion_host::scope::current().index();
    let lease = crate::gateway_pool::lease(slot)?;
    let record = PoolLease {
        vm: lease.vm,
        cell: lease.cell,
        generation: lease.generation,
        inside_socket: lease.inside_socket.clone(),
    };
    let bytes = serde_json::to_vec(&record).map_err(|_| Error("gateway_pool_lease_invalid"))?;
    crate::storage::write_key_file("pool-lease.json", &bytes)?;
    let result = connected_stream(&lease.stream, transport, network);
    let released = crate::gateway_pool::release(&lease.stream);
    match result {
        Ok(()) => released,
        Err(error) => {
            let _ = released;
            Err(error)
        }
    }
}

fn connected(transport: Transport, network: bool) -> Result<()> {
    let stream = UnixStream::connect(format!("{}/control.sock", Role::Gateway.runtime()))
        .map_err(|_| Error("gateway_channel_unavailable"))?;
    peer(&stream, oblivion_host::scope::uid(vm::GATEWAY_UID))?;
    vm::resume_gateway()?;
    connected_stream(&stream, transport, network)
}

fn connected_stream(stream: &UnixStream, transport: Transport, network: bool) -> Result<()> {
    let mut tor = matches!(transport, Transport::Tor {});
    let mut channel = Channel::new(stream, Duration::from_secs(60));
    let ready: Ready = serde_json::from_slice(&receive(&mut channel)?)
        .map_err(|_| Error("invalid_gateway_ready"))?;
    require(ready.ready && ready.version == 1, "invalid_gateway_ready")?;
    let request = Zeroizing::new(serde_json::to_vec(&serde_json::json!({"operation":"configure-tools", "transport":&transport}))
        .map_err(|_| Error("gateway_encode_failed"))?);
    let mut channel = Channel::new(stream, Duration::from_secs(30));
    send(&mut channel, &request)?;
    drop(request);
    drop(transport);
    configured(&mut channel, false)?;
    // SOCKS does not read, import, checkpoint or mutate Tor's saved guards.
    let mut saved = if tor {
        crate::storage::tor_state(oblivion_host::tor_profile::Purpose::Model)?
    } else {
        None
    };
    let writable = crate::storage::tor_state_writable()?;
    let bootstrapped = if tor {
        #[derive(Serialize)]
        struct Initialize<'a> {
            operation: &'static str,
            state: Option<&'a str>,
        }
        let initial = serde_json::to_vec(&Initialize {
            operation: "tor-initialize",
            state: saved.as_ref().map(oblivion_tor_state::State::as_str),
        })
        .map_err(|_| Error("gateway_encode_failed"))?;
        exchange(stream, &initial, false)?;
        checkpoint(stream, &mut saved, writable, false)?
    } else {
        true
    };
    let mut network_ready = !network || bootstrapped;
    if network && tor {
        exchange(stream, b"{\"operation\":\"tor-enable\"}", false)?;
    }
    let mut observed = observe(stream)?;
    let mut observed_at = Instant::now();
    network_ready = network_ready && observed.isolated && (!network || observed.ready);
    if let Ok(meta) = fs::symlink_metadata(&socket()) {
        require(meta.file_type().is_socket(), "invalid_gateway_socket")?;
        fs::remove_file(&socket()).map_err(|_| Error("gateway_socket_failed"))?;
    }
    let listener = UnixListener::bind(&socket()).map_err(|_| Error("gateway_socket_failed"))?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error("gateway_socket_failed"))?;
    crate::ipc::notify_ready()?;
    let mut active = false;
    let mut transport_failed = false;
    let mut change_error = None;
    let mut session = None;
    let mut checked = Instant::now();
    // Only privileged storage workers can request a grant or revocation.
    loop {
        if let Some(process) = &session {
            if session_exited(process)? {
                exchange(stream, b"{\"operation\":\"revoke\"}", false)?;
                active = false;
                session = None;
            }
        }
        match listener.accept() {
            Ok((client, _)) => {
                peer(&client, 0)?;
                let bytes = receive(&mut Channel::new(&client, Duration::from_secs(5)))?;
                let request: Request<'_> =
                    serde_json::from_slice(&bytes).map_err(|_| Error("invalid_gateway_request"))?;
                if matches!(request, Request::Observe {}) {
                    let observation = Observation {
                        ready: network_ready && network,
                        isolated: observed.isolated,
                        tor,
                        age_ms: observed_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                        tor_progress: observed.tor_progress.filter(|value| *value <= 100),
                        proxy_refused: observed.proxy_refused,
                        proxy_silent: observed.proxy_silent,
                        blocked: transport_failed,
                        change_error: change_error.clone(),
                    };
                    send(
                        &mut Channel::new(&client, Duration::from_secs(2)),
                        &serde_json::to_vec(&observation)
                            .map_err(|_| Error("gateway_encode_failed"))?,
                    )?;
                    continue;
                }
                if matches!(request, Request::Refused {}) {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Report {
                        ok: bool,
                        refused: Vec<Refused>,
                    }
                    let mut private = Channel::new(stream, Duration::from_secs(10));
                    send(&mut private, b"{\"operation\":\"refused\"}")?;
                    let report: Report = serde_json::from_slice(&receive(&mut private)?)
                        .map_err(|_| Error("invalid_gateway_refusals"))?;
                    require(report.ok && report.refused.len() <= REFUSED_LIMIT, "invalid_gateway_refusals")?;
                    send(
                        &mut Channel::new(&client, Duration::from_secs(2)),
                        &serde_json::to_vec(&oblivion_transport::rules::Blocked { refused: report.refused })
                            .map_err(|_| Error("gateway_encode_failed"))?,
                    )?;
                    continue;
                }
                if let Request::TransportChange { transport: selected } = &request {
                    require(network || matches!(selected, Transport::Tor {}), "external_proxy_requires_network")?;
                    if matches!(selected, Transport::Tor {}) && saved.is_none() {
                        saved = crate::storage::tor_state(oblivion_host::tor_profile::Purpose::Model)?;
                    }
                    #[derive(Serialize)]
                    struct Change<'a> { operation: &'static str, transport: &'a Transport, state: Option<&'a str> }
                    let bytes = Zeroizing::new(serde_json::to_vec(&Change {
                        operation: "transport-change", transport: selected,
                        state: saved.as_ref().map(oblivion_tor_state::State::as_str),
                    }).map_err(|_| Error("gateway_encode_failed"))?);
                    let mut private = Channel::new(stream, Duration::from_secs(150));
                    send(&mut private, &bytes)?;
                    let status: Status = serde_json::from_slice(&receive(&mut private)?)
                        .map_err(|_| Error("invalid_gateway_status"))?;
                    require(status.configured && status.active == active, "gateway_state_mismatch")?;
                    if status.ok {
                        let had_tor = tor;
                        tor = matches!(selected, Transport::Tor {});
                        if had_tor || tor { checkpoint(stream, &mut saved, writable, false)?; }
                    }
                    transport_failed = !status.ok;
                    change_error = if status.ok { None } else { change_code(status.error) };
                    observed = observe(stream)?;
                    observed_at = Instant::now();
                    checked = Instant::now();
                    network_ready = status.ok && observed.isolated && observed.ready;
                    let refused = !status.ok && observed.proxy_refused;
                    let silent = !status.ok && observed.proxy_silent;
                    send(&mut Channel::new(&client, Duration::from_secs(5)),
                        &serde_json::to_vec(&serde_json::json!({"ok":status.ok,"configured":true,"active":active,"refused":refused,"silent":silent,"error":change_error}))
                            .map_err(|_| Error("gateway_encode_failed"))?)?;
                    continue;
                }
                if matches!(request, Request::Check {} | Request::Grant { .. })
                    && (!network_ready || observed_at.elapsed() > Duration::from_secs(10))
                {
                    // A refused login or a silent proxy will not connect
                    // however long a start waits: say so at once.
                    let current = observed_at.elapsed() <= Duration::from_secs(10);
                    send(
                        &mut Channel::new(&client, Duration::from_secs(5)),
                        if observed.proxy_refused && current {
                            b"{\"ok\":false,\"configured\":true,\"active\":false,\"refused\":true}"
                                .as_slice()
                        } else if observed.proxy_silent && current {
                            b"{\"ok\":false,\"configured\":true,\"active\":false,\"silent\":true}"
                                .as_slice()
                        } else {
                            b"{\"ok\":false,\"configured\":true,\"active\":false}".as_slice()
                        },
                    )?;
                    continue;
                }
                if matches!(request, Request::Stop {}) {
                    if tor {
                        checkpoint(stream, &mut saved, writable, true)?;
                    } else {
                        exchange(stream, b"{\"operation\":\"shutdown\"}", false)?;
                    }
                    send(
                        &mut Channel::new(&client, Duration::from_secs(5)),
                        b"{\"ok\":true,\"configured\":true,\"active\":false}",
                    )?;
                    return Ok(());
                }
                let next = match request {
                    Request::Grant { token, .. } => {
                        require(
                            !active
                                && token.len() == 64
                                && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
                            "invalid_gateway_grant",
                        )?;
                        // QEMU is already running with its vCPUs paused. Bind
                        // this grant to that process before it can use the API.
                        session = Some(watch_session()?);
                        true
                    }
                    Request::Revoke {} => false,
                    Request::Policy { .. } | Request::RotationAllowed { .. } => {
                        require(active, "gateway_grant_required")?;
                        true
                    }
                    Request::Check {} => active,
                    Request::Stop {} | Request::Observe {} | Request::Refused {} | Request::TransportChange { .. } => unreachable!(),
                };
                exchange(
                    stream,
                    if matches!(request, Request::Check {}) {
                        b"{\"operation\":\"status\"}"
                    } else {
                        &bytes
                    },
                    next,
                )?;
                active = next;
                if matches!(request, Request::Policy { .. }) {
                    observed = observe(stream)?;
                    observed_at = Instant::now();
                    network_ready = observed.isolated && observed.ready;
                }
                if !active {
                    session = None;
                }
                send(
                    &mut Channel::new(&client, Duration::from_secs(5)),
                    if active {
                        b"{\"ok\":true,\"configured\":true,\"active\":true}"
                    } else {
                        b"{\"ok\":true,\"configured\":true,\"active\":false}"
                    },
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(Error("gateway_socket_failed")),
        }
        std::thread::sleep(Duration::from_millis(250));
        exchange(stream, b"{\"operation\":\"status\"}", active)?;
        if checked.elapsed() >= Duration::from_secs(4) {
            checked = Instant::now();
            let bootstrapped = if tor && !transport_failed {
                checkpoint(stream, &mut saved, writable, false)?
            } else {
                true
            };
            observed = observe(stream)?;
            observed_at = Instant::now();
            network_ready = observed.isolated && (!network || (bootstrapped && observed.ready));
        }
    }
}

fn watch_session() -> Result<OwnedFd> {
    // Connect only while the guest is paused, then release the console before
    // the manager attaches. No guest output or extra virtual device is needed.
    let console = UnixStream::connect(&oblivion_host::scope::path("/run/oblivion-session/console.sock"))
        .map_err(|_| Error("session_watch_unavailable"))?;
    peer(&console, oblivion_host::scope::uid(vm::VM_UID))?;
    let mut fd = -1;
    let mut size = size_of::<libc::c_int>() as libc::socklen_t;
    // SO_PEERPIDFD is Linux 6.5+; 77 is its x86_64/aarch64 ABI value, not yet
    // exported by the pinned libc crate. This avoids reopening a recycled PID.
    require(
        unsafe {
            libc::getsockopt(
                console.as_raw_fd(),
                libc::SOL_SOCKET,
                77,
                (&mut fd as *mut libc::c_int).cast(),
                &mut size,
            )
        } == 0,
        "session_watch_unavailable",
    )?;
    let process = unsafe { OwnedFd::from_raw_fd(fd) };
    require(!session_exited(&process)?, "session_already_exited")?;
    Ok(process)
}

fn session_exited(process: &OwnedFd) -> Result<bool> {
    let mut descriptor = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    require(
        unsafe { libc::poll(&mut descriptor, 1, 0) } >= 0,
        "session_watch_failed",
    )?;
    Ok(descriptor.revents != 0)
}

pub fn peer(stream: &UnixStream, uid: u32) -> Result<()> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    require(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut length,
            ) == 0
        } && peer.uid == uid,
        "invalid_gateway_peer",
    )
}

fn exchange(stream: &UnixStream, bytes: &[u8], active: bool) -> Result<()> {
    let mut channel = Channel::new(stream, Duration::from_secs(30));
    send(&mut channel, bytes)?;
    configured(&mut channel, active)
}

fn configured(stream: &mut Channel<'_>, active: bool) -> Result<()> {
    let status: Status =
        serde_json::from_slice(&receive(stream)?).map_err(|_| Error("invalid_gateway_status"))?;
    require(status.ok || !status.refused, "proxy_login_refused")?;
    require(status.ok || !status.silent, "proxy_not_answering")?;
    require(status.ok, "gateway_not_ready")?;
    require(
        status.configured && status.active == active,
        "gateway_state_mismatch",
    )
}

fn checkpoint(
    stream: &UnixStream,
    saved: &mut Option<oblivion_tor_state::State>,
    writable: bool,
    stop: bool,
) -> Result<bool> {
    let mut channel = Channel::new(stream, Duration::from_secs(30));
    send(
        &mut channel,
        if stop {
            b"{\"operation\":\"tor-snapshot\",\"stop\":true}"
        } else {
            b"{\"operation\":\"tor-snapshot\",\"stop\":false}"
        },
    )?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Snapshot {
        ok: bool,
        state: String,
        bootstrapped: bool,
    }
    let snapshot: Snapshot = serde_json::from_slice(&receive(&mut channel)?)
        .map_err(|_| Error("invalid_tor_snapshot"))?;
    require(snapshot.ok, "tor_snapshot_failed")?;
    let state = oblivion_tor_state::State::parse(&snapshot.state)
        .map_err(|_| Error("invalid_tor_state"))?;
    if saved
        .as_ref()
        .is_none_or(|previous| !previous.same_guards(&state))
    {
        if writable {
            crate::storage::save_tor_state(oblivion_host::tor_profile::Purpose::Model, &state)?;
        }
        *saved = Some(state);
    }
    Ok(snapshot.bootstrapped
        && saved
            .as_ref()
            .is_some_and(oblivion_tor_state::State::has_guards))
}

fn send(stream: &mut Channel<'_>, bytes: &[u8]) -> Result<()> {
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|()| stream.write_all(bytes))
        .map_err(|_| Error("gateway_channel_failed"))
}

fn receive(stream: &mut Channel<'_>) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    stream
        .read_exact(&mut size)
        .map_err(|_| Error("gateway_channel_failed"))?;
    let size = u32::from_be_bytes(size) as usize;
    require((1..=512 * 1024).contains(&size), "invalid_gateway_frame")?;
    let mut bytes = Zeroizing::new(vec![0; size]);
    stream
        .read_exact(&mut bytes)
        .map_err(|_| Error("gateway_channel_failed"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{Status, change_code, failed_change};

    #[test]
    fn only_tors_own_deadline_is_reported_as_a_timeout() {
        // W-503: a parse error after 0.2 s was reported as "did not connect in time".
        assert_eq!(failed_change(Some("transport_bootstrap_timeout"), true), "tor_change_timeout");
        for error in [Some("invalid_exit_identity"), Some("circuit_build_failed"), Some("transport_drain_timeout"), None] {
            assert_eq!(failed_change(error, true), "tor_change_failed", "{error:?}");
        }
        for error in [Some("transport_bootstrap_timeout"), Some("invalid_ready"), None] {
            assert_eq!(failed_change(error, false), "transport_change_blocked", "{error:?}");
        }
    }

    #[test]
    fn the_gateways_failure_code_is_read_and_bounded() {
        // The gateway VM's reply to a failed change, as its own tests write it.
        let status: Status = serde_json::from_str(
            r#"{"ok":false,"configured":true,"active":true,"error":"invalid_exit_identity"}"#,
        ).unwrap();
        assert!(!status.ok);
        assert_eq!(change_code(status.error).as_deref(), Some("invalid_exit_identity"));
        // Every other reply, and the owner's relay after a success, have none.
        for reply in [
            r#"{"ok":true,"configured":true,"active":false}"#,
            r#"{"ok":true,"configured":true,"active":true,"refused":false,"silent":false,"error":null}"#,
        ] {
            assert!(serde_json::from_str::<Status>(reply).unwrap().error.is_none(), "{reply}");
        }
        // Only a short fixed-alphabet code is kept, never text.
        for text in [String::new(), "Tor said no".into(), "Alice".into(), "x\n".into(), "a".repeat(65)] {
            assert_eq!(change_code(Some(text.clone())), None, "{text:?}");
        }
    }
}
