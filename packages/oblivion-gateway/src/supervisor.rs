use crate::cell::CellEnv;
use crate::cell::{cgroup_path, enter_namespace_and_cgroup, open_netns};
use oblivion_gateway::egress::{ProbeSchedule, Tools};
use oblivion_transport::Transport;
use oblivion_transport::policy::Access;
use oblivion_transport::rules::{Refusals, Refused};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const FRAME_LIMIT: usize = 512 * 1024;
/// How long a transport change waits for one verification circuit.
const CIRCUIT_ATTEMPT: Duration = Duration::from_secs(15);
// One JSON line of at most 32 refusals, each naming a hostname of up to 253 bytes.
const REFUSED_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Request {
    ConfigureTools {
        #[serde(default)]
        transport: Transport,
    },
    TransportChange {
        transport: Transport,
        state: Option<String>,
    },
    Grant {
        token: Zeroizing<String>,
        #[serde(default)]
        tools: Option<Tools>,
        #[serde(default)]
        rotation_allowed: bool,
    },
    RotationAllowed { allowed: bool },
    Revoke {},
    Policy {
        tools: Tools,
    },
    Status {},
    Observe {},
    Refused {},
    Shutdown {},
    TorInitialize {
        state: Option<String>,
    },
    TorEnable {},
    TorSnapshot {
        stop: bool,
    },
    #[serde(rename = "pool-init")]
    PoolInit {
        cell: u8,
        generation: u32,
        inside_mac: String,
        outside_mac: String,
    },
    #[serde(rename = "pool-destroy")]
    PoolDestroy {},
}

#[derive(Serialize)]
struct Reply {
    ok: bool,
    configured: bool,
    active: bool,
    /// Why a transport change failed, for the host's diagnostics only.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
}

pub fn run() -> io::Result<()> {
    if std::env::args_os().len() != 1
        || unsafe { libc::geteuid() } != 0
        || std::fs::read_to_string("/proc/swaps")?.lines().count() != 1
    {
        return Err(io::Error::other("isolation_required"));
    }
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
    } {
        return Err(io::Error::last_os_error());
    }
    unsafe { libc::umask(0o077) };
    if let Some(cells) = pool_cells()? {
        return crate::pool::run(cells);
    }
    let mut channel = Channel::open()?;
    let mut grant = None;
    // This handshake contains no operational secrets and precedes configuration.
    channel.write(b"{\"ready\":true,\"version\":1}", &mut grant)?;
    let mut env = CellEnv::dedicated();
    let result = serve_env(&mut channel, &mut grant, &mut env);
    if let Some(mut grant) = grant.take() {
        grant.stop()?;
    }
    if result.is_err() {
        // Failures close the current grant before reporting anything. A broken
        // control channel cannot be reattached to reuse this VM's credential.
        let _ = channel.write(b"{\"ok\":false,\"error\":\"control_failed\"}", &mut grant);
    }
    result
}

/// A pooled cell thread shares the hardened guest process but owns one virtio
/// port and one isolated cell. It keeps running across cell generations.
fn pool_cells() -> io::Result<Option<u8>> {
    let cmdline = std::fs::read_to_string("/proc/cmdline")?;
    let mut found = None;
    for token in cmdline.split_whitespace() {
        if let Some(value) = token.strip_prefix("oblivion.pool=") {
            let cells: u8 = value.parse().map_err(|_| io::Error::other("invalid_pool_cells"))?;
            if !(1..=4).contains(&cells) || found.is_some() {
                return Err(io::Error::other("invalid_pool_cells"));
            }
            found = Some(cells);
        }
    }
    Ok(found)
}

pub(crate) fn run_pool_cell(port: &str, env: CellEnv) -> io::Result<()> {
    let mut channel = Channel::open_port(port)?;
    let mut grant = None;
    channel.write(b"{\"ready\":true,\"version\":1}", &mut grant)?;
    let mut env = env;
    loop {
        let error = match serve_env(&mut channel, &mut grant, &mut env) {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if let Some(mut current) = grant.take() {
            let _ = current.stop();
        }
        let code = error.to_string();
        let channel_broken = matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
                | io::ErrorKind::WouldBlock
        ) || matches!(
            code.as_str(),
            "invalid_frame_length"
                | "invalid_request"
                | "invalid_pool_operation"
                | "invalid_pool_initialization"
                | "cell_cleanup_failed"
        );
        if channel_broken {
            return Err(error);
        }
        // A worker or Tor failure inside one cell must not terminate the pool
        // supervisor: tear down only this cell's process group, network
        // namespace, tmpfs and cgroup, report a failed status to the broker,
        // and wait to be reset or leased again. Errors that make the control
        // channel or cell cleanup untrustworthy still fail the pool VM closed.
        if env.root.is_some() {
            let index = env.cell.ok_or_else(|| io::Error::other("invalid_pool_operation"))?;
            crate::pool::destroy_cell(&env)?;
            env = crate::pool::empty_cell(index);
        }
        if channel.reply_pending {
            // A request was read and its handler failed. Reply once so the
            // broker's request/reply pairing stays aligned; the next status
            // poll makes the owning gateway release this cell.
            channel.write(
                &serde_json::to_vec(&Reply {
                    ok: false,
                    configured: true,
                    active: false,
                    error: Some("cell_failed"),
                })?,
                &mut grant,
            )?;
        }
        // Without a pending request the failure happened between frames
        // (worker exit while idle). Return to serve_env empty; the next
        // request, including pool-destroy, is paired normally.
    }
}

fn serve_env(channel: &mut Channel, grant: &mut Option<Grant>, env: &mut CellEnv) -> io::Result<()> {
    let pooled = env.cell.is_some();
    let mut ready = !pooled;
    let mut transport = None;
    let mut tor = None;
    let mut firewall = None;
    let mut access = Access::Strict;
    let mut transport_blocked = false;
    // Kept only in this process's memory: the gateway VM and its RAM end
    // when the Safe closes. Never logged, written or included in diagnostics.
    let mut refused = Refusals::default();
    // An external proxy is checked on start and on change, not on every
    // observation: each check is an authenticated connection the proxy sees.
    let mut probes = ProbeSchedule::default();
    loop {
        if let Some(grant) = grant.as_mut() {
            if !transport_blocked && grant.poll_rotation(transport.as_ref(), tor.as_ref())? {
                firewall = Some(crate::network::snapshot(env)?);
            }
        }
        let bytes = channel.read(grant)?;
        // Collect before any request can stop the connector and lose them.
        if let Some(plane) = grant.as_mut().and_then(|grant| grant.plane.as_mut()) {
            refused.merge(plane.refused(), Instant::now());
        }
        let request: Request =
            serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid_request"))?;
        drop(bytes);
        let shutdown = matches!(request, Request::Shutdown {});
        match request {
            Request::PoolInit { cell, generation, inside_mac, outside_mac } if pooled => {
                if ready || transport.is_some() || grant.is_some() || tor.is_some() {
                    return Err(io::Error::other("invalid_pool_initialization"));
                }
                let index = env.cell.ok_or_else(|| io::Error::other("invalid_pool_initialization"))?;
                if cell != index {
                    return Err(io::Error::other("invalid_pool_initialization"));
                }
                *env = crate::pool::initialize_cell(index, generation, &inside_mac, &outside_mac)?;
                ready = true;
                firewall = None;
                transport_blocked = false;
                access = Access::Strict;
                refused = Refusals::default();
                probes = ProbeSchedule::default();
                channel.write(&serde_json::to_vec(&Reply {
                    ok: true, configured: false, active: false, error: None,
                })?, grant)?;
                continue;
            }
            Request::PoolDestroy {} if pooled => {
                if let Some(mut current) = grant.take() {
                    current.stop()?;
                }
                drop(tor.take());
                crate::pool::destroy_cell(env)?;
                *env = crate::pool::empty_cell(index_of(env)?);
                ready = false;
                transport = None;
                firewall = None;
                transport_blocked = false;
                access = Access::Strict;
                refused = Refusals::default();
                probes = ProbeSchedule::default();
                channel.write(&serde_json::to_vec(&Reply {
                    ok: true, configured: false, active: false, error: None,
                })?, grant)?;
                continue;
            }
            Request::PoolInit { .. } | Request::PoolDestroy {} => {
                return Err(io::Error::other("invalid_pool_operation"));
            }
            _ if !ready => {
                return Err(io::Error::other("pool_cell_not_initialized"));
            }
            Request::TorInitialize { state } => {
                if tor.is_some()
                    || grant.is_some()
                    || transport.is_none()
                    || !matches!(transport, Some(Transport::Tor {}))
                {
                    return Err(io::Error::other("invalid_tor_initialization"));
                }
                let state = state
                    .as_deref()
                    .map(oblivion_tor_state::State::parse)
                    .transpose()
                    .map_err(|_| io::Error::other("invalid_tor_state"))?;
                tor = Some(if pooled { crate::tor::Tor::initialize_pool(env, state)? } else { crate::tor::Tor::initialize(state)? });
            }
            Request::TorEnable {} => {
                tor.as_ref()
                    .ok_or_else(|| io::Error::other("tor_not_initialized"))?
                    .enable()?;
            }
            Request::TorSnapshot { stop } => {
                if stop {
                    if let Some(mut current) = grant.take() {
                        current.stop()?;
                    }
                }
                let state = tor
                    .as_mut()
                    .ok_or_else(|| io::Error::other("tor_not_initialized"))?
                    .snapshot(stop)?;
                #[derive(Serialize)]
                struct Snapshot<'a> {
                    ok: bool,
                    state: &'a str,
                    bootstrapped: bool,
                }
                channel.write(
                    &serde_json::to_vec(&Snapshot {
                        ok: true,
                        state: state.as_str(),
                        bootstrapped: !stop
                            && tor
                                .as_ref()
                                .ok_or_else(|| io::Error::other("tor_not_initialized"))?
                                .bootstrapped()?,
                    })?,
                    grant,
                )?;
                continue;
            }
            Request::ConfigureTools { transport: selected } => {
                if transport.is_some() {
                    return Err(io::Error::other("invalid_configuration"));
                }
                crate::network::configure(env, &selected)?;
                firewall = Some(crate::network::snapshot(env)?);
                transport = Some(selected);
            }
            Request::TransportChange { transport: selected, state } => {
                if transport.is_none() {
                    return Err(io::Error::other("not_configured"));
                }
                transport_blocked = true;
                let result = change_transport(grant, &mut tor, &selected, access, state.as_deref(), env);
                if result.is_err() {
                    // A failed route is an explicit latched state. The same
                    // private control channel can retry without replacing the
                    // VM or its point-to-point NIC socket.
                    crate::network::rotation_block(env)?;
                    if let Some(grant) = grant.as_mut() {
                        grant.blocked = true;
                        if let Some(mut plane) = grant.plane.take() { plane.stop()?; }
                    }
                    if let Some(tor) = &tor { let _ = tor.disable(); }
                } else {
                    transport_blocked = false;
                }
                probes.recheck();
                if result.as_ref().is_err_and(|error| error.to_string() == "proxy_login_refused") {
                    probes.record_refused(Instant::now());
                }
                if result
                    .as_ref()
                    .is_err_and(|error| error.to_string() == "proxy_silent")
                {
                    probes.record_silent(Instant::now(), true);
                }
                if result.is_ok()
                    && access != Access::Offline
                    && matches!(selected, Transport::Socks5 { .. })
                {
                    // change_transport has just checked the proxy.
                    probes.record(true, Instant::now());
                }
                if result.is_ok() && matches!(selected, Transport::Tor {}) {
                    refused.forget_needs_tor();
                }
                transport = Some(selected);
                firewall = Some(crate::network::snapshot(env)?);
                channel.write(&serde_json::to_vec(&Reply {
                    ok: result.is_ok(), configured: true, active: grant.is_some(),
                    error: result.as_ref().err().map(change_failure),
                })?, grant)?;
                continue;
            }
            Request::Grant { token, tools, rotation_allowed } => {
                if transport_blocked || grant.is_some()
                    || token.len() != 64
                    || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(io::Error::other("invalid_grant"));
                }
                let transport = transport
                    .as_ref()
                    .ok_or_else(|| io::Error::other("not_configured"))?;
                if matches!(transport, Transport::Tor {}) && tor.is_none() {
                    return Err(io::Error::other("tor_not_initialized"));
                }
                access = tools.as_ref().map_or(Access::Strict, |tools| tools.access);
                if access == Access::Offline {
                    return Err(io::Error::other("offline_grant_denied"));
                }
                if let Some(tools) = &tools {
                    refused.retain(tools);
                }
                probes.recheck();
                *grant = Some(Grant::start(
                    &token,
                    transport,
                    tools,
                    env,
                )?);
                grant.as_mut().unwrap().rotation_allowed = rotation_allowed;
            }
            Request::RotationAllowed { allowed } => {
                let grant = grant.as_mut().ok_or_else(|| io::Error::other("grant_required"))?;
                if grant.blocked { return Err(io::Error::other("rotation_recovery_required")); }
                grant.rotation_allowed = allowed;
            }
            Request::Policy { tools } => {
                // An explicit failed rotation stays latched; a mode change must
                // not replace its firewall with a permissive transport policy.
                if transport_blocked || grant.as_ref().is_some_and(|grant| grant.blocked) {
                    return Err(io::Error::other("rotation_recovery_required"));
                }
                let mut previous = grant
                    .take()
                    .ok_or_else(|| io::Error::other("grant_required"))?;
                previous.stop()?;
                let transport = transport
                    .as_ref()
                    .ok_or_else(|| io::Error::other("not_configured"))?;
                if tools.access == Access::Offline {
                    crate::network::offline(env)?;
                    if let Some(tor) = &tor {
                        tor.disable()?;
                    }
                } else if access == Access::Offline {
                    crate::network::configure(env, transport)?;
                    if let Some(tor) = &tor {
                        tor.enable()?;
                    }
                }
                firewall = Some(crate::network::snapshot(env)?);
                access = tools.access;
                refused.retain(&tools);
                probes.recheck();
                *grant = Some(Grant::start(
                    &previous.token,
                    transport,
                    Some(tools),
                    env,
                )?);
                grant.as_mut().unwrap().rotation_allowed = previous.rotation_allowed;
            }
            Request::Revoke {} | Request::Shutdown {} => {
                if let Some(mut current) = grant.take() {
                    current.stop()?;
                    // Destroy a latched gateway instead of allowing a later
                    // grant to mistake its blocked ruleset for a ready route.
                    if current.blocked {
                        return Err(io::Error::other("rotation_recovery_required"));
                    }
                }
            }
            Request::Status {} => {}
            Request::Refused {} => {
                #[derive(Serialize)]
                struct Report {
                    ok: bool,
                    refused: Vec<Refused>,
                }
                channel.write(
                    &serde_json::to_vec(&Report {
                        ok: true,
                        refused: refused.report(Instant::now()),
                    })?,
                    grant,
                )?;
                continue;
            }
            Request::Observe {} => {
                let isolated = firewall
                    .as_ref()
                    .is_some_and(|expected| crate::network::isolated(env, expected).unwrap_or(false));
                if !isolated {
                    return Err(io::Error::other("isolation_lost"));
                }
                let transport = transport
                    .as_ref()
                    .ok_or_else(|| io::Error::other("not_configured"))?;
                let progress = tor.as_ref().and_then(|tor| tor.progress().ok());
                let ready = !transport_blocked && access != Access::Offline && !grant.as_ref().is_some_and(|grant| grant.blocked)
                    && match transport {
                        Transport::Tor {} => progress == Some(100),
                        Transport::Socks5 { .. } => {
                            if grant
                                .as_mut()
                                .and_then(|grant| grant.plane.as_mut())
                                .is_some_and(Plane::proxy_failed)
                            {
                                probes.failed();
                            }
                            if probes.due(Instant::now()) {
                                match Process::start(
                                    Role::Probe,
                                    Zeroizing::new(serde_json::to_vec(
                                        &serde_json::json!({"probe": transport}),
                                    )?),
                                    env,
                                ) {
                                    Ok(_) => probes.record(true, Instant::now()),
                                    Err(error) if error.to_string() == "proxy_login_refused" => {
                                        probes.record_refused(Instant::now())
                                    }
                                    Err(error) if error.to_string() == "proxy_silent" => {
                                        probes.record_silent(Instant::now(), false)
                                    }
                                    Err(_) => probes.record(false, Instant::now()),
                                }
                            }
                            probes.ready()
                        }
                    };
                // Also after a failed change, which latches the route blocked.
                let proxy_refused =
                    !ready && matches!(transport, Transport::Socks5 { .. }) && probes.refused();
                let proxy_silent =
                    !ready && matches!(transport, Transport::Socks5 { .. }) && probes.silent();
                channel.write(
                    &serde_json::to_vec(
                        &serde_json::json!({"ready": ready, "isolated": isolated, "tor_progress": progress,
                            "proxy_refused": proxy_refused, "proxy_silent": proxy_silent}),
                    )?,
                    grant,
                )?;
                continue;
            }
        }
        channel.write(
            &serde_json::to_vec(&Reply {
                ok: true,
                configured: transport.is_some(),
                active: grant.is_some(),
                error: None,
            })?,
            grant,
        )?;
        if shutdown && !pooled {
            return Ok(());
        }
    }
}

fn index_of(env: &CellEnv) -> io::Result<u8> {
    env.cell.ok_or_else(|| io::Error::other("invalid_pool_operation"))
}

/// Why a transport change failed, as one of this supervisor's fixed codes.
/// Text from the kernel, Tor or a proxy never leaves the gateway VM.
fn change_failure(error: &io::Error) -> &'static str {
    const CODES: [&str; 33] = [
        "transport_drain_timeout", "transport_bootstrap_timeout", "tor_not_initialized",
        "invalid_tor_state", "tor_state_rejected", "tor_service_failed", "tor_stop_failed",
        "unsupported_tor_version", "unsafe_tor_file", "invalid_tor_cookie", "invalid_tor_peer",
        "unexpected_tor_reply", "tor_reply_too_large", "invalid_tor_information", "invalid_tor_line",
        "invalid_circuit_status", "invalid_exit_identity", "previous_exit_reused", "circuit_build_failed",
        "network_policy_failed", "missing_policy_input", "firewall_verification_failed", "isolation_lost",
        "rotation_control_missing", "proxy_login_refused", "proxy_silent", "invalid_ready",
        "missing_control", "grant_process_exited", "invalid_proxy_authentication",
        "invalid_proxy_endpoint", "internal_proxy_endpoint", "not_configured",
    ];
    let text = error.to_string();
    CODES.into_iter().find(|code| *code == text).unwrap_or(match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "io_timed_out",
        io::ErrorKind::NotFound => "io_not_found",
        io::ErrorKind::ConnectionRefused => "io_connection_refused",
        io::ErrorKind::AddrInUse => "io_address_in_use",
        _ => "change_failed",
    })
}

fn change_transport(
    grant: &mut Option<Grant>,
    tor: &mut Option<crate::tor::Tor>,
    selected: &Transport,
    access: Access,
    state: Option<&str>,
    env: &CellEnv,
) -> io::Result<()> {
    // This table precedes established connections. It stays installed across
    // process teardown, base-policy replacement and transport verification.
    crate::network::rotation_block(env)?;
    if let Some(grant) = grant.as_mut() {
        grant.blocked = true;
        if grant.pending.take().is_some() {
            grant.rotation.control.as_mut().ok_or_else(|| io::Error::other("rotation_control_missing"))?.write_all(b"U")?;
        }
        if let Some(mut plane) = grant.plane.take() { plane.stop()?; }
    }
    // Within the host's 150 s wait for this reply, with room for the data
    // plane's start after it. A Tor first started here needs most of it.
    let deadline = Instant::now() + Duration::from_secs(120);
    if let Some(tor) = tor.as_ref() {
        tor.disable()?;
        while !tor.drained()? {
            if Instant::now() >= deadline { return Err(io::Error::other("transport_drain_timeout")); }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    crate::network::change_transport(env, selected, access == Access::Offline)?;
    if matches!(selected, Transport::Tor {}) && tor.is_none() {
        let state = state.map(oblivion_tor_state::State::parse).transpose()
            .map_err(|_| io::Error::other("invalid_tor_state"))?;
        *tor = Some(if env.cell.is_some() { crate::tor::Tor::initialize_pool(env, state)? } else { crate::tor::Tor::initialize(state)? });
    }
    if access != Access::Offline {
        crate::network::transport_probe(env)?;
        match selected {
            Transport::Tor {} => {
                let tor = tor.as_ref().ok_or_else(|| io::Error::other("tor_not_initialized"))?;
                tor.enable()?;
                let mut circuit: Option<(u32, Instant)> = None;
                loop {
                    if Instant::now() >= deadline { return Err(io::Error::other("transport_bootstrap_timeout")); }
                    if tor.bootstrapped()? {
                        let state = match circuit {
                            Some((id, _)) => tor.circuit_state(id, &Default::default())?,
                            None => None,
                        };
                        if state == Some(true) {
                            break;
                        }
                        // Tor drops a circuit that fails at any relay, so it
                        // never becomes ready; one can also wait long on a
                        // slow relay or a better guard. Ask for another.
                        if state.is_none()
                            || circuit
                                .is_some_and(|(_, launched)| launched.elapsed() >= CIRCUIT_ATTEMPT)
                        {
                            circuit = Some((tor.build_circuit()?, Instant::now()));
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            Transport::Socks5 { .. } => {
                Process::start(Role::Probe, Zeroizing::new(serde_json::to_vec(
                    &serde_json::json!({"probe": selected}),
                )?), env)?;
            }
        }
    }
    let barrier = crate::network::snapshot(env)?;
    if let Some(grant) = grant.as_mut() {
        grant.plane = Some(Plane::start(&grant.token, selected, grant.policy.as_ref(), env)?);
    }
    if !crate::network::isolated(env, &barrier)? { return Err(io::Error::other("isolation_lost")); }
    let baseline = crate::network::transport_baseline(env)?;
    crate::network::rotation_release(env)?;
    // All verification precedes the atomic release. Only in-memory assignments
    // follow it, so a later diagnostic failure cannot turn a completed change
    // into a reported failed transition with an open data plane.
    if let Some(grant) = grant.as_mut() {
        grant.normal_firewall = baseline;
        grant.blocked = false;
    }
    Ok(())
}

struct Grant {
    env: CellEnv,
    token: Zeroizing<String>,
    plane: Option<Plane>,
    rotation: Process,
    policy: Option<Tools>,
    blocked: bool,
    pending: Option<PendingRotation>,
    previous_exits: std::collections::BTreeSet<String>,
    normal_firewall: Vec<u8>,
    rotation_firewall: Vec<u8>,
    last_rotation: Option<Instant>,
    rotation_allowed: bool,
}

struct PendingRotation {
    deadline: Instant,
    circuit: Option<u32>,
    draining: bool,
}

struct Plane {
    egress: Process,
    tools: Option<Process>,
    web: Process,
    // Set after a failed collection: the reply stream may be out of step.
    refusals_lost: bool,
}

impl Grant {
    fn start(
        token: &str,
        transport: &Transport,
        tools: Option<Tools>,
        env: &CellEnv,
    ) -> io::Result<Self> {
        let plane = Plane::start(token, transport, tools.as_ref(), env)?;
        let rotation = Process::start(Role::Rotation, Zeroizing::new(serde_json::to_vec(
            &serde_json::json!({"session_token": token}),
        )?), env)?;
        Ok(Self {
            env: env.clone(),
            token: Zeroizing::new(token.to_owned()), plane: Some(plane), rotation,
            policy: tools, blocked: false, pending: None, rotation_allowed: false,
            previous_exits: Default::default(), normal_firewall: crate::network::snapshot(env)?, rotation_firewall: Vec::new(), last_rotation: None,
        })
    }

    fn poll_rotation(&mut self, transport: Option<&Transport>, tor: Option<&crate::tor::Tor>) -> io::Result<bool> {
        let control = self.rotation.control.as_mut().ok_or_else(|| io::Error::other("rotation_control_missing"))?;
        let mut request = [0u8];
        let received = unsafe { libc::recv(control.as_raw_fd(), request.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) };
        if received == 0 || (received < 0 && io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock) {
            return Err(io::Error::other("rotation_control_lost"));
        }
        if received == 1 {
            if request != *b"R" || self.pending.is_some() { return Err(io::Error::other("invalid_rotation_request")); }
            if !self.rotation_allowed {
                control.write_all(b"T")?;
                return Ok(false);
            }
            if !matches!(transport, Some(Transport::Tor {})) || tor.is_none() || self.policy.as_ref().is_some_and(|policy| policy.access == Access::Offline) {
                control.write_all(b"U")?;
                return Ok(false);
            }
            if self.last_rotation.is_some_and(|time| time.elapsed() < Duration::from_secs(30)) {
                control.write_all(b"C")?;
                return Ok(false);
            }
            self.last_rotation = Some(Instant::now());
            // Set the latch before touching children or Tor. Any failure below
            // leaves it installed; supervisor death also kills the whole cgroup.
            crate::network::rotation_block(&self.env)?;
            self.blocked = true;
            self.pending = Some(PendingRotation { deadline: Instant::now() + Duration::from_secs(90), circuit: None, draining: true });
            let prepare = (|| {
                if let Some(mut plane) = self.plane.take() { plane.stop()?; }
                let tor = tor.unwrap();
                let exits = tor.exits()?;
                if !exits.is_empty() { self.previous_exits = exits; }
                tor.prepare_rotation(&self.previous_exits)
            })();
            if prepare.is_err() { self.fail_rotation(tor, b'P')?; }
            return Ok(true);
        }
        let Some(pending) = self.pending.as_mut() else { return Ok(false) };
        if pending.draining {
            // DisableNetwork closes asynchronously. Keep the full barrier while
            // Tor retires old streams; do not mistake that transition for failure.
            let result = (|| {
                if Instant::now() >= pending.deadline { return Err(io::Error::other("rotation_timed_out")); }
                let tor = tor.ok_or_else(|| io::Error::other("tor_required"))?;
                if !tor.drained()? { return Ok(false); }
                crate::network::rotation_tor_only(&self.env)?;
                self.rotation_firewall = crate::network::snapshot(&self.env)?;
                tor.enable()?;
                Ok(true)
            })();
            return match result {
                Ok(false) => Ok(false),
                Ok(true) => { pending.draining = false; Ok(true) }
                Err(_) => { self.fail_rotation(tor, b'D')?; Ok(true) }
            };
        }
        let result = (|| {
            if Instant::now() >= pending.deadline { return Err(io::Error::other("rotation_timed_out")); }
            let tor = tor.ok_or_else(|| io::Error::other("tor_required"))?;
            if !tor.bootstrapped()? { return Ok(false); }
            if pending.circuit.is_none() {
                pending.circuit = Some(tor.build_circuit()?);
                return Ok(false);
            }
            match tor.circuit_state(pending.circuit.unwrap(), &self.previous_exits)? {
                Some(true) => {}
                Some(false) => return Ok(false),
                // Tor dropped it after a relay failed: it would never be ready.
                None => {
                    pending.circuit = Some(tor.build_circuit()?);
                    return Ok(false);
                }
            }
            if !crate::network::isolated(&self.env, &self.rotation_firewall)? { return Err(io::Error::other("isolation_lost")); }
            self.plane = Some(Plane::start(
                &self.token,
                transport.ok_or_else(|| io::Error::other("not_configured"))?, self.policy.as_ref(), &self.env,
            )?);
            if !crate::network::isolated(&self.env, &self.rotation_firewall)? { return Err(io::Error::other("isolation_lost")); }
            // The baseline is verified with the barrier still installed. Only
            // its known table is removed in the final atomic release.
            crate::network::rotation_release(&self.env)?;
            if !crate::network::isolated(&self.env, &self.normal_firewall)? { return Err(io::Error::other("isolation_lost")); }
            Ok(true)
        })();
        match result {
            Ok(false) => Ok(false),
            Ok(true) => {
                self.pending = None;
                self.blocked = false;
                self.rotation.control.as_mut().unwrap().write_all(if self.previous_exits.is_empty() { b"N" } else { b"S" })?;
                Ok(true)
            }
            Err(error) => {
                let phase = match error.to_string().as_str() {
                    "circuit_build_failed" => b'B',
                    "previous_exit_reused" => b'X',
                    "rotation_timed_out" => b'O',
                    "isolation_lost" => b'I',
                    "invalid_exit_identity" | "invalid_circuit_status" => b'E',
                    "invalid_tor_information" | "invalid_tor_line" => b'H',
                    "unexpected_tor_reply" => b'R',
                    _ if error.kind() == io::ErrorKind::AddrInUse => b'L',
                    _ => b'V',
                };
                self.fail_rotation(tor, phase)?; Ok(true)
            }
        }
    }

    fn fail_rotation(&mut self, tor: Option<&crate::tor::Tor>, phase: u8) -> io::Result<()> {
        crate::network::rotation_block(&self.env)?;
        if let Some(mut plane) = self.plane.take() { plane.stop()?; }
        if let Some(tor) = tor { let _ = tor.disable(); }
        self.pending = None;
        self.blocked = true;
        self.rotation.control.as_mut().unwrap().write_all(&[phase])
    }

    fn stop(&mut self) -> io::Result<()> {
        let plane = self.plane.as_mut().map(Plane::stop).transpose();
        let rotation = self.rotation.stop();
        plane?;
        rotation
    }

    fn exited(&mut self) -> io::Result<bool> {
        Ok(self.rotation.child.try_wait()?.is_some() || self.plane.as_mut().map(Plane::exited).transpose()?.unwrap_or(false))
    }
}

impl Plane {
    fn start(token: &str, transport: &Transport, tools: Option<&Tools>, env: &CellEnv) -> io::Result<Self> {
        #[derive(Serialize)]
        struct EgressCredentials<'a> {
            transport: &'a Transport,
            session_token: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            tools: Option<&'a Tools>,
        }
        let egress = Process::start(
            Role::Egress,
            Zeroizing::new(serde_json::to_vec(&EgressCredentials {
                transport,
                session_token: token,
                tools,
            })?),
            env,
        )?;
        #[derive(Serialize)]
        struct ToolsCredentials<'a> {
            session_token: &'a str,
            socks: &'static str,
        }
        let tools = tools
            .map(|_| {
                Process::start(
                    Role::Tools,
                    Zeroizing::new(serde_json::to_vec(&ToolsCredentials {
                        session_token: token,
                        socks: "127.0.0.1:9051",
                    })?),
                    env,
                )
            })
            .transpose()?;
        let web = Process::start(
            Role::Web,
            Zeroizing::new(serde_json::to_vec(&ToolsCredentials {
                session_token: token,
                socks: "127.0.0.1:9051",
            })?),
            env,
        )?;
        Ok(Self {
            egress,
            tools,
            web,
            refusals_lost: false,
        })
    }

    /// Whether a connection failed to reach the proxy since the previous call.
    /// Best effort, like the refusals: an invalid reply ends both reports.
    fn proxy_failed(&mut self) -> bool {
        let Some(control) = self.egress.control.as_mut().filter(|_| !self.refusals_lost) else {
            return false;
        };
        let mut reply = [0];
        let result = control
            .set_read_timeout(Some(Duration::from_secs(1)))
            .and_then(|()| control.write_all(b"F"))
            .and_then(|()| control.read_exact(&mut reply));
        match (result, reply) {
            (Ok(()), [b'1']) => true,
            (Ok(()), [b'0']) => false,
            _ => {
                self.refusals_lost = true;
                false
            }
        }
    }

    /// Destinations the connector refused since the previous call. Best
    /// effort: a slow or invalid reply loses only these names, never the grant.
    fn refused(&mut self) -> Vec<Refused> {
        let Some(control) = self.egress.control.as_mut().filter(|_| !self.refusals_lost) else {
            return Vec::new();
        };
        let result = (|| {
            control.set_read_timeout(Some(Duration::from_secs(1)))?;
            control.write_all(b"R")?;
            let mut bytes = Vec::new();
            io::BufReader::new(Read::take(&*control, REFUSED_BYTES as u64 + 1))
                .read_until(b'\n', &mut bytes)?;
            if bytes.len() > REFUSED_BYTES || bytes.pop() != Some(b'\n') {
                return Err(io::Error::other("invalid_refusals"));
            }
            serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid_refusals"))
        })();
        result.unwrap_or_else(|_: io::Error| {
            self.refusals_lost = true;
            Vec::new()
        })
    }

    fn stop(&mut self) -> io::Result<()> {
        // Try every closure even if one fails. Process::drop also prevents a
        // startup error from leaving the other service or its sockets alive.
        self.egress.control.take();
        self.web.control.take();
        if let Some(tools) = &mut self.tools { tools.control.take(); }
        let deadline = Instant::now() + Duration::from_secs(5);
        let egress = self.egress.stop_until(deadline);
        let tools = self.tools.as_mut().map(|tools| tools.stop_until(deadline)).transpose();
        let web = self.web.stop_until(deadline);
        tools?;
        web?;
        egress
    }

    fn exited(&mut self) -> io::Result<bool> {
        Ok(self.tools.as_mut().map(|tools| tools.child.try_wait()).transpose()?.flatten().is_some()
            || self.web.child.try_wait()?.is_some() || self.egress.child.try_wait()?.is_some())
    }
}

enum Role {
    Egress,
    Tools,
    Web,
    Probe,
    Rotation,
}

struct Process {
    child: Child,
    control: Option<UnixStream>,
}

impl Process {
    fn start(role: Role, bytes: Zeroizing<Vec<u8>>, env: &CellEnv) -> io::Result<Self> {
        let (program, uid, ip, port): (&str, u32, [u8; 4], u16) = match role {
            Role::Egress => ("/usr/bin/oblivion-egress", env.uids.egress, [127, 0, 0, 1], 9051u16),
            Role::Tools => ("/usr/bin/oblivion-tools", env.uids.tools, [10, 88, 0, 1], 8112u16),
            Role::Web => ("/usr/bin/oblivion-web", env.uids.web, [10, 88, 0, 1], 8113u16),
            Role::Probe => ("/usr/bin/oblivion-egress", env.uids.egress, [127, 0, 0, 1], 0u16),
            Role::Rotation => ("/usr/bin/oblivion-rotation", env.uids.rotation, [10, 88, 0, 1], 8114u16),
        };
        let (control, inherited) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(5)))?;
        control.set_write_timeout(Some(Duration::from_secs(5)))?;
        // Normalize the control donor above 4 so dup2 cannot overwrite it.
        let channel = duplicate(inherited.as_raw_fd())?;
        let netns = open_netns(env)?;
        let cgroup = cgroup_path(env);
        let parent = std::process::id() as libc::pid_t;
        let mut command = Command::new(program);
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                enter_namespace_and_cgroup(netns.as_ref(), cgroup.as_deref())?;
                if libc::dup2(channel.as_raw_fd(), 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // Bind inside the cell's network namespace after fork. The
                // listener is inherited as fd 4 with close-on-exec cleared.
                let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                let enabled: libc::c_int = 1;
                let address = libc::sockaddr_in {
                    sin_family: libc::AF_INET as _,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
                    sin_zero: [0; 8],
                };
                if libc::setsockopt(
                        raw, libc::SOL_SOCKET, libc::SO_REUSEADDR,
                        (&enabled as *const libc::c_int).cast(),
                        size_of::<libc::c_int>() as _,
                    ) != 0
                    || libc::bind(raw, (&address as *const libc::sockaddr_in).cast(),
                        size_of::<libc::sockaddr_in>() as _) != 0
                    || libc::listen(raw, 64) != 0
                    || libc::dup2(raw, 4) < 0
                    || libc::fcntl(4, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if raw != 4 { libc::close(raw); }
                let mut empty = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                if libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0
                    || libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(uid) != 0 || libc::setuid(uid) != 0
                    // Credential changes clear PDEATHSIG: arm it afterwards and
                    // verify the supervisor did not die in the intervening gap.
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent
                { return Err(io::Error::last_os_error()); }
                Ok(())
            });
        }
        drop(inherited);
        Self::activate(command, control, bytes)
    }

    fn activate(mut command: Command, control: UnixStream, mut bytes: Zeroizing<Vec<u8>>) -> io::Result<Self> {
        let child = command.spawn()?;
        // The command still owns a copy of the child's end. Without this, a
        // probe refused at once by a proxy would hold the supervisor for the
        // whole read timeout, long enough for its owner to declare it lost.
        drop(command);
        let mut grant = Self {
            child,
            control: Some(control),
        };
        bytes.push(b'\n');
        let channel = grant
            .control
            .as_mut()
            .ok_or_else(|| io::Error::other("missing_control"))?;
        channel.write_all(&bytes)?;
        let mut ready = [0; 15];
        channel.read_exact(&mut ready)?;
        if &ready == oblivion_gateway::egress::LOGIN_REFUSED {
            return Err(io::Error::other("proxy_login_refused"));
        }
        if &ready == oblivion_gateway::egress::SILENT {
            return Err(io::Error::other("proxy_silent"));
        }
        if &ready != b"{\"ready\":true}\n" {
            return Err(io::Error::other("invalid_ready"));
        }
        Ok(grant)
    }

    fn stop(&mut self) -> io::Result<()> {
        self.stop_until(Instant::now() + Duration::from_secs(5))
    }

    fn stop_until(&mut self, deadline: Instant) -> io::Result<()> {
        self.control.take();
        loop {
            if self.child.try_wait()?.is_some() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                self.child.kill()?;
                self.child.wait()?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // Startup and protocol errors cannot strand a listener. Abrupt parent
        // death is covered independently by PDEATHSIG and the systemd cgroup.
        self.control.take();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            if self.child.kill().is_ok() {
                let _ = self.child.wait();
            }
        }
    }
}

fn duplicate(fd: libc::c_int) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

struct Channel {
    file: File,
    signals: OwnedFd,
    /// A request frame was read and no reply has been sent yet. Pooled cell
    /// recovery uses this to keep broker request/reply frames aligned.
    reply_pending: bool,
}

impl Channel {
    fn open() -> io::Result<Self> {
        Self::open_port("/dev/virtio-ports/oblivion.gateway")
    }

    pub(crate) fn open_port(path: &str) -> io::Result<Self> {
        // udev owns these fixed private virtio ports. They are not session
        // NICs, serial consoles, command sockets, or files chosen by a caller.
        let deadline = Instant::now() + Duration::from_secs(10);
        let file = loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
                .open(path)
            {
                Ok(file) => break file,
                Err(error) if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_char_device() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other("invalid_control_device"));
        }
        let mut mask = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            libc::sigaddset(&mut mask, libc::SIGINT);
            if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            signals: unsafe { OwnedFd::from_raw_fd(fd) },
            reply_pending: false,
        })
    }

    fn wait(
        &self,
        events: i16,
        deadline: Option<Instant>,
        grant: &mut Option<Grant>,
        check_grant: bool,
    ) -> io::Result<()> {
        loop {
            if check_grant {
                if let Some(grant) = grant {
                    if grant.exited()? {
                        return Err(io::Error::other("grant_process_exited"));
                    }
                }
            }
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            let mut fds = [
                libc::pollfd {
                    fd: self.file.as_raw_fd(),
                    events,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.signals.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, 100) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if fds[1].revents != 0 {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            if fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            if fds[0].revents & events != 0 {
                return Ok(());
            }
        }
    }

    fn read_bytes(
        &mut self,
        mut bytes: &mut [u8],
        deadline: Option<Instant>,
        grant: &mut Option<Grant>,
        check_grant: bool,
    ) -> io::Result<()> {
        while !bytes.is_empty() {
            self.wait(libc::POLLIN, deadline, grant, check_grant)?;
            match self.file.read(bytes) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(size) => bytes = &mut bytes[size..],
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn read(&mut self, grant: &mut Option<Grant>) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut header = [0; 4];
        // A worker can die between requests; check the grant once at a frame
        // boundary, never in the middle of a frame (which would desynchronize
        // the multiplexed control stream).
        self.read_bytes(&mut header[..1], None, grant, true)?;
        let deadline = Some(Instant::now() + Duration::from_secs(5));
        self.read_bytes(&mut header[1..], deadline, grant, false)?;
        let length = u32::from_be_bytes(header) as usize;
        if !(1..=FRAME_LIMIT).contains(&length) {
            return Err(io::Error::other("invalid_frame_length"));
        }
        let mut bytes = Zeroizing::new(vec![0; length]);
        self.read_bytes(&mut bytes, deadline, grant, false)?;
        self.reply_pending = true;
        Ok(bytes)
    }

    fn write(&mut self, bytes: &[u8], grant: &mut Option<Grant>) -> io::Result<()> {
        let header = (bytes.len() as u32).to_be_bytes();
        let deadline = Some(Instant::now() + Duration::from_secs(5));
        for mut chunk in [header.as_slice(), bytes] {
            while !chunk.is_empty() {
                self.wait(libc::POLLOUT, deadline, grant, true)?;
                match self.file.write(chunk) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(size) => chunk = &chunk[size..],
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
        self.reply_pending = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_that_refuses_its_configuration_is_reported_at_once() {
        let (control, inherited) = UnixStream::pair().unwrap();
        control.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let channel = duplicate(inherited.as_raw_fd()).unwrap();
        drop(inherited);
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "read -r line <&3; exit 1"]);
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(channel.as_raw_fd(), 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let started = Instant::now();
        assert!(Process::activate(command, control, Zeroizing::new(b"{}".to_vec())).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_failed_change_names_its_fixed_cause_and_nothing_else() {
        // W-503: the host tells Tor's deadline apart from any other failure.
        let failed = |error: io::Error| serde_json::to_string(&Reply {
            ok: false, configured: true, active: true, error: Some(change_failure(&error)),
        }).unwrap();
        assert_eq!(
            failed(io::Error::other("invalid_exit_identity")),
            r#"{"ok":false,"configured":true,"active":true,"error":"invalid_exit_identity"}"#
        );
        assert!(failed(io::Error::other("transport_bootstrap_timeout")).ends_with(r#""error":"transport_bootstrap_timeout"}"#));
        // Kernel and free text become fixed codes, never their own words.
        assert_eq!(change_failure(&io::Error::from_raw_os_error(libc::ENOENT)), "io_not_found");
        assert_eq!(change_failure(&io::Error::from(io::ErrorKind::WouldBlock)), "io_timed_out");
        assert_eq!(change_failure(&io::Error::other("user alice refused")), "change_failed");
        assert_eq!(change_failure(&io::Error::other("alice")), "change_failed");
        // Every other reply keeps its earlier shape.
        assert_eq!(
            serde_json::to_string(&Reply { ok: true, configured: true, active: false, error: None }).unwrap(),
            r#"{"ok":true,"configured":true,"active":false}"#
        );
    }
}
