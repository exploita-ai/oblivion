//! HCS owns the outer controller, while the supervisor owns this helper's
//! lifetime. Only a provisioned VM receives local control connections.
use crate::config::{self, RuntimeConfig};
use crate::hcs::{Machine, State};
use crate::lifetime::Lifetime;
use crate::private::{Endpoint, Purpose};
use crate::security::Identity;
use crate::{Error, Result, auth, bridge, files, hcs, network, network_model, private, resources};
use oblivion_wire::runtime_auth::Data;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::core::GUID;
use zeroize::Zeroizing;

pub fn main() -> Result<()> {
    // Suppress implicit system error dialogs. Host-wide paging/dump policy remains an OS trust
    // boundary; suppressing error dialogs does not claim to disable host dumps.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }
    if !cfg!(target_arch = "x86_64") {
        return Err(Error("windows_x86_64_required"));
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "pick-files" {
        return crate::picker::run();
    }
    if let [operation, staging_option, staging, pipe_option, pipe] = args.as_slice() {
        if operation == "setup" && staging_option == "--staging" && pipe_option == "--pipe" {
            return crate::setup::service(
                staging.to_str().ok_or(Error("invalid_setup_path"))?,
                pipe.to_str().ok_or(Error("invalid_private_pipe_name"))?,
            );
        }
    }
    if let [operation, option, sid] = args.as_slice() {
        if operation == "broker" && option == "--owner" {
            if Identity::current()?.sid() != "S-1-5-18" {
                return Err(Error("windows_broker_service_required"));
            }
            let owner = Identity::from_sid(sid.to_str().ok_or(Error("invalid_broker_owner"))?)?;
            return crate::broker::service(owner);
        }
    }
    if args.len() == 1 && args[0] == "capabilities" {
        let observation = hcs::capabilities();
        // Availability of the helper core is distinct from product support:
        // the installed path, privileges and actual nested boot need qualification.
        let document = match observation {
            Ok(capabilities) => serde_json::json!({
                "backend":"hcs-hyperv", "experimental":true, "supported":false,
                "backend_available":available(&capabilities),
                "nested_virtualization":capabilities.nested_virtualization,
                "schemas":capabilities.schemas, "reason":"windows_integration_incomplete",
            }),
            Err(error) => serde_json::json!({
                "backend":"hcs-hyperv", "experimental":true, "supported":false,
                "backend_available":false, "reason":error.0,
            }),
        };
        println!("{document}");
        return Ok(());
    }
    let [operation, option, path, rest @ ..] = args.as_slice() else {
        return Err(Error("invalid_arguments"));
    };
    if option != "--config" {
        return Err(Error("invalid_arguments"));
    }
    let [
        client_option,
        client_sid,
        storage_option,
        storage_sid,
        rest @ ..,
    ] = rest
    else {
        return Err(Error("invalid_arguments"));
    };
    if client_option != "--client-sid" || storage_option != "--storage-sid" {
        return Err(Error("invalid_arguments"));
    }
    let client = Identity::from_sid(
        client_sid
            .to_str()
            .ok_or(Error("invalid_runtime_identity"))?,
    )?;
    let storage = Identity::from_sid(
        storage_sid
            .to_str()
            .ok_or(Error("invalid_runtime_identity"))?,
    )?;
    if operation == "supervise" {
        let [
            runtime_option,
            runtime_id,
            config_option,
            config_sha,
            source_option,
            source_sha,
            generation_option,
            generation,
        ] = rest
        else {
            return Err(Error("invalid_arguments"));
        };
        if runtime_option != "--runtime-id"
            || config_option != "--config-sha256"
            || source_option != "--source-sha256"
            || generation_option != "--generation"
        {
            return Err(Error("invalid_arguments"));
        }
        let helper = std::env::current_exe().map_err(|_| Error("runtime_helper_unavailable"))?;
        let settings = crate::supervisor::Settings::new_for(
            runtime_id
                .to_str()
                .ok_or(Error("invalid_runtime_identifier"))?,
            &helper,
            std::path::Path::new(path),
            config_sha
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?,
            source_sha
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?,
            &client,
            &storage,
        )?;
        return crate::supervisor::supervise(
            settings,
            generation
                .to_str()
                .ok_or(Error("invalid_runtime_generation"))?,
        );
    }
    let [
        runtime_option,
        runtime_id,
        generation_option,
        generation,
        config_option,
        config_sha,
        source_option,
        source_sha,
        rest @ ..,
    ] = rest
    else {
        return Err(Error("invalid_arguments"));
    };
    if runtime_option != "--runtime-id"
        || generation_option != "--generation"
        || config_option != "--config-sha256"
        || source_option != "--source-sha256"
    {
        return Err(Error("invalid_arguments"));
    }
    let lifetime = Lifetime::inherited()?;
    let (context, config) = resources::Context::load(
        path.to_str().ok_or(Error("invalid_runtime_config_path"))?,
        resources::Binding {
            runtime_id: runtime_id
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?
                .into(),
            generation: generation
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?
                .into(),
            config_sha256: config_sha
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?
                .into(),
            source_sha256: source_sha
                .to_str()
                .ok_or(Error("invalid_runtime_binding"))?
                .into(),
            client_sid: client.sid().into(),
            storage_sid: storage.sid().into(),
        },
        &storage,
    )?;
    let mut resources = context.lock(Instant::now() + Duration::from_secs(30), &|| {
        lifetime.check()
    })?;
    match (operation.to_str(), rest) {
        (Some("run"), []) => run_with_data(
            config,
            lifetime,
            Some(client),
            storage,
            Data::Existing,
            &mut resources,
        )?,
        (Some("initialize"), [mib_option, mib, volume_option, volume, file_option, file])
            if mib_option == "--data-mib"
                && volume_option == "--data-volume"
                && file_option == "--data-file-id" =>
        {
            let bytes = mib
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .and_then(|value| value.checked_mul(1024 * 1024))
                .ok_or(Error("invalid_runtime_disk_size"))?;
            let volume = volume
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or(Error("invalid_runtime_disk_identity"))?;
            let file = initialization_file_id(
                file.to_str()
                    .ok_or(Error("invalid_runtime_disk_identity"))?,
            )?;
            initialize_for(config, lifetime, storage, bytes, (volume, file), &mut resources)?;
        }
        _ => return Err(Error("invalid_arguments")),
    }
    report("runtime_stopped");
    Ok(())
}

/// Only the installer's protected Pending identity may resume initialization.
/// Ordinary run never manufactures authority from a path or VHDX header.
fn initialize_for(
    config: RuntimeConfig,
    lifetime: Lifetime,
    storage: Identity,
    bytes: u64,
    identity: (u64, [u8; 16]),
    resources: &mut resources::Journal,
) -> Result<()> {
    lifetime.check()?;
    if !crate::security::elevated()? {
        return Err(Error("windows_administrator_required"));
    }
    config.validate()?;
    if !available(&hcs::capabilities()?) {
        return Err(Error("hcs_nested_virtualization_required"));
    }
    let created = crate::disk::resume(
        &config.disks[1].path,
        &config.runtime_id,
        bytes,
        identity,
        &storage,
    )?;
    let evidence = created.evidence()?;
    evidence.verify()?;
    let data = Data::NewDisk {
        runtime_id: evidence.runtime_id().to_owned(),
        bytes: evidence.bytes(),
    };
    let result = run_with_data(config, lifetime, None, storage, data, resources);
    drop(created);
    result
}

fn initialization_file_id(value: &str) -> Result<[u8; 16]> {
    if !oblivion_wire::control::valid_id(value) || value.bytes().all(|byte| byte == b'0') {
        return Err(Error("invalid_runtime_disk_identity"));
    }
    u128::from_str_radix(value, 16)
        .map(u128::to_be_bytes)
        .map_err(|_| Error("invalid_runtime_disk_identity"))
}

fn run_with_data(
    config: RuntimeConfig,
    lifetime: Lifetime,
    client: Option<Identity>,
    storage: Identity,
    data: Data,
    resources: &mut resources::Journal,
) -> Result<()> {
    lifetime.check()?;
    config.validate()?;
    let mut config = config;
    config.memory_mi_b = host_memory()
        .map(|(total, available)| config::start_memory(config.memory_mi_b, total, available))
        .unwrap_or(config.memory_mi_b);
    config.cpu_count = std::thread::available_parallelism()
        .map(|processors| config::start_cpus(config.cpu_count, processors.get()))
        .unwrap_or(config.cpu_count);
    if !available(&hcs::capabilities()?) {
        return Err(Error("hcs_nested_virtualization_required"));
    }
    let mut leases = files::Lease::acquire(&config, &storage)?;
    // Without a valid Claude Code image the VM starts as before, and a Safe
    // downloads Claude Code through its own network.
    let _ = leases.add_clients(&config, &storage);
    hcs::require_absent(
        &config.vm_id(),
        Instant::now() + Duration::from_secs(10),
        &|| lifetime.check(),
    )?;
    let plan = if config.network {
        let occupied = network::inventory(&|| lifetime.check())?;
        Some(network_model::Plan::new(
            &config.runtime_id,
            resources.generation(),
            &occupied,
        )?)
    } else {
        None
    };
    resources.prepare(leases.evidence(), plan.clone())?;
    // No host control endpoint exists during Pending, even while the guest is
    // ready. The elevated worker talks only to its own authenticated VM.
    let mut endpoint = client
        .as_ref()
        .map(|client| Endpoint::bind_for(&config.control_pipe, Purpose::Control, client))
        .transpose()?;
    let hvsock = match client {
        Some(owner) => owner,
        None => Identity::current()?,
    };
    let mut suffix = Zeroizing::new([0; 16]);
    getrandom::getrandom(suffix.as_mut_slice())
        .map_err(|_| Error("runtime_entropy_unavailable"))?;
    let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let bootstrap_name = format!(r"\\.\pipe\oblivion.{}.auth.{suffix}", config.runtime_id);
    // HCS connects a serial port during VM construction; its private server
    // therefore has to exist first, not after the guest has booted.
    let bootstrap = Endpoint::bind_for(&bootstrap_name, Purpose::Bootstrap, &storage)?;
    // HCN has synchronous service calls, not cancellable operation handles.
    // Create networking before any VM exists; remove it only after the VM is
    // confirmed stopped. A stalled HCN call never leaves an authorized guest.
    let mut network = plan
        .map(|plan| network::Lease::acquire(plan, &|| lifetime.check()))
        .transpose()?;
    let owner = config.owner(resources.generation())?;
    let mut stopped = true;
    let result = (|| {
        if let Some(network) = network.as_ref() {
            // Finish host DAD before the guest can attach to this switch.
            network.wait_until_ready(Instant::now() + Duration::from_secs(10), &|| {
                lifetime.check()
            })?;
        }
        let configuration = config.hcs(
            &bootstrap_name,
            &hvsock.sddl(),
            network.as_ref().map(network::Lease::attachment),
            &owner,
            leases.clients(),
        )?;
        lifetime.check()?;
        leases.grant_vm_access(&config.vm_id())?;
        serve(
            &config,
            &configuration,
            lifetime,
            endpoint.as_mut(),
            bootstrap,
            &mut stopped,
            data,
            &owner,
        )
    })();
    if !stopped {
        // Closing the last HCS handle requests termination, but does not prove
        // completion. Keep paths and grants pinned until this one-shot process
        // exits; explicit Windows recovery must reconcile the retained grants.
        leases.retain_until_exit();
        if let Some(network) = network {
            network.retain_until_exit();
        }
        if let Err(error) = result {
            report(error.0);
        }
        return Err(Error("runtime_shutdown_unconfirmed"));
    }
    // Report why the VM stopped before cleanup, whose own failure would
    // otherwise replace that cause in the supervisor's record.
    if let Err(error) = &result {
        report(error.0);
    }
    // A grant is scoped to this invocation's validated assets, not retained as
    // an installation-wide permission. Failure remains a cleanup error.
    let disconnected = network
        .as_mut()
        .map_or(Ok(()), |network| network.stop(&|| Ok(())));
    let revoked = leases.revoke_vm_access();
    disconnected.and(revoked)?;
    resources.clean()?;
    result
}

fn serve(
    config: &RuntimeConfig,
    configuration: &str,
    lifetime: Lifetime,
    mut endpoint: Option<&mut Endpoint>,
    mut bootstrap: Endpoint,
    confirmed_stop: &mut bool,
    data: Data,
    owner: &str,
) -> Result<()> {
    // Bound the entire Pending guest attempt, preserving time for cleanup
    // before the supervisor's outer startup deadline.
    let pending_deadline = endpoint.is_none().then(|| Instant::now() + Duration::from_secs(330));
    let token = Arc::new(auth::token()?);
    *confirmed_stop = false;
    let machine = Machine::create(
        &config.vm_id(),
        owner,
        configuration,
        Instant::now() + Duration::from_secs(30),
        &|| lifetime.check(),
    )?;
    let stop = Arc::new(AtomicBool::new(false));
    let failed_auth = Arc::new(AtomicBool::new(false));
    let mut provisioner: Option<JoinHandle<Result<()>>> = None;
    let mut bridges: Vec<JoinHandle<()>> = Vec::new();
    let mut observed_stopped = false;
    let mut initialization: Option<std::sync::mpsc::Receiver<Result<()>>> = None;
    let mut shutdown_deadline = None;
    let result = (|| {
        lifetime.check()?;
        let (sender, ready) = std::sync::mpsc::sync_channel(1);
        let cancelled = Arc::clone(&stop);
        let secret = Arc::clone(&token);
        provisioner = Some(
            std::thread::Builder::new()
                .name("runtime-bootstrap".into())
                .spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(120);
                    let result = (|| {
                        let mut stream = bootstrap
                            .accept(&cancelled, deadline)?
                            .ok_or(Error("runtime_auth_timeout"))?;
                        auth::provision(&mut stream, &secret, &data, &cancelled, deadline)?;
                        stream
                            .close()
                            .map_err(|_| Error("private_pipe_cancellation_failed"))
                    })();
                    let _ = sender.send(result);
                    result
                })
                .map_err(|_| Error("runtime_worker_start_failed"))?,
        );
        machine.start(Instant::now() + Duration::from_secs(30), &|| {
            lifetime.check()
        })?;
        lifetime.check()?;
        let mut authenticated = false;
        let mut runtime_id: Option<GUID> = None;
        let mut next_observation = Instant::now();
        loop {
            lifetime.check()?;
            if pending_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(Error(if shutdown_deadline.is_some() {
                    "runtime_shutdown_unconfirmed"
                } else {
                    crate::failure::READY_TIMEOUT
                }));
            }
            if private::drain_failed() {
                return Err(Error("private_pipe_cancellation_failed"));
            }
            if failed_auth.load(Ordering::Acquire) {
                return Err(Error("runtime_control_authentication_failed"));
            }
            if !observed_stopped && Instant::now() >= next_observation {
                let status = match machine.state(Instant::now() + Duration::from_secs(2), &|| {
                    lifetime.check()
                }) {
                    Ok(status) => Some(status),
                    // W-501: a VM ended from outside Oblivion, as by hcsdiag
                    // kill, no longer answers for its state. Windows' own
                    // list, which then has no VM with this ID, tells that
                    // apart from an answer this version could not read.
                    Err(error @ Error("hcs_properties_failed" | "hcs_properties_missing")) => {
                        let gone = machine
                            .vanished(Instant::now() + Duration::from_secs(5), &|| {
                                lifetime.check()
                            });
                        if gone != Ok(true) {
                            return Err(error);
                        }
                        if endpoint.is_some() {
                            return Err(Error(crate::failure::STOPPED_UNEXPECTEDLY));
                        }
                        // A Pending VM may disappear after poweroff. Exact
                        // HCS absence still needs the worker's shutdown ACK.
                        None
                    }
                    Err(error) => return Err(error),
                };
                next_observation = Instant::now() + Duration::from_secs(1);
                match status.as_ref().map_or(State::Stopped, |status| status.state) {
                    State::Running => {
                        let current = status
                            .and_then(|status| status.runtime_id)
                            .ok_or(Error("hcs_runtime_id_missing"))?;
                        if runtime_id.is_some_and(|previous| {
                            previous.data1 != current.data1
                                || previous.data2 != current.data2
                                || previous.data3 != current.data3
                                || previous.data4 != current.data4
                        }) {
                            return Err(Error("hcs_runtime_identity_changed"));
                        }
                        runtime_id = Some(current);
                    }
                    State::Stopped => {
                        observed_stopped = true;
                        *confirmed_stop = true;
                        if !authenticated {
                            return Err(Error("runtime_auth_provision_failed"));
                        }
                        if endpoint.is_some() {
                            return Ok(());
                        }
                        // The VM can stop before the worker hands over the
                        // shutdown ACK. Stopped alone is never success here.
                        if initialization.is_none() && shutdown_deadline.is_none() {
                            return Err(Error("runtime_shutdown_unconfirmed"));
                        }
                    }
                    _ => return Err(Error("runtime_guest_not_running")),
                }
            }
            if !authenticated {
                match ready.try_recv() {
                    Ok(Ok(())) => {
                        authenticated = true;
                        report("runtime_started");
                    }
                    Ok(Err(error)) => return Err(error),
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err(Error("runtime_auth_provision_failed"));
                    }
                }
            }
            let mut index = 0;
            while index < bridges.len() {
                if bridges[index].is_finished() {
                    bridges
                        .swap_remove(index)
                        .join()
                        .map_err(|_| Error("runtime_worker_failed"))?;
                    continue;
                }
                index += 1;
            }
            if !authenticated || bridges.len() >= 64 {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let Some(endpoint) = endpoint.as_deref_mut() else {
                if let Some(deadline) = shutdown_deadline {
                    if observed_stopped {
                        return Ok(());
                    }
                    if Instant::now() >= deadline {
                        return Err(Error("runtime_shutdown_unconfirmed"));
                    }
                } else if let Some(result) = &initialization {
                    match result.try_recv() {
                        Ok(outcome) => {
                            outcome?;
                            shutdown_deadline = Some(Instant::now() + Duration::from_secs(50));
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => {}
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            return Err(Error("runtime_worker_failed"));
                        }
                    }
                } else if let Some(vm) = runtime_id {
                    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
                    let secret = Arc::clone(&token);
                    let cancelled = Arc::clone(&stop);
                    let deadline = pending_deadline.ok_or(Error("runtime_worker_failed"))?;
                    bridges.push(
                        std::thread::Builder::new()
                            .name("runtime-initialization".into())
                            .spawn(move || {
                                let _ = sender.send(crate::initialization::check_and_stop(
                                    &vm, &secret, &cancelled, deadline,
                                ));
                            })
                            .map_err(|_| Error("runtime_worker_start_failed"))?,
                    );
                    initialization = Some(receiver);
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            let local = match endpoint.accept(&stop, Instant::now() + Duration::from_millis(100)) {
                Ok(Some(local)) => local,
                Ok(None) => continue,
                Err(error) => return Err(error),
            };
            lifetime.check()?;
            let vm = runtime_id.ok_or(Error("hcs_runtime_id_missing"))?;
            let cancelled = Arc::clone(&stop);
            let secret = Arc::clone(&token);
            let failure = Arc::clone(&failed_auth);
            bridges.push(
                std::thread::Builder::new()
                    .name("runtime-control".into())
                    .spawn(move || {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        let reached =
                            bridge::connect_guest(&vm, config::CONTROL_PORT, &cancelled, deadline)
                                .and_then(|mut guest| {
                                    auth::authenticate(&mut guest, &secret, &cancelled, deadline)
                                        .map(|()| guest)
                                });
                        match reached {
                            Ok(guest) => {
                                let _ = bridge::duplex(local, guest, cancelled);
                            }
                            Err(error) => {
                                if error.0 == "runtime_control_authentication_failed" {
                                    failure.store(true, Ordering::Release);
                                }
                                // Say which step failed rather than close in
                                // silence, which the caller cannot tell from
                                // a controller that vanished mid-request.
                                refuse(local, error.0);
                            }
                        }
                    })
                    .map_err(|_| Error("runtime_worker_start_failed"))?,
            );
        }
    })();
    stop.store(true, Ordering::Release);
    let admission = endpoint.map_or(Ok(()), Endpoint::stop_admission);
    // S_OK from terminate is not evidence that memory or disk ownership ended.
    // Keep the owning HCS handle and leases until an actual Stopped observation.
    let stopped = if observed_stopped {
        Ok(())
    } else {
        terminate(&machine)
    };
    if stopped.is_ok() {
        *confirmed_stop = true;
    }
    let workers = finish_workers(provisioner, bridges);
    if private::drain_failed() {
        return Err(Error("private_pipe_cancellation_failed"));
    }
    stopped.and(admission).and(workers).and(result)
}

/// A native control error response, as the guest relay frames one, then the
/// end of this connection once the caller has read it.
fn refuse(local: private::Pipe, code: &'static str) {
    use std::io::Write;
    let mut channel = crate::client::Channel::new(
        local,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(2),
    );
    let body = serde_json::json!({"ok": false, "output": "", "error": code}).to_string();
    if oblivion_wire::frame::write(&mut channel, body.as_bytes(), 1..=1024).is_ok()
        && channel.flush().is_ok()
    {
        channel.linger(Duration::from_secs(2));
    }
}

/// This computer's total and currently free memory, in MiB.
fn host_memory() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    (unsafe { GlobalMemoryStatusEx(&mut status) } != 0)
        .then(|| (status.ullTotalPhys / 1048576, status.ullAvailPhys / 1048576))
}

fn available(capabilities: &hcs::Capabilities) -> bool {
    capabilities.nested_virtualization
        && capabilities
            .schemas
            .iter()
            .any(|schema| schema.major == 2 && schema.minor >= 2)
}

fn terminate(machine: &Machine) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    // An AlreadyStopped response can race a normal guest shutdown. Observe the
    // actual state even if the termination request failed; never infer it.
    let requested = machine.terminate(Instant::now() + Duration::from_secs(5), &|| Ok(()));
    loop {
        if Instant::now() >= deadline {
            return requested.and(Err(Error("runtime_shutdown_unconfirmed")));
        }
        if machine.stopped(deadline, &|| Ok(()))? {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn finish_workers(
    provisioner: Option<JoinHandle<Result<()>>>,
    mut bridges: Vec<JoinHandle<()>>,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(6);
    while provisioner
        .as_ref()
        .is_some_and(|worker| !worker.is_finished())
        || bridges.iter().any(|worker| !worker.is_finished())
    {
        if Instant::now() >= deadline {
            // Do not hang joining an unconfirmed kernel operation. Returning an
            // error exits this one-shot helper; it must never serve again.
            return Err(Error("runtime_worker_cleanup_unconfirmed"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if let Some(worker) = provisioner {
        // Cancellation after an already failed/startup VM is expected. Panic is
        // distinct: it leaves the worker's cleanup outcome unconfirmed.
        let _ = worker.join().map_err(|_| Error("runtime_worker_failed"))?;
    }
    for worker in bridges.drain(..) {
        worker.join().map_err(|_| Error("runtime_worker_failed"))?;
    }
    Ok(())
}

/// The supervisor reads these events from a pipe. A write must never panic:
/// if the supervisor is gone, the report is lost but cleanup continues.
fn report(event: &'static str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", serde_json::json!({"event":event}));
}

#[cfg(test)]
mod tests {
    use super::initialization_file_id;

    #[test]
    fn initialization_file_identity_is_exact_opaque_native_bytes() {
        let bytes = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255];
        assert_eq!(
            initialization_file_id("000102030405060708090a0b0c0d0eff").unwrap(),
            bytes
        );
        for invalid in [
            "",
            "1",
            "00000000000000000000000000000000",
            "000102030405060708090A0b0c0d0eff",
            "000102030405060708090a0b0c0d0eff.extra",
        ] {
            assert_eq!(
                initialization_file_id(invalid).unwrap_err().0,
                "invalid_runtime_disk_identity"
            );
        }
    }
}
