//! Installed Windows frontend. Syntax is admitted before installation discovery,
//! private prompts or VM startup; the shared executors own product behavior.
use crate::command::{self, Command, Files, RuntimeCommand};
use crate::controller::{self, Result};
use crate::windows::{Client, Runtime};
use crate::{
    activity, backup, child_task, family_password, file_copy, files, network, proxy,
    proxy_profiles, run, safe, settings, share, shell, storage, windows_file_copy,
};
use oblivion_native_windows::broker::{self, Action, Layout};
use oblivion_native_windows::bundle::VerifiedBundle;
use oblivion_native_windows::failure;
use oblivion_native_windows::installation::Root;
use oblivion_native_windows::user_command::{self, Change};
use oblivion_wire::idle::Activity;
use oblivion_wire::runtime_storage::Stopped;
use oblivion_wire::slot::Slot;
use std::io::{IsTerminal, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const STARTUP: Duration = Duration::from_secs(400);
/// Longer than the elevated helper's own 600 s limit, which then governs:
/// a first start that fails is reconciled and retried within that limit.
const SETUP: Duration = Duration::from_secs(900);
const GIB: u64 = 1024 * 1024 * 1024;
const DATA_BYTES: u64 = 16 * GIB;

pub fn run() -> Result<i32> {
    // W-501: a controller VM ended from outside Oblivion, as by hcsdiag kill,
    // or a supervisor that died (killed, or Windows restarted), fences every
    // start until oblivion runtime recover. Whichever command meets it says
    // what Linux says after kill -9, with the repair when the storage needs it
    // or could not be read.
    dispatch().map_err(|error| {
        if !recover_first(&error.to_string()) {
            return error;
        }
        controller::Need::recover_first(inspect().and_then(|inspection| inspection.stopped))
            .text()
            .into()
    })
}

fn dispatch() -> Result<i32> {
    let args = command::arguments()?;
    if command::asks_for_usb(&args) {
        return Err(command::USB_LIVE_ONLY.into());
    }
    let command = command::parse(&args, file_copy::parse, share::parse)?;
    // Reject unavailable endpoints and missing review before discovering or
    // booting a runtime. Files uses native local endpoints after this admission.
    match &command {
        Command::Help => {
            print!("{}", command::help(command::HelpProfile::Windows));
            return Ok(0);
        }
        Command::Version => {
            println!("oblivion {}", command::PRODUCT_VERSION);
            return Ok(0);
        }
        Command::Files(Files::MediaBrowse(_)) => {
            return Err(command::USB_LIVE_ONLY.into());
        }
        Command::Files(Files::Copy(command)) if command.needs_live_media() => {
            return Err(command::USB_LIVE_ONLY.into());
        }
        Command::Files(Files::Inspect(command)) if command.needs_live_media() => {
            return Err(command::USB_LIVE_ONLY.into());
        }
        Command::Files(Files::Copy(command))
            if !command.events_output && !command.confirmed && !std::io::stdin().is_terminal() =>
        {
            return Err("A file copy needs review in a terminal, --yes for an explicit unattended copy, or --events for the manager".into());
        }
        Command::Shell(_) if !interactive() => {
            return Err("Workspace requires an interactive terminal".into());
        }
        Command::Runtime(RuntimeCommand::LiveMedia) => {
            return Err(command::USB_LIVE_ONLY.into());
        }
        Command::Runtime(RuntimeCommand::Atomic) if !interactive() => {
            return Err("Runtime atomic requires an interactive terminal".into());
        }
        Command::Runtime(command)
            if !matches!(
                command,
                RuntimeCommand::InstallBundle(_)
                    | RuntimeCommand::Update(_)
                    | RuntimeCommand::Start
                    | RuntimeCommand::Stop
                    | RuntimeCommand::Recover
                    | RuntimeCommand::Gc
                    | RuntimeCommand::Uninstall
                    | RuntimeCommand::Atomic
                    | RuntimeCommand::GrowStorage(_)
            ) =>
        {
            return Err("windows_runtime_operation_not_implemented".into());
        }
        _ => {}
    }
    match command {
        Command::Activity => forward_activity(),
        Command::Runtime(command) => runtime_command(command),
        // A polling manager already owns a supervisor lease. Reading status
        // must not hash a whole controller image or start a VM at every poll.
        Command::Controller(
            command @ (controller::Command::Status | controller::Command::StatusJson),
        ) => {
            // A runtime that needs recovery is not running: status names its
            // next step, and --json stays JSON (W-501, W-502).
            let id = match broker::control_id(
                source_id()?,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(10),
            ) {
                Ok(id) => id,
                Err(error) if needs_recovery(error.0) => {
                    return report_stopped(&command, Some(error.0));
                }
                Err(error) => return Err(error.into()),
            };
            let mut client = Client::new(&id)?;
            // Status only looks: a stopped runtime is reported, not started.
            // One that is starting answers within its supervisor's start.
            let deadline = Instant::now() + Duration::from_secs(60);
            while !client.running() && client.supervised() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            if !client.running() && !client.supervised() {
                return report_stopped(&command, None);
            }
            match controller::execute(
                &mut client,
                command.clone(),
                &mut std::io::stdout().lock(),
                &mut std::io::stderr(),
            ) {
                // A runtime that stops while it is asked closes the connection
                // without an answer. Once it has stopped, say so.
                Err(error) => {
                    let deadline = Instant::now() + Duration::from_secs(60);
                    while client.supervised() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if !client.running() && !client.supervised() {
                        return report_stopped(&command, None);
                    }
                    Err(error)
                }
                done => done,
            }
        }
        command => {
            // A stopped runtime holds nothing open, so a command that only
            // reads gives the answer of a running controller's State::closed
            // (Oblivion is locked, has no archive yet, or needs a repair)
            // instead of starting the controller VM to ask (W-303, as L-107
            // and M-104 on macOS and Linux). The data VHDX is private to
            // SYSTEM and Administrators, so the broker reads it. Anything
            // else starts the runtime as before. The manager (it sets
            // OBLIVION_LAUNCHER) keeps its runtime itself and never asks.
            let only_reads = command.only_reads()
                || matches!(&command, Command::Share(share) if share.only_reads());
            if only_reads && std::env::var_os("OBLIVION_LAUNCHER").is_none() {
                if let Some(inspection) = inspect() {
                    match (inspection.recovery, inspection.stopped) {
                        // As after kill -9 on Linux (W-501).
                        (Some(code), storage) if recover_first(code) => {
                            return Err(controller::Need::recover_first(storage).text().into());
                        }
                        // Another reason for recovery: the start says it.
                        (Some(_), _) | (None, None) => {}
                        (None, Some(Stopped::NeedsRepair)) => {
                            return Err(controller::REPAIR_BACKING.into());
                        }
                        (None, Some(Stopped::Locked)) => return Err(controller::LOCKED.into()),
                        (None, Some(Stopped::NoArchive)) => {
                            return Err(controller::NO_ARCHIVE.into());
                        }
                    }
                }
            }
            if matches!(command, Command::Manager) {
                use std::io::IsTerminal;
                command::manager_terminal(
                    std::io::stdin().is_terminal(),
                    std::io::stdout().is_terminal(),
                )?;
                // Starting a stopped runtime takes seconds before the manager
                // draws anything (W-224); macOS and Linux say the same.
                eprintln!("Opening Oblivion…");
            }
            let stop = Arc::new(AtomicBool::new(false));
            let lease = broker::acquire(source_id()?, Arc::clone(&stop), Instant::now() + STARTUP)?;
            let layout = lease.layout().clone();
            let mut runtime = Runtime::brokered(lease, stop)?;
            execute(command, &layout, &mut runtime)
        }
    }
}

fn execute(
    command: Command<file_copy::CopyCommand, share::Command>,
    layout: &Layout,
    runtime: &mut Runtime,
) -> Result<i32> {
    match command {
        Command::Manager => manager(layout),
        Command::Controller(command) => controller::execute(
            runtime,
            command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr(),
        ),
        // Typed by a person, init/unlock/ephemeral keep Oblivion open until
        // oblivion lock, as on macOS and Linux. The manager's own commands
        // (it sets OBLIVION_LAUNCHER) end with the manager's last client.
        Command::Storage(command) if std::env::var_os("OBLIVION_LAUNCHER").is_none() => {
            storage::execute_standalone(runtime, command)
        }
        Command::Storage(command) => storage::execute(runtime, command),
        Command::Run(options) => {
            let options = options.resolve_transport(|request| proxy::complete(request, runtime))?;
            run::execute(
                runtime,
                options,
                run::Context {
                    prefer_ephemeral: false,
                },
            )
        }
        Command::Shell(command) => shell::execute(runtime, command, interactive()),
        Command::Network(command) => network::execute(
            runtime,
            command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Proxy(command) => proxy_profiles::execute(
            runtime,
            command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Settings(command) => {
            settings::execute(runtime, command, &mut std::io::stdout().lock())
        }
        Command::Safe(command) => safe::execute(runtime, command, &mut std::io::stdout().lock()),
        Command::FamilyPassword(command) => {
            // A person at a terminal reads the sentence, not the receipt.
            let mut output: Box<dyn std::io::Write> =
                if command.prints_receipt() && std::io::stdout().is_terminal() {
                    Box::new(std::io::sink())
                } else {
                    Box::new(std::io::stdout().lock())
                };
            family_password::execute(runtime, command, &mut output, &mut std::io::stderr().lock())
        }
        Command::ChildTask(command) => {
            child_task::execute(runtime, command, &mut std::io::stdout().lock())
        }
        Command::Backup(command) => {
            let mut output: Box<dyn std::io::Write> =
                if command.prints_receipt() && std::io::stdout().is_terminal() {
                    Box::new(std::io::sink())
                } else {
                    Box::new(std::io::stdout())
                };
            backup::run(runtime, command, &mut output, &mut std::io::stderr().lock())
        }
        Command::Files(Files::Inspect(command)) => files::execute(
            runtime,
            command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Files(Files::Copy(command)) => windows_file_copy::run(runtime, command),
        Command::Share(command) => share::run(
            runtime,
            command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        _ => Err("Command was not handled by the platform adapter".into()),
    }
}

fn manager(layout: &Layout) -> Result<i32> {
    let status = crate::windows_overlay::manager_command(layout)
        .status()
        .map_err(|_| "manager_process_failed")?;
    status
        .code()
        .ok_or_else(|| "manager_exit_unconfirmed".into())
}

fn runtime_command(command: RuntimeCommand) -> Result<i32> {
    let stop = Arc::new(AtomicBool::new(false));
    match command {
        RuntimeCommand::InstallBundle(path) => {
            let outcome = oblivion_native_windows::setup::execute(
                bundle_input(
                    &path,
                    Some(source_id()?),
                    "run install.cmd in the new folder",
                )?,
                oblivion_native_windows::setup::Operation::Install { bytes: DATA_BYTES },
                stop,
                Instant::now() + SETUP,
                &mut || {
                    eprintln!(
                        "Oblivion needs the Windows Hyper-V feature. Setup may require a restart."
                    );
                    crate::windows_terminal::confirm("ENABLE", |_| {})
                        .map_err(|_| oblivion_native_windows::Error("setup_review_interrupted"))
                },
            );
            match outcome {
                Err(error) if error.0 == "atomic_path_cleanup_pending" => {
                    Err("Retry runtime atomic from the matching bundle to finish removing the user PATH entry before reinstalling.".into())
                }
                result => maintenance_outcome(result.map_err(setup_error)?),
            }
        }
        RuntimeCommand::Update(path) => maintenance_outcome(
            oblivion_native_windows::setup::execute(
                bundle_input(
                    &path,
                    None,
                    "run oblivion runtime update with the new folder",
                )?,
                oblivion_native_windows::setup::Operation::Update {},
                stop,
                Instant::now() + SETUP,
                &mut || Err(oblivion_native_windows::Error("unexpected_setup_review")),
            )
            .map_err(setup_error)?,
        ),
        RuntimeCommand::Gc | RuntimeCommand::Uninstall | RuntimeCommand::GrowStorage(_) => {
            // Each changes a stopped runtime's software or disk. A running
            // runtime then looked like one that stopped unexpectedly and sent
            // the user to recovery.
            if control_id()
                .ok()
                .and_then(|id| Client::new(&id).ok())
                .is_some_and(|client| client.supervised() || client.running())
            {
                return Err("Oblivion is running. Run oblivion lock, then oblivion runtime stop, and try again.".into());
            }
            let (operation, name) = match command {
                RuntimeCommand::GrowStorage(gib) => (
                    oblivion_native_windows::setup::Operation::GrowStorage { bytes: gib * GIB },
                    "grow-storage",
                ),
                RuntimeCommand::Gc => (oblivion_native_windows::setup::Operation::Gc {}, "gc"),
                _ => (
                    oblivion_native_windows::setup::Operation::Uninstall {},
                    "uninstall",
                ),
            };
            maintenance_outcome(
                oblivion_native_windows::setup::execute(
                    launcher_bundle(name)?,
                    operation,
                    stop,
                    Instant::now() + SETUP,
                    &mut || Err(oblivion_native_windows::Error("unexpected_setup_review")),
                )
                .map_err(setup_error)?,
            )
        }
        RuntimeCommand::Atomic => {
            maintenance_outcome(oblivion_native_windows::setup::execute_atomic(
                launcher_bundle("atomic")?,
                stop,
                Instant::now() + STARTUP,
                &mut |review| {
                    println!("Permanently remove Oblivion runtime {}?", review.runtime_id);
                    if review.archive_present {
                        println!(
                            "Encrypted Safes and settings: {} ({} bytes)",
                            crate::file_review::shown(&review.archive),
                            review.data_bytes
                        );
                    } else {
                        println!("The encrypted archive has already been removed. Resume cleanup?");
                    }
                    crate::windows_terminal::confirm("ATOMIC", |_| {})
                        .map_err(|_| oblivion_native_windows::Error("setup_review_interrupted"))
                },
            )?)
        }
        RuntimeCommand::Start => {
            broker::command(Action::Start, source_id()?, stop, Instant::now() + STARTUP)?;
            println!("{}", crate::command::RUNTIME_STARTED);
            Ok(0)
        }
        RuntimeCommand::Stop => {
            broker::command(
                Action::Stop,
                source_id()?,
                stop,
                Instant::now() + Duration::from_secs(180),
            )?;
            println!("{}", crate::command::RUNTIME_STOPPED);
            Ok(0)
        }
        RuntimeCommand::Recover => {
            if let Err(error) = broker::command(
                Action::Recover,
                source_id()?,
                stop,
                Instant::now() + Duration::from_secs(180),
            ) {
                if error.0 == "runtime_busy" {
                    return Err("The protected runtime is active. Use oblivion runtime stop before recovery.".into());
                }
                // Recovery that could not take the runtime over keeps its own
                // words: run() gives this code the steps of a stopped VM.
                if error.0 == RECOVERY_REQUIRED {
                    return Err(crate::explain::windows(error.0).into());
                }
                if let Some(reason) = crate::explain::controller_start(error.0) {
                    return Err(format!(
                        "Recovery could not finish: {reason} Restart Windows, then run oblivion runtime recover again. ({})",
                        error.0
                    )
                    .into());
                }
                return Err(error.into());
            }
            println!("{}", crate::command::RUNTIME_RECOVERED);
            Ok(0)
        }
        _ => Err("windows_runtime_operation_not_implemented".into()),
    }
}

/// A setup command that stopped on a controller VM code says what that means.
fn setup_error(error: oblivion_native_windows::Error) -> Box<dyn std::error::Error> {
    if crate::explain::controller_start(error.0).is_some() {
        crate::explain::windows_setup(error.0).into()
    } else {
        error.into()
    }
}

fn maintenance_outcome(outcome: oblivion_native_windows::setup::Outcome) -> Result<i32> {
    use oblivion_native_windows::setup::Outcome;
    match outcome {
        Outcome::StartFailed { cause, cleaned } => {
            Err(crate::explain::windows_setup_start(cause, cleaned).into())
        }
        Outcome::Discarded { cleanup, .. } => {
            println!("{}", cleanup_summary(&cleanup));
            if !cleanup.software_removed {
                eprintln!(
                    "Removal of the unfinished installation is incomplete. Close Oblivion programs, then run the same command again. Unknown files were preserved."
                );
                return Ok(2);
            }
            println!(
                "The unfinished Oblivion installation was removed. Run install.cmd to install Oblivion again."
            );
            Ok(0)
        }
        Outcome::Installed { registration } => {
            println!("Oblivion installed.");
            println!("\"{}\"", registration.launcher);
            println!("Runtime {}", registration.runtime_id);
            Ok(command_registration(
                user_command::register(&registration.runtime_id, &registration.bundle_id),
                "Open a new terminal and run oblivion to continue.",
            ))
        }
        Outcome::Updated { registration } => {
            println!("Oblivion updated. Encrypted data and runtime identity were preserved.");
            println!("\"{}\"", registration.launcher);
            println!("Runtime {}", registration.runtime_id);
            Ok(command_registration(
                user_command::register(&registration.runtime_id, &registration.bundle_id),
                "Open a new terminal to use the updated oblivion command.",
            ))
        }
        Outcome::Collected { cleanup, .. } => {
            println!("{}", cleanup_summary(&cleanup));
            Ok(0)
        }
        Outcome::Uninstalled {
            runtime_id,
            cleanup,
        } => {
            println!("{}", cleanup_summary(&cleanup));
            println!(
                "Encrypted data and runtime identity are retained at \"{}\".",
                Root::current()?.path().display()
            );
            let command = command_registration(
                user_command::unregister(&runtime_id),
                "Reopen your terminal to refresh its PATH.",
            );
            if !cleanup.software_removed {
                eprintln!(
                    r"Software removal is incomplete: a program cannot remove its own running copy. Close other Oblivion windows, then run .\bin\oblivion.exe runtime uninstall in the folder where you extracted the Oblivion ZIP. Unknown files were preserved."
                );
                return Ok(2);
            }
            Ok(command)
        }
        Outcome::Atomic { runtime_id, cleanup } => {
            println!("{}", cleanup_summary(&cleanup));
            if !cleanup.software_removed {
                eprintln!(
                    r"Removal is incomplete: a program cannot remove its own running copy. Close other Oblivion windows, then run .\bin\oblivion.exe runtime atomic in the folder where you extracted the same Oblivion ZIP."
                );
                return Ok(2);
            }
            println!("Oblivion and its encrypted archive were removed.");
            Ok(command_registration(
                user_command::unregister(&runtime_id),
                "Reopen your terminal to refresh its PATH.",
            ))
        }
        Outcome::Grown { bytes } => {
            println!(
                "The runtime disk is now {} GiB. Oblivion enlarges the encrypted archive the next time you unlock it.",
                bytes / GIB
            );
            Ok(0)
        }
        Outcome::NotLarger { bytes } => Err(format!(
            "The runtime disk is already {} GiB. Choose a larger size.",
            bytes / GIB
        )
        .into()),
        Outcome::RebootRequired => {
            println!(
                "Windows needs a restart before setup can continue. Restart Windows, then run this installer again."
            );
            Ok(2)
        }
        Outcome::Declined => {
            println!("Operation cancelled.");
            Ok(0)
        }
        Outcome::Blocked { reason } => {
            Err(format!("Windows setup prerequisites are unavailable: {reason}").into())
        }
    }
}

/// The software cleanup in one plain sentence, as on macOS and Linux.
fn cleanup_summary(cleanup: &oblivion_native_windows::installation::Cleanup) -> String {
    let mut summary = format!(
        "Removed {} software releases and {} boot files.",
        cleanup.releases_removed, cleanup.boot_files_removed
    );
    if cleanup.retained > 0 || cleanup.in_use > 0 {
        summary.push_str(&format!(
            " Kept {} unknown entries and {} files still in use.",
            cleanup.retained, cleanup.in_use
        ));
    }
    summary
}

fn command_registration(result: oblivion_native_windows::Result<Change>, success: &str) -> i32 {
    let change = match result {
        Ok(change) => change,
        Err(error) => {
            eprintln!(
                "The user command could not be updated ({error}). Rerun this operation to retry."
            );
            return 2;
        }
    };
    if change.reopen_terminal {
        println!("{success}");
    }
    0
}

/// A downloaded bundle selected by path. A refusal says how to extract one
/// that setup accepts, then `next`.
fn bundle_input(path: &str, expected_source: Option<&str>, next: &str) -> Result<VerifiedBundle> {
    // Resolve lexically. Canonicalizing a user-supplied UNC/junction path would
    // access it before the native bundle boundary can reject it.
    let path = std::path::absolute(path)?;
    let mut path = path
        .to_str()
        .ok_or("unsupported_bundle_path")?
        .replace('/', r"\");
    if path.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
        path.replace_range(..1, &path[..1].to_ascii_uppercase());
    }
    VerifiedBundle::download(&path, expected_source)
        .map_err(|error| crate::explain::windows_bundle(error.0, next).into())
}

/// The bundle this executable runs from: the installed release, or an
/// extracted download run directly, as for runtime atomic.
fn launcher_bundle(command: &str) -> Result<VerifiedBundle> {
    VerifiedBundle::current_launcher(source_id()?).map_err(|error| {
        crate::explain::windows_bundle(
            error.0,
            &format!(r"run .\bin\oblivion.exe runtime {command} in the new folder"),
        )
        .into()
    })
}

fn forward_activity() -> Result<i32> {
    let mut bytes = Vec::new();
    std::io::stdin().take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err("invalid_activity_request".into());
    }
    let activity: Activity<Slot> =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_activity_request")?;
    activity::report(&mut Client::new(&control_id()?)?, &activity)?;
    Ok(0)
}

/// What a runtime that is not running holds and needs, read by the broker
/// without starting it (W-303, W-501). None: the broker could not tell.
fn inspect() -> Option<broker::Inspection> {
    broker::inspect(
        source_id().ok()?,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(10),
    )
    .ok()
}

const RECOVERY_REQUIRED: &str = "runtime_recovery_required";

/// Whether a code the broker gives for the runtime means that it needs
/// oblivion runtime recover first: a recorded failure of its controller VM,
/// or a stop that nobody recorded.
fn needs_recovery(code: &str) -> bool {
    code == RECOVERY_REQUIRED || crate::explain::controller_start(code).is_some()
}

/// Whether a reason for recovery gets the steps Linux gives after kill -9,
/// chosen by what the storage holds: a VM ended from outside Oblivion
/// (W-501), or a supervisor that died with nothing recorded, as when it was
/// killed or Windows restarted (W-502). A recorded start failure keeps its
/// own text.
fn recover_first(code: &str) -> bool {
    code == failure::STOPPED_UNEXPECTEDLY || code == RECOVERY_REQUIRED
}

/// What status says once the runtime is not running, found without starting
/// it: the step Oblivion needs before it can unlock, if any. `recovery` is a
/// reason for recovery the broker already gave. A VM ended from outside
/// Oblivion, or a supervisor that died, says what Linux says after kill -9
/// (W-501); a recorded start failure keeps its own text. Either way --json
/// stays JSON and names the step for the manager (W-502), as a repair after
/// a crash does (M-104).
fn report_stopped(command: &controller::Command, recovery: Option<&'static str>) -> Result<i32> {
    let inspection = inspect();
    let storage = inspection.and_then(|inspection| inspection.stopped);
    let need = match recovery.or(inspection.and_then(|inspection| inspection.recovery)) {
        Some(code) if recover_first(code) || *command == controller::Command::StatusJson => {
            Some(controller::Need::recover_first(storage))
        }
        Some(code) => return Err(code.into()),
        None => (storage == Some(Stopped::NeedsRepair)).then_some(controller::Need::Repair),
    };
    controller::stopped_needing(command, need, &mut std::io::stdout().lock())
}

fn control_id() -> Result<String> {
    Ok(broker::control_id(
        source_id()?,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(10),
    )?)
}

fn source_id() -> Result<&'static str> {
    option_env!("OBLIVION_DESKTOP_SOURCE_SHA256")
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| {
            "Build a current source-bound desktop bundle before using the Windows runtime".into()
        })
}

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}
