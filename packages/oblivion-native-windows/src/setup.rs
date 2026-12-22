//! One-shot native UAC setup. The ordinary caller owns the staged software and
//! authorizes its user through the kernel pipe token, never a command-line SID.
#![cfg(any(windows, test))]
use crate::installation::AtomicReview;
use crate::prerequisites;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Operation {
    Install { bytes: u64 },
    Update {},
    Gc {},
    Uninstall {},
    Atomic {},
    GrowStorage { bytes: u64 },
}

impl Operation {
    fn validate(self) -> Result<()> {
        let bytes = match self {
            Self::Install { bytes } => bytes,
            // Every runtime disk holds at least 4 GiB, so a smaller size is
            // answered like any other that is not larger: with the disk's.
            Self::GrowStorage { bytes } => bytes.max(4 * 1024 * 1024 * 1024),
            _ => return Ok(()),
        };
        oblivion_wire::runtime_auth::Data::NewDisk {
            runtime_id: "1".repeat(32),
            bytes,
        }
        .validate()
        .map_err(|_| Error("invalid_setup_request"))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    source_sha256: String,
    manifest_sha256: String,
    operation: Operation,
}

impl Request {
    fn decode(bytes: &[u8]) -> Result<Self> {
        let request: Self = decode(bytes)?;
        if request.version != 1
            || !oblivion_bundle::hash(&request.source_sha256)
            || !oblivion_bundle::hash(&request.manifest_sha256)
            || request.operation.validate().is_err()
        {
            return Err(Error("invalid_setup_request"));
        }
        Ok(request)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    enable_hyperv: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AtomicApproval {
    review_id: String,
    remove: bool,
}

impl AtomicApproval {
    fn decode(bytes: &[u8], review_id: &str) -> Result<bool> {
        let approval: Self = decode(bytes)?;
        if approval.review_id != review_id || !oblivion_bundle::hash(&approval.review_id) {
            return Err(Error("atomic_review_changed"));
        }
        Ok(approval.remove)
    }
}

fn verify_atomic_completion(
    approved: Option<&AtomicReview>,
    runtime_id: &str,
    review_id: &str,
) -> Result<()> {
    if !approved
        .is_some_and(|review| review.runtime_id == runtime_id && review.review_id == review_id)
    {
        return Err(Error("atomic_review_changed"));
    }
    Ok(())
}

/// The static code a setup failure reports to the caller. Start failures
/// keep their cause; other internal codes become one generic setup code.
fn setup_failure(operation: Operation, code: &str) -> Error {
    if let Operation::Atomic {} = operation {
        return atomic_failure(code);
    }
    if let Some(code) = crate::failure::known(code) {
        return Error(code);
    }
    Error(match code {
        "atomic_path_cleanup_pending" if matches!(operation, Operation::Install { .. }) => {
            "atomic_path_cleanup_pending"
        }
        "runtime_disk_grow_failed" if matches!(operation, Operation::GrowStorage { .. }) => {
            "runtime_disk_grow_failed"
        }
        "runtime_vhdx_information_unavailable"
            if matches!(operation, Operation::GrowStorage { .. }) =>
        {
            "runtime_vhdx_information_unavailable"
        }
        "runtime_busy" => "runtime_busy",
        "runtime_recovery_required" => "runtime_recovery_required",
        "installation_discard_incomplete" => "installation_discard_incomplete",
        _ => "setup_installation_failed",
    })
}

fn atomic_failure(code: &str) -> Error {
    Error(match code {
        "runtime_busy" => "runtime_busy",
        "runtime_not_installed" => "runtime_not_installed",
        "runtime_recovery_required" => "runtime_recovery_required",
        "runtime_resources_require_recovery" => "runtime_resources_require_recovery",
        "installed_runtime_source_mismatch" => "installed_runtime_source_mismatch",
        "atomic_review_changed" => "atomic_review_changed",
        _ => "setup_atomic_failed",
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u8,
    manifest_sha256: String,
    operation: Operation,
    event: Event,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Event {
    Requirements {
        outcome: prerequisites::Outcome,
    },
    Installed {
        runtime_id: String,
    },
    /// The new controller VM did not start; `cleaned` says setup reconciled
    /// the attempt, so no VM, network or file access of it remains.
    StartFailed {
        cause: String,
        cleaned: bool,
    },
    Updated {
        runtime_id: String,
    },
    Cleaned {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    /// Uninstall removed an installation that never finished setup.
    Discarded {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    AtomicReview {
        review: AtomicReview,
    },
    Atomic {
        runtime_id: String,
        review_id: String,
        cleanup: crate::installation::Cleanup,
    },
    /// The data disk now holds `bytes`, the size asked for.
    Grown {
        bytes: u64,
    },
    /// The data disk already holds `bytes`, at least the size asked for.
    NotLarger {
        bytes: u64,
    },
    Declined,
    Failed {
        code: String,
    },
}

impl Response {
    fn decode(bytes: &[u8], manifest: &str, operation: Operation) -> Result<Self> {
        let response: Self = decode(bytes)?;
        let valid = match &response.event {
            Event::Installed { runtime_id }
            | Event::Updated { runtime_id }
            | Event::Cleaned { runtime_id, .. }
            | Event::Discarded { runtime_id, .. } => {
                oblivion_wire::control::valid_id(runtime_id)
                    && runtime_id.bytes().any(|byte| byte != b'0')
            }
            Event::StartFailed { cause, .. } => crate::failure::known(cause).is_some(),
            Event::Grown { bytes } => {
                matches!(operation, Operation::GrowStorage { bytes: requested } if requested == *bytes)
            }
            Event::NotLarger { bytes } => {
                matches!(operation, Operation::GrowStorage { bytes: requested } if requested <= *bytes)
                    && *bytes <= 1 << 40
            }
            Event::AtomicReview { review } => review.validate().is_ok(),
            Event::Atomic {
                runtime_id,
                review_id,
                ..
            } => {
                oblivion_wire::control::valid_id(runtime_id)
                    && runtime_id.bytes().any(|byte| byte != b'0')
                    && oblivion_bundle::hash(review_id)
            }
            Event::Failed { code } => {
                !code.is_empty()
                    && code.len() <= 128
                    && code.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            }
            Event::Requirements {
                outcome: prerequisites::Outcome::Ready,
            } => false,
            _ => true,
        };
        let matching = matches!(
            (operation, &response.event),
            (
                Operation::Install { .. },
                Event::Installed { .. }
                    | Event::StartFailed { .. }
                    | Event::Requirements { .. }
                    | Event::Declined
            ) | (Operation::Update {}, Event::Updated { .. })
                | (
                    Operation::Gc {} | Operation::Uninstall {},
                    Event::Cleaned { .. }
                )
                | (Operation::Uninstall {}, Event::Discarded { .. })
                | (
                    Operation::Atomic {},
                    Event::AtomicReview { .. } | Event::Atomic { .. } | Event::Declined
                )
                | (
                    Operation::GrowStorage { .. },
                    Event::Grown { .. } | Event::NotLarger { .. }
                )
                | (_, Event::Failed { .. })
        );
        if response.version != 1
            || response.manifest_sha256 != manifest
            || response.operation != operation
            || !valid
            || !matching
        {
            return Err(Error("invalid_setup_response"));
        }
        Ok(response)
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err(Error("invalid_setup_message"));
    }
    serde_json::from_slice(bytes).map_err(|_| Error("invalid_setup_message"))
}

pub struct Registration {
    pub runtime_id: String,
    pub bundle_id: String,
    pub source_sha256: String,
    pub launcher: String,
}

pub enum Outcome {
    Installed {
        registration: Registration,
    },
    /// The installation stays unfinished: install.cmd can retry it and
    /// uninstall can remove it.
    StartFailed {
        cause: &'static str,
        cleaned: bool,
    },
    Updated {
        registration: Registration,
    },
    Collected {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    Uninstalled {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    Discarded {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    Atomic {
        runtime_id: String,
        cleanup: crate::installation::Cleanup,
    },
    /// The data disk now holds `bytes`.
    Grown {
        bytes: u64,
    },
    /// The data disk already holds `bytes`, at least the size asked for.
    NotLarger {
        bytes: u64,
    },
    RebootRequired,
    Declined,
    Blocked {
        reason: prerequisites::Reason,
    },
}

#[cfg(windows)]
mod native {
    use super::{
        Approval, AtomicApproval, AtomicReview, Event, LIMIT, Operation, Outcome, Registration,
        Request, Response, decode, setup_failure, verify_atomic_completion,
    };
    use crate::bundle::VerifiedBundle;
    use crate::client::Channel;
    use crate::files::{Asset, Directory};
    use crate::installation::{self, Root};
    use crate::private::{self, Endpoint, Purpose};
    use crate::security::{self, Identity};
    use crate::{Error, Result, broker, prerequisites};
    use oblivion_wire::frame;
    use serde::Serialize;
    use std::io::Write;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::null;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        ERROR_CANCELLED, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    static INTERRUPTED: AtomicBool = AtomicBool::new(false);

    enum Review<'a> {
        EnableHyperv,
        Atomic(&'a AtomicReview),
    }

    type Reviewer<'a> = dyn for<'review> FnMut(Review<'review>) -> Result<bool> + 'a;

    /// The original process remains unelevated. The callback is only the
    /// explicit review for enabling Hyper-V, before any VM or data creation.
    pub fn execute(
        bundle: VerifiedBundle,
        operation: Operation,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut dyn FnMut() -> Result<bool>,
    ) -> Result<Outcome> {
        if matches!(operation, Operation::Atomic {}) {
            return Err(Error("atomic_interactive_review_required"));
        }
        execute_reviewed(
            bundle,
            operation,
            stop,
            deadline,
            &mut |request| match request {
                Review::EnableHyperv => review(),
                Review::Atomic(_) => Err(Error("unexpected_setup_review")),
            },
        )
    }

    pub fn execute_atomic(
        bundle: VerifiedBundle,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut dyn FnMut(&AtomicReview) -> Result<bool>,
    ) -> Result<Outcome> {
        execute_reviewed(
            bundle,
            Operation::Atomic {},
            stop,
            deadline,
            &mut |request| match request {
                Review::EnableHyperv => Err(Error("unexpected_setup_review")),
                Review::Atomic(details) => review(details),
            },
        )
    }

    fn execute_reviewed(
        bundle: VerifiedBundle,
        operation: Operation,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut Reviewer<'_>,
    ) -> Result<Outcome> {
        let _signals = Signals::new()?;
        let finished = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let completed = Completion(&finished);
            let signal_owner = scope.spawn(|| {
                while !finished.load(Ordering::Acquire) {
                    if INTERRUPTED.load(Ordering::Acquire) {
                        stop.store(true, Ordering::Release);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            });
            let result = execute_owned(bundle, operation, Arc::clone(&stop), deadline, review);
            drop(completed);
            signal_owner
                .join()
                .map_err(|_| Error("setup_signal_worker_failed"))?;
            result
        })
    }

    fn execute_owned(
        bundle: VerifiedBundle,
        operation: Operation,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut Reviewer<'_>,
    ) -> Result<Outcome> {
        operation.validate()?;
        let owner = Identity::current()?;
        check(&stop, deadline)?;
        let current = Root::current()?;
        let parent = current
            .path()
            .parent()
            .and_then(Path::parent)
            .and_then(Path::to_str)
            .ok_or(Error("setup_staging_unavailable"))?;
        let mut entropy = [0; 16];
        getrandom::getrandom(&mut entropy).map_err(|_| Error("runtime_entropy_unavailable"))?;
        let nonce: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
        let staging = format!(r"{parent}\Oblivion-Setup-{nonce}");
        // Claude Code comes from npm over the normal connection, before UAC.
        // The helper finds it beside the staged bundle; dropping this removes it.
        let started = Instant::now();
        let clients = matches!(operation, Operation::Install { .. } | Operation::Update {})
            .then(|| crate::clients::download(&staging, &owner, &stop))
            .flatten();
        let deadline = deadline + started.elapsed();
        if security::elevated()? {
            let archive = clients.as_ref().and_then(|download| download.archive());
            return execute_here(bundle, &owner, operation, archive, stop, deadline, review);
        }
        check(&stop, deadline)?;
        let stage = bundle.stage(&staging, &owner)?;
        let name = format!(r"\\.\pipe\oblivion.{nonce}.setup");
        let source = stage.source().to_owned();
        let bundle_id = stage.id().to_owned();
        let manifest = stage.manifest_sha256().to_owned();
        if let Err(error) = check(&stop, deadline) {
            stage.remove(&owner)?;
            return Err(error);
        }
        let Some(process) = launch(stage.helper(), stage.root(), &name)? else {
            stage.remove(&owner)?;
            return Ok(Outcome::Declined);
        };
        let result = (|| {
            let wide = wide(&name);
            let pipe = loop {
                check(&stop, deadline)?;
                if exited(&process)? {
                    return Err(Error("setup_helper_exited"));
                }
                match private::connect_control(
                    &wide,
                    &owner,
                    &stop,
                    deadline.min(Instant::now() + Duration::from_secs(1)),
                ) {
                    Ok(pipe) => break pipe,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        std::thread::sleep(Duration::from_millis(25))
                    }
                    Err(_) => return Err(Error("setup_pipe_unavailable")),
                }
            };
            pipe.verify_server_process(&process)
                .map_err(|_| Error("untrusted_setup_helper"))?;
            let mut channel = Channel::new(pipe, Arc::clone(&stop), deadline);
            send(
                &mut channel,
                &Request {
                    version: 1,
                    source_sha256: source.clone(),
                    manifest_sha256: manifest.clone(),
                    operation,
                },
            )?;
            let outcome = (|| {
                let mut reviewed = false;
                let mut authorized_atomic = None;
                loop {
                    check(&stop, deadline)?;
                    let raw = frame::read(&mut channel, 1..=LIMIT)
                        .map_err(|_| Error("setup_exchange_failed"))?;
                    let response = Response::decode(&raw, &manifest, operation)?;
                    match response.event {
                        Event::Requirements {
                            outcome: prerequisites::Outcome::EnableRequired,
                        } if !reviewed => {
                            reviewed = true;
                            let approved = review(Review::EnableHyperv)?;
                            send(
                                &mut channel,
                                &Approval {
                                    enable_hyperv: approved,
                                },
                            )?;
                        }
                        Event::AtomicReview { review: details } if !reviewed => {
                            reviewed = true;
                            require_atomic_bundle(&details, &bundle_id, &source)?;
                            let approved = review(Review::Atomic(&details))?;
                            send(
                                &mut channel,
                                &AtomicApproval {
                                    review_id: details.review_id.clone(),
                                    remove: approved,
                                },
                            )?;
                            authorized_atomic = approved.then_some(details);
                        }
                        Event::Atomic {
                            runtime_id,
                            review_id,
                            cleanup,
                        } => {
                            verify_atomic_completion(
                                authorized_atomic.as_ref(),
                                &runtime_id,
                                &review_id,
                            )?;
                            return Ok(Event::Atomic {
                                runtime_id,
                                review_id,
                                cleanup,
                            });
                        }
                        event @ (Event::Requirements { .. }
                        | Event::Installed { .. }
                        | Event::StartFailed { .. }
                        | Event::Updated { .. }
                        | Event::Cleaned { .. }
                        | Event::Discarded { .. }
                        | Event::Grown { .. }
                        | Event::NotLarger { .. }
                        | Event::Declined) => return Ok(event),
                        Event::Failed { code } => return Err(setup_failure(operation, &code)),
                        Event::AtomicReview { .. } => return Err(Error("invalid_setup_response")),
                    }
                }
            })();
            channel
                .close()
                .map_err(|_| Error("setup_pipe_close_failed"))?;
            outcome
        })();
        // EOF revokes the child's pending work. Never return a successful
        // result or delete its executable while the exact helper still lives.
        let observed = wait_exit(&process, Instant::now() + Duration::from_secs(120));
        if observed.is_err() {
            return Err(Error("setup_cleanup_incomplete"));
        }
        // Keep source pins until the exact helper exits. Destructive
        // maintenance must never partly remove its invoking release.
        drop(bundle);
        let cleanup = stage.remove(&owner);
        let outcome = result?;
        cleanup?;
        finish(outcome, operation, &current, source, bundle_id, stop)
    }

    fn execute_here(
        bundle: VerifiedBundle,
        owner: &Identity,
        operation: Operation,
        clients: Option<&Asset>,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut Reviewer<'_>,
    ) -> Result<Outcome> {
        let source = bundle.source().to_owned();
        let bundle_id = bundle.id().to_owned();
        let event = perform(
            bundle,
            owner,
            operation,
            clients,
            Arc::clone(&stop),
            deadline,
            review,
        )?;
        finish(
            event,
            operation,
            &Root::for_user(owner)?,
            source,
            bundle_id,
            stop,
        )
    }

    fn perform(
        bundle: VerifiedBundle,
        owner: &Identity,
        operation: Operation,
        clients: Option<&Asset>,
        stop: Arc<AtomicBool>,
        deadline: Instant,
        review: &mut Reviewer<'_>,
    ) -> Result<Event> {
        operation.validate()?;
        if matches!(operation, Operation::Install { .. }) {
            match requirements(&stop, deadline, review)? {
                prerequisites::Outcome::Ready => {}
                prerequisites::Outcome::EnableRequired => return Ok(Event::Declined),
                outcome => return Ok(Event::Requirements { outcome }),
            }
        }
        let root = Root::for_user(owner)?;
        match operation {
            Operation::Install { bytes } => {
                match installation::install_bundle(&root, bundle, bytes, clients, stop, deadline)? {
                    installation::Install::Installed(installed) => Ok(Event::Installed {
                        runtime_id: installed.runtime_id().into(),
                    }),
                    installation::Install::StartFailed { cause, cleaned } => {
                        Ok(Event::StartFailed {
                            cause: cause.into(),
                            cleaned,
                        })
                    }
                }
            }
            Operation::Update {} => {
                let installed =
                    installation::update_bundle(&root, bundle, clients, stop, deadline)?;
                Ok(Event::Updated {
                    runtime_id: installed.runtime_id().into(),
                })
            }
            Operation::Uninstall {} if installation::unfinished(&root)? => {
                // Setup never finished, so nothing was published to the user
                // and its disk holds no Safes. Any verified download may
                // remove it; that is what makes a failed setup repairable.
                drop(bundle);
                let (runtime_id, cleanup) = installation::discard(&root, stop, deadline)?;
                Ok(Event::Discarded {
                    runtime_id,
                    cleanup,
                })
            }
            Operation::Gc {} | Operation::Uninstall {} => {
                let (runtime_id, source) = installation::control_binding(&root)?;
                if source != bundle.source() {
                    return Err(Error("installed_runtime_source_mismatch"));
                }
                // Release this source view before collection; the independent
                // staging image keeps this helper outside installed releases.
                drop(bundle);
                let cleanup = if matches!(operation, Operation::Gc {}) {
                    installation::collect(&root, stop, deadline)?
                } else {
                    installation::uninstall(&root, stop, deadline)?
                };
                Ok(Event::Cleaned {
                    runtime_id,
                    cleanup,
                })
            }
            Operation::GrowStorage { bytes } => {
                let (_, source) = installation::control_binding(&root)?;
                if source != bundle.source() {
                    return Err(Error("installed_runtime_source_mismatch"));
                }
                Ok(
                    match installation::grow_storage(&root, bytes, stop, deadline)? {
                        installation::Grow::Grown => Event::Grown { bytes },
                        installation::Grow::NotLarger { bytes } => Event::NotLarger { bytes },
                    },
                )
            }
            Operation::Atomic {} => {
                let details = installation::atomic_review(&root)?;
                require_atomic_bundle(&details, bundle.id(), bundle.source())?;
                if !review(Review::Atomic(&details))? {
                    return Ok(Event::Declined);
                }
                check(&stop, deadline)?;
                let cleanup = installation::atomic(&root, &details, stop, deadline)?;
                Ok(Event::Atomic {
                    runtime_id: details.runtime_id,
                    review_id: details.review_id,
                    cleanup,
                })
            }
        }
    }

    fn require_atomic_bundle(review: &AtomicReview, bundle_id: &str, source: &str) -> Result<()> {
        review.validate()?;
        if review.bundle_id != bundle_id || review.source_sha256 != source {
            return Err(Error("installed_runtime_source_mismatch"));
        }
        Ok(())
    }

    fn finish(
        event: Event,
        operation: Operation,
        current: &Root,
        source: String,
        bundle_id: String,
        stop: Arc<AtomicBool>,
    ) -> Result<Outcome> {
        match event {
            Event::Installed { runtime_id } | Event::Updated { runtime_id } => {
                let verified =
                    broker::control_id(&source, stop, Instant::now() + Duration::from_secs(30))?;
                if verified != runtime_id {
                    return Err(Error("setup_installed_identity_changed"));
                }
                let launcher = current
                    .path()
                    .join("releases")
                    .join(&bundle_id)
                    .join("bin")
                    .join("oblivion.exe")
                    .to_str()
                    .ok_or(Error("unsupported_installation_path"))?
                    .to_owned();
                let registration = Registration {
                    runtime_id,
                    bundle_id,
                    source_sha256: source,
                    launcher,
                };
                match operation {
                    Operation::Install { .. } => Ok(Outcome::Installed { registration }),
                    Operation::Update {} => Ok(Outcome::Updated { registration }),
                    _ => Err(Error("invalid_setup_response")),
                }
            }
            Event::StartFailed { cause, cleaned }
                if matches!(operation, Operation::Install { .. }) =>
            {
                Ok(Outcome::StartFailed {
                    cause: crate::failure::known(&cause).ok_or(Error("invalid_setup_response"))?,
                    cleaned,
                })
            }
            Event::Discarded {
                runtime_id,
                cleanup,
            } if matches!(operation, Operation::Uninstall {}) => Ok(Outcome::Discarded {
                runtime_id,
                cleanup,
            }),
            Event::Cleaned {
                runtime_id,
                cleanup,
            } => match operation {
                Operation::Gc {} => Ok(Outcome::Collected {
                    runtime_id,
                    cleanup,
                }),
                Operation::Uninstall {} => Ok(Outcome::Uninstalled {
                    runtime_id,
                    cleanup,
                }),
                _ => Err(Error("invalid_setup_response")),
            },
            Event::Atomic {
                runtime_id,
                cleanup,
                ..
            } if matches!(operation, Operation::Atomic {}) => Ok(Outcome::Atomic {
                runtime_id,
                cleanup,
            }),
            Event::Grown { bytes } => Ok(Outcome::Grown { bytes }),
            Event::NotLarger { bytes } => Ok(Outcome::NotLarger { bytes }),
            Event::Requirements {
                outcome: prerequisites::Outcome::RebootRequired,
            } => Ok(Outcome::RebootRequired),
            Event::Requirements {
                outcome: prerequisites::Outcome::Blocked { reason },
            } => Ok(Outcome::Blocked { reason }),
            Event::Declined => Ok(Outcome::Declined),
            _ => Err(Error("invalid_setup_response")),
        }
    }

    fn requirements(
        stop: &AtomicBool,
        deadline: Instant,
        review: &mut Reviewer<'_>,
    ) -> Result<prerequisites::Outcome> {
        let state = prerequisites::prepare(false, stop, deadline)?;
        if state == prerequisites::Outcome::EnableRequired && review(Review::EnableHyperv)? {
            return prerequisites::prepare(true, stop, deadline);
        }
        Ok(state)
    }

    pub fn service(staging: &str, name: &str) -> Result<()> {
        if !security::elevated()? {
            return Err(Error("windows_administrator_required"));
        }
        let (_stage_pin, owner) = Directory::setup_owner(staging)?;
        // The setup command's Claude Code download, if it succeeded.
        let clients = crate::clients::downloaded(staging, &owner);
        let source = option_env!("OBLIVION_DESKTOP_SOURCE_SHA256")
            .filter(|value| oblivion_bundle::hash(value))
            .ok_or(Error("desktop_source_identity_missing"))?;
        let bundle = VerifiedBundle::open(staging, Some(source), &owner)?;
        let executing = std::env::current_exe().map_err(|_| Error("setup_helper_unavailable"))?;
        if !executing
            .to_str()
            .is_some_and(|path| path.eq_ignore_ascii_case(bundle.helper()))
        {
            return Err(Error("setup_helper_identity_changed"));
        }
        security::expose_setup_process(&owner)?;
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut endpoint = Endpoint::bind_for(name, Purpose::Setup, &owner)?;
        let pipe = endpoint
            .accept(&stop, deadline)?
            .ok_or(Error("setup_client_missing"))?;
        let mut channel = Channel::new(pipe, Arc::clone(&stop), deadline);
        let raw =
            frame::read(&mut channel, 1..=LIMIT).map_err(|_| Error("invalid_setup_request"))?;
        channel.authenticate_setup(&owner)?;
        let request = Request::decode(&raw)?;
        if request.source_sha256 != source || request.manifest_sha256 != bundle.manifest_sha256() {
            return Err(Error("setup_bundle_binding_changed"));
        }
        let manifest = request.manifest_sha256.clone();
        let operation = request.operation;
        let result = std::thread::scope(|scope| {
            let (review_request, reviews) = std::sync::mpsc::sync_channel(0);
            let (approve, approvals) = std::sync::mpsc::sync_channel(0);
            let worker_stop = Arc::clone(&stop);
            let worker_owner = owner.clone();
            let worker = scope.spawn(move || {
                let mut review = |request: Review<'_>| {
                    let event = match request {
                        Review::EnableHyperv => Event::Requirements {
                            outcome: prerequisites::Outcome::EnableRequired,
                        },
                        Review::Atomic(review) => Event::AtomicReview {
                            review: review.clone(),
                        },
                    };
                    review_request
                        .send(event)
                        .map_err(|_| Error("setup_client_disconnected"))?;
                    loop {
                        check(&worker_stop, deadline)?;
                        match approvals.recv_timeout(Duration::from_millis(25)) {
                            Ok(approved) => return Ok(approved),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(_) => return Err(Error("setup_client_disconnected")),
                        }
                    }
                };
                perform(
                    bundle,
                    &worker_owner,
                    request.operation,
                    clients.as_ref(),
                    Arc::clone(&worker_stop),
                    deadline,
                    &mut review,
                )
            });
            let mut connected = true;
            let observed = (|| {
                while !worker.is_finished() {
                    if Instant::now() >= deadline {
                        stop.store(true, Ordering::Release);
                    }
                    if let Some(event) = connected.then(|| reviews.try_recv().ok()).flatten() {
                        let review_id = match &event {
                            Event::AtomicReview { review } => Some(review.review_id.clone()),
                            _ => None,
                        };
                        response(&mut channel, &manifest, operation, event)?;
                        let raw = frame::read(&mut channel, 1..=LIMIT)
                            .map_err(|_| Error("invalid_setup_approval"))?;
                        channel.authenticate_setup(&owner)?;
                        let approved = match review_id {
                            Some(review_id) => AtomicApproval::decode(&raw, &review_id)?,
                            None => decode::<Approval>(&raw)?.enable_hyperv,
                        };
                        approve
                            .send(approved)
                            .map_err(|_| Error("setup_worker_failed"))?;
                        continue;
                    }
                    if connected {
                        match channel.try_read(&mut [0]) {
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                            _ => {
                                connected = false;
                                stop.store(true, Ordering::Release);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Ok(())
            })();
            if observed.is_err() {
                stop.store(true, Ordering::Release);
            }
            drop(approve);
            drop(reviews);
            let result = worker.join().map_err(|_| Error("setup_worker_failed"))?;
            observed?;
            if !connected {
                return Err(Error("setup_client_disconnected"));
            }
            result
        });
        let (event, failure) = match result {
            Ok(event) => (event, None),
            Err(error) => (
                Event::Failed {
                    code: error.0.into(),
                },
                Some(error),
            ),
        };
        response(&mut channel, &manifest, operation, event)?;
        // The caller closes its end once it has read this last event.
        channel.linger(Duration::from_secs(2));
        failure.map_or(Ok(()), Err)
    }

    fn response(
        channel: &mut Channel,
        manifest: &str,
        operation: Operation,
        event: Event,
    ) -> Result<()> {
        send(
            channel,
            &Response {
                version: 1,
                manifest_sha256: manifest.into(),
                operation,
                event,
            },
        )
    }
    fn send(channel: &mut Channel, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| Error("invalid_setup_message"))?;
        frame::write(channel, &bytes, 1..=LIMIT).map_err(|_| Error("setup_exchange_failed"))?;
        channel.flush().map_err(|_| Error("setup_exchange_failed"))
    }
    fn launch(helper: &str, staging: &str, pipe: &str) -> Result<Option<OwnedHandle>> {
        if !crate::config::drive_file(helper) || !crate::config::drive_file(staging) {
            return Err(Error("invalid_setup_path"));
        }
        let initialized = unsafe {
            CoInitializeEx(
                null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        if initialized < 0 {
            return Err(Error("setup_shell_unavailable"));
        }
        let helper = wide(helper);
        let arguments = wide(&format!("setup --staging \"{staging}\" --pipe {pipe}"));
        let verb = wide("runas");
        let mut execute = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: helper.as_ptr(),
            lpParameters: arguments.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        let launched = unsafe { ShellExecuteExW(&mut execute) };
        let error = unsafe { GetLastError() };
        unsafe { CoUninitialize() };
        if launched == 0 {
            if error == ERROR_CANCELLED {
                return Ok(None);
            }
            return Err(Error("setup_elevation_failed"));
        }
        if execute.hProcess.is_null() {
            return Err(Error("setup_elevation_unconfirmed"));
        }
        Ok(Some(unsafe {
            OwnedHandle::from_raw_handle(execute.hProcess)
        }))
    }
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }
    fn exited(process: &OwnedHandle) -> Result<bool> {
        match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(Error("setup_process_observation_failed")),
        }
    }
    fn wait_exit(process: &OwnedHandle, deadline: Instant) -> Result<()> {
        while !exited(process)? {
            if Instant::now() >= deadline {
                return Err(Error("setup_cleanup_incomplete"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
    fn check(stop: &AtomicBool, deadline: Instant) -> Result<()> {
        if stop.load(Ordering::Acquire) || INTERRUPTED.load(Ordering::Acquire) {
            return Err(Error("setup_cancelled"));
        }
        if Instant::now() >= deadline {
            return Err(Error("setup_timeout"));
        }
        Ok(())
    }
    struct Signals;
    struct Completion<'a>(&'a AtomicBool);
    impl Drop for Completion<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    impl Signals {
        fn new() -> Result<Self> {
            INTERRUPTED.store(false, Ordering::Release);
            if unsafe { SetConsoleCtrlHandler(Some(signal), 1) } == 0 {
                return Err(Error("setup_signal_handler_failed"));
            }
            Ok(Self)
        }
    }
    impl Drop for Signals {
        fn drop(&mut self) {
            unsafe { SetConsoleCtrlHandler(Some(signal), 0) };
        }
    }
    unsafe extern "system" fn signal(event: u32) -> i32 {
        if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            return 0;
        }
        INTERRUPTED.store(true, Ordering::Release);
        1
    }

    #[cfg(test)]
    mod tests {
        use super::{LIMIT, Operation, Request, send};
        use crate::client::Channel;
        use crate::private::{Purpose, tests::connected_pair};
        use crate::security::Identity;
        use oblivion_wire::frame;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        #[test]
        fn setup_admission_authenticates_the_actual_read_message_before_interpreting_it() {
            let (_endpoint, server, client) = connected_pair(Purpose::Setup);
            let stop = Arc::new(AtomicBool::new(false));
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut caller = Channel::new(client, Arc::clone(&stop), deadline);
            send(
                &mut caller,
                &Request {
                    version: 1,
                    source_sha256: "a".repeat(64),
                    manifest_sha256: "b".repeat(64),
                    operation: Operation::Install { bytes: 17179869184 },
                },
            )
            .unwrap();
            let mut helper = Channel::new(server, stop, deadline);
            let bytes = frame::read(&mut helper, 1..=LIMIT).unwrap();
            helper
                .authenticate_setup(&Identity::current().unwrap())
                .unwrap();
            Request::decode(&bytes).unwrap();
            assert!(
                helper
                    .authenticate_setup(&Identity::from_sid("S-1-5-21-1-2-3-4294967294").unwrap())
                    .is_err()
            );
            assert!(
                caller
                    .authenticate_setup(&Identity::current().unwrap())
                    .is_err()
            );
        }
    }
}

#[cfg(windows)]
pub use native::{execute, execute_atomic, service};

#[cfg(test)]
mod tests {
    use super::{
        Approval, AtomicApproval, Event, LIMIT, Operation, Request, Response, atomic_failure,
        decode, setup_failure, verify_atomic_completion,
    };
    use serde_json::json;

    #[test]
    fn setup_request_cannot_supply_an_owner_or_a_privileged_path() {
        let value = json!({"version":1,"source_sha256":"a".repeat(64),"manifest_sha256":"b".repeat(64),"operation":{"kind":"install","bytes":17179869184_u64}});
        Request::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
        for (field, invalid) in [
            ("owner", json!("S-1-5-21-1-2-3-1001")),
            ("root", json!(r"C:\Foreign")),
            ("operation", json!({"kind":"install","bytes":1})),
            ("version", json!(2)),
            ("source_sha256", json!("PRIVATE_CANARY")),
        ] {
            let mut changed = value.clone();
            changed[field] = invalid;
            let error = Request::decode(&serde_json::to_vec(&changed).unwrap())
                .err()
                .unwrap();
            assert!(!error.to_string().contains("PRIVATE_CANARY"));
        }
        assert!(Request::decode(&vec![b' '; LIMIT + 1]).is_err());
        assert!(decode::<Approval>(br#"{"enable_hyperv":true,"feature":"OtherFeature"}"#).is_err());
    }

    #[test]
    fn completion_is_bound_to_the_reviewed_bundle_and_exact_runtime_shape() {
        let manifest = "b".repeat(64);
        let installed = json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"installed","runtime_id":"1".repeat(32)}});
        let response = Response::decode(
            &serde_json::to_vec(&installed).unwrap(),
            &manifest,
            Operation::Install { bytes: 17179869184 },
        )
        .unwrap();
        assert!(matches!(response.event, Event::Installed { .. }));
        for invalid in [
            json!({"version":1,"manifest_sha256":"c".repeat(64),"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"installed","runtime_id":"1".repeat(32)}}),
            json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"installed","runtime_id":"0".repeat(32)}}),
            json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"requirements","outcome":{"kind":"ready"}}}),
            json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"failed","code":"PRIVATE\nCANARY"}}),
            json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"installed","runtime_id":"1".repeat(32),"launcher":r"C:\Foreign\program.exe"}}),
        ] {
            assert!(
                Response::decode(
                    &serde_json::to_vec(&invalid).unwrap(),
                    &manifest,
                    Operation::Install { bytes: 17179869184 }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn maintenance_admission_and_outcomes_cannot_change_the_reviewed_operation() {
        let manifest = "b".repeat(64);
        for operation in [
            Operation::Update {},
            Operation::Gc {},
            Operation::Uninstall {},
            Operation::GrowStorage { bytes: 64 << 30 },
        ] {
            let request = Request {
                version: 1,
                source_sha256: "a".repeat(64),
                manifest_sha256: manifest.clone(),
                operation,
            };
            assert_eq!(
                Request::decode(&serde_json::to_vec(&request).unwrap())
                    .unwrap()
                    .operation,
                operation
            );
        }
        let cleaned = json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"uninstall"},"event":{"kind":"cleaned","runtime_id":"1".repeat(32),"cleanup":{"releases_removed":1,"boot_files_removed":3,"retained":0,"in_use":1,"software_removed":false}}});
        let bytes = serde_json::to_vec(&cleaned).unwrap();
        let response = Response::decode(&bytes, &manifest, Operation::Uninstall {}).unwrap();
        assert!(
            matches!(response.event, Event::Cleaned { cleanup, .. } if cleanup.in_use==1 && !cleanup.software_removed)
        );
        assert!(Response::decode(&bytes, &manifest, Operation::Gc {}).is_err());
        assert!(Response::decode(&bytes, &manifest, Operation::Update {}).is_err());
        let mut changed = cleaned;
        changed["event"]["cleanup"]["destination"] = json!(r"C:\Foreign");
        assert!(
            Response::decode(
                &serde_json::to_vec(&changed).unwrap(),
                &manifest,
                Operation::Uninstall {}
            )
            .is_err()
        );
        assert!(Request::decode(br#"{"version":1,"source_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","operation":{"kind":"gc","bytes":17179869184}}"#).is_err());
    }

    #[test]
    fn grow_storage_admits_only_a_bounded_size_and_reports_the_disk_it_left() {
        const GIB: u64 = 1 << 30;
        let manifest = "b".repeat(64);
        let request = |bytes: u64| {
            Request::decode(&serde_json::to_vec(&json!({"version":1,"source_sha256":"a".repeat(64),"manifest_sha256":manifest,"operation":{"kind":"grow-storage","bytes":bytes}})).unwrap())
        };
        assert_eq!(
            request(64 * GIB).unwrap().operation,
            Operation::GrowStorage { bytes: 64 * GIB }
        );
        // A size below any disk's 4 GiB reaches the helper, which answers
        // with the disk's own size.
        request(GIB).unwrap();
        for invalid in [1024 * GIB + (1 << 20), 64 * GIB + 512] {
            assert!(request(invalid).is_err());
        }
        assert!(Request::decode(br#"{"version":1,"source_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","operation":{"kind":"grow-storage"}}"#).is_err());

        let grow = Operation::GrowStorage { bytes: 64 * GIB };
        let response = |event: serde_json::Value, operation| {
            Response::decode(
                &serde_json::to_vec(&json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"grow-storage","bytes":64 * GIB},"event":event})).unwrap(),
                &manifest,
                operation,
            )
        };
        assert!(matches!(
            response(json!({"kind":"grown","bytes":64 * GIB}), grow).unwrap().event,
            Event::Grown { bytes } if bytes == 64 * GIB
        ));
        assert!(matches!(
            response(json!({"kind":"not-larger","bytes":64 * GIB}), grow).unwrap().event,
            Event::NotLarger { bytes } if bytes == 64 * GIB
        ));
        response(json!({"kind":"not-larger","bytes":1024 * GIB}), grow).unwrap();
        for invalid in [
            json!({"kind":"grown","bytes":128 * GIB}),
            json!({"kind":"not-larger","bytes":16 * GIB}),
            json!({"kind":"not-larger","bytes":2048 * GIB}),
            json!({"kind":"not-larger"}),
            json!({"kind":"grown","bytes":64 * GIB,"path":r"C:\Foreign"}),
            json!({"kind":"cleaned","runtime_id":"1".repeat(32),"cleanup":{"releases_removed":0,"boot_files_removed":0,"retained":0,"in_use":0,"software_removed":false}}),
            json!({"kind":"declined"}),
        ] {
            assert!(response(invalid, grow).is_err());
        }
        // The size is the one reviewed: another request does not match.
        assert!(
            response(
                json!({"kind":"grown","bytes":64 * GIB}),
                Operation::GrowStorage { bytes: 32 * GIB }
            )
            .is_err()
        );
        assert!(response(json!({"kind":"grown","bytes":64 * GIB}), Operation::Gc {}).is_err());
        assert_eq!(
            setup_failure(grow, "runtime_disk_grow_failed").0,
            "runtime_disk_grow_failed"
        );
        assert_eq!(
            setup_failure(grow, "runtime_vhdx_information_unavailable").0,
            "runtime_vhdx_information_unavailable"
        );
        assert_eq!(setup_failure(grow, "runtime_busy").0, "runtime_busy");
        assert_eq!(
            setup_failure(grow, r"C:\Foreign secret").0,
            "setup_installation_failed"
        );
        assert_eq!(
            setup_failure(Operation::Gc {}, "runtime_disk_grow_failed").0,
            "setup_installation_failed"
        );
    }

    #[test]
    fn atomic_setup_requires_the_exact_review_before_accepting_completion() {
        let manifest = "b".repeat(64);
        let runtime_id = "1".repeat(32);
        let review_id = "c".repeat(64);
        let review = json!({
            "version": 1, "manifest_sha256": manifest, "operation": {"kind":"atomic"},
            "event": {"kind":"atomic-review", "review": {
                "runtime_id": runtime_id, "review_id": review_id,
                "archive": r"C:\ProgramData\Oblivion\test\data.vhdx", "archive_present": true,
                "data_bytes": 17179869184_u64, "bundle_id": "d".repeat(64), "source_sha256": "e".repeat(64)
            }}
        });
        let bytes = serde_json::to_vec(&review).unwrap();
        let response = Response::decode(&bytes, &manifest, Operation::Atomic {}).unwrap();
        let Event::AtomicReview { review: details } = response.event else {
            panic!("expected review")
        };
        assert!(Response::decode(&bytes, &manifest, Operation::Uninstall {}).is_err());
        let approved = serde_json::to_vec(&json!({"review_id": review_id, "remove":true})).unwrap();
        assert!(AtomicApproval::decode(&approved, &review_id).unwrap());
        assert!(AtomicApproval::decode(&approved, &"f".repeat(64)).is_err());
        assert!(AtomicApproval::decode(br#"{"enable_hyperv":true}"#, &review_id).is_err());
        let injected_path = serde_json::to_vec(
            &json!({"review_id": review_id, "remove":true, "path":r"C:\Foreign"}),
        )
        .unwrap();
        assert!(AtomicApproval::decode(&injected_path, &review_id).is_err());
        assert!(verify_atomic_completion(None, &runtime_id, &review_id).is_err());
        assert!(verify_atomic_completion(Some(&details), &runtime_id, &review_id).is_ok());
        assert!(verify_atomic_completion(Some(&details), &"2".repeat(32), &review_id).is_err());
        assert!(verify_atomic_completion(Some(&details), &runtime_id, &"f".repeat(64)).is_err());
    }

    #[test]
    fn a_failed_first_start_reports_only_its_static_cause_for_install() {
        let manifest = "b".repeat(64);
        let install = Operation::Install { bytes: 17179869184 };
        let failed = |cause: &str| {
            serde_json::to_vec(&json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"install","bytes":17179869184_u64},"event":{"kind":"start-failed","cause":cause,"cleaned":true}})).unwrap()
        };
        let response = Response::decode(&failed("hcs_create_failed"), &manifest, install).unwrap();
        assert!(matches!(
            response.event,
            Event::StartFailed { cause, cleaned: true } if cause == "hcs_create_failed"
        ));
        // A raw HCS document, a path or an unlisted code is not a cause.
        for cause in [
            r#"{"SystemType":"VirtualMachine"}"#,
            r"C:\ProgramData\Oblivion\vm.json",
            "runtime_recovery_required",
        ] {
            assert!(Response::decode(&failed(cause), &manifest, install).is_err());
        }
        assert!(
            Response::decode(
                &failed("hcs_create_failed"),
                &manifest,
                Operation::Update {}
            )
            .is_err()
        );
    }

    #[test]
    fn only_uninstall_reports_a_discarded_unfinished_installation() {
        let manifest = "b".repeat(64);
        let discarded = json!({"version":1,"manifest_sha256":manifest,"operation":{"kind":"uninstall"},"event":{"kind":"discarded","runtime_id":"1".repeat(32),"cleanup":{"releases_removed":1,"boot_files_removed":3,"retained":0,"in_use":0,"software_removed":true}}});
        let bytes = serde_json::to_vec(&discarded).unwrap();
        let response = Response::decode(&bytes, &manifest, Operation::Uninstall {}).unwrap();
        assert!(
            matches!(response.event, Event::Discarded { cleanup, .. } if cleanup.software_removed)
        );
        assert!(Response::decode(&bytes, &manifest, Operation::Gc {}).is_err());
        assert!(
            Response::decode(&bytes, &manifest, Operation::Install { bytes: 17179869184 }).is_err()
        );
    }

    #[test]
    fn setup_failures_keep_start_causes_and_hide_other_internal_codes() {
        let install = Operation::Install { bytes: 17179869184 };
        assert_eq!(
            setup_failure(install, "invalid_hcs_properties").0,
            "invalid_hcs_properties"
        );
        assert_eq!(
            setup_failure(Operation::Uninstall {}, "runtime_auth_timeout").0,
            "runtime_auth_timeout"
        );
        assert_eq!(
            setup_failure(install, "installation_discard_incomplete").0,
            "installation_discard_incomplete"
        );
        assert_eq!(
            setup_failure(install, "atomic_path_cleanup_pending").0,
            "atomic_path_cleanup_pending"
        );
        assert_eq!(
            setup_failure(Operation::Update {}, "atomic_path_cleanup_pending").0,
            "setup_installation_failed"
        );
        assert_eq!(
            setup_failure(install, r"C:\Foreign secret").0,
            "setup_installation_failed"
        );
        assert_eq!(
            setup_failure(Operation::Atomic {}, "hcs_create_failed").0,
            "setup_atomic_failed"
        );
    }

    #[test]
    fn atomic_failure_exposes_only_actionable_setup_codes() {
        assert_eq!(atomic_failure("runtime_busy").0, "runtime_busy");
        assert_eq!(
            atomic_failure("installed_runtime_source_mismatch").0,
            "installed_runtime_source_mismatch"
        );
        assert_eq!(
            atomic_failure(r"secret C:\Foreign").0,
            "setup_atomic_failed"
        );
    }
}
