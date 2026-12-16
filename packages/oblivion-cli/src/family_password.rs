//! Family password-wrapper controls shared by native frontends. Only Runtime
//! owns private password entry and human confirmation; no data key is replaced.
use crate::controller::{self, AppMode, Call, Result};
use crate::run::Runtime;
use oblivion_wire::control::{Operation, valid_id};
use oblivion_wire::{family_rotation, idle, session_title};
use serde::{Deserialize, de::DeserializeOwned};
use std::io::Write;
use zeroize::Zeroizing;

const HELP: &str = "Use safe password SAFE [--confirmed-plan SHA], safe password preview SAFE --json, safe password status [--json], or safe password recover TRANSACTION --complete|--rollback";

pub struct Command {
    action: Action,
}

enum Action {
    Status {
        json: bool,
    },
    Preview {
        safe: String,
    },
    Change {
        safe: String,
        confirmed: Option<String>,
    },
    Recover {
        transaction: String,
        direction: family_rotation::Direction,
    },
}

/// Pure syntax only. Confirmed plans cannot suppress the interactive CHANGE
/// confirmation, and command arguments never carry the human passwords.
pub fn parse(args: &[String]) -> Result<Command> {
    let action = match args {
        [status] if status == "status" => Action::Status { json: false },
        [status, json] if status == "status" && json == "--json" => Action::Status { json: true },
        [preview, safe, json] if preview == "preview" && json == "--json" => {
            session_title::validate(safe)?;
            Action::Preview { safe: safe.clone() }
        }
        [recover, transaction, direction] if recover == "recover" && valid_id(transaction) => {
            Action::Recover {
                transaction: transaction.clone(),
                direction: match direction.as_str() {
                    "--complete" => family_rotation::Direction::Complete,
                    "--rollback" => family_rotation::Direction::Rollback,
                    _ => return Err(HELP.into()),
                },
            }
        }
        // Only "status" alone is also a command. A Safe with that name is
        // reached with --confirmed-plan from preview, or by its ID.
        [safe] => {
            session_title::validate(safe)?;
            Action::Change {
                safe: safe.clone(),
                confirmed: None,
            }
        }
        [safe, option, sha]
            if option == "--confirmed-plan"
                && sha.len() == 64
                && sha
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            session_title::validate(safe)?;
            Action::Change {
                safe: safe.clone(),
                confirmed: Some(sha.clone()),
            }
        }
        _ => return Err(HELP.into()),
    };
    Ok(Command { action })
}

impl Command {
    /// A change ends with a JSON receipt on standard output. A person at a
    /// terminal reads the sentence instead.
    pub fn prints_receipt(&self) -> bool {
        matches!(self.action, Action::Change { .. } | Action::Recover { .. })
    }
}

pub fn execute<R: Runtime>(
    runtime: &mut R,
    command: Command,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    let state = controller::status(runtime)?;
    if !state.app_open {
        return Err(state.closed().into());
    }
    if state.app_mode != AppMode::Persistent {
        return Err("Safe passwords can be changed only while Oblivion is unlocked normally, not in RAM-only or read-only mode.".into());
    }
    match command.action {
        Action::Status { json } => {
            let status = status(runtime)?;
            if json {
                writeln!(output, "{}", serde_json::to_string(&status)?)?;
                return Ok(0);
            }
            if state.find_safe("status")?.is_some() {
                writeln!(
                    diagnostics,
                    "To change the password of the Safe named status, use its ID from oblivion safes: oblivion safe password ID"
                )?;
            }
            // Standard output stays empty for scripts; the person reads why.
            if status.transactions.is_empty() {
                writeln!(
                    diagnostics,
                    "No Safe password changes in progress or recorded."
                )?;
            }
            // Changes that did not finish come first: they block their Safes.
            let mut transactions = status.transactions;
            transactions.sort_by_key(|entry| entry.outcome != family_rotation::Outcome::Pending);
            for entry in transactions {
                let count = entry.members.len();
                let mut titles = entry
                    .members
                    .iter()
                    .take(3)
                    .map(|member| member.title.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                if count > 3 {
                    titles.push_str(&format!(" and {} more", count - 3));
                }
                writeln!(
                    output,
                    "{}\t{}\t{count} {}: {titles}",
                    entry.transaction,
                    label(entry.outcome),
                    if count == 1 { "Safe" } else { "Safes" }
                )?;
            }
            Ok(0)
        }
        Action::Recover {
            transaction,
            direction,
        } => {
            let status = status(runtime)?;
            let entry = status
                .transactions
                .iter()
                .find(|entry| entry.transaction == transaction)
                .ok_or("Password change transaction not found")?;
            if entry.outcome != family_rotation::Outcome::Pending {
                return Err("This password change has already finished".into());
            }
            show(&entry.members, diagnostics)?;
            let complete = direction == family_rotation::Direction::Complete;
            writeln!(
                diagnostics,
                "{} the password change for every Safe listed here.",
                if complete { "Complete" } else { "Undo" }
            )?;
            if !runtime.confirm(if complete { "COMPLETE" } else { "ROLLBACK" })? {
                writeln!(diagnostics, "Nothing was changed.")?;
                return Ok(130);
            }
            let body = serde_json::to_vec(&family_rotation::Recover {
                transaction,
                host_opening: status.host_opening,
                direction,
            })
            .map_err(|_| "invalid_family_password_request")?;
            finish(
                global(runtime, Operation::FamilyPasswordRecover, &body),
                if complete {
                    family_rotation::Outcome::Complete
                } else {
                    family_rotation::Outcome::RolledBack
                },
                output,
                diagnostics,
            )
        }
        Action::Preview { ref safe } | Action::Change { ref safe, .. } => {
            // Without such a Safe, a lone preview or recover is a command
            // missing its arguments.
            if matches!(command.action, Action::Change { confirmed: None, .. })
                && matches!(safe.as_str(), "preview" | "recover")
                && state.find_safe(safe)?.is_none()
            {
                return Err(HELP.into());
            }
            let id = state.safe(&safe)?;
            if !valid_id(&id) {
                return Err("invalid_safe_id".into());
            }
            if matches!(command.action, Action::Change { .. }) {
                state.require_no_password_recovery(&id)?;
            }
            if !state.sessions.contains(&id) {
                return Err(
                    "A RAM-only Safe has no saved password to change".into(),
                );
            }
            // Every Safe that shares the password must be closed. Name the
            // open ones: the controller says only that one of them is open.
            state.require_closed([id.as_str()], "change its password")?;
            let response = match runtime.request(Call {
                operation: Operation::FamilyPasswordPreview,
                slot: None,
                session: Some(&id),
                expected_session: Some(&id),
                secret: &[],
            }) {
                Err(error) if error.to_string() == "safe_must_be_closed" => {
                    // Name only the open Safes created from the same Safe:
                    // they share the password. Others do not block.
                    let mut family = vec![id.as_str()];
                    while let Some(link) = state.safe_parents.iter().find(|link| {
                        family.contains(&link.id.as_str()) != family.contains(&link.parent.as_str())
                    }) {
                        family.push(if family.contains(&link.id.as_str()) { &link.parent } else { &link.id });
                    }
                    let saved_open = state
                        .open_sessions
                        .iter()
                        .filter_map(|opened| opened.id.as_deref())
                        .filter(|id| state.sessions.iter().any(|saved| saved == id))
                        .collect::<Vec<_>>();
                    let members = saved_open.iter().filter(|id| family.contains(id)).collect::<Vec<_>>();
                    let open = if members.is_empty() { saved_open.iter().collect() } else { members }
                        .into_iter()
                        .map(|id| state.shown_name(id))
                        .collect::<Vec<_>>();
                    return Err(format!(
                        "A Safe that shares this password is open. Close the Safes that share it, then retry. Open now: {}. Nothing was changed. (safe_must_be_closed)",
                        open.join(", ")
                    )
                    .into());
                }
                response => response?,
            };
            let plan: family_rotation::Plan = decode(&response)?;
            plan.validate()?;
            if plan.host_opening != current_host(runtime)?
                || !plan.members.iter().any(|member| member.safe_id == id)
            {
                return Err(
                    "Family preview no longer belongs to the current Oblivion opening".into(),
                );
            }
            let confirmed = match command.action {
                Action::Preview { .. } => {
                    writeln!(output, "{}", serde_json::to_string(&plan)?)?;
                    return Ok(0);
                }
                Action::Change { confirmed, .. } => confirmed,
                _ => unreachable!(),
            };
            if confirmed.is_some_and(|sha| sha != plan.sha256) {
                return Err("The list of Safes changed. Review it before continuing.".into());
            }
            show(&plan.members, diagnostics)?;
            writeln!(
                diagnostics,
                "Keep them closed. Backups you already exported keep their old password, and an old copy of the archive still opens with it."
            )?;
            if !runtime.confirm("CHANGE")? {
                writeln!(diagnostics, "Nothing was changed.")?;
                return Ok(130);
            }
            let current = runtime.password("Current Safe password")?;
            let current_password = Zeroizing::new(
                std::str::from_utf8(&current)
                    .map_err(|_| "invalid_secret_encoding")?
                    .to_owned(),
            );
            let new = runtime.new_password("New Safe password")?;
            let new_password = Zeroizing::new(
                std::str::from_utf8(&new)
                    .map_err(|_| "invalid_secret_encoding")?
                    .to_owned(),
            );
            let body = Zeroizing::new(
                serde_json::to_vec(&family_rotation::Change {
                    safe_id: id,
                    host_opening: plan.host_opening,
                    plan_sha256: plan.sha256,
                    current_password,
                    new_password,
                })
                .map_err(|_| "invalid_family_password_request")?,
            );
            finish(
                global(runtime, Operation::FamilyPasswordChange, &body),
                family_rotation::Outcome::Complete,
                output,
                diagnostics,
            )
        }
    }
}

fn global<R: Runtime>(runtime: &mut R, operation: Operation, secret: &[u8]) -> Result<String> {
    runtime.request(Call {
        operation,
        slot: None,
        session: None,
        expected_session: None,
        secret,
    })
}

fn status<R: Runtime>(runtime: &mut R) -> Result<family_rotation::Status> {
    let status: family_rotation::Status =
        decode(&global(runtime, Operation::FamilyPasswordStatus, &[])?)?;
    status.validate()?;
    if status.host_opening != current_host(runtime)? {
        return Err("Oblivion opening changed while reading password changes".into());
    }
    Ok(status)
}

fn current_host<R: Runtime>(runtime: &mut R) -> Result<String> {
    #[derive(Deserialize)]
    struct Current<S> {
        idle_lock: idle::Status<S>,
    }
    let current: Current<R::Slot> = decode(&global(runtime, Operation::Status, &[])?)?;
    let host = current
        .idle_lock
        .host
        .filter(|host| !host.closing && valid_id(&host.nonce))
        .ok_or("Oblivion is closing or its opening changed")?;
    Ok(host.nonce)
}

fn decode<T: DeserializeOwned>(response: &str) -> Result<T> {
    serde_json::from_str(response).map_err(|_| "invalid_family_password_response".into())
}

fn show(members: &[family_rotation::Member], diagnostics: &mut impl Write) -> Result<()> {
    writeln!(diagnostics, "Safes that use this password ({}):", members.len())?;
    for member in members {
        writeln!(diagnostics, "  {}  {}", member.safe_id, member.title)?;
    }
    Ok(())
}

/// Errors the controller returns before it writes anything for a change.
const NOT_STARTED: [&str; 8] = [
    "family_opening_changed",
    "family_plan_changed",
    "family_journal_limit",
    "invalid_password_length",
    "family_password_recovery_required",
    "family_keyslot_mismatch",
    "safe_must_be_closed",
    "family_rotation_finished",
];

fn label(outcome: family_rotation::Outcome) -> &'static str {
    match outcome {
        family_rotation::Outcome::Pending => "Not finished",
        family_rotation::Outcome::Complete => "Completed",
        family_rotation::Outcome::RolledBack => "Undone",
    }
}

fn finish(
    result: Result<String>,
    expected: family_rotation::Outcome,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    let response = match result {
        Ok(response) => response,
        Err(error) => {
            let code = error.to_string();
            if code == "family_unlock_failed" {
                return Err(
                    "The current Safe password is wrong. Nothing was changed. (family_unlock_failed)"
                        .into(),
                );
            }
            if NOT_STARTED.contains(&code.as_str()) {
                return Err(error);
            }
            if crate::backup::ended_by_stop(&code) {
                return Err("Oblivion stopped before it confirmed the password change. Unlock it and run oblivion safe password status: it shows whether the change finished, and how to complete or undo it.".into());
            }
            writeln!(
                diagnostics,
                "Run oblivion safe password status before trying again. A change that did not finish must be completed or undone first."
            )?;
            return Err(error);
        }
    };
    let entry: family_rotation::Entry = decode(&response)?;
    entry.validate()?;
    if entry.outcome != expected {
        return Err(
            "The password change is not complete. Run oblivion safe password status to finish it."
                .into(),
        );
    }
    writeln!(output, "{}", serde_json::to_string(&entry)?)?;
    writeln!(
        diagnostics,
        "{} Safes: {}",
        if entry.outcome == family_rotation::Outcome::Complete {
            "Password changed."
        } else {
            "Password change undone. The previous password works again."
        },
        entry
            .members
            .iter()
            .map(|member| member.title.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )?;
    Ok(0)
}
