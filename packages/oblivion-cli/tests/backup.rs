use oblivion_cli::controller::{Call, Controller, Result};
use oblivion_cli::{backup, run};
use oblivion_wire::control::Operation;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::Duration;
use zeroize::Zeroizing;

const TRANSACTION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SAFE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// The smallest Safe: 128 MiB.
const SAFE_BYTES: u64 = 134_217_728;
struct Sent {
    operation: Operation,
    slot: Option<u8>,
    session: Option<String>,
    expected: Option<String>,
    body: Zeroizing<Vec<u8>>,
}
struct Runtime {
    responses: VecDeque<std::result::Result<String, &'static str>>,
    sent: Vec<Sent>,
    password: Zeroizing<Vec<u8>>,
    prompts: Vec<&'static str>,
    confirmations: Vec<&'static str>,
    confirmed: bool,
    elapsed: Duration,
    copy_slots: Option<Vec<u8>>,
    endpoint: Option<Endpoint>,
}
impl Runtime {
    fn new(responses: Vec<Value>) -> Self {
        Self {
            responses: responses
                .into_iter()
                .map(|value| Ok(value.to_string()))
                .collect(),
            sent: vec![],
            password: Zeroizing::new(b"BACKUP_PASSWORD_CANARY".to_vec()),
            prompts: vec![],
            confirmations: vec![],
            confirmed: true,
            elapsed: Duration::ZERO,
            copy_slots: None,
            endpoint: None,
        }
    }
    fn copy(responses: Vec<Value>) -> Self {
        let mut runtime = Self::new(responses);
        runtime.copy_slots = Some(vec![3]);
        runtime.endpoint = Some(Endpoint {
            bytes: SAFE_BYTES,
            fault: None,
            hooks: vec![],
        });
        runtime
    }
}
impl Controller for Runtime {
    type Slot = u8;
    fn request(&mut self, call: Call<'_, u8>) -> Result<String> {
        if call.operation != Operation::BackupExportBegin {
            assert!(call.expected_session.is_none());
        }
        self.sent.push(Sent {
            operation: call.operation,
            slot: call.slot,
            session: call.session.map(str::to_owned),
            expected: call.expected_session.map(str::to_owned),
            body: Zeroizing::new(call.secret.to_vec()),
        });
        self.responses
            .pop_front()
            .expect("unexpected RPC")
            .map_err(Into::into)
    }
}
impl run::Runtime for Runtime {
    type Mark = Duration;
    fn slots(&self) -> Vec<u8> {
        self.copy_slots
            .clone()
            .expect("management cannot allocate copy slots")
    }
    fn password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        self.prompts.push(label);
        Ok(Zeroizing::new(self.password.to_vec()))
    }
    fn new_password(&mut self, _: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        panic!("no new password")
    }
    fn confirm(&mut self, word: &'static str) -> Result<bool> {
        self.confirmations.push(word);
        Ok(self.confirmed)
    }
    fn now(&self) -> Duration {
        self.elapsed
    }
    fn elapsed(&self, start: &Duration) -> Duration {
        self.elapsed - *start
    }
    fn wait(&mut self, duration: Duration) -> Result<()> {
        self.elapsed += duration;
        Ok(())
    }
    fn notice(&mut self, _: run::Notice<'_>) -> Result<()> {
        panic!("use diagnostic writer")
    }
    fn attach(&mut self, _: u8, _: &str, _: &str, _: &str, _: &[String]) -> Result<i32> {
        panic!("no agent")
    }
    fn attach_workspace(&mut self, _: u8, _: &str, _: &str) -> Result<i32> {
        panic!("no workspace")
    }
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}
fn state(mode: &str) -> Value {
    json!({"app_open":mode!="locked","app_mode":mode,"general_present":true,
        "general_incomplete":false,"backing_recovery_required":false,"general_bytes":8589934592u64,"recovery_required":false,
        "sessions":[SAFE],"session_titles":{SAFE:"GB"},"open_sessions":[],"agent_safes":[]})
}
fn entry(outcome: &str, active: bool) -> Value {
    json!({"transaction":TRANSACTION,"slot":3,"kind":"import","safe_id":if outcome=="committed" {Some(SAFE)} else {None},
        "bytes":33554432,"outcome":outcome,"active":active})
}
fn status(outcome: &str, active: bool) -> Value {
    json!({"transactions":[entry(outcome,active)]})
}
fn command(values: &[&str]) -> backup::Control {
    match backup::parse(&args(values)).unwrap() {
        backup::Command::Control(command) => command,
        _ => panic!("not management"),
    }
}
fn invoke(runtime: &mut Runtime, values: &[&str]) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut output = vec![];
    let mut diagnostics = vec![];
    let code = backup::execute(runtime, command(values), &mut output, &mut diagnostics)?;
    Ok((code, output, diagnostics))
}

#[test]
fn one_parser_owns_copy_and_management_syntax_without_password_arguments() {
    for values in [
        vec!["export", "--safe", "GB", "dir/backup.luks"],
        vec!["export", "dir/backup.luks", "--safe", "GB"],
    ] {
        assert!(
            matches!(backup::parse(&args(&values)).unwrap(),backup::Command::Export {safe,path} if safe=="GB"&&path=="dir/backup.luks")
        );
    }
    assert!(
        matches!(backup::parse(&args(&["import","../literal.luks"])).unwrap(),backup::Command::Import {path} if path=="../literal.luks")
    );
    for values in [
        vec![],
        vec!["import", "file", "--password", "SECRET_CANARY"],
        vec!["export", "--safe", "GB", "--safe", "file"],
        vec!["discard", "../outside"],
        vec!["finish", "bad-id"],
        vec!["status", "--json", "file"],
        vec!["import", ""],
        vec!["import", "--password=SECRET_CANARY"],
        vec!["export", "--safe", "GB\u{1b}[2J", "file"],
    ] {
        let error = backup::parse(&args(&values)).err().unwrap();
        assert!(!format!("{error:?}").contains("CANARY"));
    }
}

#[test]
fn status_uses_the_global_slot_and_requires_writable_storage_without_prompting() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
    let (_, output, diagnostics) = invoke(&mut runtime, &["status", "--json"]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        status("copied", false)
    );
    assert!(
        diagnostics.is_empty() && runtime.prompts.is_empty() && runtime.confirmations.is_empty()
    );
    assert!(
        runtime
            .sent
            .iter()
            .all(|call| call.slot == Some(0) && call.session.is_none() && call.body.is_empty())
    );
    for mode in ["locked", "read-only", "ram-only"] {
        let mut runtime = Runtime::new(vec![state(mode)]);
        assert!(invoke(&mut runtime, &["status"]).is_err());
        assert_eq!(runtime.sent.len(), 1);
        assert!(runtime.prompts.is_empty());
    }
}

#[test]
fn discard_requires_confirmation_and_only_mutates_the_recorded_transaction_slot() {
    let mut runtime = Runtime::new(vec![
        state("persistent"),
        status("cancelled", false),
        json!(null),
    ]);
    let (code, output, _) = invoke(&mut runtime, &["discard", TRANSACTION]).unwrap();
    assert_eq!(code, 0);
    assert!(output.is_empty());
    assert_eq!(runtime.confirmations, ["DISCARD"]);
    assert_eq!(runtime.sent[2].operation, Operation::BackupDiscard);
    assert_eq!(runtime.sent[2].slot, Some(3));
    assert_eq!(runtime.sent[2].session.as_deref(), Some(TRANSACTION));
    let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
    runtime.confirmed = false;
    let (code, _, diagnostics) = invoke(&mut runtime, &["discard", TRANSACTION]).unwrap();
    assert_eq!(code, 130);
    // A wrong or empty answer says that nothing happened.
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .ends_with("\nNothing was changed.\n")
    );
    assert_eq!(runtime.sent.len(), 2);
    for (outcome, active) in [("committed", false), ("copying", true)] {
        let mut runtime = Runtime::new(vec![state("persistent"), status(outcome, active)]);
        assert!(invoke(&mut runtime, &["discard", TRANSACTION]).is_err());
        assert!(runtime.confirmations.is_empty());
    }
}

#[test]
fn a_wrong_password_keeps_the_copy_and_its_cleanup_waits_for_a_busy_controller() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
    runtime.responses.push_back(Err("family_unlock_failed"));
    runtime
        .responses
        .push_back(Ok(status("copied", false).to_string()));
    runtime.responses.push_back(Err("controller_busy"));
    runtime.responses.push_back(Ok(String::new()));
    let mut diagnostics = vec![];
    let error = backup::execute(
        &mut runtime,
        command(&["finish", TRANSACTION]),
        &mut vec![],
        &mut diagnostics,
    )
    .unwrap_err()
    .to_string();
    assert_eq!(error, "family_unlock_failed");
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains(&format!("oblivion backup finish {TRANSACTION}")));
    assert!(!diagnostics.contains("needs review"), "{diagnostics}");
    let cancels = runtime
        .sent
        .iter()
        .filter(|call| call.operation == Operation::BackupCancel)
        .count();
    assert_eq!(cancels, 2);
    assert!(runtime.responses.is_empty());
}

#[test]
fn finish_sends_the_original_password_privately_on_the_transaction_slot() {
    let finished = json!({"transaction":TRANSACTION,"safe_id":SAFE});
    let mut runtime = Runtime::new(vec![
        state("persistent"),
        status("copied", false),
        finished.clone(),
    ]);
    let (code, output, diagnostics) = invoke(&mut runtime, &["finish", TRANSACTION]).unwrap();
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), finished);
    assert_eq!(runtime.prompts, ["Original Safe password"]);
    assert!(runtime.confirmations.is_empty());
    let sent = &runtime.sent[2];
    assert_eq!(sent.operation, Operation::BackupImportFinish);
    assert_eq!(sent.slot, Some(3));
    assert!(sent.session.is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"transaction":TRANSACTION,"password":"BACKUP_PASSWORD_CANARY"})
    );
    assert!(!String::from_utf8(output).unwrap().contains("CANARY"));
    assert!(!String::from_utf8(diagnostics).unwrap().contains("CANARY"));
    for (outcome, active) in [("prepared", false), ("copied", true), ("committed", false)] {
        let mut runtime = Runtime::new(vec![state("persistent"), status(outcome, active)]);
        assert!(invoke(&mut runtime, &["finish", TRANSACTION]).is_err());
        assert!(runtime.prompts.is_empty());
    }
}

#[test]
fn lost_finish_reply_reconciles_a_commit_without_repeating_restore_or_cancelling() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
    runtime.responses.extend([
        Err("response_lost"),
        Ok(status("committed", false).to_string()),
    ]);
    let (code, _, diagnostics) = invoke(&mut runtime, &["finish", TRANSACTION]).unwrap();
    assert_eq!(code, 0);
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .contains("it was not repeated")
    );
    assert_eq!(
        runtime
            .sent
            .iter()
            .filter(|call| call.operation == Operation::BackupImportFinish)
            .count(),
        1
    );
    assert_eq!(runtime.sent[3].operation, Operation::BackupStatus);
    assert_eq!(runtime.sent[3].slot, Some(0));
    assert!(
        !runtime
            .sent
            .iter()
            .any(|call| call.operation == Operation::BackupCancel)
    );
}

#[test]
fn uncertain_restore_or_wrong_slot_remains_an_error_and_cancels_only_its_original_slot() {
    for wrong_slot in [false, true] {
        let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
        let mut observed = status(if wrong_slot { "committed" } else { "copied" }, false);
        if wrong_slot {
            observed["transactions"][0]["slot"] = json!(4);
        }
        runtime.responses.extend([
            Err("response_lost"),
            Ok(observed.to_string()),
            Ok(String::new()),
        ]);
        let mut output = vec![];
        let mut diagnostics = vec![];
        assert!(
            backup::execute(
                &mut runtime,
                command(&["finish", TRANSACTION]),
                &mut output,
                &mut diagnostics
            )
            .is_err()
        );
        assert!(output.is_empty());
        assert!(
            String::from_utf8(diagnostics)
                .unwrap()
                .contains("do not repeat")
        );
        assert_eq!(
            runtime.sent.last().unwrap().operation,
            Operation::BackupCancel
        );
        assert_eq!(runtime.sent.last().unwrap().slot, Some(3));
        assert_eq!(
            runtime.sent.last().unwrap().session.as_deref(),
            Some(TRANSACTION)
        );
        assert_eq!(
            runtime
                .sent
                .iter()
                .filter(|call| call.operation == Operation::BackupImportFinish)
                .count(),
            1
        );
    }
}

#[test]
fn a_backup_too_small_for_a_safe_says_to_discard_it_not_that_the_restore_is_uncertain() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("copied", false)]);
    runtime.responses.extend([
        Err("invalid_session_size"),
        Ok(status("copied", false).to_string()),
        Ok(String::new()),
    ]);
    let mut diagnostics = vec![];
    let error = backup::execute(
        &mut runtime,
        command(&["finish", TRANSACTION]),
        &mut vec![],
        &mut diagnostics,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "invalid_session_size");
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains(&format!(
        "Nothing was restored. Remove the copy with `oblivion backup discard {TRANSACTION}`."
    )));
    assert!(!diagnostics.contains("do not repeat"));
}

#[test]
fn malformed_password_and_peer_completion_do_not_expose_secret_bytes_or_claim_success() {
    let mut runtime = Runtime::new(vec![
        state("persistent"),
        status("copied", false),
        json!(null),
    ]);
    runtime.password = Zeroizing::new([b"PRIVATE_SECRET_CANARY".as_slice(), &[0xff]].concat());
    let error = invoke(&mut runtime, &["finish", TRANSACTION]).unwrap_err();
    assert_eq!(error.to_string(), "invalid_secret_encoding");
    assert!(error.source().is_none());
    assert!(!format!("{error:?}").contains("CANARY"));
    assert!(
        !runtime
            .sent
            .iter()
            .any(|call| call.operation == Operation::BackupImportFinish)
    );
    let mut runtime = Runtime::new(vec![
        state("persistent"),
        status("copied", false),
        json!({"transaction":TRANSACTION,"safe_id":"PRIVATE_PEER_CANARY"}),
        json!(null),
    ]);
    let error = invoke(&mut runtime, &["finish", TRANSACTION]).unwrap_err();
    assert_eq!(error.to_string(), "invalid_backup_completion");
    assert!(!format!("{error:?}").contains("CANARY"));
}

#[test]
fn copy_completion_polling_is_shared_bounded_and_bound_to_the_original_slot() {
    let mut runtime = Runtime::new(vec![status("copying", true), status("copied", false)]);
    backup::copied(&mut runtime, TRANSACTION, 3).unwrap();
    assert_eq!(runtime.elapsed, Duration::from_millis(100));
    assert!(
        runtime
            .sent
            .iter()
            .all(|call| call.operation == Operation::BackupStatus && call.slot == Some(0))
    );
    let mut runtime = Runtime::new(vec![status("copied", false)]);
    assert_eq!(
        backup::copied(&mut runtime, TRANSACTION, 4)
            .unwrap_err()
            .to_string(),
        "invalid_backup_status"
    );
    let mut runtime = Runtime::new(vec![status("recovery-required", false)]);
    assert_eq!(
        backup::copied(&mut runtime, TRANSACTION, 3)
            .unwrap_err()
            .to_string(),
        "backup_copy_requires_recovery"
    );
}

#[test]
fn status_rejects_malformed_native_metadata_with_static_errors() {
    let mut malformed = status("copied", false);
    malformed["transactions"][0]["outcome"] = json!("PRIVATE_PEER_CANARY");
    let mut runtime = Runtime::new(vec![state("persistent"), malformed]);
    let error = invoke(&mut runtime, &["status"]).unwrap_err();
    assert_eq!(error.to_string(), "invalid_backup_status");
    assert!(error.source().is_none());
    assert!(!format!("{error:?}").contains("CANARY"));
    let mut duplicate = status("copied", false);
    duplicate["transactions"]
        .as_array_mut()
        .unwrap()
        .push(entry("copied", false));
    let mut runtime = Runtime::new(vec![state("persistent"), duplicate]);
    assert!(invoke(&mut runtime, &["status"]).is_err());
}

struct Endpoint {
    bytes: u64,
    fault: Option<&'static str>,
    hooks: Vec<&'static str>,
}
impl Endpoint {
    fn receipt(&self, transaction: &str, bytes: u64) -> oblivion_transfer::Receipt {
        oblivion_transfer::Receipt {
            id: if self.fault == Some("receipt-id") {
                SAFE
            } else {
                transaction
            }
            .into(),
            manifest_sha256: "d".repeat(64),
            entries: if self.fault == Some("receipt-count") {
                2
            } else {
                1
            },
            bytes: bytes + u64::from(self.fault == Some("receipt-bytes")),
        }
    }
}
impl backup::Native for Runtime {
    type Source = u64;
    type Destination = String;
    type Output = String;
    fn prepare_import(&mut self, _: &str) -> Result<u64> {
        let endpoint = self.endpoint.as_mut().unwrap();
        endpoint.hooks.push("prepare-import");
        if endpoint.fault == Some("source") {
            return Err("source_unavailable".into());
        }
        Ok(endpoint.bytes)
    }
    fn source_bytes(source: &u64) -> u64 {
        *source
    }
    fn prepare_export(&mut self, path: &str) -> Result<String> {
        let endpoint = self.endpoint.as_mut().unwrap();
        endpoint.hooks.push("prepare-export");
        if endpoint.fault == Some("destination") {
            return Err("destination_exists".into());
        }
        Ok(path.into())
    }
    fn send_import(
        &mut self,
        source: &mut u64,
        prepared: &oblivion_wire::backup::Imported,
        slot: u8,
    ) -> Result<oblivion_transfer::Receipt> {
        assert_eq!(slot, 3);
        let endpoint = self.endpoint.as_mut().unwrap();
        endpoint.hooks.push("send-import");
        Ok(endpoint.receipt(&prepared.transaction, *source))
    }
    fn receive_export(
        &mut self,
        destination: String,
        prepared: &oblivion_wire::backup::Exported,
        slot: u8,
    ) -> Result<(String, oblivion_transfer::Receipt)> {
        assert_eq!(slot, 3);
        let endpoint = self.endpoint.as_mut().unwrap();
        endpoint.hooks.push("receive-export");
        Ok((
            destination,
            endpoint.receipt(&prepared.transaction, prepared.bytes),
        ))
    }
    fn publish_export(&mut self, output: String) -> Result<String> {
        self.endpoint.as_mut().unwrap().hooks.push("publish-export");
        Ok(output)
    }
}
fn preparation(export: bool) -> Value {
    if export {
        return json!({"transaction":TRANSACTION,"safe_id":SAFE,"bytes":33554432});
    }
    json!({"transaction":TRANSACTION,"maximum":SAFE_BYTES})
}
fn copy_status(export: bool, outcome: &str, active: bool) -> Value {
    let mut value = status(outcome, active);
    if export {
        value["transactions"][0]["kind"] = json!("export");
        value["transactions"][0]["safe_id"] = json!(SAFE);
    }
    value
}
fn copy(runtime: &mut Runtime, export: bool) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    let command = backup::parse(&args(if export {
        &["export", "--safe", "GB", "backup\n.luks"]
    } else {
        &["import", "backup.luks"]
    }))?;
    let mut output = vec![];
    let mut diagnostics = vec![];
    let code = backup::run(runtime, command, &mut output, &mut diagnostics)?;
    Ok((code, output, diagnostics))
}

#[test]
fn full_export_uses_one_free_slot_and_publishes_only_after_authoritative_copy_status() {
    let mut runtime = Runtime::copy(vec![
        state("persistent"),
        preparation(true),
        copy_status(true, "copying", true),
        copy_status(true, "copied", false),
    ]);
    let (code, output, diagnostics) = copy(&mut runtime, true).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["bytes"],
        33554432
    );
    assert_eq!(runtime.prompts, ["Safe password"]);
    assert_eq!(
        runtime.endpoint.as_ref().unwrap().hooks,
        ["prepare-export", "receive-export", "publish-export"]
    );
    let call = &runtime.sent[1];
    assert_eq!(call.operation, Operation::BackupExportBegin);
    assert_eq!(call.slot, Some(3));
    assert_eq!(call.session.as_deref(), Some(SAFE));
    assert_eq!(call.expected.as_deref(), Some(SAFE));
    assert_eq!(&*call.body, b"BACKUP_PASSWORD_CANARY");
    assert!(
        runtime
            .sent
            .iter()
            .skip(2)
            .all(|call| call.operation == Operation::BackupStatus && call.slot == Some(0))
    );
    assert_eq!(runtime.elapsed, Duration::from_millis(100));
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains("backup\\n.luks"));
    assert!(!diagnostics.contains("backup\n.luks"));
    assert!(!diagnostics.contains("CANARY"));
}

#[test]
fn full_import_finishes_once_with_the_original_password_after_the_verified_receipt() {
    let mut runtime = Runtime::copy(vec![
        state("persistent"),
        preparation(false),
        copy_status(false, "copied", false),
        json!({"transaction":TRANSACTION,"safe_id":SAFE}),
    ]);
    let (code, output, diagnostics) = copy(&mut runtime, false).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["safe_id"],
        SAFE
    );
    assert_eq!(
        runtime.endpoint.as_ref().unwrap().hooks,
        ["prepare-import", "send-import"]
    );
    assert_eq!(runtime.prompts, ["Original Safe password"]);
    assert_eq!(runtime.sent[1].operation, Operation::BackupImportBegin);
    assert_eq!(runtime.sent[1].slot, Some(3));
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap(),
        json!({"bytes":SAFE_BYTES})
    );
    assert_eq!(runtime.sent[3].operation, Operation::BackupImportFinish);
    assert_eq!(runtime.sent[3].slot, Some(3));
    assert!(!String::from_utf8(output).unwrap().contains("CANARY"));
    assert!(!String::from_utf8(diagnostics).unwrap().contains("CANARY"));
}

#[test]
fn copy_preflight_rejects_nonwritable_recovery_ephemeral_or_open_safes_before_endpoints_and_passwords()
 {
    for export in [false, true] {
        for mode in ["locked", "read-only", "ram-only"] {
            let mut runtime = Runtime::copy(vec![state(mode)]);
            assert!(copy(&mut runtime, export).is_err());
            assert!(
                runtime.prompts.is_empty() && runtime.endpoint.as_ref().unwrap().hooks.is_empty()
            );
        }
        let mut recovery = state("persistent");
        recovery["recovery_required"] = json!(true);
        let mut runtime = Runtime::copy(vec![recovery]);
        assert!(copy(&mut runtime, export).is_err());
        assert!(runtime.prompts.is_empty() && runtime.endpoint.as_ref().unwrap().hooks.is_empty());
    }
    for ephemeral in [false, true] {
        let mut value = state("persistent");
        value["open_sessions"] = json!([{"slot":1,"id":SAFE,"mode":"documents","recovery_required":false}]);
        if ephemeral {
            value["sessions"] = json!([]);
        }
        let mut runtime = Runtime::copy(vec![value]);
        assert!(copy(&mut runtime, true).is_err());
        assert!(runtime.prompts.is_empty() && runtime.endpoint.as_ref().unwrap().hooks.is_empty());
    }
    let mut runtime = Runtime::copy(vec![state("persistent")]);
    runtime.copy_slots = Some(vec![]);
    assert!(copy(&mut runtime, true).is_err());
    assert!(runtime.prompts.is_empty());
    assert_eq!(runtime.sent.len(), 1);
    for export in [false, true] {
        let mut runtime = Runtime::copy(vec![state("persistent")]);
        runtime.endpoint.as_mut().unwrap().fault =
            Some(if export { "destination" } else { "source" });
        assert!(copy(&mut runtime, export).is_err());
        assert!(runtime.prompts.is_empty());
        assert_eq!(runtime.sent.len(), 1);
    }
}

#[test]
fn malformed_preparation_and_insufficient_import_capacity_cancel_only_the_prepared_slot() {
    for export in [false, true] {
        let mut prepared = preparation(export);
        prepared[if export { "safe_id" } else { "maximum" }] = if export {
            json!("c".repeat(32))
        } else {
            json!(1)
        };
        let mut runtime = Runtime::copy(vec![state("persistent"), prepared, json!(null)]);
        assert_eq!(
            copy(&mut runtime, export).unwrap_err().to_string(),
            "invalid_backup_preparation"
        );
        assert_eq!(
            runtime.sent.last().unwrap().operation,
            Operation::BackupCancel
        );
        assert_eq!(runtime.sent.last().unwrap().slot, Some(3));
        assert_eq!(
            runtime.sent.last().unwrap().session.as_deref(),
            Some(TRANSACTION)
        );
        assert_eq!(runtime.endpoint.as_ref().unwrap().hooks.len(), 1);
    }
    // A restore stopped at its password still holds room: name it.
    let unfinished = "d".repeat(32);
    let mut runtime = Runtime::copy(vec![
        state("persistent"),
        preparation(false),
        json!({"transactions":[{"transaction":unfinished,"slot":1,"kind":"import","safe_id":null,
            "bytes":33554432,"outcome":"copied","active":false}]}),
        json!(null),
    ]);
    runtime.endpoint.as_mut().unwrap().bytes *= 2;
    let mut diagnostics = vec![];
    let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
    assert_eq!(
        backup::run(&mut runtime, command, &mut vec![], &mut diagnostics)
            .unwrap_err()
            .to_string(),
        "insufficient_restore_space"
    );
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .contains(&format!("oblivion backup discard {unfinished}"))
    );
    assert_eq!(runtime.endpoint.as_ref().unwrap().hooks, ["prepare-import"]);
    assert!(runtime.prompts.is_empty());
    assert_eq!(
        runtime.sent.last().unwrap().operation,
        Operation::BackupCancel
    );
}

#[test]
fn an_unfinished_export_says_no_file_was_saved_and_a_lock_needs_no_cleanup_review() {
    for locked in [false, true] {
        let mut runtime = Runtime::copy(vec![state("persistent"), preparation(true)]);
        runtime.endpoint.as_mut().unwrap().fault = Some("receipt-count");
        // Locking Oblivion during the copy settles the transaction itself.
        runtime.responses.push_back(if locked {
            Err("general_not_writable")
        } else {
            Ok(String::new())
        });
        let mut diagnostics = vec![];
        let command = backup::parse(&args(&["export", "--safe", "GB", "backup.luks"])).unwrap();
        let error = backup::run(&mut runtime, command, &mut vec![], &mut diagnostics)
            .unwrap_err()
            .to_string();
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert_eq!(
            runtime.sent.last().unwrap().operation,
            Operation::BackupCancel
        );
        assert!(
            !diagnostics.contains("needs review") && !diagnostics.contains("do not repeat"),
            "{diagnostics}"
        );
        if locked {
            assert_eq!(
                error,
                "Oblivion stopped or was locked before the backup export finished. No backup file was saved. Unlock Oblivion and run the command again."
            );
        } else {
            assert!(
                diagnostics.contains("The backup export did not finish. No backup file was saved."),
                "{diagnostics}"
            );
        }
        assert!(runtime.responses.is_empty());
    }
}

#[test]
fn a_restore_cut_by_a_stop_says_so_in_one_sentence() {
    // The texts of a stopped controller on Linux and macOS.
    for stopped in [
        "Connection refused (os error 61)",
        "Connection refused (os error 111)",
        "Connection reset by peer (os error 54)",
        "Broken pipe (os error 32)",
        "general_not_open",
    ] {
        let mut runtime = Runtime::copy(vec![state("persistent"), preparation(false)]);
        runtime.endpoint.as_mut().unwrap().fault = Some("receipt-count");
        runtime.responses.push_back(Err(stopped));
        let mut diagnostics = vec![];
        let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
        let error = backup::run(&mut runtime, command, &mut vec![], &mut diagnostics)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "Oblivion stopped or was locked before the restore finished. After you unlock it, `oblivion backup status` shows what is left of {TRANSACTION}; remove an unfinished copy with `oblivion backup discard {TRANSACTION}`."
            ),
            "{stopped}"
        );
        // Only the lines printed while it copied: no review, no raw error.
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert!(
            diagnostics.ends_with("Copying and checking the backup. This can take a minute.\n"),
            "{stopped}: {diagnostics}"
        );
        assert_eq!(
            runtime.sent.last().unwrap().operation,
            Operation::BackupCancel
        );
    }
    // A cleanup that failed for another reason still says so.
    let mut runtime = Runtime::copy(vec![state("persistent"), preparation(false)]);
    runtime.endpoint.as_mut().unwrap().fault = Some("receipt-count");
    runtime.responses.push_back(Err("backup_busy"));
    let mut diagnostics = vec![];
    let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
    assert!(backup::run(&mut runtime, command, &mut vec![], &mut diagnostics).is_err());
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(
        diagnostics.contains("do not repeat") && diagnostics.contains("needs review"),
        "{diagnostics}"
    );
}

#[test]
fn a_restore_that_does_not_fit_is_refused_before_any_transaction_exists() {
    let mut runtime = Runtime::copy(vec![state("persistent")]);
    runtime.endpoint.as_mut().unwrap().bytes = 2 * 1024 * 1024 * 1024;
    runtime
        .responses
        .push_back(Err("insufficient_restore_space"));
    // An earlier restore stopped at its password may be what fills the
    // archive: it is named with the commands that release its room.
    let unfinished = "e".repeat(32);
    let stale = "f".repeat(32);
    runtime.responses.push_back(Ok(json!({"transactions":[
        {"transaction":unfinished,"slot":1,"kind":"import","safe_id":null,
         "bytes":2147483648u64,"outcome":"copied","active":false},
        {"transaction":stale,"slot":1,"kind":"import","safe_id":null,
         "bytes":2147483648u64,"outcome":"recovery-required","active":false},
        {"transaction":"a".repeat(32),"slot":1,"kind":"import","safe_id":"b".repeat(32),
         "bytes":2147483648u64,"outcome":"committed","active":false}]})
    .to_string()));
    let (error, diagnostics) = {
        let mut diagnostics = vec![];
        let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
        let error = backup::run(&mut runtime, command, &mut vec![], &mut diagnostics)
            .unwrap_err()
            .to_string();
        (error, String::from_utf8(diagnostics).unwrap())
    };
    assert_eq!(error, "insufficient_restore_space");
    assert!(diagnostics.contains(&format!("oblivion backup finish {unfinished}")));
    assert!(diagnostics.contains(&format!("oblivion backup discard {unfinished}")));
    // A copy from an earlier opening can only be discarded.
    assert!(diagnostics.contains(&format!("oblivion backup discard {stale}")));
    assert!(!diagnostics.contains(&format!("oblivion backup finish {stale}")));
    assert!(!diagnostics.contains(&"a".repeat(32)));
    assert_eq!(runtime.sent.len(), 3);
    assert_eq!(runtime.sent[2].operation, Operation::BackupStatus);
    assert_eq!(runtime.sent[1].operation, Operation::BackupImportBegin);
    assert_eq!(runtime.sent[1].slot, Some(3));
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap(),
        json!({"bytes":2147483648u64})
    );
    // No transaction was recorded, so there is nothing to cancel or discard.
    assert!(
        !runtime
            .sent
            .iter()
            .any(|call| call.operation == Operation::BackupCancel)
    );
    assert_eq!(runtime.endpoint.as_ref().unwrap().hooks, ["prepare-import"]);
    assert!(runtime.prompts.is_empty());
}

#[test]
fn both_copy_directions_reject_wrong_receipt_scope_count_or_size_before_finish_or_publication() {
    for export in [false, true] {
        for fault in ["receipt-id", "receipt-count", "receipt-bytes"] {
            let mut runtime =
                Runtime::copy(vec![state("persistent"), preparation(export), json!(null)]);
            runtime.endpoint.as_mut().unwrap().fault = Some(fault);
            assert_eq!(
                copy(&mut runtime, export).unwrap_err().to_string(),
                "invalid_backup_receipt"
            );
            assert_eq!(
                runtime.sent.last().unwrap().operation,
                Operation::BackupCancel
            );
            assert_eq!(runtime.sent.last().unwrap().slot, Some(3));
            assert!(runtime.sent.iter().all(|call| !matches!(
                call.operation,
                Operation::BackupStatus | Operation::BackupImportFinish
            )));
            assert!(
                !runtime
                    .endpoint
                    .as_ref()
                    .unwrap()
                    .hooks
                    .contains(&"publish-export")
            );
            assert_eq!(runtime.prompts.len(), usize::from(export));
        }
    }
}

#[test]
fn full_import_reconciles_lost_commit_reply_without_a_second_copy_or_finish_request() {
    let mut runtime = Runtime::copy(vec![
        state("persistent"),
        preparation(false),
        copy_status(false, "copied", false),
    ]);
    runtime.responses.extend([
        Err("response_lost"),
        Ok(copy_status(false, "committed", false).to_string()),
    ]);
    let (code, _, diagnostics) = copy(&mut runtime, false).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        runtime
            .sent
            .iter()
            .filter(|call| call.operation == Operation::BackupImportFinish)
            .count(),
        1
    );
    assert!(
        runtime
            .sent
            .iter()
            .all(|call| call.operation != Operation::BackupCancel)
    );
    assert_eq!(
        runtime.endpoint.as_ref().unwrap().hooks,
        ["prepare-import", "send-import"]
    );
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .contains("it was not repeated")
    );
}

#[test]
fn backups_outside_a_normal_unlock_say_how_to_reach_them() {
    for (mode, message) in [
        ("locked", "Oblivion is locked. Run oblivion unlock."),
        (
            "ram-only",
            "Personal backups work only while Oblivion is unlocked normally, not in RAM-only or read-only mode.",
        ),
        (
            "read-only",
            "Personal backups work only while Oblivion is unlocked normally, not in RAM-only or read-only mode.",
        ),
    ] {
        let mut runtime = Runtime::new(vec![state(mode)]);
        let error = invoke(&mut runtime, &["status"]).unwrap_err();
        assert_eq!(error.to_string(), message, "{mode}");
    }
}

#[test]
fn a_backup_that_cannot_be_finished_says_why_and_what_to_do() {
    for (outcome, active, message) in [
        (
            "recovery-required",
            false,
            format!(
                "Only a verified copy from this unlocked Oblivion opening can be finished. Remove this one with oblivion backup discard {TRANSACTION}, then run oblivion backup import FILE again."
            ),
        ),
        ("committed", false, "This backup was already restored.".into()),
        (
            "copying",
            true,
            "This backup is still being copied. Wait for it to finish, then run the command again."
                .into(),
        ),
    ] {
        let mut runtime = Runtime::new(vec![state("persistent"), status(outcome, active)]);
        let error = invoke(&mut runtime, &["finish", TRANSACTION]).unwrap_err();
        assert_eq!(error.to_string(), message, "{outcome}");
        assert!(
            !runtime
                .sent
                .iter()
                .any(|call| call.operation == Operation::BackupImportFinish)
        );
    }
}

#[test]
fn a_discard_says_what_it_removed_and_what_stays_on_disk() {
    for (kind, outcome, removed) in [
        (
            "import",
            "copied",
            format!("Unfinished restore {TRANSACTION} removed, with its encrypted copy.\n"),
        ),
        (
            "export",
            "copied",
            format!(
                "Record of backup export {TRANSACTION} removed. Files in the folder you exported to were not touched.\n"
            ),
        ),
        (
            "export",
            "cancelled",
            format!(
                "Record of backup export {TRANSACTION} removed. Files in the folder you exported to were not touched: if the export stopped, its unfinished hidden file .oblivion-export-{TRANSACTION}.partial may still be there. The next export to that folder removes it, or delete it yourself.\n"
            ),
        ),
    ] {
        let mut value = status(outcome, false);
        value["transactions"][0]["kind"] = json!(kind);
        let mut runtime = Runtime::new(vec![state("persistent"), value, json!(null)]);
        let (code, _, diagnostics) = invoke(&mut runtime, &["discard", TRANSACTION]).unwrap();
        assert_eq!(code, 0);
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert!(
            diagnostics.ends_with(&removed),
            "{kind} {outcome}: {diagnostics}"
        );
        assert!(!diagnostics.contains("Incomplete backup removed"));
    }
}

#[test]
fn a_missing_backup_or_a_folder_is_named_before_any_restore_starts() {
    let folder = std::env::temp_dir().join(format!("ob-backup-source-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let missing = folder.join("missing.luks");
    let missing = missing.to_str().unwrap();
    let shown = folder.to_str().unwrap();
    for (path, text) in [
        (
            missing,
            format!(
                "There is no file at \"{missing}\". Nothing was changed. Check the path, then run oblivion backup import again. (backup_source_not_found)"
            ),
        ),
        (
            shown,
            format!(
                "\"{shown}\" is a folder. A backup is the one file that oblivion backup export saved. Nothing was changed. (backup_source_is_folder)"
            ),
        ),
    ] {
        let mut runtime = Runtime::copy(vec![state("persistent")]);
        runtime.endpoint.as_mut().unwrap().fault = Some("source");
        let command = backup::parse(&args(&["import", path])).unwrap();
        let error = backup::run(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
        assert_eq!(error.to_string(), text);
        assert!(runtime.prompts.is_empty());
        assert_eq!(runtime.sent.len(), 1);
    }
    std::fs::remove_dir(&folder).unwrap();
}

#[test]
fn a_backup_cut_short_or_with_extra_bytes_is_refused_before_any_copy_or_password() {
    const MIB: u64 = 1024 * 1024;
    let refused = "This backup file is incomplete or damaged: it is shorter or longer than a complete backup. Nothing was copied or restored. Export the backup again from the original Safe. (backup_incomplete)";
    for bytes in [
        // A stopped export: 342 MB of a 2304 MiB backup.
        342_000_000,
        // Cut on a whole MiB, but shorter than any Safe.
        96 * MIB,
        // A complete 2304 MiB backup with bytes added.
        2304 * MIB + 7,
        // Longer than the largest Safe.
        1024 * 1024 * MIB + MIB,
    ] {
        let mut runtime = Runtime::copy(vec![state("persistent")]);
        runtime.endpoint.as_mut().unwrap().bytes = bytes;
        let mut diagnostics = vec![];
        let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
        let error = backup::run(&mut runtime, command, &mut vec![], &mut diagnostics).unwrap_err();
        assert_eq!(error.to_string(), refused, "{bytes}");
        // Only the state was read: no transaction, copy or password.
        assert_eq!(runtime.sent.len(), 1, "{bytes}");
        assert_eq!(runtime.endpoint.as_ref().unwrap().hooks, ["prepare-import"]);
        assert!(runtime.prompts.is_empty() && diagnostics.is_empty());
    }
}

#[test]
fn a_backup_whose_files_cannot_be_opened_says_so_and_not_to_grow_a_safe() {
    // 768 of 2304 MiB: a Safe size, so only opening its files shows the cut.
    let mut runtime = Runtime::copy(vec![
        state("persistent"),
        preparation(false),
        copy_status(false, "copied", false),
    ]);
    runtime.endpoint.as_mut().unwrap().bytes = SAFE_BYTES;
    runtime.responses.extend([
        Err("documents_guest_not_ready"),
        Ok(copy_status(false, "copied", false).to_string()),
        Ok(String::new()),
    ]);
    let mut diagnostics = vec![];
    let command = backup::parse(&args(&["import", "backup.luks"])).unwrap();
    let error = backup::run(&mut runtime, command, &mut vec![], &mut diagnostics)
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        format!(
            "Oblivion could not open the files in this backup, so nothing was restored. The backup file may be incomplete or damaged. Remove the copy with `oblivion backup discard {TRANSACTION}`, then export the backup again from the original Safe. If you are sure the file is complete, try again with `oblivion backup finish {TRANSACTION}`. (documents_guest_not_ready)"
        )
    );
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(!diagnostics.contains("do not repeat"), "{diagnostics}");
    assert!(!error.contains("safe grow") && !diagnostics.contains("safe grow"));
    assert_eq!(runtime.prompts, ["Original Safe password"]);
    assert_eq!(
        runtime.sent.last().unwrap().operation,
        Operation::BackupCancel
    );
    assert!(runtime.responses.is_empty());
}
