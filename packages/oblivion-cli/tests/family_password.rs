use oblivion_cli::controller::{Call, Controller, Result};
use oblivion_cli::{family_password, run};
use oblivion_wire::control::Operation;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::Duration;
use zeroize::Zeroizing;

const SAFE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HOST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FAMILY: &str = "cccccccccccccccccccccccccccccccc";
const TRANSACTION: &str = "dddddddddddddddddddddddddddddddd";
const SHA: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
struct Sent {
    operation: Operation,
    session: Option<String>,
    expected: Option<String>,
    body: Zeroizing<Vec<u8>>,
}
struct Runtime {
    responses: VecDeque<std::result::Result<String, &'static str>>,
    sent: Vec<Sent>,
    passwords: VecDeque<Zeroizing<Vec<u8>>>,
    prompts: Vec<&'static str>,
    confirmations: Vec<&'static str>,
    confirmed: bool,
}
impl Runtime {
    fn new(responses: Vec<Value>) -> Self {
        Self {
            responses: responses
                .into_iter()
                .map(|value| Ok(value.to_string()))
                .collect(),
            sent: vec![],
            passwords: VecDeque::new(),
            prompts: vec![],
            confirmations: vec![],
            confirmed: true,
        }
    }
}
impl Controller for Runtime {
    type Slot = u8;
    fn request(&mut self, call: Call<'_, u8>) -> Result<String> {
        assert!(call.slot.is_none());
        self.sent.push(Sent {
            operation: call.operation,
            session: call.session.map(str::to_owned),
            expected: call.expected_session.map(str::to_owned),
            body: Zeroizing::new(call.secret.to_vec()),
        });
        self.responses
            .pop_front()
            .expect("unexpected controller call")
            .map_err(Into::into)
    }
}
impl run::Runtime for Runtime {
    type Mark = ();
    fn slots(&self) -> Vec<u8> {
        panic!("password wrappers never allocate a Safe")
    }
    fn password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        self.prompts.push(label);
        Ok(self
            .passwords
            .pop_front()
            .expect("unexpected secret prompt"))
    }
    fn new_password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        self.password(label)
    }
    fn confirm(&mut self, word: &'static str) -> Result<bool> {
        self.confirmations.push(word);
        Ok(self.confirmed)
    }
    fn now(&self) {}
    fn elapsed(&self, _: &()) -> Duration {
        panic!("no gateway")
    }
    fn wait(&mut self, _: Duration) -> Result<()> {
        panic!("no gateway")
    }
    fn notice(&mut self, _: run::Notice<'_>) -> Result<()> {
        panic!("diagnostics use supplied writer")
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
fn current(host: &str) -> Value {
    json!({"idle_lock":{"preferences":{"version":1,"safe_minutes":15,"host_minutes":30},
        "host":{"nonce":host,"closing":false,"remaining_seconds":60},"safes":[],"last_error":null}})
}
fn members() -> Value {
    json!([{"safe_id":SAFE,"title":"GB"}])
}
fn plan() -> Value {
    json!({"host_opening":HOST,"family_id":FAMILY,"sha256":SHA,"members":members()})
}
fn entry(outcome: &str) -> Value {
    json!({"transaction":TRANSACTION,"family_id":FAMILY,"members":members(),"outcome":outcome})
}
fn status(outcome: &str) -> Value {
    json!({"host_opening":HOST,"transactions":[entry(outcome)]})
}
fn invoke(runtime: &mut Runtime, values: &[&str]) -> Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut output = vec![];
    let mut diagnostics = vec![];
    let code = family_password::execute(
        runtime,
        family_password::parse(&args(values))?,
        &mut output,
        &mut diagnostics,
    )?;
    Ok((code, output, diagnostics))
}

#[test]
fn syntax_has_no_noninteractive_confirmation_or_password_bypass() {
    for values in [
        vec![],
        vec!["preview", "GB"],
        vec!["GB", "--yes"],
        vec!["GB", "--confirmed-plan", "invalid"],
        vec!["preview", "GB", "--json", "--yes"],
        vec!["recover", "bad-id", "--complete"],
        vec!["recover", TRANSACTION, "--auto"],
        vec!["status", "--json", "--json"],
        vec!["GB\u{1b}[2J"],
    ] {
        assert!(family_password::parse(&args(&values)).is_err());
    }
    assert!(family_password::parse(&args(&["GB", "--confirmed-plan", SHA])).is_ok());
    for mode in ["locked", "read-only", "ram-only"] {
        let mut runtime = Runtime::new(vec![state(mode)]);
        assert!(invoke(&mut runtime, &["status"]).is_err());
        assert_eq!(runtime.sent.len(), 1);
        assert!(runtime.prompts.is_empty() && runtime.confirmations.is_empty());
    }
}

#[test]
fn preview_is_read_only_and_binds_safe_membership_and_current_host_opening() {
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST)]);
    let (code, output, diagnostics) = invoke(&mut runtime, &["preview", "GB", "--json"]).unwrap();
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), plan());
    assert!(
        diagnostics.is_empty() && runtime.prompts.is_empty() && runtime.confirmations.is_empty()
    );
    assert_eq!(runtime.sent[1].operation, Operation::FamilyPasswordPreview);
    assert_eq!(runtime.sent[1].session.as_deref(), Some(SAFE));
    assert_eq!(runtime.sent[1].expected.as_deref(), Some(SAFE));
    assert!(runtime.sent.iter().all(|call| call.body.is_empty()));
    for changed in [current(&"f".repeat(32)), json!({"idle_lock":{"host":null}})] {
        let mut runtime = Runtime::new(vec![state("persistent"), plan(), changed]);
        assert!(invoke(&mut runtime, &["preview", "GB", "--json"]).is_err());
        assert_eq!(runtime.sent.len(), 3);
        assert!(runtime.prompts.is_empty());
    }
    let mut foreign = plan();
    foreign["members"][0]["safe_id"] = json!("f".repeat(32));
    let mut runtime = Runtime::new(vec![state("persistent"), foreign, current(HOST)]);
    assert!(invoke(&mut runtime, &["GB"]).is_err());
    assert!(runtime.confirmations.is_empty());
}

#[test]
fn stale_review_or_cancel_never_requests_passwords_or_mutates() {
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST)]);
    assert!(invoke(&mut runtime, &["GB", "--confirmed-plan", &"f".repeat(64)]).is_err());
    assert!(runtime.confirmations.is_empty() && runtime.prompts.is_empty());
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST)]);
    runtime.confirmed = false;
    let (code, output, diagnostics) =
        invoke(&mut runtime, &["GB", "--confirmed-plan", SHA]).unwrap();
    assert_eq!(code, 130);
    assert!(output.is_empty());
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .ends_with("\nNothing was changed.\n")
    );
    assert_eq!(runtime.confirmations, ["CHANGE"]);
    assert!(runtime.prompts.is_empty());
    assert_eq!(runtime.sent.len(), 3);
}

#[test]
fn change_sends_only_a_zeroizing_private_body_bound_to_the_reviewed_plan() {
    let mut runtime = Runtime::new(vec![
        state("persistent"),
        plan(),
        current(HOST),
        json!({}),
        entry("complete"),
    ]);
    runtime.passwords.extend([
        Zeroizing::new(b"CURRENT_SECRET_CANARY".to_vec()),
        Zeroizing::new(b"NEW_SECRET_CANARY".to_vec()),
    ]);
    let (code, output, diagnostics) =
        invoke(&mut runtime, &["GB", "--confirmed-plan", SHA]).unwrap();
    assert_eq!(code, 0);
    assert_eq!(runtime.confirmations, ["CHANGE"]);
    assert_eq!(
        runtime.prompts,
        ["Current Safe password", "New Safe password"]
    );
    // The current password is checked on its own first (M-202).
    let check = &runtime.sent[3];
    assert_eq!(check.operation, Operation::FamilyPasswordCheck);
    assert_eq!((check.session.as_deref(), check.expected.as_deref()), (Some(SAFE), Some(SAFE)));
    assert_eq!(&**check.body, b"CURRENT_SECRET_CANARY");
    let sent = &runtime.sent[4];
    assert_eq!(sent.operation, Operation::FamilyPasswordChange);
    assert!(sent.session.is_none() && sent.expected.is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"safe_id":SAFE,"host_opening":HOST,
        "plan_sha256":SHA,"current_password":"CURRENT_SECRET_CANARY","new_password":"NEW_SECRET_CANARY"})
    );
    assert!(!String::from_utf8(output).unwrap().contains("CANARY"));
    assert!(!String::from_utf8(diagnostics).unwrap().contains("CANARY"));
}

#[test]
fn invalid_secret_encoding_has_no_echo_debug_source_or_mutation() {
    for invalid_new in [false, true] {
        let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST)]);
        if invalid_new {
            runtime.responses.push_back(Ok("{}".into()));
            runtime
                .passwords
                .push_back(Zeroizing::new(b"CURRENT_SECRET_CANARY".to_vec()));
        }
        runtime.passwords.push_back(Zeroizing::new(
            [b"PRIVATE_SECRET_CANARY".as_slice(), &[0xff]].concat(),
        ));
        let error = invoke(&mut runtime, &["GB"]).unwrap_err();
        assert_eq!(error.to_string(), "invalid_secret_encoding");
        assert!(error.source().is_none());
        assert!(!format!("{error:?}").contains("CANARY"));
        assert_eq!(runtime.sent.len(), if invalid_new { 4 } else { 3 });
    }
}

#[test]
fn recovery_uses_recorded_transaction_and_opening_with_explicit_direction_confirmation() {
    for (option, word, outcome, direction) in [
        ("--complete", "COMPLETE", "complete", "complete"),
        ("--rollback", "ROLLBACK", "rolled-back", "rollback"),
    ] {
        let mut runtime = Runtime::new(vec![
            state("persistent"),
            status("pending"),
            current(HOST),
            entry(outcome),
        ]);
        let (code, _, _) = invoke(&mut runtime, &["recover", TRANSACTION, option]).unwrap();
        assert_eq!(code, 0);
        assert_eq!(runtime.confirmations, [word]);
        assert!(runtime.prompts.is_empty());
        assert_eq!(runtime.sent[3].operation, Operation::FamilyPasswordRecover);
        assert_eq!(
            serde_json::from_slice::<Value>(&runtime.sent[3].body).unwrap(),
            json!({"transaction":TRANSACTION,"host_opening":HOST,"direction":direction})
        );
    }
    let mut runtime = Runtime::new(vec![state("persistent"), status("complete"), current(HOST)]);
    assert!(invoke(&mut runtime, &["recover", TRANSACTION, "--rollback"]).is_err());
    assert!(runtime.confirmations.is_empty() && runtime.prompts.is_empty());
    // A wrong or empty answer says that nothing happened.
    let mut runtime = Runtime::new(vec![state("persistent"), status("pending"), current(HOST)]);
    runtime.confirmed = false;
    let (code, _, diagnostics) =
        invoke(&mut runtime, &["recover", TRANSACTION, "--complete"]).unwrap();
    assert_eq!(code, 130);
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .ends_with("\nNothing was changed.\n")
    );
    assert_eq!(runtime.sent.len(), 3);
}

#[test]
fn status_is_bound_to_host_and_malformed_peer_values_have_static_errors() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("pending"), current(HOST)]);
    let (_, output, _) = invoke(&mut runtime, &["status", "--json"]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        status("pending")
    );
    let mut malformed = status("pending");
    malformed["transactions"][0]["outcome"] = json!("PRIVATE_PEER_CANARY");
    let mut runtime = Runtime::new(vec![state("persistent"), malformed]);
    let error = invoke(&mut runtime, &["status"]).unwrap_err();
    assert_eq!(error.to_string(), "invalid_family_password_response");
    assert!(error.source().is_none());
    assert!(!format!("{error:?}").contains("CANARY"));
}

#[test]
fn failed_change_reports_recovery_instead_of_claiming_success_or_retrying() {
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST), json!({})]);
    runtime
        .responses
        .push_back(Err("family_password_update_incomplete"));
    runtime.passwords.extend([
        Zeroizing::new(b"CURRENT".to_vec()),
        Zeroizing::new(b"NEW".to_vec()),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let error = family_password::execute(
        &mut runtime,
        family_password::parse(&args(&["GB"])).unwrap(),
        &mut output,
        &mut diagnostics,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "family_password_update_incomplete");
    assert!(output.is_empty());
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .contains("safe password status")
    );
    assert_eq!(runtime.sent.len(), 5);
}

#[test]
fn safes_named_like_password_commands_stay_reachable() {
    for name in ["status", "preview", "recover"] {
        let mut named = state("persistent");
        named["session_titles"][SAFE] = json!(name);
        let mut runtime = Runtime::new(vec![named.clone(), plan(), current(HOST)]);
        runtime.confirmed = false;
        let (code, _, _) = invoke(&mut runtime, &[name, "--confirmed-plan", SHA]).unwrap();
        assert_eq!(code, 130);
        assert_eq!(runtime.sent[1].operation, Operation::FamilyPasswordPreview);
        assert_eq!(runtime.sent[1].session.as_deref(), Some(SAFE));
        assert_eq!(runtime.confirmations, ["CHANGE"]);
        if name == "status" {
            continue;
        }
        let mut runtime = Runtime::new(vec![named, plan(), current(HOST)]);
        runtime.confirmed = false;
        assert_eq!(invoke(&mut runtime, &[name]).unwrap().0, 130);
        assert_eq!(runtime.sent[1].session.as_deref(), Some(SAFE));
        // Without such a Safe, the lone word is a command missing its arguments.
        let mut runtime = Runtime::new(vec![state("persistent")]);
        let error = invoke(&mut runtime, &[name]).unwrap_err().to_string();
        assert!(error.starts_with("Use safe password SAFE"), "{error}");
        assert_eq!(runtime.sent.len(), 1);
    }
    let mut named = state("persistent");
    named["session_titles"][SAFE] = json!("status");
    let mut runtime = Runtime::new(vec![named, status("complete"), current(HOST)]);
    let (_, output, diagnostics) = invoke(&mut runtime, &["status"]).unwrap();
    assert!(String::from_utf8(output).unwrap().contains(TRANSACTION));
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .contains("use its ID from oblivion safes")
    );
    assert!(runtime.confirmations.is_empty() && runtime.prompts.is_empty());
}

fn failed_change(error: &'static str) -> (String, String, usize) {
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST), json!({})]);
    runtime.responses.push_back(Err(error));
    runtime.passwords.extend([
        Zeroizing::new(b"CURRENT".to_vec()),
        Zeroizing::new(b"NEW".to_vec()),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let error = family_password::execute(
        &mut runtime,
        family_password::parse(&args(&["GB"])).unwrap(),
        &mut output,
        &mut diagnostics,
    )
    .unwrap_err();
    assert!(output.is_empty());
    (
        error.to_string(),
        String::from_utf8(diagnostics).unwrap(),
        runtime.sent.len(),
    )
}

#[test]
fn a_wrong_current_password_is_said_before_the_new_one_is_asked() {
    // M-202, W-202, L-104: it was said only after the new password was
    // typed twice.
    let mut runtime = Runtime::new(vec![state("persistent"), plan(), current(HOST)]);
    runtime.responses.push_back(Err("family_unlock_failed"));
    runtime
        .passwords
        .push_back(Zeroizing::new(b"WRONG".to_vec()));
    let error = invoke(&mut runtime, &["GB"]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "The current Safe password is wrong. Nothing was changed. (family_unlock_failed)"
    );
    assert_eq!(runtime.prompts, ["Current Safe password"]);
    assert_eq!(runtime.sent.last().unwrap().operation, Operation::FamilyPasswordCheck);
}

#[test]
fn a_wrong_current_password_or_a_stop_says_what_happened() {
    let (error, diagnostics, _) = failed_change("family_unlock_failed");
    assert_eq!(
        error,
        "The current Safe password is wrong. Nothing was changed. (family_unlock_failed)"
    );
    assert!(!diagnostics.contains("did not finish"));
    let (error, diagnostics, _) = failed_change("failed to fill whole buffer");
    assert!(error.starts_with("Oblivion stopped before it confirmed the password change."));
    assert!(error.contains("oblivion safe password status"));
    assert!(!diagnostics.contains("did not finish"));
    let (error, diagnostics, _) = failed_change("family_plan_changed");
    assert_eq!(error, "family_plan_changed");
    assert!(!diagnostics.contains("did not finish"));
}

#[test]
fn status_counts_one_safe_and_a_pending_change_refuses_before_any_prompt() {
    let mut runtime = Runtime::new(vec![state("persistent"), status("complete"), current(HOST)]);
    let (_, output, _) = invoke(&mut runtime, &["status"]).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format!("{TRANSACTION}\tCompleted\ttime unknown\t1 Safe: GB\n")
    );
    let mut pending = state("persistent");
    pending["family_password_pending"] = json!([SAFE]);
    let mut runtime = Runtime::new(vec![pending]);
    let error = invoke(&mut runtime, &["GB"]).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("A password change for this Safe did not finish")
    );
    assert!(runtime.prompts.is_empty());
    assert!(runtime.confirmations.is_empty());
    assert_eq!(runtime.sent.len(), 1);
}

#[test]
fn a_locked_or_ram_only_oblivion_says_how_to_reach_password_changes() {
    let mut runtime = Runtime::new(vec![state("locked")]);
    assert_eq!(
        invoke(&mut runtime, &["status"]).unwrap_err().to_string(),
        "Oblivion is locked. Run oblivion unlock."
    );
    // M-104: after a crash it names the repair, as oblivion safes does.
    let mut repair = state("locked");
    repair["general_present"] = json!(false);
    repair["backing_recovery_required"] = json!(true);
    let mut runtime = Runtime::new(vec![repair]);
    assert_eq!(
        invoke(&mut runtime, &["status"]).unwrap_err().to_string(),
        "The encrypted archive needs a repair. Run oblivion repair-backing."
    );
    let mut runtime = Runtime::new(vec![state("ram-only")]);
    assert!(
        invoke(&mut runtime, &["status"])
            .unwrap_err()
            .to_string()
            .contains("not in RAM-only or read-only mode")
    );
}

#[test]
fn status_lists_unfinished_changes_first_with_their_safes() {
    let mut done = entry("complete");
    done["transaction"] = json!("0".repeat(32));
    done["updated"] = json!(1_797_356_520u64);
    let mut later = entry("complete");
    later["transaction"] = json!("1".repeat(32));
    later["updated"] = json!(1_797_443_100u64);
    let mut pending = entry("pending");
    pending["transaction"] = json!("f".repeat(32));
    let listed = json!({"host_opening":HOST,"transactions":[done, pending, later]});
    let mut runtime = Runtime::new(vec![state("persistent"), listed, current(HOST)]);
    let (_, output, _) = invoke(&mut runtime, &["status"]).unwrap();
    let output = String::from_utf8(output).unwrap();
    let lines = output.lines().collect::<Vec<_>>();
    // W-220: unfinished first, then the most recent, each with its time.
    assert_eq!(lines[0], format!("{}\tNot finished\ttime unknown\t1 Safe: GB", "f".repeat(32)));
    assert_eq!(lines[1], format!("{}\tCompleted\t2026-12-16 17:45 UTC\t1 Safe: GB", "1".repeat(32)));
    assert_eq!(lines[2], format!("{}\tCompleted\t2026-12-15 17:42 UTC\t1 Safe: GB", "0".repeat(32)));
}

#[test]
fn an_open_safe_that_shares_the_password_is_named_before_any_prompt() {
    let other = "ffffffffffffffffffffffffffffffff";
    let mut value = state("persistent");
    value["sessions"] = json!([SAFE, other]);
    value["session_titles"] = json!({SAFE: "GB", other: "Notes"});
    value["open_sessions"] =
        json!([{"slot": 1, "id": other, "mode": "agent", "recovery_required": false}]);
    let mut runtime = Runtime::new(vec![value.clone()]);
    runtime.responses.push_back(Err("safe_must_be_closed"));
    let error = invoke(&mut runtime, &["GB"]).unwrap_err().to_string();
    assert_eq!(
        error,
        "A Safe that shares this password is open. Close the Safes that share it, then retry. Open now: \"Notes\". Nothing was changed. (safe_must_be_closed)"
    );
    assert!(runtime.confirmations.is_empty() && runtime.prompts.is_empty());

    // With parent links known, only the open Safes of the same family are
    // named: another open Safe does not share the password.
    let child = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let mut family = value.clone();
    family["sessions"] = json!([SAFE, other, child]);
    family["session_titles"] = json!({SAFE: "GB", other: "Notes", child: "GB child"});
    family["safe_parents"] = json!([{"id": child, "parent": SAFE}]);
    family["open_sessions"] = json!([
        {"slot": 1, "id": other, "mode": "agent", "recovery_required": false},
        {"slot": 2, "id": child, "mode": "agent", "recovery_required": false}
    ]);
    let mut runtime = Runtime::new(vec![family]);
    runtime.responses.push_back(Err("safe_must_be_closed"));
    assert!(
        invoke(&mut runtime, &["GB"]).unwrap_err().to_string().contains("Open now: \"GB child\". Nothing")
    );

    // The chosen Safe itself is named without asking the controller.
    value["open_sessions"][0]["id"] = json!(SAFE);
    let mut runtime = Runtime::new(vec![value]);
    let error = invoke(&mut runtime, &["GB"]).unwrap_err().to_string();
    assert_eq!(
        error,
        "Safe \"GB\" is open. Close it with oblivion close \"GB\", then change its password. Nothing was changed."
    );
    assert_eq!(runtime.sent.len(), 1);
}
