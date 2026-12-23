mod support;
use oblivion_cli::safe;
use oblivion_wire::control::Operation;
use serde_json::{json, Value};
use support::{active, rejected, response, state, status, Runtime, ID};
use zeroize::Zeroizing;

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}
fn command(values: &[&str]) -> safe::Command {
    safe::parse(&args(values)).unwrap()
}
fn closed() -> Value {
    let mut value = active();
    value["open_sessions"] = json!([]);
    value
}

#[test]
fn grammar_validates_complete_names_and_capacity_before_runtime() {
    for values in [
        vec!["open", "GB"],
        vec!["open", "GB", "--already-open"],
        vec!["rename", "GB", "Research 文档"],
        vec!["grow", "GB", "128"],
        vec!["grow", "GB", "1048576"],
    ] {
        safe::parse(&args(&values)).unwrap();
    }
    for values in [
        vec![],
        vec!["open"],
        vec!["open", "GB", "extra"],
        vec!["rename", "GB"],
        vec!["rename", "GB", ""],
        vec!["rename", "GB", "bad\nname"],
        vec!["grow", "GB", "127"],
        vec!["grow", "GB", "1048577"],
        vec!["grow", "GB", "18446744073709551616"],
        vec!["grow", "GB", "-1"],
        vec!["grow", "GB", "2048", "extra"],
        vec!["task", "GB"],
        vec!["password", "GB"],
    ] {
        assert!(safe::parse(&args(&values)).is_err());
    }
    for mib in ["1", "127", "1048577"] {
        assert_eq!(
            safe::parse(&args(&["grow", "GB", mib]))
                .err()
                .unwrap()
                .to_string(),
            "Choose the new size in MiB, from 128 to 1048576."
        );
    }
}

#[test]
fn open_uses_offline_documents_then_pins_exact_opening_without_starting_agent() {
    let value = closed();
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::OpenDocuments, ""),
        response(Operation::PinSafe, ""),
    ]);
    let mut output = Vec::new();
    assert_eq!(
        safe::execute(&mut runtime, command(&["open", "GB"]), &mut output).unwrap(),
        0
    );
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
    assert_eq!(runtime.sent[2].slot, Some(0));
    assert_eq!(runtime.sent[2].session.as_deref(), Some(ID));
    assert!(runtime.sent[2].expected.is_none());
    assert_eq!(runtime.sent[3].slot, Some(0));
    assert_eq!(runtime.sent[3].expected.as_deref(), Some(ID));
    assert!(runtime.attached.is_none());
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Safe \"GB\" opened for files and offline work\n"
    );
}

#[test]
fn open_retries_a_slot_taken_by_another_safe_with_the_same_password() {
    let initial = closed();
    let mut current = initial.clone();
    current["open_sessions"] = json!([
        {"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"documents","recovery_required":false}
    ]);
    let mut runtime = Runtime::new(vec![
        status(&initial),
        status(&initial),
        rejected(Operation::OpenDocuments, "vm_already_running"),
        status(&current),
        response(Operation::OpenDocuments, ""),
        response(Operation::PinSafe, ""),
    ]);
    assert_eq!(
        safe::execute(&mut runtime, command(&["open", "GB"]), &mut Vec::new()).unwrap(),
        0
    );
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
    assert_eq!(runtime.sent[2].slot, Some(0));
    assert_eq!(runtime.sent[4].slot, Some(1));
    assert_eq!(runtime.sent[2].session.as_deref(), Some(ID));
    assert_eq!(runtime.sent[4].session.as_deref(), Some(ID));
    assert_eq!(runtime.sent[2].body.as_slice(), runtime.sent[4].body.as_slice());
    assert_eq!(runtime.sent[5].slot, Some(1));
    assert_eq!(runtime.sent[5].expected.as_deref(), Some(ID));
}

#[test]
fn open_does_not_retry_a_slot_whose_owner_requires_recovery() {
    let initial = closed();
    let mut current = initial.clone();
    current["open_sessions"] = json!([
        {"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"documents","recovery_required":true}
    ]);
    let mut runtime = Runtime::new(vec![
        status(&initial),
        status(&initial),
        rejected(Operation::OpenDocuments, "vm_already_running"),
        status(&current),
    ]);
    assert_eq!(
        safe::execute(&mut runtime, command(&["open", "GB"]), &mut Vec::new())
            .unwrap_err()
            .to_string(),
        "vm_already_running"
    );
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
}

#[test]
fn already_open_pins_an_active_safe_without_attaching_or_prompting() {
    let mut runtime = Runtime::new(vec![status(&active()), response(Operation::PinSafe, "")]);
    let mut output = Vec::new();
    assert_eq!(
        safe::execute(
            &mut runtime,
            command(&["open", "GB", "--already-open"]),
            &mut output
        )
        .unwrap(),
        0
    );
    runtime.finished();
    // It may be online: the line does not call it offline.
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Safe \"GB\" is already open, with its network unchanged. It stays open until you close it.\n"
    );
    assert!(runtime.events.is_empty());
    assert!(runtime.attached.is_none());
    assert_eq!(runtime.sent[1].slot, Some(1));
    assert_eq!(runtime.sent[1].expected.as_deref(), Some(ID));
}

#[test]
fn already_open_never_prompts_to_reopen_locked_storage_or_a_closed_safe() {
    let mut locked = closed();
    locked["app_open"] = json!(false);
    locked["app_mode"] = json!("locked");
    for (state, error) in [
        (locked, "Oblivion is locked. Run oblivion unlock."),
        (closed(), "This Safe is no longer open"),
    ] {
        let mut runtime = Runtime::new(vec![status(&state)]);
        assert_eq!(
            safe::execute(
                &mut runtime,
                command(&["open", "GB", "--already-open"]),
                &mut Vec::new()
            )
            .unwrap_err()
            .to_string(),
            error
        );
        runtime.finished();
        assert!(runtime.events.is_empty());
    }
}

#[test]
fn only_failed_new_openings_are_eligible_for_fenced_idle_cleanup() {
    for cleanup_changed in [false, true] {
        let value = closed();
        let cleanup = if cleanup_changed {
            rejected(Operation::CloseIdle, "session_changed")
        } else {
            response(Operation::CloseIdle, "")
        };
        let mut runtime = Runtime::new(vec![
            status(&value),
            status(&value),
            response(Operation::OpenDocuments, ""),
            rejected(Operation::PinSafe, "pin_failed"),
            cleanup,
        ]);
        let mut output = Vec::new();
        assert_eq!(
            safe::execute(&mut runtime, command(&["open", "GB"]), &mut output)
                .unwrap_err()
                .to_string(),
            "pin_failed"
        );
        runtime.finished();
        assert_eq!(runtime.sent[4].slot, Some(0));
        assert_eq!(runtime.sent[4].expected.as_deref(), Some(ID));
        assert!(output.is_empty());
    }
    let value = active();
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        rejected(Operation::PinSafe, "pin_failed"),
    ]);
    assert_eq!(
        safe::execute(&mut runtime, command(&["open", "GB"]), &mut Vec::new())
            .unwrap_err()
            .to_string(),
        "pin_failed"
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
    assert_eq!(runtime.sent[2].slot, Some(1));
    assert_eq!(runtime.sent[2].expected.as_deref(), Some(ID));
}

#[test]
fn persistent_catalog_rename_needs_no_free_slot_or_password() {
    let mut value = closed();
    value["open_sessions"] = json!([
        {"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"agent","recovery_required":false},
        {"slot":1,"id":"cccccccccccccccccccccccccccccccc","mode":"documents","recovery_required":false}
    ]);
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::RenameSession, ""),
    ]);
    let mut diagnostics = Vec::new();
    safe::execute(
        &mut runtime,
        command(&["rename", "GB", "Research"]),
        &mut diagnostics,
    )
    .unwrap();
    runtime.finished();
    assert!(runtime.events.is_empty());
    assert_eq!(diagnostics, b"Safe \"GB\" renamed to \"Research\".\n");
    let request = &runtime.sent[2];
    assert!(request.slot.is_none() && request.expected.is_none() && request.session.is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"id":ID,"title":"Research"})
    );
}

#[test]
fn temporary_titles_require_and_fence_an_active_safe_and_collisions_are_rejected() {
    for mode in ["ram-only", "read-only"] {
        let mut value = active();
        value["app_mode"] = json!(mode);
        let mut runtime = Runtime::new(vec![
            status(&value),
            status(&value),
            response(Operation::RenameSession, ""),
        ]);
        safe::execute(
            &mut runtime,
            command(&["rename", "GB", "Temporary"]),
            &mut Vec::new(),
        )
        .unwrap();
        runtime.finished();
        assert_eq!(runtime.sent[2].slot, Some(1));
        assert_eq!(runtime.sent[2].expected.as_deref(), Some(ID));
        value["open_sessions"] = json!([]);
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        assert_eq!(
            safe::execute(
                &mut runtime,
                command(&["rename", "GB", "Temporary"]),
                &mut Vec::new()
            )
            .unwrap_err()
            .to_string(),
            "Open the Safe before renaming it in this storage mode"
        );
        runtime.finished();
    }
    let mut value = closed();
    value["sessions"] = json!([ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]);
    value["session_titles"]["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"] = json!("Research");
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    assert_eq!(
        safe::execute(
            &mut runtime,
            command(&["rename", "GB", "Research"]),
            &mut Vec::new()
        )
        .unwrap_err()
        .to_string(),
        "A Safe with this name already exists"
    );
    runtime.finished();
}

#[test]
fn safe_names_match_in_either_unicode_spelling_and_are_saved_in_one() {
    // M-121: macOS and some keyboards write "ò" as "o" plus a combining
    // accent. That spelling names the same Safe and cannot copy its name.
    let composed = "Nòte di ricérca";
    let decomposed = "No\u{300}te di rice\u{301}rca";
    assert_ne!(composed, decomposed);
    let mut value = closed();
    value["sessions"] = json!([ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]);
    value["session_titles"]["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"] = json!(composed);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    assert_eq!(
        safe::execute(
            &mut runtime,
            command(&["rename", "GB", decomposed]),
            &mut Vec::new()
        )
        .unwrap_err()
        .to_string(),
        "A Safe with this name already exists"
    );
    runtime.finished();
    // A new name typed in the decomposed spelling is saved composed.
    let mut runtime = Runtime::new(vec![
        status(&closed()),
        status(&closed()),
        response(Operation::RenameSession, ""),
    ]);
    safe::execute(
        &mut runtime,
        command(&["rename", "GB", decomposed]),
        &mut Vec::new(),
    )
    .unwrap();
    runtime.finished();
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[2].body).unwrap(),
        json!({"id":ID,"title":composed})
    );
}

#[test]
fn grow_uses_the_active_slot_and_expected_session_while_the_safe_stays_open() {
    let value = active();
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::SessionStorage, ""),
    ]);
    let mut output = Vec::new();
    safe::execute(&mut runtime, command(&["grow", "GB", "2048"]), &mut output).unwrap();
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
    let request = &runtime.sent[2];
    assert_eq!(request.slot, Some(1));
    assert_eq!(request.expected.as_deref(), Some(ID));
    assert!(request.session.is_none());
    let request = serde_json::from_slice::<oblivion_wire::volume::Request>(&request.body).unwrap();
    request.validate().unwrap();
    let oblivion_wire::volume::Request::Grow { id, mib, password } = request else {
        panic!("expected grow")
    };
    assert_eq!(id, ID);
    assert_eq!(mib, 2048);
    assert_eq!(&*password, "synthetic unlock password");
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Making the Safe larger while it stays open. Files and agents keep running.\nSafe storage is now 2048 MiB.\n"
    );
}

#[test]
fn grow_reserves_a_free_maintenance_slot_and_sends_the_shared_closed_target_request() {
    let mut value = closed();
    value["open_sessions"] =
        json!([{"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"agent","recovery_required":false}]);
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::SessionStorage, ""),
    ]);
    let mut output = Vec::new();
    safe::execute(&mut runtime, command(&["grow", "GB", "2048"]), &mut output).unwrap();
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
    let request = &runtime.sent[2];
    assert_eq!(request.slot, Some(1));
    assert!(request.session.is_none() && request.expected.is_none());
    let request = serde_json::from_slice::<oblivion_wire::volume::Request>(&request.body).unwrap();
    request.validate().unwrap();
    let oblivion_wire::volume::Request::Grow { id, mib, password } = request else {
        panic!("expected grow")
    };
    assert_eq!(id, ID);
    assert_eq!(mib, 2048);
    assert_eq!(&*password, "synthetic unlock password");
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Checking the Safe, then making it larger. This takes about a minute.\nSafe storage is now 2048 MiB.\n"
    );
}

#[test]
fn delete_needs_a_closed_saved_safe_and_a_typed_confirmation() {
    for (change, message) in [
        (
            "active",
            "Safe \"GB\" is open. Close it with oblivion close \"GB\", then delete it. Nothing was changed.",
        ),
        ("ram-only", "Only a saved Safe can be deleted. A RAM-only Safe is discarded when it closes."),
    ] {
        let mut value = if change == "active" { active() } else { closed() };
        if change == "ram-only" {
            value["app_mode"] = json!(change);
        }
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        let error = safe::execute(&mut runtime, command(&["delete", "GB"]), &mut Vec::new()).unwrap_err();
        assert_eq!(error.to_string(), message);
        runtime.finished();
        assert!(runtime.events.is_empty());
    }
    let mut value = closed();
    value["open_sessions"] =
        json!([{"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"agent","recovery_required":false}]);
    let mut declined = Runtime::new(vec![status(&value), status(&value)]);
    declined.confirmation = false;
    let mut diagnostics = Vec::new();
    assert_eq!(
        safe::execute(&mut declined, command(&["delete", "GB"]), &mut diagnostics).unwrap(),
        130
    );
    declined.finished();
    // A wrong or empty answer says that nothing happened.
    assert!(
        String::from_utf8(diagnostics)
            .unwrap()
            .ends_with("\nNothing was changed.\n")
    );
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::DeleteSession, ""),
    ]);
    runtime.confirmation = true;
    let mut output = Vec::new();
    assert_eq!(safe::execute(&mut runtime, command(&["delete", "GB"]), &mut output).unwrap(), 0);
    runtime.finished();
    assert_eq!(runtime.events, ["confirm:DELETE"]);
    let request = &runtime.sent[2];
    assert_eq!((request.slot, request.session.as_deref(), request.expected.as_deref()), (Some(1), Some(ID), None));
    assert!(request.body.is_empty());
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("removed for good") && output.ends_with("Safe \"GB\" deleted.\n"));
}

#[test]
fn delete_names_the_safes_created_from_it_before_asking() {
    let child = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut value = closed();
    value["sessions"] = json!([ID, child]);
    value["session_titles"] = json!({ID: "GB", child: "GB research"});
    value["safe_parents"] = json!([{"id": child, "parent": ID}]);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    let error = safe::execute(&mut runtime, command(&["delete", "GB"]), &mut Vec::new())
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "Other Safes were created from \"GB\": \"GB research\". Delete them first. Nothing was changed. (safe_has_children)"
    );
    runtime.finished();
    assert!(runtime.events.is_empty(), "refused before the confirmation");
}

#[test]
fn grow_rejects_ineligible_storage_and_exhausted_slots_before_password_entry() {
    let mut readonly = closed();
    readonly["app_mode"] = json!("read-only");
    let mut ram_child = state("ram-only");
    ram_child["agent_safes"] = json!([{"id":ID,"ephemeral":true,"state":"awaiting-start"}]);
    ram_child["session_titles"] = json!({ID:"GB"});
    let mut full = closed();
    full["open_sessions"] = json!([
        {"slot":0,"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mode":"agent","recovery_required":false},
        {"slot":1,"id":"cccccccccccccccccccccccccccccccc","mode":"agent","recovery_required":false}
    ]);
    let mut starting = active();
    starting["open_sessions"][0]["mode"] = json!("starting");
    for (value, message) in [
        (
            starting,
            "Wait until the Safe has finished opening, then increase its storage.",
        ),
        (
            readonly,
            "Safes can grow only while Oblivion is unlocked normally, not in RAM-only or read-only mode.",
        ),
        (
            ram_child,
            "RAM-only Safe storage cannot be grown. Create a Safe with sufficient capacity.",
        ),
        (full, "No Safe slots available"),
    ] {
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        assert_eq!(
            safe::execute(
                &mut runtime,
                command(&["grow", "GB", "2048"]),
                &mut Vec::new()
            )
            .unwrap_err()
            .to_string(),
            message
        );
        runtime.finished();
        assert!(runtime.events.is_empty());
    }
}

#[test]
fn invalid_password_bytes_never_reach_controller_or_escape_in_diagnostics() {
    for (bytes, message) in [
        (b"secret-canary\xff".to_vec(), "invalid_secret_encoding"),
        (Vec::new(), "invalid_secret_length"),
        (vec![b'x'; 1025], "invalid_secret_length"),
    ] {
        let value = closed();
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        runtime.password_bytes = Some(Zeroizing::new(bytes));
        let mut output = Vec::new();
        let error =
            safe::execute(&mut runtime, command(&["grow", "GB", "2048"]), &mut output).unwrap_err();
        assert_eq!(error.to_string(), message);
        assert!(!format!("{error:?}").contains("canary"));
        assert!(error.source().is_none());
        runtime.finished();
        assert!(output.is_empty());
    }
}

#[test]
fn locked_open_uses_shared_unlock_and_never_replaces_storage() {
    let locked = state("locked");
    let value = closed();
    let mut runtime = Runtime::new(vec![
        status(&locked),
        status(&locked),
        response(Operation::Unlock, ""),
        status(&value),
        response(Operation::OpenDocuments, ""),
        response(Operation::PinSafe, ""),
    ]);
    safe::execute(&mut runtime, command(&["open", "GB"]), &mut Vec::new()).unwrap();
    runtime.finished();
    assert_eq!(
        runtime.events,
        ["password:Oblivion password", "password:Safe password"]
    );
}

#[test]
fn rejected_grow_does_not_report_success_and_invalid_peer_id_is_static() {
    let value = closed();
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        rejected(Operation::SessionStorage, "storage_unavailable"),
    ]);
    let mut output = Vec::new();
    assert_eq!(
        safe::execute(&mut runtime, command(&["grow", "GB", "2048"]), &mut output)
            .unwrap_err()
            .to_string(),
        "storage_unavailable"
    );
    runtime.finished();
    assert!(!String::from_utf8(output).unwrap().contains("is now"));
    let mut value = closed();
    value["sessions"] = json!(["unsafe-peer-canary"]);
    value["session_titles"] = json!({"unsafe-peer-canary":"GB"});
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    let error = safe::execute(&mut runtime, command(&["open", "GB"]), &mut Vec::new()).unwrap_err();
    assert_eq!(error.to_string(), "invalid_safe_id");
    assert!(!format!("{error:?}").contains("canary"));
    runtime.finished();
    assert!(runtime.events.is_empty());
}

#[test]
fn a_safe_with_an_unfinished_password_change_is_refused_before_any_prompt() {
    let mut pending = closed();
    pending["family_password_pending"] = json!([ID]);
    for words in [
        &["open", "GB"][..],
        &["grow", "GB", "2048"],
        &["delete", "GB"],
    ] {
        let mut runtime = Runtime::new(vec![status(&pending), status(&pending)]);
        let mut output = Vec::new();
        let error = safe::execute(&mut runtime, command(words), &mut output).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("A password change for this Safe did not finish"),
            "{words:?}: {error}"
        );
        assert!(runtime.events.is_empty());
        assert!(output.is_empty());
    }
}

#[test]
fn growth_without_room_for_the_copy_is_refused_before_the_password() {
    let mut value = closed();
    value["available_bytes"] = json!(2172_u64 * 1024 * 1024);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    assert_eq!(
        safe::execute(
            &mut runtime,
            command(&["grow", "GB", "3584"]),
            &mut Vec::new()
        )
        .unwrap_err()
        .to_string(),
        "Growing this Safe to 3584 MiB needs 3648 MiB free in the encrypted archive, because Oblivion keeps the old copy until the new one is checked, and 2172 MiB are free. Nothing was changed. Delete a Safe you no longer need, or choose a smaller size."
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
}

#[test]
fn the_safe_usage_names_every_safe_command() {
    let usage = safe::parse(&args(&["nothing"])).unwrap_err().to_string();
    for command in ["open", "rename", "grow", "delete", "password", "task"] {
        assert!(
            usage.contains(&format!("safe {command} ")),
            "{command}: {usage}"
        );
    }
}

#[test]
fn growing_to_a_size_that_is_not_larger_is_refused_before_the_password() {
    for mib in ["2048", "1024"] {
        let mut value = closed();
        value["session_sizes"] = json!({ ID: 2048u64 * 1024 * 1024 });
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        let mut output = Vec::new();
        let error =
            safe::execute(&mut runtime, command(&["grow", "GB", mib]), &mut output).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Safe \"GB\" already holds 2048 MiB. Choose more than 2048 MiB. Nothing was changed. (session_growth_only)"
        );
        runtime.finished();
        assert!(runtime.events.is_empty() && output.is_empty());
    }
}

fn sized(value: &mut Value) {
    value["safe_resources"] = json!({
        "default": {"memory_mib": 2048, "cpus": 2},
        "maximum": {"memory_mib": 13824, "cpus": 16}
    });
}

#[test]
fn resources_grammar_takes_each_bounded_value_once() {
    for values in [
        vec!["resources", "GB"],
        vec!["resources", "GB", "--memory", "1024"],
        vec!["resources", "GB", "--cpus", "16"],
        vec!["resources", "GB", "--cpus", "4", "--memory", "32768"],
    ] {
        safe::parse(&args(&values)).unwrap();
    }
    for values in [
        vec!["resources"],
        vec!["resources", "GB", "--memory"],
        vec!["resources", "GB", "--memory", "1023"],
        vec!["resources", "GB", "--memory", "32769"],
        vec!["resources", "GB", "--memory", "4 GiB"],
        vec!["resources", "GB", "--cpus", "0"],
        vec!["resources", "GB", "--cpus", "17"],
        vec!["resources", "GB", "--cpus", "2", "--cpus", "4"],
        vec!["resources", "GB", "--swap", "4"],
    ] {
        assert!(safe::parse(&args(&values)).is_err(), "{values:?}");
    }
}

#[test]
fn resources_are_said_with_the_default_and_the_computer_maximum() {
    let mut value = closed();
    sized(&mut value);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    let mut diagnostics = Vec::new();
    safe::execute(&mut runtime, command(&["resources", "GB"]), &mut diagnostics).unwrap();
    runtime.finished();
    assert_eq!(
        String::from_utf8(diagnostics).unwrap(),
        "Safe \"GB\": 2048 MiB of RAM and 2 CPUs, the default. This computer can give one Safe up to 13824 MiB and 16 CPUs.\n"
    );
}

#[test]
fn a_saved_safe_keeps_the_value_not_given_and_an_open_one_is_told_to_reopen() {
    let mut value = active();
    sized(&mut value);
    value["session_resources"] = json!({ID: {"memory_mib": 4096, "cpus": 4}});
    let mut runtime = Runtime::new(vec![
        status(&value),
        status(&value),
        response(Operation::SafeResources, ""),
    ]);
    let mut diagnostics = Vec::new();
    safe::execute(
        &mut runtime,
        command(&["resources", "GB", "--cpus", "8"]),
        &mut diagnostics,
    )
    .unwrap();
    runtime.finished();
    let request = &runtime.sent[2];
    assert!(request.slot.is_none() && request.expected.is_none() && request.session.is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"id": ID, "resources": {"memory_mib": 4096, "cpus": 8}})
    );
    assert_eq!(
        String::from_utf8(diagnostics).unwrap(),
        "Safe \"GB\" gets 4096 MiB of RAM and 8 CPUs from the next time it opens. It is open now: close it with oblivion close \"GB\" and open it again.\n"
    );
}

#[test]
fn resources_beyond_this_computer_or_for_a_ram_only_safe_change_nothing() {
    let mut value = closed();
    sized(&mut value);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    assert_eq!(
        safe::execute(&mut runtime, command(&["resources", "GB", "--memory", "16384"]), &mut Vec::new())
            .unwrap_err()
            .to_string(),
        "This computer can give one Safe up to 13824 MiB of RAM and 16 CPUs. Nothing was changed. (safe_resources_too_large)"
    );
    runtime.finished();
    let mut value = active();
    sized(&mut value);
    value["app_mode"] = json!("ram-only");
    value["sessions"] = json!([]);
    let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
    assert!(safe::execute(&mut runtime, command(&["resources", "GB", "--cpus", "4"]), &mut Vec::new())
        .unwrap_err()
        .to_string()
        .starts_with("Only a saved Safe keeps its own RAM and CPUs"));
    runtime.finished();
}
