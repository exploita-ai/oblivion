mod support;
use oblivion_cli::controller::{Call, Controller, Result};
use oblivion_cli::files::{self, Backend};
use oblivion_transfer::native_files::{
    Action, Direction, State, Status, TransferEntry, TransfersPage, TransfersQuery,
};
use oblivion_transfer::Receipt;
use oblivion_wire::control::Operation;
use oblivion_wire::idle::Opening;
use serde_json::{json, Value};
use support::{active, response, status, Runtime, ID};

const NONCE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OP: &str = "cccccccccccccccccccccccccccccccc";
const OLD: &str = "dddddddddddddddddddddddddddddddd";

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}
fn command(values: &[&str]) -> files::Command {
    files::parse(&args(values)).unwrap().unwrap()
}
fn current() -> Value {
    let mut value = active();
    value["idle_lock"] = json!({"preferences":{"version":1,"safe_minutes":15,"host_minutes":30},
        "host":{"nonce":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","remaining_seconds":30,"closing":false},
        "safes":[{"opening":{"slot":1,"safe_id":ID,"nonce":NONCE},"remaining_seconds":20,"closing":false}],
        "last_error":null,"storage":"saved-encrypted","writable":true});
    value
}
fn outcome(state: State) -> Status {
    Status {
        operation_id: OP.into(),
        safe_id: ID.into(),
        opening: NONCE.into(),
        source_opening: (state != State::Unknown).then(|| OLD.into()),
        state,
        receipt: (state == State::Published).then(|| Receipt {
            id: OP.into(),
            manifest_sha256: "1".repeat(64),
            entries: 1,
            bytes: 17,
        }),
        can_recover: false,
        can_discard: state == State::Incomplete,
    }
}
/// A checked copy whose files are not published yet.
fn ready() -> Status {
    Status {
        state: State::Ready,
        can_recover: true,
        can_discard: true,
        ..outcome(State::Published)
    }
}
fn page(direction: Direction) -> TransfersPage {
    TransfersPage {
        safe_id: ID.into(),
        opening: NONCE.into(),
        direction,
        entries: vec![],
        next_cursor: None,
        skipped: 0,
    }
}

struct Files {
    controller: Runtime,
    page: Option<TransfersPage>,
    outcomes: std::collections::VecDeque<std::result::Result<Status, &'static str>>,
    reached: Vec<Value>,
}
impl Files {
    fn new(steps: Vec<support::Step>) -> Self {
        Self {
            controller: Runtime::new(steps),
            page: None,
            outcomes: Default::default(),
            reached: vec![],
        }
    }
}
impl Controller for Files {
    type Slot = u8;
    fn request(&mut self, call: Call<'_, u8>) -> Result<String> {
        self.controller.request(call)
    }
}
impl Backend for Files {
    fn transfers(
        &mut self,
        opening: &Opening<u8>,
        query: &TransfersQuery,
        destination: Option<&str>,
    ) -> Result<TransfersPage> {
        self.reached.push(json!({"slot":opening.slot,"safe":opening.safe_id,"opening":opening.nonce,"query":query,"destination":destination}));
        Ok(self.page.take().expect("unexpected inventory"))
    }
    fn manage(
        &mut self,
        opening: &Opening<u8>,
        operation: &str,
        action: Action,
        destination: Option<&str>,
    ) -> Result<Status> {
        self.reached.push(json!({"slot":opening.slot,"safe":opening.safe_id,"opening":opening.nonce,"operation":operation,
            "action":action,"destination":destination}));
        self.outcomes
            .pop_front()
            .expect("unexpected operation")
            .map_err(Into::into)
    }
}

#[test]
fn grammar_owns_all_inspection_actions_and_leaves_only_copies_to_native_adapter() {
    for action in ["import", "export"] {
        assert!(files::parse(&args(&[action])).unwrap().is_none());
    }
    for values in [
        vec!["list", "--safe", "GB"],
        vec![
            "list",
            "workspace/project",
            "--safe",
            "GB",
            "--cursor",
            "note",
            "--json",
        ],
        vec![
            "transfers",
            "--safe",
            "GB",
            "--limit",
            "8",
            "--opening",
            NONCE,
        ],
        vec!["status", "--safe", "GB", "--operation", OP],
        vec!["recover", "--safe", "GB", "--operation", OP],
        vec![
            "discard",
            "--safe",
            "GB",
            "--operation",
            OP,
            "--destination",
            "/chosen",
        ],
    ] {
        assert!(files::parse(&args(&values)).unwrap().is_some());
    }
    for values in [
        vec![],
        vec!["unknown"],
        vec!["list"],
        vec!["list", "--safe", "GB", "--safe", "GB"],
        vec!["list", "--safe", "GB", "--path", "workspace/file"],
        vec!["list", "one", "two", "--safe", "GB"],
        vec!["list", "--safe", "GB", "--opening", NONCE],
        vec!["list", "--safe", "GB", "../escape"],
        vec!["transfers", "--safe", "GB", "--source", "/file"],
        vec!["transfers", "--safe", "GB", "--name", "copy"],
        vec!["transfers", "--safe", "GB", "--operation", OP],
        vec!["transfers", "--safe", "GB", "--cursor", "invalid"],
        vec!["status", "--safe", "GB"],
        vec!["recover", "--safe", "GB", "--operation", "invalid"],
        vec![
            "discard",
            "--safe",
            "GB",
            "--operation",
            OP,
            "--opening",
            "invalid",
        ],
    ] {
        assert!(files::parse(&args(&values)).is_err());
    }
    for path in ["../etc", "/etc", "projects/", "./notes", "a/../b"] {
        let error = files::parse(&args(&["list", "--safe", "GB", path]))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.starts_with("Give a folder inside the Safe"),
            "{error}"
        );
        assert!(
            error.ends_with("Nothing was listed. (invalid_path)"),
            "{error}"
        );
    }
    for action in ["list", "transfers", "status", "recover", "discard"] {
        for flag in ["--yes", "--events"] {
            assert_eq!(
                files::parse(&args(&[action, "--safe", "GB", flag]))
                    .err()
                    .unwrap()
                    .to_string(),
                "--events and --yes apply only to file import or export"
            );
        }
    }
    for limit in ["0", "9", "-1", "invalid"] {
        assert_eq!(
            files::parse(&args(&["transfers", "--safe", "GB", "--limit", limit]))
                .err()
                .unwrap()
                .to_string(),
            "Choose a page limit from 1 to 8"
        );
    }
}

#[test]
fn listing_fences_the_actual_safe_slot_and_preserves_the_manager_json_shape() {
    let mut backend=Files::new(vec![status(&active()),response(Operation::Browse,
        json!({"path":"workspace/project","entries":[{"name":"file.txt","directory":false,"bytes":17}],"next":null,"skipped":0}).to_string())]);
    let mut output = vec![];
    files::execute(
        &mut backend,
        command(&["list", "workspace/project", "--safe", "GB", "--json"]),
        &mut output,
        &mut vec![],
    )
    .unwrap();
    backend.controller.finished();
    assert!(backend.reached.is_empty());
    assert_eq!(backend.controller.sent[1].slot, Some(1));
    assert_eq!(backend.controller.sent[1].expected.as_deref(), Some(ID));
    assert_eq!(
        serde_json::from_slice::<Value>(&backend.controller.sent[1].body).unwrap(),
        json!({"path":"workspace/project","after":null,"limit":100})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        json!({"path":"workspace/project","entries":[{"name":"file.txt","path":"workspace/project/file.txt","kind":"file","bytes":17}],"next_cursor":null,"skipped":0})
    );
}

#[test]
fn untrusted_directory_replies_cannot_print_raw_parse_errors_or_wrong_directory_entries() {
    for (reply, expected) in [
        (
            r#"{"path":"workspace","entries":[{"name":"file","directory":"secret-canary","bytes":0}],"next":null,"skipped":0}"#,
            "invalid_directory_response",
        ),
        (
            r#"{"path":"imports","entries":[],"next":null,"skipped":0}"#,
            "invalid_directory_page",
        ),
    ] {
        let mut backend = Files::new(vec![status(&active()), response(Operation::Browse, reply)]);
        let mut output = vec![];
        let error = files::execute(
            &mut backend,
            command(&["list", "workspace", "--safe", "GB", "--json"]),
            &mut output,
            &mut vec![],
        )
        .unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert!(!format!("{error:?}").contains("canary"));
        assert!(output.is_empty());
        backend.controller.finished();
    }
}

#[test]
fn inventory_is_only_a_bounded_listing_and_keeps_old_source_opening_and_native_names() {
    let mut backend = Files::new(vec![status(&active()), status(&current())]);
    let mut inventory = page(Direction::Import);
    inventory.entries.push(TransferEntry {
        operation_id: OP.into(),
        source_opening: OLD.into(),
        name: "cafe\u{301}".into(),
    });
    inventory.next_cursor = Some("f".repeat(32));
    inventory.skipped = 1;
    backend.page = Some(inventory);
    let mut output = vec![];
    let mut diagnostics = vec![];
    files::execute(
        &mut backend,
        command(&[
            "transfers",
            "--safe",
            "GB",
            "--cursor",
            "11111111111111111111111111111111",
            "--limit",
            "1",
            "--json",
        ]),
        &mut output,
        &mut diagnostics,
    )
    .unwrap();
    backend.controller.finished();
    assert_eq!(backend.reached.len(), 1);
    assert_eq!(backend.reached[0]["query"]["limit"], 1);
    assert_eq!(backend.reached[0]["query"]["direction"], "import");
    assert_eq!(backend.reached[0]["opening"], NONCE);
    assert_eq!(backend.reached[0]["slot"], 1);
    let result: TransfersPage = serde_json::from_slice(&output).unwrap();
    assert_eq!(result.entries[0].name.as_bytes(), "cafe\u{301}".as_bytes());
    assert_eq!(result.entries[0].source_opening, OLD);
    assert_eq!(
        result.next_cursor.as_deref(),
        Some("ffffffffffffffffffffffffffffffff")
    );
    assert_eq!(result.skipped, 1);
    assert!(diagnostics.is_empty());
}

#[test]
fn text_inventory_explains_pagination_without_authorizing_recovery() {
    let mut backend = Files::new(vec![status(&active()), status(&current())]);
    let mut inventory = page(Direction::Import);
    inventory.next_cursor = Some(OP.into());
    inventory.skipped = 1;
    backend.page = Some(inventory);
    let mut output = vec![];
    let mut diagnostics = vec![];
    files::execute(
        &mut backend,
        command(&["transfers", "--safe", "GB"]),
        &mut output,
        &mut diagnostics,
    )
    .unwrap();
    backend.controller.finished();
    assert_eq!(backend.reached.len(), 1);
    assert!(output.is_empty());
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(
        diagnostics.contains("More recorded operations")
            && diagnostics.contains("Listing does not authorize recovery or discard")
    );
}

#[test]
fn local_destination_is_opaque_to_core_and_never_enters_controller_requests() {
    let mut backend = Files::new(vec![status(&active()), status(&current())]);
    backend.page = Some(page(Direction::Export));
    let destination = r"C:\Users\Owner\Export";
    let mut output = vec![];
    files::execute(
        &mut backend,
        command(&[
            "transfers",
            "--safe",
            "GB",
            "--destination",
            destination,
            "--json",
        ]),
        &mut output,
        &mut vec![],
    )
    .unwrap();
    backend.controller.finished();
    assert_eq!(backend.reached[0]["destination"], destination);
    assert_eq!(backend.reached[0]["query"]["direction"], "export");
    assert!(backend
        .controller
        .sent
        .iter()
        .all(|call| call.body.is_empty()));
    assert_eq!(backend.controller.sent[1].slot, Some(1));
    assert_eq!(backend.controller.sent[1].expected.as_deref(), Some(ID));
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["direction"],
        "export"
    );
}

#[test]
fn status_recovery_and_discard_print_only_validated_receiver_outcomes() {
    for (action, before, state) in [
        ("status", None, State::Unknown),
        ("recover", Some(ready()), State::Published),
        (
            "discard",
            Some(outcome(State::Incomplete)),
            State::Discarded,
        ),
    ] {
        let mut backend = Files::new(vec![status(&active()), status(&current())]);
        let checked = before.is_some();
        backend.outcomes.extend(before.map(Ok));
        backend.outcomes.push_back(Ok(outcome(state)));
        let mut output = vec![];
        files::execute(
            &mut backend,
            command(&[
                action,
                "--safe",
                "GB",
                "--operation",
                OP,
                "--opening",
                NONCE,
                "--json",
            ]),
            &mut output,
            &mut vec![],
        )
        .unwrap();
        backend.controller.finished();
        // Recover and discard first read the copy's state.
        assert_eq!(backend.reached.len(), 1 + checked as usize);
        assert_eq!(
            backend.reached[0]["action"],
            if checked { "status" } else { action }
        );
        assert_eq!(backend.reached.last().unwrap()["action"], action);
        assert_eq!(backend.reached.last().unwrap()["operation"], OP);
        let result: Status = serde_json::from_slice(&output).unwrap();
        assert_eq!(result.state, state);
    }
}

#[test]
fn busy_import_status_does_not_claim_that_nothing_was_copied() {
    for action in ["status", "recover", "discard"] {
        let mut backend = Files::new(vec![status(&active()), status(&current())]);
        backend.outcomes.push_back(Err("copy_in_progress"));
        let mut output = vec![];
        let error = files::execute(
            &mut backend,
            command(&[action, "--safe", "GB", "--operation", OP, "--json"]),
            &mut output,
            &mut vec![],
        )
        .unwrap_err()
        .to_string();
        backend.controller.finished();
        assert_eq!(backend.reached.len(), 1);
        assert_eq!(backend.reached[0]["action"], "status");
        assert!(output.is_empty());
        assert!(error.contains("not confirmed") && error.contains("oblivion files status"));
        assert!(!error.contains("Nothing was copied"));
    }
}

#[test]
fn fresh_opening_host_and_safe_fences_reject_before_adapter_recovery() {
    for changed in [
        "nonce",
        "host-closing",
        "safe-closing",
        "safe-id",
        "slot",
        "invalid-nonce",
    ] {
        let mut value = current();
        match changed {
            "nonce" => value["idle_lock"]["safes"][0]["opening"]["nonce"] = json!(OLD),
            "host-closing" => value["idle_lock"]["host"]["closing"] = json!(true),
            "safe-closing" => value["idle_lock"]["safes"][0]["closing"] = json!(true),
            "safe-id" => value["idle_lock"]["safes"][0]["opening"]["safe_id"] = json!(OLD),
            "slot" => value["idle_lock"]["safes"][0]["opening"]["slot"] = json!(0),
            _ => value["idle_lock"]["safes"][0]["opening"]["nonce"] = json!("secret-canary"),
        }
        let mut backend = Files::new(vec![status(&active()), status(&value)]);
        let mut output = vec![];
        let error = files::execute(
            &mut backend,
            command(&[
                "recover",
                "--safe",
                "GB",
                "--operation",
                OP,
                "--opening",
                NONCE,
            ]),
            &mut output,
            &mut vec![],
        )
        .unwrap_err();
        assert!(!format!("{error:?} {error}").contains("canary"));
        assert!(backend.reached.is_empty() && output.is_empty());
        backend.controller.finished();
    }
}

#[test]
fn interruptions_and_unconfirmed_or_wrong_receipts_never_become_success_output() {
    for case in [
        "interrupted",
        "missing-receipt",
        "wrong-safe",
        "wrong-opening",
    ] {
        let mut backend = Files::new(vec![status(&active()), status(&current())]);
        let mut result = outcome(State::Published);
        match case {
            "missing-receipt" => result.receipt = None,
            "wrong-safe" => result.safe_id = OLD.into(),
            "wrong-opening" => result.opening = OLD.into(),
            _ => {}
        }
        backend.outcomes.push_back(Ok(ready()));
        backend.outcomes.push_back(if case == "interrupted" {
            Err("transfer_disconnected")
        } else {
            Ok(result)
        });
        let mut output = vec![];
        assert!(files::execute(
            &mut backend,
            command(&["recover", "--safe", "GB", "--operation", OP]),
            &mut output,
            &mut vec![]
        )
        .is_err());
        assert!(output.is_empty());
        assert_eq!(backend.reached.len(), 2);
        backend.controller.finished();
    }
}

#[test]
fn a_finished_copy_is_a_sentence_for_a_person_and_a_receipt_for_a_script() {
    let mut receipt = oblivion_transfer::Receipt {
        id: OP.into(),
        manifest_sha256: "a".repeat(64),
        entries: 3,
        bytes: 10,
    };
    // The receipt only with --json, wherever the output goes.
    let script: serde_json::Value =
        serde_json::from_str(&files::completed(&receipt, true).unwrap()).unwrap();
    assert_eq!(script["entries"], 3);
    assert_eq!(
        files::completed(&receipt, false).unwrap(),
        "Copied 3 items, 10 bytes."
    );
    receipt.entries = 1;
    assert_eq!(
        files::completed(&receipt, false).unwrap(),
        "Copied 1 item, 10 bytes."
    );
}

#[test]
fn an_import_cut_by_a_lock_says_how_to_check_and_remove_its_unfinished_copy() {
    let safe = "c".repeat(32);
    let operation = "d".repeat(32);
    for code in [
        "session_changed",
        "general_not_open",
        "general_not_writable",
        "failed to fill whole buffer",
        "Connection reset by peer (os error 104)",
        // macOS words a stopped controller differently.
        "Connection reset by peer (os error 54)",
        "Connection refused (os error 61)",
        "Connection refused (os error 111)",
    ] {
        let text = oblivion_cli::files::import_cut_by_lock(code, &safe, &operation).unwrap();
        assert!(text.starts_with("Oblivion stopped, was locked, or the Safe was closed"));
        assert!(text.contains(&format!(
            "oblivion files discard --safe {safe} --operation {operation}"
        )));
        assert!(!text.contains(code));
    }
    assert!(
        oblivion_cli::files::import_cut_by_lock("controller_busy", &safe, &operation).is_none()
    );
}

#[test]
fn a_copy_status_says_what_happened_and_what_can_be_done() {
    let status = |state: &str, can_recover: bool, can_discard: bool| {
        serde_json::from_value::<oblivion_transfer::native_files::Status>(serde_json::json!({
            "operation_id": "1".repeat(32), "safe_id": "2".repeat(32), "opening": "3".repeat(32),
            "source_opening": "4".repeat(32), "state": state, "receipt": null,
            "can_recover": can_recover, "can_discard": can_discard,
        }))
        .unwrap()
    };
    let discard = format!(
        "oblivion files discard --safe {} --operation {}",
        "2".repeat(32),
        "1".repeat(32)
    );
    assert_eq!(
        oblivion_cli::files::describe(&status("incomplete", false, true), None),
        format!(
            "This copy stopped before it finished. Nothing was published. Remove it with {discard}."
        )
    );
    assert!(
        oblivion_cli::files::describe(&status("ready", true, true), None)
            .contains("oblivion files recover --safe")
    );
    assert_eq!(
        oblivion_cli::files::describe(&status("discarded", false, false), None),
        "This copy was removed. Nothing was published."
    );
    // An export's records are read from the folder it was exported to.
    assert!(
        oblivion_cli::files::describe(&status("ready", true, true), Some("/Users/me/My Exports"))
            .contains(&format!(
                "oblivion files recover --safe {} --operation {} --destination \"/Users/me/My Exports\"",
                "2".repeat(32),
                "1".repeat(32)
            ))
    );
    assert!(
        oblivion_cli::files::parse(&["status".into(), "--safe".into(), "GB".into()])
            .err()
            .unwrap()
            .to_string()
            .contains("oblivion files transfers --safe SAFE")
    );
}

#[test]
fn recover_and_discard_refuse_a_copy_whose_state_does_not_allow_them() {
    let mut checked = ready();
    checked.can_discard = false;
    for (action, state, expected) in [
        (
            "recover",
            outcome(State::Incomplete),
            "was never checked, so it cannot be published",
        ),
        ("recover", outcome(State::Unknown), "no record of this copy"),
        ("recover", outcome(State::Published), "already published"),
        (
            "discard",
            outcome(State::Published),
            "does not remove published files",
        ),
        (
            "discard",
            outcome(State::Discarded),
            "This copy was already removed.",
        ),
        (
            "discard",
            checked,
            "it can only be published. Publish it with oblivion files recover",
        ),
    ] {
        let mut backend = Files::new(vec![status(&active()), status(&current())]);
        backend.outcomes.push_back(Ok(state));
        let mut output = vec![];
        let error = files::execute(
            &mut backend,
            command(&[action, "--safe", "GB", "--operation", OP]),
            &mut output,
            &mut vec![],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains(expected), "{error}");
        assert!(error.ends_with("Nothing was changed."), "{error}");
        assert!(!error.contains("transfer_peer_failed"));
        // Only the state was read; nothing was asked of the Safe.
        assert_eq!(backend.reached.len(), 1);
        assert_eq!(backend.reached[0]["action"], "status");
        assert!(output.is_empty());
        backend.controller.finished();
    }
    let error = files::execute(
        &mut {
            let mut backend = Files::new(vec![status(&active()), status(&current())]);
            backend.outcomes.push_back(Ok(outcome(State::Incomplete)));
            backend
        },
        command(&["recover", "--safe", "GB", "--operation", OP]),
        &mut vec![],
        &mut vec![],
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(&format!(
        "remove this copy with oblivion files discard --safe {ID} --operation {OP}."
    )));
}

#[test]
fn a_copy_status_prints_a_sentence_and_its_json_only_with_json() {
    for json in [false, true] {
        let mut backend = Files::new(vec![status(&active()), status(&current())]);
        backend.outcomes.push_back(Ok(outcome(State::Published)));
        let mut values = vec!["status", "--safe", "GB", "--operation", OP];
        if json {
            values.push("--json");
        }
        let mut output = vec![];
        let mut diagnostics = vec![];
        files::execute(
            &mut backend,
            command(&values),
            &mut output,
            &mut diagnostics,
        )
        .unwrap();
        backend.controller.finished();
        let output = String::from_utf8(output).unwrap();
        if json {
            let result: Status = serde_json::from_str(&output).unwrap();
            assert_eq!(result.state, State::Published);
        } else {
            assert_eq!(
                output,
                "This copy finished and its files are in the Safe.\n"
            );
        }
        assert!(diagnostics.is_empty());
    }
}

#[test]
fn an_export_status_talks_about_its_folder_and_a_safe_without_a_record_names_destination() {
    let folder = "/Users/me/exports";
    assert_eq!(
        files::describe(&outcome(State::Published), Some(folder)),
        "This export finished and its files are in \"/Users/me/exports\"."
    );
    assert_eq!(
        files::describe(&outcome(State::Unknown), None),
        "This Safe has no record of this copy. For an export, add --destination with the folder you exported to."
    );
    let unknown = files::describe(&outcome(State::Unknown), Some(folder));
    assert!(
        unknown.starts_with("There is no record of this export in \"/Users/me/exports\"."),
        "{unknown}"
    );
    assert_eq!(
        files::describe(&outcome(State::Incomplete), Some(folder)),
        format!(
            "This export stopped before it finished. Nothing was exported. Remove what it left with oblivion files discard --safe {ID} --operation {OP} --destination \"/Users/me/exports\"."
        )
    );
    assert_eq!(
        files::describe(&outcome(State::Discarded), Some(folder)),
        "This export was removed. Nothing was exported."
    );
    for state in [
        State::Published,
        State::Ready,
        State::Incomplete,
        State::Discarded,
        State::Unknown,
    ] {
        let mut current = outcome(state);
        current.can_recover = state == State::Ready;
        assert!(
            !files::describe(&current, Some(folder)).contains("in the Safe"),
            "{state:?}"
        );
    }
}

#[test]
fn a_missing_folder_in_a_safe_is_named_instead_of_a_raw_code() {
    let mut backend = Files::new(vec![
        status(&active()),
        support::rejected(Operation::Browse, "directory_unavailable"),
    ]);
    let error = files::execute(
        &mut backend,
        command(&["list", "--safe", "GB", "workspace/nope"]),
        &mut vec![],
        &mut vec![],
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        error,
        "There is no folder \"workspace/nope\" in this Safe. Check the path, or list the folder above it. (directory_unavailable)"
    );
    backend.controller.finished();
}

#[test]
fn a_used_operation_id_is_refused_before_any_review() {
    let opening = Opening {
        slot: 1u8,
        safe_id: ID.into(),
        nonce: NONCE.into(),
    };
    let mut backend = Files::new(vec![]);
    backend.outcomes.push_back(Ok(outcome(State::Published)));
    assert_eq!(
        files::require_new_operation(&mut backend, &opening, OP)
            .unwrap_err()
            .to_string(),
        "This operation ID was already used. Choose another, or leave out --operation. Nothing was copied."
    );
    assert_eq!(backend.reached[0]["action"], "status");
    assert!(backend.reached[0]["destination"].is_null());
    backend.outcomes.push_back(Ok(outcome(State::Unknown)));
    files::require_new_operation(&mut backend, &opening, OP).unwrap();
}

#[test]
fn a_safe_open_while_storage_is_not_writable_is_ram_only() {
    let opening = Opening {
        slot: 1u8,
        safe_id: ID.into(),
        nonce: NONCE.into(),
    };
    let mut ram = current();
    ram["idle_lock"]["writable"] = json!(false);
    ram["idle_lock"]["storage"] = json!("defaults");
    let mut backend = Files::new(vec![status(&current()), status(&ram)]);
    assert!(!files::ram_only(&mut backend, &opening));
    assert!(files::ram_only(&mut backend, &opening));
    backend.controller.finished();
    // No answer is not RAM-only: the advice to grow stays.
    let mut backend = Files::new(vec![support::rejected(
        Operation::Status,
        "runtime_unavailable",
    )]);
    assert!(!files::ram_only(&mut backend, &opening));
    backend.controller.finished();
}

#[test]
fn a_busy_destination_has_its_own_text_and_other_errors_stay() {
    // W-504: status, recover, discard and transfers with --destination say
    // the folder is busy, not that nothing was exported.
    let busy = std::io::Error::new(std::io::ErrorKind::InvalidData, "destination_busy");
    assert_eq!(
        files::destination_error(busy).to_string(),
        files::DESTINATION_BUSY
    );
    let locked = std::io::Error::from(std::io::ErrorKind::WouldBlock);
    assert_eq!(
        files::destination_error(locked).to_string(),
        files::DESTINATION_BUSY
    );
    assert!(!files::DESTINATION_BUSY.contains("Nothing was exported"));
    let other = std::io::Error::new(std::io::ErrorKind::InvalidData, "unsafe_receive_root");
    assert_eq!(
        files::destination_error(other).to_string(),
        "unsafe_receive_root"
    );
}

#[cfg(unix)]
#[test]
fn status_and_listing_of_a_folder_another_export_holds_say_it_is_busy() {
    // W-504: what the macOS and Linux backend does with --destination while
    // another export holds the inbox lock.
    use oblivion_transfer::stream::operations;
    use std::os::unix::fs::DirBuilderExt;
    let folder = std::env::temp_dir().join(format!("oblivion-cli-busy-{}", std::process::id()));
    let inbox = folder.join(".oblivion-transfers");
    let mut private = std::fs::DirBuilder::new();
    private.mode(0o700);
    private.create(&folder).unwrap();
    private.create(&inbox).unwrap();
    let export = std::fs::File::open(&inbox).unwrap();
    export.lock().unwrap();
    let status = operations::manage(
        &inbox,
        &folder,
        OP,
        ID,
        NONCE,
        Direction::Export,
        Action::Status,
    )
    .err()
    .unwrap();
    assert_eq!(
        files::destination_error(status).to_string(),
        files::DESTINATION_BUSY
    );
    let query = TransfersQuery {
        safe_id: ID.into(),
        opening: NONCE.into(),
        direction: Direction::Export,
        after: None,
        limit: 8,
    };
    let listing = operations::inventory(&inbox, &folder, &query)
        .err()
        .unwrap();
    assert_eq!(
        files::destination_error(listing).to_string(),
        files::DESTINATION_BUSY
    );
    drop(export);
    std::fs::remove_dir(&inbox).unwrap();
    std::fs::remove_dir(&folder).unwrap();
}
