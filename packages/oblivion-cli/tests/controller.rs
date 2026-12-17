use oblivion_cli::controller::{self, AgentSafeState, Call, Command, Controller, State};
use serde_json::json;

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

fn state() -> serde_json::Value {
    json!({
        "app_open":true,"app_mode":"persistent","general_present":true,
        "general_incomplete":false,"backing_recovery_required":false,"general_bytes":8589934592_u64,"recovery_required":false,
        "sessions":["a".repeat(32)],"session_titles":{"a".repeat(32):"GB"},
        "open_sessions":[{"slot":2,"id":"a".repeat(32),"mode":"documents","recovery_required":false}],
        "agent_safes":[{"id":"b".repeat(32),"ephemeral":true,"state":"awaiting-start"},
            {"id":"c".repeat(32),"ephemeral":false,"state":"awaiting-start"}],
        "additional_controller_state":{"retained_by_raw_status":true}
    })
}

#[test]
fn recovery_observations_cannot_be_omitted_from_controller_state() {
    let mut missing = state();
    missing.as_object_mut().unwrap().remove("backing_recovery_required");
    assert!(serde_json::from_value::<State<u8>>(missing).is_err());
    let mut missing = state();
    missing["open_sessions"][0].as_object_mut().unwrap().remove("recovery_required");
    assert!(serde_json::from_value::<State<u8>>(missing).is_err());
}

#[test]
fn shared_command_parser_owns_exact_status_safes_and_close_syntax() {
    assert_eq!(
        Command::parse(&args(&["status"])).unwrap(),
        Some(Command::Status)
    );
    assert_eq!(
        Command::parse(&args(&["status", "--json"])).unwrap(),
        Some(Command::StatusJson)
    );
    assert_eq!(
        Command::parse(&args(&["safes"])).unwrap(),
        Some(Command::Safes)
    );
    assert_eq!(
        Command::parse(&args(&["close", "GB"])).unwrap(),
        Some(Command::Close { name: "GB".into() })
    );
    for values in [
        vec!["status", "extra"],
        vec!["status", "--json", "extra"],
        vec!["safes", "extra"],
        vec!["close"],
        vec!["close", "GB", "extra"],
    ] {
        assert!(Command::parse(&args(&values)).is_err());
    }
    assert_eq!(
        Command::parse(&args(&["close"])).unwrap_err().to_string(),
        "Use oblivion close NAME, with one Safe's name from oblivion safes"
    );
    for values in [
        vec![],
        vec!["run", "codex", "--resume", "native-id"],
        vec!["files", "transfers"],
    ] {
        assert!(Command::parse(&args(&values)).unwrap().is_none());
    }
}

#[test]
fn one_safe_read_model_deduplicates_existing_and_open_safes_and_includes_ram_children() {
    let state = serde_json::from_value::<State<u8>>(state()).unwrap();
    assert_eq!(
        state.safe_ids().into_iter().cloned().collect::<Vec<_>>(),
        ["a".repeat(32), "b".repeat(32)]
    );
    assert_eq!(state.find_safe("GB").unwrap(), Some("a".repeat(32)));
    assert_eq!(
        state.find_safe(&"b".repeat(32)).unwrap(),
        Some("b".repeat(32))
    );
    assert!(state.find_safe(&"c".repeat(32)).unwrap().is_none());
    assert!(state.find_safe("missing").unwrap().is_none());
    assert!(state.find_safe("a").unwrap().is_none());
    assert_eq!(state.general_bytes, 8589934592_u64);
}

#[test]
fn a_safe_is_found_by_the_start_of_its_id_as_oblivion_prints_it() {
    let mut value = state();
    value["sessions"] = json!([
        "a".repeat(32),
        format!("{}{}", "d".repeat(8), "1".repeat(24)),
        format!("{}{}", "d".repeat(8), "2".repeat(24))
    ]);
    let state = serde_json::from_value::<State<u8>>(value).unwrap();
    assert_eq!(state.safe("aaaaaaaa").unwrap(), "a".repeat(32));
    assert_eq!(state.safe("AAAAAAAAAA").unwrap(), "a".repeat(32));
    assert_eq!(state.safe("bbbbbbbb").unwrap(), "b".repeat(32));
    assert_eq!(state.safe("GB").unwrap(), "a".repeat(32));
    assert_eq!(
        state.safe("aaaaaaa").unwrap_err().to_string(),
        "Safe not found"
    );
    assert_eq!(
        state.safe("aaaaaaaz").unwrap_err().to_string(),
        "Safe not found"
    );
    assert_eq!(
        state.safe("dddddddd").unwrap_err().to_string(),
        "Several Safes have an ID that starts like this. Use more of the ID."
    );
    assert_eq!(
        state.safe("dddddddd2").unwrap(),
        format!("{}{}", "d".repeat(8), "2".repeat(24))
    );
}

#[test]
fn a_locked_archive_does_not_claim_that_a_safe_is_missing() {
    let mut state = serde_json::from_value::<State<u8>>(state()).unwrap();
    assert_eq!(state.safe("GB").unwrap(), "a".repeat(32));
    assert_eq!(state.safe("missing").unwrap_err().to_string(), "Safe not found");
    state.app_open = false;
    assert_eq!(
        state.safe("GB").unwrap_err().to_string(),
        "Oblivion is locked. Run oblivion unlock."
    );
    // A new installation has nothing to unlock yet.
    state.general_present = false;
    assert_eq!(
        state.safe("GB").unwrap_err().to_string(),
        "No encrypted archive yet. Run oblivion to create it."
    );
}

#[test]
fn duplicate_titles_are_ambiguous_and_failed_child_state_remains_explicit() {
    let mut state = serde_json::from_value::<State<u8>>(state()).unwrap();
    state.session_titles.insert("b".repeat(32), "GB".into());
    assert_eq!(
        state.find_safe("GB").unwrap_err().to_string(),
        "Ambiguous Safe name. Use its full identifier."
    );
    assert_eq!(
        state.find_safe(&"a".repeat(32)).unwrap(),
        Some("a".repeat(32))
    );
    state.agent_safes[0].state = AgentSafeState::Failed;
    assert_eq!(state.agent_safes[0].state, AgentSafeState::Failed);
}

struct Fixed(serde_json::Value);
impl Controller for Fixed {
    type Slot = u8;
    fn request(&mut self, _: Call<'_, u8>) -> Result<String, Box<dyn std::error::Error>> {
        Ok(self.0.to_string())
    }
}

#[test]
fn status_tells_a_person_what_is_open_and_what_to_do_next() {
    let said = |value: serde_json::Value| {
        let mut output = Vec::new();
        controller::execute(
            &mut Fixed(value),
            Command::Status,
            &mut output,
            &mut Vec::new(),
        )
        .unwrap();
        String::from_utf8(output).unwrap()
    };
    assert_eq!(said(state()), "Oblivion is open.\nOpen Safes: GB\n");
    // W-301: an interrupted grow is said, by the Safe's name.
    let mut value = state();
    let id = value["sessions"][0].clone();
    value["pending_growth"] = json!([id]);
    assert_eq!(
        said(value),
        "Oblivion is open.\nOpen Safes: GB\nMaking Safe \"GB\" larger did not finish. Its unfinished copy takes space in the archive until you lock Oblivion and unlock it again.\n"
    );
    let mut value = state();
    value["open_sessions"] = json!([]);
    value["app_mode"] = json!("ram-only");
    assert_eq!(
        said(value.clone()),
        "Oblivion is open in memory only. Nothing is saved.\nNo Safe is open.\n"
    );
    value["app_open"] = json!(false);
    value["app_mode"] = json!("locked");
    assert_eq!(said(value.clone()), "Oblivion is locked. Run oblivion unlock.\n");
    value["general_present"] = json!(false);
    assert_eq!(
        said(value),
        "No encrypted archive yet. Run oblivion to create it.\n"
    );
}

#[test]
fn status_reports_a_stopped_runtime_instead_of_starting_it() {
    let said = |command: Command| {
        let mut output = Vec::new();
        assert_eq!(controller::stopped(&command, &mut output).unwrap(), 0);
        String::from_utf8(output).unwrap()
    };
    assert_eq!(
        said(Command::Status),
        "Oblivion is not running. Run oblivion to start it.\n"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&said(Command::StatusJson)).unwrap(),
        json!({"runtime":"stopped"})
    );
}

#[test]
fn a_stopped_runtime_says_a_repair_is_needed_as_oblivion_safes_does() {
    // M-104: after a crash a running controller reports the storage under
    // the archive as needing a repair, and oblivion safes says so.
    let mut value = state();
    value["app_open"] = json!(false);
    value["app_mode"] = json!("locked");
    value["general_present"] = json!(false);
    value["backing_recovery_required"] = json!(true);
    let safes = controller::execute(
        &mut Fixed(value),
        Command::Safes,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        safes,
        "The encrypted archive needs a repair. Run oblivion repair-backing."
    );
    // The launcher answers commands that only read with the same text while
    // the runtime is stopped, and status names the repair too.
    assert_eq!(controller::REPAIR_BACKING, safes);
    let said = |command: Command| {
        let mut output = Vec::new();
        assert_eq!(
            controller::stopped_needing(&command, Some(controller::Need::Repair), &mut output)
                .unwrap(),
            0
        );
        String::from_utf8(output).unwrap()
    };
    assert_eq!(
        said(Command::Status),
        format!("Oblivion is not running. {safes}\n")
    );
    assert_eq!(controller::Need::Repair.text(), safes);
    // L-502: the manager reads this JSON strictly, and names the repair.
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&said(Command::StatusJson)).unwrap(),
        json!({"runtime":"stopped","needs":"repair"})
    );
}

#[test]
fn a_runtime_that_stopped_unexpectedly_names_runtime_recover_first() {
    // L-501: after kill -9 no start succeeds before oblivion runtime recover,
    // so neither oblivion repair-backing nor oblivion unlock does. Status and
    // every command name that step first.
    let said = |command: Command, need| {
        let mut output = Vec::new();
        assert_eq!(
            controller::stopped_needing(&command, Some(need), &mut output).unwrap(),
            0
        );
        String::from_utf8(output).unwrap()
    };
    for (need, text, name) in [
        (
            controller::Need::Recover,
            "Oblivion stopped unexpectedly. Run oblivion runtime recover.",
            "recover",
        ),
        (
            controller::Need::RecoverThenRepair,
            "Oblivion stopped unexpectedly. Run oblivion runtime recover, then oblivion repair-backing.",
            "recover-then-repair",
        ),
    ] {
        assert_eq!(need.text(), text);
        assert_eq!(said(Command::Status, need), format!("{text}\n"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&said(Command::StatusJson, need)).unwrap(),
            json!({"runtime":"stopped","needs":name})
        );
    }
    assert_eq!(
        controller::RECOVER_RUNTIME,
        controller::Need::Recover.text()
    );
    assert_eq!(
        controller::RECOVER_THEN_REPAIR,
        controller::Need::RecoverThenRepair.text()
    );
}

#[test]
fn a_runtime_to_recover_names_the_repair_unless_its_storage_reads_clean() {
    // W-501: on Windows the broker reads the storage of a VM ended from
    // outside Oblivion; storage it could not read may need the repair too.
    use oblivion_wire::runtime_storage::Stopped;
    for (storage, need) in [
        (Some(Stopped::Locked), controller::Need::Recover),
        (Some(Stopped::NoArchive), controller::Need::Recover),
        (
            Some(Stopped::NeedsRepair),
            controller::Need::RecoverThenRepair,
        ),
        (None, controller::Need::RecoverThenRepair),
    ] {
        assert_eq!(
            controller::Need::recover_first(storage),
            need,
            "{storage:?}"
        );
    }
}

#[test]
fn ram_only_and_read_only_modes_say_that_saved_safes_need_a_normal_unlock() {
    for mode in ["read-only", "ram-only"] {
        let mut value = state();
        value["app_mode"] = json!(mode);
        value["sessions"] = json!([]);
        value["session_titles"] = json!({});
        value["open_sessions"] = json!([]);
        value["agent_safes"] = json!([]);
        let state = serde_json::from_value::<State<u8>>(value).unwrap();
        assert_eq!(
            state.safe("research").unwrap_err().to_string(),
            "Safe not found. Saved Safes cannot be used in RAM-only or read-only mode: lock Oblivion, then unlock it normally. Here you can start a temporary Safe with oblivion run --ephemeral AGENT."
        );
    }
    let state = serde_json::from_value::<State<u8>>(state()).unwrap();
    assert_eq!(
        state.safe("research").unwrap_err().to_string(),
        "Safe not found"
    );
}

#[test]
fn closing_a_safe_says_so_on_the_diagnostic_stream_only() {
    // Answers status first, then the close itself.
    struct Closing(Vec<oblivion_wire::control::Operation>);
    impl Controller for Closing {
        type Slot = u8;
        fn request(&mut self, call: Call<'_, u8>) -> Result<String, Box<dyn std::error::Error>> {
            self.0.push(call.operation);
            Ok(match call.operation {
                oblivion_wire::control::Operation::Status => state().to_string(),
                _ => String::new(),
            })
        }
    }
    let mut controller = Closing(vec![]);
    let mut output = Vec::new();
    let mut diagnostics = Vec::new();
    let code = controller::execute(
        &mut controller,
        Command::Close { name: "GB".into() },
        &mut output,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        controller.0,
        [
            oblivion_wire::control::Operation::Status,
            oblivion_wire::control::Operation::Close
        ]
    );
    assert!(output.is_empty());
    assert_eq!(
        String::from_utf8(diagnostics).unwrap(),
        "Safe \"GB\" closed.\n"
    );
}
