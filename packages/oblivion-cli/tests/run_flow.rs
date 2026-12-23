mod support;
use oblivion_cli::run;
use oblivion_wire::control::Operation;
use serde_json::json;
use std::time::Duration;
use support::{CREATED, ID, Runtime, active, options, rejected, response, state, status};

#[test]
fn first_new_launch_guides_setup_unlock_and_creation_and_keeps_native_arguments() {
    let mut missing = state("locked");
    missing["general_present"] = json!(false);
    let opened = state("persistent");
    let mut runtime = Runtime::new(vec![
        status(&missing),
        status(&missing),
        response(Operation::InitGeneral, ""),
        response(Operation::Unlock, ""),
        status(&opened),
        response(Operation::CreatePrepareAgent, format!("{CREATED}\n")),
        response(Operation::RenameSession, ""),
        response(Operation::StartAgent, ""),
    ]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&[
                "codex",
                "--resume",
                "native-id",
                "--safe",
                "opaque",
                "",
                "$(not a shell)",
                "città"
            ]),
            run::Context::default()
        )
        .unwrap(),
        7
    );
    runtime.finished();
    assert_eq!(
        runtime.events,
        [
            "capacity:8589934592",
            "new-password:Oblivion password",
            "storage-created",
            "new-password:New Safe password",
            &format!("created:{CREATED}:Safe cccccccc")
        ]
    );
    let renamed = runtime
        .sent
        .iter()
        .find(|sent| sent.operation == Operation::RenameSession)
        .unwrap();
    let rename: oblivion_wire::session_title::Rename =
        serde_json::from_slice(&renamed.body).unwrap();
    assert_eq!(rename.id, CREATED);
    assert_eq!(rename.title, "Safe cccccccc");
    assert_eq!(renamed.slot, Some(0));
    assert_eq!(renamed.expected.as_deref(), Some(CREATED));
    let prepared = runtime
        .sent
        .iter()
        .find(|sent| sent.operation == Operation::CreatePrepareAgent)
        .unwrap();
    assert_eq!(prepared.body.as_slice(), b"synthetic new password");
    assert_eq!(prepared.slot, Some(0));
    assert!(prepared.session.is_none());
    assert!(prepared.expected.is_none());
    let attached = runtime.attached.unwrap();
    assert_eq!(
        (attached.0, attached.1.as_str(), attached.2.as_str()),
        (0, CREATED, "codex")
    );
    assert_eq!(
        attached.3,
        [
            "--resume",
            "native-id",
            "--safe",
            "opaque",
            "",
            "$(not a shell)",
            "città"
        ]
    );
}

#[test]
fn read_only_unnamed_launch_creates_ram_safe_and_applies_temporary_network() {
    let readonly = state("read-only");
    let mut runtime = Runtime::new(vec![
        status(&readonly),
        status(&readonly),
        response(Operation::PrepareAgentEphemeral, format!("{CREATED}\n")),
        response(Operation::Egress, ""),
        response(Operation::SafeAccess, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--tor", "--policy", "strict", "claude"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    assert!(runtime.events.is_empty());
    for sent in runtime.sent.iter().filter(|sent| {
        matches!(
            sent.operation,
            Operation::Egress | Operation::SafeAccess | Operation::StartAgent
        )
    }) {
        assert_eq!(sent.slot, Some(0));
        assert_eq!(sent.expected.as_deref(), Some(CREATED));
    }
    let egress = &runtime
        .sent
        .iter()
        .find(|sent| sent.operation == Operation::Egress)
        .unwrap()
        .body;
    assert!(matches!(
        serde_json::from_slice::<oblivion_transport::egress::Command>(egress).unwrap(),
        oblivion_transport::egress::Command::Select { .. }
    ));
    let policy: oblivion_transport::policy::Command = serde_json::from_slice(
        &runtime
            .sent
            .iter()
            .find(|sent| sent.operation == Operation::SafeAccess)
            .unwrap()
            .body,
    )
    .unwrap();
    assert!(!policy.save);
    assert_eq!(policy.mode, oblivion_transport::policy::Access::Strict);
}

#[test]
fn new_launch_retries_an_occupied_slot_and_cleans_only_its_own_preparation() {
    let initial = state("persistent");
    let mut current = initial.clone();
    current["sessions"] = json!([ID]);
    current["open_sessions"] = json!([{"slot":0,"id":ID,"mode":"starting","recovery_required":false}]);
    let mut runtime = Runtime::new(vec![
        status(&initial),
        status(&initial),
        rejected(Operation::CreatePrepareAgent, "vm_already_running"),
        status(&current),
        response(Operation::CreatePrepareAgent, CREATED),
        response(Operation::RenameSession, ""),
        rejected(Operation::SafeAccess, "policy_failed"),
        response(Operation::CloseIdle, ""),
    ]);
    let error = run::execute(
        &mut runtime,
        options(&["--policy", "offline", "codex"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "policy_failed");
    runtime.finished();
    assert!(runtime.attached.is_none());
    assert_eq!(runtime.sent[2].slot, Some(0));
    assert_eq!(runtime.sent[4].slot, Some(1));
    assert!(runtime.sent[2].session.is_none());
    assert!(runtime.sent[4].session.is_none());
    assert_eq!(runtime.sent[2].body.as_slice(), runtime.sent[4].body.as_slice());
    assert_eq!(runtime.sent[7].slot, Some(1));
    assert_eq!(runtime.sent[7].expected.as_deref(), Some(CREATED));
}

#[test]
fn an_existing_safe_request_never_initializes_missing_encrypted_storage() {
    let mut missing = state("locked");
    missing["general_present"] = json!(false);
    let mut runtime = Runtime::new(vec![status(&missing), status(&missing)]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--safe", "GB", "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string(),
        "Encrypted storage is missing. Run oblivion init."
    );
    runtime.finished();
    assert!(runtime.events.is_empty() && runtime.attached.is_none());
}

#[test]
fn a_new_safe_name_that_is_taken_says_how_to_use_that_safe() {
    let mut runtime = Runtime::new(vec![status(&active()), status(&active())]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--name", "GB", "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string(),
        "A Safe named \"GB\" already exists. --name creates a new Safe; to use this one, run the same command with --safe \"GB\"."
    );
    runtime.finished();
    assert!(runtime.events.is_empty() && runtime.attached.is_none());
}

#[test]
fn run_prepares_a_closed_root_safe_and_keeps_its_identity_when_retrying_a_slot() {
    let mut closed = active();
    closed["open_sessions"] = json!([]);
    let mut occupied = closed.clone();
    occupied["sessions"] = json!([ID, CREATED]);
    occupied["open_sessions"] = json!([{"slot":0,"id":CREATED,"mode":"starting","recovery_required":false}]);
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        rejected(Operation::PrepareAgent, "vm_already_running"),
        status(&occupied),
        response(Operation::PrepareAgent, ""),
        response(Operation::SafeAccess, ""),
        response(Operation::StartAgent, ""),
    ]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--safe", "GB", "--policy", "offline", "codex", "resume", "--last"]),
            run::Context::default(),
        )
        .unwrap(),
        7
    );
    runtime.finished();
    assert_eq!(runtime.events, ["password:Safe password"]);
    assert_eq!(runtime.sent[2].slot, Some(0));
    assert_eq!(runtime.sent[4].slot, Some(1));
    assert_eq!(runtime.sent[2].session.as_deref(), Some(ID));
    assert_eq!(runtime.sent[4].session.as_deref(), Some(ID));
    assert_eq!(runtime.sent[2].body.as_slice(), runtime.sent[4].body.as_slice());
    assert_eq!(runtime.sent[5].expected.as_deref(), Some(ID));
    assert_eq!(runtime.sent[6].expected.as_deref(), Some(ID));
    let attached = runtime.attached.unwrap();
    assert_eq!((attached.0, attached.1.as_str(), attached.2.as_str()), (1, ID, "codex"));
    assert_eq!(attached.3, ["resume", "--last"]);
}

#[test]
fn run_keeps_documents_opening_for_child_safes() {
    for (mode, ephemeral, operation) in [
        ("persistent", false, Operation::OpenDocuments),
        ("ram-only", true, Operation::OpenChildDocuments),
    ] {
        let mut child = state(mode);
        child["sessions"] = json!([ID]);
        child["agent_safes"] = json!([{"id":ID,"ephemeral":ephemeral,"state":"awaiting-start"}]);
        let mut runtime = Runtime::new(vec![
            status(&child),
            status(&child),
            response(operation, ""),
            response(Operation::StartAgent, ""),
        ]);
        run::execute(
            &mut runtime,
            options(&["--safe", ID, "codex"]),
            run::Context::default(),
        )
        .unwrap();
        runtime.finished();
        assert_eq!(runtime.sent[2].session.as_deref(), Some(ID));
        assert_eq!(runtime.sent[2].expected.as_deref(), ephemeral.then_some(ID));
    }
}

#[test]
fn storage_mode_guards_and_active_network_override_refuse_before_mutation() {
    let mut starting = active();
    starting["open_sessions"][0]["mode"] = json!("starting");
    for (value, args, message) in [
        (
            state("persistent"),
            vec!["--ephemeral", "codex"],
            "Your encrypted archive is open. Run oblivion lock first: an ephemeral session starts only with the archive closed.",
        ),
        (
            state("read-only"),
            vec!["--name", "New", "codex"],
            "Named persistent Safes require persistent mode. Lock and unlock encrypted storage first.",
        ),
        (
            active(),
            vec!["--safe", "GB", "--tor", "codex"],
            "This Safe is already open, so its network cannot change here. Use oblivion network set --safe \"GB\" with --tor, -x or --proxy-profile.",
        ),
        (
            starting,
            vec!["--safe", "GB", "codex"],
            "Safe is still starting. Wait for it to finish, or close it and retry.",
        ),
    ] {
        let mut runtime = Runtime::new(vec![status(&value), status(&value)]);
        assert_eq!(
            run::execute(&mut runtime, options(&args), run::Context::default())
                .unwrap_err()
                .to_string(),
            message
        );
        runtime.finished();
        assert!(runtime.events.is_empty() && runtime.attached.is_none());
    }
}

#[test]
fn protected_start_uses_the_monotonic_retry_window_without_waiting_in_the_test() {
    let active = active();
    let mut runtime = Runtime::new(vec![
        status(&active),
        status(&active),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "gateway_not_ready"),
    ]);
    runtime.advance = Some(Duration::from_secs(240));
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--safe", "GB", "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string(),
        "gateway_not_ready"
    );
    runtime.finished();
    assert_eq!(runtime.events, ["waiting", "wait:500"]);
    assert!(runtime.attached.is_none());
    assert!(
        runtime
            .sent
            .iter()
            .filter(|sent| sent.operation == Operation::StartAgent)
            .all(|sent| sent.slot == Some(1) && sent.expected.as_deref() == Some(ID))
    );
    let mut runtime = Runtime::new(vec![
        status(&active),
        status(&active),
        rejected(Operation::StartAgent, "transport_failed"),
    ]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--safe", "GB", "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string(),
        "transport_failed"
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
    // A proxy that refused its login will not let the Safe connect however
    // long Oblivion waits, so the start stops at once with the reason.
    let mut runtime = Runtime::new(vec![
        status(&active),
        status(&active),
        rejected(Operation::StartAgent, "proxy_login_refused"),
    ]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--safe", "GB", "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string(),
        "proxy_login_refused"
    );
    runtime.finished();
    assert!(runtime.events.is_empty() && runtime.attached.is_none());
}

#[test]
fn stopping_a_long_wait_closes_the_safe_this_command_opened() {
    let mut locked = active();
    locked["open_sessions"] = json!([]);
    let mut runtime = Runtime::new(vec![
        status(&locked),
        status(&locked),
        response(Operation::PrepareAgent, ""),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        response(Operation::CloseIdle, ""),
    ]);
    runtime.advance = Some(Duration::from_secs(20));
    runtime.stop_at = Some(Duration::from_secs(60));
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "GB", "codex"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "stopped");
    runtime.finished();
    assert_eq!(
        runtime.events,
        ["password:Safe password", "waiting", "wait:500", "wait:500", "still-waiting", "wait:500"]
    );
    assert_eq!(runtime.sent.last().unwrap().expected.as_deref(), Some(ID));
}

#[test]
fn stopping_a_workspace_that_waits_for_its_route_closes_the_safe_it_opened() {
    let mut closed = active();
    closed["open_sessions"] = json!([]);
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::OpenDocuments, ""),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        response(Operation::CloseIdle, ""),
    ]);
    runtime.advance = Some(Duration::from_secs(20));
    runtime.stop_at = Some(Duration::from_secs(60));
    let options = oblivion_cli::shell::Options {
        safe: "GB".into(),
        policy: None,
    };
    let error = oblivion_cli::shell::execute(&mut runtime, options, true).unwrap_err();
    assert_eq!(error.to_string(), "stopped");
    runtime.finished();
    assert_eq!(
        runtime.events,
        [
            "password:Safe password",
            "waiting",
            "wait:500",
            "wait:500",
            "still-waiting",
            "wait:500"
        ]
    );
    assert_eq!(runtime.sent.last().unwrap().expected.as_deref(), Some(ID));

    // A proxy that takes the connection and never answers ends the wait with
    // its reason, and the Safe this command opened is closed.
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::OpenDocuments, ""),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "proxy_not_answering"),
        response(Operation::CloseIdle, ""),
    ]);
    let options = oblivion_cli::shell::Options {
        safe: "GB".into(),
        policy: None,
    };
    let error = oblivion_cli::shell::execute(&mut runtime, options, true).unwrap_err();
    assert_eq!(error.to_string(), "proxy_not_answering");
    runtime.finished();

    // Ctrl+C on a Workspace for a Safe that was already open does not claim
    // to close it: that Safe belongs to whoever opened it.
    let mut runtime = Runtime::new(vec![
        status(&active()),
        status(&active()),
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "proxy_not_answering"),
        response(Operation::CloseIdle, ""),
    ]);
    runtime.stop_at = Some(Duration::ZERO);
    let options = oblivion_cli::shell::Options {
        safe: "GB".into(),
        policy: None,
    };
    let error = oblivion_cli::shell::execute(&mut runtime, options, true).unwrap_err();
    assert_eq!(error.to_string(), "proxy_not_answering");
    assert!(!runtime.interruptible);
    runtime.finished();
}

#[test]
fn protected_start_retries_short_contention_on_the_same_safe() {
    let mut runtime = Runtime::new(vec![
        rejected(Operation::StartAgent, "gateway_not_ready"),
        rejected(Operation::StartAgent, "controller_busy"),
        response(Operation::StartAgent, ""),
    ]);
    run::start_agent(&mut runtime, 1, ID).unwrap();
    runtime.finished();
    assert_eq!(runtime.events, ["waiting", "wait:500", "wait:500"]);
    assert!(runtime.sent.iter().all(|sent| sent.slot == Some(1) && sent.expected.as_deref() == Some(ID)));

    let mut runtime = Runtime::new(vec![
        rejected(Operation::StartAgent, "controller_busy"),
        rejected(Operation::StartAgent, "controller_busy"),
    ]);
    runtime.advance = Some(Duration::from_secs(3));
    assert_eq!(run::start_agent(&mut runtime, 1, ID).unwrap_err().to_string(), "controller_busy");
    runtime.finished();
    assert_eq!(runtime.events, ["wait:500"]);
}

#[test]
fn occupied_slots_and_failed_ram_children_never_create_an_unrelated_safe() {
    let mut full = state("ram-only");
    full["open_sessions"] =
        json!([{"slot":0,"id":null,"mode":"starting","recovery_required":false},{"slot":1,"id":null,"mode":"recovery","recovery_required":false}]);
    let mut runtime = Runtime::new(vec![status(&full), status(&full)]);
    assert_eq!(
        run::execute(&mut runtime, options(&["codex"]), run::Context::default())
            .unwrap_err()
            .to_string(),
        "No Safe slots available"
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
    let mut failed = state("ram-only");
    failed["agent_safes"] = json!([{"id":ID,"ephemeral":true,"state":"failed"}]);
    let mut runtime = Runtime::new(vec![status(&failed), status(&failed)]);
    assert!(
        run::execute(
            &mut runtime,
            options(&["--safe", ID, "codex"]),
            run::Context::default()
        )
        .unwrap_err()
        .to_string()
        .contains("not created successfully")
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
}

#[test]
fn a_proxy_for_a_safe_saved_offline_is_refused_before_anything_changes() {
    let mut closed = active();
    closed["open_sessions"] = json!([]);
    let offline = json!({"safe_access": {"current": "offline"}}).to_string();
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::PrepareAgent, ""),
        response(Operation::Status, offline),
        response(Operation::CloseIdle, ""),
    ]);
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "GB", "-x", "socks5h://192.0.2.1:1080", "claude"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "GB is set to offline: it opens without network and would not use this proxy or Tor. Nothing was changed. To go online, run the same command with --policy open-internet or --policy strict."
    );
    runtime.finished();
    assert!(
        runtime
            .sent
            .iter()
            .all(|sent| sent.operation != Operation::Egress)
    );

    let online = json!({"safe_access": {"current": "open"}}).to_string();
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::PrepareAgent, ""),
        response(Operation::Status, online),
        response(Operation::Egress, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--safe", "GB", "-x", "socks5h://192.0.2.1:1080", "claude"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
}

#[test]
fn a_saved_safe_named_in_read_only_mode_says_it_needs_a_normal_unlock() {
    let readonly = state("read-only");
    let mut runtime = Runtime::new(vec![status(&readonly), status(&readonly)]);
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "research", "claude"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("Safe not found. Saved Safes cannot be used in RAM-only or read-only mode")
    );
}

#[test]
fn the_policy_an_open_safe_already_has_starts_the_agent_and_another_is_refused() {
    let offline = json!({"safe_access": {"current": "offline"}}).to_string();
    let mut runtime = Runtime::new(vec![
        status(&active()),
        status(&active()),
        response(Operation::Status, offline.clone()),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--safe", "GB", "--policy", "offline", "codex"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    assert!(runtime.attached.is_some());
    assert!(
        runtime
            .sent
            .iter()
            .all(|sent| sent.operation != Operation::SafeAccess)
    );

    let mut runtime = Runtime::new(vec![
        status(&active()),
        status(&active()),
        response(Operation::Status, offline),
    ]);
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "GB", "--policy", "open-internet", "codex"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "This Safe is already open with another network policy, so the policy cannot change here. Nothing was changed. Use oblivion network set --safe \"GB\" --policy open-internet."
    );
    runtime.finished();
    assert!(runtime.attached.is_none());
}

#[test]
fn a_missing_proxy_profile_is_said_before_the_safe_password() {
    let mut closed = active();
    closed["open_sessions"] = json!([]);
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::ProxyProfiles, json!({"entries": []}).to_string()),
    ]);
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "GB", "--proxy-profile", "nope", "codex"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "There is no saved proxy named \"nope\". Nothing was changed. oblivion proxy list shows the saved ones. (proxy_profile_not_found)"
    );
    runtime.finished();
    assert!(runtime.events.is_empty());
}

#[test]
fn a_route_chosen_on_launch_says_that_the_safe_keeps_it() {
    let mut closed = active();
    closed["open_sessions"] = json!([]);
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(Operation::PrepareAgent, ""),
        response(Operation::Egress, ""),
        response(Operation::SafeAccess, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&[
            "--safe",
            "GB",
            "-x",
            "socks5h://192.0.2.1:1080",
            "--policy",
            "open-internet",
            "claude",
        ]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    assert_eq!(
        runtime.events,
        [
            "password:Safe password",
            "saved:\"GB\":the proxy 192.0.2.1:1080"
        ]
    );
    let mut line = Vec::new();
    run::Notice::TransportSaved {
        safe: "\"GB\"",
        route: "the proxy 192.0.2.1:1080",
    }
    .write(&mut line)
    .unwrap();
    assert_eq!(
        String::from_utf8(line).unwrap(),
        "Safe \"GB\" now uses the proxy 192.0.2.1:1080, also the next times it opens. Change it with oblivion network set --safe \"GB\".\n"
    );

    // A saved proxy is named by its profile; a temporary choice says nothing.
    let mut runtime = Runtime::new(vec![
        status(&closed),
        status(&closed),
        response(
            Operation::ProxyProfiles,
            json!({"entries": [{"name": "office", "transport": {"mode": "socks5", "endpoint": "192.0.2.1:1080", "authenticated": false}, "temporary": false}]}).to_string(),
        ),
        response(Operation::PrepareAgent, ""),
        response(Operation::ProxyProfiles, ""),
        response(Operation::SafeAccess, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&[
            "--safe",
            "GB",
            "--proxy-profile",
            "office",
            "--policy",
            "open-internet",
            "claude",
        ]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    assert_eq!(
        runtime.events.last().unwrap(),
        "saved:\"GB\":the saved proxy \"office\""
    );
    let readonly = state("read-only");
    let mut runtime = Runtime::new(vec![
        status(&readonly),
        status(&readonly),
        response(Operation::PrepareAgentEphemeral, format!("{CREATED}\n")),
        response(Operation::Egress, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--tor", "claude"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    assert!(runtime.events.is_empty());
}

#[test]
fn an_agent_started_offline_is_not_sent_to_network_set() {
    let without_device = json!({
        "safe_access": {"current": "offline"},
        "network_status": {"label": "OFFLINE · NO NETWORK DEVICE"},
    })
    .to_string();
    let mut ram = active();
    ram["app_mode"] = json!("ram-only");
    for (value, args, expected) in [
        (
            &ram,
            vec!["--safe", "GB", "--policy", "open-internet", "codex"],
            "ram_safe_opened_offline",
        ),
        (
            &ram,
            vec!["--safe", "GB", "--tor", "codex"],
            "ram_safe_opened_offline",
        ),
        (
            &active(),
            vec!["--safe", "GB", "--policy", "strict", "codex"],
            "close_offline_safe_before_enabling_network",
        ),
    ] {
        let mut runtime = Runtime::new(vec![
            status(value),
            status(value),
            response(Operation::Status, without_device.clone()),
        ]);
        let error =
            run::execute(&mut runtime, options(&args), run::Context::default()).unwrap_err();
        assert_eq!(error.to_string(), expected);
        runtime.finished();
    }
    // Its own policy starts the agent as before.
    let mut runtime = Runtime::new(vec![
        status(&ram),
        status(&ram),
        response(Operation::Status, without_device.clone()),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--safe", "GB", "--policy", "offline", "codex"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    // Documents show the same label, but their agent starts with a network
    // device: the usual answer stands.
    let mut documents = active();
    documents["open_sessions"][0]["mode"] = json!("documents");
    let mut runtime = Runtime::new(vec![
        status(&documents),
        status(&documents),
        response(Operation::Status, without_device),
    ]);
    let error = run::execute(
        &mut runtime,
        options(&["--safe", "GB", "--policy", "open-internet", "codex"]),
        run::Context::default(),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("This Safe is already open with another network policy")
    );
    runtime.finished();
}

#[test]
fn a_new_safe_without_room_is_refused_before_its_password() {
    // W-304: the password was asked twice, then only "no room" was said.
    let mut full = state("persistent");
    full["available_bytes"] = json!(1412_u64 * 1024 * 1024);
    full["session_bytes"] = json!(2048_u64 * 1024 * 1024);
    let mut runtime = Runtime::new(vec![status(&full), status(&full)]);
    let error = run::execute(
        &mut runtime,
        options(&["--name", "qa", "--policy", "offline", "codex"]),
        run::Context::default(),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        error,
        "A new Safe needs 2112 MiB free in the encrypted archive and 1412 MiB are free. Nothing was created. Delete a Safe you no longer need, then try again. (insufficient_space)"
    );
    assert!(!runtime.events.iter().any(|event| event.starts_with("new-password")));
    assert!(runtime.sent.iter().all(|sent| sent.operation != Operation::CreatePrepareAgent));
}

#[test]
fn a_new_safe_gets_its_own_resources_before_its_vm_starts_and_too_many_create_nothing() {
    let mut opened = state("persistent");
    opened["safe_resources"] = json!({
        "default": {"memory_mib": 2048, "cpus": 2},
        "maximum": {"memory_mib": 13824, "cpus": 16}
    });
    let mut runtime = Runtime::new(vec![
        status(&opened),
        status(&opened),
        response(Operation::CreatePrepareAgent, format!("{CREATED}\n")),
        response(Operation::RenameSession, ""),
        response(Operation::SafeResources, ""),
        response(Operation::StartAgent, ""),
    ]);
    run::execute(
        &mut runtime,
        options(&["--name", "Research", "--memory", "6144", "codex"]),
        run::Context::default(),
    )
    .unwrap();
    runtime.finished();
    let sized = runtime
        .sent
        .iter()
        .find(|sent| sent.operation == Operation::SafeResources)
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sized.body).unwrap(),
        json!({"id": CREATED, "resources": {"memory_mib": 6144, "cpus": 2}})
    );
    assert_eq!((sized.slot, sized.expected.as_deref()), (Some(0), Some(CREATED)));
    let mut runtime = Runtime::new(vec![status(&opened), status(&opened)]);
    assert_eq!(
        run::execute(
            &mut runtime,
            options(&["--name", "Research", "--memory", "16384", "codex"]),
            run::Context::default(),
        )
        .unwrap_err()
        .to_string(),
        "This computer can give one Safe up to 13824 MiB of RAM and 16 CPUs. Nothing was created. (safe_resources_too_large)"
    );
    runtime.finished();
    assert!(runtime.events.is_empty(), "no password is asked: {:?}", runtime.events);
    let parse = |values: &[&str]| run::parse(&values.iter().map(|value| (*value).into()).collect::<Vec<String>>()).err();
    assert!(parse(&["--memory", "4096", "codex"]).is_some());
    assert!(parse(&["--safe", "GB", "--cpus", "4", "codex"]).is_some());
    assert!(parse(&["--name", "Research", "--cpus", "17", "codex"]).is_some());
    assert!(parse(&["--name", "Research", "--memory", "512", "codex"]).is_some());
}
