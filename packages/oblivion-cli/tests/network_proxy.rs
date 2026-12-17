use oblivion_cli::{
    controller::{Call, Controller, Result},
    network, proxy_profiles, run,
};
use oblivion_wire::{control::Operation, control_client};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::Duration;
use zeroize::Zeroizing;

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Sent {
    operation: Operation,
    slot: Option<u8>,
    expected: Option<String>,
    body: Zeroizing<Vec<u8>>,
}
struct Runtime {
    responses: VecDeque<Result<String>>,
    sent: Vec<Sent>,
    waits: Vec<Duration>,
    passwords: VecDeque<Vec<u8>>,
    prompts: Vec<&'static str>,
}
impl Runtime {
    fn new(responses: Vec<String>) -> Self {
        Self {
            responses: responses.into_iter().map(Ok).collect(),
            sent: vec![],
            waits: vec![],
            passwords: VecDeque::new(),
            prompts: vec![],
        }
    }
}
impl Controller for Runtime {
    type Slot = u8;
    fn request(&mut self, call: Call<'_, u8>) -> Result<String> {
        assert!(call.session.is_none());
        self.sent.push(Sent {
            operation: call.operation,
            slot: call.slot,
            expected: call.expected_session.map(str::to_owned),
            body: Zeroizing::new(call.secret.to_vec()),
        });
        self.responses.pop_front().expect("unexpected RPC")
    }
}
impl run::Runtime for Runtime {
    type Mark = ();
    fn slots(&self) -> Vec<u8> {
        panic!("network cannot allocate Safe slots")
    }
    fn password(&mut self, label: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        self.prompts.push(label);
        let entered = self
            .passwords
            .pop_front()
            .expect("unexpected password prompt");
        // As the Unix and Windows prompts answer an empty entry.
        if entered.is_empty() {
            return Err("Password is empty".into());
        }
        Ok(Zeroizing::new(entered))
    }
    fn piped_password(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.prompts.push("standard input");
        Ok(Zeroizing::new(
            self.passwords
                .pop_front()
                .expect("unexpected piped password"),
        ))
    }
    fn new_password(&mut self, _: &'static str) -> Result<Zeroizing<Vec<u8>>> {
        panic!("cannot create storage")
    }
    fn confirm(&mut self, _: &'static str) -> Result<bool> {
        panic!("cannot reset storage")
    }
    fn now(&self) {}
    fn elapsed(&self, _: &()) -> Duration {
        panic!("cannot start a gateway")
    }
    fn wait(&mut self, duration: Duration) -> Result<()> {
        self.waits.push(duration);
        Ok(())
    }
    fn notice(&mut self, _: run::Notice<'_>) -> Result<()> {
        panic!("diagnostics use supplied writer")
    }
    fn attach(&mut self, _: u8, _: &str, _: &str, _: &str, _: &[String]) -> Result<i32> {
        panic!("cannot attach")
    }
    fn attach_workspace(&mut self, _: u8, _: &str, _: &str) -> Result<i32> {
        panic!("cannot attach")
    }
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}
fn state(mode: &str, open: bool) -> String {
    json!({"app_open":mode!="locked","app_mode":mode,"general_present":true,
        "general_incomplete":false,"backing_recovery_required":false,"general_bytes":8589934592u64,"recovery_required":false,
        "sessions":[ID],"session_titles":{ID:"GB"},
        "open_sessions":if open { json!([{"slot":2,"id":ID,"mode":"documents","recovery_required":false}]) } else {json!([])},
        "agent_safes":[]})
    .to_string()
}
fn profiles(names: &[&str]) -> String {
    let entries = names
        .iter()
        .map(|name| {
            json!({"name":name,
            "transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authenticated":false},
            "temporary":false})
        })
        .collect::<Vec<_>>();
    json!({ "entries": entries }).to_string()
}
fn observation() -> String {
    r#"{ "network_status":{"label":"TOR READY"},"safe_access":{"current":"open"},"extra":true }"#
        .into()
}

#[test]
fn full_pure_parsing_rejects_invalid_changes_and_private_proxy_options() {
    for values in [
        vec!["status"],
        vec!["set", "--safe", "GB"],
        vec!["status", "--safe", "GB", "--tor"],
        vec!["status", "--safe", "GB", "--proxy-prompt"],
        vec!["set", "--safe", "GB", "--proxy-prompt", "--tor"],
        vec![
            "status",
            "--safe",
            "GB",
            "-x",
            "socks5h://user@192.0.2.5:1080",
        ],
        vec![
            "set",
            "--safe",
            "GB",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--policy",
            "strict",
        ],
        vec!["set", "--safe", "GB", "--tor", "--proxy-profile", "Office"],
        vec!["set", "--safe", "GB", "--proxy-profile", "../invalid"],
        vec!["set", "--safe", "GB", "--policy", "direct"],
        vec!["set", "--safe", "GB", "--tor", "--safe", "other"],
        vec!["status", "--safe", "GB", "--json", "--json"],
    ] {
        assert!(network::parse(&args(&values)).is_err());
    }
    for values in [
        vec![],
        vec!["add", "../invalid"],
        vec!["list", "--secret"],
        vec!["remove", "Office", "--json"],
        vec!["add", "Office", "-x", "PRIVATE_CANARY"],
        vec!["add", "Office", "-x", "socks5h://user@127.0.0.1:1080"],
    ] {
        let error = proxy_profiles::parse(&args(&values)).err().unwrap();
        assert!(!error.contains("PRIVATE_CANARY"));
    }
    assert!(network::parse(&args(&["set", "--safe", "GB", "--proxy-profile", "Office"])).is_ok());
    assert!(proxy_profiles::parse(&args(&["add", "Office"])).is_ok());
}

#[test]
fn a_proxy_password_in_the_arguments_is_refused_without_repeating_it() {
    for url in [
        "socks5h://PRIVATE_USER:PRIVATE_PASSWORD@192.0.2.5:1080",
        "socks5://PRIVATE_USER:PRIVATE_PASSWORD@proxy.example.com:1080",
        "192.0.2.5:1080:PRIVATE_USER:PRIVATE_PASSWORD",
    ] {
        for error in [
            network::parse(&args(&["set", "--safe", "GB", "-x", url])).err(),
            proxy_profiles::parse(&args(&["add", "Office", "-x", url])).err(),
            run::parse(&args(&["--proxy", url, "codex"])).err(),
        ] {
            let error = error.expect("a password in argv must be refused");
            assert!(error.contains("--password-stdin"), "{error}");
            assert!(!error.contains("PRIVATE_"));
        }
    }
    for values in [
        vec![
            "set",
            "--safe",
            "GB",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--password-stdin",
        ],
        vec![
            "set",
            "--password-stdin",
            "--safe",
            "GB",
            "-x",
            "socks5h://user@proxy.example.com:1080",
        ],
    ] {
        assert!(network::parse(&args(&values)).is_ok(), "{values:?}");
    }
    for values in [
        vec!["set", "--safe", "GB", "--password-stdin"],
        vec!["set", "--safe", "GB", "--tor", "--password-stdin"],
        vec!["set", "--safe", "GB", "--proxy-prompt", "--password-stdin"],
        vec![
            "set",
            "--safe",
            "GB",
            "--policy",
            "strict",
            "--password-stdin",
        ],
        vec![
            "set",
            "--safe",
            "GB",
            "-x",
            "socks5h://192.0.2.5:1080",
            "--password-stdin",
        ],
        vec![
            "set",
            "--safe",
            "GB",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--password-stdin",
            "--password-stdin",
        ],
        vec!["status", "--safe", "GB", "--password-stdin"],
    ] {
        assert!(network::parse(&args(&values)).is_err(), "{values:?}");
    }
    assert!(
        proxy_profiles::parse(&args(&[
            "add",
            "Office",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--password-stdin"
        ]))
        .is_ok()
    );
    for values in [
        vec!["add", "Office", "--password-stdin"],
        vec![
            "add",
            "Office",
            "-x",
            "socks5h://192.0.2.5:1080",
            "--password-stdin",
        ],
        vec![
            "add",
            "Office",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--json",
        ],
    ] {
        assert!(proxy_profiles::parse(&args(&values)).is_err(), "{values:?}");
    }
    assert!(
        run::parse(&args(&[
            "--password-stdin",
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "codex"
        ]))
        .is_ok()
    );
    for values in [
        vec!["--password-stdin", "codex"],
        vec!["--tor", "--password-stdin", "codex"],
        vec!["--proxy-profile", "Office", "--password-stdin", "codex"],
        vec![
            "-x",
            "socks5h://user@192.0.2.5:1080",
            "--password-stdin",
            "--password-stdin",
            "codex",
        ],
    ] {
        assert!(run::parse(&args(&values)).is_err(), "{values:?}");
    }
}

#[test]
fn a_piped_proxy_password_replaces_the_prompt() {
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        String::new(),
        observation(),
    ]);
    runtime.passwords.push_back(b"PRIVATE_PASSWORD".to_vec());
    let command = network::parse(&args(&[
        "set",
        "--safe",
        "GB",
        "-x",
        "socks5h://PRIVATE_USER@192.0.2.5:1080",
        "--password-stdin",
    ]))
    .unwrap();
    let mut diagnostics = vec![];
    network::execute(&mut runtime, command, &mut vec![], &mut diagnostics).unwrap();
    assert_eq!(runtime.prompts, ["standard input"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap()["transport"]["authentication"],
        json!({"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD"})
    );
    assert!(!String::from_utf8(diagnostics).unwrap().contains("PRIVATE_"));

    let mut runtime = Runtime::new(vec![
        state("persistent", false),
        profiles(&[]),
        String::new(),
    ]);
    runtime.passwords.push_back(b"PRIVATE_PASSWORD".to_vec());
    let command = proxy_profiles::parse(&args(&[
        "add",
        "Office",
        "-x",
        "socks5h://PRIVATE_USER@192.0.2.5:1080",
        "--password-stdin",
    ]))
    .unwrap();
    proxy_profiles::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap();
    assert_eq!(runtime.prompts, ["standard input"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[2].body).unwrap()["transport"]["authentication"],
        json!({"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD"})
    );
}

#[test]
fn a_change_that_leaves_a_safe_without_a_connection_is_not_a_success() {
    for (label, access, code) in [("OFFLINE", "open", 1), ("OFFLINE", "offline", 0),
        ("OFFLINE · NO NETWORK DEVICE", "open", 0), ("TOR READY", "open", 0)] {
        let after = json!({"network_status":{"label":label},"safe_access":{"current":access}}).to_string();
        let mut runtime = Runtime::new(vec![state("persistent", true), String::new(), after]);
        let mut diagnostics = vec![];
        let command = network::parse(&args(&["set", "--safe", "GB", "--tor"])).unwrap();
        assert_eq!(network::execute(&mut runtime, command, &mut vec![], &mut diagnostics).unwrap(), code);
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert_eq!(diagnostics.contains("open it again"), code == 1);
        // A Safe opened without a network device says the change waits.
        assert_eq!(
            diagnostics.contains("opened without a network device, so it stays offline"),
            label == "OFFLINE · NO NETWORK DEVICE"
        );
    }
    // An agent started offline keeps a new transport for its next online
    // opening, and says so even while its policy is offline.
    let after = json!({"network_status":{"label":"OFFLINE · NO NETWORK DEVICE"},"safe_access":{"current":"offline"}}).to_string();
    for (opened, noted) in [
        (agent_state("persistent"), true),
        (state("persistent", true), false),
    ] {
        let mut runtime = Runtime::new(vec![opened, String::new(), after.clone()]);
        let mut diagnostics = vec![];
        let command = network::parse(&args(&["set", "--safe", "GB", "--tor"])).unwrap();
        assert_eq!(
            network::execute(&mut runtime, command, &mut vec![], &mut diagnostics).unwrap(),
            0
        );
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert_eq!(
            diagnostics.contains("opened without a network device, so it stays offline"),
            noted
        );
    }
}

#[test]
fn network_status_retries_one_busy_read_without_changing_transport() {
    for first_busy in 0..=1 {
        let mut runtime = Runtime::new(vec![state("persistent", true), observation()]);
        runtime.responses.insert(
            first_busy,
            Err(control_client::Error::Rejected("controller_busy".into()).into_boxed()),
        );
        let command = network::parse(&args(&["status", "--safe", "GB", "--json"])).unwrap();
        let mut output = vec![];
        assert_eq!(network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap(), 0);
        assert_eq!(serde_json::from_slice::<Value>(&output).unwrap()["network_status"]["label"], "TOR READY");
        assert_eq!(runtime.waits, [Duration::from_millis(100)]);
        assert_eq!(runtime.sent.len(), 3);
        assert!(runtime.sent.iter().all(|call| call.operation == Operation::Status));
        assert_eq!(runtime.sent.first().unwrap().slot, None);
        assert_eq!(runtime.sent.last().unwrap().expected.as_deref(), Some(ID));
    }
}

#[test]
fn network_status_does_not_retry_both_reads_or_mask_other_errors() {
    let mut runtime = Runtime::new(vec![state("persistent", true)]);
    let busy = || Err(control_client::Error::Rejected("controller_busy".into()).into_boxed());
    runtime.responses.push_front(busy());
    runtime.responses.push_back(busy());
    let command = network::parse(&args(&["status", "--safe", "GB", "--json"])).unwrap();
    let mut output = vec![];
    let error = network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap_err();
    assert!(matches!(error.downcast_ref::<control_client::Error>(),
        Some(control_client::Error::Rejected(code)) if code == "controller_busy"));
    assert_eq!(runtime.waits, [Duration::from_millis(100)]);
    assert!(output.is_empty());

    let mut runtime = Runtime::new(vec![state("persistent", true)]);
    runtime.responses.push_back(Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()));
    let command = network::parse(&args(&["status", "--safe", "GB", "--json"])).unwrap();
    assert!(network::execute(&mut runtime, command, &mut output, &mut vec![]).is_err());
    assert!(runtime.waits.is_empty());
    assert_eq!(runtime.sent.len(), 2);
    assert!(output.is_empty());
}

#[test]
fn a_busy_observation_does_not_cancel_or_replay_a_transport_change() {
    let busy = || Err(control_client::Error::Rejected("controller_busy".into()).into_boxed());
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        String::new(),
        observation(),
    ]);
    runtime.responses.push_front(busy());
    runtime.responses.insert(3, busy());
    let command = network::parse(&args(&["set", "--safe", "GB", "--tor", "--json"])).unwrap();
    let mut output = vec![];
    assert_eq!(
        network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap(),
        0
    );
    assert_eq!(String::from_utf8(output).unwrap().trim(), observation());
    assert_eq!(runtime.waits, [Duration::from_millis(100); 2]);
    assert_eq!(
        runtime
            .sent
            .iter()
            .map(|call| call.operation)
            .collect::<Vec<_>>(),
        [
            Operation::Status,
            Operation::Status,
            Operation::Egress,
            Operation::Status,
            Operation::Status
        ]
    );
    assert!(
        runtime.sent[3..]
            .iter()
            .all(|call| call.slot == Some(2) && call.expected.as_deref() == Some(ID))
    );
}

#[test]
fn a_busy_status_after_a_confirmed_change_stops_after_two_retries() {
    let mut runtime = Runtime::new(vec![state("persistent", true), String::new()]);
    runtime.responses.extend(
        (0..3).map(|_| Err(control_client::Error::Rejected("controller_busy".into()).into_boxed())),
    );
    let command = network::parse(&args(&["set", "--safe", "GB", "--tor"])).unwrap();
    let error = network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("The network change was accepted")
    );
    assert_eq!(runtime.waits.len(), 2);
    assert_eq!(runtime.sent.len(), 5);
    assert_eq!(runtime.sent[1].operation, Operation::Egress);
    assert!(
        runtime.sent[2..]
            .iter()
            .all(|call| call.operation == Operation::Status)
    );
}

#[test]
fn a_transport_change_without_a_reply_is_never_retried() {
    let mut runtime = Runtime::new(vec![state("persistent", true)]);
    runtime.responses.push_back(Err(
        std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()
    ));
    let command = network::parse(&args(&["set", "--safe", "GB", "--tor"])).unwrap();
    let error = network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert!(runtime.waits.is_empty());
    assert_eq!(runtime.sent.len(), 2);
    assert_eq!(runtime.sent[1].operation, Operation::Egress);
}

#[test]
fn network_scopes_transport_and_raw_status_and_chooses_persistence_from_app_mode() {
    for mode in ["persistent", "read-only", "ram-only"] {
        let mut runtime = Runtime::new(vec![state(mode, true), String::new(), observation()]);
        runtime.passwords.push_back(b"PRIVATE_PASSWORD".to_vec());
        let mut output = vec![];
        let mut diagnostics = vec![];
        network::execute(
            &mut runtime,
            network::parse(&args(&[
                "set",
                "--safe",
                "GB",
                "-x",
                "socks5h://PRIVATE_USER@192.0.2.5:1080",
                "--json",
            ]))
            .unwrap(),
            &mut output,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("{}\n", observation())
        );
        assert_eq!(runtime.prompts, ["Proxy password"]);
        assert_eq!(runtime.sent.len(), 3);
        for call in &runtime.sent[1..] {
            assert_eq!(call.slot, Some(2));
            assert_eq!(call.expected.as_deref(), Some(ID));
        }
        assert_eq!(runtime.sent[1].operation, Operation::Egress);
        let body: Value = serde_json::from_slice(&runtime.sent[1].body).unwrap();
        assert_eq!(
            body["action"],
            if mode == "persistent" {
                "save"
            } else {
                "select"
            }
        );
        assert_eq!(
            body["transport"]["authentication"],
            json!({"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD"})
        );
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert!(diagnostics.contains("requests were interrupted"), "{diagnostics}");
        assert!(!diagnostics.contains("PRIVATE_"));
    }
}

#[test]
fn network_policy_is_typed_and_locked_or_closed_safes_never_prompt_or_mutate() {
    for mode in ["persistent", "read-only", "ram-only"] {
        let mut runtime = Runtime::new(vec![state(mode, true), String::new(), observation()]);
        let mut output = vec![];
        let mut diagnostics = vec![];
        network::execute(
            &mut runtime,
            network::parse(&args(&["set", "--safe", "GB", "--policy", "open-internet"])).unwrap(),
            &mut output,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(runtime.sent[1].operation, Operation::SafeAccess);
        assert_eq!(
            serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap(),
            json!({"mode":"open","save":mode=="persistent"})
        );
        assert_eq!(output, b"TOR READY \xc2\xb7 open-internet\n");
        assert!(diagnostics.is_empty());
        assert!(runtime.prompts.is_empty());
    }
    for (mode, open) in [("locked", true), ("persistent", false)] {
        let mut runtime = Runtime::new(vec![state(mode, open)]);
        let error = network::execute(
            &mut runtime,
            network::parse(&args(&[
                "set",
                "--safe",
                "GB",
                "-x",
                "socks5h://PRIVATE_USER@192.0.2.5:1080",
            ]))
            .unwrap(),
            &mut vec![],
            &mut vec![],
        )
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert_eq!(runtime.sent.len(), 1);
        assert!(runtime.prompts.is_empty());
    }
}

#[test]
fn network_accepts_provider_details_from_the_private_prompt() {
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        String::new(),
        observation(),
    ]);
    runtime
        .passwords
        .push_back(b"192.0.2.5:5000:PRIVATE_USER:PRIVATE_PASSWORD:tail".to_vec());
    let mut output = vec![];
    let mut diagnostics = vec![];
    network::execute(
        &mut runtime,
        network::parse(&args(&["set", "--safe", "GB", "--proxy-prompt"])).unwrap(),
        &mut output,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(runtime.prompts, ["SOCKS5 endpoint (hidden)"]);
    let call = &runtime.sent[1];
    assert_eq!(call.operation, Operation::Egress);
    assert_eq!(call.slot, Some(2));
    assert_eq!(call.expected.as_deref(), Some(ID));
    assert_eq!(
        serde_json::from_slice::<Value>(&call.body).unwrap(),
        json!({"action":"save","transport":{"mode":"socks5","endpoint":"192.0.2.5:5000",
        "authentication":{"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD:tail"}}}),
    );
    assert!(!String::from_utf8(output).unwrap().contains("PRIVATE_"));
    assert!(!String::from_utf8(diagnostics).unwrap().contains("PRIVATE_"));
}

#[test]
fn proxy_hidden_url_and_user_password_stay_in_controller_payload_only() {
    let mut runtime = Runtime::new(vec![
        state("persistent", false),
        profiles(&[]),
        String::new(),
    ]);
    runtime
        .passwords
        .push_back(b"socks5h://PRIVATE_USER@192.0.2.5:1080".to_vec());
    runtime.passwords.push_back(b"PRIVATE_PASSWORD".to_vec());
    let mut output = vec![];
    let mut diagnostics = vec![];
    proxy_profiles::execute(
        &mut runtime,
        proxy_profiles::parse(&args(&["add", "Office"])).unwrap(),
        &mut output,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        runtime.prompts,
        ["SOCKS5 endpoint (hidden)", "Proxy password"]
    );
    let call = &runtime.sent[2];
    assert_eq!(call.operation, Operation::ProxyProfiles);
    assert_eq!(call.slot, None);
    assert_eq!(call.expected, None);
    assert_eq!(
        serde_json::from_slice::<Value>(&call.body).unwrap(),
        json!({"action":"add","name":"Office",
        "transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authentication":{"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD"}}})
    );
    assert!(output.is_empty());
    assert!(!String::from_utf8(diagnostics).unwrap().contains("PRIVATE_"));
}

#[test]
fn proxy_listing_only_formats_positive_metadata_and_never_peer_parse_errors() {
    for response in [
        r#"{"entries":[{"name":"Office","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authenticated":true,"authentication":{"password":"PRIVATE_CANARY"}},"temporary":false}]}"#,
        r#"{"entries":[],"PRIVATE_CANARY":true}"#,
        r#"{"entries":"PRIVATE_CANARY"}"#,
    ] {
        let mut runtime = Runtime::new(vec![response.into()]);
        let mut output = vec![];
        let mut diagnostics = vec![];
        let error = proxy_profiles::execute(
            &mut runtime,
            proxy_profiles::parse(&args(&["list", "--json"])).unwrap(),
            &mut output,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "invalid_proxy_profile_status");
        assert!(output.is_empty());
        assert!(diagnostics.is_empty());
    }
    let response=json!({"entries":[{"name":"Office","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authenticated":true},"temporary":false}]}).to_string();
    let mut runtime = Runtime::new(vec![response.clone()]);
    let mut output = vec![];
    proxy_profiles::execute(
        &mut runtime,
        proxy_profiles::parse(&args(&["list", "--json"])).unwrap(),
        &mut output,
        &mut vec![],
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        serde_json::from_str::<Value>(&response).unwrap()
    );
    assert!(runtime.prompts.is_empty());
}

fn agent_state(mode: &str) -> String {
    let mut state: Value = serde_json::from_str(&state(mode, true)).unwrap();
    state["open_sessions"][0]["mode"] = json!("agent");
    state.to_string()
}
fn rules(access: &str, rules: Value) -> String {
    json!({"network_status":{"label":"TOR READY"},"safe_access":{"current":access},
        "network_policy":{"policy":{"version":1,"rules":rules},"enabled":true,"temporary":false}})
    .to_string()
}
fn blocked(refused: Value) -> String {
    json!({ "refused": refused }).to_string()
}

#[test]
fn rule_destinations_are_validated_and_canonical_before_any_request() {
    for (values, destination, port, action) in [
        (
            vec!["allow", "--safe", "GB", "API.Example.COM."],
            "api.example.com",
            443,
            "allow",
        ),
        (
            vec!["block", "*.Example.com:8443", "--safe", "GB"],
            "*.example.com",
            8443,
            "deny",
        ),
        (
            vec!["allow", "--safe", "GB", "93.184.216.34:80"],
            "93.184.216.34",
            80,
            "allow",
        ),
        (
            vec!["allow", "--safe", "GB", "2606:4700:4700::1111"],
            "2606:4700:4700::1111",
            443,
            "allow",
        ),
        (
            vec!["block", "--safe", "GB", "[2606:4700:4700::1111]:853"],
            "2606:4700:4700::1111",
            853,
            "deny",
        ),
    ] {
        let mut command = vec!["rule"];
        command.extend(values);
        let mut runtime = Runtime::new(vec![
            state("persistent", true),
            String::new(),
            rules("strict", json!([])),
            blocked(json!([])),
        ]);
        network::execute(
            &mut runtime,
            network::parse(&args(&command)).unwrap(),
            &mut vec![],
            &mut vec![],
        )
        .unwrap();
        assert_eq!(runtime.sent[1].operation, Operation::NetworkPolicy);
        assert_eq!(
            serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap(),
            json!({"action":"put","rule":{"destination":destination,"port":port,"action":action},"save":true})
        );
    }
    for values in [
        vec!["rule"],
        vec!["rule", "list"],
        vec!["rule", "list", "--safe", "GB", "example.com"],
        vec!["rule", "allow", "--safe", "GB"],
        vec![
            "rule",
            "allow",
            "--safe",
            "GB",
            "example.com",
            "example.org",
        ],
        vec!["rule", "ask", "--safe", "GB", "example.com"],
        vec![
            "rule",
            "allow",
            "--safe",
            "GB",
            "--safe",
            "GB",
            "example.com",
        ],
        vec![
            "rule",
            "allow",
            "--safe",
            "GB",
            "example.com",
            "--port",
            "80",
        ],
        vec!["rule", "list", "--safe", "GB", "--json", "--json"],
        vec!["rule", "allow", "--safe", "GB", "example.com:0"],
        vec!["rule", "allow", "--safe", "GB", "example.com:65536"],
        vec!["rule", "allow", "--safe", "GB", "example.com:"],
        vec!["rule", "allow", "--safe", "GB", "example.com:+80"],
        vec!["rule", "allow", "--safe", "GB", "https://example.com"],
        vec!["rule", "allow", "--safe", "GB", "user@example.com"],
        vec!["rule", "allow", "--safe", "GB", "*"],
        vec!["rule", "allow", "--safe", "GB", "*.com"],
        vec!["rule", "allow", "--safe", "GB", "*.93.184.216.34"],
        vec!["rule", "allow", "--safe", "GB", "[example.com]:443"],
        vec!["rule", "allow", "--safe", "GB", "[2606:4700:4700::1111]443"],
        vec!["rule", "allow", "--safe", "GB", "localhost"],
    ] {
        assert!(network::parse(&args(&values)).is_err(), "{values:?}");
    }
    for reserved in [
        "127.0.0.1",
        "192.168.1.20:1080",
        "printer.local",
        "[::1]:443",
        "10.0.2.2",
    ] {
        assert_eq!(
            network::parse(&args(&["rule", "allow", "--safe", "GB", reserved])).err(),
            Some(
                "A rule needs a public destination. Local, private and reserved names and addresses are always blocked."
            )
        );
    }
    assert!(network::parse(&args(&["rule", "list", "--safe", "GB", "--json"])).is_ok());
    assert!(network::parse(&args(&["rule", "remove", "--safe", "GB", "example.com"])).is_ok());
}

#[test]
fn rules_follow_the_archive_mode_and_warn_only_a_running_agent() {
    for (mode, agent) in [
        ("persistent", false),
        ("read-only", true),
        ("ram-only", true),
    ] {
        let host = if agent {
            agent_state(mode)
        } else {
            state(mode, true)
        };
        let after = rules(
            "strict",
            json!([{"destination":"api.example.com","port":443,"action":"allow"}]),
        );
        let mut runtime = Runtime::new(vec![host, String::new(), after, blocked(json!([]))]);
        let mut output = vec![];
        let mut diagnostics = vec![];
        let command =
            network::parse(&args(&["rule", "allow", "--safe", "GB", "api.example.com"])).unwrap();
        assert_eq!(
            network::execute(&mut runtime, command, &mut output, &mut diagnostics).unwrap(),
            0
        );
        assert_eq!(runtime.sent.len(), 4);
        for call in &runtime.sent[1..] {
            assert_eq!(call.slot, Some(2));
            assert_eq!(call.expected.as_deref(), Some(ID));
        }
        assert_eq!(runtime.sent[2].operation, Operation::Status);
        assert_eq!(runtime.sent[3].operation, Operation::NetworkPolicy);
        assert_eq!(
            serde_json::from_slice::<Value>(&runtime.sent[3].body).unwrap(),
            json!({"action":"refused"})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&runtime.sent[1].body).unwrap()["save"],
            mode == "persistent"
        );
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "Allow\tapi.example.com:443\n"
        );
        let diagnostics = String::from_utf8(diagnostics).unwrap();
        assert_eq!(diagnostics.contains("requests will be interrupted"), agent);
        assert!(!diagnostics.contains("Strict blocks every destination"));
        assert!(runtime.prompts.is_empty());
    }
}

#[test]
fn removing_a_rule_sends_the_exact_saved_rule_or_changes_nothing() {
    let saved = json!([
        {"destination":"api.example.com","port":443,"action":"allow"},
        {"destination":"*.example.org","port":443,"action":"deny"},
        {"destination":"*.example.org","port":443,"action":"allow","session":ID},
    ]);
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("open", saved.clone()),
        String::new(),
        rules(
            "open",
            json!([{"destination":"api.example.com","port":443,"action":"allow"}]),
        ),
        blocked(json!([])),
    ]);
    let mut output = vec![];
    let command =
        network::parse(&args(&["rule", "remove", "--safe", "GB", "*.EXAMPLE.org"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap();
    assert_eq!(runtime.sent[1].operation, Operation::Status);
    assert_eq!(runtime.sent[2].operation, Operation::NetworkPolicy);
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[2].body).unwrap(),
        json!({"action":"remove","rule":{"destination":"*.example.org","port":443,"action":"deny"},"save":true})
    );
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Allow\tapi.example.com:443\n"
    );
    for target in ["api.example.com:8443", "example.com", "www.example.org"] {
        let mut runtime = Runtime::new(vec![
            state("persistent", true),
            rules("open", saved.clone()),
        ]);
        let command = network::parse(&args(&["rule", "remove", "--safe", "GB", target])).unwrap();
        let error = network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
        assert_eq!(error.to_string(), "network_rule_missing");
        assert_eq!(runtime.sent.len(), 2);
    }
}

#[test]
fn reading_a_closed_safe_says_how_to_open_it_and_changing_it_says_why_not() {
    for (values, error) in [
        (
            vec!["status", "--safe", "GB"],
            "Safe \"GB\" is closed. Its network shows only while it is open: run oblivion safe open \"GB\", which opens it offline, then retry.",
        ),
        (
            vec!["rule", "list", "--safe", "GB"],
            "Safe \"GB\" is closed. Its network shows only while it is open: run oblivion safe open \"GB\", which opens it offline, then retry.",
        ),
        (
            vec!["set", "--safe", "GB", "--policy", "strict"],
            "Safe \"GB\" is closed. Open it with the network you want: oblivion shell --safe \"GB\" --policy open-internet, strict or offline.",
        ),
    ] {
        let mut runtime = Runtime::new(vec![state("persistent", false)]);
        let command = network::parse(&args(&values)).unwrap();
        let failure =
            network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
        assert_eq!(failure.to_string(), error);
        assert_eq!(runtime.sent.len(), 1);
    }
}

#[test]
fn rule_listing_prints_plain_rules_or_the_controller_policy_as_json() {
    let saved = json!([
        {"destination":"api.example.com","port":443,"action":"allow"},
        {"destination":"2606:4700:4700::1111","port":853,"action":"deny"},
    ]);
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("strict", saved.clone()),
        blocked(json!([])),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut diagnostics).unwrap();
    assert_eq!(runtime.sent.len(), 3);
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Allow\tapi.example.com:443\nBlock\t[2606:4700:4700::1111]:853\n"
    );
    assert!(diagnostics.is_empty());

    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("strict", json!([])),
        blocked(json!([])),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut diagnostics).unwrap();
    assert!(output.is_empty());
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains("no network rules"));
    assert!(diagnostics.contains("Strict blocks every destination"));

    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("open", saved.clone()),
        blocked(json!([])),
    ]);
    let mut output = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB", "--json"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        json!({"policy":{"version":1,"rules":saved},"enabled":true,"temporary":false,"refused":[]})
    );

    for invalid in [
        observation(),
        rules(
            "open",
            json!([{"destination":"127.0.0.1","port":443,"action":"allow"}]),
        ),
    ] {
        let mut runtime = Runtime::new(vec![state("persistent", true), invalid]);
        let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
        let error = network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
        assert_eq!(error.to_string(), "invalid_network_status");
    }
}

#[test]
fn rule_listing_adds_what_the_safe_recently_blocked() {
    let refused = json!([
        {"destination":"api.example.net","port":443,"count":3,"age_seconds":125},
        {"destination":"2606:4700:4700::1111","port":853,"count":1,"age_seconds":4},
        {"destination":"cdn.example.org","port":8443,"count":12,"age_seconds":7300},
    ]);
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules(
            "strict",
            json!([{"destination":"*.example.com","port":443,"action":"deny"}]),
        ),
        blocked(refused.clone()),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut diagnostics).unwrap();
    assert_eq!(runtime.sent[2].operation, Operation::NetworkPolicy);
    assert_eq!(runtime.sent[2].expected.as_deref(), Some(ID));
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Block\t*.example.com:443\n\nRecently blocked\n\
         api.example.net:443\t3 times\t2 minutes ago\n\
         [2606:4700:4700::1111]:853\tonce\tless than a minute ago\n\
         cdn.example.org:8443\t12 times\t2 hours ago\n"
    );
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains("oblivion network rule allow --safe SAFE"));
    assert!(diagnostics.contains("only in memory until the Safe closes"));
    assert!(!diagnostics.contains("Strict blocks every destination"));

    let onion = json!([
        {"destination":"abcdefghij234567.onion","port":80,"count":2,"age_seconds":30,"needs_tor":true},
    ]);
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("open", json!([])),
        blocked(onion.clone()),
    ]);
    let mut output = vec![];
    let mut diagnostics = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut diagnostics).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "Recently blocked\nabcdefghij234567.onion:80\t2 times\tless than a minute ago\tneeds Tor\n"
    );
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains("Only Tor reaches onion addresses"));
    assert!(diagnostics.contains("oblivion network set --safe SAFE --tor"));
    assert!(!diagnostics.contains("No rule allows"));
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("open", json!([])),
        blocked(onion.clone()),
    ]);
    let mut output = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB", "--json"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["refused"],
        onion
    );

    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        rules("strict", json!([])),
        blocked(refused.clone()),
    ]);
    let mut output = vec![];
    let command = network::parse(&args(&["rule", "list", "--safe", "GB", "--json"])).unwrap();
    network::execute(&mut runtime, command, &mut output, &mut vec![]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap(),
        json!({"policy":{"version":1,"rules":[]},"enabled":true,"temporary":false,"refused":refused})
    );

    for invalid in [
        json!({"refused":[{"destination":"api.example.net","port":443,"count":1}]}).to_string(),
        json!({"refused":[],"extra":true}).to_string(),
        String::new(),
    ] {
        let mut runtime = Runtime::new(vec![
            state("persistent", true),
            rules("strict", json!([])),
            invalid,
        ]);
        let command = network::parse(&args(&["rule", "list", "--safe", "GB"])).unwrap();
        let error = network::execute(&mut runtime, command, &mut vec![], &mut vec![]).unwrap_err();
        assert_eq!(error.to_string(), "invalid_network_status");
    }
}

#[test]
fn rules_of_a_locked_or_closed_safe_are_never_read_or_changed() {
    for (mode, open) in [("locked", true), ("persistent", false)] {
        for command in [
            vec!["rule", "list", "--safe", "GB"],
            vec!["rule", "allow", "--safe", "GB", "api.example.com"],
        ] {
            let mut runtime = Runtime::new(vec![state(mode, open)]);
            assert!(
                network::execute(
                    &mut runtime,
                    network::parse(&args(&command)).unwrap(),
                    &mut vec![],
                    &mut vec![]
                )
                .is_err()
            );
            assert_eq!(runtime.sent.len(), 1);
        }
    }
}

#[test]
fn proxy_add_refuses_a_used_name_or_an_empty_address_and_says_where_it_is_kept() {
    // A used name is refused before the address is asked for.
    let mut runtime = Runtime::new(vec![state("persistent", false), profiles(&["Office"])]);
    let error = proxy_profiles::execute(
        &mut runtime,
        proxy_profiles::parse(&args(&["add", "Office"])).unwrap(),
        &mut vec![],
        &mut vec![],
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        error,
        "A proxy named \"Office\" already exists. Nothing was changed. Choose another name, or remove that proxy first with oblivion proxy remove \"Office\". (proxy_profile_exists)"
    );
    assert!(runtime.prompts.is_empty());
    assert_eq!(runtime.sent.len(), 2);

    // Nothing typed at the hidden prompt is a missing address, not a password.
    let mut runtime = Runtime::new(vec![state("persistent", false), profiles(&[])]);
    runtime.passwords.push_back(vec![]);
    let error = proxy_profiles::execute(
        &mut runtime,
        proxy_profiles::parse(&args(&["add", "Office"])).unwrap(),
        &mut vec![],
        &mut vec![],
    )
    .unwrap_err()
    .to_string();
    assert_eq!(error, oblivion_cli::proxy::EMPTY_ENDPOINT);
    assert!(!error.contains("Password"));
    assert_eq!(runtime.sent.len(), 2);

    // Only a normal unlock keeps the profile after Oblivion locks.
    for (mode, kept) in [
        (
            "persistent",
            "Proxy profile added. Active Safes keep their current transport.\n",
        ),
        (
            "read-only",
            "Proxy profile added for this unlock only: Oblivion is unlocked read-only, so the profile stays in memory and is removed when Oblivion locks. Active Safes keep their current transport.\n",
        ),
        (
            "ram-only",
            "Proxy profile added for this unlock only: Oblivion is in RAM-only mode, so the profile stays in memory and is removed when Oblivion locks. Active Safes keep their current transport.\n",
        ),
    ] {
        let mut runtime = Runtime::new(vec![state(mode, false), profiles(&[]), String::new()]);
        runtime
            .passwords
            .push_back(b"socks5h://192.0.2.5:1080".to_vec());
        let mut diagnostics = vec![];
        proxy_profiles::execute(
            &mut runtime,
            proxy_profiles::parse(&args(&["add", "Office"])).unwrap(),
            &mut vec![],
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(String::from_utf8(diagnostics).unwrap(), kept, "{mode}");
    }

    // A locked Oblivion is named before any prompt.
    let mut runtime = Runtime::new(vec![state("locked", false)]);
    let error = proxy_profiles::execute(
        &mut runtime,
        proxy_profiles::parse(&args(&["add", "Office"])).unwrap(),
        &mut vec![],
        &mut vec![],
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Oblivion is locked. Run oblivion unlock."
    );
    assert!(runtime.prompts.is_empty());
}

#[test]
fn choosing_a_missing_proxy_profile_changes_nothing_and_announces_nothing() {
    let mut runtime = Runtime::new(vec![state("persistent", true), profiles(&["Office"])]);
    let mut diagnostics = vec![];
    let error = network::execute(
        &mut runtime,
        network::parse(&args(&["set", "--safe", "GB", "--proxy-profile", "nope"])).unwrap(),
        &mut vec![],
        &mut diagnostics,
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        error,
        "There is no saved proxy named \"nope\". Nothing was changed. oblivion proxy list shows the saved ones. (proxy_profile_not_found)"
    );
    assert!(diagnostics.is_empty());
    assert_eq!(runtime.sent.len(), 2);

    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        profiles(&["Office"]),
        String::new(),
        observation(),
    ]);
    let mut diagnostics = vec![];
    network::execute(
        &mut runtime,
        network::parse(&args(&["set", "--safe", "GB", "--proxy-profile", "Office"])).unwrap(),
        &mut vec![],
        &mut diagnostics,
    )
    .unwrap();
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(
        diagnostics
            .contains("Changed the transport of Safe \"GB\". Its active network requests were interrupted."),
        "{diagnostics}"
    );

    // M-212: a Safe opened without a network device had nothing to
    // interrupt; it is told when the transport applies instead.
    let mut runtime = Runtime::new(vec![
        state("persistent", true),
        profiles(&["Office"]),
        String::new(),
        r#"{"network_status":{"label":"OFFLINE · NO NETWORK DEVICE"},"safe_access":{"current":"offline"}}"#.into(),
    ]);
    let mut diagnostics = vec![];
    network::execute(
        &mut runtime,
        network::parse(&args(&["set", "--safe", "GB", "--proxy-profile", "Office"])).unwrap(),
        &mut vec![],
        &mut diagnostics,
    )
    .unwrap();
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(!diagnostics.contains("interrupted"), "{diagnostics}");
    assert_eq!(
        serde_json::from_slice::<Value>(&runtime.sent[2].body).unwrap(),
        json!({"action":"select","name":"Office"})
    );
}
