use oblivion_transport::{Transport, egress, policy, proxy_profiles, rules};
use std::time::{Duration, Instant};

#[test]
fn tool_policy_requires_an_explicit_current_access_mode() {
    let input = serde_json::json!({
        "session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "policy": {"version": 1, "rules": []},
    });
    assert!(serde_json::from_value::<policy::Tools>(input.clone()).is_err());
    for access in ["open", "strict", "offline"] {
        let mut current = input.clone();
        current["access"] = serde_json::json!(access);
        let tools: policy::Tools = serde_json::from_value(current.clone()).unwrap();
        assert_eq!(serde_json::to_value(tools).unwrap(), current);
    }
}

#[test]
fn transport_and_access_commands_keep_the_existing_strict_wire_shapes() {
    for json in [
        r#"{"action":"save","transport":{"mode":"tor"}}"#,
        r#"{"action":"select","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authentication":null}}"#,
        r#"{"action":"saved"}"#,
    ] {
        let command: egress::Command = serde_json::from_str(json).unwrap();
        assert_eq!(
            serde_json::to_value(command).unwrap(),
            serde_json::from_str::<serde_json::Value>(json).unwrap()
        );
    }
    assert!(
        serde_json::from_str::<egress::Command>(r#"{"action":"saved","path":"/tmp"}"#).is_err()
    );
    for mode in ["open", "strict", "offline"] {
        let command: policy::Command =
            serde_json::from_value(serde_json::json!({"mode":mode,"save":true})).unwrap();
        assert_eq!(
            serde_json::to_value(command).unwrap(),
            serde_json::json!({"mode":mode,"save":true})
        );
    }
    for request in [
        r#"{"action":"access","mode":"open","save":true}"#,
        r#"{"mode":"open","save":true,"keyboard":"us"}"#,
        r#"{"mode":"direct","save":false}"#,
    ] {
        assert!(serde_json::from_str::<policy::Command>(request).is_err());
    }
}

#[test]
fn profile_decoder_preserves_credential_payload_and_rejects_invalid_boundary_data() {
    let source = br#"{"action":"add","name":"Office","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authentication":{"username":"PRIVATE_USER","password":"PRIVATE_PASSWORD"}}}"#;
    let command = proxy_profiles::Command::decode(source).unwrap();
    assert_eq!(
        serde_json::to_value(command).unwrap(),
        serde_json::from_slice::<serde_json::Value>(source).unwrap()
    );
    for source in [
        br#"{"action":"list","PRIVATE_CANARY":true}"#.as_slice(),
        br#"{"action":"select","name":"../profile"}"#.as_slice(),
        br#"{"action":"add","name":"Tor","transport":{"mode":"tor"}}"#.as_slice(),
        br#"{"action":"add","name":"Bad","transport":{"mode":"socks5","endpoint":"127.0.0.1:1080","authentication":null}}"#.as_slice(),
    ] {
        assert!(proxy_profiles::Command::decode(source).is_err());
    }
    assert_eq!(
        proxy_profiles::Command::decode(&vec![b' '; 4097]).err(),
        Some("invalid_proxy_profile_command")
    );
    assert_eq!(
        proxy_profiles::Command::decode(br#"{"action":"list","PRIVATE_CANARY":true}"#).err(),
        Some("invalid_proxy_profile_command")
    );
    for name in ["", "../profile", "line\nname", " trailing "] {
        assert!(proxy_profiles::valid_name(name).is_err());
    }
}

#[test]
fn profile_status_accepts_only_bounded_unique_public_socks_metadata() {
    let source = br#"{"entries":[{"name":"Office","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authenticated":true},"temporary":false}]}"#;
    let status = proxy_profiles::Status::decode(source).unwrap();
    assert_eq!(
        serde_json::to_value(status).unwrap(),
        serde_json::from_slice::<serde_json::Value>(source).unwrap()
    );
    let entry = serde_json::from_slice::<serde_json::Value>(source).unwrap()["entries"][0].clone();
    for value in [
        serde_json::json!({"entries":[entry.clone(),entry.clone()]}),
        serde_json::json!({"entries":vec![entry;65]}),
        serde_json::json!({"entries":[{"name":"Tor","transport":{"mode":"tor"},"temporary":true}]}),
        serde_json::json!({"entries":[{"name":"Office","transport":{"mode":"socks5","endpoint":"127.0.0.1:1080","authenticated":true},"temporary":false}]}),
        serde_json::json!({"entries":[{"name":"Office","transport":{"mode":"socks5","endpoint":"192.0.2.5:1080","authenticated":true,"PRIVATE_CANARY":true},"temporary":false}]}),
    ] {
        assert_eq!(
            proxy_profiles::Status::decode(&serde_json::to_vec(&value).unwrap()).err(),
            Some("invalid_proxy_profile_status")
        );
    }
    assert_eq!(
        proxy_profiles::Status::decode(&vec![b' '; 65537]).err(),
        Some("invalid_proxy_profile_status")
    );
}

#[test]
fn rule_commands_keep_one_strict_wire_shape_for_frontend_and_controller() {
    for json in [
        r#"{"action":"put","rule":{"destination":"api.example.com","port":443,"action":"allow"},"save":true}"#,
        r#"{"action":"remove","rule":{"destination":"*.example.com","port":8443,"action":"deny"},"save":false}"#,
        r#"{"action":"saved"}"#,
        r#"{"action":"refused"}"#,
    ] {
        let command: rules::Command = serde_json::from_str(json).unwrap();
        assert_eq!(
            serde_json::to_value(command).unwrap(),
            serde_json::from_str::<serde_json::Value>(json).unwrap()
        );
    }
    for json in [
        r#"{"action":"put","rule":{"destination":"api.example.com","port":443,"action":"block"},"save":true}"#,
        r#"{"action":"put","rule":{"destination":"api.example.com","port":443,"action":"allow"}}"#,
        r#"{"action":"put","rule":{"destination":"localhost","port":443,"action":"allow"},"save":true}"#,
        r#"{"action":"put","rule":{"destination":"api.example.com","port":0,"action":"allow"},"save":true}"#,
        r#"{"action":"add","rule":{"destination":"api.example.com","port":443,"action":"allow"},"save":true}"#,
        r#"{"action":"saved","save":true}"#,
        r#"{"action":"refused","save":false}"#,
    ] {
        assert!(
            serde_json::from_str::<rules::Command>(json).is_err(),
            "{json}"
        );
    }
}

#[test]
fn rule_status_reports_the_selected_rules_over_the_saved_ones() {
    let policy = |host: &str| -> policy::Policy {
        serde_json::from_value(serde_json::json!({"version":1,"rules":[
            {"destination":host,"port":443,"action":"allow"}
        ]}))
        .unwrap()
    };
    let status = rules::Status::new(None, None);
    assert!(!status.enabled && !status.temporary && status.policy.rules().is_empty());
    let status = rules::Status::new(Some(policy("saved.example.com")), None);
    assert!(status.enabled && !status.temporary);
    assert_eq!(status.policy.rules()[0].destination(), "saved.example.com");
    let status = rules::Status::new(
        Some(policy("saved.example.com")),
        Some(policy("selected.example.com")),
    );
    assert!(status.enabled && status.temporary);
    assert_eq!(
        status.policy.rules()[0].destination(),
        "selected.example.com"
    );
    let encoded = serde_json::to_value(&status).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({"policy":{"version":1,"rules":[
            {"destination":"selected.example.com","port":443,"action":"allow"}
        ]},"enabled":true,"temporary":true})
    );
    let mut extra = encoded;
    extra["rules"] = serde_json::json!([]);
    assert!(serde_json::from_value::<rules::Status>(extra).is_err());
}

fn tools(access: &str, rules: serde_json::Value) -> policy::Tools {
    serde_json::from_value(serde_json::json!({
        "session": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "policy": {"version": 1, "rules": rules},
        "access": access,
    }))
    .unwrap()
}

fn refused(destination: &str, port: u16, count: u32, age_seconds: u64) -> rules::Refused {
    rules::Refused {
        destination: destination.into(),
        port,
        count,
        age_seconds,
        needs_tor: false,
    }
}

fn listed(report: &[rules::Refused]) -> Vec<(String, u16, u32, u64)> {
    report
        .iter()
        .map(|entry| {
            (
                entry.destination.clone(),
                entry.port,
                entry.count,
                entry.age_seconds,
            )
        })
        .collect()
}

#[test]
fn refusals_count_each_destination_once_and_report_the_most_recent_first() {
    let start = Instant::now();
    let mut refusals = rules::Refusals::default();
    let api = policy::Destination::new("API.Example.NET.", 443).unwrap();
    refusals.record(&api, false, start);
    refusals.record(
        &policy::Destination::new("api.example.net", 8443).unwrap(),
        false,
        start + Duration::from_secs(5),
    );
    refusals.record(&api, false, start + Duration::from_secs(10));
    assert_eq!(
        listed(&refusals.report(start + Duration::from_secs(70))),
        [
            ("api.example.net".into(), 443, 2, 60),
            ("api.example.net".into(), 8443, 1, 65),
        ]
    );
    // A report from the connector is checked again before it counts.
    refusals.merge(
        vec![
            refused("api.example.net", 443, 3, 0),
            refused("localhost", 443, 1, 0),
            refused("10.0.2.2", 1080, 1, 0),
            refused("cdn.example.org", 0, 1, 0),
            refused("cdn.example.org", 443, 0, 0),
            refused("cdn.example.org", 80, 1, 5),
        ],
        start + Duration::from_secs(70),
    );
    assert_eq!(
        listed(&refusals.take(start + Duration::from_secs(70))),
        [
            ("api.example.net".into(), 443, 5, 0),
            ("cdn.example.org".into(), 80, 1, 5),
            ("api.example.net".into(), 8443, 1, 65),
        ]
    );
    assert!(refusals.report(start).is_empty());
}

#[test]
fn refusals_keep_a_fixed_number_and_drop_the_oldest() {
    let start = Instant::now();
    let mut refusals = rules::Refusals::default();
    for index in 0..rules::REFUSED_LIMIT + 8 {
        let destination =
            policy::Destination::new(&format!("host-{index}.example.net"), 443).unwrap();
        refusals.record(
            &destination,
            false,
            start + Duration::from_secs(index as u64),
        );
    }
    let report = refusals.report(start + Duration::from_secs(100));
    assert_eq!(report.len(), rules::REFUSED_LIMIT);
    assert_eq!(
        report[0].destination,
        format!("host-{}.example.net", rules::REFUSED_LIMIT + 7)
    );
    assert_eq!(report.last().unwrap().destination, "host-8.example.net");
    // An entry older than all kept ones does not push a newer one out.
    refusals.merge(
        vec![refused("late.example.net", 443, 1, 99)],
        start + Duration::from_secs(100),
    );
    assert!(
        !refusals
            .report(start)
            .iter()
            .any(|entry| entry.destination == "late.example.net")
    );
    let mut report = Vec::new();
    for _ in 0..rules::REFUSED_LIMIT + 1 {
        report.push(refused("flood.example.net", 443, u32::MAX, 0));
    }
    refusals.merge(report, start + Duration::from_secs(100));
    let flood = refusals.report(start + Duration::from_secs(100));
    assert_eq!(flood[0].count, u32::MAX);
    assert_eq!(flood.len(), rules::REFUSED_LIMIT);
}

#[test]
fn only_destinations_that_no_rule_settles_stay_refused() {
    let start = Instant::now();
    let report = || {
        vec![
            refused("api.example.net", 443, 1, 0),
            refused("chat.example.net", 443, 1, 0),
            refused("cdn.example.org", 443, 1, 0),
            refused("ab.chatgpt.com", 443, 1, 0),
            refused("printer.local", 443, 1, 0),
        ]
    };
    let strict = tools(
        "strict",
        serde_json::json!([
            {"destination": "api.example.net", "port": 443, "action": "allow"},
            {"destination": "*.example.org", "port": 443, "action": "deny"},
        ]),
    );
    let names = |report: Vec<rules::Refused>| -> Vec<String> {
        report.into_iter().map(|entry| entry.destination).collect()
    };
    assert_eq!(
        names(rules::unsettled_only(report(), &strict)),
        ["chat.example.net"]
    );
    for access in ["open", "offline"] {
        assert!(rules::unsettled_only(report(), &tools(access, serde_json::json!([]))).is_empty());
    }
    let mut refusals = rules::Refusals::default();
    refusals.merge(report(), start);
    refusals.retain(&strict);
    assert_eq!(names(refusals.report(start)), ["chat.example.net"]);
    let blocked: rules::Blocked = serde_json::from_value(serde_json::json!({
        "refused": [{"destination": "chat.example.net", "port": 443, "count": 2, "age_seconds": 30}]
    }))
    .unwrap();
    assert_eq!(
        listed(&blocked.refused),
        [("chat.example.net".into(), 443, 2, 30)]
    );
    assert!(
        serde_json::from_value::<rules::Blocked>(serde_json::json!({
            "refused": [{"destination": "chat.example.net", "port": 443, "count": 2, "age_seconds": 30, "path": "/"}]
        }))
        .is_err()
    );
}

#[test]
fn proxies_inside_oblivion_networks_are_refused_with_their_own_reason() {
    let check = |endpoint: &str| {
        Transport::Socks5 {
            endpoint: endpoint.parse().unwrap(),
            authentication: None,
        }
        .validate()
    };
    for endpoint in [
        "127.0.0.1:1080",
        "127.1.2.3:9050",
        "10.0.2.2:1080",
        "10.0.2.15:1080",
        "10.0.2.255:1080",
        "10.88.0.1:1080",
        "10.88.0.3:1080",
        "10.89.0.1:1080",
        "10.89.0.2:1080",
    ] {
        assert_eq!(
            check(endpoint),
            Err("internal_proxy_endpoint"),
            "{endpoint}"
        );
    }
    for endpoint in [
        "0.0.0.0:1080",
        "224.0.0.1:1080",
        "255.255.255.255:1080",
        "192.0.2.1:0",
    ] {
        assert_eq!(check(endpoint), Err("invalid_proxy_endpoint"), "{endpoint}");
    }
    for endpoint in [
        "192.168.1.20:1080",
        "192.168.64.1:1080",
        "10.0.1.2:1080",
        "10.0.3.2:1080",
        "10.88.0.4:1080",
        "10.89.1.1:1080",
        "172.16.0.1:1080",
        "203.0.113.7:1080",
    ] {
        assert_eq!(check(endpoint), Ok(()), "{endpoint}");
    }
}

#[test]
fn onion_addresses_refused_for_want_of_tor_stay_listed_until_tor_or_a_block() {
    let start = Instant::now();
    let onion = || rules::Refused {
        needs_tor: true,
        ..refused("abcdefghij234567.onion", 80, 2, 0)
    };
    let names = |report: Vec<rules::Refused>| -> Vec<(String, bool)> {
        report
            .into_iter()
            .map(|entry| (entry.destination, entry.needs_tor))
            .collect()
    };
    // No rule opens an onion address without Tor: Open Internet and an allow
    // rule leave it listed, a block rule and Offline settle it.
    let allowed = serde_json::json!([
        {"destination": "abcdefghij234567.onion", "port": 80, "action": "allow"},
    ]);
    for settings in [
        tools("open", serde_json::json!([])),
        tools("strict", serde_json::json!([])),
        tools("strict", allowed),
    ] {
        assert_eq!(
            names(rules::unsettled_only(
                vec![onion(), refused("api.example.net", 443, 1, 0)],
                &settings
            )),
            if settings.access == policy::Access::Open {
                vec![("abcdefghij234567.onion".into(), true)]
            } else {
                vec![
                    ("abcdefghij234567.onion".into(), true),
                    ("api.example.net".into(), false),
                ]
            }
        );
    }
    let blocked = tools(
        "open",
        serde_json::json!([{"destination": "abcdefghij234567.onion", "port": 80, "action": "deny"}]),
    );
    for settings in [blocked, tools("offline", serde_json::json!([]))] {
        assert!(rules::unsettled_only(vec![onion()], &settings).is_empty());
    }
    // The connector's report is checked again: only an onion address needs Tor.
    let mut refusals = rules::Refusals::default();
    refusals.merge(
        vec![
            onion(),
            rules::Refused {
                needs_tor: true,
                ..refused("api.example.net", 443, 1, 0)
            },
        ],
        start,
    );
    refusals.retain(&tools("open", serde_json::json!([])));
    let report = refusals.report(start);
    assert_eq!(names(report), [("abcdefghij234567.onion".into(), true)]);
    assert_eq!(
        serde_json::to_value(refusals.report(start)).unwrap(),
        serde_json::json!([{"destination": "abcdefghij234567.onion", "port": 80, "count": 2, "age_seconds": 0, "needs_tor": true}])
    );
    assert_eq!(
        serde_json::to_value(refused("api.example.net", 443, 1, 0)).unwrap(),
        serde_json::json!({"destination": "api.example.net", "port": 443, "count": 1, "age_seconds": 0})
    );
    refusals.record(
        &policy::Destination::new("other.example.net", 443).unwrap(),
        false,
        start,
    );
    refusals.forget_needs_tor();
    assert_eq!(
        names(refusals.report(start)),
        [("other.example.net".into(), false)]
    );
}
