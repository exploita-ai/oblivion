//! Network controls address an already-open Safe, including their final status
//! read. Parsing has no effects and completes before runtime startup.
use crate::controller::{self, AppMode, Call, Result};
use crate::{proxy, run};
use oblivion_transport::policy::{Access, Action, Rule};
use oblivion_transport::rules::{self, Refused};
use oblivion_wire::control::Operation;
use oblivion_wire::control_client;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;
use zeroize::Zeroizing;

// A transport may contain credentials; neither command type implements Debug.
pub struct Command {
    safe: String,
    change: Option<Change>,
    rules: bool,
    json: bool,
}

impl Command {
    /// Only reads what an open Oblivion holds (L-107).
    pub fn only_reads(&self) -> bool {
        self.change.is_none()
    }
}

enum Change {
    Transport(Option<proxy::Request>),
    Profile(String),
    Policy(Access),
    Rule(Rule),
    // The controller removes only an exact rule. Its action is read from the
    // Safe's current rules, so a person names just the destination and port.
    Forget(Rule),
}

pub fn parse(args: &[String]) -> std::result::Result<Command, &'static str> {
    let action = args.first().map(String::as_str);
    if action == Some("rule") {
        return parse_rule(&args[1..]);
    }
    if !matches!(action, Some("status" | "set")) {
        return Err("Choose network status, network set or network rule");
    }
    let mut safe = None;
    let mut change = None;
    let mut json = false;
    let mut stdin = false;
    let mut values = args.iter().skip(1);
    while let Some(value) = values.next() {
        match value.as_str() {
            "--safe" => {
                if safe.is_some() {
                    return Err("Duplicate --safe");
                }
                safe = Some(values.next().ok_or("Missing Safe name")?.clone());
            }
            "--json" if !json => json = true,
            "--password-stdin" if action == Some("set") && !stdin => stdin = true,
            "--tor" | "--proxy" | "-x" | "--proxy-prompt" | "--proxy-profile" | "--policy" => {
                if action == Some("status") {
                    return Err("Use network set to change the selected transport or policy");
                }
                if change.is_some() {
                    return Err(
                        "Change the policy and the transport with two commands: oblivion network set --safe SAFE --policy POLICY, then oblivion network set --safe SAFE with --tor, -x or --proxy-profile.",
                    );
                }
                change = Some(match value.as_str() {
                    "--tor" => Change::Transport(Some(proxy::Request::Ready(
                        oblivion_transport::Transport::Tor {},
                    ))),
                    "--proxy" | "-x" => Change::Transport(Some(proxy::argument(
                        values.next().ok_or("Missing proxy endpoint")?,
                    )?)),
                    "--proxy-prompt" => Change::Transport(None),
                    "--proxy-profile" => {
                        let name = values.next().ok_or("Missing proxy profile name")?;
                        oblivion_transport::proxy_profiles::valid_name(name)?;
                        Change::Profile(name.clone())
                    }
                    _ => Change::Policy(match values.next().map(String::as_str) {
                        Some("open-internet") => Access::Open,
                        Some("strict") => Access::Strict,
                        Some("offline") => Access::Offline,
                        _ => return Err("Policy must be open-internet, strict or offline"),
                    }),
                });
            }
            _ => return Err("Unknown network option"),
        }
    }
    if action == Some("set") && change.is_none() {
        return Err(
            "Choose what to change: --policy open-internet, strict or offline, or a transport with --tor, -x or --proxy-profile.",
        );
    }
    if stdin {
        let request = match change {
            Some(Change::Transport(request)) => request,
            _ => None,
        };
        change = Some(Change::Transport(Some(proxy::from_stdin(request)?)));
    }
    let safe = safe.ok_or("Choose a Safe with --safe NAME")?;
    oblivion_wire::session_title::validate(&safe)?;
    Ok(Command {
        safe,
        change,
        rules: false,
        json,
    })
}

fn parse_rule(args: &[String]) -> std::result::Result<Command, &'static str> {
    let usage = "Use network rule list --safe SAFE, or network rule allow|block|remove --safe SAFE DESTINATION[:PORT]";
    let mut safe = None;
    let mut target = None;
    let mut json = false;
    let mut values = args.iter().skip(1);
    while let Some(value) = values.next() {
        match value.as_str() {
            "--safe" => {
                if safe.is_some() {
                    return Err("Duplicate --safe");
                }
                safe = Some(values.next().ok_or("Missing Safe name")?.clone());
            }
            "--json" if !json => json = true,
            _ if target.is_none() && !value.starts_with('-') => target = Some(value.as_str()),
            _ => return Err(usage),
        }
    }
    let change = match (args.first().map(String::as_str), target) {
        (Some("list"), None) => None,
        (Some("allow"), Some(target)) => Some(Change::Rule(destination(target, Action::Allow)?)),
        (Some("block"), Some(target)) => Some(Change::Rule(destination(target, Action::Deny)?)),
        (Some("remove"), Some(target)) => Some(Change::Forget(destination(target, Action::Deny)?)),
        _ => return Err(usage),
    };
    let safe = safe.ok_or("Choose a Safe with --safe NAME")?;
    oblivion_wire::session_title::validate(&safe)?;
    Ok(Command {
        safe,
        change,
        rules: true,
        json,
    })
}

/// A public hostname, `*.` and a domain for its subdomains, or a public IP
/// address, with an optional port. An IPv6 address takes brackets before a port.
fn destination(value: &str, action: Action) -> std::result::Result<Rule, &'static str> {
    let invalid = "Give a public hostname, *.domain or IP address and an optional :PORT, for example api.example.com or *.example.com:8443";
    let (host, port) = if value.parse::<IpAddr>().is_ok() {
        (value, None)
    } else if let Some(bracketed) = value.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']').ok_or(invalid)?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(invalid);
        }
        let port = match rest {
            "" => None,
            _ => Some(rest.strip_prefix(':').ok_or(invalid)?),
        };
        (host, port)
    } else {
        match value.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value, None),
        }
    };
    let port = match port {
        None => 443,
        Some(port) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => {
            port.parse().map_err(|_| invalid)?
        }
        Some(_) => return Err(invalid),
    };
    Rule::new(host.to_owned(), port, action, None).map_err(|error| {
        if error == "reserved_destination" {
            "A rule needs a public destination. Local, private and reserved names and addresses are always blocked."
        } else {
            invalid
        }
    })
}

pub fn execute<R: run::Runtime>(
    runtime: &mut R,
    command: Command,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
) -> Result<i32> {
    let changed = command.change.is_some();
    // A standalone network status uses two reads to resolve and then observe
    // the Safe. Share one retry across them instead of queuing more reads.
    let mut retries = if changed { 2 } else { u8::from(!command.rules) };
    let state = observe_status(runtime, &mut retries, controller::status)?;
    if !state.app_open {
        return Err("Unlock Oblivion before selecting a Safe".into());
    }
    let id = state.safe(&command.safe)?;
    let Some(opened) = state
        .open_sessions
        .iter()
        .find(|opened| opened.id.as_deref() == Some(&id))
    else {
        let name = state.shown_name(&id);
        return Err(if command.change.is_some() {
            format!(
                "Safe {name} is closed. Open it with the network you want: oblivion shell --safe {name} --policy open-internet, strict or offline."
            )
        } else {
            format!(
                "Safe {name} is closed. Its network shows only while it is open: run oblivion safe open {name}, which opens it offline, then retry."
            )
        }
        .into());
    };
    if !oblivion_wire::control::valid_id(&id) {
        return Err("invalid_safe_id".into());
    }
    let transport_changed = matches!(
        command.change,
        Some(Change::Transport(_) | Change::Profile(_))
    );
    if let Some(change) = command.change {
        let save = state.app_mode == AppMode::Persistent;
        let (operation, body) = match change {
            Change::Transport(request) => {
                let transport = match request {
                    Some(request) => proxy::complete(request, runtime)?,
                    None => proxy::read_hidden(runtime)?,
                };
                let change = if save {
                    oblivion_transport::egress::Command::Save { transport }
                } else {
                    oblivion_transport::egress::Command::Select { transport }
                };
                (
                    Operation::Egress,
                    Zeroizing::new(serde_json::to_vec(&change)?),
                )
            }
            Change::Profile(name) => {
                // Say that the profile is missing before announcing a change.
                run::require_proxy_profile(runtime, &name)?;
                (
                    Operation::ProxyProfiles,
                    Zeroizing::new(serde_json::to_vec(
                        &oblivion_transport::proxy_profiles::Command::Select { name },
                    )?),
                )
            }
            Change::Policy(mode) => (
                Operation::SafeAccess,
                Zeroizing::new(serde_json::to_vec(&oblivion_transport::policy::Command {
                    mode,
                    save,
                })?),
            ),
            Change::Rule(rule) => {
                interrupted(opened, &id, diagnostics)?;
                (
                    Operation::NetworkPolicy,
                    Zeroizing::new(serde_json::to_vec(&rules::Command::Put { rule, save })?),
                )
            }
            Change::Forget(target) => {
                let current: RuleStatus = decode(&observe_status(runtime, &mut 2, |runtime| {
                    read_status(runtime, opened.slot, &id)
                })?)?;
                let rule = current
                    .network_policy
                    .policy
                    .rules()
                    .iter()
                    .find(|rule| {
                        rule.destination() == target.destination()
                            && rule.port() == target.port()
                            && rule.session().is_none()
                    })
                    .ok_or("network_rule_missing")?
                    .clone();
                interrupted(opened, &id, diagnostics)?;
                (
                    Operation::NetworkPolicy,
                    Zeroizing::new(serde_json::to_vec(&rules::Command::Remove { rule, save })?),
                )
            }
        };
        runtime.request(Call {
            operation,
            slot: Some(opened.slot),
            session: None,
            expected_session: Some(&id),
            secret: &body,
        })?;
    }
    let status = if changed {
        observe_status(runtime, &mut 2, |runtime| read_status(runtime, opened.slot, &id)).map_err(
            |error| {
                if status_busy(error.as_ref()) {
                    "The network change was accepted, but the controller is busy. Check it with oblivion network status --safe SAFE before retrying.".into()
                } else {
                    error
                }
            },
        )?
    } else {
        observe_status(runtime, &mut retries, |runtime| read_status(runtime, opened.slot, &id))?
    };
    if command.rules {
        let current: RuleStatus = decode(&status)?;
        let blocked: rules::Blocked = decode(&runtime.request(Call {
            operation: Operation::NetworkPolicy,
            slot: Some(opened.slot),
            session: None,
            expected_session: Some(&id),
            secret: &serde_json::to_vec(&rules::Command::Refused {})?,
        })?)?;
        if command.json {
            #[derive(Serialize)]
            struct Listing<'a> {
                #[serde(flatten)]
                status: &'a rules::Status,
                refused: &'a [Refused],
            }
            writeln!(
                output,
                "{}",
                serde_json::to_string(&Listing {
                    status: &current.network_policy,
                    refused: &blocked.refused,
                })?
            )?;
            return Ok(0);
        }
        let rules = current.network_policy.policy.rules();
        for rule in rules {
            let action = match rule.action() {
                Action::Allow => "Allow",
                Action::Ask => "Ask",
                Action::Deny => "Block",
            };
            writeln!(
                output,
                "{action}\t{}",
                target(rule.destination(), rule.port())
            )?;
        }
        if rules.is_empty() {
            writeln!(diagnostics, "This Safe has no network rules.")?;
        }
        if !blocked.refused.is_empty() {
            if !rules.is_empty() {
                writeln!(output)?;
            }
            writeln!(output, "Recently blocked")?;
            for entry in &blocked.refused {
                writeln!(
                    output,
                    "{}\t{}\t{}{}",
                    target(&entry.destination, entry.port),
                    match entry.count {
                        1 => "once".to_owned(),
                        count => format!("{count} times"),
                    },
                    ago(entry.age_seconds),
                    if entry.needs_tor { "\tneeds Tor" } else { "" }
                )?;
            }
            if blocked.refused.iter().any(|entry| !entry.needs_tor) {
                writeln!(
                    diagnostics,
                    "No rule allows these destinations. Allow one with oblivion network rule allow --safe SAFE DESTINATION[:PORT]."
                )?;
            }
            if blocked.refused.iter().any(|entry| entry.needs_tor) {
                writeln!(
                    diagnostics,
                    "Only Tor reaches onion addresses, so Oblivion did not send those marked needs Tor to the SOCKS5 proxy. To reach them, use Tor: oblivion network set --safe SAFE --tor."
                )?;
            }
            writeln!(
                diagnostics,
                "Oblivion keeps these names only in memory until the Safe closes."
            )?;
        } else if current.safe_access.current == Access::Strict
            && !rules.iter().any(|rule| rule.action() == Action::Allow)
        {
            writeln!(
                diagnostics,
                "Strict blocks every destination until you allow one with oblivion network rule allow --safe SAFE DESTINATION."
            )?;
        }
        return Ok(0);
    }
    // Said after the change, from the Safe's state: a Safe opened without a
    // network device had no requests to interrupt (M-212).
    if transport_changed
        && decode::<NetworkStatus>(&status)?.network_status.label != "OFFLINE · NO NETWORK DEVICE"
    {
        writeln!(
            diagnostics,
            "Changed the transport of Safe {}. Its active network requests were interrupted.",
            state.shown_name(&id)
        )?;
    }
    if command.json {
        writeln!(output, "{status}")?;
        return Ok(0);
    }
    let status: NetworkStatus = decode(&status)?;
    writeln!(
        output,
        "{} · {}",
        status.network_status.label,
        match status.safe_access.current {
            Access::Open => "open-internet",
            Access::Strict => "strict",
            Access::Offline => "offline",
        }
    )?;
    if changed
        && status.network_status.label == "OFFLINE"
        && !matches!(status.safe_access.current, Access::Offline)
    {
        writeln!(
            diagnostics,
            "The connection of this Safe has stopped. Close the Safe and open it again to connect with the new setting."
        )?;
        return Ok(1);
    }
    // Saved, but this opening has no network device to use it. A transport
    // chosen for an agent started offline waits for its next online opening.
    if changed
        && status.network_status.label == "OFFLINE · NO NETWORK DEVICE"
        && ((transport_changed && opened.mode.as_deref() == Some("agent"))
            || !matches!(status.safe_access.current, Access::Offline))
    {
        writeln!(
            diagnostics,
            "This Safe was opened without a network device, so it stays offline. The new setting applies after you close it and open it online, for example with oblivion shell."
        )?;
    }
    Ok(0)
}

fn target(destination: &str, port: u16) -> String {
    if destination.parse::<Ipv6Addr>().is_ok() {
        format!("[{destination}]:{port}")
    } else {
        format!("{destination}:{port}")
    }
}

fn ago(seconds: u64) -> String {
    match seconds {
        0..60 => "less than a minute ago".to_owned(),
        60..120 => "1 minute ago".to_owned(),
        120..3600 => format!("{} minutes ago", seconds / 60),
        3600..7200 => "1 hour ago".to_owned(),
        _ => format!("{} hours ago", seconds / 3600),
    }
}

fn status_busy(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(error.downcast_ref::<control_client::Error>(),
        Some(control_client::Error::Rejected(code)) if code == "controller_busy")
}

// Retry only observations the controller explicitly refused. A mutation
// whose outcome could be unknown never goes through this helper.
fn observe_status<R: run::Runtime, T>(
    runtime: &mut R,
    retries: &mut u8,
    mut observe: impl FnMut(&mut R) -> Result<T>,
) -> Result<T> {
    loop {
        match observe(runtime) {
            Err(error) if *retries > 0 && status_busy(error.as_ref()) => {
                *retries -= 1;
                runtime.wait(Duration::from_millis(100))?;
            }
            result => return result,
        }
    }
}

fn read_status<R: run::Runtime>(runtime: &mut R, slot: R::Slot, id: &str) -> Result<String> {
    runtime.request(Call {
        operation: Operation::Status,
        slot: Some(slot),
        session: None,
        expected_session: Some(id),
        secret: &[],
    })
}

fn decode<T: serde::de::DeserializeOwned>(status: &str) -> Result<T> {
    Ok(serde_json::from_str(status).map_err(|_| "invalid_network_status")?)
}

// A rule change replaces the gateway's grant, which closes open connections.
fn interrupted<S>(
    opened: &controller::Opened<S>,
    id: &str,
    diagnostics: &mut impl Write,
) -> Result<()> {
    if opened.mode.as_deref() == Some("agent") {
        writeln!(
            diagnostics,
            "Changing the rules of Safe {}. Its active network requests will be interrupted.",
            &id[..8]
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct NetworkStatus {
    network_status: Observation,
    safe_access: SafeAccess,
}
#[derive(Deserialize)]
struct RuleStatus {
    network_policy: rules::Status,
    safe_access: SafeAccess,
}
#[derive(Deserialize)]
struct Observation {
    label: String,
}
#[derive(Deserialize)]
struct SafeAccess {
    current: Access,
}
