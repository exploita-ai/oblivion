//! Safe-scoped allow and block rules, shared by frontend and controller.
use crate::policy::{Action, Destination, Policy, Rule, Tools};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// The most recent destinations a Safe's gateway refused for want of a rule.
pub const REFUSED_LIMIT: usize = 32;

// No Debug: rules name destinations, which are not diagnostic output.
#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Command {
    Put { rule: Rule, save: bool },
    Remove { rule: Rule, save: bool },
    Saved {},
    // Reads the gateway's recent refusals; it changes nothing.
    Refused {},
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub policy: Policy,
    pub enabled: bool,
    pub temporary: bool,
}

impl Status {
    pub fn new(saved: Option<Policy>, selected: Option<Policy>) -> Self {
        Self {
            enabled: selected.is_some() || saved.is_some(),
            temporary: selected.is_some(),
            policy: selected.or(saved).unwrap_or_default(),
        }
    }
}

/// One destination the gateway refused because no rule allows it, or an
/// onion address refused because the Safe does not use Tor.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Refused {
    pub destination: String,
    pub port: u16,
    pub count: u32,
    pub age_seconds: u64,
    /// Only Tor reaches onion services. Through a SOCKS5 proxy the gateway
    /// refuses them whatever the rules, so the proxy never learns the address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub needs_tor: bool,
}

/// The controller's answer to `Command::Refused`, most recent first.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Blocked {
    pub refused: Vec<Refused>,
}

/// Refusals held only in memory: one entry per destination and port. When
/// the list is full, the entry refused longest ago gives way.
#[derive(Default)]
pub struct Refusals(Vec<(Destination, u32, Instant, bool)>);

impl Refusals {
    pub fn record(&mut self, destination: &Destination, needs_tor: bool, now: Instant) {
        self.add(destination.clone(), 1, now, needs_tor);
    }

    /// Adds another process's report. Each entry is checked again; invalid
    /// and reserved destinations are dropped.
    pub fn merge(&mut self, report: Vec<Refused>, now: Instant) {
        for entry in report.into_iter().take(REFUSED_LIMIT) {
            let Ok(destination) = Destination::new(&entry.destination, entry.port) else {
                continue;
            };
            if entry.count > 0 && (!entry.needs_tor || onion(&destination)) {
                let last = now
                    .checked_sub(Duration::from_secs(entry.age_seconds))
                    .unwrap_or(now);
                self.add(destination, entry.count, last, entry.needs_tor);
            }
        }
    }

    /// Forgets destinations that a rule or the policy now settles.
    pub fn retain(&mut self, tools: &Tools) {
        self.0
            .retain(|(destination, _, _, needs_tor)| unsettled(tools, destination, *needs_tor));
    }

    /// With Tor selected, the onion addresses refused for want of it work.
    pub fn forget_needs_tor(&mut self) {
        self.0.retain(|(.., needs_tor)| !needs_tor);
    }

    pub fn report(&self, now: Instant) -> Vec<Refused> {
        let mut entries: Vec<_> = self.0.iter().collect();
        entries.sort_by(|first, second| second.2.cmp(&first.2));
        entries
            .into_iter()
            .map(|(destination, count, last, needs_tor)| Refused {
                destination: destination.host().to_owned(),
                port: destination.port(),
                count: *count,
                age_seconds: now.saturating_duration_since(*last).as_secs(),
                needs_tor: *needs_tor,
            })
            .collect()
    }

    pub fn take(&mut self, now: Instant) -> Vec<Refused> {
        let report = self.report(now);
        self.0.clear();
        report
    }

    fn add(&mut self, destination: Destination, count: u32, last: Instant, needs_tor: bool) {
        if let Some(entry) = self.0.iter_mut().find(|entry| entry.0 == destination) {
            entry.1 = entry.1.saturating_add(count);
            entry.2 = entry.2.max(last);
            entry.3 = needs_tor;
            return;
        }
        if self.0.len() >= REFUSED_LIMIT {
            let Some(oldest) = (0..self.0.len()).min_by_key(|index| self.0[*index].2) else {
                return;
            };
            if self.0[oldest].2 > last {
                return;
            }
            self.0.swap_remove(oldest);
        }
        self.0.push((destination, count, last, needs_tor));
    }
}

/// Keeps only refusals that no rule settles yet. An allow rule, a block rule,
/// Open Internet or Offline each decide a destination, which leaves the list.
/// An onion address that needs Tor stays until a block rule or Offline.
pub fn unsettled_only(report: Vec<Refused>, tools: &Tools) -> Vec<Refused> {
    report
        .into_iter()
        .filter(|entry| {
            Destination::new(&entry.destination, entry.port)
                .is_ok_and(|destination| unsettled(tools, &destination, entry.needs_tor))
        })
        .collect()
}

fn unsettled(tools: &Tools, destination: &Destination, needs_tor: bool) -> bool {
    match tools.decision(destination) {
        Action::Ask => true,
        Action::Allow => needs_tor,
        Action::Deny => false,
    }
}

/// An onion service address, which only Tor can reach.
pub fn onion(destination: &Destination) -> bool {
    destination.host().ends_with(".onion")
}
