pub use oblivion_transport::rules::{Command, Status};
use serde::{Deserialize, Serialize};

pub const LIMIT: usize = 64 * 1024;

#[derive(Deserialize, Serialize)]
pub struct Observation {
    pub label: String,
    pub host_link: String,
    pub direct_blocked: bool,
    pub age_ms: u64,
    pub tor_progress: Option<u8>,
    /// While a failed change holds the route shut: the gateway's fixed code
    /// for it, for reports. The person reads the command's own text instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_change_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::Observation;

    #[test]
    fn a_failed_changes_code_appears_only_while_it_holds_the_route_shut() {
        let observation = |transport_change_error: Option<&str>| serde_json::to_value(Observation {
            label: "OFFLINE".into(),
            host_link: "CONNECTED".into(),
            direct_blocked: true,
            age_ms: 0,
            tor_progress: Some(100),
            transport_change_error: transport_change_error.map(str::to_owned),
        }).unwrap();
        // W-503: network status --json says why the change failed.
        assert_eq!(observation(Some("invalid_exit_identity"))["transport_change_error"], "invalid_exit_identity");
        // Otherwise the status keeps its earlier fields only.
        let ready = observation(None);
        assert!(ready.get("transport_change_error").is_none());
        assert!(serde_json::from_value::<Observation>(ready).unwrap().transport_change_error.is_none());
    }
}
