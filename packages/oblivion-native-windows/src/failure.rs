//! Why a controller VM did not start. The runtime helper writes one static
//! JSON event per line on stderr; the supervisor keeps only a code from this
//! fixed list. Other text, such as an HCS document, a path or a panic message,
//! is never stored: it is reduced to the one generic code below.
use serde::Deserialize;

/// The helper failed, but its report is not one of the codes below.
pub const UNKNOWN: &str = "runtime_helper_failed";
/// The supervisor ended a start that did not become ready in time.
pub const READY_TIMEOUT: &str = "runtime_ready_timeout";
/// The controller VM stopped while it ran, without Oblivion asking it to, as
/// when it is ended from outside Oblivion with hcsdiag kill (W-501). Windows
/// then lists no VM with its ID, which tells it apart from an answer about
/// the VM that this version could not read.
pub const STOPPED_UNEXPECTEDLY: &str = "runtime_vm_stopped_unexpectedly";

/// Every code a person can see as the reason a start failed. Each one has a
/// plain-language text in the CLI.
pub const CODES: &[&str] = &[
    "hcs_nested_virtualization_required",
    "hcs_capabilities_unavailable",
    "hcs_capabilities_missing",
    "invalid_hcs_capabilities",
    "hcs_create_failed",
    "hcs_create_handle_missing",
    "hcs_start_failed",
    "hcs_properties_failed",
    "hcs_properties_missing",
    "invalid_hcs_properties",
    "invalid_hcs_reply",
    "hcs_reply_too_large",
    "hcs_runtime_id_missing",
    "invalid_hcs_runtime_id",
    "hcs_runtime_identity_changed",
    "hcs_operation_timeout",
    "hcs_operation_unavailable",
    "hcs_system_already_exists",
    "hcs_inventory_failed",
    "hcs_inventory_missing",
    "invalid_hcs_inventory",
    "hcn_network_creation_unconfirmed",
    "hcn_private_subnet_unavailable",
    "hcn_network_inventory_failed",
    "hcn_route_inventory_failed",
    "hcn_prefix_inventory_too_large",
    "invalid_hcn_response",
    "hcn_response_too_large",
    "hcn_reply_too_large",
    "invalid_hcn_properties",
    "hcn_object_query_failed",
    "hcn_owned_object_missing",
    "hcn_runtime_resources_exist",
    "runtime_resources_require_recovery",
    "runtime_vm_access_grant_failed",
    "runtime_auth_timeout",
    "runtime_auth_provision_failed",
    "runtime_guest_not_running",
    STOPPED_UNEXPECTEDLY,
    "runtime_control_authentication_failed",
    "runtime_shutdown_unconfirmed",
    READY_TIMEOUT,
    "runtime_helper_start_failed",
    "runtime_worker_failed",
    "runtime_worker_start_failed",
    "runtime_worker_cleanup_unconfirmed",
    UNKNOWN,
    // The supervisor's own failures, so that a start that fails after the
    // controller is ready still names its step.
    "supervisor_request_failed",
    "supervisor_reply_failed",
    "invalid_supervision_request",
    "runtime_control_unavailable",
    "runtime_control_rejected",
    "runtime_control_closed",
    "runtime_control_timeout",
    "runtime_busy",
    "supervision_journal_write_failed",
    "supervision_journal_unavailable",
    "runtime_process_observation_failed",
    "private_pipe_cancellation_failed",
    SUPERVISOR,
];

/// The supervisor stopped on an error that is not one of the codes above.
pub const SUPERVISOR: &str = "supervisor_failed";

/// What is read from the helper's stderr is bounded; the rest is drained
/// unread so that the helper never blocks or fails on a full pipe.
pub const READ_LIMIT: usize = 16 * 1024;
const LINE_LIMIT: usize = 256;

/// A static error code as the supervisor records it: lowercase ASCII words
/// joined by underscores, never a path, a document or other free text. Codes
/// not in `CODES` are kept for diagnosis and shown as `SUPERVISOR`.
pub fn code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The static code for a known failure, or None for anything else.
pub fn known(code: &str) -> Option<&'static str> {
    CODES.iter().copied().find(|known| *known == code)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    event: String,
}

/// Bounded reader state for the helper's event lines.
#[derive(Default)]
pub struct Capture {
    line: Vec<u8>,
    read: usize,
    overlong: bool,
    cause: Option<&'static str>,
    unknown: bool,
}

impl Capture {
    pub fn push(&mut self, bytes: &[u8]) {
        let bytes = &bytes[..bytes.len().min(READ_LIMIT - self.read)];
        self.read += bytes.len();
        for &byte in bytes {
            if byte == b'\n' {
                self.end_line();
            } else if self.line.len() >= LINE_LIMIT {
                self.overlong = true;
                self.line.clear();
            } else if !self.overlong {
                self.line.push(byte);
            }
        }
    }

    /// End of stream: a last line without a newline still counts.
    pub fn finish(&mut self) {
        self.end_line();
    }

    /// The first known failure the helper reported, else the generic code if
    /// it wrote anything other than its start/stop events.
    pub fn cause(&self) -> Option<&'static str> {
        self.cause.or(self.unknown.then_some(UNKNOWN))
    }

    fn end_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        let overlong = std::mem::replace(&mut self.overlong, false);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        if overlong {
            self.unknown = true;
            return;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let event = serde_json::from_slice::<Line>(line)
            .ok()
            .map(|line| line.event);
        match event.as_deref() {
            Some("runtime_started" | "runtime_stopped") => {}
            Some(event) if known(event).is_some() => {
                self.cause = self.cause.or(known(event));
            }
            _ => self.unknown = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CODES, Capture, LINE_LIMIT, READ_LIMIT, UNKNOWN, code, known};

    #[test]
    fn a_recorded_code_is_a_static_word_list_never_free_text() {
        assert!(CODES.iter().all(|value| code(value)));
        assert!(code("private_pipe_accept_failed"));
        for value in [
            "",
            "_failed",
            "9_failed",
            "Hcs_failed",
            "failed with 5",
            r"C:\ProgramData\Oblivion\vm.json",
            "{\"error\":1}",
            &"a".repeat(65),
        ] {
            assert!(!code(value), "{value}");
        }
    }

    fn capture(chunks: &[&[u8]]) -> Option<&'static str> {
        let mut capture = Capture::default();
        for chunk in chunks {
            capture.push(chunk);
        }
        capture.finish();
        capture.cause()
    }

    #[test]
    fn the_first_known_helper_failure_is_the_cause() {
        assert_eq!(
            capture(&[
                b"{\"event\":\"invalid_hcs_properties\"}\n",
                b"{\"event\":\"runtime_shutdown_unconfirmed\"}\n",
            ]),
            Some("invalid_hcs_properties")
        );
        // Events can arrive split across reads, with Windows line ends.
        assert_eq!(
            capture(&[
                b"{\"event\":\"runtime_started\"}\r\n{\"ev",
                b"ent\":\"runtime_auth_timeout\"}"
            ]),
            Some("runtime_auth_timeout")
        );
        // A normal run reports only its lifecycle.
        assert_eq!(
            capture(&[b"{\"event\":\"runtime_started\"}\n{\"event\":\"runtime_stopped\"}\n\n"]),
            None
        );
        assert_eq!(capture(&[]), None);
    }

    #[test]
    fn other_output_keeps_only_the_generic_code_never_its_text() {
        for output in [
            &b"thread 'main' panicked at C:\\Users\\person\\src\\hcs.rs:12\n"[..],
            b"{\"event\":\"C:\\\\ProgramData\\\\Oblivion\\\\S-1-5-21-1\\\\vm.json\"}\n",
            b"{\"event\":\"0123456789abcdef0123456789abcdef\"}\n",
            b"{\"event\":\"invalid_arguments\"}\n",
            b"{\"event\":\"hcs_create_failed\",\"document\":{\"Owner\":\"secret\"}}\n",
            b"{\"SystemType\":\"VirtualMachine\"}\n",
        ] {
            assert_eq!(capture(&[output]), Some(UNKNOWN));
        }
        // A known code after unrelated output still wins.
        assert_eq!(
            capture(&[b"noise\n{\"event\":\"hcs_start_failed\"}\n"]),
            Some("hcs_start_failed")
        );
    }

    #[test]
    fn reading_is_bounded_per_line_and_in_total() {
        let mut long = vec![b'a'; LINE_LIMIT * 4];
        long.extend_from_slice(b"{\"event\":\"hcs_create_failed\"}\n");
        // An overlong line is not parsed, even when it ends with an event.
        assert_eq!(capture(&[&long]), Some(UNKNOWN));
        let mut capture = Capture::default();
        capture.push(&vec![b'\n'; READ_LIMIT]);
        capture.push(b"{\"event\":\"hcs_create_failed\"}\n");
        capture.finish();
        assert_eq!(capture.cause(), None);
        assert!(capture.line.is_empty());
        let mut capture = Capture::default();
        capture.push(&vec![b'x'; READ_LIMIT * 2]);
        assert!(capture.line.len() <= LINE_LIMIT);
        assert_eq!(capture.read, READ_LIMIT);
    }

    #[test]
    fn known_codes_are_static_snake_case_and_unique() {
        for (index, code) in CODES.iter().enumerate() {
            assert_eq!(known(code), Some(*code));
            assert!(!CODES[..index].contains(code), "{code}");
            assert!(code.len() <= 64);
            assert!(
                code.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "{code}"
            );
        }
        assert_eq!(known("runtime_recovery_required"), None);
        assert_eq!(known("HCS_CREATE_FAILED"), None);
        assert_eq!(known(""), None);
    }
}
