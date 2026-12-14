//! Plain-language text for the controller codes a person can act on.

/// The text to print for an error. The code stays at the end, so a report can
/// still be matched with the source. An unknown code is returned unchanged.
pub fn explain(error: &str) -> String {
    let text = match error {
        "volume_unlock_failed" => {
            "Wrong password, or a damaged encrypted volume. Nothing was opened."
        }
        "agent_not_ready" => {
            "This Safe is not answering. Wait for the work inside it to finish, or close it and open it again."
        }
        "vm_shutdown_timeout" => {
            "This Safe is not answering and could not close. Run oblivion lock to stop it and lock everything; unsaved work in it is lost."
        }
        "gateway_start_failed" => {
            "The protected gateway failed to start. The Safe stayed offline."
        }
        "gateway_not_ready" => "The protected connection timed out. The Safe stayed offline.",
        "safe_closed_before_agent_exit" => {
            "The Safe closed before the agent could report its exit."
        }
        "insufficient_ephemeral_storage" => {
            "The controller has insufficient RAM-only storage for another Safe. Close an unused RAM-only Safe and retry."
        }
        "insufficient_session_memory"
        | "insufficient_gateway_memory"
        | "insufficient_family_memory"
        | "insufficient_ephemeral_memory" => {
            "There is not enough memory to open another Safe. Close one you are not using and retry."
        }
        "insufficient_space" => "The encrypted archive has no room for this Safe.",
        "safe_not_found" => "There is no Safe with this ID. Run oblivion status to list your Safes.",
        "general_not_open" => "Oblivion is locked. Run oblivion unlock first.",
        "general_already_exists" => "The encrypted archive already exists. Run oblivion unlock.",
        "controller_busy" | "runtime_busy" => {
            "Oblivion is finishing another operation. Retry in a moment."
        }
        "vm_start_failed" | "vm_start_timeout" => {
            "The Safe's virtual machine did not start. Nothing was changed."
        }
        _ => return error.into(),
    };
    format!("{text} ({error})")
}

#[cfg(test)]
mod tests {
    use super::explain;

    #[test]
    fn known_codes_are_explained_and_other_errors_are_unchanged() {
        assert_eq!(
            explain("volume_unlock_failed"),
            "Wrong password, or a damaged encrypted volume. Nothing was opened. (volume_unlock_failed)"
        );
        assert_eq!(explain("Password entry cancelled"), "Password entry cancelled");
        assert_eq!(explain("mount_check_failed"), "mount_check_failed");
    }
}
