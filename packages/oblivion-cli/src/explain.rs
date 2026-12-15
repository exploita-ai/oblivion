//! Plain-language text for the controller codes a person can act on.

/// The text to print for an error. The code stays at the end, so a report can
/// still be matched with the source. An unknown code is returned unchanged.
pub fn explain(error: &str) -> String {
    let text = match error {
        "volume_unlock_failed" | "family_unlock_failed" => {
            "Wrong password, or a damaged encrypted volume. Nothing was opened."
        }
        "safe_has_children" => {
            "Other Safes were created from this one. Delete them first."
        }
        "safe_already_exists" => {
            "This Safe is already in the archive. Nothing was replaced."
        }
        "agent_not_ready" => {
            "This Safe is not answering. Wait for the work inside it to finish, or close it and open it again."
        }
        "documents_not_ready" | "session_channel_failed" | "session_channel_unavailable" => {
            "This Safe did not finish starting, so it was closed. Open it again. Its files were not changed."
        }
        "vm_shutdown_timeout" => {
            "This Safe is not answering and could not close. Run oblivion lock to stop it and lock everything; unsaved work in it is lost."
        }
        "close_offline_safe_before_enabling_network" => {
            "This Safe was opened without a network device. Close it, then open it again with Tor or a proxy."
        }
        "gateway_start_failed" => {
            "The protected gateway failed to start. The Safe stayed offline."
        }
        "transport_change_blocked" => {
            "The new connection did not work, so this Safe is offline. Check the proxy address, user and password, or choose Tor, and set the network again."
        }
        "invalid_proxy_endpoint" => {
            "A Safe cannot use this address as a proxy. Give a SOCKS5 server's IPv4 address or hostname and a port from 1 to 65535."
        }
        "internal_proxy_endpoint" => {
            "This address leads inside Oblivion, to the Safe's gateway or to Oblivion's controller, not to this computer. For a proxy on this computer, give the computer's address on your local network, such as 192.168.1.20:1080, and let the proxy listen on it. See \"A proxy on your own computer\" in docs/CLI.md for Mac, Linux and Windows."
        }
        "network_rule_missing" => {
            "This Safe has no rule for that destination and port. Run oblivion network rule list --safe SAFE to see its rules."
        }
        "too_many_network_rules" => {
            "A Safe can have at most 128 network rules. Remove one with oblivion network rule remove, then retry."
        }
        "agent_starting" => "The agent in this Safe is still starting. Retry in a moment.",
        "gateway_not_ready" => "The protected connection timed out. The Safe stayed offline.",
        "safe_closed_before_agent_exit" => {
            "This Safe was closed or locked, so the agent in it stopped. The automatic lock is set with oblivion settings idle --safe-minutes MINUTES."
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
        "safe_must_be_closed" => "This Safe is open. Run oblivion close NAME first.",
        "output_exists" => "A file with this name already exists. Nothing was replaced. Choose another name.",
        "not_a_personal_backup" | "invalid_encrypted_volume" => {
            "This file is not a personal backup of a Safe. Nothing was imported."
        }
        "proxy_profile_not_found" => "There is no saved proxy with this name. Run oblivion proxy list.",
        "invalid_session_title" => "Choose a name of 1 to 80 characters, without spaces at the start or the end.",
        "invalid_idle_preferences" => "Use whole minutes from 0 to 1440. 0 turns that automatic lock off.",
        "general_not_open" => "Oblivion is locked. Run oblivion unlock first.",
        "general_already_exists" => "The encrypted archive already exists. Run oblivion unlock.",
        "controller_busy" | "runtime_busy" => {
            "Oblivion is finishing another operation. Retry in a moment."
        }
        "backing_recovery_required" => {
            "The disk that holds the encrypted archive needs a check before Oblivion can open again. Run oblivion repair-backing."
        }
        "backing_repair_not_required" => "The disk that holds the encrypted archive does not need a repair. Nothing was changed.",
        "backing_repair_unavailable" => {
            "This installation has no disk to repair: repair-backing is for desktop installations, not Oblivion Live. Nothing was changed."
        }
        "vm_start_failed" | "vm_start_timeout" => {
            "The Safe's virtual machine did not start. Nothing was changed."
        }
        // A path the person typed, not a code to report.
        "No such file or directory (os error 2)" => {
            return "There is no file or folder at this path. Nothing was changed.".into();
        }
        _ => return error.into(),
    };
    format!("{text} ({error})")
}

/// Text for the Windows launcher. Before installation finishes, a person acts
/// by running install.cmd, so these codes say that. Other codes keep the
/// shared text.
pub fn windows(error: &str) -> String {
    let text = match error {
        "broker_not_installed" | "runtime_not_installed" => {
            "Oblivion is not installed for this Windows user. Open the folder where you extracted the Oblivion ZIP and run install.cmd there."
        }
        "installation_pending" => {
            "Oblivion setup has not finished. Run install.cmd again from the same Oblivion folder to finish it."
        }
        "broker_service_maintenance" => {
            "An Oblivion installation, update or removal did not finish, so Oblivion cannot start. Run the same install.cmd, update or removal again to finish it."
        }
        "setup_installation_failed" | "setup_helper_exited" => {
            "Windows setup stopped before it finished. Run the same command again, for example install.cmd from the same Oblivion folder."
        }
        "setup_cancelled" => {
            "Setup was cancelled. Run the same command again to continue, for example install.cmd."
        }
        "setup_timeout" => {
            "Setup took too long and stopped. Run the same command again to continue, for example install.cmd."
        }
        "setup_review_interrupted" => {
            "Setup needs an answer typed in this terminal, so it stopped without enabling Hyper-V. Run install.cmd again in a terminal and type ENABLE when asked."
        }
        "windows_runtime_operation_not_implemented" => {
            "This runtime command is not available on Windows. Run oblivion --help to see the commands you can use."
        }
        _ => return explain(error),
    };
    format!("{text} ({error})")
}

/// Text for a Windows bundle folder that setup refused: the folder given to
/// install.cmd or runtime update, or the one a runtime command runs from.
/// `next` finishes the sentence "extract the ZIP again ... and", for example
/// "run install.cmd in the new folder". Any other error is returned unchanged.
pub fn windows_bundle(error: &str, next: &str) -> String {
    let text = match error {
        "private_runtime_file_required" | "untrusted_published_software_owner" => format!(
            "Other accounts on this PC can change files in this folder, so Oblivion will not use it. Extract the ZIP again as your normal Windows user into a new folder inside your own user folder, for example Downloads, and {next}."
        ),
        "regular_runtime_asset_required" => format!(
            "This folder contains a link, or files kept by a sync service such as OneDrive, so Oblivion will not use it. Extract the ZIP again into a new folder that is not synced, for example in Downloads, and {next}."
        ),
        "invalid_runtime_asset_path"
        | "runtime_asset_path_alias"
        | "runtime_directory_traverse_unavailable" => format!(
            "Oblivion cannot use a folder on a network location, a mapped drive or a path through a link. Extract the ZIP again into a new folder on this PC, for example in Downloads, and {next}."
        ),
        "desktop_bundle_unlisted_entry" | "runtime_inventory_limit" => format!(
            "This folder has files or folders that are not part of the Oblivion download. Extract the ZIP again into a new, empty folder and {next}."
        ),
        "desktop_bundle_file_missing"
        | "desktop_bundle_file_changed"
        | "desktop_bundle_checksum_failed"
        | "desktop_bundle_file_alias"
        | "desktop_bundle_file_invalid"
        | "desktop_bundle_manifest_limit"
        | "desktop_bundle_manifest_unavailable"
        | "desktop_bundle_read_failed"
        | "desktop_bundle_does_not_match_this_build"
        | "invalid_desktop_bundle"
        | "invalid_desktop_bundle_inventory" => format!(
            "Files in this folder are missing or differ from the Oblivion download. Download the ZIP again, check its checksum, extract it into a new, empty folder and {next}."
        ),
        "runtime_file_unavailable" | "runtime_asset_changed" => {
            "Oblivion could not read this folder. Check that it is the folder you extracted, wait until extraction has finished and close programs that use its files. Then try again.".into()
        }
        _ => return error.into(),
    };
    format!("{text} ({error})")
}

/// A copy that stopped before anything was published, in terms of the files the
/// person chose. Any other failure needs the recorded outcome of the operation.
pub fn file_copy(error: &str) -> Option<String> {
    let text = match error {
        "unsupported_source" => {
            "This selection contains a hard link, a special file or a symbolic link chosen directly. These cannot be copied."
        }
        "entry_limit" => {
            "This selection has more than 16,384 files and folders. Leave out folders such as node_modules."
        }
        "destination_exists" => {
            return Some("Something with this name already exists at the destination. Nothing was replaced. Choose another name with --name. (destination_exists)".into());
        }
        "insufficient_destination_space" => {
            return Some("There is not enough free space at the destination. Nothing was copied. (insufficient_destination_space)".into());
        }
        "source_not_found" => {
            return Some("A selected file or folder does not exist. Nothing was copied.".into());
        }
        "safe_full" => {
            return Some("This Safe is full. Nothing was copied. Delete files in it, or close it and make it larger with oblivion safe grow SAFE MIB. (safe_full)".into());
        }
        _ => return None,
    };
    Some(format!(
        "{text} Nothing was copied. You can also pack the folder into one file, for example with tar czf project.tgz project, and copy that. ({error})"
    ))
}

#[cfg(test)]
mod tests {
    use super::{explain, file_copy, windows, windows_bundle};

    #[test]
    fn windows_codes_before_installation_say_to_run_install_cmd() {
        assert_eq!(
            windows("broker_not_installed"),
            "Oblivion is not installed for this Windows user. Open the folder where you extracted the Oblivion ZIP and run install.cmd there. (broker_not_installed)"
        );
        assert_eq!(
            windows("runtime_not_installed"),
            windows("broker_not_installed").replace("broker_not", "runtime_not")
        );
        for code in [
            "installation_pending",
            "setup_installation_failed",
            "setup_helper_exited",
            "setup_cancelled",
            "setup_timeout",
            "setup_review_interrupted",
        ] {
            let text = windows(code);
            assert!(text.contains("install.cmd"), "{text}");
            assert!(text.ends_with(&format!("({code})")), "{text}");
        }
        assert!(windows("broker_service_maintenance").contains("did not finish"));
        assert!(windows("windows_runtime_operation_not_implemented").contains("oblivion --help"));
        // Shared codes keep their text; unknown ones stay unchanged.
        assert_eq!(windows("safe_not_found"), explain("safe_not_found"));
        assert_eq!(windows("broker_connect_failed"), "broker_connect_failed");
    }

    #[test]
    fn refused_windows_bundle_folders_say_how_to_extract_a_usable_one() {
        let install = "run install.cmd in the new folder";
        assert_eq!(
            windows_bundle("private_runtime_file_required", install),
            "Other accounts on this PC can change files in this folder, so Oblivion will not use it. Extract the ZIP again as your normal Windows user into a new folder inside your own user folder, for example Downloads, and run install.cmd in the new folder. (private_runtime_file_required)"
        );
        assert!(
            windows_bundle("untrusted_published_software_owner", "UPDATE")
                .contains("for example Downloads, and UPDATE.")
        );
        assert!(windows_bundle("regular_runtime_asset_required", install).contains("OneDrive"));
        assert!(windows_bundle("runtime_asset_path_alias", install).contains("network location"));
        assert!(
            windows_bundle("desktop_bundle_unlisted_entry", install).contains("new, empty folder")
        );
        for code in ["desktop_bundle_checksum_failed", "invalid_desktop_bundle"] {
            let text = windows_bundle(code, install);
            assert!(text.contains("check its checksum"), "{text}");
            assert!(text.ends_with(&format!("{install}. ({code})")), "{text}");
        }
        assert!(
            windows_bundle("runtime_file_unavailable", install)
                .ends_with("Then try again. (runtime_file_unavailable)")
        );
        // Codes from setup itself, not from the folder, stay unchanged.
        assert_eq!(
            windows_bundle("setup_cancelled", install),
            "setup_cancelled"
        );
        assert_eq!(windows_bundle("No such file", install), "No such file");
    }

    #[test]
    fn only_copies_that_published_nothing_are_explained() {
        assert!(file_copy("unsupported_source").unwrap().contains("Nothing was copied"));
        assert!(file_copy("destination_exists").unwrap().contains("--name"));
        assert!(file_copy("safe_full").unwrap().contains("oblivion safe grow"));
        assert!(file_copy("transfer_peer_failed").is_none());
        assert!(file_copy("interrupted").is_none());
    }

    #[test]
    fn known_codes_are_explained_and_other_errors_are_unchanged() {
        assert_eq!(
            explain("volume_unlock_failed"),
            "Wrong password, or a damaged encrypted volume. Nothing was opened. (volume_unlock_failed)"
        );
        assert_eq!(
            explain("session_channel_failed"),
            "This Safe did not finish starting, so it was closed. Open it again. Its files were not changed. (session_channel_failed)"
        );
        assert!(explain("backing_repair_unavailable").starts_with("This installation has no disk to repair"));
        assert!(explain("backing_repair_not_required").contains("Nothing was changed"));
        assert!(explain("backing_recovery_required").contains("oblivion repair-backing"));
        assert!(explain("network_rule_missing").contains("oblivion network rule list"));
        assert!(explain("internal_proxy_endpoint").contains("local network"));
        assert_eq!(explain("Password entry cancelled"), "Password entry cancelled");
        assert_eq!(explain("mount_check_failed"), "mount_check_failed");
        assert_eq!(
            explain("No such file or directory (os error 2)"),
            "There is no file or folder at this path. Nothing was changed."
        );
    }
}
