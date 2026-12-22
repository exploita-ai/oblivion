//! Plain-language text for the controller codes a person can act on.

/// The text to print for an error. The code stays at the end, so a report can
/// still be matched with the source. An unknown code is returned unchanged.
pub fn explain(error: &str) -> String {
    let text = match error {
        // std::io's text for a connection that closed before a whole reply,
        // and the Windows code for the same.
        "failed to fill whole buffer"
        | "controller_channel_closed"
        // The controller's socket closed: Linux, then macOS.
        | "Connection reset by peer (os error 104)"
        | "Connection reset by peer (os error 54)"
        | "Broken pipe (os error 32)" => {
            return "Oblivion was locked or stopped before it answered, so this command ended. Run oblivion status, unlock or start Oblivion as it says, then run the command again.".into();
        }
        "invalid_path" => {
            "This path cannot be used: Oblivion needs a path of plain characters that names a file or folder inside a folder. Check the path, then try again."
        }
        "invalid_selection_path" => {
            "A selected path cannot be used: it is empty, too long, or contains .., an empty part or a character Oblivion does not copy. Nothing was copied. Paths in a Safe start with workspace/ or imports/."
        }
        "invalid_activity_request" => {
            "oblivion activity is for the Oblivion manager, which uses it to report that you are working. There is nothing to run by hand."
        }
        "native_filesystem_operation_failed" => {
            "Windows refused a file or folder operation that Oblivion needed. The item may be missing, in use by another program, or named in a way Windows cannot open (such as CON, or a name ending in a dot or a space). Close programs that use it, check the path and its names, then try again."
        }
        "pending_session_growth" | "session_growth_pending" => {
            "An earlier attempt to make this Safe larger did not finish, and its unfinished copy is still in the archive. Lock Oblivion and unlock it again: unlocking removes that copy. Then retry."
        }
        "share_unlock_failed" => {
            "Wrong Share password, or this file is not an Oblivion Share. Nothing was imported."
        }
        "share_damaged" => {
            "This Share file is damaged or incomplete: part of it could not be decrypted. Nothing was imported. Ask for the file again."
        }
        "volume_unlock_failed" | "family_unlock_failed" => {
            "Wrong password, or a damaged encrypted volume. Nothing was opened."
        }
        "destination_not_controlled" => {
            "Oblivion writes only into a folder that belongs to your account (or to Administrators) and that other accounts cannot change. Nothing was written. Choose a folder in your home folder, such as Documents or Downloads."
        }
        "runtime_not_installed" => {
            "Oblivion is not set up for this account. Run oblivion init. If you removed it with oblivion runtime uninstall, install Oblivion again: your encrypted Safes were kept."
        }
        "safe_has_children" => {
            "Other Safes were created from this one. Delete them first."
        }
        "safe_already_exists" => {
            "This Safe is already in the archive. Nothing was replaced."
        }
        "family_password_recovery_required" => {
            "A password change for this Safe did not finish, so Oblivion keeps it and the Safes that share its password closed. Nothing was done. Run oblivion safe password status, then finish the change with oblivion safe password recover TRANSACTION --complete, or undo it with --rollback."
        }
        "backup_active" => {
            "A personal backup or restore of this Safe is running or starting. Wait for it to finish: one stopped while it was starting lets go of the Safe within two minutes. oblivion backup status lists them."
        }
        "agent_not_ready" => {
            "This Safe is not answering. Wait for the work inside it to finish, or close it and open it again."
        }
        // The documents_* codes say where the start stopped, for a report.
        "documents_not_ready"
        | "documents_guest_not_ready"
        | "documents_vault_failed"
        | "documents_channel_closed"
        | "documents_vm_exited"
        | "documents_vm_paused"
        | "documents_vm_io_error"
        | "documents_vm_failed"
        | "session_channel_failed"
        | "session_channel_unavailable" => {
            "This Safe did not finish starting, so it was closed. Its files were not changed. Open it again. If it stops again, the Safe may be full: make it larger with oblivion safe grow SAFE MIB."
        }
        "vm_shutdown_timeout" => {
            "This Safe is not answering and could not close. Run oblivion lock to stop it and lock everything; unsaved work in it is lost."
        }
        "close_offline_safe_before_enabling_network" => {
            "This Safe was opened without a network device. Close it with oblivion close SAFE, then open it online: oblivion shell --safe SAFE --policy open-internet."
        }
        "gateway_start_failed" => {
            "The protected gateway failed to start. The Safe stayed offline."
        }
        "proxy_login_refused" => {
            "The proxy refused the user name or password, so this Safe did not go online. Check them, then run the same command again with the right ones."
        }
        "transport_change_blocked" => {
            "The new connection did not work, so this Safe is offline. Check the proxy address, user and password, or choose Tor, and set the network again."
        }
        "tor_change_timeout" => {
            "Tor did not connect in time, so this Safe is offline. Try again in a minute. If it fails again, close the Safe, open it again and run oblivion network set --safe SAFE --tor again."
        }
        // W-503: any other failure of a change to Tor; only its deadline is a timeout.
        "tor_change_failed" => {
            "Tor could not finish the change, so this Safe is offline. Try again. If it fails again, close the Safe, open it again and run oblivion network set --safe SAFE --tor again."
        }
        // W-503: every close or lock that returns this code has finished.
        "locked_without_tor_state" => {
            "Everything was closed as asked, and the Safe's files are not affected. Only the last save of Tor's state (the entry relays the Safe remembers) was not confirmed, because its network gateway stopped first, so the Safe keeps the state it saved earlier. Nothing needs repair: open the Safe again when you need it."
        }
        "proxy_not_answering" => {
            "The proxy accepted the connection but did not answer, so this Safe did not go online. Check that the address and port are those of a running SOCKS5 proxy, then try again, or choose Tor."
        }
        "ram_safe_opened_offline" => {
            "This RAM-only Safe was started without a network device, and closing it discards it. Start a new one with network access: oblivion run --ephemeral --policy open-internet AGENT."
        }
        "invalid_proxy_endpoint" => {
            "A Safe cannot use this address as a proxy. Give a SOCKS5 server's IPv4 address or hostname and a port from 1 to 65535."
        }
        "internal_proxy_endpoint" => {
            "This address leads inside Oblivion, to the Safe's gateway or to Oblivion's controller, not to this computer. For a proxy on this computer, give the computer's address on your local network, such as 192.168.1.20:1080, and let the proxy listen on it. See \"A proxy on your own computer\" in docs/CLI.md for Mac, Linux and Windows."
        }
        "invalid_proxy_authentication" => {
            "The proxy user name and password must each have 1 to 255 characters, without line breaks. Check both and retry."
        }
        "network_rule_missing" => {
            "This Safe has no rule for that destination and port. Run oblivion network rule list --safe SAFE to see its rules."
        }
        "too_many_network_rules" => {
            "A Safe can have at most 128 network rules. Remove one with oblivion network rule remove, then retry."
        }
        "agent_starting" => "The agent in this Safe is still starting. Retry in a moment.",
        "gateway_not_ready" => {
            "The protected connection timed out. The Safe stayed offline. If it uses a proxy, check its address, user name and password with oblivion network set."
        }
        "safe_closed_before_agent_exit" => {
            "This Safe was closed, or Oblivion was locked or stopped, so the agent in it stopped. If you did none of these, the automatic lock did: oblivion settings idle shows its timers."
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
        "insufficient_space" => {
            "The encrypted archive has no room for this Safe. Nothing was created. Delete a Safe you no longer need, then try again."
        }
        // W-301: the maintenance guest could not check or enlarge the copy.
        "session_resize_failed"
        | "session_filesystem_check_failed"
        | "session_filesystem_resize_failed"
        | "session_resize_incomplete" => {
            "Oblivion could not make this Safe larger. The Safe is unchanged and its unfinished copy was removed. Try again; if it fails again, report the code below."
        }
        "session_growth_only" => {
            "A Safe can only grow. Choose more MiB than it has now. Nothing was changed."
        }
        "insufficient_growth_space" => {
            "The encrypted archive has no room to make this Safe larger. Nothing was changed."
        }
        "insufficient_restore_space" => {
            "The encrypted archive has no room to restore this backup. Nothing was imported."
        }
        "insufficient_import_space" => {
            "The encrypted archive has no room for the Safes in this Share. Nothing was imported. Delete a Safe you no longer need, then import the Share again."
        }
        "safe_not_found" => "There is no Safe with this ID. Run oblivion status to list your Safes.",
        "safe_must_be_closed" => {
            "A Safe that this needs is open. oblivion safes shows which Safes are open; close it with oblivion close and its name, then retry."
        }
        "output_exists" => "A file with this name already exists. Nothing was replaced. Choose another name.",
        "invalid_session_size" => {
            "A Safe holds from 128 to 1048576 MiB. A backup of another size is incomplete or damaged."
        }
        "not_a_personal_backup" | "invalid_encrypted_volume" => {
            "This file is not a personal backup of a Safe. Nothing was imported."
        }
        "proxy_profile_not_found" => "There is no saved proxy with this name. Run oblivion proxy list.",
        "invalid_proxy_profile_name" => {
            "Choose a proxy name of 1 to 64 characters, without / or \\ and without spaces at the start or the end."
        }
        "invalid_session_title" => {
            "Choose a name of 1 to 80 characters, without spaces at the start or the end and without control or text-direction characters."
        }
        "invalid_idle_preferences" => "Use whole minutes from 0 to 1440. 0 turns that automatic lock off.",
        "general_not_open" => "Oblivion is locked. Run oblivion unlock first.",
        "general_already_exists" => "The encrypted archive already exists. Run oblivion unlock.",
        "controller_busy" | "runtime_busy" => {
            "Oblivion is finishing another operation. Retry in a moment."
        }
        "runtime_socket_still_active" => {
            "Oblivion could not confirm that its runtime sockets have closed. No sockets were removed. Wait a moment, then run oblivion runtime recover again."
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
        // The last folder or the file is opened without following a symbolic
        // link: macOS reports ENOTDIR for a linked folder, Linux ELOOP.
        "Not a directory (os error 20)"
        | "Too many levels of symbolic links (os error 40)"
        | "Too many levels of symbolic links (os error 62)" => {
            return "The folder or file at the end of this path is a symbolic link or not a folder, and Oblivion does not follow links. Give its real path: on macOS, /private/tmp instead of /tmp. Nothing was changed.".into();
        }
        "share_passphrase_too_short" => {
            "A Share password has at least 16 characters, so this is not the password of a Share. Nothing was changed."
        }
        "share_root_not_allowed" => {
            "Only paths under workspace or imports can be shared. Nothing was shared."
        }
        "invalid_portable_chat_identity" => {
            "That is not a conversation ID: use one that the Share review shows. Nothing was shared."
        }
        "runtime_not_answering" => {
            "Oblivion is running, but its controller VM has not answered for two minutes. This command was not sent, and open Safes may still be open. Try again. If it still does not answer, run oblivion runtime stop, then oblivion runtime recover."
        }
        "remote_control_failed" => {
            "Oblivion did not receive a reply from its controller. If you were changing something, check its state before trying again."
        }
        "guest_control_unavailable" => {
            "Oblivion could not reach its controller VM: it was stopped or is stopping, so this command ended. Run oblivion status, start or unlock Oblivion as it says, then run the command again."
        }
        "transfer_active" => {
            "A file copy, Share or backup is still running. Wait for it to finish, or stop it, then try again. Nothing was changed."
        }
        "share_import_pending" => {
            "An earlier import of a Share did not finish. Run oblivion share imports to see it, and oblivion share discard ID to remove it, then import again. Nothing was imported."
        }
        "safe_not_agent_created" => {
            "This Safe was not created by an agent, so it has no saved task. Nothing was changed."
        }
        "desktop_installation_busy" => {
            "Another Oblivion command is preparing or changing the installed software. Wait for it to finish, then try again."
        }
        "desktop_bundle_checksum_failed"
        | "desktop_bundle_file_changed"
        | "desktop_bundle_file_missing"
        | "desktop_bundle_unlisted_file"
        | "desktop_bundle_unlisted_directory"
        | "desktop_bundle_inventory_limit"
        | "desktop_bundle_manifest_limit"
        | "unsafe_desktop_bundle_file"
        | "invalid_desktop_bundle_path" => {
            "Files in this folder are missing, were added or differ from the Oblivion download, so nothing was installed. Download Oblivion again, extract it into a new, empty folder, then run the same command with that folder."
        }
        "unsupported_desktop_bundle_platform" => {
            "This Oblivion download is for another kind of computer, so nothing was installed. Download the one for this computer."
        }
        "invalid_share_id" => {
            "Use the 32-character ID that oblivion share imports shows. Nothing was changed."
        }
        _ => return error.into(),
    };
    format!("{text} ({error})")
}

/// Why the Windows controller VM did not start, for each static code the
/// runtime helper and supervisor report (`oblivion_native_windows::failure`).
/// Each reason is a full sentence; the caller adds what to do next.
pub fn controller_start(code: &str) -> Option<&'static str> {
    Some(match code {
        "hcs_nested_virtualization_required" => {
            "Hyper-V cannot run it on this PC. If Windows itself runs in a virtual machine, turn on nested virtualization for that machine."
        }
        "hcs_capabilities_unavailable"
        | "hcs_capabilities_missing"
        | "invalid_hcs_capabilities" => {
            "Windows did not report what Hyper-V supports on this PC. Check that Hyper-V is turned on and Windows is up to date."
        }
        "hcs_create_failed" | "hcs_create_handle_missing" => {
            "Windows refused to create it. Check that Hyper-V is turned on, virtualization is enabled in the PC's firmware settings and Windows is up to date."
        }
        "hcs_start_failed" => {
            "Windows created it but could not start it. Close programs that use a lot of memory, and check that virtualization is enabled in the PC's firmware settings."
        }
        // W-501: these are queries that Windows did not answer, never a
        // description. A VM ended from outside Oblivion, which no longer
        // answers either, has its own code.
        "hcs_properties_failed"
        | "hcs_properties_missing"
        | "hcs_inventory_failed"
        | "hcs_inventory_missing" => {
            "Windows did not answer when Oblivion asked about it. Restarting Windows can help."
        }
        "invalid_hcs_properties"
        | "invalid_hcs_reply"
        | "hcs_reply_too_large"
        | "hcs_runtime_id_missing"
        | "invalid_hcs_runtime_id"
        | "invalid_hcs_inventory" => {
            "Windows described it in a way this version of Oblivion does not accept. An update of Oblivion or of Windows may be needed."
        }
        "hcs_runtime_identity_changed" => {
            "Windows reported a different VM than the one Oblivion started, so Oblivion stopped using it."
        }
        "hcs_operation_timeout" => "Hyper-V did not answer in time. Restarting Windows can help.",
        "hcs_operation_unavailable" => {
            "The Hyper-V compute service is not available. Check that Hyper-V is turned on, then restart Windows."
        }
        "hcs_system_already_exists"
        | "hcn_runtime_resources_exist"
        | "runtime_resources_require_recovery" => {
            "Windows still holds the VM, network or file access of an earlier start."
        }
        "hcn_private_subnet_unavailable" => {
            "Windows has no free private network range for it. Disconnect VPNs and remove virtual networks you no longer use."
        }
        "hcn_network_creation_unconfirmed"
        | "hcn_network_inventory_failed"
        | "hcn_route_inventory_failed"
        | "hcn_prefix_inventory_too_large"
        | "invalid_hcn_response"
        | "hcn_response_too_large"
        | "hcn_reply_too_large"
        | "invalid_hcn_properties"
        | "hcn_object_query_failed"
        | "hcn_owned_object_missing" => {
            "Windows could not set up its private network. Restarting Windows can help."
        }
        "runtime_vm_access_grant_failed" => "Windows did not let it use its disk and boot files.",
        "runtime_auth_timeout" => {
            "It started but did not answer Oblivion in time. A busy PC can cause this: close programs that use a lot of memory or processor time."
        }
        "runtime_ready_timeout" => {
            "It ran but did not become ready within six and a half minutes, so Oblivion stopped it."
        }
        "runtime_auth_provision_failed" => {
            "Oblivion could not prepare the private key it uses to talk to it."
        }
        "runtime_guest_not_running" => "It stopped by itself while it was starting.",
        // The launcher says what Linux says after kill -9 instead, with the
        // repair when the storage needs it (W-501). This is for the paths
        // that name the cause, such as setup.
        "runtime_vm_stopped_unexpectedly" => {
            "It stopped while it was running, without Oblivion asking it to, for example because it was ended from outside Oblivion."
        }
        "runtime_control_authentication_failed" => {
            "It did not prove that it is the Oblivion controller, so Oblivion stopped it."
        }
        "runtime_shutdown_unconfirmed" => "It did not confirm that it stopped.",
        "runtime_helper_start_failed" => "Windows did not let the Oblivion VM helper start.",
        "runtime_worker_failed"
        | "runtime_worker_start_failed"
        | "runtime_worker_cleanup_unconfirmed" => {
            "A part of the Oblivion VM helper stopped working."
        }
        "runtime_helper_failed" => "The Oblivion VM helper stopped without giving a reason.",
        "supervisor_request_failed" => "Oblivion could not send a request to its VM supervisor.",
        "supervisor_reply_failed" => "Its VM supervisor stopped answering Oblivion.",
        "invalid_supervision_request" => {
            "Its VM supervisor refused a request it did not expect."
        }
        "runtime_control_unavailable" => "Oblivion could not reach it to stop it cleanly.",
        "runtime_control_rejected" => "It refused a request Oblivion sent while starting or stopping it.",
        "runtime_control_closed" => "It closed the connection before answering Oblivion.",
        "runtime_control_timeout" => "It did not answer Oblivion in time.",
        "runtime_busy" => "It was still busy when Oblivion asked it to stop.",
        "supervision_journal_write_failed" | "supervision_journal_unavailable" => {
            "Its VM supervisor could not save its state on this PC."
        }
        "runtime_process_observation_failed" => {
            "Its VM supervisor could not check the Oblivion VM helper."
        }
        "private_pipe_cancellation_failed" => {
            "Windows did not close one of its private connections."
        }
        "supervisor_failed" => "Its VM supervisor stopped on an unexpected error.",
        _ => return None,
    })
}

fn controller_failure(code: &str, next: &str) -> Option<String> {
    controller_start(code)
        .map(|reason| format!("The controller VM could not start: {reason} {next} ({code})"))
}

/// A recorded failure, from its start or from its stop: either way the next
/// step is recovery.
fn controller_recovery(code: &str) -> Option<String> {
    controller_start(code).map(|reason| {
        format!(
            "The controller VM needs recovery: {reason} Run oblivion runtime recover, then try again. ({code})"
        )
    })
}

/// A first start that failed during install.cmd. Setup keeps the unfinished
/// installation; `cleaned` says it already removed what the attempt created.
pub fn windows_setup_start(code: &str, cleaned: bool) -> String {
    let next = if cleaned {
        r"Setup removed the VM, network and file access of this attempt. Run install.cmd again to retry, or run .\bin\oblivion.exe runtime uninstall in this folder to remove the unfinished installation."
    } else {
        r"Setup could not yet remove everything this attempt created. Restart Windows, then run install.cmd again to finish that and retry, or run .\bin\oblivion.exe runtime uninstall in this folder to remove the unfinished installation."
    };
    controller_failure(code, next).unwrap_or_else(|| windows(code))
}

/// A setup command (install.cmd, update, uninstall) that stopped on a
/// controller VM code while reconciling an earlier start.
pub fn windows_setup(code: &str) -> String {
    controller_failure(
        code,
        "Restart Windows, then run the same command again, for example install.cmd from the same Oblivion folder.",
    )
    .unwrap_or_else(|| windows(code))
}

/// Text for the Windows launcher. Before installation finishes, a person acts
/// by running install.cmd, so these codes say that. Other codes keep the
/// shared text.
pub fn windows(error: &str) -> String {
    if let Some(text) = controller_recovery(error) {
        return text;
    }
    let text = match error {
        "broker_not_installed" | "runtime_not_installed" => {
            "Oblivion is not installed for this Windows user. Open the folder where you extracted the Oblivion ZIP and run install.cmd there."
        }
        "installation_pending" => {
            r"Oblivion setup has not finished. Run install.cmd again from the same Oblivion folder to finish it, or run .\bin\oblivion.exe runtime uninstall there to remove the unfinished installation."
        }
        "installation_discard_incomplete" => {
            "The unfinished Oblivion installation could not be removed completely. Close Oblivion programs, then run the same command again, for example install.cmd."
        }
        "runtime_recovery_required" => {
            "The controller VM stopped unexpectedly, so Oblivion must first check what it left in Windows. Run oblivion runtime recover, then try again."
        }
        "runtime_vhdx_information_unavailable" => {
            "Windows is still using Oblivion's encrypted disk, so Oblivion could not check it yet. Nothing was changed. Wait a minute, then run the same command again."
        }
        "runtime_disk_grow_failed" => {
            "Windows could not enlarge the runtime disk. The encrypted archive in it was not changed. Run the same command again; if it fails again, restart Windows and retry."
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
        // The sender checks each file against the reviewed plan as it reads
        // it; the Safe publishes nothing that does not match the whole plan.
        "source_changed" => {
            return Some("A selected file changed while Oblivion copied it, so the copy stopped. Nothing was copied. Copy it again once nothing writes to that file any more. (source_changed)".into());
        }
        "destination_not_controlled" => {
            return Some("Oblivion copies only into a folder that belongs to your account (or to Administrators) and that other accounts cannot change. Nothing was copied. Choose a folder in your home folder, such as Documents or Downloads. (destination_not_controlled)".into());
        }
        "safe_full" => {
            return Some("This Safe is full. Nothing was copied. Delete files in it, or make it larger while it stays open with oblivion safe grow SAFE MIB. (safe_full)".into());
        }
        "copy_in_progress" => {
            return Some("Another file copy into this Safe is still running. Nothing was copied. Wait until it finishes, then run the command again. (copy_in_progress)".into());
        }
        "destination_busy" => {
            return Some("Another export into this folder is still running. Nothing was exported. Wait until it finishes, or choose another folder. (destination_busy)".into());
        }
        _ => return None,
    };
    Some(format!(
        "{text} Nothing was copied. You can also pack the folder into one file, for example with tar czf project.tgz project, and copy that. ({error})"
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        controller_start, explain, file_copy, windows, windows_bundle, windows_setup,
        windows_setup_start,
    };

    /// The codes `oblivion_native_windows::failure::CODES` lists, which this
    /// crate builds only for Windows. tests/windows.rs checks that list there.
    const START_FAILURES: &[&str] = &[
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
        "runtime_vm_stopped_unexpectedly",
        "runtime_control_authentication_failed",
        "runtime_shutdown_unconfirmed",
        "runtime_ready_timeout",
        "runtime_helper_start_failed",
        "runtime_worker_failed",
        "runtime_worker_start_failed",
        "runtime_worker_cleanup_unconfirmed",
        "runtime_helper_failed",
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
        "supervisor_failed",
    ];

    #[test]
    fn every_controller_start_failure_has_a_plain_reason_and_a_next_step() {
        for code in START_FAILURES {
            let reason = controller_start(code).unwrap_or_else(|| panic!("{code}"));
            assert!(reason.ends_with('.') && !reason.contains(code), "{reason}");
            let text = windows(code);
            assert!(
                text.starts_with("The controller VM needs recovery: "),
                "{text}"
            );
            assert!(
                text.ends_with(&format!(
                    "Run oblivion runtime recover, then try again. ({code})"
                )),
                "{text}"
            );
            assert!(windows_setup(code).contains("same command again"));
            for cleaned in [true, false] {
                let text = windows_setup_start(code, cleaned);
                assert!(text.contains("install.cmd again"), "{text}");
                assert!(
                    text.contains(r".\bin\oblivion.exe runtime uninstall"),
                    "{text}"
                );
                assert!(text.ends_with(&format!("({code})")), "{text}");
            }
        }
        assert_eq!(
            windows("invalid_hcs_properties"),
            "The controller VM needs recovery: Windows described it in a way this version of Oblivion does not accept. An update of Oblivion or of Windows may be needed. Run oblivion runtime recover, then try again. (invalid_hcs_properties)"
        );
        // W-501: a query Windows did not answer is not a description.
        assert_eq!(
            windows("hcs_properties_failed"),
            "The controller VM needs recovery: Windows did not answer when Oblivion asked about it. Restarting Windows can help. Run oblivion runtime recover, then try again. (hcs_properties_failed)"
        );
        assert!(windows("runtime_recovery_required").contains("oblivion runtime recover"));
        assert!(windows("runtime_vhdx_information_unavailable").contains("Wait a minute, then run the same command again."));
        assert!(windows("runtime_disk_grow_failed").contains("Run the same command again"));
        assert!(windows("runtime_disk_grow_failed").ends_with("(runtime_disk_grow_failed)"));
        assert!(explain("runtime_not_installed").starts_with("Oblivion is not set up"));
        assert!(windows("destination_not_controlled").ends_with("(destination_not_controlled)"));
        assert!(explain("destination_not_controlled").contains("Nothing was written."));
        assert!(explain("runtime_not_installed").ends_with("(runtime_not_installed)"));
        assert!(
            explain("invalid_proxy_profile_name").starts_with("Choose a proxy name of 1 to 64")
        );
        // Other setup codes keep their own text.
        assert_eq!(windows_setup("setup_timeout"), windows("setup_timeout"));
        assert_eq!(
            windows_setup_start("setup_timeout", true),
            windows("setup_timeout")
        );
        assert!(controller_start("broker_operation_failed").is_none());
        assert!(controller_start("runtime_recovery_required").is_none());
    }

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
            "installation_discard_incomplete",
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
        assert!(file_copy("copy_in_progress").unwrap().contains("Wait until it finishes"));
        assert!(file_copy("destination_busy").unwrap().contains("Nothing was exported"));
        let changed = file_copy("source_changed").unwrap();
        assert!(
            changed.contains("changed while Oblivion copied it"),
            "{changed}"
        );
        assert!(changed.contains("Nothing was copied.") && !changed.contains("confirmed"));
        assert!(file_copy("transfer_peer_failed").is_none());
        assert!(file_copy("interrupted").is_none());
    }

    #[test]
    fn a_stop_and_raw_path_and_filesystem_codes_say_what_happened() {
        let stopped = explain("failed to fill whole buffer");
        assert!(stopped.starts_with("Oblivion was locked or stopped before it answered"));
        assert!(stopped.contains("unlock or start Oblivion as it says, then run the command again"));
        for code in [
            "invalid_path",
            "invalid_selection_path",
            "invalid_activity_request",
            "native_filesystem_operation_failed",
        ] {
            let text = explain(code);
            assert!(text.ends_with(&format!(". ({code})")), "{text}");
            assert!(text.len() > code.len() + 40, "{text}");
        }
        let windows = windows("native_filesystem_operation_failed");
        assert!(windows.contains("in use by another program"));
    }

    #[test]
    fn known_codes_are_explained_and_other_errors_are_unchanged() {
        assert!(explain("family_password_recovery_required").starts_with("A password change for this Safe did not finish"));
        assert!(explain("backup_active").ends_with("oblivion backup status lists them. (backup_active)"));
        assert_eq!(
            explain("volume_unlock_failed"),
            "Wrong password, or a damaged encrypted volume. Nothing was opened. (volume_unlock_failed)"
        );
        assert_eq!(
            explain("session_channel_failed"),
            "This Safe did not finish starting, so it was closed. Its files were not changed. Open it again. If it stops again, the Safe may be full: make it larger with oblivion safe grow SAFE MIB. (session_channel_failed)"
        );
        let paused = explain("documents_vm_paused");
        assert!(paused.starts_with("This Safe did not finish starting, so it was closed."));
        assert!(paused.ends_with("(documents_vm_paused)"));
        assert!(explain("backing_repair_unavailable").starts_with("This installation has no disk to repair"));
        assert!(explain("backing_repair_not_required").contains("Nothing was changed"));
        assert!(explain("backing_recovery_required").contains("oblivion repair-backing"));
        assert!(explain("network_rule_missing").contains("oblivion network rule list"));
        assert!(explain("internal_proxy_endpoint").contains("local network"));
        assert!(explain("tor_change_timeout").starts_with("Tor did not connect in time"));
        assert!(explain("tor_change_timeout").contains("close the Safe, open it again and run oblivion network set --safe SAFE --tor again."));
        // W-503: a change that failed early is not called a timeout.
        assert_eq!(
            explain("tor_change_failed"),
            "Tor could not finish the change, so this Safe is offline. Try again. If it fails again, close the Safe, open it again and run oblivion network set --safe SAFE --tor again. (tor_change_failed)"
        );
        // W-503: a finished close said only the raw code.
        let closed = explain("locked_without_tor_state");
        assert!(closed.starts_with("Everything was closed as asked") && closed.contains("Nothing needs repair: open the Safe again"), "{closed}");
        assert!(closed.ends_with("(locked_without_tor_state)"), "{closed}");
        assert!(explain("proxy_not_answering").contains("did not answer"));
        assert!(explain("ram_safe_opened_offline").contains("oblivion run --ephemeral"));
        assert!(explain("proxy_login_refused").starts_with("The proxy refused the user name or password, so this Safe did not go online."));
        assert!(explain("transfer_active").starts_with("A file copy, Share or backup is still running."));
        assert!(explain("runtime_not_answering").contains("This command was not sent, and open Safes may still be open"));
        assert!(explain("remote_control_failed").contains("check its state before trying again"));
        assert!(explain("controller_channel_closed").starts_with("Oblivion was locked or stopped before it answered"));
        assert!(explain("share_passphrase_too_short").contains("not the password of a Share"));
        assert!(explain("share_root_not_allowed").starts_with("Only paths under workspace or imports"));
        assert!(explain("invalid_portable_chat_identity").contains("Share review"));
        assert!(explain("share_import_pending").contains("oblivion share discard ID"));
        assert!(explain("safe_not_agent_created").starts_with("This Safe was not created by an agent"));
        assert!(explain("desktop_installation_busy").contains("Wait for it to finish, then try again"));
        for code in ["desktop_bundle_checksum_failed", "desktop_bundle_unlisted_file"] {
            assert!(explain(code).contains("so nothing was installed"), "{code}");
        }
        assert!(explain("insufficient_restore_space").contains("Nothing was imported"));
        let import = explain("insufficient_import_space");
        assert!(
            import.contains("no room for the Safes in this Share"),
            "{import}"
        );
        assert!(
            import.contains("Nothing was imported. Delete a Safe"),
            "{import}"
        );
        // Closing a Safe by hand is not blamed on the automatic lock.
        let stopped = explain("safe_closed_before_agent_exit");
        assert!(
            stopped.contains("If you did none of these, the automatic lock did"),
            "{stopped}"
        );
        let open = explain("safe_must_be_closed");
        assert!(
            open.contains("oblivion safes") && !open.contains("NAME"),
            "{open}"
        );
        assert_eq!(
            explain("invalid_proxy_authentication"),
            "The proxy user name and password must each have 1 to 255 characters, without line breaks. Check both and retry. (invalid_proxy_authentication)"
        );
        assert_eq!(
            explain("invalid_session_size"),
            "A Safe holds from 128 to 1048576 MiB. A backup of another size is incomplete or damaged. (invalid_session_size)"
        );
        assert_eq!(explain("Password entry cancelled"), "Password entry cancelled");
        assert_eq!(explain("mount_check_failed"), "mount_check_failed");
        assert_eq!(
            explain("No such file or directory (os error 2)"),
            "There is no file or folder at this path. Nothing was changed."
        );
        for linked in [
            "Not a directory (os error 20)",
            "Too many levels of symbolic links (os error 40)",
            "Too many levels of symbolic links (os error 62)",
        ] {
            assert!(explain(linked).contains("/private/tmp instead of /tmp"));
        }
    }

    #[test]
    fn a_refused_name_says_which_characters_are_not_allowed() {
        let text = explain("invalid_session_title");
        assert!(text.contains("1 to 80 characters"), "{text}");
        assert!(
            text.contains("without control or text-direction characters"),
            "{text}"
        );
        assert!(oblivion_wire::session_title::validate("a\u{202e}b").is_err());
    }

    #[test]
    fn a_failed_resize_says_the_safe_is_unchanged() {
        for code in [
            "session_resize_failed",
            "session_filesystem_check_failed",
            "session_filesystem_resize_failed",
            "session_resize_incomplete",
        ] {
            assert!(explain(code).contains("The Safe is unchanged"), "{code}");
            assert!(explain(code).ends_with(&format!("({code})")), "{code}");
        }
    }

    #[test]
    fn an_unfinished_growth_says_that_unlocking_removes_its_copy() {
        for code in ["pending_session_growth", "session_growth_pending"] {
            assert!(explain(code).contains("unlocking removes that copy"));
        }
    }

    #[test]
    fn a_wrong_share_password_and_a_damaged_share_say_nothing_was_imported() {
        assert!(explain("share_unlock_failed").starts_with("Wrong Share password"));
        assert!(explain("share_damaged").contains("damaged or incomplete"));
        for code in ["share_unlock_failed", "share_damaged"] {
            assert!(explain(code).contains("Nothing was imported."));
        }
    }
}
