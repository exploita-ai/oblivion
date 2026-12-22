use oblivion_cli::command::{self, Command, Files, RuntimeCommand};
use oblivion_cli::controller::{self, Result};
use oblivion_cli::{proxy, storage};

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

fn parse(values: &[&str]) -> Result<Command<(), ()>> {
    command::parse(
        &args(values),
        |_| panic!("not a platform copy command"),
        |_| panic!("not a platform Share command"),
    )
}

#[test]
fn entrypoints_and_runtime_grammar_are_shared_without_platform_effects() {
    assert!(matches!(parse(&[]).unwrap(), Command::Manager));
    assert!(oblivion_cli::command::manager_terminal(true, true).is_ok());
    for (input, output) in [(false, true), (true, false), (false, false)] {
        assert_eq!(
            oblivion_cli::command::manager_terminal(input, output)
                .unwrap_err()
                .to_string(),
            oblivion_cli::command::MANAGER_NEEDS_TERMINAL
        );
    }
    assert!(matches!(parse(&["help"]).unwrap(), Command::Help));
    assert!(matches!(parse(&["--help"]).unwrap(), Command::Help));
    assert!(matches!(parse(&["-h"]).unwrap(), Command::Help));
    assert!(matches!(parse(&["--version"]).unwrap(), Command::Version));
    assert!(matches!(parse(&["activity"]).unwrap(), Command::Activity));
    assert!(matches!(
        parse(&["runtime", "start"]).unwrap(),
        Command::Runtime(RuntimeCommand::Start)
    ));
    assert!(matches!(
        parse(&["runtime", "atomic"]).unwrap(),
        Command::Runtime(RuntimeCommand::Atomic)
    ));
    assert!(matches!(
        parse(&["runtime", "live-media", "--json"]).unwrap(),
        Command::Runtime(RuntimeCommand::LiveMedia)
    ));
    assert!(
        matches!(parse(&["runtime", "install-bundle", "C:\\native bundle"]).unwrap(), Command::Runtime(RuntimeCommand::InstallBundle(path)) if path == "C:\\native bundle")
    );
    assert!(
        matches!(parse(&["runtime", "supervise", "0123456789abcdef0123456789abcdef"]).unwrap(), Command::Runtime(RuntimeCommand::Supervise(generation)) if generation == "0123456789abcdef0123456789abcdef")
    );
    for word in ["X", "native-generation", "0123456789ABCDEF0123456789ABCDEF"] {
        assert_eq!(
            parse(&["runtime", "supervise", word]).err().map(|error| error.to_string()),
            Some("Unknown runtime command. Run oblivion --help for commands on this installation.".into()),
        );
    }
    for values in [
        vec!["unknown"],
        vec!["activity", "extra"],
        vec!["runtime"],
        vec!["runtime", "start", "extra"],
        vec!["runtime", "atomic", "--yes"],
        vec!["runtime", "install-bundle"],
        vec!["runtime", "live-media", "/dev/sda"],
    ] {
        assert!(parse(&values).is_err());
    }
    // A known runtime command says what it needs, not "Unknown".
    assert_eq!(
        parse(&["runtime", "update"]).err().unwrap().to_string(),
        "Use oblivion runtime update FOLDER, with the folder where you extracted Oblivion"
    );
    assert_eq!(
        parse(&["runtime", "stop", "now"])
            .err()
            .unwrap()
            .to_string(),
        "Use oblivion runtime stop, without other words"
    );
}

#[test]
fn live_usb_help_does_not_leak_into_desktop_profiles() {
    use command::HelpProfile;

    let live = command::help(HelpProfile::Live);
    for option in ["runtime choose-storage", "runtime live-media", "--usb ID"] {
        assert!(live.contains(option), "{option}");
        for profile in [HelpProfile::Desktop, HelpProfile::PackagedLinux, HelpProfile::Windows] {
            assert!(!command::help(profile).contains(option), "{option}");
        }
    }
    for profile in [HelpProfile::Desktop, HelpProfile::Windows] {
        assert!(command::help(profile).contains("runtime atomic"));
    }
    for profile in [HelpProfile::PackagedLinux, HelpProfile::Live] {
        assert!(!command::help(profile).contains("runtime atomic"));
    }
}

#[test]
fn every_desktop_help_lists_the_software_cleanup_the_launcher_accepts() {
    use command::HelpProfile;

    // The Debian package guide asks for runtime uninstall before apt remove.
    for profile in [HelpProfile::Desktop, HelpProfile::PackagedLinux, HelpProfile::Windows] {
        let help = command::help(profile);
        for line in ["oblivion runtime gc ", "oblivion runtime uninstall "] {
            assert!(help.contains(line), "{line}");
        }
    }
    for line in ["runtime gc", "runtime uninstall"] {
        assert!(!command::help(HelpProfile::Live).contains(line), "{line}");
    }
    assert!(matches!(parse(&["runtime", "gc"]).unwrap(), Command::Runtime(RuntimeCommand::Gc)));
    assert!(matches!(
        parse(&["runtime", "uninstall"]).unwrap(),
        Command::Runtime(RuntimeCommand::Uninstall)
    ));
}

#[test]
fn the_runtime_disk_grows_to_a_whole_number_of_gib_on_desktops_only() {
    use command::HelpProfile;

    for profile in [HelpProfile::Desktop, HelpProfile::PackagedLinux, HelpProfile::Windows] {
        assert!(command::help(profile).contains("oblivion runtime grow-storage GIB "));
    }
    assert!(!command::help(HelpProfile::Live).contains("grow-storage"));
    assert!(matches!(
        parse(&["runtime", "grow-storage", "50"]).unwrap(),
        Command::Runtime(RuntimeCommand::GrowStorage(50))
    ));
    assert!(matches!(
        parse(&["runtime", "grow-storage", "1024"]).unwrap(),
        Command::Runtime(RuntimeCommand::GrowStorage(command::STORAGE_GIB_LIMIT))
    ));
    for words in [
        &["runtime", "grow-storage"][..],
        &["runtime", "grow-storage", "0"],
        &["runtime", "grow-storage", "1025"],
        &["runtime", "grow-storage", "+50"],
        &["runtime", "grow-storage", "50GB"],
        &["runtime", "grow-storage", "49.5"],
        &["runtime", "grow-storage", ""],
        &["runtime", "grow-storage", "50", "60"],
    ] {
        assert_eq!(
            parse(words).err().unwrap().to_string(),
            "Use oblivion runtime grow-storage GIB, with the new size as a whole number of GiB up to 1024",
            "{words:?}"
        );
    }
}

#[test]
fn usb_transfer_grammar_accepts_only_a_device_identity_and_relative_sources() {
    let device = "a".repeat(64);
    let opening = "b".repeat(32);
    assert!(matches!(parse(&["files", "usb-browse", "--safe", "GB", "--usb", &device, "--opening", &opening]).unwrap(),
        Command::Files(Files::MediaBrowse(command)) if command.device == device && command.opening == opening));
    let parse_copy = |values: &[&str]| oblivion_cli::file_copy::parse(&args(values));
    assert!(matches!(parse_copy(&["import", "--safe", "GB", "--usb", &device, "--source", "notes/report.md"]).unwrap().selection,
        oblivion_cli::file_copy::CopyInput::MediaImport { device: id, sources } if id == device && sources == ["notes/report.md"]));
    for path in ["/etc/passwd", "../secret", ""] {
        assert!(parse_copy(&["import", "--safe", "GB", "--usb", &device, "--source", path]).is_err());
    }
    assert!(parse_copy(&["import", "--safe", "GB", "--usb", "/dev/sdb1", "--source", "file"]).is_err());
    assert!(parse_copy(&["export", "--safe", "GB", "--usb", &device, "--path", "workspace/file", "--destination", "/tmp"]).is_err());
    assert!(matches!(parse_copy(&["export", "--safe", "GB", "--usb", &device, "--path", "workspace/file", "--path", "imports/notes"]).unwrap().selection,
        oblivion_cli::file_copy::CopyInput::MediaExport { device: id, selected } if id == device && selected == ["workspace/file", "imports/notes"]));
    for option in [vec!["--yes"], vec!["--name", "Folder"]] {
        let mut command = vec!["export", "--safe", "GB", "--usb", &device, "--path", "workspace/file"];
        command.extend(option);
        assert!(parse_copy(&command).is_err());
    }
}

#[test]
fn usb_recovery_requires_a_device_operation_and_explicit_review_shape() {
    use oblivion_cli::files::UsbAction;
    use oblivion_transfer::native_files::Action;

    let device = "a".repeat(64);
    let operation = "b".repeat(32);
    let review = "c".repeat(64);
    let Command::Files(Files::Inspect(command)) = parse(&[
        "files",
        "transfers",
        "--safe",
        "GB",
        "--usb",
        &device,
        "--cursor",
        &operation,
        "--limit",
        "2",
    ])
    .unwrap() else {
        panic!("expected USB inventory");
    };
    assert!(command.needs_live_media());
    assert!(matches!(command.into_usb().ok().unwrap().action,
        UsbAction::Inventory { after: Some(id), limit: 2 } if id == operation));
    let Command::Files(Files::Inspect(command)) = parse(&[
        "files",
        "recover",
        "--safe",
        "GB",
        "--usb",
        &device,
        "--operation",
        &operation,
        "--confirmed-state",
        &review,
        "--json",
    ])
    .unwrap() else {
        panic!("expected USB recovery");
    };
    let command = command.into_usb().ok().unwrap();
    assert!(command.json);
    assert_eq!(command.device, device);
    assert!(matches!(command.action, UsbAction::Manage {
        operation: id, action: Action::Recover, confirmed_state: Some(digest),
    } if id == operation && digest == review));
    for values in [
        vec!["transfers", "--usb", &device, "--cursor", "raw/name"],
        vec!["transfers", "--usb", &device, "--limit", "9"],
        vec!["transfers", "--usb", &device, "--destination", "/tmp"],
        vec!["recover", "--usb", &device, "--confirmed-state", &review],
        vec![
            "recover",
            "--operation",
            &operation,
            "--confirmed-state",
            &review,
        ],
        vec![
            "discard",
            "--usb",
            &device,
            "--operation",
            &operation,
            "--yes",
        ],
        vec![
            "status",
            "--usb",
            &device,
            "--operation",
            &operation,
            "--confirmed-state",
            &review,
        ],
    ] {
        let mut command = vec!["files", values[0], "--safe", "GB"];
        command.extend_from_slice(&values[1..]);
        assert!(parse(&command).is_err());
    }
}

#[test]
fn all_control_families_dispatch_to_their_existing_typed_grammar() {
    assert!(matches!(
        parse(&["status", "--json"]).unwrap(),
        Command::Controller(controller::Command::StatusJson)
    ));
    assert!(matches!(
        parse(&["unlock", "--read-only"]).unwrap(),
        Command::Storage(storage::Command::Unlock { read_only: true })
    ));
    assert!(matches!(
        parse(&["shell", "--safe", "GB"]).unwrap(),
        Command::Shell(_)
    ));
    assert!(matches!(
        parse(&["network", "status", "--safe", "GB", "--json"]).unwrap(),
        Command::Network(_)
    ));
    assert!(matches!(
        parse(&["proxy", "list", "--json"]).unwrap(),
        Command::Proxy(_)
    ));
    assert!(matches!(
        parse(&["settings", "idle", "--json"]).unwrap(),
        Command::Settings(_)
    ));
    assert!(matches!(
        parse(&["safe", "open", "GB"]).unwrap(),
        Command::Safe(_)
    ));
    assert!(matches!(
        parse(&["safe", "password", "status", "--json"]).unwrap(),
        Command::FamilyPassword(_)
    ));
    assert!(matches!(
        parse(&["safe", "task", "status", "GB", "--json"]).unwrap(),
        Command::ChildTask(_)
    ));
    assert!(matches!(
        parse(&["backup", "status", "--json"]).unwrap(),
        Command::Backup(_)
    ));
    assert!(matches!(
        parse(&["files", "list", "--safe", "GB", "--json"]).unwrap(),
        Command::Files(Files::Inspect(_))
    ));
    for values in [
        vec!["status", "extra"],
        vec!["safe"],
        vec!["safe", "task"],
        vec!["safe", "password", "preview", "GB"],
        vec!["backup", "finish"],
        vec!["files", "list"],
        vec!["network", "status"],
        vec!["settings", "idle", "--host-minutes", "1441"],
    ] {
        assert!(parse(&values).is_err());
    }
}

#[test]
fn native_argv_and_private_proxy_prompt_request_survive_top_level_selection() {
    let values = [
        "run",
        "--safe",
        "GB",
        "-x",
        "socks5h://alice@192.0.2.1:1080",
        "codex",
        "--help",
        "--safe",
        "other",
        "",
        "a b",
        "città",
        "$(never)",
    ];
    let Command::Run(options) = parse(&values).unwrap() else {
        panic!("expected run")
    };
    assert_eq!(options.safe.as_deref(), Some("GB"));
    assert_eq!(options.agent, "codex");
    assert_eq!(options.argv, values[6..]);
    assert!(matches!(
        options.transport,
        Some(proxy::Request::NeedsPassword(_))
    ));
    for values in [
        vec!["run", "--safe", "GB", "--name", "Other", "codex"],
        vec!["run", "unknown-agent"],
        vec![
            "run",
            "-x",
            "socks5h://PRIVATE_CANARY@invalid:1080",
            "codex",
        ],
    ] {
        let error = parse(&values).err().unwrap();
        assert!(!format!("{error:?}").contains("PRIVATE_CANARY"));
    }
}

struct CopySelection(usize);
struct ShareSelection(bool);

#[test]
fn platform_copy_parsers_return_typed_commands_and_cannot_fall_back_to_raw_argv() {
    let command = command::parse(
        &args(&["files", "import", "--source", "chosen"]),
        |values| {
            assert_eq!(values, args(&["import", "--source", "chosen"]));
            Ok(CopySelection(values.len()))
        },
        |_| -> Result<ShareSelection> { panic!("wrong parser") },
    )
    .unwrap();
    assert!(matches!(
        command,
        Command::Files(Files::Copy(CopySelection(3)))
    ));
    let command = command::parse(
        &args(&["share", "imports", "--json"]),
        |_| -> Result<CopySelection> { panic!("wrong parser") },
        |values| {
            assert_eq!(values, args(&["imports", "--json"]));
            Ok(ShareSelection(true))
        },
    )
    .unwrap();
    assert!(matches!(command, Command::Share(ShareSelection(true))));
    let result = command::parse::<(), ()>(
        &args(&["files", "import"]),
        |_| Err("native_file_copy_unsupported".into()),
        |_| panic!("wrong parser"),
    );
    assert_eq!(
        result.err().unwrap().to_string(),
        "native_file_copy_unsupported"
    );
    let result = command::parse::<(), ()>(
        &args(&["share", "export"]),
        |_| panic!("wrong parser"),
        |_| Err("native_share_copy_unsupported".into()),
    );
    assert_eq!(
        result.err().unwrap().to_string(),
        "native_share_copy_unsupported"
    );
}

#[test]
fn storage_selection_is_derived_from_the_typed_command_only() {
    assert_eq!(parse(&[]).unwrap().live_storage(), None);
    assert_eq!(parse(&["init"]).unwrap().live_storage(), Some(false));
    assert_eq!(
        parse(&["unlock", "--read-only"]).unwrap().live_storage(),
        Some(false)
    );
    assert_eq!(parse(&["repair-backing"]).unwrap().live_storage(), None);
    assert_eq!(parse(&["ephemeral"]).unwrap().live_storage(), Some(true));
    assert_eq!(
        parse(&["run", "--ephemeral", "claude"])
            .unwrap()
            .live_storage(),
        Some(true)
    );
    assert_eq!(
        parse(&["run", "--name", "new", "opencode2"])
            .unwrap()
            .live_storage(),
        Some(false)
    );
    assert_eq!(
        parse(&["run", "--safe", "GB", "codex"])
            .unwrap()
            .live_storage(),
        None
    );
}

#[test]
fn local_filesystem_requirement_is_available_before_runtime_discovery() {
    for (values, expected) in [
        (vec!["files", "list", "--safe", "GB", "--json"], false),
        (vec!["files", "transfers", "--safe", "GB", "--json"], false),
        (
            vec![
                "files",
                "transfers",
                "--safe",
                "GB",
                "--destination",
                "C:\\exports",
                "--json",
            ],
            true,
        ),
        (
            vec![
                "files",
                "status",
                "--safe",
                "GB",
                "--operation",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "files",
                "recover",
                "--safe",
                "GB",
                "--operation",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--destination",
                "C:\\exports",
            ],
            true,
        ),
    ] {
        let Command::Files(Files::Inspect(command)) = parse(&values).unwrap() else {
            panic!("expected Files metadata")
        };
        assert_eq!(command.needs_local_filesystem(), expected);
    }
}

#[test]
fn an_option_written_with_equals_says_how_to_write_it() {
    let said = |values: &[&str]| parse(values).err().unwrap().to_string();
    assert_eq!(
        said(&["network", "set", "--safe", "GB", "--proxy=socks5h://user@proxy.example:1080"]),
        "Write an option and its value with a space between them: --proxy VALUE, not --proxy=VALUE."
    );
    assert_eq!(
        said(&["run", "--safe=GB", "opencode2"]),
        "Write an option and its value with a space between them: --safe VALUE, not --safe=VALUE."
    );
    // An agent's own arguments are not Oblivion's, and other errors keep
    // their own text.
    assert_eq!(
        said(&["run", "--wrong", "codex", "--model=gpt"]),
        "Expected an Oblivion option or an agent. Run oblivion --help."
    );
    assert_eq!(
        said(&["run", "--safe", "GB", "opencode"]),
        "Unknown agent. Choose codex, claude or opencode2 (OpenCode)."
    );
    assert_eq!(
        said(&["network", "status", "--safe", "GB", "--safe", "X", "--x=y"]),
        "Duplicate --safe"
    );
    assert_eq!(said(&["nonsense=1"]), "Unknown command. Run oblivion --help.");
}

#[test]
fn every_command_says_how_to_write_an_option_with_equals() {
    let said = |values: &[&str]| parse(values).err().unwrap().to_string();
    let spaced = |option: &str| {
        format!(
            "Write an option and its value with a space between them: {option} VALUE, not {option}=VALUE."
        )
    };
    for values in [
        &["shell", "--safe=ParentOff"][..],
        &["backup", "export", "--safe=ParentOff", "x.luks"],
        &["network", "rule", "list", "--safe=ParentOff"],
        &["network", "rule", "allow", "--safe=P", "example.com"],
        &["files", "list", "--safe=P", "--json"],
    ] {
        assert_eq!(said(values), spaced("--safe"), "{values:?}");
    }
    assert_eq!(
        said(&["proxy", "add", "qa", "-x=socks5h://u@h:1"]),
        spaced("-x")
    );
    for (values, option) in [
        (&["backup", "status", "--json=1"][..], "--json"),
        (
            &["safe", "task", "status", "--json=1", "ParentOff"],
            "--json",
        ),
        (&["safes", "--json=1"], "--json"),
        (
            &["backup", "import", "--password-stdin=x", "f"],
            "--password-stdin",
        ),
        (&["unlock", "--read-only=1"], "--read-only"),
    ] {
        assert_eq!(
            said(values),
            format!("{option} takes no value. Write {option} alone."),
            "{values:?}"
        );
    }
    // A usage error without an option written with = keeps its text.
    assert_eq!(
        said(&["shell", "--safe", "A", "--x"]),
        "Use oblivion shell --safe SAFE [--policy open-internet|strict|offline]"
    );
}

#[test]
fn a_finished_recovery_names_the_repair_that_may_come_next() {
    assert!(command::RUNTIME_RECOVERED.starts_with("Recovery finished. Run oblivion to start"));
    assert!(command::RUNTIME_RECOVERED.contains("run oblivion repair-backing."));
}

#[test]
fn usb_commands_are_known_before_their_options_are_checked() {
    for words in [
        &["files", "usb-browse"][..],
        &["files", "import", "--usb"],
        &["files", "export", "--safe", "GB", "--usb=1", "a"],
        &["files", "transfers", "--usb", "1"],
        &["runtime", "live-media", "--json"],
    ] {
        assert!(command::asks_for_usb(&args(words)), "{words:?}");
    }
    for words in [
        &["files", "import", "--safe", "GB", "usb"][..],
        &["files", "import", "--safe", "GB", "usb-browse"],
        &["runtime", "status"],
        &["run", "--usb"],
        &[],
    ] {
        assert!(!command::asks_for_usb(&args(words)), "{words:?}");
    }
    assert!(
        command::USB_LIVE_ONLY.starts_with("USB transfers are available only on Oblivion Live.")
    );
}

#[test]
fn only_reading_commands_may_answer_locked_without_starting_the_runtime() {
    // L-107: each of these started a stopped runtime only to say that
    // Oblivion is locked. Anything that changes, unlocks or opens still
    // starts it.
    for args in [
        &["safes"][..],
        &["network", "status", "--safe", "Work"],
        &["proxy", "list"],
        &["proxy", "list", "--json"],
        &["settings", "idle"],
        &["settings", "idle", "--json"],
        &["safe", "password", "status"],
        &["safe", "task", "status", "Work"],
        &["backup", "status"],
        &["files", "list", "--safe", "Work"],
        &["safe", "open", "Work", "--already-open"],
        &["files", "status", "--safe", "Work", "--operation", "00000000000000000000000000000000"],
    ] {
        assert!(parse(args).unwrap().only_reads(), "{args:?}");
    }
    for args in [
        &[][..],
        &["status"],
        &["unlock"],
        &["init"],
        // It unlocks Oblivion first.
        &["safe", "open", "Work"],
        &["lock"],
        &["settings", "idle", "--safe-minutes", "5"],
        &["proxy", "remove", "home"],
        &["safe", "task", "start", "Work"],
        &["run", "--safe", "Work", "claude"],
    ] {
        assert!(!parse(args).map(|command| command.only_reads()).unwrap_or(false), "{args:?}");
    }
}
