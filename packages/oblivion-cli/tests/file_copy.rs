use oblivion_cli::file_copy::{CopyInput, parse};

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

#[test]
fn event_copies_cannot_bypass_their_manifest_approval_with_yes() {
    let args = [
        "import",
        "--safe",
        "research",
        "--source",
        "/selected",
        "--events",
        "--yes",
    ]
    .map(str::to_owned);
    assert_eq!(
        parse(&args).err().unwrap().to_string(),
        "Event copies require their reviewed approval; --yes cannot be combined with --events"
    );
}

#[test]
fn copy_selectors_are_explicit_and_never_reuse_the_positional_grammar() {
    for args in [
        vec!["import", "--safe", "research", "/selected"],
        vec![
            "export",
            "--safe",
            "research",
            "workspace/project",
            "/destination",
        ],
        vec![
            "import",
            "--safe",
            "research",
            "--path",
            "workspace/project",
        ],
    ] {
        // Each operation names its own form, without Live's --usb.
        let usage = if args[0] == "import" {
            "Use files import --safe SAFE --source PATH"
        } else {
            "Use files export --safe SAFE --path workspace/PATH --destination DIR"
        };
        let error = parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.starts_with(usage) && !error.contains("--usb"),
            "{error}"
        );
    }
}

#[test]
fn copy_grammar_keeps_selection_order_and_does_not_open_paths() {
    let args = [
        "import",
        "--safe",
        "GB",
        "--source",
        "relative/missing",
        "--source",
        "/also-missing",
        "--name",
        "collection",
        "--events",
        "--operation",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--opening",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ]
    .map(str::to_owned);
    let command = parse(&args).unwrap();
    assert_eq!(command.safe, "GB");
    assert_eq!(command.name.as_deref(), Some("collection"));
    assert!(command.events_output && !command.confirmed);
    assert_eq!(
        command.operation_id.as_deref(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        command.expected_opening.as_deref(),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
    let CopyInput::Upload(sources) = command.selection else {
        panic!("expected import")
    };
    assert_eq!(sources, ["relative/missing", "/also-missing"]);
    let command = parse(
        &[
            "export",
            "--safe",
            "GB",
            "--path",
            "workspace/project",
            "--destination",
            "/missing",
            "--yes",
        ]
        .map(str::to_owned),
    )
    .unwrap();
    assert!(command.confirmed && !command.events_output);
    let CopyInput::Download {
        selected,
        destination,
    } = command.selection
    else {
        panic!("expected export")
    };
    assert_eq!(selected, ["workspace/project"]);
    assert_eq!(destination, "/missing");
}

#[test]
fn export_paths_require_safe_roots_before_shared_shape_validation() {
    for (path, message) in [
        (
            "outside/secret",
            "Export paths must be under workspace or imports",
        ),
        (
            "/workspace/secret",
            "Export paths must be under workspace or imports",
        ),
        (
            "C:/workspace/secret",
            "Export paths must be under workspace or imports",
        ),
        ("workspace/../secret", "invalid_selection_path"),
        ("imports//secret", "invalid_selection_path"),
    ] {
        let error = parse(&args(&[
            "export",
            "--safe",
            "GB",
            "--path",
            path,
            "--destination",
            "unopened",
        ]))
        .err()
        .unwrap();
        assert_eq!(error.to_string(), message, "{path}");
    }
    for path in ["workspace/project", "imports/note"] {
        let command = parse(&args(&[
            "export",
            "--safe",
            "GB",
            "--path",
            path,
            "--destination",
            "unopened",
        ]))
        .unwrap();
        assert!(
            matches!(command.selection, CopyInput::Download { selected, .. } if selected == [path])
        );
    }
}

#[test]
fn native_windows_and_unix_paths_are_literal_until_the_endpoint_resolves_them() {
    let source = r"C:\Users\alice\project $HOME 'quoted'";
    let command = parse(&args(&["import", "--safe", "GB", "--source", source])).unwrap();
    assert!(matches!(command.selection, CopyInput::Upload(paths) if paths == [source]));
    let destination = r"D:\private exports";
    let command = parse(&args(&[
        "export",
        "--safe",
        "GB",
        "--path",
        "workspace/project",
        "--path",
        "imports/note",
        "--destination",
        destination,
        "--name",
        "collection",
    ]))
    .unwrap();
    assert!(
        matches!(command.selection, CopyInput::Download { selected, destination: path }
        if selected == ["workspace/project", "imports/note"] && path == destination)
    );
}

#[test]
fn shared_selection_budgets_and_opening_ids_fail_before_a_platform_is_needed() {
    let mut values = args(&["import", "--safe", "GB", "--name", "collection"]);
    for _ in 0..128 {
        values.extend(args(&["--source", "/selected"]));
    }
    assert!(parse(&values).is_ok());
    values.extend(args(&["--source", "/last"]));
    assert_eq!(parse(&values).err().unwrap().to_string(), "selection_limit");
    let mut values = args(&["import", "--safe", "GB", "--name", "collection"]);
    for _ in 0..128 {
        values.extend(["--source".into(), format!("/{}", "é".repeat(256))]);
    }
    assert_eq!(
        parse(&values).err().unwrap().to_string(),
        "selection_byte_limit"
    );
    for flag in ["--operation", "--opening"] {
        let error = parse(&args(&[
            "import",
            "--safe",
            "GB",
            "--source",
            "/selected",
            flag,
            "PRIVATE_CANARY",
        ]))
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "Invalid operation or opening ID");
        assert!(!format!("{error:?}").contains("PRIVATE_CANARY"));
    }
}

#[test]
fn top_level_selection_uses_the_same_real_copy_parser() {
    let command = oblivion_cli::command::parse(
        &args(&[
            "files",
            "import",
            "--safe",
            "GB",
            "--source",
            r"C:\private\input",
            "--events",
        ]),
        parse,
        |_| -> oblivion_cli::controller::Result<()> { panic!("not Share") },
    )
    .unwrap();
    let oblivion_cli::command::Command::Files(oblivion_cli::command::Files::Copy(copy)) = command
    else {
        panic!("expected typed Files copy")
    };
    assert_eq!(copy.safe, "GB");
    assert!(copy.events_output && !copy.confirmed);
    assert!(matches!(copy.selection, CopyInput::Upload(paths) if paths == [r"C:\private\input"]));
}

#[test]
fn a_finished_copy_prints_its_receipt_only_with_json() {
    let copy = |json: bool| {
        let mut values = vec![
            "export",
            "--safe",
            "research",
            "--path",
            "workspace/project",
        ];
        values.extend(["--destination", "/destination"]);
        if json {
            values.push("--json");
        }
        parse(&args(&values)).unwrap().json
    };
    assert!(!copy(false));
    assert!(copy(true));
}

#[test]
fn network_device_and_verbatim_windows_paths_are_named_before_any_copy() {
    use oblivion_cli::file_copy::windows_network_path;
    for path in [
        r"\\localhost\c$\Users\dev\g2.log",
        r"\\?\C:\Users\dev\g2.log",
        r"\\.\C:\file",
        "//server/share/file",
    ] {
        assert!(windows_network_path(path), "{path}");
    }
    for path in [
        r"C:\Users\dev\g2.log",
        r".\exports",
        "exports",
        r"\Users",
        "",
    ] {
        assert!(!windows_network_path(path), "{path}");
    }
    assert_eq!(
        oblivion_cli::file_copy::refusal("local_drive_path_required").unwrap(),
        oblivion_cli::file_copy::NETWORK_PATH
    );
    assert!(oblivion_cli::file_copy::NETWORK_PATH.starts_with(
        "Oblivion copies only from and to folders on this computer's drives, not network paths."
    ));
    assert!(!oblivion_cli::file_copy::NETWORK_PATH.contains("could not be confirmed"));
}

#[test]
fn an_export_into_a_missing_folder_or_a_file_is_refused_with_its_name() {
    let root = std::env::temp_dir().join(format!("ob-export-folder-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let missing = root.join("exports");
    assert_eq!(
        oblivion_cli::file_copy::missing_destination(&missing).unwrap(),
        format!(
            "There is no folder \"{}\". Create it or choose an existing folder. Nothing was copied. (destination_not_found)",
            missing.display()
        )
    );
    std::fs::write(&missing, b"").unwrap();
    assert!(
        oblivion_cli::file_copy::missing_destination(&missing)
            .unwrap()
            .contains("is not a folder")
    );
    std::fs::remove_file(&missing).unwrap();
    std::fs::create_dir(&missing).unwrap();
    assert_eq!(oblivion_cli::file_copy::missing_destination(&missing), None);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_folder_changed_after_the_review_is_named_as_such() {
    let text = oblivion_cli::file_copy::refusal("selection_changed").unwrap();
    assert!(text.starts_with("A selected folder changed after the review. Nothing was copied."));
    assert!(!text.contains("16,384"));
}

#[test]
fn export_messages_say_what_was_removed_and_what_is_left() {
    use oblivion_cli::file_copy::{export_outcome, export_stopped, leftovers_removed};
    use oblivion_transfer::stream::Leftovers;
    let folder =
        std::env::temp_dir().join(format!("oblivion-export-outcome-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let operation = "0123456789abcdef0123456789abcdef";
    let outcome = || export_outcome(&folder, "project", operation);
    assert_eq!(
        outcome(),
        "Nothing was exported. Oblivion removed the unfinished files."
    );
    assert_eq!(
        export_stopped(&folder, "project", operation),
        "Oblivion stopped, was locked, or the Safe was closed before the export finished. Nothing was exported. Oblivion removed the unfinished files."
    );
    // Staging that could not be removed is named, never called removed.
    let staging = folder
        .join(".oblivion-transfers")
        .join(operation)
        .join("pending");
    std::fs::create_dir_all(&staging).unwrap();
    let inbox = folder.join(".oblivion-transfers");
    assert_eq!(
        outcome(),
        format!(
            "Nothing was exported, but Oblivion could not remove the unfinished files in {}. Delete that folder, or export to the same folder again, which removes them.",
            inbox.display()
        )
    );
    std::fs::remove_dir_all(&inbox).unwrap();
    std::fs::create_dir_all(inbox.join("operations").join(operation)).unwrap();
    assert!(outcome().starts_with("Nothing was exported, but Oblivion could not remove"));
    // Another operation's records are not this export's.
    std::fs::remove_dir_all(&inbox).unwrap();
    std::fs::create_dir_all(inbox.join("operations").join("f".repeat(32))).unwrap();
    assert_eq!(
        outcome(),
        "Nothing was exported. Oblivion removed the unfinished files."
    );
    std::fs::remove_dir_all(&inbox).unwrap();
    let copy = folder.join("project");
    std::fs::write(&copy, b"").unwrap();
    assert!(outcome().starts_with(&format!("{} exists. Check it", copy.display())));

    // What the next export removed: a finished export is not called stopped.
    let removed = |unfinished, finished| {
        leftovers_removed(
            Leftovers {
                unfinished,
                finished,
                discarded: 0,
            },
            &folder,
        )
    };
    assert!(removed(0, 0).is_empty());
    assert_eq!(
        removed(1, 0),
        [format!(
            "Oblivion removed unfinished files that an earlier export left in {}. That export was stopped before it finished.",
            inbox.display()
        )]
    );
    assert!(removed(3, 0)[0].contains("3 earlier exports left in"));
    assert!(removed(3, 0)[0].ends_with("Those exports were stopped before they finished."));
    assert_eq!(
        removed(0, 1),
        ["Oblivion removed the working files of an earlier export that had finished."]
    );
    assert!(!removed(0, 2).concat().contains("stopped"));
    assert_eq!(removed(2, 1).len(), 2);
    // L-504: a discarded export is neither unfinished nor stopped.
    let discarded = |discarded| {
        leftovers_removed(
            Leftovers {
                discarded,
                ..Leftovers::default()
            },
            &folder,
        )
    };
    assert_eq!(
        discarded(1),
        ["Oblivion removed the record of an earlier export that was discarded."]
    );
    assert_eq!(
        discarded(2),
        ["Oblivion removed the records of 2 earlier exports that were discarded."]
    );
    assert!(!discarded(1).concat().contains("unfinished"));
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn an_import_that_does_not_fit_says_what_it_needs_what_is_free_and_how_to_make_room() {
    use oblivion_cli::file_copy::import_does_not_fit;
    use oblivion_transfer::copy_protocol::DestinationFull;
    let full = |free_mib| -> Box<dyn std::error::Error> {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            DestinationFull {
                needed: 500_000_000,
                free_mib,
            },
        )
        .into()
    };
    assert_eq!(
        import_does_not_fit(full(Some(312)).as_ref(), "qa-l-b", || false).unwrap(),
        "These files need 477 MiB and the Safe has 312 MiB free. Nothing was copied. Delete files in the Safe, or make it larger while it stays open with oblivion safe grow qa-l-b MIB. (insufficient_destination_space)"
    );
    // A Safe image that does not report its free space yet.
    assert_eq!(
        import_does_not_fit(full(None).as_ref(), "qa-l-b", || false).unwrap(),
        "These files need 477 MiB, more than the Safe has free. Nothing was copied. Delete files in the Safe, or make it larger while it stays open with oblivion safe grow qa-l-b MIB. (insufficient_destination_space)"
    );
    assert_eq!(
        import_does_not_fit(full(Some(312)).as_ref(), "temp", || true).unwrap(),
        "These files need 477 MiB and the Safe has 312 MiB free. Nothing was copied. Delete files in the Safe: a RAM-only Safe cannot grow. (insufficient_destination_space)"
    );
    // The Safe filled up during the copy.
    let filled: Box<dyn std::error::Error> = std::io::Error::other("safe_full").into();
    assert_eq!(
        import_does_not_fit(filled.as_ref(), "my safe", || false).unwrap(),
        "This Safe is full. Nothing was copied. Delete files in it, or make it larger while it stays open with oblivion safe grow SAFE MIB. (safe_full)"
    );
    assert!(
        import_does_not_fit(filled.as_ref(), "temp", || true)
            .unwrap()
            .contains("a RAM-only Safe cannot grow")
    );
    // Any other refusal is not about room, and storage is not asked.
    let other: Box<dyn std::error::Error> = std::io::Error::other("destination_exists").into();
    assert!(import_does_not_fit(other.as_ref(), "qa-l-b", || unreachable!()).is_none());
}
