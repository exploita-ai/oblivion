mod support;
use oblivion_transfer::channel::Channel;
use oblivion_transfer::endpoint::{
    Approval, OfferRequest, ReceiveRequest, read_message, write_message,
};
use oblivion_transfer::native_files::{Action, Context, Direction, State};
use oblivion_transfer::{Limits, Selection, stream};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use support::Tree;
const ID: &str = "0123456789abcdef0123456789abcdef";
const SAFE: &str = "11111111111111111111111111111111";
const OPENING: &str = "22222222222222222222222222222222";
const LIMITS: Limits = Limits {
    entries: 64,
    bytes: 1024 * 1024,
};
fn channel(stream: UnixStream) -> Channel {
    Channel::new(File::from(OwnedFd::from(stream)), Duration::from_secs(5)).unwrap()
}
fn context(direction: Direction) -> Context {
    Context {
        id: ID.into(),
        safe_id: SAFE.into(),
        opening: OPENING.into(),
        direction,
        name: "project".into(),
    }
}
fn source() -> Tree {
    let tree = Tree::new();
    fs::create_dir(tree.0.join("project")).unwrap();
    fs::write(tree.0.join("project/note.txt"), b"original").unwrap();
    tree
}
fn status(
    inbox: &Tree,
    target: &Tree,
    direction: Direction,
) -> oblivion_transfer::native_files::Status {
    stream::operations::manage(
        &inbox.0,
        &target.0,
        ID,
        SAFE,
        OPENING,
        direction,
        Action::Status,
    )
    .unwrap()
}
fn held_inbox(inbox: &Tree) -> File {
    let file = File::open(&inbox.0).unwrap();
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    file
}

#[test]
fn import_status_waits_for_the_receiver_before_reading_its_receipt() {
    let (inbox, target) = ready();
    let lock = held_inbox(&inbox);
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(lock);
    });
    let result = status(&inbox, &target, Direction::Import);
    release.join().unwrap();
    assert_eq!(result.state, State::Ready);
    assert!(result.receipt.is_some());
    assert_eq!(fs::read(target.0.join("project/keep.txt")).unwrap(), b"existing output");
}

#[test]
fn import_status_admits_no_receipt_if_the_receiver_stays_busy() {
    let (inbox, target) = ready();
    let lock = held_inbox(&inbox);
    let error = stream::operations::manage(
        &inbox.0, &target.0, ID, SAFE, OPENING, Direction::Import, Action::Status,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "copy_in_progress");
    assert_eq!(oblivion_transfer::endpoint::failure::exit_status(&error), 70);
    assert_eq!(fs::read(target.0.join("project/keep.txt")).unwrap(), b"existing output");
    drop(lock);
    let result = status(&inbox, &target, Direction::Import);
    assert_eq!(result.state, State::Ready);
    assert!(result.receipt.is_some());
}

fn ready() -> (Tree, Tree) {
    let source = source();
    let inbox = Tree::new();
    let target = Tree::new();
    let context = context(Direction::Import);
    stream::operations::begin(&inbox.0, &target.0, &context).unwrap();
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender_context = context.clone();
    // The agent creates the same name while the approved payload is in transit.
    let project = target.0.join("project");
    let sender = std::thread::spawn(move || {
        let mut prepared = stream::PreparedUpload::prepare(
            &[source.0.join("project")],
            sender_context,
            &mut || Ok(()),
        )?;
        let summary = prepared.summary()?;
        prepared.send(
            &mut channel(sender),
            &summary.manifest_sha256,
            &mut |_, bytes| {
                if bytes > 0 && !project.exists() {
                    fs::create_dir(&project)?;
                    fs::write(project.join("keep.txt"), b"existing output")?;
                }
                Ok(())
            },
        )
    });
    let mut receiver = channel(receiver);
    assert!(stream::receive_directory(&mut receiver, &inbox.0, &target.0, &context).is_err());
    drop(receiver);
    assert!(sender.join().unwrap().is_err());
    let outcome = status(&inbox, &target, Direction::Import);
    assert_eq!(outcome.state, State::Ready);
    assert!(outcome.can_recover && outcome.can_discard);
    (inbox, target)
}
fn import(source: &Tree, inbox: &Tree, target: &Tree) -> (String, usize) {
    import_mode(source, inbox, target, false)
}

fn import_mode(source: &Tree, inbox: &Tree, target: &Tree, replace: bool) -> (String, usize) {
    let context = context(Direction::Import);
    stream::operations::begin(&inbox.0, &target.0, &context).unwrap();
    let (sender, receiver) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let guest = scope.spawn(|| {
            let mut channel = channel(receiver);
            let result = stream::receive_directory_with_replace(&mut channel, &inbox.0, &target.0, &context, replace);
            if let Err(error) = &result {
                assert_ne!(oblivion_transfer::endpoint::failure::exit_status(error), 0);
                let _ = channel.write_all(b"faildup\n");
            }
            result.map(|_| ()).map_err(|error| error.to_string())
        });
        let mut prepared = stream::PreparedUpload::prepare(
            &[source.0.join("project")],
            context.clone(),
            &mut || Ok(()),
        )
        .unwrap();
        let summary = prepared.summary().unwrap();
        let result = prepared.send(
            &mut channel(sender),
            &summary.manifest_sha256,
            &mut |_, _| Ok(()),
        );
        let receiver_result = guest.join().unwrap();
        let outcome = match receiver_result {
            Err(error) => error,
            Ok(()) => result.map_or_else(|error| error.to_string(), |_| "copied".into()),
        };
        (outcome, summary.skipped_links)
    })
}
#[test]
fn links_are_left_out_and_an_existing_name_is_refused_before_the_payload() {
    let source = source();
    let target = Tree::new();
    std::os::unix::fs::symlink("note.txt", source.0.join("project/link")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", source.0.join("project/outside")).unwrap();
    assert_eq!(import(&source, &Tree::new(), &target), ("copied".into(), 2));
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"original"
    );
    assert!(fs::symlink_metadata(target.0.join("project/link")).is_err());
    assert!(fs::symlink_metadata(target.0.join("project/outside")).is_err());
    let inbox = Tree::new();
    assert_eq!(
        import(&source, &inbox, &target),
        ("destination_exists".into(), 2)
    );
    assert!(!inbox.0.join(ID).join("files").exists());
    // A link chosen directly is not a folder that happens to contain one.
    assert_eq!(
        stream::PreparedUpload::prepare(
            &[source.0.join("project/link")],
            context(Direction::Import),
            &mut || Ok(()),
        )
        .err()
        .unwrap()
        .to_string(),
        "unsupported_source"
    );
}
#[test]
fn explicit_import_replace_swaps_only_a_regular_file_not_a_directory_or_collection() {
    // A regular incoming file replaces an existing regular file.
    let source = Tree::new();
    fs::write(source.0.join("project"), b"incoming").unwrap();
    let target = Tree::new();
    fs::write(target.0.join("project"), b"existing").unwrap();
    let inbox = Tree::new();
    assert_eq!(import_mode(&source, &inbox, &target, false).0, "destination_exists");
    assert_eq!(fs::read(target.0.join("project")).unwrap(), b"existing");
    assert_eq!(import_mode(&source, &Tree::new(), &target, true).0, "copied");
    assert_eq!(fs::read(target.0.join("project")).unwrap(), b"incoming");
    assert!(fs::symlink_metadata(target.0.join("project")).unwrap().is_file());

    // An existing directory is never replaced.
    let target = Tree::new();
    fs::create_dir(target.0.join("project")).unwrap();
    fs::write(target.0.join("project/keep.txt"), b"keep").unwrap();
    let inbox = Tree::new();
    assert_eq!(import_mode(&source, &inbox, &target, true).0, "destination_exists");
    assert_eq!(fs::read(target.0.join("project/keep.txt")).unwrap(), b"keep");
    assert!(!inbox.0.join(ID).join("files").exists());

    // A collection cannot replace an existing file.
    let folder = Tree::new();
    fs::create_dir(folder.0.join("project")).unwrap();
    fs::write(folder.0.join("project/note.txt"), b"note").unwrap();
    let target = Tree::new();
    fs::write(target.0.join("project"), b"keep file").unwrap();
    assert_eq!(import_mode(&folder, &Tree::new(), &target, true).0, "destination_replace_not_file");
    assert_eq!(fs::read(target.0.join("project")).unwrap(), b"keep file");

    // A symbolic link at the destination is never followed or replaced.
    let outside = Tree::new();
    fs::write(outside.0.join("elsewhere"), b"outside").unwrap();
    let target = Tree::new();
    std::os::unix::fs::symlink(outside.0.join("elsewhere"), target.0.join("project")).unwrap();
    let outcome = import_mode(&source, &Tree::new(), &target, true).0;
    assert!(outcome != "copied", "a symlink must not be replaced: {outcome}");
    assert_eq!(fs::read(outside.0.join("elsewhere")).unwrap(), b"outside");
    assert!(fs::symlink_metadata(target.0.join("project")).unwrap().is_symlink());
}

#[test]
fn explicit_export_replace_swaps_a_single_regular_file_atomically() {
    let source = Tree::new();
    fs::write(source.0.join("project"), b"incoming export").unwrap();
    let target = Tree::new();
    fs::write(target.0.join("project"), b"existing export").unwrap();
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = std::thread::spawn(move || {
        let mut channel = channel(sender);
        let request: OfferRequest = read_message(&mut channel, 4096).unwrap();
        let plan = oblivion_transfer::selection::Plan::new(&[oblivion_transfer::selection::Input {
            path: request.paths[0].clone(),
            directory: false,
        }])
        .unwrap();
        write_message(
            &mut channel,
            &oblivion_transfer::endpoint::SelectionOffer {
                directories: vec![false],
                plan,
            },
        )
        .unwrap();
        let mut selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
        selection.manifest().write(&mut channel).unwrap();
        let _: Approval = read_message(&mut channel, 1024).unwrap();
        selection.send_data(&mut channel).unwrap();
        let _: oblivion_transfer::Receipt = read_message(&mut channel, 1024).unwrap();
        channel.write_all(b"copied\n").unwrap();
    });
    let prepared = stream::PreparedDownload::prepare_with_replace(
        channel(receiver),
        &["workspace/project".into()],
        &target.0,
        context(Direction::Export),
        true,
    )
    .unwrap();
    let summary = prepared.summary().unwrap();
    let received = prepared
        .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
        .unwrap();
    sender.join().unwrap();
    received.finish();
    assert_eq!(fs::read(target.0.join("project")).unwrap(), b"incoming export");
    assert!(fs::symlink_metadata(target.0.join("project")).unwrap().is_file());
    assert!(!target.0.join(".oblivion-transfers").exists());
}

#[test]
fn an_export_refuses_an_existing_name_before_asking_for_the_files() {
    let target = Tree::new();
    fs::write(target.0.join("project"), b"mine").unwrap();
    let (mut sender, receiver) = UnixStream::pair().unwrap();
    let error = stream::PreparedDownload::prepare(
        channel(receiver),
        &["workspace/project".into()],
        &target.0,
        context(Direction::Export),
    )
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "destination_exists");
    let mut asked = Vec::new();
    sender.read_to_end(&mut asked).unwrap();
    assert!(asked.is_empty());
    assert_eq!(fs::read(target.0.join("project")).unwrap(), b"mine");
    assert!(!target.0.join(".oblivion-transfers").exists());
}
#[test]
fn import_ack_loss_after_publication_reconciles_without_recopy_or_deleting_edits() {
    let source = source();
    let inbox = Tree::new();
    let target = Tree::new();
    let context = context(Direction::Import);
    stream::operations::begin(&inbox.0, &target.0, &context).unwrap();
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = std::thread::spawn(move || {
        let mut selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
        let mut channel = channel(sender);
        write_message(
            &mut channel,
            &ReceiveRequest {
                approval: Approval {
                    id: ID.into(),
                    manifest_sha256: selection.manifest().sha256(),
                },
                limits: LIMITS,
            },
        )
        .unwrap();
        selection.manifest().write(&mut channel).unwrap();
        let mut accepted = [0; 8];
        channel.read_exact(&mut accepted).unwrap();
        assert_eq!(&accepted, b"receive\n");
        selection.send_data(&mut channel).unwrap();
        drop(channel); // Actual loss before receipt.
    });
    let mut receiver = channel(receiver);
    assert!(stream::receive_directory(&mut receiver, &inbox.0, &target.0, &context).is_err());
    sender.join().unwrap();
    drop(receiver);
    let outcome = status(&inbox, &target, Direction::Import);
    outcome.validate(ID, SAFE, OPENING).unwrap();
    assert_eq!(outcome.state, State::Published);
    assert_eq!(outcome.receipt.as_ref().unwrap().bytes, 8);
    assert!(!outcome.can_recover && !outcome.can_discard);
    fs::write(target.0.join("project/note.txt"), b"edited by agent").unwrap();
    assert_eq!(
        status(&inbox, &target, Direction::Import).state,
        State::Published
    );
    assert!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Import,
            Action::Discard
        )
        .is_err()
    );
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"edited by agent"
    );
}
#[test]
fn export_ack_loss_after_publication_is_published_from_the_durable_receipt() {
    let source = source();
    let target = Tree::new();
    let context = context(Direction::Export);
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = std::thread::spawn(move || {
        let mut channel = channel(sender);
        let request: OfferRequest = read_message(&mut channel, 4096).unwrap();
        let plan =
            oblivion_transfer::selection::Plan::new(&[oblivion_transfer::selection::Input {
                path: request.paths[0].clone(),
                directory: true,
            }])
            .unwrap();
        write_message(
            &mut channel,
            &oblivion_transfer::endpoint::SelectionOffer {
                directories: vec![true],
                plan,
            },
        )
        .unwrap();
        let mut selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
        selection.manifest().write(&mut channel).unwrap();
        let _: Approval = read_message(&mut channel, 1024).unwrap();
        selection.send_data(&mut channel).unwrap();
        drop(channel);
    });
    let prepared = stream::PreparedDownload::prepare(
        channel(receiver),
        &["workspace/project".into()],
        &target.0,
        context,
    )
    .unwrap();
    let summary = prepared.summary().unwrap();
    assert!(
        prepared
            .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
            .is_err()
    );
    sender.join().unwrap();
    // The records that prove the publication keep no file content.
    assert!(!contains(&target.0.join(".oblivion-transfers"), b"original"));
    assert_eq!(
        stream::operations::manage(
            &target.0.join(".oblivion-transfers"),
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Export,
            Action::Status
        )
        .unwrap()
        .state,
        State::Published
    );
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"original"
    );
}
#[test]
fn unknown_and_incomplete_never_claim_success_or_authorize_deleting_outputs() {
    let inbox = Tree::new();
    let target = Tree::new();
    fs::write(target.0.join("project"), b"preexisting unrelated file").unwrap();
    assert_eq!(
        status(&inbox, &target, Direction::Import).state,
        State::Unknown
    );
    // An existing name is refused at the start, so this one appears later.
    let unrelated = target.0.join("project");
    fs::remove_file(&unrelated).unwrap();
    let context = context(Direction::Import);
    stream::operations::begin(&inbox.0, &target.0, &context).unwrap();
    let source = source();
    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = std::thread::spawn(move || {
        let selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
        let mut channel = channel(sender);
        write_message(
            &mut channel,
            &ReceiveRequest {
                approval: Approval {
                    id: ID.into(),
                    manifest_sha256: selection.manifest().sha256(),
                },
                limits: LIMITS,
            },
        )
        .unwrap();
        selection.manifest().write(&mut channel).unwrap();
        let mut accepted = [0; 8];
        channel.read_exact(&mut accepted).unwrap();
        fs::write(&unrelated, b"preexisting unrelated file").unwrap();
        channel.write_all(b"part").unwrap();
        drop(channel);
    });
    assert!(
        stream::receive_directory(&mut channel(receiver), &inbox.0, &target.0, &context).is_err()
    );
    sender.join().unwrap();
    let outcome = status(&inbox, &target, Direction::Import);
    assert_eq!(outcome.state, State::Incomplete);
    assert!(outcome.can_discard);
    assert!(outcome.receipt.is_none());
    assert!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Import,
            Action::Recover
        )
        .is_err()
    );
    assert_eq!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Import,
            Action::Discard
        )
        .unwrap()
        .state,
        State::Discarded
    );
    assert!(!inbox.0.join(ID).exists());
    assert_eq!(
        fs::read(target.0.join("project")).unwrap(),
        b"preexisting unrelated file"
    );
    assert!(stream::operations::begin(&inbox.0, &target.0, &context).is_err());
}
#[test]
fn recover_after_conflict_removed_accepts_fresh_opening_but_not_wrong_authority() {
    let (inbox, target) = ready();
    assert!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Import,
            Action::Recover
        )
        .is_err()
    );
    assert_eq!(
        fs::read(target.0.join("project/keep.txt")).unwrap(),
        b"existing output"
    );
    fs::remove_dir_all(target.0.join("project")).unwrap();
    let reopened = "33333333333333333333333333333333";
    let outcome = stream::operations::manage(
        &inbox.0,
        &target.0,
        ID,
        SAFE,
        reopened,
        Direction::Import,
        Action::Recover,
    )
    .unwrap();
    outcome.validate(ID, SAFE, reopened).unwrap();
    assert_eq!(outcome.state, State::Published);
    assert_eq!(outcome.source_opening.as_deref(), Some(OPENING));
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"original"
    );
    assert!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            &"4".repeat(32),
            reopened,
            Direction::Import,
            Action::Status
        )
        .is_err()
    );
    let other = Tree::new();
    assert!(
        stream::operations::manage(
            &inbox.0,
            &other.0,
            ID,
            SAFE,
            reopened,
            Direction::Import,
            Action::Status
        )
        .is_err()
    );
    assert!(
        stream::operations::manage(
            &inbox.0,
            &target.0,
            ID,
            SAFE,
            reopened,
            Direction::Export,
            Action::Status
        )
        .is_err()
    );
}
#[test]
fn private_recovery_rehashes_bytes_and_rejects_extra_unapproved_children() {
    for extra in [false, true] {
        let (inbox, target) = ready();
        fs::remove_dir_all(target.0.join("project")).unwrap();
        let staged = inbox.0.join(ID).join("files/project");
        if extra {
            fs::write(staged.join("unapproved.txt"), b"not in receipt").unwrap();
        } else {
            fs::write(staged.join("note.txt"), b"altered!").unwrap();
        }
        assert!(
            stream::operations::manage(
                &inbox.0,
                &target.0,
                ID,
                SAFE,
                OPENING,
                Direction::Import,
                Action::Recover
            )
            .is_err()
        );
        assert!(!target.0.join("project").exists());
        assert!(status(&inbox, &target, Direction::Import).can_discard);
    }
}
#[test]
fn tracked_copy_keeps_both_reviewed_receiver_roots_when_paths_are_replaced() {
    use std::os::unix::fs::DirBuilderExt;
    for replace_inbox in [false, true] {
        let source = source();
        let target = Tree::new();
        let context = context(Direction::Export);
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (reached, waiting) = std::sync::mpsc::channel();
        let (resume, proceed) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || {
            let mut channel = channel(sender);
            let request: OfferRequest = read_message(&mut channel, 4096).unwrap();
            let plan =
                oblivion_transfer::selection::Plan::new(&[oblivion_transfer::selection::Input {
                    path: request.paths[0].clone(),
                    directory: true,
                }])
                .unwrap();
            write_message(
                &mut channel,
                &oblivion_transfer::endpoint::SelectionOffer {
                    directories: vec![true],
                    plan,
                },
            )
            .unwrap();
            let mut selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
            selection.manifest().write(&mut channel).unwrap();
            let _: Approval = read_message(&mut channel, 1024).unwrap();
            reached.send(()).unwrap();
            proceed.recv().unwrap();
            selection.send_data(&mut channel).unwrap();
            let receipt: oblivion_transfer::Receipt = read_message(&mut channel, 1024).unwrap();
            channel.write_all(b"copied\n").unwrap();
            receipt
        });
        let target_path = target.0.clone();
        let receiver = std::thread::spawn(move || {
            let prepared = stream::PreparedDownload::prepare(
                channel(receiver),
                &["workspace/project".into()],
                &target_path,
                context,
            )?;
            let summary = prepared.summary()?;
            prepared
                .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
                .map(stream::Received::finish)
        });
        waiting.recv_timeout(Duration::from_secs(3)).unwrap();
        let inbox_path = target.0.join(".oblivion-transfers");
        let replaced = if replace_inbox {
            &inbox_path
        } else {
            &target.0
        };
        let moved = replaced.with_extension("reviewed");
        fs::rename(replaced, &moved).unwrap();
        fs::DirBuilder::new().mode(0o700).create(replaced).unwrap();
        resume.send(()).unwrap();
        assert_eq!(receiver.join().unwrap().unwrap(), sender.join().unwrap());
        // The folder put in place of the reviewed one is never used or removed.
        assert!(fs::read_dir(replaced).unwrap().next().is_none());
        if replace_inbox {
            assert_eq!(
                fs::read(target.0.join("project/note.txt")).unwrap(),
                b"original"
            );
            // The reviewed inbox was emptied through its descriptor.
            assert!(fs::read_dir(&moved).unwrap().next().is_none());
        } else {
            assert_eq!(
                fs::read(moved.join("project/note.txt")).unwrap(),
                b"original"
            );
            assert!(!moved.join(".oblivion-transfers").exists());
        }
        fs::remove_dir_all(moved).unwrap();
    }
}

/// The Safe side of one export: offer the project, wait for approval, then
/// hand the channel to `send`.
fn export_source(
    stream: UnixStream,
    source: Tree,
    send: impl FnOnce(&mut Channel, &mut Selection) + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut channel = channel(stream);
        let request: OfferRequest = read_message(&mut channel, 4096).unwrap();
        let plan =
            oblivion_transfer::selection::Plan::new(&[oblivion_transfer::selection::Input {
                path: request.paths[0].clone(),
                directory: true,
            }])
            .unwrap();
        write_message(
            &mut channel,
            &oblivion_transfer::endpoint::SelectionOffer {
                directories: vec![true],
                plan,
            },
        )
        .unwrap();
        let mut selection = Selection::prepare(&source.0, &["project".into()], LIMITS).unwrap();
        selection.manifest().write(&mut channel).unwrap();
        let _: Approval = read_message(&mut channel, 1024).unwrap();
        send(&mut channel, &mut selection);
    })
}

fn secret_source() -> Tree {
    let tree = Tree::new();
    fs::create_dir(tree.0.join("project")).unwrap();
    fs::write(tree.0.join("project/a-first.txt"), b"CANARY_FIRST").unwrap();
    fs::write(tree.0.join("project/b-secret.txt"), b"CANARY_BODY_".repeat(40_000)).unwrap();
    tree
}

fn contains(path: &std::path::Path, needle: &[u8]) -> bool {
    if path.is_dir() {
        return fs::read_dir(path)
            .unwrap()
            .any(|entry| contains(&entry.unwrap().path(), needle));
    }
    fs::read(path)
        .unwrap()
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn an_interrupted_export_leaves_no_plaintext_and_no_records_in_the_destination() {
    for stopped_by_signal in [false, true] {
        let target = Tree::new();
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sender = export_source(sender, secret_source(), move |channel, selection| {
            let mut payload = Vec::new();
            selection.send_data(&mut payload).unwrap();
            if stopped_by_signal {
                // The receiver stops on its own; the source may see a closed peer.
                let _ = channel.write_all(&payload);
            } else {
                // The source dies halfway through the second file.
                channel.write_all(&payload[..payload.len() / 2]).unwrap();
            }
        });
        let mut prepared = stream::PreparedDownload::prepare(
            channel(receiver),
            &["workspace/project".into()],
            &target.0,
            context(Direction::Export),
        )
        .unwrap();
        // What the launcher's signal handler does: write one byte to a watch.
        let (stop, watch) = UnixStream::pair().unwrap();
        prepared.watch(OwnedFd::from(watch));
        let mut stop = Some(stop);
        let summary = prepared.summary().unwrap();
        let error = prepared
            .receive(&summary.manifest_sha256, &mut |_, bytes| {
                if stopped_by_signal && bytes > 0 {
                    if let Some(mut stop) = stop.take() {
                        stop.write_all(b"x").unwrap();
                    }
                }
                Ok(())
            })
            .unwrap_err();
        sender.join().unwrap();
        if stopped_by_signal {
            assert_eq!(error.to_string(), "transfer_revoked");
        }
        assert!(!target.0.join(".oblivion-transfers").exists());
        assert!(fs::read_dir(&target.0).unwrap().next().is_none());
        assert!(!contains(&target.0, b"CANARY_"));
    }
}

#[test]
fn the_next_export_removes_what_a_killed_export_left_and_says_how_many() {
    use std::os::unix::fs::DirBuilderExt;
    let target = Tree::new();
    // Nothing to remove in a folder that never received an export.
    let (_unused, receiver) = UnixStream::pair().unwrap();
    let probe = std::thread::spawn({
        let path = target.0.clone();
        move || {
            let prepared = stream::PreparedDownload::prepare(
                channel(receiver),
                &["workspace/project".into()],
                &path,
                context(Direction::Export),
            );
            prepared.map(|prepared| prepared.remove_leftovers().unwrap())
        }
    });
    // The probe has no source; prepare fails before it writes anything.
    drop(_unused);
    assert!(probe.join().unwrap().is_err());
    assert!(!target.0.join(".oblivion-transfers").exists());

    // What a kill -9 during two earlier exports leaves behind.
    let inbox = target.0.join(".oblivion-transfers");
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    let private = |path: &std::path::Path| fs::DirBuilder::new().mode(0o700).recursive(true).create(path).unwrap();
    private(&inbox.join("operations").join(&first));
    fs::write(inbox.join("operations").join(&first).join("context.json"), SAFE).unwrap();
    private(&inbox.join(&first).join("pending"));
    fs::write(inbox.join(&first).join("pending/note.txt"), b"CANARY_LEFT").unwrap();
    private(&inbox.join(&second).join("files/project"));
    fs::write(inbox.join(&second).join("files/project/note.txt"), b"CANARY_LEFT").unwrap();
    fs::write(inbox.join(&second).join("manifest.bin"), b"CANARY_LEFT").unwrap();
    // A third export was killed after it published its copy: only its
    // records are left, so it is not called stopped.
    let third = "c".repeat(32);
    private(&inbox.join("operations").join(&third));
    fs::write(
        inbox.join("operations").join(&third).join("context.json"),
        SAFE,
    )
    .unwrap();
    private(&inbox.join(&third));
    fs::write(inbox.join(&third).join("published"), b"").unwrap();
    fs::set_permissions(
        inbox.join(&third).join("published"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = export_source(sender, source(), |channel, selection| {
        selection.send_data(channel).unwrap();
        let _: oblivion_transfer::Receipt = read_message(channel, 1024).unwrap();
        channel.write_all(b"copied\n").unwrap();
    });
    let prepared = stream::PreparedDownload::prepare(
        channel(receiver),
        &["workspace/project".into()],
        &target.0,
        context(Direction::Export),
    )
    .unwrap();
    assert_eq!(
        prepared.remove_leftovers().unwrap(),
        stream::Leftovers {
            unfinished: 2,
            finished: 1,
            discarded: 0
        }
    );
    assert!(!inbox.exists());
    assert_eq!(
        prepared.remove_leftovers().unwrap(),
        stream::Leftovers::default()
    );
    let summary = prepared.summary().unwrap();
    prepared
        .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
        .unwrap()
        .finish();
    sender.join().unwrap();
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"original"
    );
    assert!(!inbox.exists());
    assert!(!contains(&target.0, b"CANARY_LEFT"));
    assert!(!contains(&target.0, SAFE.as_bytes()));
}

#[test]
fn a_verified_export_keeps_its_records_until_the_command_can_report_it_complete() {
    let target = Tree::new();
    let status = |target: &Tree| {
        stream::operations::manage(
            &target.0.join(".oblivion-transfers"),
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Export,
            Action::Status,
        )
        .unwrap()
        .state
    };
    for confirmed in [false, true] {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sender = export_source(sender, source(), |channel, selection| {
            selection.send_data(channel).unwrap();
            let _: oblivion_transfer::Receipt = read_message(channel, 1024).unwrap();
            channel.write_all(b"copied\n").unwrap();
        });
        let prepared = stream::PreparedDownload::prepare(
            channel(receiver),
            &["workspace/project".into()],
            &target.0,
            context(Direction::Export),
        )
        .unwrap();
        let summary = prepared.summary().unwrap();
        let received = prepared
            .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
            .unwrap();
        sender.join().unwrap();
        assert_eq!(received.receipt().manifest_sha256, summary.manifest_sha256);
        if confirmed {
            assert_eq!(received.finish().manifest_sha256, summary.manifest_sha256);
            assert_eq!(status(&target), State::Unknown);
            assert_eq!(fs::read_dir(&target.0).unwrap().count(), 1);
        } else {
            // Such as a release the controller refused: status still finds the copy.
            drop(received);
            assert!(!contains(&target.0.join(".oblivion-transfers"), b"original"));
            assert_eq!(status(&target), State::Published);
            // M-220: and then removes its records.
            assert_eq!(status(&target), State::Unknown);
            assert!(!target.0.join(".oblivion-transfers").exists());
            fs::remove_dir_all(target.0.join("project")).unwrap();
        }
    }
}

#[test]
fn status_removes_only_the_records_of_an_export_it_finds_published() {
    // M-220: an export killed while it printed "Finalizing" had published its
    // copy but left its records in the user's folder. The status that finds
    // it published removes them, and the inbox once empty, but never the
    // copy or what another export left.
    use std::os::unix::fs::DirBuilderExt;
    let private = |path: &std::path::Path| {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
            .unwrap()
    };
    let status = |target: &Tree| {
        stream::operations::manage(
            &target.0.join(".oblivion-transfers"),
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Export,
            Action::Status,
        )
    };
    let published = |target: &Tree| {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sender = export_source(sender, source(), |channel, selection| {
            selection.send_data(channel).unwrap();
            let _: oblivion_transfer::Receipt = read_message(channel, 1024).unwrap();
            channel.write_all(b"copied\n").unwrap();
        });
        let prepared = stream::PreparedDownload::prepare(
            channel(receiver),
            &["workspace/project".into()],
            &target.0,
            context(Direction::Export),
        )
        .unwrap();
        let summary = prepared.summary().unwrap();
        // A killed command never finishes what it received.
        drop(
            prepared
                .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
                .unwrap(),
        );
        sender.join().unwrap();
        summary.manifest_sha256
    };
    let other = "f".repeat(32);
    for other_left in [false, true] {
        let target = Tree::new();
        let inbox = target.0.join(".oblivion-transfers");
        let digest = published(&target);
        assert!(inbox.join(ID).join("published").exists());
        if other_left {
            // What another export, killed before it finished, left.
            private(&inbox.join("operations").join(&other));
            fs::write(
                inbox.join("operations").join(&other).join("context.json"),
                SAFE,
            )
            .unwrap();
            private(&inbox.join(&other).join("files/project"));
            fs::write(
                inbox.join(&other).join("files/project/note.txt"),
                b"CANARY_OTHER",
            )
            .unwrap();
        }
        let outcome = status(&target).unwrap();
        assert_eq!(outcome.state, State::Published);
        assert_eq!(outcome.receipt.unwrap().manifest_sha256, digest);
        assert_eq!(
            fs::read(target.0.join("project/note.txt")).unwrap(),
            b"original"
        );
        assert!(!inbox.join(ID).exists());
        assert!(!inbox.join("operations").join(ID).exists());
        let mut names: Vec<_> = fs::read_dir(&target.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        if other_left {
            assert_eq!(names, [".oblivion-transfers", "project"]);
            assert_eq!(
                fs::read(inbox.join(&other).join("files/project/note.txt")).unwrap(),
                b"CANARY_OTHER"
            );
            assert_eq!(
                fs::read(inbox.join("operations").join(&other).join("context.json")).unwrap(),
                SAFE.as_bytes()
            );
        } else {
            assert_eq!(names, ["project"]);
        }
        // Nothing of this export is left to find.
        assert_eq!(status(&target).unwrap().state, State::Unknown);
    }
    // An inbox linked in from another folder is not this folder's: status
    // refuses it and removes nothing there.
    let target = Tree::new();
    published(&target);
    let linked = Tree::new();
    std::os::unix::fs::symlink(
        target.0.join(".oblivion-transfers"),
        linked.0.join(".oblivion-transfers"),
    )
    .unwrap();
    assert!(status(&linked).is_err());
    assert!(
        target
            .0
            .join(".oblivion-transfers")
            .join(ID)
            .join("published")
            .exists()
    );
    assert_eq!(status(&target).unwrap().state, State::Published);
    assert!(!target.0.join(".oblivion-transfers").exists());
}

#[test]
fn the_next_export_counts_a_discarded_export_apart_from_unfinished_ones() {
    // L-504: a discard the person ran keeps only the record that lets status
    // say the export was removed. The next export removes it too, and does
    // not call it an unfinished export.
    use std::os::unix::fs::DirBuilderExt;
    let private = |path: &std::path::Path| {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
            .unwrap()
    };
    let target = Tree::new();
    let inbox = target.0.join(".oblivion-transfers");
    // What an export killed while copying leaves: its record and staging.
    private(&inbox);
    stream::operations::begin(&inbox, &target.0, &context(Direction::Export)).unwrap();
    private(&inbox.join(ID).join("files/project"));
    fs::write(inbox.join(ID).join("files/project/note.txt"), b"CANARY_LEFT").unwrap();
    let manage = |action| {
        stream::operations::manage(
            &inbox,
            &target.0,
            ID,
            SAFE,
            OPENING,
            Direction::Export,
            action,
        )
        .unwrap()
    };
    let stopped = manage(Action::Status);
    assert!(stopped.state == State::Incomplete && stopped.can_discard);
    assert_eq!(manage(Action::Discard).state, State::Discarded);
    assert_eq!(manage(Action::Status).state, State::Discarded);
    assert!(!contains(&inbox, b"CANARY_LEFT"));

    let (sender, receiver) = UnixStream::pair().unwrap();
    let sender = export_source(sender, source(), |channel, selection| {
        selection.send_data(channel).unwrap();
        let _: oblivion_transfer::Receipt = read_message(channel, 1024).unwrap();
        channel.write_all(b"copied\n").unwrap();
    });
    let prepared = stream::PreparedDownload::prepare(
        channel(receiver),
        &["workspace/project".into()],
        &target.0,
        Context {
            id: "e".repeat(32),
            ..context(Direction::Export)
        },
    )
    .unwrap();
    assert_eq!(
        prepared.remove_leftovers().unwrap(),
        stream::Leftovers {
            unfinished: 0,
            finished: 0,
            discarded: 1
        }
    );
    assert!(!inbox.exists());
    let summary = prepared.summary().unwrap();
    prepared
        .receive(&summary.manifest_sha256, &mut |_, _| Ok(()))
        .unwrap()
        .finish();
    sender.join().unwrap();
    assert_eq!(
        fs::read(target.0.join("project/note.txt")).unwrap(),
        b"original"
    );
    assert!(!inbox.exists());
}

#[test]
fn a_refusal_before_staging_allows_retrying_the_same_reviewed_operation() {
    // Automatic Safe growth retries the import with the ID the person
    // reviewed. The receiver's space refusal leaves only its context record.
    let inbox = Tree::new();
    let target = Tree::new();
    let reviewed = context(Direction::Import);
    stream::operations::begin(&inbox.0, &target.0, &reviewed).unwrap();
    let records = inbox.0.join("operations").join(ID);
    assert_eq!(fs::read_dir(&records).unwrap().count(), 1);
    stream::operations::begin(&inbox.0, &target.0, &reviewed).unwrap();

    let changed = Context {
        name: "another".into(),
        ..reviewed.clone()
    };
    assert!(stream::operations::begin(&inbox.0, &target.0, &changed).is_err());

    // Once staging exists, the same ID is never accepted again.
    fs::create_dir(inbox.0.join(ID)).unwrap();
    assert!(stream::operations::begin(&inbox.0, &target.0, &reviewed).is_err());
    fs::remove_dir(inbox.0.join(ID)).unwrap();

    // A discarded record is final even though its operation directory is small.
    fs::write(records.join("discarded"), b"").unwrap();
    assert!(stream::operations::begin(&inbox.0, &target.0, &reviewed).is_err());
}
