#![cfg(windows)]
//! Actual Windows receiver filesystem operations with a bounded source reply
//! transcript. Only transport delivery/ACK loss is controlled by the fixture.
use oblivion_native_windows::security::Identity;
use oblivion_transfer::copy_protocol::Transport;
use oblivion_transfer::endpoint::{SelectionOffer, write_message};
use oblivion_transfer::native_files::{Action, Context, Direction, State, TransfersQuery};
use oblivion_transfer::selection::{Input, Plan};
use oblivion_transfer::stream::{PreparedDownload, operations};
use oblivion_transfer::{Entry, Limits, Manifest};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

struct Area(PathBuf);
impl Area {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "oblivion-windows-destination-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_directory(&path);
        Self(path)
    }
    fn inbox(&self) -> PathBuf {
        self.0.join(".oblivion-transfers")
    }
}

/// A folder only the current account can use, as Oblivion creates its own.
fn private_directory(path: &Path) {
    let identity = Identity::current().unwrap();
    let descriptor = identity.file_descriptor().unwrap();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let wide = path
        .to_str()
        .unwrap()
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    assert_ne!(unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) }, 0);
}
impl Drop for Area {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Reply {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}
impl Read for Reply {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.input.read(output)
    }
}
impl Write for Reply {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.output.write(input)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Transport for Reply {
    fn check(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn context() -> Context {
    Context {
        id: "a".repeat(32),
        safe_id: "b".repeat(32),
        opening: "c".repeat(32),
        direction: Direction::Export,
        name: "result".into(),
    }
}
fn manifest(bytes: &[u8]) -> Manifest {
    Manifest::new(
        vec![Entry::File {
            path: "item".into(),
            size: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        }],
        Limits {
            entries: 100,
            bytes: 1024,
        },
    )
    .unwrap()
}
fn prepared(
    target: &Path,
    context: Context,
    manifest: &Manifest,
    bytes: &[u8],
    completed: bool,
) -> io::Result<PreparedDownload<Reply>> {
    let directory = matches!(manifest.entries()[0], Entry::Directory { .. });
    let selected = vec!["workspace/item".to_owned()];
    let plan = Plan::new(&[Input {
        path: selected[0].clone(),
        directory,
    }])?;
    let mut input = Vec::new();
    write_message(
        &mut input,
        &SelectionOffer {
            directories: vec![directory],
            plan,
        },
    )?;
    manifest.write(&mut input)?;
    input.extend_from_slice(bytes);
    input.extend_from_slice(b"OBLVEND1");
    if completed {
        input.extend_from_slice(b"copied\n");
    }
    PreparedDownload::prepare(
        Reply {
            input: Cursor::new(input),
            output: Vec::new(),
        },
        &selected,
        target,
        context,
    )
}
fn status(
    area: &Area,
    context: &Context,
    opening: &str,
    action: Action,
) -> oblivion_transfer::native_files::Status {
    operations::manage(
        &area.inbox(),
        &area.0,
        &context.id,
        &context.safe_id,
        opening,
        Direction::Export,
        action,
    )
    .unwrap()
}

#[test]
fn lost_final_ack_is_published_and_discovered_after_every_handle_was_closed() {
    let area = Area::new();
    let context = context();
    let manifest = manifest(b"verified data");
    let prepared = prepared(&area.0, context.clone(), &manifest, b"verified data", false).unwrap();
    assert!(
        !area.inbox().exists(),
        "review must not create receiver staging"
    );
    assert!(
        fs::rename(&area.0, area.0.with_extension("moved")).is_err(),
        "review must pin its actual target object"
    );
    let digest = prepared.summary().unwrap().manifest_sha256;
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    assert_eq!(fs::read(area.0.join("result")).unwrap(), b"verified data");
    let fresh_opening = "d".repeat(32);
    let query = TransfersQuery {
        safe_id: context.safe_id.clone(),
        opening: fresh_opening.clone(),
        direction: Direction::Export,
        after: None,
        limit: 8,
    };
    let page = operations::inventory(&area.inbox(), &area.0, &query).unwrap();
    page.validate(&query).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].operation_id, context.id);
    let published = status(&area, &context, &fresh_opening, Action::Status);
    assert_eq!(published.state, State::Published);
    published
        .validate(&context.id, &context.safe_id, &fresh_opening)
        .unwrap();
    assert_eq!(
        published.source_opening.as_deref(),
        Some(context.opening.as_str())
    );
    // M-220: the status that finds the export published removes its records,
    // and W-504 the inbox with its lock file. Only the copy stays.
    assert_eq!(
        status(&area, &context, &fresh_opening, Action::Status).state,
        State::Unknown
    );
    assert!(
        operations::inventory(&area.inbox(), &area.0, &query)
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(names(&area.0), ["result"]);
    assert_eq!(fs::read(area.0.join("result")).unwrap(), b"verified data");
}

/// What the user sees in the folder, hidden names included.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn moved_before_marker_recovery_keeps_the_now_edited_output_and_refuses_discard() {
    let area = Area::new();
    let context = context();
    let manifest = manifest(b"original");
    // A lost final ack keeps the records of a copy that reached the target.
    let prepared = prepared(&area.0, context.clone(), &manifest, b"original", false).unwrap();
    let digest = prepared.summary().unwrap().manifest_sha256;
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    // Durable rename observed, completion-marker durability was interrupted.
    fs::remove_file(area.inbox().join(&context.id).join("published")).unwrap();
    fs::write(area.0.join("result"), b"user edits after publication").unwrap();
    let ready = status(&area, &context, &"d".repeat(32), Action::Status);
    assert_eq!(ready.state, State::Ready);
    assert!(ready.can_recover && !ready.can_discard);
    assert!(
        operations::manage(
            &area.inbox(),
            &area.0,
            &context.id,
            &context.safe_id,
            &context.opening,
            Direction::Export,
            Action::Discard
        )
        .is_err()
    );
    assert_eq!(
        status(&area, &context, &"d".repeat(32), Action::Recover).state,
        State::Published
    );
    assert_eq!(
        fs::read(area.0.join("result")).unwrap(),
        b"user edits after publication"
    );
}

#[test]
fn existing_empty_directory_is_never_replaced_and_only_private_receive_is_discarded() {
    let area = Area::new();
    let context = context();
    let manifest = Manifest::new(
        vec![Entry::Directory {
            path: "item".into(),
        }],
        Limits {
            entries: 1,
            bytes: 1,
        },
    )
    .unwrap();
    let prepared = prepared(&area.0, context.clone(), &manifest, b"", true).unwrap();
    // Taken after the review: an occupied name never reaches it.
    fs::create_dir(area.0.join("result")).unwrap();
    let digest = prepared.summary().unwrap().manifest_sha256;
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    // The copy never reached the target, so the export discarded its private
    // receive and records itself, and W-504 its inbox with the lock file.
    assert_eq!(
        status(&area, &context, &context.opening, Action::Status).state,
        State::Unknown
    );
    assert_eq!(names(&area.0), ["result"]);
    assert!(area.0.join("result").is_dir());
    assert_eq!(fs::read_dir(area.0.join("result")).unwrap().count(), 0);
}

#[test]
fn invalid_windows_names_and_case_collision_are_rejected_before_staging() {
    for name in ["CON", "document.", "file:stream", "LPT¹.txt"] {
        let area = Area::new();
        let mut context = context();
        context.name = name.into();
        assert!(prepared(&area.0, context, &manifest(b"data"), b"data", true).is_err());
        assert!(!area.inbox().exists());
    }
    let area = Area::new();
    let manifest = Manifest::new(
        vec![
            Entry::Directory {
                path: "item".into(),
            },
            Entry::Directory {
                path: "item/Name".into(),
            },
            Entry::Directory {
                path: "item/name".into(),
            },
        ],
        Limits {
            entries: 3,
            bytes: 1,
        },
    )
    .unwrap();
    assert!(prepared(&area.0, context(), &manifest, b"", true).is_err());
    assert!(!area.inbox().exists());
}

#[test]
fn missing_lock_cannot_be_recreated_by_status_or_inventory() {
    let area = Area::new();
    let context = context();
    let manifest = manifest(b"data");
    // A lost final ack keeps the inbox, its records and its lock file.
    let prepared = prepared(&area.0, context.clone(), &manifest, b"data", false).unwrap();
    let digest = prepared.summary().unwrap().manifest_sha256;
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    fs::remove_file(area.inbox().join(".lock")).unwrap();
    assert!(
        operations::manage(
            &area.inbox(),
            &area.0,
            &context.id,
            &context.safe_id,
            &context.opening,
            Direction::Export,
            Action::Status
        )
        .is_err()
    );
    let query = TransfersQuery {
        safe_id: context.safe_id,
        opening: context.opening,
        direction: Direction::Export,
        after: None,
        limit: 8,
    };
    assert!(operations::inventory(&area.inbox(), &area.0, &query).is_err());
    assert!(!area.inbox().join(".lock").exists());
}

#[test]
fn modified_private_bytes_cannot_be_published_by_recovery() {
    let area = Area::new();
    let context = context();
    let manifest = manifest(b"original");
    let prepared = prepared(&area.0, context.clone(), &manifest, b"original", false).unwrap();
    let digest = prepared.summary().unwrap().manifest_sha256;
    // A failed export removes a copy that never reached the target, so rebuild
    // what a crash after the publication record and before the move leaves:
    // the records of a lost final ack, with the same file moved back.
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    let transaction = area.inbox().join(&context.id);
    fs::remove_file(transaction.join("published")).unwrap();
    fs::rename(area.0.join("result"), transaction.join("files/item")).unwrap();
    assert!(status(&area, &context, &context.opening, Action::Status).can_recover);
    fs::write(
        area.inbox().join(&context.id).join("files/item"),
        b"tampered",
    )
    .unwrap();
    assert!(
        operations::manage(
            &area.inbox(),
            &area.0,
            &context.id,
            &context.safe_id,
            &context.opening,
            Direction::Export,
            Action::Recover
        )
        .is_err()
    );
    assert!(!area.0.join("result").exists());
}

#[test]
fn changed_target_file_id_record_never_authorizes_recovery_or_inventory() {
    let area = Area::new();
    let context = context();
    let manifest = manifest(b"data");
    // A lost final ack keeps the records of a copy that reached the target.
    let prepared = prepared(&area.0, context.clone(), &manifest, b"data", false).unwrap();
    let digest = prepared.summary().unwrap().manifest_sha256;
    assert!(prepared.receive(&digest, &mut |_, _| Ok(())).is_err());
    let record = area
        .inbox()
        .join("operations")
        .join(&context.id)
        .join("context.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    value["target"]["file_id"] = serde_json::json!(vec![0u8; 16]);
    fs::write(record, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(
        operations::manage(
            &area.inbox(),
            &area.0,
            &context.id,
            &context.safe_id,
            &context.opening,
            Direction::Export,
            Action::Status
        )
        .is_err()
    );
    let query = TransfersQuery {
        safe_id: context.safe_id,
        opening: context.opening,
        direction: Direction::Export,
        after: None,
        limit: 8,
    };
    let page = operations::inventory(&area.inbox(), &area.0, &query).unwrap();
    assert!(page.entries.is_empty());
    assert_eq!(page.skipped, 1);
    assert_eq!(fs::read(area.0.join("result")).unwrap(), b"data");
}

#[test]
fn the_last_export_of_an_inbox_removes_its_lock_file_unless_another_has_it_open() {
    // W-504: the lock file goes with the last operation of its inbox, after a
    // finished export and after a status that finds one published.
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let area = Area::new();
    let manifest = manifest(b"data");
    let export = |context: Context, completed: bool| {
        let prepared = prepared(&area.0, context, &manifest, b"data", completed).unwrap();
        let digest = prepared.summary().unwrap().manifest_sha256;
        prepared.receive(&digest, &mut |_, _| Ok(()))
    };
    export(context(), true).unwrap().finish();
    assert_eq!(names(&area.0), ["result"]);

    // An export whose final ack was lost keeps its records and lock file.
    let lost = Context {
        id: "e".repeat(32),
        name: "lost".into(),
        ..context()
    };
    assert!(export(lost.clone(), false).is_err());
    assert!(area.inbox().join(".lock").exists());
    // Another export has the inbox open, as each one does from before it
    // takes the lock until it ends: status removes only the records.
    let other = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(area.inbox())
        .unwrap();
    assert_eq!(
        status(&area, &lost, &lost.opening, Action::Status).state,
        State::Published
    );
    assert_eq!(names(&area.inbox()), [".lock"]);
    drop(other);

    // The next export uses the inbox it left, and then removes it.
    let next = Context {
        id: "f".repeat(32),
        name: "next".into(),
        ..context()
    };
    export(next, true).unwrap().finish();
    assert_eq!(names(&area.0), ["lost", "next", "result"]);
    assert_eq!(fs::read(area.0.join("lost")).unwrap(), b"data");
}

#[test]
fn an_empty_inbox_a_crash_left_gets_its_lock_back_and_the_next_export_works() {
    // W-504: a crash between removing the lock file and its inbox leaves an
    // empty private inbox. Status repairs it and removes it.
    let area = Area::new();
    let context = context();
    private_directory(&area.inbox());
    assert_eq!(
        status(&area, &context, &context.opening, Action::Status).state,
        State::Unknown
    );
    assert!(names(&area.0).is_empty());

    // So does the next export, which then works as usual.
    private_directory(&area.inbox());
    let manifest = manifest(b"data");
    let prepared = prepared(&area.0, context, &manifest, b"data", true).unwrap();
    assert_eq!(
        prepared.remove_leftovers().unwrap(),
        oblivion_transfer::stream::Leftovers::default()
    );
    assert!(!area.inbox().exists());
    private_directory(&area.inbox());
    let digest = prepared.summary().unwrap().manifest_sha256;
    prepared
        .receive(&digest, &mut |_, _| Ok(()))
        .unwrap()
        .finish();
    assert_eq!(names(&area.0), ["result"]);
    assert_eq!(fs::read(area.0.join("result")).unwrap(), b"data");
}

#[test]
fn an_inbox_being_removed_is_busy_for_the_next_export_and_status() {
    // W-504: while one export removes the inbox, another opening it is told
    // the folder is busy, not given an operating system error.
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let area = Area::new();
    let manifest = manifest(b"data");
    let lost = context();
    let prepared_lost = prepared(&area.0, lost.clone(), &manifest, b"data", false).unwrap();
    let digest = prepared_lost.summary().unwrap().manifest_sha256;
    assert!(prepared_lost.receive(&digest, &mut |_, _| Ok(())).is_err());
    // Opened for deletion as remove_inbox opens it.
    let removing = fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(area.inbox())
        .unwrap();
    let next = Context {
        id: "e".repeat(32),
        name: "next".into(),
        ..context()
    };
    let prepared_next = prepared(&area.0, next, &manifest, b"data", true).unwrap();
    let digest = prepared_next.summary().unwrap().manifest_sha256;
    let busy = prepared_next
        .receive(&digest, &mut |_, _| Ok(()))
        .err()
        .unwrap();
    assert_eq!(busy.to_string(), "destination_busy");
    let busy = operations::manage(
        &area.inbox(),
        &area.0,
        &lost.id,
        &lost.safe_id,
        &lost.opening,
        Direction::Export,
        Action::Status,
    )
    .unwrap_err();
    assert_eq!(busy.to_string(), "destination_busy");
    drop(removing);
    assert_eq!(
        status(&area, &lost, &lost.opening, Action::Status).state,
        State::Published
    );
    assert_eq!(names(&area.0), ["result"]);
}
