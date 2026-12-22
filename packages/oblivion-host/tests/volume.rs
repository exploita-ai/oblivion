use oblivion_host::volume::{
    MAX_MIB, MIB, Request, Usage, automatic_growth, general_target, growth, online_growth,
    online_target, resized, size,
};

#[test]
fn capacity_requires_reserved_replacement_space_and_never_shrinks() {
    assert_eq!(size(512).unwrap(), 512 * MIB);
    assert!(size(127).is_err());
    assert!(size(u64::MAX).is_err());
    assert!(growth(512 * MIB, 512, 10_000 * MIB).is_err());
    assert!(growth(512 * MIB, 256, 10_000 * MIB).is_err());
    assert!(growth(512 * MIB, 2048, 2048 * MIB).is_err());
    assert_eq!(growth(512 * MIB, 2048, 2112 * MIB).unwrap(), 2048 * MIB);
}

#[test]
fn open_growth_needs_only_the_new_tail_and_allows_completion_retry() {
    assert_eq!(online_growth(512 * MIB, 1024, 576 * MIB).unwrap(), 1024 * MIB);
    assert!(online_growth(512 * MIB, 1024, 575 * MIB).is_err());
    assert_eq!(online_growth(512 * MIB, 512, 64 * MIB).unwrap(), 512 * MIB);
    assert!(online_growth(512 * MIB, 256, 10_000 * MIB).is_err());
    assert_eq!(online_target(600 * MIB, 640 * MIB, 104 * MIB).unwrap(), 640 * MIB);
    assert!(online_target(600 * MIB, 640 * MIB, 103 * MIB).is_err());
}

#[test]
fn the_archive_takes_the_free_runtime_space_up_to_its_capacity_and_never_shrinks() {
    let archive = 15_872 * MIB;
    // A 16 GiB runtime disk grown to 50 GiB: the filesystem has its new space
    // free, and the controller's capacity for 50 GiB is the bound.
    assert_eq!(general_target(archive, 34_348 * MIB, 50_144 * MIB), 50_144 * MIB);
    // A capacity estimate larger than the free space never overfills the disk.
    assert_eq!(general_target(archive, 34_000 * MIB, 50_144 * MIB), 49_808 * MIB);
    // Partial MiB of free space are left out.
    assert_eq!(general_target(archive, 100 * MIB + 5, 50_144 * MIB), archive + 36 * MIB);
    // Nothing to take, or less than the reserve: the archive stays as it is.
    assert_eq!(general_target(archive, 0, 50_144 * MIB), archive);
    assert_eq!(general_target(archive, 63 * MIB, 50_144 * MIB), archive);
    assert_eq!(general_target(archive, 34_000 * MIB, archive - MIB), archive);
    // A new archive on an ample disk gets its capacity.
    assert_eq!(general_target(0, 16_000 * MIB, 15_872 * MIB), 15_872 * MIB);
}

#[test]
fn automatic_growth_covers_missing_bytes_with_headroom_and_128_mib_steps() {
    // 512 + 300 + 64 = 876 -> 896 MiB; only the new tail and reserve are needed.
    let target = automatic_growth(512 * MIB, 300 * MIB, None).unwrap();
    assert_eq!(target, 896 * MIB);
    assert_eq!(online_target(512 * MIB, target, (target - 512 * MIB) + 64 * MIB).unwrap(), target);
    assert!(online_target(512 * MIB, target, (target - 512 * MIB) + 63 * MIB).is_err());
    // Named free space: 300 - 220 = 80 missing -> 512 + 80 + 64 = 656 -> 768.
    assert_eq!(automatic_growth(512 * MIB, 300 * MIB, Some(220 * MIB)).unwrap(), 768 * MIB);
    // Always at least one full step, even for a one-byte deficit.
    assert_eq!(automatic_growth(512 * MIB, 1, Some(0)).unwrap(), 640 * MIB);
    assert_eq!(automatic_growth(600 * MIB, 10, None).unwrap(), 768 * MIB);
    assert!(automatic_growth(512 * MIB, 0, None).is_err());
    assert!(automatic_growth(512 * MIB, 1, Some(2)).is_err());
    assert!(automatic_growth(MAX_MIB * MIB, 1, None).is_err());
}

#[test]
fn storage_requests_reject_paths_and_never_expose_secrets_in_debug() {
    for json in [
        r#"{"action":"grow","id":"../vault","mib":2048,"password":"x"}"#,
        r#"{"action":"create","mib":512,"password":"short"}"#,
    ] {
        let request: Request = serde_json::from_str(json).unwrap();
        assert!(request.validate().is_err());
    }
    assert!(
        serde_json::from_str::<Request>(r#"{"action":"usage","path":"/vault/state"}"#).is_err()
    );
    let request: Request = serde_json::from_str(
        r#"{"action":"grow","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","mib":2048,"password":"old"}"#,
    )
    .unwrap();
    assert!(request.validate().is_ok());
    for json in [
        r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":1048576,"free":null}"#,
        r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":1048576,"free":0}"#,
    ] {
        let request: Request = serde_json::from_str(json).unwrap();
        assert!(request.validate().is_ok());
    }
    for json in [
        r#"{"action":"grow-auto","id":"../vault","needed":1048576,"free":null}"#,
        r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":0,"free":null}"#,
        r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":1099511627777,"free":null}"#,
        r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":1048576,"free":1048577}"#,
    ] {
        let request: Request = serde_json::from_str(json).unwrap();
        assert!(request.validate().is_err());
    }
    assert!(
        serde_json::from_str::<Request>(
            r#"{"action":"grow-auto","id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","needed":1048576,"free":null,"password":"x"}"#
        )
        .is_err()
    );
}

#[test]
fn maintenance_success_requires_the_filesystem_to_fill_the_expanded_mapping() {
    assert!(resized(2048 * MIB, 2032 * MIB, 2032 * MIB));
    assert!(!resized(2048 * MIB, 2032 * MIB, 496 * MIB));
    assert!(!resized(2048 * MIB, 496 * MIB, 496 * MIB));
    assert!(!resized(2048 * MIB, 0, 0));
    assert!(!resized(2048 * MIB, 2032 * MIB, 2032 * MIB + 1));
    // The last block group that resize2fs leaves out (W-401).
    assert!(resized(658 * MIB, 642 * MIB, 640 * MIB));
    assert!(!resized(2048 * MIB, 2032 * MIB, 2016 * MIB));
    assert!(
        Usage {
            capacity: 100,
            used: 10,
            available: 80
        }
        .valid()
    );
    assert!(
        !Usage {
            capacity: 100,
            used: 10,
            available: 100
        }
        .valid()
    );
}
