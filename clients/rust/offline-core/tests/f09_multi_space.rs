//! Synthetic F09 observations only. No real user folders or remote accounts.
#![forbid(unsafe_code)]

use offline_core::multi_space::{
    Access, Content, FolderState, Location, MultiSpace, RootKey, SpaceKey, SyncError, Target,
    Upload, UploadPlan,
};

const ORIGIN: &str = "https://drive.example.test";
const FILE: Content = Content {
    sha256: [7; 32],
    size: 12,
};

fn key(space_id: &str) -> RootKey {
    RootKey {
        space: SpaceKey::new(ORIGIN, "alice", space_id).unwrap(),
        root_id: "root".into(),
    }
}

fn target(key: &RootKey, id: &str, access: Access) -> Target {
    Target {
        space: key.space.clone(),
        object_id: id.into(),
        display_name: "项目".into(),
        access,
    }
}

fn clear(path: &str) -> Location<'_> {
    Location {
        path,
        state: FolderState::Clear,
    }
}

fn register(sync: &mut MultiSpace, root: &RootKey, path: &str) -> Result<(), SyncError> {
    sync.register(
        root.clone(),
        target(root, "folder", Access::ReadWrite),
        clear(path),
    )
}

fn transfer(sync: &MultiSpace, root: &RootKey, path: &str, content: Content) -> Upload {
    let UploadPlan::Transfer(upload) = sync.plan_upload(root, path, content).unwrap() else {
        panic!("expected a transfer");
    };
    upload
}

#[test]
fn identical_names_and_ids_keep_their_own_grants_and_targets() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    let b = key("b");
    register(&mut sync, &a, "/mirror/team")?;
    let read_only = target(&b, "other-folder", Access::ReadOnly);
    sync.register(b.clone(), read_only.clone(), clear("/mirror/team-2"))?;
    assert_eq!(sync.root(&b)?.subtree, read_only);
    assert!(matches!(
        sync.plan_upload(&b, "report", FILE),
        Err(SyncError::ReadOnly)
    ));

    let first = target(&b, "one", Access::ReadOnly);
    let second = target(&a, "two", Access::ReadWrite);
    sync.add_shortcut(&a, "same", first.clone())?;
    sync.add_shortcut(&a, "other", second.clone())?;
    sync.add_shortcut(&b, "same", second.clone())?;
    assert_eq!(
        sync.add_shortcut(&a, "same", second.clone()),
        Err(SyncError::DuplicateShortcut)
    );
    assert_eq!(sync.shortcut(&a, "same")?, &first);
    assert_eq!(sync.shortcut(&a, "other")?, &second);
    assert_eq!(sync.shortcut(&b, "same")?.access, Access::ReadOnly);
    assert_eq!(sync.shortcut(&b, "same")?.object_id, "two");
    sync.unlink(&a, "same")?;
    assert_eq!(sync.shortcut(&a, "same"), Err(SyncError::UnknownShortcut));
    assert_eq!(sync.root(&b)?.subtree, read_only);
    Ok(())
}

#[test]
fn roots_reject_ambiguous_paths_and_overlap_in_both_directions() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    let mut b = key("b");
    b.space = SpaceKey::new(ORIGIN, "bob", "a")?;
    register(&mut sync, &a, "C:/Sync/Team")?;
    assert_eq!(
        register(&mut sync, &a, "/other"),
        Err(SyncError::DuplicateRoot)
    );
    for path in ["c:/sync/team", "C:/Sync", "C:/SYNC/team/nested"] {
        assert_eq!(register(&mut sync, &b, path), Err(SyncError::Overlap));
    }
    register(&mut sync, &b, "C:/Sync/Team2")?;
    for path in ["C:/Sync/Team/sub", "C:/Sync/Team2", "C:/Sync"] {
        assert_eq!(sync.relocate(&a, clear(path)), Err(SyncError::Overlap));
    }
    for path in [
        "",
        "/",
        "relative",
        "C:",
        "C:relative",
        "C:/",
        "//host/share",
        "/dir/",
        "/dir//file",
        "/dir/.",
        "/dir/../out",
        "/dir/.. /out",
        "/dir/name.",
        "/dir/COM1.txt",
        "/dir/file:stream",
        r"C:\dir\..\out",
        "/dir/\0x",
    ] {
        assert_eq!(
            sync.relocate(&a, clear(path)),
            Err(SyncError::InvalidPath),
            "{path:?}"
        );
    }
    for path in [
        "",
        "../x",
        "a/../../x",
        "/abs",
        "D:/file",
        r"a\..\b",
        "a//b",
        "a/.",
        "x\n",
    ] {
        assert_eq!(
            sync.set_excluded(&a, path, true),
            Err(SyncError::InvalidPath)
        );
        assert!(matches!(
            sync.plan_upload(&a, path, FILE),
            Err(SyncError::InvalidPath)
        ));
    }
    assert_eq!(sync.root(&a)?.path, "C:/Sync/Team");
    Ok(())
}

#[test]
fn foreign_or_uncertain_markers_block_both_registration_and_move() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    let b = key("b");
    register(&mut sync, &a, "/a")?;
    for (state, error) in [
        (FolderState::ForeignMarker, SyncError::ForeignMarker),
        (FolderState::Managed(&b), SyncError::ForeignMarker),
        (FolderState::Unverified, SyncError::Unverified),
        (FolderState::Conflict, SyncError::Conflict),
    ] {
        let live = Location {
            path: "/new",
            state,
        };
        assert_eq!(sync.relocate(&a, live), Err(error));
        let other = key("other");
        assert!(sync
            .register(other.clone(), target(&other, "id", Access::ReadWrite), live)
            .is_err());
        assert!(matches!(sync.root(&other), Err(SyncError::UnknownRoot)));
        assert_eq!(sync.root(&a)?.path, "/a");
    }
    sync.relocate(
        &a,
        Location {
            path: "/new",
            state: FolderState::Managed(&a),
        },
    )?;
    assert_eq!(sync.root(&a)?.path, "/new");
    Ok(())
}

#[test]
fn selection_and_relocation_preserve_upload_progress() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    let sibling = RootKey {
        root_id: "second".into(),
        ..a.clone()
    };
    register(&mut sync, &a, "/a")?;
    sync.register(
        sibling.clone(),
        target(&a, "other", Access::ReadWrite),
        clear("/b"),
    )?;
    let path = "team/notes";
    let start = transfer(&sync, &a, path, FILE);
    let racing = transfer(&sync, &a, path, FILE);
    assert_eq!(sync.acknowledge(&sibling, racing, 4), Err(SyncError::Stale));
    sync.acknowledge(&a, start, 4)?;
    let late = transfer(&sync, &a, path, FILE);
    sync.set_excluded(&a, "Team", true)?;
    assert!(matches!(
        sync.plan_upload(&a, path, FILE)?,
        UploadPlan::Excluded
    ));
    assert!(sync.root(&a)?.is_excluded("team")?);
    assert!(!sync.root(&a)?.is_excluded("teammate/notes")?);
    assert_eq!(transfer(&sync, &sibling, path, FILE).offset(), 0);
    assert_eq!(sync.acknowledge(&a, late, 8), Err(SyncError::Stale));
    sync.relocate(&a, clear("/moved"))?;
    assert!(sync.root(&a)?.is_excluded(path)?);
    sync.set_excluded(&a, "team", false)?;
    let old_location = transfer(&sync, &a, path, FILE);
    sync.relocate(&a, clear("/final"))?;
    assert_eq!(sync.acknowledge(&a, old_location, 6), Err(SyncError::Stale));
    let resumed = transfer(&sync, &a, path, FILE);
    assert_eq!(resumed.offset(), 4);
    let stale = transfer(&sync, &a, path, FILE);
    sync.acknowledge(&a, resumed, FILE.size)?;
    assert_eq!(sync.acknowledge(&a, stale, 5), Err(SyncError::Stale));
    sync.relocate(&a, clear("/next"))?;
    assert!(matches!(
        sync.plan_upload(&a, path, FILE)?,
        UploadPlan::Current
    ));
    let edited = Content {
        sha256: [8; 32],
        ..FILE
    };
    assert_eq!(transfer(&sync, &a, path, edited).offset(), 0);
    Ok(())
}

#[test]
fn invalid_offsets_and_empty_files_require_valid_receipts() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    register(&mut sync, &a, "/a")?;
    let initial = transfer(&sync, &a, "file", FILE);
    sync.acknowledge(&a, initial, 3)?;
    for offset in [2, 13] {
        let upload = transfer(&sync, &a, "file", FILE);
        assert_eq!(
            sync.acknowledge(&a, upload, offset),
            Err(SyncError::InvalidProgress)
        );
    }
    assert_eq!(transfer(&sync, &a, "file", FILE).offset(), 3);
    let stale = transfer(&sync, &a, "file", FILE);
    let edited = Content {
        sha256: [8; 32],
        ..FILE
    };
    for content in [edited, FILE] {
        let upload = transfer(&sync, &a, "file", content);
        assert_eq!(upload.offset(), 0);
        sync.acknowledge(&a, upload, 3)?;
    }
    assert_eq!(sync.acknowledge(&a, stale, 12), Err(SyncError::Stale));
    let empty = Content {
        size: 0,
        sha256: [9; 32],
    };
    let upload = transfer(&sync, &a, "empty", empty);
    sync.acknowledge(&a, upload, 0)?;
    assert!(matches!(
        sync.plan_upload(&a, "empty", empty)?,
        UploadPlan::Current
    ));
    Ok(())
}

#[test]
fn takeover_requires_fresh_preview_and_reserves_the_way_back() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("a");
    let b = key("b");
    register(&mut sync, &a, "/mirror")?;
    let known = Location {
        path: "/synthetic/Documents",
        state: FolderState::KnownFolder,
    };
    assert_eq!(sync.relocate(&a, known), Err(SyncError::TakeoverRequired));
    let preview = sync.preview_takeover(&a, known)?;
    assert_eq!(preview.paths(), ("/mirror", known.path));
    assert_eq!(sync.root(&a)?.path, "/mirror");
    let conflict = Location {
        state: FolderState::Conflict,
        ..known
    };
    assert_eq!(
        sync.confirm_takeover(&a, preview, conflict),
        Err(SyncError::Conflict)
    );
    assert_eq!(sync.root(&a)?.path, "/mirror");

    let preview = sync.preview_takeover(&a, known)?;
    sync.relocate(&a, clear("/temp"))?;
    sync.relocate(&a, clear("/mirror"))?;
    assert_eq!(
        sync.confirm_takeover(&a, preview, known),
        Err(SyncError::Stale)
    );
    let preview = sync.preview_takeover(&a, known)?;
    let changed = Location {
        path: "/synthetic/Pictures",
        ..known
    };
    assert_eq!(
        sync.confirm_takeover(&a, preview, changed),
        Err(SyncError::Stale)
    );
    let preview = sync.preview_takeover(&a, known)?;
    sync.confirm_takeover(&a, preview, known)?;
    assert_eq!(sync.root(&a)?.path, known.path);
    assert_eq!(sync.root(&a)?.return_path(), Some("/mirror"));
    assert_eq!(
        register(&mut sync, &b, "/mirror/x"),
        Err(SyncError::Overlap)
    );
    assert_eq!(
        sync.relocate(&a, clear("/new")),
        Err(SyncError::TakeoverRequired)
    );
    assert_eq!(
        sync.undo_takeover(&a, clear("/other")),
        Err(SyncError::Stale)
    );
    let occupied = Location {
        path: "/mirror",
        state: FolderState::ForeignMarker,
    };
    assert_eq!(
        sync.undo_takeover(&a, occupied),
        Err(SyncError::ForeignMarker)
    );
    assert_eq!(sync.root(&a)?.path, known.path);
    sync.undo_takeover(&a, clear("/mirror"))?;
    assert_eq!(sync.root(&a)?.path, "/mirror");
    assert_eq!(sync.root(&a)?.return_path(), None);
    Ok(())
}

#[test]
fn revocation_fences_all_roots_in_one_space_and_both_shortcut_endpoints() -> Result<(), SyncError> {
    let mut sync = MultiSpace::default();
    let a = key("team");
    let second = RootKey {
        root_id: "sub".into(),
        ..a.clone()
    };
    let b = key("sibling");
    let bob = RootKey {
        space: SpaceKey::new(ORIGIN, "bob", "team")?,
        ..a.clone()
    };
    let remote = RootKey {
        space: SpaceKey::new("https://drive.example.test:8443", "alice", "team")?,
        ..a.clone()
    };
    for (root, path) in [
        (&a, "/a"),
        (&second, "/second"),
        (&b, "/b"),
        (&bob, "/bob"),
        (&remote, "/remote"),
    ] {
        register(&mut sync, root, path)?;
        sync.add_shortcut(root, "link", target(root, "item", Access::ReadOnly))?;
    }
    for other in [&bob, &remote] {
        assert_eq!(
            sync.add_shortcut(&a, "outside", target(other, "id", Access::ReadWrite)),
            Err(SyncError::WrongAccount)
        );
    }
    sync.add_shortcut(&b, "incoming", target(&a, "id", Access::ReadOnly))?;
    let pending = transfer(&sync, &a, "file", FILE);
    let sibling = transfer(&sync, &b, "file", FILE);
    let known = Location {
        path: "/synthetic/Desktop",
        state: FolderState::KnownFolder,
    };
    let preview = sync.preview_takeover(&a, known)?;
    sync.revoke(&SpaceKey::new(
        "HTTPS://DRIVE.EXAMPLE.TEST:443",
        "alice",
        "team",
    )?);
    assert!(matches!(sync.root(&a), Err(SyncError::Revoked)));
    sync.revoke(&a.space);
    for root in [&a, &second] {
        assert!(matches!(sync.root(root), Err(SyncError::Revoked)));
        assert_eq!(sync.shortcut(root, "link"), Err(SyncError::Revoked));
        assert_eq!(sync.relocate(root, clear("/new")), Err(SyncError::Revoked));
        assert_eq!(
            sync.set_excluded(root, "folder", true),
            Err(SyncError::Revoked)
        );
        assert!(matches!(
            sync.plan_upload(root, "file", FILE),
            Err(SyncError::Revoked)
        ));
    }
    assert_eq!(
        sync.confirm_takeover(&a, preview, known),
        Err(SyncError::Revoked)
    );
    assert_eq!(sync.acknowledge(&a, pending, 8), Err(SyncError::Revoked));
    let new_root = RootKey {
        root_id: "new".into(),
        ..a.clone()
    };
    assert_eq!(
        register(&mut sync, &new_root, "/new"),
        Err(SyncError::Revoked)
    );
    assert_eq!(sync.shortcut(&b, "incoming"), Err(SyncError::Revoked));
    assert_eq!(
        sync.add_shortcut(&b, "retry", target(&a, "id", Access::ReadOnly)),
        Err(SyncError::Revoked)
    );
    assert_eq!(sync.relocate(&b, clear("/a")), Err(SyncError::Overlap));
    sync.acknowledge(&b, sibling, 8)?;
    assert_eq!(transfer(&sync, &b, "file", FILE).offset(), 8);
    for other in [&b, &bob, &remote] {
        assert_eq!(sync.shortcut(other, "link")?.space, other.space);
    }
    for other in [&bob, &remote] {
        assert_eq!(transfer(&sync, other, "file", FILE).offset(), 0);
    }
    Ok(())
}

#[test]
fn invalid_or_mismatched_identities_fail_before_reserving_a_path() -> Result<(), SyncError> {
    for origin in [
        "",
        "drive.test",
        "https://",
        "https://host/path",
        "https://user@host",
        "https://host:0",
        "https://host:+443",
        "https://127.1",
        "https://0x7f000001",
    ] {
        assert_eq!(
            SpaceKey::new(origin, "alice", "a"),
            Err(SyncError::InvalidIdentity)
        );
    }
    assert_eq!(
        SpaceKey::new(ORIGIN, " ", "a"),
        Err(SyncError::InvalidIdentity)
    );
    assert_eq!(
        SpaceKey::new(ORIGIN, "alice", ""),
        Err(SyncError::InvalidIdentity)
    );
    let a = key("a");
    assert_eq!(a.space.parts(), (ORIGIN, "alice", "a"));
    let mut sync = MultiSpace::default();
    assert_eq!(
        sync.register(
            a.clone(),
            target(&key("b"), "id", Access::ReadWrite),
            clear("/a")
        ),
        Err(SyncError::InvalidIdentity)
    );
    register(&mut sync, &a, "/a")?;
    Ok(())
}
