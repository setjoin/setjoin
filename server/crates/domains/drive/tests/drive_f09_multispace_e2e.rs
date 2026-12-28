//! Drive F09 (#1118) workflows against the public in-memory sync planner.

use setjoin_drive::sync_root_relocation::{
    Access::{self, ReadOnly, ReadWrite},
    Content,
    FolderState::{Clear, Conflict, KnownFolder},
    Location, NodeKey, PlanError, ResumeCursors, RollbackPlan, Shortcut, SyncPlanner, Target,
    UploadCheckpoint, UploadPlan,
};

// Both spaces use the same display names and local node numbers.
const PERSONAL: NodeKey = NodeKey {
    tenant_id: 1,
    space_id: 10,
    node_id: 1,
};
const TEAM: NodeKey = NodeKey {
    space_id: 20,
    ..PERSONAL
};
const DATA: Content = Content {
    sha256: [7; 32],
    size: 64,
};

fn child(root: NodeKey, node_id: i64) -> NodeKey {
    NodeKey { node_id, ..root }
}

fn target(key: NodeKey, access: Access) -> Target {
    Target {
        key,
        access,
        display_name: "Projects".into(),
    }
}

fn clear(path: &str) -> Location<'_> {
    Location { path, state: Clear }
}

fn progress(root: NodeKey, change_seq: u64, confirmed_bytes: u64) -> ResumeCursors {
    ResumeCursors {
        change_seq,
        access_invalidations: Some(format!("access-{}", root.space_id)),
        uploads: [(
            child(root, 3),
            UploadCheckpoint {
                content: DATA,
                confirmed_bytes,
            },
        )]
        .into(),
    }
}

fn two_spaces(team_access: Access) -> Result<SyncPlanner, PlanError> {
    let mut planner = SyncPlanner::default();
    planner.select(
        target(PERSONAL, ReadWrite),
        clear("/sync/personal"),
        progress(PERSONAL, 41, 16),
    )?;
    planner.select(
        target(TEAM, team_access),
        clear("/sync/team"),
        progress(TEAM, 92, DATA.size),
    )?;
    Ok(planner)
}

#[test]
fn exclusions_and_resume_receipts_follow_only_their_own_space() -> Result<(), PlanError> {
    let mut planner = two_spaces(ReadWrite)?;
    let personal = [child(PERSONAL, 2), child(PERSONAL, 3)];
    let team = [child(TEAM, 2), child(TEAM, 3)];
    let archive = clear("/archive/team");
    let team_move = planner.dry_run(TEAM, archive, None)?;

    planner.set_excluded(PERSONAL, personal[0], true)?;
    assert_eq!(
        planner.plan_upload(PERSONAL, &personal, DATA)?,
        UploadPlan::Excluded
    );
    assert_eq!(
        planner.plan_upload(PERSONAL, &[personal[0], team[1]], DATA),
        Err(PlanError::WrongScope)
    );
    // A filter change in another space must not invalidate this preview.
    planner.confirm(team_move, archive)?;
    assert_eq!(planner.root(TEAM)?.path, archive.path);
    assert_eq!(planner.plan_upload(TEAM, &team, DATA)?, UploadPlan::Current);

    let mirror = clear("/archive/personal");
    let personal_move = planner.dry_run(PERSONAL, mirror, None)?;
    planner.confirm(personal_move, mirror)?;
    assert_eq!(planner.root(PERSONAL)?.path, mirror.path);
    assert!(planner.root(PERSONAL)?.is_excluded(&personal)?);
    planner.set_excluded(PERSONAL, personal[0], false)?;
    assert_eq!(
        planner.plan_upload(PERSONAL, &personal, DATA)?,
        UploadPlan::Transfer { offset: 16 }
    );
    for changed in [
        Content { size: 65, ..DATA },
        Content {
            sha256: [8; 32],
            ..DATA
        },
    ] {
        assert_eq!(
            planner.plan_upload(PERSONAL, &personal, changed)?,
            UploadPlan::Transfer { offset: 0 }
        );
    }
    assert_eq!(planner.root(PERSONAL)?.cursors, progress(PERSONAL, 41, 16));
    assert_eq!(planner.root(TEAM)?.cursors, progress(TEAM, 92, DATA.size));
    Ok(())
}

#[test]
fn reciprocal_shortcuts_cap_grants_and_reject_foreign_targets() -> Result<(), PlanError> {
    let mut planner = two_spaces(ReadOnly)?;
    let bindings = [(PERSONAL, TEAM, ReadOnly), (TEAM, PERSONAL, ReadWrite)];
    for (root, shared, grant) in bindings {
        let alias = child(root, 4);
        let foreign = NodeKey {
            tenant_id: 2,
            ..shared
        };
        assert_eq!(
            planner.bind_shortcut(root, alias, "Shared".into(), target(foreign, ReadWrite)),
            Err(PlanError::WrongScope)
        );
        assert_eq!(planner.shortcut(alias), None);
        planner.bind_shortcut(root, alias, "Shared".into(), target(shared, grant))?;
        assert_eq!(
            planner.bind_shortcut(
                root,
                alias,
                "Other".into(),
                target(child(shared, 5), ReadWrite)
            ),
            Err(PlanError::DuplicateShortcut)
        );
    }

    for (root, shared, grant) in bindings {
        let alias = child(root, 4);
        assert_eq!(
            planner.shortcut(alias),
            Some(&Shortcut {
                root,
                display_name: "Shared".into(),
                target: target(shared, grant),
                effective_access: ReadOnly,
            })
        );
        assert_eq!(
            planner.plan_upload(root, &[alias], DATA)?,
            UploadPlan::Shortcut
        );
    }
    assert_eq!(
        planner.plan_upload(TEAM, &[child(TEAM, 3)], DATA)?,
        UploadPlan::ReadOnly
    );
    Ok(())
}

#[test]
fn known_folder_move_reserves_the_return_path_and_keeps_shortcuts() -> Result<(), PlanError> {
    let mut planner = two_spaces(ReadWrite)?;
    let original = clear("/sync/personal");
    let documents = Location {
        path: "/Documents",
        state: KnownFolder,
    };
    let inverse = || RollbackPlan {
        from: documents.path.into(),
        to: original.path.into(),
    };
    let stale = planner.dry_run(PERSONAL, documents, Some(inverse()))?;
    let alias = child(PERSONAL, 4);
    planner.bind_shortcut(PERSONAL, alias, "Shared".into(), target(TEAM, ReadWrite))?;
    assert_eq!(
        planner.confirm(stale, documents),
        Err(PlanError::StalePreview)
    );
    assert_eq!(
        planner.dry_run(PERSONAL, documents, None).unwrap_err(),
        PlanError::RollbackRequired
    );
    let wrong_space = RollbackPlan {
        to: planner.root(TEAM)?.path.clone(),
        ..inverse()
    };
    assert_eq!(
        planner
            .dry_run(PERSONAL, documents, Some(wrong_space))
            .unwrap_err(),
        PlanError::InvalidRollback
    );
    let preview = planner.dry_run(PERSONAL, documents, Some(inverse()))?;
    assert_eq!(preview.paths(), (original.path, documents.path));
    assert_eq!(preview.rollback(), Some(&inverse()));
    assert_eq!(planner.root(PERSONAL)?.path, original.path);
    planner.confirm(preview, documents)?;

    assert_eq!(
        planner
            .dry_run(TEAM, clear("/SYNC/Personal/sub"), None)
            .unwrap_err(),
        PlanError::Overlap
    );
    let blocked = Location {
        state: Conflict,
        ..original
    };
    assert_eq!(
        planner.rollback(PERSONAL, blocked),
        Err(PlanError::Conflict)
    );
    assert_eq!(planner.root(PERSONAL)?.path, documents.path);
    assert_eq!(planner.root(PERSONAL)?.rollback, Some(inverse()));
    planner.rollback(PERSONAL, original)?;
    assert_eq!(planner.root(PERSONAL)?.path, original.path);
    assert_eq!(planner.root(PERSONAL)?.rollback, None);
    assert_eq!(planner.root(PERSONAL)?.cursors, progress(PERSONAL, 41, 16));
    let binding = planner.shortcut(alias).expect("shortcut after rollback");
    assert_eq!(binding.target.key, TEAM);
    assert_eq!(binding.effective_access, ReadWrite);
    assert_eq!(
        planner.plan_upload(PERSONAL, &[alias, child(PERSONAL, 3)], DATA)?,
        UploadPlan::Shortcut
    );
    Ok(())
}

#[test]
fn competing_moves_recheck_paths_and_preserve_the_losing_root() -> Result<(), PlanError> {
    let mut planner = two_spaces(ReadWrite)?;
    let parent = clear("/mirror/projects");
    let nested = clear("/Mirror/Projects/team");
    let personal_move = planner.dry_run(PERSONAL, parent, None)?;
    let team_move = planner.dry_run(TEAM, nested, None)?;
    planner.confirm(team_move, nested)?;
    assert_eq!(
        planner.confirm(personal_move, parent),
        Err(PlanError::Overlap)
    );
    assert_eq!(planner.root(PERSONAL)?.path, "/sync/personal");
    assert_eq!(planner.root(PERSONAL)?.cursors, progress(PERSONAL, 41, 16));

    let sibling = clear("/mirror/projects-old");
    let retry = planner.dry_run(PERSONAL, sibling, None)?;
    planner.confirm(retry, sibling)?;
    assert_eq!(planner.root(PERSONAL)?.path, sibling.path);
    assert_eq!(planner.root(TEAM)?.path, nested.path);
    assert_eq!(planner.root(TEAM)?.cursors, progress(TEAM, 92, DATA.size));
    Ok(())
}

#[test]
fn identical_profiles_cannot_exchange_previews() -> Result<(), PlanError> {
    let first = two_spaces(ReadWrite)?;
    let mut second = two_spaces(ReadWrite)?;
    let destination = clear("/mirror/team");
    let foreign = first.dry_run(TEAM, destination, None)?;
    let local = second.dry_run(TEAM, destination, None)?;
    assert_eq!(foreign.paths(), local.paths());
    assert_eq!(
        second.confirm(foreign, destination),
        Err(PlanError::StalePreview)
    );
    assert_eq!(second.root(TEAM)?.path, "/sync/team");
    second.confirm(local, destination)?;
    assert_eq!(second.root(TEAM)?.path, destination.path);
    assert_eq!(first.root(TEAM)?.path, "/sync/team");
    Ok(())
}
