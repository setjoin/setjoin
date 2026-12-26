use offline_core::conflict::{
    Changes, ConflictCopy, ConflictError, CopyAction, CopyTarget, Journal, Locale, ObjectId,
    Provenance, Resolution, Scope, Snapshot, State,
};
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn scope() -> Scope {
    Scope {
        account_id: "alice".into(),
        space_id: "team".into(),
    }
}

fn synced() -> Provenance {
    let base = Snapshot {
        scope: scope(),
        object_id: ObjectId("document-42".into()),
        device_id: "desktop".into(),
        version: 7,
        sha256: digest(b"shared"),
        parent_folder: ObjectId("reports".into()),
        filename: "report.txt".into(),
    };
    Provenance {
        local: Snapshot {
            device_id: "laptop".into(),
            ..base.clone()
        },
        remote: base.clone(),
        base,
    }
}

fn divergent() -> Provenance {
    let mut p = synced();
    p.local.sha256 = digest(b"unpublished");
    p.remote.version += 1;
    p.remote.sha256 = digest(b"published");
    p.remote.filename = "final.txt".into();
    p.remote.parent_folder = ObjectId("archive".into());
    p
}

#[test]
fn identity_survives_rename_and_move_but_not_replacement() -> Result<(), ConflictError> {
    let mut p = synced();
    p.remote.version += 1;
    assert_eq!(p.compare(&scope())?.remote, Changes::default());
    p.remote.filename = "final.txt".into();
    let renamed = p.compare(&scope())?;
    assert_eq!(
        renamed.remote,
        Changes {
            renamed: true,
            ..Changes::default()
        }
    );
    assert!(!renamed.conflict);
    p.remote.filename.clone_from(&p.base.filename);
    p.remote.parent_folder = ObjectId("archive".into());
    assert_eq!(
        p.compare(&scope())?.remote,
        Changes {
            moved: true,
            ..Changes::default()
        }
    );
    p.remote.filename = "final.txt".into();
    assert_eq!(
        p.compare(&scope())?.remote,
        Changes {
            renamed: true,
            moved: true,
            edited: false
        }
    );
    // Same original path and even the same bytes belong to a new file.
    p.local.object_id = ObjectId("document-43".into());
    let mut journal = Journal::new(scope());
    assert_eq!(
        journal.stage(p, Locale::En),
        Err(ConflictError::DifferentObject)
    );
    assert_eq!(journal.entries().len(), 0);
    Ok(())
}

#[test]
fn distinguish_one_edit_convergence_and_divergent_edits() -> Result<(), ConflictError> {
    let mut p = synced();
    p.local.sha256 = digest(b"draft");
    let single = p.compare(&scope())?;
    assert_eq!(
        single.local,
        Changes {
            edited: true,
            ..Changes::default()
        }
    );
    assert!(!single.conflict);
    p.remote.version += 1;
    p.remote.sha256.clone_from(&p.local.sha256);
    let mut journal = Journal::new(scope());
    assert_eq!(
        journal.stage(p.clone(), Locale::En),
        Err(ConflictError::NoConflict)
    );
    p.remote.sha256 = digest(b"another draft");
    assert!(p.compare(&scope())?.conflict);
    assert_eq!(journal.stage(p, Locale::En)?.state(), State::Pending);
    Ok(())
}

#[test]
fn edit_against_rename_or_move_also_requires_preservation() -> Result<(), ConflictError> {
    let mut p = synced();
    p.local.sha256 = digest(b"draft");
    p.remote.filename = "revised.txt".into();
    assert!(p.compare(&scope())?.conflict);
    p.remote.filename.clone_from(&p.base.filename);
    p.remote.parent_folder = ObjectId("other".into());
    assert!(p.compare(&scope())?.conflict);
    std::mem::swap(&mut p.local, &mut p.remote);
    assert!(p.compare(&scope())?.conflict);
    Ok(())
}

#[test]
fn concurrent_edit_and_relocation_preserve_the_full_reviewed_history() -> Result<(), ConflictError>
{
    let p = divergent();
    let changes = p.compare(&scope())?;
    assert!(changes.conflict);
    assert_eq!(
        changes.remote,
        Changes {
            renamed: true,
            moved: true,
            edited: true
        }
    );
    let mut journal = Journal::new(scope());
    let pending = journal.stage(p.clone(), Locale::En)?;
    assert_eq!(pending.provenance, p);
    assert_eq!(pending.copy.parent_folder, p.local.parent_folder);
    assert_eq!(pending.copy.sha256, digest(b"unpublished"));
    assert_eq!(pending.provenance.remote.sha256, digest(b"published"));
    assert_eq!(pending.state(), State::Pending);
    assert_eq!(pending.append(), None);
    let copy = pending.copy.clone();
    let committed = journal.confirm(&copy, &p.local, &p.remote, Resolution::KeepBoth)?;
    assert_eq!(committed.append(), None);
    assert_eq!(committed.provenance, p);
    assert_eq!(committed.copy, copy);
    Ok(())
}

#[test]
fn localized_names_are_deterministic_bounded_single_components() -> Result<(), ConflictError> {
    for name in [
        "../..\\C:\\CON:evil?\0\u{202e}.txt".into(),
        "NUL.txt".into(),
        format!("{}.txt", "报表".repeat(300)),
    ] {
        let mut p = divergent();
        p.local.filename = name;
        p.local.device_id = "../../untrusted".into();
        let mut first = Journal::new(scope());
        let original = first.stage(p.clone(), Locale::En)?;
        for (locale, label) in [
            (Locale::En, "Conflict copy"),
            (Locale::Zh, "冲突副本"),
            (Locale::De, "Konfliktkopie"),
        ] {
            let mut journal = Journal::new(scope());
            let copy = &journal.stage(p.clone(), locale)?.copy;
            assert_eq!(copy.id, original.copy.id);
            assert_eq!(copy.locale, locale);
            let filename = &copy.filename;
            assert!(filename.contains(label));
            assert!(filename.len() <= 255);
            assert!(filename.ends_with(".txt"));
            assert!(!filename.starts_with("NUL."));
            assert!(!filename.contains(".."));
            assert!(!filename.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|', '\u{202e}']));
            assert!(!filename.chars().any(char::is_control));
            assert_eq!(&Journal::new(scope()).stage(p.clone(), locale)?.copy, copy);
        }
    }
    Ok(())
}

#[test]
fn stale_or_replaced_heads_cannot_confirm_even_after_recovery() -> Result<(), ConflictError> {
    let p = divergent();
    let mut journal = Journal::new(scope());
    let copy = journal.stage(p.clone(), Locale::En)?.copy.clone();
    let pending = journal.checkpoint()?;
    let mut recovered = Journal::restore(scope(), &pending)?;
    for changed in [
        Snapshot {
            version: 9,
            ..p.remote.clone()
        },
        Snapshot {
            sha256: digest(b"new bytes"),
            ..p.remote.clone()
        },
        Snapshot {
            parent_folder: ObjectId("moved".into()),
            ..p.remote.clone()
        },
        Snapshot {
            filename: "again.txt".into(),
            ..p.remote.clone()
        },
        Snapshot {
            object_id: ObjectId("replacement".into()),
            ..p.remote.clone()
        },
    ] {
        assert_eq!(
            recovered.confirm(&copy, &p.local, &changed, Resolution::KeepLocalAsNewVersion),
            Err(ConflictError::StaleHead)
        );
    }
    let local = Snapshot {
        sha256: digest(b"more work"),
        ..p.local.clone()
    };
    assert_eq!(
        recovered.confirm(&copy, &local, &p.remote, Resolution::KeepRemoteAsNewVersion),
        Err(ConflictError::StaleHead)
    );
    assert_eq!(recovered.checkpoint()?, pending);
    Ok(())
}

#[test]
fn account_and_space_are_enforced_on_stage_restore_and_confirmation() -> Result<(), ConflictError> {
    let p = divergent();
    let mut journal = Journal::new(scope());
    let copy = journal.stage(p.clone(), Locale::En)?.copy.clone();
    let pending = journal.checkpoint()?;
    for other in [
        Scope {
            account_id: "bob".into(),
            ..scope()
        },
        Scope {
            space_id: "personal".into(),
            ..scope()
        },
    ] {
        let mut foreign = p.clone();
        foreign.remote.scope = other.clone();
        assert_eq!(
            journal.stage(foreign.clone(), Locale::En),
            Err(ConflictError::WrongScope)
        );
        assert_eq!(
            Journal::new(other.clone()).stage(p.clone(), Locale::En),
            Err(ConflictError::WrongScope)
        );
        assert!(matches!(
            Journal::restore(other.clone(), &pending),
            Err(ConflictError::WrongScope)
        ));
        assert_eq!(
            journal.confirm(&copy, &p.local, &foreign.remote, Resolution::KeepBoth),
            Err(ConflictError::WrongScope)
        );
        let other_copy = ConflictCopy {
            scope: other,
            ..copy.clone()
        };
        assert_eq!(
            journal.confirm(&other_copy, &p.local, &p.remote, Resolution::KeepBoth),
            Err(ConflictError::WrongScope)
        );
    }
    assert_eq!(journal.checkpoint()?, pending);
    Ok(())
}

#[test]
fn replay_before_and_after_copy_and_commit_is_idempotent() -> Result<(), ConflictError> {
    for choice in [
        Resolution::KeepBoth,
        Resolution::KeepLocalAsNewVersion,
        Resolution::KeepRemoteAsNewVersion,
    ] {
        let p = divergent();
        let mut journal = Journal::new(scope());
        let copy = journal.stage(p.clone(), Locale::Zh)?.copy.clone();
        let pending = journal.checkpoint()?;
        let mut files = Vec::new();
        // Lose process state before creation, then after creation but before confirmation.
        for _ in 0..3 {
            let mut resumed = Journal::restore(scope(), &pending)?;
            let entry = resumed.stage(p.clone(), Locale::De)?;
            assert_eq!(entry.copy, copy);
            assert_eq!(entry.state(), State::Pending);
            let target = files
                .first()
                .map_or(CopyTarget::Vacant, CopyTarget::Tracked);
            if entry.plan_copy(target)? == CopyAction::CreateExclusive {
                files.push(entry.copy.clone());
            }
            assert_eq!(resumed.entries().len(), 1);
            assert_eq!(resumed.checkpoint()?, pending);
        }
        assert_eq!(files, std::slice::from_ref(&copy));
        let mut resumed = Journal::restore(scope(), &pending)?;
        let committed = resumed.confirm(&files[0], &p.local, &p.remote, choice)?;
        assert_eq!(committed.state(), State::Committed(choice));
        assert_eq!(committed.provenance, p);
        let append = committed.append();
        match choice {
            Resolution::KeepBoth => assert_eq!(append, None),
            _ => {
                let intent = append.as_ref().ok_or(ConflictError::InvalidCheckpoint)?;
                assert_eq!(intent.idempotency_key, copy.id);
                assert_eq!(intent.expected_head, &p.remote);
                let source = if choice == Resolution::KeepLocalAsNewVersion {
                    &p.local
                } else {
                    &p.remote
                };
                assert_eq!(intent.source, source);
            }
        }
        let saved = resumed.checkpoint()?;
        let receipt = resumed.entry(&copy.id)?;
        let mut restarted = Journal::restore(scope(), &saved)?;
        assert_eq!(restarted.stage(p.clone(), Locale::En)?, receipt);
        assert_eq!(
            restarted.confirm(&copy, &p.local, &p.remote, choice)?,
            receipt
        );
        let other = if choice == Resolution::KeepBoth {
            Resolution::KeepLocalAsNewVersion
        } else {
            Resolution::KeepBoth
        };
        assert_eq!(
            restarted.confirm(&copy, &p.local, &p.remote, other),
            Err(ConflictError::AlreadyResolved)
        );
        assert_eq!(restarted.checkpoint()?, saved);
    }
    Ok(())
}

#[test]
fn replay_never_recreates_a_missing_committed_copy() -> Result<(), ConflictError> {
    let p = divergent();
    let mut journal = Journal::new(scope());
    let copy = journal.stage(p.clone(), Locale::En)?.copy.clone();
    journal.confirm(&copy, &p.local, &p.remote, Resolution::KeepBoth)?;
    let restarted = Journal::restore(scope(), &journal.checkpoint()?)?;
    let entry = restarted.entry(&copy.id)?;
    assert_eq!(
        entry.plan_copy(CopyTarget::Tracked(&copy))?,
        CopyAction::AlreadyPresent
    );
    assert_eq!(
        entry.plan_copy(CopyTarget::Vacant),
        Err(ConflictError::CopyMismatch)
    );
    Ok(())
}

#[test]
fn occupied_targets_and_pending_copies_are_preserved() -> Result<(), ConflictError> {
    let mut p = divergent();
    let mut journal = Journal::new(scope());
    let copy = journal.stage(p.clone(), Locale::De)?.copy.clone();
    let pending = journal.checkpoint()?;
    assert_eq!(
        journal.entry(&copy.id)?.plan_copy(CopyTarget::Untracked),
        Err(ConflictError::CopyMismatch)
    );
    for occupied in [
        ConflictCopy {
            id: "unrelated".into(),
            ..copy.clone()
        },
        ConflictCopy {
            sha256: digest(b"edited copy"),
            ..copy.clone()
        },
    ] {
        assert_eq!(
            journal
                .entry(&copy.id)?
                .plan_copy(CopyTarget::Tracked(&occupied)),
            Err(ConflictError::CopyMismatch)
        );
        assert_eq!(
            journal.confirm(&occupied, &p.local, &p.remote, Resolution::KeepBoth),
            Err(ConflictError::CopyMismatch)
        );
        assert_eq!(journal.checkpoint()?, pending);
    }
    p.local.sha256 = digest(b"further edits");
    let next = journal.stage(p, Locale::De)?;
    assert_ne!(next.copy.id, copy.id);
    assert_ne!(next.copy.filename, copy.filename);
    assert_eq!(journal.entries().len(), 2);
    assert!(journal
        .entries()
        .any(|entry| entry.copy == copy && entry.state() == State::Pending));
    Ok(())
}

#[test]
fn refuse_invalid_inputs_and_damaged_checkpoints() -> Result<(), ConflictError> {
    let mut journal = Journal::new(scope());
    let mut p = divergent();
    p.remote.version = 6;
    assert_eq!(
        journal.stage(p, Locale::En),
        Err(ConflictError::InvalidSnapshot)
    );
    let mut p = divergent();
    p.local.sha256 = "g".repeat(64);
    assert_eq!(
        journal.stage(p, Locale::En),
        Err(ConflictError::InvalidSnapshot)
    );
    journal.stage(divergent(), Locale::En)?;
    let saved = journal.checkpoint()?;
    assert!(Journal::restore(scope(), &saved[..saved.len() / 2]).is_err());
    let (payload, checksum) = saved
        .split_last_chunk::<32>()
        .ok_or(ConflictError::InvalidCheckpoint)?;
    let mut data: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| ConflictError::InvalidCheckpoint)?;
    data[1][0]["state"] = serde_json::json!({"Committed": "KeepLocalAsNewVersion"});
    let mut damaged = data.to_string().into_bytes();
    damaged.extend_from_slice(checksum);
    assert!(matches!(
        Journal::restore(scope(), &damaged),
        Err(ConflictError::InvalidCheckpoint)
    ));
    // Even a well-formed checkpoint cannot supply its own destination path.
    data[1][0]["copy"]["filename"] = "../other".into();
    let mut altered = data.to_string().into_bytes();
    altered.extend_from_slice(&Sha256::digest(&altered));
    assert!(matches!(
        Journal::restore(scope(), &altered),
        Err(ConflictError::InvalidCheckpoint)
    ));
    Ok(())
}
