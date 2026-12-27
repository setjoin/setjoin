use super::*;

const SCOPE: Scope = Scope {
    tenant: 1,
    actor: 91,
};
const A: Node = Node { space: 7, id: 12 };
const B: Node = Node { space: 8, id: 13 };

fn text(value: &str) -> Text {
    Text::new(value).unwrap()
}

fn item(node: Node, folder: bool) -> Item {
    Item {
        node,
        name: text("Plans"),
        folder,
    }
}

fn ready(target: Target, page: Page) -> (Panel, Read) {
    let mut panel = Panel::new(SCOPE).unwrap();
    let read = panel.start(target).unwrap();
    panel.finish(&read, read.selection(), Ok(page)).unwrap();
    (panel, read)
}

fn step(panel: &Panel) -> &Step {
    &panel.dialog().unwrap().step
}

#[test]
fn versions_reject_late_success_failure_and_same_target_replay() {
    let (mut panel, old) = ready(Target::Versions(A), Page::Versions(vec![1]));
    let draft = panel
        .prepare(&old, Action::RestoreVersion(1), true)
        .unwrap();
    let b = panel.start(Target::Versions(B)).unwrap();
    assert!(matches!(panel.state(), State::Loading));
    assert!(panel.dialog().is_none());
    assert_eq!(panel.confirm(&draft, true, 0), Err(Error::Stale));
    assert_eq!(
        panel.finish(&b, b.selection(), Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    let retry = panel.retry().unwrap();
    assert_eq!(retry.selection(), b.selection());
    assert_eq!(
        panel.finish(&b, b.selection(), Ok(Page::Versions(vec![9]))),
        Err(Error::Stale)
    );
    panel
        .finish(&retry, retry.selection(), Ok(Page::Versions(vec![2])))
        .unwrap();
    assert!(panel
        .prepare(&retry, Action::RestoreVersion(1), true)
        .is_err());
    assert!(panel
        .prepare(&retry, Action::RestoreVersion(2), true)
        .is_ok());
    let again = panel.start(Target::Versions(A)).unwrap();
    assert_eq!(
        panel.finish(&old, old.selection(), Err(Error::Unavailable)),
        Err(Error::Stale)
    );
    assert_eq!(
        panel.finish(&again, b.selection(), Ok(Page::Versions(vec![]))),
        Err(Error::Invalid)
    );
    assert!(matches!(panel.state(), State::Failed(Error::Invalid)));
}

#[test]
fn directory_and_search_do_not_mix_scopes_or_retain_revoked_data() {
    let row = item(B, false);
    let mut panel = Panel::new(SCOPE).unwrap();
    let folder = panel
        .start(Target::Folder {
            space: A.space,
            parent: Some(A.id),
        })
        .unwrap();
    let wrong = Page::Folder {
        writable: true,
        rows: vec![Child {
            parent: None,
            item: item(Node { id: 14, ..A }, false),
        }],
    };
    assert_eq!(
        panel.finish(&folder, folder.selection(), Ok(wrong)),
        Err(Error::Invalid)
    );
    let search = |space| Target::Search {
        space,
        query: text("plan"),
    };
    let local = panel.start(search(Some(A.space))).unwrap();
    assert_eq!(
        panel.finish(
            &local,
            local.selection(),
            Ok(Page::Search(vec![row.clone()]))
        ),
        Err(Error::Invalid)
    );
    let all = panel.start(search(None)).unwrap();
    assert_eq!(
        panel.finish(&local, local.selection(), Err(Error::Revoked)),
        Err(Error::Stale)
    );
    panel
        .finish(&all, all.selection(), Ok(Page::Search(vec![row])))
        .unwrap();
    assert_eq!(
        panel.finish(&all, all.selection(), Err(Error::Revoked)),
        Err(Error::Revoked)
    );
    assert!(panel.current().is_none());
    assert!(matches!(panel.state(), State::Revoked));
    assert!(panel.start(Target::Spaces).is_err());
}

#[test]
fn invalid_ids_oversized_duplicate_and_foreign_pages_fail_closed() {
    assert!(Panel::new(Scope { actor: 0, ..SCOPE }).is_err());
    assert!(Text::new(" \t ").is_err());
    assert!(Text::new(&"界".repeat(334)).is_err());
    assert!(Text::new(&"x".repeat(MAX_TEXT_BYTES)).is_ok());
    let mut panel = Panel::new(SCOPE).unwrap();
    assert!(panel.start(Target::Trash(0)).is_err());
    for scope in [Scope { tenant: 2, ..SCOPE }, Scope { actor: 3, ..SCOPE }] {
        let read = panel.start(Target::Spaces).unwrap();
        let wrong = Selection {
            scope,
            target: Target::Spaces,
        };
        assert_eq!(
            panel.finish(&read, &wrong, Ok(Page::Spaces(vec![]))),
            Err(Error::Invalid)
        );
    }
    for ids in [vec![0], vec![2, 2], (1..=513).collect()] {
        let read = panel.start(Target::Spaces).unwrap();
        assert_eq!(
            panel.finish(&read, read.selection(), Ok(Page::Spaces(ids))),
            Err(Error::Invalid)
        );
    }
}

#[test]
fn create_keeps_conflicting_name_and_only_current_submission_can_complete() {
    let (mut panel, read) = ready(Target::Spaces, Page::Spaces(vec![]));
    let action = Action::CreateSpace(text("Plans"));
    let first = panel.prepare(&read, action.clone(), true).unwrap();
    panel.confirm(&first, true, 0).unwrap();
    assert!(panel.confirm(&first, true, 0).is_err());
    assert!(matches!(
        panel.prepare(&read, action.clone(), true),
        Err(Error::Busy)
    ));
    assert_eq!(
        panel.receive(&first, read.selection(), Receipt::Failed(Error::Conflict)),
        Err(Error::Conflict)
    );
    assert_eq!(panel.dialog().unwrap().draft.action(), &action);
    assert!(matches!(step(&panel), Step::Failed(Error::Conflict)));
    let retry = panel
        .prepare(&read, Action::CreateSpace(text("Plans 2")), true)
        .unwrap();
    panel.confirm(&retry, true, 0).unwrap();
    assert_eq!(
        panel.receive(&first, read.selection(), Receipt::Committed),
        Err(Error::Stale)
    );
    assert!(matches!(step(&panel), Step::Pending));
    panel
        .receive(&retry, read.selection(), Receipt::Committed)
        .unwrap();
    assert!(matches!(step(&panel), Step::Confirmed));
}

#[test]
fn pending_delete_rejects_foreign_receipt_and_revocation_drops_review() {
    let data = item(A, false);
    let (mut panel, read) = ready(Target::Trash(A.space), Page::Trash(vec![data.clone()]));
    let draft = panel
        .prepare(&read, Action::PermanentDelete(data), true)
        .unwrap();
    panel.confirm(&draft, true, 0).unwrap();
    let foreign = Selection {
        scope: Scope {
            tenant: 99,
            ..SCOPE
        },
        target: Target::Trash(A.space),
    };
    assert_eq!(
        panel.receive(&draft, &foreign, Receipt::Committed),
        Err(Error::Stale)
    );
    assert!(matches!(step(&panel), Step::Pending));
    assert_eq!(
        panel.receive(&draft, read.selection(), Receipt::Failed(Error::Revoked)),
        Err(Error::Revoked)
    );
    assert!(matches!(panel.state(), State::Revoked));
    assert!(panel.current().is_none() && panel.dialog().is_none());
    assert_eq!(
        panel.receive(&draft, read.selection(), Receipt::Committed),
        Err(Error::Stale)
    );
}

#[test]
fn uploads_require_writable_folder_and_trash_is_not_an_undo_receipt() {
    let child = item(Node { id: 14, ..A }, true);
    for writable in [false, true] {
        let (mut panel, read) = ready(
            Target::Folder {
                space: A.space,
                parent: None,
            },
            Page::Folder {
                writable,
                rows: vec![Child {
                    parent: None,
                    item: child.clone(),
                }],
            },
        );
        for action in [
            Action::Upload(text("report")),
            Action::CreateFolder(text("notes")),
        ] {
            assert_eq!(panel.prepare(&read, action, true).is_ok(), writable);
        }
        assert!(panel
            .prepare(&read, Action::Restore(child.clone()), true)
            .is_err());
        assert!(panel
            .prepare(&read, Action::Trash(item(B, false)), true)
            .is_err());
        let trash = panel
            .prepare(&read, Action::Trash(child.clone()), true)
            .unwrap();
        panel.confirm(&trash, true, 0).unwrap();
        panel
            .receive(&trash, read.selection(), Receipt::Committed)
            .unwrap();
        assert_eq!(
            panel.dialog().unwrap().draft.action(),
            &Action::Trash(child.clone())
        );
    }
    let (mut panel, read) = ready(Target::Trash(A.space), Page::Trash(vec![child.clone()]));
    let action = Action::PermanentDelete(child.clone());
    assert!(action.irreversible() && action.includes_descendants());
    assert!(panel.prepare(&read, action.clone(), false).is_err());
    let deletion = panel.prepare(&read, action, true).unwrap();
    panel.cancel(&deletion).unwrap();
    assert!(panel.confirm(&deletion, true, 0).is_err());
    let restore = panel.prepare(&read, Action::Restore(child), true).unwrap();
    assert!(!restore.action().irreversible());
    panel.confirm(&restore, true, 0).unwrap();
    panel
        .receive(&restore, read.selection(), Receipt::Unknown)
        .unwrap();
    assert!(matches!(step(&panel), Step::Unknown));
    assert!(panel.confirm(&restore, true, 0).is_err());
}

fn subject(id: i64) -> Subject {
    Subject {
        id: SubjectId::User(id),
        label: text("Alex"),
    }
}

fn access() -> Access {
    let direct = Grant {
        id: 1,
        subject: subject(22),
        preset: Some(Preset::Editor),
        anchor: item(A, false),
        inherited: false,
    };
    let inherited = Grant {
        id: 2,
        subject: subject(23),
        preset: Some(Preset::Viewer),
        anchor: item(Node { id: 11, ..A }, true),
        inherited: true,
    };
    Access {
        item: item(A, false),
        epoch: 8,
        traverse_only: false,
        can_manage: true,
        writes_enabled: true,
        governance_enabled: true,
        inheritance_broken: false,
        effective: vec![Capability::ManageAcl],
        grants: vec![direct, inherited],
        presets: vec![Preset::Editor],
    }
}

fn edit(edit: Edit) -> Action {
    Action::Access { epoch: 8, edit }
}

#[test]
fn grants_never_supply_actor_rights_and_only_direct_entries_can_be_revoked() {
    let mut data = access();
    let grant = data.grants.first().unwrap().clone();
    let inherited = data.grants.last().unwrap().clone();
    data.effective.clear();
    let (mut panel, read) = ready(Target::Access(A), Page::Access(data));
    assert!(panel
        .prepare(&read, edit(Edit::Revoke(grant.clone())), true)
        .is_err());
    let (mut panel, read) = ready(Target::Access(A), Page::Access(access()));
    assert!(panel
        .prepare(&read, edit(Edit::Revoke(inherited)), true)
        .is_err());
    let draft = panel
        .prepare(&read, edit(Edit::Revoke(grant)), true)
        .unwrap();
    panel.cancel(&draft).unwrap();
    assert!(panel.confirm(&draft, true, 0).is_err());
}

#[test]
fn picker_separates_unicode_minimum_retries_empty_and_current_candidates() {
    let (mut panel, read) = ready(Target::Access(A), Page::Access(access()));
    let find = |query| edit(Edit::FindSubjects(text(query)));
    assert!(matches!(
        panel.prepare(&read, find(" 李 "), true),
        Err(Error::TooShort)
    ));
    let old = panel.prepare(&read, find("李明"), true).unwrap();
    assert_eq!(
        panel.preview(&old, read.selection(), Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    let retry = panel.prepare(&read, find("李明"), true).unwrap();
    assert_eq!(
        panel.preview(
            &old,
            read.selection(),
            Ok(Preview::Subjects(vec![subject(1)]))
        ),
        Err(Error::Stale)
    );
    assert!(matches!(step(&panel), Step::Checking));
    panel
        .preview(&retry, read.selection(), Ok(Preview::Subjects(vec![])))
        .unwrap();
    assert!(matches!(step(&panel), Step::Candidates(rows) if rows.is_empty()));
    let choice = Choice {
        subject: subject(2),
        preset: Preset::Editor,
        subtree: false,
    };
    let grant = edit(Edit::Grant(choice.clone()));
    assert!(panel.prepare(&read, grant.clone(), true).is_err());
    let lookup = panel.prepare(&read, find("Alex"), true).unwrap();
    panel
        .preview(
            &lookup,
            read.selection(),
            Ok(Preview::Subjects(vec![subject(2)])),
        )
        .unwrap();
    let draft = panel.prepare(&read, grant, true).unwrap();
    let wrong = Preview::Grant {
        subject: SubjectId::User(3),
        preset: choice.preset,
        subtree: choice.subtree,
        has_validity_limits: false,
    };
    assert_eq!(
        panel.preview(&draft, read.selection(), Ok(wrong)),
        Err(Error::Changed)
    );
    assert!(panel.confirm(&draft, true, 0).is_err());
}

#[test]
fn download_requires_governance_and_preview_of_the_exact_current_draft() {
    let mut restricted = access();
    restricted.governance_enabled = false;
    let (mut panel, read) = ready(Target::Access(A), Page::Access(restricted));
    let request = edit(Edit::Download(text("review materials")));
    assert!(matches!(
        panel.prepare(&read, request.clone(), true),
        Err(Error::Denied)
    ));
    let (mut panel, read) = ready(Target::Access(A), Page::Access(access()));
    let stale = panel.prepare(&read, request.clone(), true).unwrap();
    let current = panel.prepare(&read, request, true).unwrap();
    assert_eq!(
        panel.preview(&stale, read.selection(), Ok(Preview::Requestable(true))),
        Err(Error::Stale)
    );
    assert!(panel.confirm(&current, true, 0).is_err());
    assert!(panel
        .preview(&current, read.selection(), Ok(Preview::Requestable(false)))
        .is_err());
    assert!(panel.confirm(&current, true, 0).is_err());
}

#[test]
fn request_is_self_download_only_and_a_pending_receipt_never_grants_access() {
    let (mut panel, read) = ready(Target::Access(A), Page::Access(access()));
    let request = |reason| edit(Edit::Download(text(reason)));
    assert!(matches!(
        panel.prepare(&read, request(" 一二三四五六七 "), true),
        Err(Error::TooShort)
    ));
    let draft = panel
        .prepare(&read, request(" 一二三四五六七八 "), true)
        .unwrap();
    assert_eq!(
        draft.download(),
        Some(DownloadRequest {
            file: A,
            subject: SubjectId::User(91),
            capability: Capability::Download,
            subtree: false,
            duration_minutes: 60,
            reason: "一二三四五六七八"
        })
    );
    assert!(panel.confirm(&draft, true, 0).is_err());
    panel
        .preview(&draft, read.selection(), Ok(Preview::Requestable(true)))
        .unwrap();
    panel.confirm(&draft, true, 0).unwrap();
    panel
        .receive(&draft, read.selection(), Receipt::RequestPending(99))
        .unwrap();
    assert!(matches!(step(&panel), Step::Requested(99)));
    assert!(
        matches!(panel.state(), State::Ready(Page::Access(a)) if !a.effective.contains(&Capability::Download))
    );
}

#[test]
fn inheritance_failure_keeps_direction_and_needs_fresh_review() {
    let (mut panel, read) = ready(Target::Access(A), Page::Access(access()));
    let change = edit(Edit::Inheritance {
        break_inheritance: true,
    });
    let failed = panel.prepare(&read, change.clone(), true).unwrap();
    assert_eq!(
        panel.preview(&failed, read.selection(), Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    assert!(matches!(step(&panel), Step::Failed(Error::Unavailable)));
    assert!(panel.confirm(&failed, true, 0).is_err());
    let impact = Impact {
        epoch: 8,
        current_break: false,
        requested_break: true,
        changed: true,
        nodes: 5,
        principals: 2,
        may_remove_offline_content: true,
    };
    for bad in [
        Impact { epoch: 7, ..impact },
        Impact {
            current_break: true,
            ..impact
        },
        Impact {
            requested_break: false,
            ..impact
        },
        Impact {
            changed: false,
            ..impact
        },
    ] {
        let draft = panel.prepare(&read, change.clone(), true).unwrap();
        assert_eq!(
            panel.preview(&draft, read.selection(), Ok(Preview::Inheritance(bad))),
            Err(Error::Changed)
        );
        assert!(panel.confirm(&draft, true, 0).is_err());
    }
    let retry = panel.prepare(&read, change, true).unwrap();
    panel
        .preview(&retry, read.selection(), Ok(Preview::Inheritance(impact)))
        .unwrap();
    assert!(matches!(step(&panel), Step::Review(Some(info)) if info == &impact));
    panel.cancel(&retry).unwrap();
    assert!(panel.confirm(&retry, true, 0).is_err());
}

#[test]
fn space_switch_drops_locks_and_retry_targets_only_the_failed_space() {
    let lock = Lock {
        node: A,
        holder: 2,
        acquired_ms: 10,
        expires_ms: 20,
    };
    let (mut panel, read) = ready(Target::Locks(A.space), Page::Locks(vec![lock]));
    let draft = panel.prepare(&read, Action::BreakLock(lock), true).unwrap();
    let other = panel.start(Target::Locks(B.space)).unwrap();
    assert!(panel.dialog().is_none());
    assert_eq!(
        panel.finish(&other, other.selection(), Err(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    assert_eq!(
        panel.finish(&read, read.selection(), Ok(Page::Locks(vec![lock]))),
        Err(Error::Stale)
    );
    assert!(panel.confirm(&draft, true, 15).is_err());
    let retry = panel.retry().unwrap();
    assert_eq!(retry.selection().target, Target::Locks(B.space));
    assert_eq!(
        panel.finish(&retry, retry.selection(), Ok(Page::Locks(vec![lock]))),
        Err(Error::Invalid)
    );
}

#[test]
fn unlock_requires_unique_current_active_checkout_and_live_permission() {
    let lock = Lock {
        node: A,
        holder: 2,
        acquired_ms: 10,
        expires_ms: 20,
    };
    let (mut panel, read) = ready(Target::Locks(A.space), Page::Locks(vec![lock]));
    let reread = |rows| {
        Ok(Preview::Locks {
            verified_space: A.space,
            rows,
        })
    };
    for rows in [
        vec![],
        vec![lock, lock],
        vec![Lock { holder: 3, ..lock }],
        vec![Lock {
            acquired_ms: 11,
            ..lock
        }],
    ] {
        let draft = panel.prepare(&read, Action::BreakLock(lock), true).unwrap();
        assert_eq!(
            panel.preview(&draft, read.selection(), reread(rows)),
            Err(Error::Changed)
        );
        assert!(panel.confirm(&draft, true, 10).is_err());
    }
    for (now, permitted, expected) in [
        (9, true, false),
        (20, true, false),
        (10, false, false),
        (10, true, true),
    ] {
        let draft = panel.prepare(&read, Action::BreakLock(lock), true).unwrap();
        panel
            .preview(&draft, read.selection(), reread(vec![lock]))
            .unwrap();
        assert_eq!(panel.confirm(&draft, permitted, now).is_ok(), expected);
    }
}

#[test]
fn audit_requires_explicit_id_and_email_and_clearing_discards_late_results() {
    let member = |id, email| Member {
        id,
        email: text(email),
        display_name: text("Alex"),
    };
    let first = member(1, "a@example.test");
    let second = member(2, "b@example.test");
    let search = Target::Members(text("Alex"));
    let (mut panel, read) = ready(search.clone(), Page::Members(vec![first, second.clone()]));
    assert!(panel
        .select_member(&read, &member(1, "b@example.test"))
        .is_err());
    let audit = panel.select_member(&read, &second).unwrap();
    assert_eq!(audit.selection().target, Target::Audit(second));
    let wrong = AuditRow {
        id: 3,
        user_id: 1,
        action: text("delete"),
    };
    assert_eq!(
        panel.finish(&audit, audit.selection(), Ok(Page::Audit(vec![wrong]))),
        Err(Error::Invalid)
    );
    let retry = panel.retry().unwrap();
    panel
        .finish(&retry, retry.selection(), Ok(Page::Audit(vec![])))
        .unwrap();
    assert!(matches!(panel.state(), State::Ready(Page::Audit(rows)) if rows.is_empty()));
    let none = panel.start(search.clone()).unwrap();
    panel
        .finish(&none, none.selection(), Ok(Page::Members(vec![])))
        .unwrap();
    assert_eq!(none.selection().target, search);
    assert!(matches!(panel.state(), State::Ready(Page::Members(rows)) if rows.is_empty()));
    panel.clear();
    assert_eq!(
        panel.finish(&retry, retry.selection(), Err(Error::Unavailable)),
        Err(Error::Stale)
    );
    assert!(matches!(panel.state(), State::Idle));
    assert!(panel.current().is_none());
}

#[test]
fn removal_rechecks_exact_rule_and_requires_post_commit_effective_scope() {
    let org = Rule {
        id: 4,
        resource: text("calendar"),
        owner: Owner::Org(1),
        audience: Audience::Group(7),
        level: Level::FreeBusy,
    };
    let personal = Rule {
        id: 5,
        owner: Owner::User(22),
        level: Level::None,
        ..org.clone()
    };
    for (rule, next) in [
        (org.clone(), Fallback::NoRule),
        (personal, Fallback::Rule(org.clone())),
    ] {
        let (mut panel, read) = ready(Target::Default(rule.clone()), Page::Default(next.clone()));
        let remove = Action::RemoveDefault(next.clone());
        let draft = panel.prepare(&read, remove.clone(), true).unwrap();
        let wrong = Selection {
            scope: SCOPE,
            target: Target::Default(Rule {
                audience: Audience::Group(8),
                ..rule
            }),
        };
        assert_eq!(
            panel.preview(&draft, &wrong, Ok(Preview::Default(next.clone()))),
            Err(Error::Changed)
        );
        assert!(panel.confirm(&draft, true, 0).is_err());
        let retry = panel.prepare(&read, remove, true).unwrap();
        panel
            .preview(&retry, read.selection(), Ok(Preview::Default(next.clone())))
            .unwrap();
        panel.confirm(&retry, true, 0).unwrap();
        panel
            .receive(&retry, read.selection(), Receipt::Committed)
            .unwrap();
        assert!(panel.verify_removal(&retry, &wrong, true, &next).is_err());
        assert!(panel
            .verify_removal(&retry, read.selection(), false, &next)
            .is_err());
        assert!(matches!(step(&panel), Step::NeedsReread));
        panel
            .verify_removal(&retry, read.selection(), true, &Fallback::NoRule)
            .unwrap();
        if next == Fallback::NoRule {
            assert!(matches!(step(&panel), Step::Confirmed));
        } else {
            assert!(matches!(
                step(&panel),
                Step::FallbackChanged(Fallback::NoRule)
            ));
        }
    }
}
