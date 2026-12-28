//! Exercise desktop admission and delete confirmation for the same Drive version.

// The N-API crate ships only a cdylib. Load the Rust modules directly, keeping
// their normal source layout so native_handoff can resolve its tests submodule.
#[path = "../src"]
mod desktop_native {
    pub mod dpv_delete_guard;
    pub mod native_handoff;
}

use desktop_native::dpv_delete_guard::{
    prepare_delete, FileScope, Protection, Refusal as DeleteRefusal, Version,
};
use desktop_native::native_handoff::{
    validate, AuditReceipt, Editor, Family, Grant, Handoff, MirrorFile, Refusal as HandoffRefusal,
    Scope, Selection,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCOPE: Scope = Scope {
    tenant_id: 1,
    owner_id: 2,
    generation: 3,
    editor_generation: 4,
    space_id: 5,
    node_id: 6,
    version_id: 7,
};
const ISSUED: i64 = 1_800_000_000_000;
const EXPIRES: i64 = ISSUED + 10_000;
const NAME: &str = "report.docx";
const CLEAR: Protection = Protection {
    delete_protected: false,
    legal_hold_active: false,
    worm_active: false,
    worm_until_utc_ms: None,
    effective_delete_protected: false,
};

fn instant(ms: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms.try_into().unwrap())
}

fn version(scope: Scope, protection: Protection) -> Version {
    Version {
        file: FileScope {
            tenant_id: scope.tenant_id,
            user_id: scope.owner_id,
            session_generation: scope.generation,
            space_id: scope.space_id,
            file_id: scope.node_id,
        },
        id: scope.version_id,
        protection: Some(protection),
    }
}

struct Desktop {
    root: PathBuf,
    grant: Grant<'static>,
}

impl Desktop {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("dpv-handoff-{}-{id}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&root).unwrap();
        let bytes = b"fixture";
        let desktop = Self {
            root,
            grant: Grant {
                scope: SCOPE,
                editor: Editor::LibreOffice,
                family: Family::Word,
                name: NAME,
                size: bytes.len() as u64,
                issued_at: instant(ISSUED),
                expires_at: instant(EXPIRES),
            },
        };
        fs::write(desktop.root.join(NAME), bytes).unwrap();
        desktop
    }

    fn check(
        &self,
        current: Scope,
        grant: Option<&Grant<'_>>,
        now: i64,
    ) -> Result<Handoff, AuditReceipt> {
        let selection = Selection {
            space_id: SCOPE.space_id,
            node_id: SCOPE.node_id,
            app_id: "libreoffice",
        };
        let mirror = MirrorFile {
            scope: SCOPE,
            relative_path: NAME,
            mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        };
        validate(
            &selection,
            current,
            &self.root,
            grant,
            &mirror,
            instant(now),
        )
    }

    fn admitted_scope(&self, now: i64) -> Scope {
        let handoff = self.check(SCOPE, Some(&self.grant), now).unwrap();
        assert_eq!(handoff.editor(), Editor::LibreOffice);
        assert!(handoff.argument() == self.root.join(NAME));
        let receipt = handoff.receipt();
        assert_eq!(receipt.outcome, Ok(Family::Word));
        assert_eq!(receipt.checked_at, instant(now));
        assert_eq!(receipt.scope, Some(SCOPE));
        receipt.scope.unwrap()
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn authorized_handoff_preserves_each_combination_of_dpv_legal_hold_and_worm() {
    let desktop = Desktop::new();
    let scope = desktop.admitted_scope(ISSUED);
    for mask in 0..8 {
        let flags = Protection {
            delete_protected: mask & 1 != 0,
            legal_hold_active: mask & 2 != 0,
            worm_active: mask & 4 != 0,
            worm_until_utc_ms: None,
            effective_delete_protected: mask != 0,
        };
        let row = version(scope, flags);
        let prompt = prepare_delete(row.file, &[row], 1, ISSUED).unwrap();
        if mask == 0 {
            assert_eq!(prompt.deletable_count(), 1);
            assert_eq!(prompt.retained().next(), None);
            assert_eq!(prompt.confirm(&[row], 1, ISSUED + 1), Ok(vec![row.id]));
        } else {
            assert_eq!(prompt.deletable_count(), 0, "{flags:?}");
            assert_eq!(prompt.retained().collect::<Vec<_>>(), [(row.id, flags)]);
            assert_eq!(
                prompt.confirm(&[row], 1, ISSUED + 1),
                Err(DeleteRefusal::Protected),
                "{flags:?}"
            );

            // A file-wide confirmation may still remove an older, clear version.
            let older = Version {
                id: row.id - 1,
                ..version(scope, CLEAR)
            };
            let mixed = prepare_delete(row.file, &[row, older], 2, ISSUED).unwrap();
            assert_eq!(mixed.deletable_count(), 1);
            assert_eq!(
                mixed.confirm(&[older, row], 2, ISSUED + 1),
                Ok(vec![older.id]),
                "{flags:?}"
            );
        }
    }
}

#[test]
fn lease_expiry_leaves_worm_in_force_and_worm_expiry_requires_a_new_prompt() {
    let desktop = Desktop::new();
    let scope = desktop.admitted_scope(EXPIRES - 1);
    let until = EXPIRES + 1_000;
    let locked = Protection {
        worm_active: true,
        worm_until_utc_ms: Some(until),
        effective_delete_protected: true,
        ..CLEAR
    };
    let row = version(scope, locked);
    let prompt = prepare_delete(row.file, &[row], 1, EXPIRES - 1).unwrap();
    let denied = desktop
        .check(scope, Some(&desktop.grant), EXPIRES)
        .unwrap_err();
    assert_eq!(denied.checked_at, instant(EXPIRES));
    assert_eq!(denied.outcome, Err(HandoffRefusal::InvalidLease));
    assert_eq!(
        prompt.confirm(&[row], 1, EXPIRES),
        Err(DeleteRefusal::Protected)
    );

    let pending = prepare_delete(row.file, &[row], 1, until - 1).unwrap();
    assert_eq!(
        prepare_delete(row.file, &[row], 1, until).unwrap_err(),
        DeleteRefusal::UnconfirmedProtection
    );
    let released = version(
        scope,
        Protection {
            worm_until_utc_ms: Some(until),
            ..CLEAR
        },
    );
    assert_eq!(
        pending.confirm(&[released], 1, until),
        Err(DeleteRefusal::SelectionChanged)
    );
    let fresh = prepare_delete(row.file, &[released], 1, until).unwrap();
    assert_eq!(fresh.confirm(&[released], 1, until), Ok(vec![row.id]));
    assert_eq!(
        desktop
            .check(scope, Some(&desktop.grant), until)
            .unwrap_err()
            .outcome,
        Err(HandoffRefusal::InvalidLease)
    );
}

#[test]
fn revoked_handoff_and_removed_dpv_still_leave_legal_hold_in_force() {
    let desktop = Desktop::new();
    let scope = desktop.admitted_scope(ISSUED);
    let held = Protection {
        legal_hold_active: true,
        effective_delete_protected: true,
        ..CLEAR
    };
    let tagged = version(
        scope,
        Protection {
            delete_protected: true,
            ..held
        },
    );
    let prompt = prepare_delete(tagged.file, &[tagged], 1, ISSUED).unwrap();

    let now = ISSUED + 1;
    let revoked = desktop.check(scope, None, now).unwrap_err();
    assert_eq!(revoked.scope, Some(scope));
    assert_eq!(revoked.outcome, Err(HandoffRefusal::Unauthorized));
    let current = version(scope, held);
    assert_eq!(
        prompt.confirm(&[current], 1, now),
        Err(DeleteRefusal::SelectionChanged)
    );
    let fresh = prepare_delete(current.file, &[current], 1, now).unwrap();
    assert_eq!(fresh.retained().next(), Some((current.id, held)));
    assert_eq!(
        fresh.confirm(&[current], 1, now),
        Err(DeleteRefusal::Protected)
    );
}

#[test]
fn a_changed_tenant_session_or_version_invalidates_both_prior_decisions() {
    let desktop = Desktop::new();
    let scope = desktop.admitted_scope(ISSUED);
    let row = version(scope, CLEAR);
    let now = ISSUED + 1;
    let tenant = Scope {
        tenant_id: scope.tenant_id + 1,
        ..scope
    };
    let session = Scope {
        generation: scope.generation + 1,
        ..scope
    };
    let head = Scope {
        version_id: scope.version_id + 1,
        ..scope
    };
    for (current, reason) in [
        (tenant, DeleteRefusal::InvalidScope),
        (session, DeleteRefusal::InvalidScope),
        (head, DeleteRefusal::SelectionChanged),
    ] {
        let prompt = prepare_delete(row.file, &[row], 1, ISSUED).unwrap();
        let denied = desktop
            .check(current, Some(&desktop.grant), now)
            .unwrap_err();
        assert_eq!(denied.scope, Some(current));
        assert_eq!(denied.outcome, Err(HandoffRefusal::Unauthorized));
        assert_eq!(
            prompt.confirm(&[version(current, CLEAR)], 1, now),
            Err(reason)
        );
    }
}
