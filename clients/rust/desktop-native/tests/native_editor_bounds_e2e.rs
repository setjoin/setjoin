//! Revalidate a desktop editor selection against a real mirror and a fixed lease.

// The addon is cdylib-only. Preserve the module tree for native_handoff's tests.
#[path = "../src"]
mod desktop_native {
    pub mod native_handoff;
}

use desktop_native::native_handoff::{
    validate, AuditReceipt, Editor, Family, Grant, Handoff, MirrorFile, Refusal, Scope, Selection,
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
const FILE: MirrorFile<'static> = MirrorFile {
    scope: SCOPE,
    relative_path: "Team/Minutes.docx",
    mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
};

struct Mirror {
    root: PathBuf,
    grant: Grant<'static>,
}

impl Mirror {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("editor-bounds-{}-{id}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&root).unwrap();
        let bytes = b"meeting minutes";
        let issued_at = UNIX_EPOCH + Duration::from_secs(100);
        let mirror = Self {
            root,
            grant: Grant {
                scope: SCOPE,
                editor: Editor::LibreOffice,
                family: Family::Word,
                name: "Minutes.docx",
                size: bytes.len() as u64,
                issued_at,
                expires_at: issued_at + Duration::from_secs(10),
            },
        };
        fs::create_dir(mirror.root.join("Team")).unwrap();
        fs::write(mirror.root.join(FILE.relative_path), bytes).unwrap();
        mirror
    }

    fn check(&self, app_id: &str, now: SystemTime) -> Result<Handoff, AuditReceipt> {
        let selection = Selection {
            space_id: SCOPE.space_id,
            node_id: SCOPE.node_id,
            app_id,
        };
        validate(&selection, SCOPE, &self.root, Some(&self.grant), &FILE, now)
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn only_the_exact_granted_editor_can_open_the_file() {
    let editors = [
        ("microsoft-office", Editor::MicrosoftOffice),
        ("wps-office", Editor::WpsOffice),
        ("libreoffice", Editor::LibreOffice),
        ("collabora-office", Editor::CollaboraOffice),
    ];
    let mut mirror = Mirror::new();
    let now = mirror.grant.issued_at;
    let path = fs::canonicalize(mirror.root.join(FILE.relative_path)).unwrap();
    for (_, granted) in editors {
        mirror.grant.editor = granted;
        for (id, selected) in editors {
            let result = mirror.check(id, now);
            let (receipt, outcome) = if selected == granted {
                let handoff = result.unwrap();
                assert_eq!(handoff.editor(), selected);
                assert!(handoff.argument() == path);
                (handoff.receipt(), Ok(Family::Word))
            } else {
                (result.unwrap_err(), Err(Refusal::WrongEditor))
            };
            assert_eq!(receipt.scope, Some(SCOPE));
            assert_eq!(receipt.editor, Some(selected));
            assert_eq!(receipt.checked_at, now);
            assert_eq!(receipt.outcome, outcome, "{id} with {granted:?}");
        }
    }
}

#[test]
fn unrecognized_identifiers_are_refused_without_recording_an_editor() {
    let mirror = Mirror::new();
    let now = mirror.grant.issued_at;
    for id in [
        "",
        "LibreOffice",
        "libreoffice ",
        "libreoffice\0",
        "libreoffice --writer",
        "bin/libreoffice",
        "other-editor",
    ] {
        let denied = mirror.check(id, now).unwrap_err();
        assert_eq!(denied.outcome, Err(Refusal::WrongEditor), "{id:?}");
        assert_eq!(denied.editor, None, "{id:?}");
    }
}

#[test]
fn lease_includes_issue_but_excludes_expiry_and_empty_or_reversed_windows() {
    let mut mirror = Mirror::new();
    let start = mirror.grant.issued_at;
    let end = mirror.grant.expires_at;
    // Windows SystemTime has 100 ns resolution.
    let tick = Duration::from_nanos(100);
    for now in [start, end - tick] {
        let handoff = mirror.check("libreoffice", now).unwrap();
        assert_eq!(handoff.receipt().checked_at, now);
        assert_eq!(handoff.receipt().outcome, Ok(Family::Word));
    }
    for now in [start - tick, end, end + tick] {
        let denied = mirror.check("libreoffice", now).unwrap_err();
        assert_eq!(denied.checked_at, now);
        assert_eq!(denied.outcome, Err(Refusal::InvalidLease));
    }
    for expiry in [start, start - tick] {
        mirror.grant.expires_at = expiry;
        let denied = mirror.check("libreoffice", start).unwrap_err();
        assert_eq!(denied.outcome, Err(Refusal::InvalidLease));
    }
}

#[cfg(any(unix, windows))]
#[test]
fn revalidation_refuses_a_symlink_replacing_the_file_or_its_directory() {
    #[cfg(unix)]
    use std::os::unix::fs::{symlink as symlink_dir, symlink as symlink_file};
    #[cfg(windows)]
    use std::os::windows::fs::{symlink_dir, symlink_file};

    let mirror = Mirror::new();
    let now = mirror.grant.issued_at;
    let file = mirror.root.join(FILE.relative_path);
    let original = mirror.root.join("Original.docx");
    mirror.check("libreoffice", now).unwrap();
    fs::rename(&file, &original).unwrap();
    symlink_file(&original, &file).unwrap();
    let denied = mirror.check("libreoffice", now).unwrap_err();
    assert_eq!(denied.outcome, Err(Refusal::InvalidPath));

    fs::remove_file(&file).unwrap();
    fs::rename(&original, &file).unwrap();
    mirror.check("libreoffice", now).unwrap();
    let team = mirror.root.join("Team");
    let moved = mirror.root.join("Moved");
    fs::rename(&team, &moved).unwrap();
    symlink_dir(&moved, &team).unwrap();
    let denied = mirror.check("libreoffice", now).unwrap_err();
    assert_eq!(denied.outcome, Err(Refusal::InvalidPath));
}

#[cfg(unix)]
#[test]
fn original_path_is_refused_while_a_second_hard_link_exists() {
    let mirror = Mirror::new();
    let now = mirror.grant.issued_at;
    let alias = mirror.root.join("Alias.docx");
    mirror.check("libreoffice", now).unwrap();
    fs::hard_link(mirror.root.join(FILE.relative_path), &alias).unwrap();
    let denied = mirror.check("libreoffice", now).unwrap_err();
    assert_eq!(denied.outcome, Err(Refusal::InvalidPath));
    fs::remove_file(alias).unwrap();
    mirror.check("libreoffice", now).unwrap();
}
