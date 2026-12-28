use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

const SCOPE: Scope = Scope {
    tenant_id: 101,
    owner_id: 202,
    generation: 303,
    editor_generation: 404,
    space_id: 505,
    node_id: 606,
    version_id: 707,
};

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("handoff-{}-{id}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Self(path)
    }

    fn write(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"abc").unwrap();
        path
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Case<'a> {
    selection: Selection<'a>,
    current: Scope,
    grant: Grant<'a>,
    file: MirrorFile<'a>,
    now: SystemTime,
}

impl<'a> Case<'a> {
    fn new(relative: &'a str) -> Self {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        Self {
            selection: Selection {
                space_id: SCOPE.space_id,
                node_id: SCOPE.node_id,
                app_id: "libreoffice",
            },
            current: SCOPE,
            grant: Grant {
                scope: SCOPE,
                editor: Editor::LibreOffice,
                family: Family::Word,
                name: relative.rsplit('/').next().unwrap(),
                size: 3,
                issued_at: now,
                expires_at: now + Duration::from_secs(10),
            },
            file: MirrorFile {
                scope: SCOPE,
                relative_path: relative,
                mime: DOCX,
            },
            now,
        }
    }

    fn check(&self, root: &Path) -> Result<Handoff, AuditReceipt> {
        validate(
            &self.selection,
            self.current,
            root,
            Some(&self.grant),
            &self.file,
            self.now,
        )
    }

    fn denied(&self, root: &Path, expected: Refusal) -> AuditReceipt {
        let receipt = self.check(root).unwrap_err();
        assert_eq!(receipt.outcome, Err(expected));
        assert_eq!(receipt.checked_at, self.now);
        receipt
    }
}

#[test]
fn admits_only_the_selected_editor_with_one_canonical_argument_and_a_receipt() {
    let workspace = Workspace::new();
    for (relative, family, mime) in [
        ("Team 1/草案 (2).DoCx", Family::Word, DOCX),
        ("Reports/2026.XLSX", Family::Sheet, XLSX),
        ("Slides.pptx", Family::Presentation, PPTX),
    ] {
        let path = workspace.write(relative);
        for (id, editor) in [
            ("microsoft-office", Editor::MicrosoftOffice),
            ("wps-office", Editor::WpsOffice),
            ("libreoffice", Editor::LibreOffice),
            ("collabora-office", Editor::CollaboraOffice),
        ] {
            let mut case = Case::new(relative);
            case.selection.app_id = id;
            case.grant.editor = editor;
            case.grant.family = family;
            case.file.mime = mime;
            let handoff = case.check(&workspace.0).unwrap();
            assert_eq!(handoff.editor(), editor);
            assert_eq!(handoff.argument(), fs::canonicalize(&path).unwrap());
            assert_eq!(
                handoff.receipt(),
                AuditReceipt {
                    scope: Some(SCOPE),
                    editor: Some(editor),
                    checked_at: case.now,
                    outcome: Ok(family),
                }
            );
        }
    }
}

#[test]
fn rejects_missing_authority_and_unknown_or_substituted_editors_before_io() {
    let root = Path::new("");
    let mut case = Case::new("notes.docx");
    let denied = validate(&case.selection, SCOPE, root, None, &case.file, case.now).unwrap_err();
    assert_eq!(denied.outcome, Err(Refusal::Unauthorized));
    assert_eq!(denied.scope, Some(SCOPE));
    case.selection.app_id = "wps-office";
    assert_eq!(
        case.denied(root, Refusal::WrongEditor).editor,
        Some(Editor::WpsOffice)
    );
    for id in [
        "",
        "LibreOffice",
        "libreoffice ",
        "libreoffice --option",
        "libreoffice\0",
        "libreoffice;other",
        "bin/editor",
        "cmd.exe",
    ] {
        case.selection.app_id = id;
        assert_eq!(case.denied(root, Refusal::WrongEditor).editor, None);
    }
}

#[test]
fn every_scope_field_must_be_positive_and_match_independently() {
    let root = Path::new("");
    for value in [i64::MIN, -1, 0, 1, i64::MAX] {
        for changed in [
            Scope {
                tenant_id: value,
                ..SCOPE
            },
            Scope {
                owner_id: value,
                ..SCOPE
            },
            Scope {
                generation: value,
                ..SCOPE
            },
            Scope {
                editor_generation: value,
                ..SCOPE
            },
            Scope {
                space_id: value,
                ..SCOPE
            },
            Scope {
                node_id: value,
                ..SCOPE
            },
            Scope {
                version_id: value,
                ..SCOPE
            },
        ] {
            let mut case = Case::new("notes.docx");
            case.grant.scope = changed;
            case.denied(root, Refusal::Unauthorized);
            case.grant.scope = SCOPE;
            case.file.scope = changed;
            case.denied(root, Refusal::Unauthorized);
            case.file.scope = SCOPE;
            case.current = changed;
            if value <= 0 {
                case.grant.scope = changed;
                case.file.scope = changed;
                case.selection.space_id = changed.space_id;
                case.selection.node_id = changed.node_id;
                assert_eq!(case.denied(root, Refusal::InvalidScope).scope, None);
            } else {
                case.denied(root, Refusal::Unauthorized);
            }
        }
        let reason = if value <= 0 {
            Refusal::InvalidScope
        } else {
            Refusal::Unauthorized
        };
        let mut case = Case::new("notes.docx");
        case.selection.node_id = value;
        case.denied(root, reason);
        case.selection.node_id = SCOPE.node_id;
        case.selection.space_id = value;
        case.denied(root, reason);
    }
}

#[test]
fn positive_scope_boundaries_preserve_the_full_identity() {
    let workspace = Workspace::new();
    workspace.write("notes.docx");
    for id in [1, i64::MAX] {
        let mut case = Case::new("notes.docx");
        let scope = Scope {
            tenant_id: id,
            owner_id: id,
            generation: id,
            editor_generation: id,
            space_id: id,
            node_id: id,
            version_id: id,
        };
        case.selection.space_id = id;
        case.selection.node_id = id;
        case.current = scope;
        case.grant.scope = scope;
        case.file.scope = scope;
        assert_eq!(
            case.check(&workspace.0).unwrap().receipt().scope,
            Some(scope)
        );
    }
}

#[test]
fn lease_includes_issue_time_and_excludes_expiry() {
    let workspace = Workspace::new();
    workspace.write("notes.docx");
    let mut case = Case::new("notes.docx");
    let tick = Duration::from_nanos(100);
    case.now = case.grant.issued_at - tick;
    case.denied(&workspace.0, Refusal::InvalidLease);
    case.now = case.grant.issued_at;
    case.check(&workspace.0).unwrap();
    case.now = case.grant.expires_at - tick;
    case.check(&workspace.0).unwrap();
    case.now = case.grant.expires_at;
    case.denied(&workspace.0, Refusal::InvalidLease);
    case.grant.issued_at = case.now;
    case.denied(&workspace.0, Refusal::InvalidLease);
}

#[test]
fn family_mime_extension_and_granted_name_must_all_agree() {
    let root = Path::new("");
    for (name, mime, family) in [
        ("notes.docx", "", Family::Word),
        ("notes.docx", "application/octet-stream", Family::Word),
        ("notes.docx", XLSX, Family::Word),
        ("notes.xlsx", XLSX, Family::Presentation),
        ("notes.pptx", DOCX, Family::Presentation),
        ("notes.docm", DOCX, Family::Word),
        ("notes.doc", DOCX, Family::Word),
        ("notes.pdf", "application/pdf", Family::Word),
        ("notes.docx.exe", DOCX, Family::Word),
        ("notes", DOCX, Family::Word),
    ] {
        let mut case = Case::new(name);
        case.file.mime = mime;
        case.grant.family = family;
        case.denied(root, Refusal::WrongFormat);
    }
    let mut case = Case::new("notes.docx");
    let parameterized = format!("{DOCX}; charset=utf-8");
    case.file.mime = &parameterized;
    case.denied(root, Refusal::WrongFormat);
    case.file.mime = DOCX;
    case.grant.name = "other.docx";
    case.denied(root, Refusal::WrongFormat);
}

#[test]
fn rejects_ambiguous_paths_before_normalization() {
    let workspace = Workspace::new();
    workspace.write("notes.docx");
    for relative in [
        "",
        "/notes.docx",
        "C:/notes.docx",
        r"C:\notes.docx",
        r"\\server\share\notes.docx",
        "file:///notes.docx",
        "../notes.docx",
        "team/../notes.docx",
        r"team\..\notes.docx",
        "team/%2e%2e/notes.docx",
        "./notes.docx",
        "team/./notes.docx",
        "team//notes.docx",
        "notes.docx/",
        "team./notes.docx",
        "team /notes.docx",
        ".hidden/notes.docx",
        "~$notes.docx",
        ".~lock.notes.docx",
        "--option.docx",
        "NUL.old.docx",
        "con .docx",
        "lpt².docx",
        "COM1/notes.docx",
        "stream:notes.docx",
        "name\0.docx",
        "line\nbreak.docx",
        "note\u{202e}exe.docx",
        "a;other.docx",
        "a|other.docx",
        "$(other).docx",
    ] {
        assert!(!valid_relative_path(relative));
        Case::new(relative).denied(&workspace.0, Refusal::InvalidPath);
    }
    assert!(valid_component(&format!("{}.docx", "文".repeat(250))));
    assert!(!valid_component(&format!("{}.docx", "文".repeat(251))));
    assert!(valid_component(&format!("{}.docx", "𐐀".repeat(125))));
    assert!(!valid_component(&format!("{}a.docx", "𐐀".repeat(125))));
    let limit = format!("{}abc/name.docx", "ab/".repeat(1361));
    assert_eq!(limit.len(), 4096);
    assert!(valid_relative_path(&limit));
    let oversized = format!("a{limit}");
    assert!(!valid_relative_path(&oversized));
    Case::new(&oversized).denied(&workspace.0, Refusal::InvalidPath);
}

#[test]
fn requires_an_absolute_directory_root_and_an_existing_regular_file() {
    let workspace = Workspace::new();
    let path = workspace.write("notes.docx");
    let case = Case::new("notes.docx");
    case.denied(Path::new("relative"), Refusal::InvalidPath);
    case.denied(&path, Refusal::InvalidPath);
    case.denied(&workspace.0.join("missing"), Refusal::InvalidPath);
    let child = workspace.0.join("child");
    fs::create_dir(&child).unwrap();
    // Preserve the raw parent segment even on verbatim Windows paths.
    let mut traversal = child.into_os_string();
    traversal.push(std::path::MAIN_SEPARATOR_STR);
    traversal.push("..");
    case.denied(Path::new(&traversal), Refusal::InvalidPath);
    case.denied(
        workspace.0.ancestors().last().unwrap(),
        Refusal::InvalidPath,
    );
    Case::new("notes.docx/file.docx").denied(&workspace.0, Refusal::InvalidPath);
    fs::remove_file(&path).unwrap();
    case.denied(&workspace.0, Refusal::InvalidPath);
    fs::create_dir(&path).unwrap();
    case.denied(&workspace.0, Refusal::InvalidPath);
}

#[test]
fn requires_exact_nonempty_size_up_to_the_preflight_limit() {
    let workspace = Workspace::new();
    let path = workspace.write("notes.docx");
    let mut case = Case::new("notes.docx");
    fs::write(&path, []).unwrap();
    case.denied(&workspace.0, Refusal::SizeMismatch);
    for size in [0, 1, MAX_BYTES, MAX_BYTES + 1, u64::MAX] {
        case.grant.size = size;
        if size <= MAX_BYTES + 1 {
            fs::File::create(&path).unwrap().set_len(size).unwrap();
        }
        if (1..=MAX_BYTES).contains(&size) {
            case.check(&workspace.0).unwrap();
        } else {
            case.denied(&workspace.0, Refusal::SizeMismatch);
        }
    }
}

#[cfg(any(unix, windows))]
#[test]
fn denies_links_at_the_leaf_in_the_tree_and_above_the_root() {
    #[cfg(unix)]
    use std::os::unix::fs::{symlink as symlink_dir, symlink as symlink_file};
    #[cfg(windows)]
    use std::os::windows::fs::{symlink_dir, symlink_file};

    let workspace = Workspace::new();
    let inside = workspace.write("mirror/team/notes.docx");
    let outside = workspace.write("mirror-other/notes.docx");
    let root = workspace.0.join("mirror");
    symlink_file(&inside, root.join("alias.docx")).unwrap();
    symlink_file(&outside, root.join("escape.docx")).unwrap();
    symlink_dir(inside.parent().unwrap(), root.join("alias")).unwrap();
    symlink_dir(outside.parent().unwrap(), root.join("escape")).unwrap();
    for relative in [
        "alias.docx",
        "escape.docx",
        "alias/notes.docx",
        "escape/notes.docx",
    ] {
        Case::new(relative).denied(&root, Refusal::InvalidPath);
    }
    let linked_root = workspace.0.join("linked");
    symlink_dir(&root, &linked_root).unwrap();
    Case::new("team/notes.docx").denied(&linked_root, Refusal::InvalidPath);
    Case::new("notes.docx").denied(&linked_root.join("team"), Refusal::InvalidPath);
}

#[cfg(unix)]
#[test]
fn rejects_a_hard_link_to_a_sibling_file() {
    let workspace = Workspace::new();
    let sibling = workspace.write("other/notes.docx");
    fs::hard_link(sibling, workspace.0.join("notes.docx")).unwrap();
    Case::new("notes.docx").denied(&workspace.0, Refusal::InvalidPath);
}

#[test]
fn debug_and_denials_do_not_disclose_identifiers_paths_or_input_strings() {
    let workspace = Workspace::new();
    workspace.write("private-name.docx");
    let mut case = Case::new("private-name.docx");
    let handoff = case.check(&workspace.0).unwrap();
    case.selection.app_id = "untrusted-app";
    let denied = case.denied(&workspace.0, Refusal::WrongEditor);
    let debug = format!("{handoff:?} {denied:?} {SCOPE:?}");
    for raw in [
        "private-name",
        "handoff-",
        "untrusted-app",
        "101",
        "202",
        "707",
    ] {
        assert!(!debug.contains(raw));
    }
}
