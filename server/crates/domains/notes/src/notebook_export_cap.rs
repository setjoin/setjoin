//! All-or-nothing admission for a portable notebook archive. Supply a complete
//! live tree and effective policy after Notes admission. Never take grants,
//! protection state, lengths or policy from the request. Recheck permissions
//! and exact attachment lengths at delivery. Use only generated entry names.
#![forbid(unsafe_code)]

use crate::canonical::{NotesError, FILES_MAX, TITLE_MAX};
use crate::recovery::{Policy, Protection};
use crate::section_export_plan::{self as export, Audience, ExportPlan, Id, Notebook};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
}

/// A current, explicit archive grant. Read and edit membership do not qualify.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExportGrant {
    pub scope: Scope,
    pub actor: i64,
}

/// Bind all fields and the page/download resolver to one verified principal.
pub struct Access<'a> {
    pub tenant_id: i64,
    pub guest: bool,
    pub grant: Option<ExportGrant>,
    pub resources: &'a dyn export::Access,
}

pub struct Snapshot<'a> {
    pub tenant_id: i64,
    /// The most restrictive policy across the notebook and all its contents.
    pub policy: Policy,
    /// Use UnlockedFor only from a fresh section password gate for this session.
    pub notebook: &'a Notebook<'a>,
}

/// Inclusive ceilings. Total covers the serialized page envelopes and every
/// attachment payload before compression, excluding archive framing.
#[derive(Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub total_bytes: u64,
    /// Zero disables attachments.
    pub attachment_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    Denied,
    PolicyBlocked(Policy),
    InvalidLimits,
    UnsafeSectionName,
    InvalidText,
    PageLimit,
    TotalByteLimit,
    AttachmentLimit,
    Projection(NotesError),
    AuditUnavailable,
}

/// Internal decision only. Denials carry no resource identifiers or partial
/// counts. An admission records a plan, never a claim of completed delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSummary {
    Denied(ExportError),
    Admitted {
        pages: usize,
        attachments: usize,
        attachment_bytes: u64,
        total_bytes: u64,
    },
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

fn safe_section_name(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > TITLE_MAX * 4 || raw.chars().any(forbidden) {
        return false;
    }
    // Check compatibility forms too, including full-width dots and separators.
    // Reject encoded paths without introducing a second decoding convention.
    let name: String = raw.nfkc().take(TITLE_MAX + 1).collect();
    if name.chars().count() > TITLE_MAX
        || name.trim() != name
        || name.ends_with('.')
        || name
            .as_bytes()
            .windows(3)
            .any(|s| matches!(s, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
        || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|', '∕', '⁄', '⧵'])
    {
        return false;
    }
    let stem = name.split_once('.').map_or(name.as_str(), |(s, _)| s);
    let device = stem.trim_end().to_ascii_uppercase();
    !matches!(
        device.as_str(),
        "CON" | "NUL" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|prefix| {
        device
            .strip_prefix(prefix)
            .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
    })
}

// Walk only the already validated, depth-bounded projection. JSON escapes
// must not hide controls. Only canonical text nodes can contain line breaks.
fn safe_strings(value: &Value, multiline: bool) -> bool {
    match value {
        Value::String(s) => s
            .chars()
            .all(|c| !forbidden(c) || (multiline && matches!(c, '\t' | '\r' | '\n'))),
        Value::Array(items) => items.iter().all(|item| safe_strings(item, false)),
        Value::Object(fields) => fields.iter().all(|(k, v)| safe_strings(v, k == "text")),
        _ => true,
    }
}

fn preflight(
    target: Scope,
    snapshot: &Snapshot<'_>,
    access: &Access<'_>,
    limits: Limits,
) -> Result<u64, ExportError> {
    let book = snapshot.notebook;
    let actor = access.resources.actor();
    let granted = book.shared
        && access.grant
            == Some(ExportGrant {
                scope: target,
                actor,
            });
    if target.tenant_id <= 0
        || target.tenant_id != access.tenant_id
        || target.tenant_id != snapshot.tenant_id
        || target.notebook_id == [0; 16]
        || target.notebook_id != book.id
        || book.owner <= 0
        || actor <= 0
        || access.guest
        || (actor != book.owner && !granted)
    {
        return Err(ExportError::Denied);
    }
    if snapshot.policy != Policy::Clear {
        return Err(ExportError::PolicyBlocked(snapshot.policy));
    }
    if !(1..=export::MAX_PAGES).contains(&limits.pages)
        || !(1..=export::MAX_BYTES).contains(&limits.total_bytes)
        || limits.attachment_bytes > limits.total_bytes
    {
        return Err(ExportError::InvalidLimits);
    }
    if book.sections.len() > export::MAX_SECTIONS {
        return Err(ExportError::Projection(NotesError::SubtreeLimit));
    }
    // Check every lock before inspecting names, pages or attachments.
    for section in book.sections {
        match section.protection {
            Protection::Open => {}
            Protection::UnlockedFor(id) if id == actor => {}
            _ => return Err(ExportError::Denied),
        }
    }
    let mut pages = 0usize;
    let mut attachment_bytes = 0u64;
    for section in book.sections {
        if !safe_section_name(section.title) {
            return Err(ExportError::UnsafeSectionName);
        }
        pages = pages
            .checked_add(section.pages.len())
            .filter(|&n| n <= limits.pages)
            .ok_or(ExportError::PageLimit)?;
        for page in section.pages {
            if page.title.len() > TITLE_MAX * 4 || page.title.chars().any(forbidden) {
                return Err(ExportError::InvalidText);
            }
            if page.attachments.len() > FILES_MAX {
                return Err(ExportError::AttachmentLimit);
            }
            for file in page.attachments {
                attachment_bytes = attachment_bytes
                    .checked_add(file.size_bytes)
                    .filter(|&n| n <= limits.attachment_bytes)
                    .ok_or(ExportError::AttachmentLimit)?;
            }
        }
    }

    Ok(attachment_bytes)
}

fn prepare(
    target: Scope,
    snapshot: &Snapshot<'_>,
    access: &Access<'_>,
    limits: Limits,
) -> Result<(ExportPlan, u64), ExportError> {
    let attachment_bytes = preflight(target, snapshot, access, limits)?;
    // Use the existing whole-tree authorization and checked byte accounting.
    // External projection always omits mail references, even for the owner.
    let plan = export::plan_export(
        snapshot.notebook,
        export::Scope::Notebook,
        Audience::External,
        access.resources,
    )
    .map_err(|error| match error {
        NotesError::NotFound => ExportError::Denied,
        other => ExportError::Projection(other),
    })?;
    if plan.total_bytes > limits.total_bytes {
        return Err(ExportError::TotalByteLimit);
    }
    for page in &plan.pages {
        let json: Value =
            serde_json::from_slice(&page.json).map_err(|_| ExportError::InvalidText)?;
        if !safe_strings(&json, false) {
            return Err(ExportError::InvalidText);
        }
    }
    Ok((plan, attachment_bytes))
}

/// Record exactly one decision. Return true from the trusted audit sink only
/// after acknowledgement. An unavailable sink withholds the entire archive.
pub fn plan_notebook_export(
    target: Scope,
    snapshot: &Snapshot<'_>,
    access: &Access<'_>,
    limits: Limits,
    audit: impl FnOnce(AuditSummary) -> bool,
) -> Result<ExportPlan, ExportError> {
    let result = prepare(target, snapshot, access, limits);
    let summary = match &result {
        Ok((plan, attachment_bytes)) => AuditSummary::Admitted {
            pages: plan.pages.len(),
            attachments: plan.attachment_count,
            attachment_bytes: *attachment_bytes,
            total_bytes: plan.total_bytes,
        },
        Err(error) => AuditSummary::Denied(*error),
    };
    if !audit(summary) {
        return Err(ExportError::AuditUnavailable);
    }
    result.map(|(plan, _)| plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use export::{Attachment, Page, Section};

    const TARGET: Scope = Scope {
        tenant_id: 7,
        notebook_id: [8; 16],
    };
    const LIMITS: Limits = Limits {
        pages: 2,
        total_bytes: 4096,
        attachment_bytes: 10,
    };
    const MEMBER: ExportGrant = ExportGrant {
        scope: TARGET,
        actor: 22,
    };

    struct Resolver(i64);

    impl export::Access for Resolver {
        fn actor(&self) -> i64 {
            self.0
        }

        fn can_export_page(
            &self,
            book: Id,
            _: Id,
            _: Id,
            revision: i64,
            audience: Audience,
        ) -> bool {
            book == TARGET.notebook_id && revision == 1 && audience == Audience::External
        }

        fn can_export_attachment(&self, _: Id, file: Id, audience: Audience) -> bool {
            file != [99; 16] && audience == Audience::External
        }

        fn can_read_mail(&self, _: Id, _: Id) -> bool {
            panic!("portable archives must never resolve mail")
        }
    }

    fn access(actor: &'static Resolver) -> Access<'static> {
        Access {
            tenant_id: TARGET.tenant_id,
            guest: false,
            grant: None,
            resources: actor,
        }
    }

    fn page<'a>(n: u8, attachments: &'a [Attachment<'a>]) -> Page<'a> {
        Page {
            id: [n; 16],
            parent: None,
            position: 1,
            revision: 1,
            title: "Private page",
            content_json: br#"{"type":"doc","content":[]}"#,
            attachments,
            mail_refs: &[[5; 16]],
        }
    }

    fn file(n: u8, size_bytes: u64) -> Attachment<'static> {
        Attachment {
            id: [n; 16],
            filename: "private.bin",
            size_bytes,
        }
    }

    fn section<'a>(n: u8, pages: &'a [Page<'a>]) -> Section<'a> {
        Section {
            id: [n; 16],
            position: n.into(),
            title: "私人笔记",
            protection: Protection::Open,
            pages,
        }
    }

    fn book<'a>(sections: &'a [Section<'a>]) -> Notebook<'a> {
        Notebook {
            id: TARGET.notebook_id,
            owner: 11,
            shared: true,
            sections,
        }
    }

    fn snapshot<'a>(notebook: &'a Notebook<'a>) -> Snapshot<'a> {
        Snapshot {
            tenant_id: TARGET.tenant_id,
            policy: Policy::Clear,
            notebook,
        }
    }

    fn check(
        book: &Notebook<'_>,
        access: &Access<'_>,
        limits: Limits,
    ) -> Result<ExportPlan, ExportError> {
        let mut event = None;
        let result = plan_notebook_export(TARGET, &snapshot(book), access, limits, |summary| {
            event = Some(summary);
            true
        });
        match &result {
            Err(e) => assert_eq!(event, Some(AuditSummary::Denied(*e))),
            Ok(_) => assert!(matches!(event, Some(AuditSummary::Admitted { .. }))),
        }
        result
    }

    #[test]
    fn requires_live_owner_or_exact_export_grant_and_never_allows_guests() {
        let pages = [page(1, &[])];
        let sections = [section(2, &pages)];
        let mut notebook = book(&sections);
        let mut owner = access(&Resolver(11));
        let mut member = access(&Resolver(22));
        let denied = Err(ExportError::Denied);
        assert!(check(&notebook, &owner, LIMITS).is_ok());
        owner.guest = true;
        assert_eq!(check(&notebook, &owner, LIMITS), denied);
        for grant in [
            None,
            Some(ExportGrant {
                actor: 23,
                ..MEMBER
            }),
            Some(ExportGrant {
                scope: Scope {
                    tenant_id: 9,
                    ..TARGET
                },
                ..MEMBER
            }),
            Some(ExportGrant {
                scope: Scope {
                    notebook_id: [9; 16],
                    ..TARGET
                },
                ..MEMBER
            }),
        ] {
            member.grant = grant;
            assert_eq!(check(&notebook, &member, LIMITS), denied);
        }
        member.grant = Some(MEMBER);
        assert!(check(&notebook, &member, LIMITS).is_ok());
        member.guest = true;
        assert_eq!(check(&notebook, &member, LIMITS), denied);
        member.guest = false;
        notebook.shared = false;
        assert_eq!(check(&notebook, &member, LIMITS), denied);
    }

    #[test]
    fn binds_target_snapshot_and_principal_before_inspecting_contents() {
        let sections = [section(1, &[])];
        let mut notebook = book(&sections);
        let owner = access(&Resolver(11));
        let mut source = snapshot(&notebook);
        source.tenant_id = 0;
        let denied = Err(ExportError::Denied);
        assert_eq!(
            plan_notebook_export(TARGET, &source, &owner, LIMITS, |_| true),
            denied
        );
        for actor in [
            access(&Resolver(0)),
            Access {
                tenant_id: 8,
                ..owner
            },
        ] {
            assert_eq!(check(&notebook, &actor, LIMITS), denied);
        }
        notebook.id = [9; 16];
        assert_eq!(check(&notebook, &owner, LIMITS), denied);
        notebook.id = TARGET.notebook_id;
        notebook.owner = 0;
        assert_eq!(check(&notebook, &owner, LIMITS), denied);
    }

    #[test]
    fn even_an_empty_locked_section_blocks_the_whole_archive() {
        let pages = [page(1, &[])];
        let owner = access(&Resolver(11));
        let mut sections = [section(2, &pages), section(3, &[])];
        for protection in [Protection::Locked, Protection::UnlockedFor(22)] {
            sections[1].protection = protection;
            sections[1].title = "../hidden";
            assert_eq!(
                check(&book(&sections), &owner, LIMITS),
                Err(ExportError::Denied)
            );
        }
        sections[1].title = "Unlocked";
        sections[1].protection = Protection::UnlockedFor(11);
        assert!(check(&book(&sections), &owner, LIMITS).is_ok());
    }

    #[test]
    fn export_grant_does_not_inherit_another_actors_unlock() {
        let pages = [page(1, &[])];
        let mut sections = [section(2, &pages)];
        let member = Access {
            grant: Some(MEMBER),
            ..access(&Resolver(22))
        };
        for protection in [Protection::Locked, Protection::UnlockedFor(11)] {
            sections[0].protection = protection;
            assert_eq!(
                check(&book(&sections), &member, LIMITS),
                Err(ExportError::Denied)
            );
        }
        sections[0].protection = Protection::UnlockedFor(22);
        assert!(check(&book(&sections), &member, LIMITS).is_ok());
    }

    #[test]
    fn holds_and_audit_failures_cannot_release_a_plan() {
        let pages = [page(1, &[])];
        let sections = [section(2, &pages)];
        let notebook = book(&sections);
        let owner = access(&Resolver(11));
        for policy in [Policy::LegalHold, Policy::Retention] {
            let source = Snapshot {
                policy,
                ..snapshot(&notebook)
            };
            let mut event = None;
            let result = plan_notebook_export(TARGET, &source, &owner, LIMITS, |summary| {
                event = Some(summary);
                true
            });
            let blocked = ExportError::PolicyBlocked(policy);
            assert_eq!(result, Err(blocked));
            assert_eq!(event, Some(AuditSummary::Denied(blocked)));
        }
        assert_eq!(
            plan_notebook_export(TARGET, &snapshot(&notebook), &owner, LIMITS, |_| false),
            Err(ExportError::AuditUnavailable)
        );
    }

    #[test]
    fn inclusive_limits_cover_serialized_metadata_and_every_attachment_reference() {
        let a = [file(5, 4)];
        let b = [file(6, 6)];
        let p = [page(1, &a)];
        let q = [page(2, &b)];
        let sections = [section(3, &p), section(4, &q)];
        let notebook = book(&sections);
        let owner = access(&Resolver(11));
        let plan = check(&notebook, &owner, LIMITS).unwrap();
        let total_bytes = plan.pages.iter().map(|p| p.json.len() as u64).sum::<u64>() + 10;
        let exact = Limits {
            total_bytes,
            ..LIMITS
        };
        let mut event = None;
        let second = plan_notebook_export(TARGET, &snapshot(&notebook), &owner, exact, |summary| {
            event = Some(summary);
            true
        });
        assert_eq!(second, Ok(plan));
        assert_eq!(
            event,
            Some(AuditSummary::Admitted {
                pages: 2,
                attachments: 2,
                attachment_bytes: 10,
                total_bytes,
            })
        );
        for (limits, error) in [
            (Limits { pages: 1, ..exact }, ExportError::PageLimit),
            (
                Limits {
                    attachment_bytes: 9,
                    ..exact
                },
                ExportError::AttachmentLimit,
            ),
            (
                Limits {
                    total_bytes: total_bytes - 1,
                    ..exact
                },
                ExportError::TotalByteLimit,
            ),
        ] {
            assert_eq!(check(&notebook, &owner, limits), Err(error));
        }
    }

    #[test]
    fn rejects_overflow_disabled_attachments_and_invalid_limits_even_on_empty_input() {
        let owner = access(&Resolver(11));
        for limits in [
            Limits { pages: 0, ..LIMITS },
            Limits {
                pages: usize::MAX,
                ..LIMITS
            },
            Limits {
                total_bytes: u64::MAX,
                ..LIMITS
            },
            Limits {
                total_bytes: 9,
                ..LIMITS
            },
        ] {
            assert_eq!(
                check(&book(&[]), &owner, limits),
                Err(ExportError::InvalidLimits)
            );
        }
        let files = [file(1, 1), file(2, u64::MAX)];
        for (attachments, cap) in [(files.as_slice(), 10), (&files[..1], 0)] {
            let limits = Limits {
                attachment_bytes: cap,
                ..LIMITS
            };
            let pages = [page(3, attachments)];
            assert_eq!(
                check(&book(&[section(4, &pages)]), &owner, limits),
                Err(ExportError::AttachmentLimit)
            );
        }
    }

    #[test]
    fn rejects_unsafe_section_components_instead_of_rewriting_them() {
        let pages = [page(1, &[])];
        assert!(safe_section_name("100% Complete"));
        for title in [
            "",
            " ",
            ".",
            "..",
            "../other",
            r"..\other",
            "a/b",
            "/root",
            r"Z:\entry",
            "c:stream",
            "%2e%2e%5cother",
            "%252e%252e%252f",
            "．．／other",
            "a∕b",
            "NUL.txt",
            "COM¹",
            "end.",
            "a\0b",
            "a\tb",
            "a\rb",
            "a\nb",
            "a\u{061c}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{2028}",
            "a\u{2029}",
            &"x".repeat(TITLE_MAX + 1),
        ] {
            let sections = [Section {
                title,
                ..section(2, &pages)
            }];
            assert_eq!(
                check(&book(&sections), &access(&Resolver(11)), LIMITS),
                Err(ExportError::UnsafeSectionName)
            );
        }
    }

    #[test]
    fn page_and_attachment_denials_discard_the_plan() {
        for page in [
            Page {
                revision: 2,
                ..page(1, &[])
            },
            page(1, &[file(99, 1)]),
        ] {
            let pages = [page];
            assert_eq!(
                check(&book(&[section(2, &pages)]), &access(&Resolver(11)), LIMITS),
                Err(ExportError::Denied)
            );
        }
    }

    #[test]
    fn accepts_multiline_body_only_and_checks_decoded_json() {
        let owner = access(&Resolver(11));
        for (text, valid) in [(r"a\tb\r\n", true), (r"\u202e", false), (r"\u000b", false)] {
            let json = format!(
                r#"{{"type":"doc","content":[{{"type":"paragraph","content":[{{"type":"text","text":"{text}"}}]}}]}}"#
            );
            let pages = [Page {
                content_json: json.as_bytes(),
                ..page(1, &[])
            }];
            let result = check(&book(&[section(2, &pages)]), &owner, LIMITS);
            if valid {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(ExportError::InvalidText));
            }
        }
        let pages = [Page {
            title: "\ntrimmed",
            ..page(1, &[])
        }];
        assert_eq!(
            check(&book(&[section(2, &pages)]), &owner, LIMITS),
            Err(ExportError::InvalidText)
        );
    }
}
