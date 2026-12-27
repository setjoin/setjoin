//! All-or-nothing static HTML export after Notes admission. Supply a complete
//! current section in display order, with grants bound to the verified actor.
//! No mail, attachments or URLs are resolved. Deliver only the returned UTF-8
//! document, without decoding it again. Recheck live access before delivery.
#![forbid(unsafe_code)]

use crate::canonical::{CONTENT_BYTES_MAX, CONTENT_DEPTH_MAX, CONTENT_NODES_MAX, TITLE_MAX};
use crate::notes_workspace_facade::MAX_GRANTS;
use crate::recovery::{LiveAccess, PageId, Policy, Protection};
use crate::section_export_plan::{self as export, Audience, Id};
use crate::section_password_lock::{Activity, PasswordVerifier, SectionPasswordLock};
use std::time::Duration;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub section_id: Id,
}

/// Current, explicit section export permission. Membership alone is insufficient.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExportGrant {
    pub scope: Scope,
    pub actor: i64,
}

pub struct Access<'a> {
    pub tenant_id: i64,
    pub guest: bool,
    pub grant: Option<ExportGrant>,
    pub resources: &'a dyn export::Access,
    pub unlock: Option<UnlockProof<'a>>,
}

pub struct Snapshot<'a> {
    pub scope: Scope,
    pub owner: i64,
    pub shared: bool,
    pub protection: Protection,
    /// Most restrictive effective policy across the section and all pages.
    pub policy: Policy,
    pub title: &'a str,
    pub pages: &'a [Page<'a>],
}

#[derive(Clone, Copy)]
pub struct Page<'a> {
    pub scope: Scope,
    pub id: Id,
    pub revision: i64,
    pub title: &'a str,
    /// Untrusted HTML fragment for this revision, excluding private sources.
    pub html: &'a str,
}

/// Borrow the session gate, never accept an unlocked flag as proof.
pub struct UnlockProof<'a> {
    scope: Scope,
    now: Duration,
    live: LiveAccess,
    gate: &'a mut dyn Gate,
}

impl<'a> UnlockProof<'a> {
    /// Use the gate's trusted scope, monotonic clock and fresh access for the
    /// first page. Every revision still needs a separate external export check.
    pub fn new<V: PasswordVerifier>(
        scope: Scope,
        now: Duration,
        live: LiveAccess,
        gate: &'a mut SectionPasswordLock<V>,
    ) -> Self {
        Self {
            scope,
            now,
            live,
            gate,
        }
    }

    fn verify(self, section: &Snapshot<'_>, actor: i64, first: Id) -> Result<(), ExportError> {
        let live = self.live;
        let matches_page = match live.key.page {
            PageId::PrivateOriginal(id) => {
                id == first && actor == section.owner && live.grants.is_empty()
            }
            PageId::SharedCopy(id) => id == first && section.shared,
        };
        let policy = live.policy;
        if !matches_page
            || live.key.owner != section.owner
            || live.key.section != section.scope.section_id
            || live.actor != actor
            || live.protection != Protection::UnlockedFor(actor)
            || live.grants.len() > MAX_GRANTS
            || live.grants.keys().any(|&id| id <= 0 || id == section.owner)
            || !self.gate.verify(self.now, live)
        {
            return Err(ExportError::Denied);
        }
        if policy != Policy::Clear {
            return Err(ExportError::PolicyBlocked(policy));
        }
        Ok(())
    }
}

trait Gate {
    fn verify(&mut self, now: Duration, live: LiveAccess) -> bool;
}

impl<V: PasswordVerifier> Gate for SectionPasswordLock<V> {
    fn verify(&mut self, now: Duration, live: LiveAccess) -> bool {
        self.with_unlocked(now, live, Activity::Background, |_| Ok(()))
            .is_ok()
    }
}

/// Inclusive. Charge raw titles and fragments (including discarded bytes)
/// and the complete encoded document independently against the byte ceiling.
#[derive(Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub bytes: u64,
}

pub const MAX_LIMITS: Limits = Limits {
    pages: export::MAX_PAGES,
    bytes: export::MAX_BYTES,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    Denied,
    PolicyBlocked(Policy),
    InvalidLimits,
    PageLimit,
    ByteLimit,
    InvalidTitle,
    InvalidHtml,
    AllocationFailed,
    AuditUnavailable,
}

/// Internal decision only. No IDs, content, names or partial counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSummary {
    Denied(ExportError),
    Admitted { pages: usize, bytes: usize },
}

fn inventory(section: &Snapshot<'_>, limits: Limits) -> Result<Id, ExportError> {
    let first = section.pages.first().ok_or(ExportError::Denied)?;
    if section.pages.len() > limits.pages {
        return Err(ExportError::PageLimit);
    }
    let mut ids = Vec::new();
    ids.try_reserve_exact(section.pages.len())
        .map_err(|_| ExportError::AllocationFailed)?;
    for page in section.pages {
        if page.scope != section.scope || page.id == [0; 16] || page.revision <= 0 {
            return Err(ExportError::Denied);
        }
        ids.push(page.id);
    }
    ids.sort_unstable();
    if ids.windows(2).any(|pair| matches!(pair, [a, b] if a == b)) {
        return Err(ExportError::Denied);
    }
    let mut bytes = section.title.len();
    for page in section.pages {
        if page.html.len() > CONTENT_BYTES_MAX {
            return Err(ExportError::ByteLimit);
        }
        bytes = bytes
            .checked_add(page.title.len())
            .and_then(|n| n.checked_add(page.html.len()))
            .ok_or(ExportError::ByteLimit)?;
    }
    if u64::try_from(bytes).map_err(|_| ExportError::ByteLimit)? > limits.bytes {
        return Err(ExportError::ByteLimit);
    }
    Ok(first.id)
}

fn prepare(
    target: Scope,
    section: &Snapshot<'_>,
    access: Access<'_>,
    limits: Limits,
) -> Result<String, ExportError> {
    if access.guest
        || target.tenant_id <= 0
        || target.tenant_id != access.tenant_id
        || target.notebook_id == [0; 16]
        || target.section_id == [0; 16]
        || target != section.scope
        || section.owner <= 0
    {
        return Err(ExportError::Denied);
    }
    let actor = access.resources.actor();
    let granted = section.shared
        && access.grant
            == Some(ExportGrant {
                scope: target,
                actor,
            });
    if actor <= 0 || (actor != section.owner && !granted) {
        return Err(ExportError::Denied);
    }
    if section.policy != Policy::Clear {
        return Err(ExportError::PolicyBlocked(section.policy));
    }
    if !(1..=MAX_LIMITS.pages).contains(&limits.pages)
        || !(1..=MAX_LIMITS.bytes).contains(&limits.bytes)
    {
        return Err(ExportError::InvalidLimits);
    }
    match (section.protection, access.unlock) {
        (Protection::Open, None) => {
            inventory(section, limits)?;
        }
        (Protection::UnlockedFor(id), Some(proof)) if id == actor && proof.scope == target => {
            // Check sizes before advancing the session clock. Hide all inventory
            // failures until the caller has proved live access.
            let first = inventory(section, limits).map_err(|_| ExportError::Denied)?;
            proof.verify(section, actor, first)?;
        }
        _ => return Err(ExportError::Denied),
    }
    for page in section.pages {
        if !access.resources.can_export_page(
            target.notebook_id,
            target.section_id,
            page.id,
            page.revision,
            Audience::External,
        ) {
            return Err(ExportError::Denied);
        }
    }

    let mut out = Document {
        html: String::new(),
        limit: limits.bytes,
    };
    out.emit(concat!(
        "<!doctype html><html><head><meta charset=\"utf-8\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; base-uri 'none'; form-action 'none'\">",
        "<title>Notes</title></head><body><h1>"
    ))?;
    out.title(section.title, true)?;
    out.emit("</h1>")?;
    for page in section.pages {
        out.emit("<article><h2>")?;
        out.title(page.title, false)?;
        out.emit("</h2>")?;
        out.fragment(page.html)?;
        out.emit("</article>")?;
    }
    out.emit("</body></html>")?;
    Ok(out.html)
}

/// A failed audit acknowledgement withholds the document, even for the owner.
/// Record one decision per attempt, including retention and legal hold refusals.
pub fn export_section_html(
    target: Scope,
    section: &Snapshot<'_>,
    access: Access<'_>,
    limits: Limits,
    audit: impl FnOnce(AuditSummary) -> bool,
) -> Result<String, ExportError> {
    let result = prepare(target, section, access, limits);
    let summary = match &result {
        Ok(html) => AuditSummary::Admitted {
            pages: section.pages.len(),
            bytes: html.len(),
        },
        Err(error) => AuditSummary::Denied(*error),
    };
    if !audit(summary) {
        return Err(ExportError::AuditUnavailable);
    }
    result
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

struct Document {
    html: String,
    limit: u64,
}

impl Document {
    fn emit(&mut self, part: &str) -> Result<(), ExportError> {
        self.html
            .len()
            .checked_add(part.len())
            .and_then(|n| u64::try_from(n).ok())
            .filter(|&n| n <= self.limit)
            .ok_or(ExportError::ByteLimit)?;
        self.html
            .try_reserve(part.len())
            .map_err(|_| ExportError::AllocationFailed)?;
        self.html.push_str(part);
        Ok(())
    }

    fn title(&mut self, title: &str, required: bool) -> Result<(), ExportError> {
        if title.len() > TITLE_MAX * 4
            || title.chars().count() > TITLE_MAX
            || title.chars().any(forbidden)
            || (required && title.trim().is_empty())
        {
            return Err(ExportError::InvalidTitle);
        }
        self.text(title, false)
    }

    // Preserve only known inert entities in fragment text. Titles are literal.
    fn text(&mut self, text: &str, fragment: bool) -> Result<(), ExportError> {
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            let mut buf = [0; 4];
            self.emit(match c {
                '&' if fragment
                    && ["amp;", "lt;", "gt;", "quot;", "apos;", "#39;", "nbsp;"]
                        .iter()
                        .any(|entity| chars.as_str().starts_with(entity)) =>
                {
                    "&"
                }
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '\'' => "&#39;",
                ':' => "&#58;",
                _ => c.encode_utf8(&mut buf),
            })?;
        }
        Ok(())
    }

    // A fresh stack per page prevents closing generated wrappers or carrying
    // formatting into a different revision. No raw input tag is ever copied.
    fn fragment(&mut self, mut input: &str) -> Result<(), ExportError> {
        if input
            .chars()
            .any(|c| forbidden(c) && !matches!(c, '\t' | '\r' | '\n'))
        {
            return Err(ExportError::InvalidHtml);
        }
        let mut open = Vec::new();
        open.try_reserve_exact(CONTENT_DEPTH_MAX)
            .map_err(|_| ExportError::AllocationFailed)?;
        let mut remaining = CONTENT_NODES_MAX;
        while !input.is_empty() {
            if let Some(end) = input.strip_prefix("</") {
                let (name, rest) = end.split_once('>').ok_or(ExportError::InvalidHtml)?;
                let tag: &str = open.pop().ok_or(ExportError::InvalidHtml)?;
                if !name.trim_end_matches(space).eq_ignore_ascii_case(tag) {
                    return Err(ExportError::InvalidHtml);
                }
                if tag != "a" {
                    self.emit("</")?;
                    self.emit(tag)?;
                    self.emit(">")?;
                }
                input = rest;
                continue;
            }
            remaining = remaining.checked_sub(1).ok_or(ExportError::InvalidHtml)?;
            if open.len() >= CONTENT_DEPTH_MAX {
                return Err(ExportError::InvalidHtml);
            }
            if let Some(start) = input.strip_prefix('<') {
                let (tag, rest) = opening(start, &open)?;
                input = rest;
                if !matches!(tag, "br" | "hr" | "img") {
                    open.push(tag);
                }
                if !matches!(tag, "a" | "img") {
                    self.emit("<")?;
                    self.emit(tag)?;
                    self.emit(">")?;
                }
            } else {
                let len = input.find('<').unwrap_or(input.len());
                let (text, rest) = input
                    .split_at_checked(len)
                    .ok_or(ExportError::InvalidHtml)?;
                self.text(text, true)?;
                input = rest;
            }
        }
        if !open.is_empty() {
            return Err(ExportError::InvalidHtml);
        }
        Ok(())
    }
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Strip the complete attribute list, including events, style, srcset and all
// URI schemes. Even an encoded scheme can never reach a URL context. Reject
// unsupported elements (including raw text, frames and foreign content).
fn opening<'a>(start: &'a str, open: &[&str]) -> Result<(&'static str, &'a str), ExportError> {
    const INLINE: &[&str] = &[
        "span", "b", "i", "em", "strong", "u", "s", "code", "br", "a", "img",
    ];
    const BLOCK: &[&str] = &[
        "p",
        "div",
        "hr",
        "blockquote",
        "pre",
        "ul",
        "ol",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
    ];
    let end = start
        .find(|c: char| !c.is_ascii_alphanumeric())
        .ok_or(ExportError::InvalidHtml)?;
    let (name, tail) = start
        .split_at_checked(end)
        .ok_or(ExportError::InvalidHtml)?;
    // Avoid browser-implied closes (such as a block inside a paragraph)
    // that could otherwise carry formatting across the page boundary.
    let parent = open.last().copied();
    let allowed =
        |tags: &'static [&'static str]| tags.iter().copied().find(|t| name.eq_ignore_ascii_case(t));
    let tag = match parent {
        Some("ul" | "ol") => allowed(&["li"]),
        None | Some("div" | "blockquote" | "li") => allowed(INLINE).or_else(|| allowed(BLOCK)),
        _ => allowed(INLINE),
    }
    .ok_or(ExportError::InvalidHtml)?;
    if tag == "a" && open.contains(&"a") {
        return Err(ExportError::InvalidHtml);
    }
    if !tail.starts_with(space) && !tail.starts_with('>') && !tail.starts_with("/>") {
        return Err(ExportError::InvalidHtml);
    }
    let mut chars = tail.chars();
    let mut quote = None;
    let mut slash = false;
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => continue,
            None if c == '<' => return Err(ExportError::InvalidHtml),
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if c == '>' => {
                if slash && !matches!(tag, "img" | "br" | "hr") {
                    return Err(ExportError::InvalidHtml);
                }
                return Ok((tag, chars.as_str()));
            }
            None => {}
        }
        slash = c == '/';
    }
    Err(ExportError::InvalidHtml)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{Grants, PageKey, Role};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use std::cell::Cell;

    const TARGET: Scope = Scope {
        tenant_id: 7,
        notebook_id: [2; 16],
        section_id: [3; 16],
    };
    const OWNER: i64 = 101;
    const MEMBER: i64 = 202;
    const PAGE: Page<'static> = Page {
        scope: TARGET,
        id: [4; 16],
        revision: 6,
        title: "Draft",
        html: "<p>first</p>",
    };

    fn section<'a>(pages: &'a [Page<'a>]) -> Snapshot<'a> {
        Snapshot {
            scope: TARGET,
            owner: OWNER,
            shared: true,
            protection: Protection::Open,
            policy: Policy::Clear,
            title: "Personal",
            pages,
        }
    }

    struct Resolver {
        actor: i64,
        calls: Cell<usize>,
    }

    impl Resolver {
        fn new(actor: i64) -> Self {
            Self {
                actor,
                calls: Cell::new(0),
            }
        }

        fn access(&self) -> Access<'_> {
            Access {
                tenant_id: TARGET.tenant_id,
                guest: false,
                grant: None,
                resources: self,
                unlock: None,
            }
        }
    }

    impl export::Access for Resolver {
        fn actor(&self) -> i64 {
            self.actor
        }

        fn can_export_page(
            &self,
            book: Id,
            section: Id,
            _: Id,
            revision: i64,
            audience: Audience,
        ) -> bool {
            self.calls.set(self.calls.get() + 1);
            book == TARGET.notebook_id
                && section == TARGET.section_id
                && revision == PAGE.revision
                && audience == Audience::External
        }

        fn can_export_attachment(&self, _: Id, _: Id, _: Audience) -> bool {
            panic!("static export must never resolve attachments")
        }

        fn can_read_mail(&self, _: Id, _: Id) -> bool {
            panic!("static export must never resolve mail")
        }
    }

    fn check(
        section: &Snapshot<'_>,
        access: Access<'_>,
        limits: Limits,
    ) -> Result<String, ExportError> {
        let mut event = None;
        let result = export_section_html(TARGET, section, access, limits, |summary| {
            event = Some(summary);
            true
        });
        assert_eq!(
            event,
            Some(match &result {
                Ok(html) => AuditSummary::Admitted {
                    pages: section.pages.len(),
                    bytes: html.len()
                },
                Err(error) => AuditSummary::Denied(*error),
            })
        );
        result
    }

    fn render(html: &str) -> Result<String, ExportError> {
        check(
            &section(&[Page { html, ..PAGE }]),
            Resolver::new(OWNER).access(),
            MAX_LIMITS,
        )
    }

    #[test]
    fn preserves_order_and_escapes_titles_without_emitting_identifiers() {
        let pages = [
            Page {
                title: "</h2><script>&",
                html: "<P>A &amp; B\t\r\n<b>二</B></p>",
                ..PAGE
            },
            Page {
                id: [5; 16],
                html: "<br/>second",
                ..PAGE
            },
        ];
        let mut source = section(&pages);
        source.title = "A < B &amp;";
        let html = check(&source, Resolver::new(OWNER).access(), MAX_LIMITS).unwrap();
        assert!(html.ends_with(concat!(
            "<h1>A &lt; B &amp;amp;</h1>",
            "<article><h2>&lt;/h2&gt;&lt;script&gt;&amp;</h2><p>A &amp; B\t\r\n<b>二</b></p></article>",
            "<article><h2>Draft</h2><br>second</article></body></html>"
        )));
    }

    #[test]
    fn strips_attributes_and_all_destinations_including_default_data_types() {
        for url in [
            "JaVaScRiPt:run()",
            "java\nscript:run()",
            "jav&#x61;script&colon;run()",
            "data:text/html,<script>run()</script>",
            "DATA:APPLICATION/pdf,x",
            "Data:IMage/sVg+xml;base64,x",
            "data:,x",
            "data:;base64,x",
            "data:image/png,x",
            "https://example.org",
            "//example.org",
        ] {
            let raw = format!(
                r#"<P oNfOcUs="x > y" style="url({url})"><a href='{url}' onclick=x>label</a><img src="{url}" srcset="{url}" onerror=x></P>"#
            );
            assert_eq!(render(&raw), render("<p>label</p>"));
        }
        assert!(render("javascript: &colon; data:,")
            .unwrap()
            .contains("javascript&#58; &amp;colon; data&#58;,"));
    }

    #[test]
    fn active_unknown_and_malformed_markup_rejects_the_whole_section() {
        for html in [
            "<sCrIpT>alert(1)</script>",
            "<IFRAME srcdoc='x'></iframe>",
            "<object></object>",
            "<embed>",
            "<style></style>",
            "<svg/onload=x>",
            "<math></math>",
            "<base>",
            "<form>",
            "<!--x-->",
            "</article>",
            "<p",
            "<a href='x>",
            "<p/>",
            "<b>x</i>",
            "<p><b></p></b>",
            "<p><div></div></p>",
            "<a><a></a></a>",
            "<ul><b></b></ul>",
            "<p>",
            "<p:script>",
            "<p x=<img>>",
        ] {
            let pages = [
                PAGE,
                Page {
                    id: [5; 16],
                    html,
                    ..PAGE
                },
            ];
            assert_eq!(
                check(&section(&pages), Resolver::new(OWNER).access(), MAX_LIMITS),
                Err(ExportError::InvalidHtml)
            );
        }
    }

    #[test]
    fn rejects_invisible_text_and_single_line_controls() {
        for c in [
            '\0',
            '\u{7f}',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{feff}',
            '\u{e0061}',
            '\t',
            '\r',
            '\n',
        ] {
            let value = format!("a{c}b");
            let pages = [Page {
                title: &value,
                ..PAGE
            }];
            assert_eq!(
                check(&section(&pages), Resolver::new(OWNER).access(), MAX_LIMITS),
                Err(ExportError::InvalidTitle)
            );
            if !matches!(c, '\t' | '\r' | '\n') {
                assert_eq!(render(&value), Err(ExportError::InvalidHtml));
            }
        }
    }

    #[test]
    fn scope_actor_and_grant_denials_precede_page_lookups() {
        let owner = Resolver::new(OWNER);
        let member = Resolver::new(MEMBER);
        let mut source = section(&[PAGE]);
        let grant = ExportGrant {
            scope: TARGET,
            actor: MEMBER,
        };
        let denied = Err(ExportError::Denied);
        for scope in [
            Scope {
                tenant_id: 8,
                ..TARGET
            },
            Scope {
                notebook_id: [9; 16],
                ..TARGET
            },
            Scope {
                section_id: [9; 16],
                ..TARGET
            },
        ] {
            assert_eq!(
                export_section_html(scope, &source, owner.access(), MAX_LIMITS, |_| true),
                denied
            );
            let foreign = [Page { scope, ..PAGE }];
            assert_eq!(
                check(&section(&foreign), owner.access(), MAX_LIMITS),
                denied
            );
            let mut access = member.access();
            access.grant = Some(ExportGrant { scope, ..grant });
            assert_eq!(check(&source, access, MAX_LIMITS), denied);
        }
        let mut guest = owner.access();
        guest.guest = true;
        assert_eq!(check(&source, guest, MAX_LIMITS), denied);
        let mut foreign = owner.access();
        foreign.tenant_id = 8;
        assert_eq!(check(&source, foreign, MAX_LIMITS), denied);
        assert_eq!(
            check(&source, Resolver::new(0).access(), MAX_LIMITS),
            denied
        );
        assert_eq!(check(&source, member.access(), MAX_LIMITS), denied);
        let mut wrong = member.access();
        wrong.grant = Some(ExportGrant {
            actor: OWNER,
            ..grant
        });
        assert_eq!(check(&source, wrong, MAX_LIMITS), denied);
        let granted = || Access {
            grant: Some(grant),
            ..member.access()
        };
        source.shared = false;
        assert_eq!(check(&source, granted(), MAX_LIMITS), denied);
        assert_eq!(owner.calls.get(), 0);
        assert_eq!(member.calls.get(), 0);
        source.shared = true;
        assert!(check(&source, granted(), MAX_LIMITS).is_ok());
        assert_eq!(member.calls.get(), 1);
    }

    #[test]
    fn all_revisions_must_be_authorized_before_any_content_error() {
        let owner = Resolver::new(OWNER);
        let pages = [
            Page {
                html: "<script>",
                ..PAGE
            },
            Page {
                id: [5; 16],
                revision: 5,
                ..PAGE
            },
        ];
        assert_eq!(
            check(&section(&pages), owner.access(), MAX_LIMITS),
            Err(ExportError::Denied)
        );
        assert_eq!(owner.calls.get(), 2);
    }

    #[test]
    fn effective_holds_are_audited_even_if_locked_and_audit_failure_withholds_output() {
        let owner = Resolver::new(OWNER);
        let mut source = section(&[PAGE]);
        for policy in [Policy::LegalHold, Policy::Retention] {
            source.policy = policy;
            source.protection = Protection::Locked;
            assert_eq!(
                check(&source, owner.access(), MAX_LIMITS),
                Err(ExportError::PolicyBlocked(policy))
            );
            assert_eq!(
                export_section_html(TARGET, &source, owner.access(), MAX_LIMITS, |_| false),
                Err(ExportError::AuditUnavailable)
            );
        }
        assert_eq!(owner.calls.get(), 0);
        assert_eq!(
            export_section_html(
                TARGET,
                &section(&[PAGE]),
                owner.access(),
                MAX_LIMITS,
                |_| false
            ),
            Err(ExportError::AuditUnavailable)
        );
    }

    struct Verifier;

    impl PasswordVerifier for Verifier {
        fn verify_constant_time(&self, _: &[u8]) -> bool {
            true
        }
    }

    fn live() -> LiveAccess {
        LiveAccess {
            key: PageKey {
                owner: OWNER,
                section: TARGET.section_id,
                page: PageId::SharedCopy(PAGE.id),
            },
            actor: MEMBER,
            protection: Protection::UnlockedFor(MEMBER),
            grants: Grants::from([(MEMBER, Role::Reader)]),
            policy: Policy::Clear,
            readable_mail: Default::default(),
        }
    }

    #[test]
    fn flags_and_mismatched_proofs_cannot_unlock_or_extend_the_session() {
        let member = Resolver::new(MEMBER);
        let mut gate = SectionPasswordLock::new(
            OWNER,
            TARGET.section_id,
            MEMBER,
            Duration::from_secs(10),
            Verifier,
        )
        .unwrap();
        gate.unlock(Duration::ZERO, b"x").unwrap();
        let unlocked = Protection::UnlockedFor(MEMBER);
        let attempt = |gate: &mut SectionPasswordLock<Verifier>,
                       protection,
                       scope,
                       time,
                       evidence: Option<LiveAccess>| {
            let mut source = section(&[PAGE]);
            source.protection = protection;
            let access = Access {
                grant: Some(ExportGrant {
                    scope: TARGET,
                    actor: MEMBER,
                }),
                unlock: evidence
                    .map(|page| UnlockProof::new(scope, Duration::from_secs(time), page, gate)),
                ..member.access()
            };
            check(&source, access, MAX_LIMITS)
        };
        let denied = Err(ExportError::Denied);
        assert_eq!(attempt(&mut gate, unlocked, TARGET, 1, None), denied);
        for state in [Protection::Locked, Protection::UnlockedFor(OWNER)] {
            assert_eq!(attempt(&mut gate, state, TARGET, 1, Some(live())), denied);
        }
        let other = Scope {
            tenant_id: 9,
            ..TARGET
        };
        assert_eq!(attempt(&mut gate, unlocked, other, 1, Some(live())), denied);
        let mut wrong = live();
        wrong.key.page = PageId::SharedCopy([9; 16]);
        assert_eq!(attempt(&mut gate, unlocked, TARGET, 1, Some(wrong)), denied);
        for policy in [Policy::LegalHold, Policy::Retention] {
            let held = LiveAccess { policy, ..live() };
            assert_eq!(
                attempt(&mut gate, unlocked, TARGET, 1, Some(held)),
                Err(ExportError::PolicyBlocked(policy))
            );
        }
        assert_eq!(member.calls.get(), 0);
        assert!(attempt(&mut gate, unlocked, TARGET, 9, Some(live())).is_ok());
        assert_eq!(
            attempt(&mut gate, unlocked, TARGET, 10, Some(live())),
            denied
        );
        gate.unlock(Duration::from_secs(11), b"x").unwrap();
        gate.revoke();
        assert_eq!(
            attempt(&mut gate, unlocked, TARGET, 12, Some(live())),
            denied
        );
        assert_eq!(member.calls.get(), 1);
    }

    #[test]
    fn bounds_and_duplicate_checks_precede_resolution() {
        let resolver = Resolver::new(OWNER);
        let source = section(&[PAGE]);
        for limits in [
            Limits {
                pages: 0,
                ..MAX_LIMITS
            },
            Limits {
                pages: usize::MAX,
                ..MAX_LIMITS
            },
            Limits {
                bytes: 0,
                ..MAX_LIMITS
            },
            Limits {
                bytes: u64::MAX,
                ..MAX_LIMITS
            },
        ] {
            assert_eq!(
                check(&source, resolver.access(), limits),
                Err(ExportError::InvalidLimits)
            );
        }
        assert_eq!(
            check(&section(&[]), resolver.access(), MAX_LIMITS),
            Err(ExportError::Denied)
        );
        let duplicate = section(&[PAGE, PAGE]);
        assert_eq!(
            check(&duplicate, resolver.access(), MAX_LIMITS),
            Err(ExportError::Denied)
        );
        assert_eq!(
            check(
                &duplicate,
                resolver.access(),
                Limits {
                    pages: 1,
                    ..MAX_LIMITS
                }
            ),
            Err(ExportError::PageLimit)
        );
        let large = "x".repeat(CONTENT_BYTES_MAX + 1);
        let pages = [Page {
            html: &large,
            ..PAGE
        }];
        assert_eq!(
            check(&section(&pages), resolver.access(), MAX_LIMITS),
            Err(ExportError::ByteLimit)
        );
        let stripped = format!("<img src='{}'>", "x".repeat(512));
        let pages = [Page {
            html: &stripped,
            ..PAGE
        }];
        assert_eq!(
            check(
                &section(&pages),
                resolver.access(),
                Limits {
                    pages: 1,
                    bytes: 512
                }
            ),
            Err(ExportError::ByteLimit)
        );
        assert_eq!(resolver.calls.get(), 0);
    }

    #[test]
    fn framing_and_escaping_count_towards_the_exact_byte_limit() {
        let resolver = Resolver::new(OWNER);
        let pages = [
            Page {
                html: "&&&二",
                ..PAGE
            },
            Page {
                id: [5; 16],
                ..PAGE
            },
        ];
        let source = section(&pages);
        let html = check(&source, resolver.access(), MAX_LIMITS).unwrap();
        let bytes = u64::try_from(html.len()).unwrap();
        assert_eq!(
            check(&source, resolver.access(), Limits { pages: 2, bytes }),
            Ok(html)
        );
        assert_eq!(
            check(
                &source,
                resolver.access(),
                Limits {
                    pages: 2,
                    bytes: bytes - 1
                }
            ),
            Err(ExportError::ByteLimit)
        );
    }

    #[test]
    fn discarded_tags_still_cost_nodes_and_depth() {
        assert!(render(&"<img>".repeat(CONTENT_NODES_MAX)).is_ok());
        assert_eq!(
            render(&"<img>".repeat(CONTENT_NODES_MAX + 1)),
            Err(ExportError::InvalidHtml)
        );
        let nested = |depth| format!("{}{}", "<span>".repeat(depth), "</span>".repeat(depth));
        assert!(render(&nested(CONTENT_DEPTH_MAX)).is_ok());
        assert_eq!(
            render(&nested(CONTENT_DEPTH_MAX + 1)),
            Err(ExportError::InvalidHtml)
        );
    }

    #[test]
    fn unassigned_code_points_in_blocked_ranges_are_also_forbidden() {
        for c in ['\u{e0002}', '\u{2065}'] {
            assert_eq!(
                render(&format!("<a href='{c}'>x</a>")),
                Err(ExportError::InvalidHtml)
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00e0_0056),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_quoted_attributes_never_reach_output(value in "[^']{0,128}") {
            let raw = format!("<a href='{value}'><b oninput='{value}'>label</b></a>");
            if value.chars().any(|c| forbidden(c) && !space(c)) {
                prop_assert_eq!(render(&raw), Err(ExportError::InvalidHtml));
            } else {
                prop_assert_eq!(render(&raw), render("<b>label</b>"));
            }
        }
    }
}
