//! F15 Stage A (#1004). Request-local projections of trusted Drive metadata.
//! Resolve live grants independently on each call. Neither a hit nor an album
//! reference authorizes a subsequent preview, download or derivative write.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, NodeId, SpaceId, VersionId};
use std::cmp::Reverse;
use std::collections::BTreeSet;

pub const MAX_ITEMS: usize = 1024;
pub const MAX_PAGES: usize = 100;
pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_QUERY_BYTES: usize = 128;
pub const MAX_OCR_BYTES: usize = 8192;

// UTC Unix seconds, calendar years 0001 through 9999.
const FIRST_SECOND: i64 = -62_135_596_800;
const END_EXCLUSIVE: i64 = 253_402_300_800;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    OutOfScope,
    AccessDenied,
    InvalidTime,
    InvalidText,
    InvalidRecognition,
    InvalidPages,
    TooManyItems,
    DuplicateSource,
    OverwriteOriginal,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Source {
    pub tenant_id: i64,
    pub space: SpaceId,
    pub node: NodeId,
    pub version: VersionId,
}

/// Presence means live metadata access. Return None on revocation or an
/// uncertain lookup. Neither permission below follows from metadata access.
#[derive(Clone, Copy)]
pub struct Grant {
    pub actor: ActorId,
    pub generation: Generation,
    pub source: Source,
    pub preview: bool,
    /// Includes original access and permission to use content-derived text.
    pub process_original: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Photo,
    Video,
    Screenshot,
    Scan,
    MultiPagePdf { pages: usize },
}

/// Only local engines can be selected. Stage A has no external approval
/// channel, location fields or outbound payloads.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum Processor {
    #[default]
    Unavailable,
    Local,
    External,
}

#[derive(Clone, Copy, Default)]
pub struct Capabilities {
    pub preview: Processor,
    pub screenshots: bool,
    pub scan: Processor,
    pub multi_page_pdf: bool,
    pub ocr: Processor,
}

impl Capabilities {
    fn supports(self, kind: Kind) -> bool {
        match kind {
            Kind::Photo | Kind::Video => true,
            Kind::Screenshot => self.screenshots,
            Kind::Scan => self.scan == Processor::Local,
            Kind::MultiPagePdf { .. } => self.multi_page_pdf,
        }
    }
}

#[derive(Clone, Copy)]
pub enum Recognition<'a> {
    Unavailable,
    Failed,
    Ready {
        source: Source,
        text: &'a str,
        confidence: f32,
    },
}

#[derive(Clone, Copy)]
pub struct Media<'a> {
    pub source: Source,
    pub kind: Kind,
    pub name: &'a str,
    pub captured_at: Option<i64>,
    pub imported_at: i64,
    /// False for pending, unsupported or failed previews.
    pub preview_ready: bool,
    pub recognition: Recognition<'a>,
}

#[derive(Clone, Copy)]
pub struct Query<'a> {
    pub from_inclusive: i64,
    pub until_exclusive: i64,
    /// Literal, case-sensitive substring of the name or permitted OCR.
    pub contains: Option<&'a str>,
    /// Host-resolved membership of an authorized album. Some(empty) matches
    /// nothing. Never use membership as evidence of access to a source.
    pub album: Option<&'a [Source]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hit {
    pub original: Source,
    pub timestamp: i64,
    pub preview: Option<Kind>,
    pub searchable_ocr: bool,
}

fn check_text(text: &str, limit: usize, multiline: bool) -> Result<(), Error> {
    if text.len() > limit
        || text.trim().is_empty()
        || text
            .chars()
            .any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(Error::InvalidText);
    }
    Ok(())
}

impl<'a> Media<'a> {
    fn validate(self) -> Result<Option<&'a str>, Error> {
        let times = FIRST_SECOND..END_EXCLUSIVE;
        if !times.contains(&self.imported_at)
            || self.captured_at.is_some_and(|t| !times.contains(&t))
        {
            return Err(Error::InvalidTime);
        }
        check_text(self.name, MAX_NAME_BYTES, false)?;
        if let Kind::MultiPagePdf { pages } = self.kind {
            if !(2..=MAX_PAGES).contains(&pages) {
                return Err(Error::InvalidPages);
            }
        }
        match self.recognition {
            Recognition::Unavailable | Recognition::Failed => Ok(None),
            Recognition::Ready {
                source,
                text,
                confidence,
            } => {
                if source != self.source {
                    return Err(Error::OutOfScope);
                }
                if self.kind == Kind::Video
                    || !confidence.is_finite()
                    || !(0.0..=1.0).contains(&confidence)
                {
                    return Err(Error::InvalidRecognition);
                }
                check_text(text, MAX_OCR_BYTES, true)?;
                Ok(Some(text))
            }
        }
    }
}

pub struct Scope {
    actor: ActorId,
    generation: Generation,
    tenant_id: i64,
    space: SpaceId,
}

impl Scope {
    /// Supply the deployment and routed space independently of the index.
    pub fn new(user: &UserPrincipal, tenant_id: i64, space: SpaceId) -> Result<Self, Error> {
        if tenant_id <= 0
            || user.generation().0 == 0
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Error::OutOfScope);
        }
        Ok(Self {
            actor: user.user(),
            generation: user.generation(),
            tenant_id,
            space,
        })
    }

    fn check_source(&self, source: Source) -> Result<(), Error> {
        if source.tenant_id != self.tenant_id || source.space != self.space {
            return Err(Error::OutOfScope);
        }
        Ok(())
    }

    fn check_grant(&self, source: Source, grant: Grant) -> Result<(), Error> {
        if grant.actor != self.actor
            || grant.generation != self.generation
            || grant.source != source
        {
            return Err(Error::OutOfScope);
        }
        Ok(())
    }

    /// Rebuild from one bounded snapshot. Do not return a partial page on
    /// malformed metadata or mismatched authority, even on the last row.
    pub fn timeline(
        &self,
        items: &[Media<'_>],
        query: Query<'_>,
        caps: Capabilities,
        live: impl Fn(Source) -> Option<Grant>,
    ) -> Result<Vec<Hit>, Error> {
        if items.len() > MAX_ITEMS || query.album.is_some_and(|a| a.len() > MAX_ITEMS) {
            return Err(Error::TooManyItems);
        }
        if query.from_inclusive < FIRST_SECOND
            || query.until_exclusive > END_EXCLUSIVE
            || query.from_inclusive >= query.until_exclusive
        {
            return Err(Error::InvalidTime);
        }
        if let Some(term) = query.contains {
            check_text(term, MAX_QUERY_BYTES, false)?;
        }
        let mut members = BTreeSet::new();
        if let Some(album) = query.album {
            for &source in album {
                self.check_source(source)?;
                if !members.insert(source) {
                    return Err(Error::DuplicateSource);
                }
            }
        }

        let mut hits = Vec::new();
        let mut seen = BTreeSet::new();
        for &item in items {
            let source = item.source;
            self.check_source(source)?;
            if !seen.insert(source) {
                return Err(Error::DuplicateSource);
            }
            if query.album.is_some() && !members.contains(&source) {
                continue;
            }
            let Some(grant) = live(source) else {
                continue;
            };
            self.check_grant(source, grant)?;
            let supported = caps.supports(item.kind);
            let ocr = item
                .validate()?
                .filter(|_| supported && grant.process_original && caps.ocr == Processor::Local);
            let timestamp = item.captured_at.unwrap_or(item.imported_at);
            if !(query.from_inclusive..query.until_exclusive).contains(&timestamp) {
                continue;
            }
            if let Some(term) = query.contains {
                if !item.name.contains(term) && !ocr.is_some_and(|text| text.contains(term)) {
                    continue;
                }
            }
            let preview = supported
                && grant.preview
                && caps.preview == Processor::Local
                && item.preview_ready;
            hits.push(Hit {
                original: source,
                timestamp,
                preview: preview.then_some(item.kind),
                searchable_ocr: ocr.is_some(),
            });
        }
        hits.sort_unstable_by_key(|hit| (Reverse(hit.timestamp), hit.original));
        Ok(hits)
    }

    /// Pages are verified raster inputs in the user's order. Every page
    /// requires a new grant, even if it was visible in a previous timeline.
    pub fn plan_scan<'a>(
        &self,
        pages: &'a [Source],
        caps: Capabilities,
        live: impl Fn(Source) -> Option<Grant>,
    ) -> Result<ScanPlan<'a>, Error> {
        if !(1..=MAX_PAGES).contains(&pages.len()) {
            return Err(Error::InvalidPages);
        }
        let mut seen = BTreeSet::new();
        for &source in pages {
            self.check_source(source)?;
            if !seen.insert(source) {
                return Err(Error::DuplicateSource);
            }
            let grant = live(source).ok_or(Error::AccessDenied)?;
            self.check_grant(source, grant)?;
            if !grant.process_original {
                return Err(Error::AccessDenied);
            }
        }
        let kind = match pages.len() {
            1 => Kind::Scan,
            pages => Kind::MultiPagePdf { pages },
        };
        let available = caps.scan == Processor::Local && caps.supports(kind);
        Ok(ScanPlan {
            originals: pages,
            derivative: available.then_some(kind),
            recognize: available && caps.ocr == Processor::Local,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ScanPlan<'a> {
    originals: &'a [Source],
    derivative: Option<Kind>,
    recognize: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ScanResult<'a> {
    pub originals: &'a [Source],
    pub derivative: Option<Source>,
}

impl<'a> ScanPlan<'a> {
    pub fn originals(&self) -> &'a [Source] {
        self.originals
    }

    pub fn derivative(&self) -> Option<Kind> {
        self.derivative
    }

    pub fn recognize(&self) -> bool {
        self.recognize
    }

    /// None means processing failed or was unavailable. An output needs a
    /// fresh node and version. The host owns atomic create-only checks,
    /// destination permission and readback.
    pub fn verify_output(&self, output: Option<Source>) -> Result<ScanResult<'a>, Error> {
        if let Some(candidate) = output {
            if self.derivative.is_none() {
                return Err(Error::AccessDenied);
            }
            for source in self.originals {
                if candidate.tenant_id != source.tenant_id || candidate.space != source.space {
                    return Err(Error::OutOfScope);
                }
                if candidate.node == source.node || candidate.version == source.version {
                    return Err(Error::OverwriteOriginal);
                }
            }
        }
        Ok(ScanResult {
            originals: self.originals,
            derivative: output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            actor: ActorId::new(10).unwrap(),
            generation: Generation(2),
            tenant_id: 11,
            space: SpaceId::new(12).unwrap(),
        }
    }

    fn source(id: i64) -> Source {
        Source {
            tenant_id: scope().tenant_id,
            space: scope().space,
            node: NodeId::new(id).unwrap(),
            version: VersionId::new(id).unwrap(),
        }
    }

    fn grant(source: Source) -> Grant {
        Grant {
            actor: scope().actor,
            generation: scope().generation,
            source,
            preview: true,
            process_original: true,
        }
    }

    fn live(source: Source) -> Option<Grant> {
        Some(grant(source))
    }

    fn local() -> Capabilities {
        Capabilities {
            preview: Processor::Local,
            screenshots: true,
            scan: Processor::Local,
            multi_page_pdf: true,
            ocr: Processor::Local,
        }
    }

    fn photo<'a>(id: i64, captured_at: Option<i64>) -> Media<'a> {
        Media {
            source: source(id),
            kind: Kind::Photo,
            name: "合成照片",
            captured_at,
            imported_at: 15,
            preview_ready: true,
            recognition: Recognition::Unavailable,
        }
    }

    fn query<'a>() -> Query<'a> {
        Query {
            from_inclusive: 10,
            until_exclusive: 20,
            contains: None,
            album: None,
        }
    }

    #[test]
    fn half_open_time_range_uses_capture_then_import_and_stable_ties() -> Result<(), Error> {
        let mut items = [
            photo(4, Some(10)),
            photo(3, None),
            photo(1, Some(15)),
            photo(5, Some(20)),
            photo(2, Some(9)),
        ];
        let hits = scope().timeline(&items, query(), local(), live)?;
        let keys: Vec<_> = hits.iter().map(|h| (h.original, h.timestamp)).collect();
        assert_eq!(keys, [(source(1), 15), (source(3), 15), (source(4), 10)]);
        items.reverse();
        assert_eq!(scope().timeline(&items, query(), local(), live)?, hits);
        Ok(())
    }

    #[test]
    fn album_is_an_exact_filter_and_revocation_removes_even_previous_hits() -> Result<(), Error> {
        let items = [photo(1, None), photo(2, None)];
        let album = [source(2)];
        let mut q = query();
        q.album = Some(&album);
        let hits = scope().timeline(&items, q, local(), live)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits.first().map(|h| h.original), Some(source(2)));
        assert!(scope().timeline(&items, q, local(), |_| None)?.is_empty());
        assert!(scope()
            .timeline(&items, query(), local(), |_| None)?
            .is_empty());
        let stale = [Source {
            version: source(1).version,
            ..source(2)
        }];
        for members in [stale.as_slice(), &[]] {
            q.album = Some(members);
            assert!(scope().timeline(&items, q, local(), live)?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn mismatched_authority_or_foreign_references_abort_the_whole_projection() {
        let items = [photo(1, None), photo(2, None)];
        let g = grant(source(2));
        let foreign = Source {
            tenant_id: 77,
            ..source(2)
        };
        let other_space = Source {
            space: SpaceId::new(99).unwrap(),
            ..source(2)
        };
        for bad in [
            Grant {
                actor: ActorId::new(42).unwrap(),
                ..g
            },
            Grant {
                generation: Generation(1),
                ..g
            },
            grant(foreign),
            grant(other_space),
            grant(Source {
                node: source(1).node,
                ..source(2)
            }),
            grant(Source {
                version: source(1).version,
                ..source(2)
            }),
        ] {
            let lookup = |s| if s == source(2) { Some(bad) } else { live(s) };
            assert_eq!(
                scope().timeline(&items, query(), local(), lookup),
                Err(Error::OutOfScope)
            );
        }
        for invalid in [foreign, other_space] {
            let album = [invalid];
            let q = Query {
                album: Some(&album),
                ..query()
            };
            assert_eq!(
                scope().timeline(&items, q, local(), live),
                Err(Error::OutOfScope)
            );
            let item = Media {
                source: invalid,
                ..photo(2, None)
            };
            assert_eq!(
                scope().timeline(&[item], query(), local(), live),
                Err(Error::OutOfScope)
            );
        }
    }

    #[test]
    fn preview_and_ocr_have_independent_grants_and_failure_fallbacks() -> Result<(), Error> {
        let mut item = Media {
            kind: Kind::Scan,
            recognition: Recognition::Ready {
                source: source(1),
                text: "样本\n发票",
                confidence: 0.9,
            },
            ..photo(1, None)
        };
        let search = Query {
            contains: Some("发票"),
            ..query()
        };
        let no_preview = |s| {
            Some(Grant {
                preview: false,
                ..grant(s)
            })
        };
        let preview_only = |s| {
            Some(Grant {
                process_original: false,
                ..grant(s)
            })
        };
        let original = Hit {
            original: source(1),
            timestamp: 15,
            preview: None,
            searchable_ocr: false,
        };
        assert_eq!(
            scope().timeline(&[item], search, local(), no_preview)?,
            [Hit {
                searchable_ocr: true,
                ..original
            }]
        );
        assert!(scope()
            .timeline(&[item], search, local(), preview_only)?
            .is_empty());
        assert_eq!(
            scope().timeline(&[item], query(), local(), preview_only)?,
            [Hit {
                preview: Some(Kind::Scan),
                ..original
            }]
        );
        for ocr in [Processor::Unavailable, Processor::External] {
            let caps = Capabilities { ocr, ..local() };
            assert!(scope().timeline(&[item], search, caps, live)?.is_empty());
        }
        item.recognition = Recognition::Failed;
        item.preview_ready = false;
        assert!(scope().timeline(&[item], search, local(), live)?.is_empty());
        let by_name = Query {
            contains: Some("照片"),
            ..query()
        };
        assert_eq!(
            scope().timeline(&[item], by_name, local(), live)?,
            [original]
        );
        Ok(())
    }

    #[test]
    fn capabilities_gate_each_preview_without_losing_the_original() -> Result<(), Error> {
        for (kind, caps) in [
            (
                Kind::Photo,
                Capabilities {
                    preview: Processor::External,
                    ..local()
                },
            ),
            (Kind::Video, Capabilities::default()),
            (
                Kind::Screenshot,
                Capabilities {
                    screenshots: false,
                    ..local()
                },
            ),
            (
                Kind::Scan,
                Capabilities {
                    scan: Processor::External,
                    ..local()
                },
            ),
            (
                Kind::MultiPagePdf { pages: 2 },
                Capabilities {
                    multi_page_pdf: false,
                    ..local()
                },
            ),
        ] {
            let item = Media {
                kind,
                ..photo(1, None)
            };
            let hits = scope().timeline(&[item], query(), caps, live)?;
            assert_eq!(
                hits,
                [Hit {
                    original: item.source,
                    timestamp: 15,
                    preview: None,
                    searchable_ocr: false
                }]
            );
            let ready = scope().timeline(&[item], query(), local(), live)?;
            assert_eq!(ready.first().and_then(|hit| hit.preview), Some(kind));
        }
        Ok(())
    }

    #[test]
    fn reject_stale_or_malformed_recognition_before_matching() {
        let check = |source, text, confidence| {
            let item = Media {
                recognition: Recognition::Ready {
                    source,
                    text,
                    confidence,
                },
                ..photo(1, None)
            };
            scope().timeline(&[item], query(), local(), live)
        };
        let oversized = "a".repeat(MAX_OCR_BYTES + 1);
        for text in ["", " \n", "x\0y", &oversized] {
            assert_eq!(check(source(1), text, 1.0), Err(Error::InvalidText));
        }
        for score in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.1, 1.1] {
            assert_eq!(
                check(source(1), "sample", score),
                Err(Error::InvalidRecognition)
            );
        }
        let stale = Source {
            version: source(2).version,
            ..source(1)
        };
        assert_eq!(check(stale, "sample", 1.0), Err(Error::OutOfScope));
    }

    #[test]
    fn invalid_times_text_pages_and_oversized_or_duplicate_inputs_fail_closed() {
        let item = photo(1, None);
        let list = |items: &[Media<'_>], q: Query<'_>| scope().timeline(items, q, local(), live);
        for (from_inclusive, until_exclusive) in [(10, 10), (20, 10), (i64::MIN, i64::MAX)] {
            assert_eq!(
                list(
                    &[item],
                    Query {
                        from_inclusive,
                        until_exclusive,
                        ..query()
                    }
                ),
                Err(Error::InvalidTime)
            );
        }
        for invalid in [
            photo(1, Some(i64::MIN)),
            Media {
                imported_at: END_EXCLUSIVE,
                ..item
            },
        ] {
            assert_eq!(list(&[invalid], query()), Err(Error::InvalidTime));
        }
        let long = "a".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(
            list(
                &[Media {
                    name: &long,
                    ..item
                }],
                query()
            ),
            Err(Error::InvalidText)
        );
        for term in [" ", "a\nb", &long] {
            assert_eq!(
                list(
                    &[item],
                    Query {
                        contains: Some(term),
                        ..query()
                    }
                ),
                Err(Error::InvalidText)
            );
        }
        for pages in [0, 1, MAX_PAGES + 1] {
            let invalid = Media {
                kind: Kind::MultiPagePdf { pages },
                ..item
            };
            assert_eq!(list(&[invalid], query()), Err(Error::InvalidPages));
        }
        assert_eq!(list(&[item; 2], query()), Err(Error::DuplicateSource));
        assert_eq!(
            list(&vec![item; MAX_ITEMS + 1], query()),
            Err(Error::TooManyItems)
        );
        for (len, error) in [
            (2, Error::DuplicateSource),
            (MAX_ITEMS + 1, Error::TooManyItems),
        ] {
            let album = vec![item.source; len];
            assert_eq!(
                list(
                    &[item],
                    Query {
                        album: Some(&album),
                        ..query()
                    }
                ),
                Err(error)
            );
        }
    }

    #[test]
    fn inclusive_limits_accept_complete_inputs() -> Result<(), Error> {
        let name = "a".repeat(MAX_NAME_BYTES);
        let term = "b".repeat(MAX_QUERY_BYTES);
        let text = "b".repeat(MAX_OCR_BYTES);
        let media = Media {
            name: &name,
            kind: Kind::MultiPagePdf { pages: MAX_PAGES },
            recognition: Recognition::Ready {
                source: source(1),
                text: &text,
                confidence: 1.0,
            },
            ..photo(1, None)
        };
        let q = Query {
            contains: Some(&term),
            ..query()
        };
        assert_eq!(scope().timeline(&[media], q, local(), live)?.len(), 1);
        let pages: Vec<_> = (1_i64..).take(MAX_PAGES).map(source).collect();
        let plan = scope().plan_scan(&pages, local(), live)?;
        assert_eq!(plan.derivative(), Some(media.kind));
        Ok(())
    }

    #[test]
    fn scan_keeps_order_and_forbids_replacing_any_original() -> Result<(), Error> {
        let pages = [source(3), source(1), source(2)];
        let plan = scope().plan_scan(&pages, local(), live)?;
        assert_eq!(plan.originals(), &pages);
        assert_eq!(plan.derivative(), Some(Kind::MultiPagePdf { pages: 3 }));
        assert!(plan.recognize());
        for derivative in [None, Some(source(4))] {
            assert_eq!(
                plan.verify_output(derivative)?,
                ScanResult {
                    originals: &pages,
                    derivative
                }
            );
        }
        for page in pages {
            for overwrite in [
                Source {
                    version: source(4).version,
                    ..page
                },
                Source {
                    node: source(4).node,
                    ..page
                },
            ] {
                assert_eq!(
                    plan.verify_output(Some(overwrite)),
                    Err(Error::OverwriteOriginal)
                );
            }
        }
        let foreign = Source {
            tenant_id: 99,
            ..source(4)
        };
        assert_eq!(plan.verify_output(Some(foreign)), Err(Error::OutOfScope));
        Ok(())
    }

    #[test]
    fn scan_checks_all_grants_and_limits_before_offering_a_derivative() -> Result<(), Error> {
        let pages = [source(1), source(2)];
        fn scan(pages: &[Source]) -> Result<ScanPlan<'_>, Error> {
            scope().plan_scan(pages, local(), live)
        }
        let too_many = vec![source(1); MAX_PAGES + 1];
        assert_eq!(scan(&[]), Err(Error::InvalidPages));
        assert_eq!(scan(&too_many), Err(Error::InvalidPages));
        assert_eq!(scan(&[source(1); 2]), Err(Error::DuplicateSource));
        let revoked = |s| (s != source(2)).then(|| grant(s));
        assert_eq!(
            scope().plan_scan(&pages, local(), revoked),
            Err(Error::AccessDenied)
        );
        let preview_only = |s| {
            Some(Grant {
                process_original: false,
                ..grant(s)
            })
        };
        assert_eq!(
            scope().plan_scan(&pages, local(), preview_only),
            Err(Error::AccessDenied)
        );
        for caps in [
            Capabilities::default(),
            Capabilities {
                scan: Processor::External,
                ..local()
            },
            Capabilities {
                multi_page_pdf: false,
                ..local()
            },
        ] {
            let plan = scope().plan_scan(&pages, caps, live)?;
            assert_eq!(plan.derivative(), None);
            assert!(!plan.recognize());
            assert_eq!(plan.verify_output(None)?.originals, &pages);
            assert_eq!(
                plan.verify_output(Some(source(3))),
                Err(Error::AccessDenied)
            );
        }
        let one = [source(1)];
        let caps = Capabilities {
            multi_page_pdf: false,
            ocr: Processor::External,
            ..local()
        };
        let plan = scope().plan_scan(&one, caps, live)?;
        assert_eq!(plan.derivative(), Some(Kind::Scan));
        assert!(!plan.recognize());
        Ok(())
    }
}
