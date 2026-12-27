//! H07 Stage A (#1190). Verify one decoded migration inventory in memory.
//! Supply the authenticated tenant, pinned system origins and authoritative
//! source link states independently of the proposed mappings. Use opaque
//! resource paths, never bearer secrets. No grants, token issuance or writes.
#![forbid(unsafe_code)]

use crate::canonical::LINK_MAX;
pub use crate::notebook_share_link_guard::Audience;
use std::collections::BTreeMap;

/// Trusted configuration. Origins are bare HTTPS origins without a trailing slash.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub tenant_id: i64,
    pub source_origin: &'a str,
    pub target_origin: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference<'a> {
    pub tenant_id: i64,
    pub url: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    Resource,
    Share(Audience),
    Revoked { revoked_at: i64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source<'a> {
    pub reference: Reference<'a>,
    pub kind: SourceKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Relink,
    /// Explicit request for a fresh link under the live target share policy.
    Reissue(Audience),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping<'a> {
    pub source: Reference<'a>,
    pub target: Reference<'a>,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Revocation<'a> {
    Preserve {
        source: Reference<'a>,
        revoked_at: i64,
    },
    RevokeOnReissue(Reference<'a>),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report<'a> {
    /// One operation per source path, in first occurrence order.
    pub mapped: Vec<Mapping<'a>>,
    /// Every missing live occurrence, with its exact input spelling.
    pub unmapped: Vec<Source<'a>>,
    /// Apply together with the corresponding reissues. Never reactivate an old link.
    pub revocations: Vec<Revocation<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTenant,
    InvalidOrigin,
    InvalidReference,
    ConflictingSource,
    DuplicateMapping,
    UnknownSource,
    ReissueRequired,
    NotShareLink,
    ScopeWidening,
    RevokedLink,
    ReusedLink,
}

// Require a bare HTTPS origin. An untrusted URL must match it byte for byte
// up to the path separator, even when the host is a prefix of another host.
fn valid_origin(origin: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl<'a> Reference<'a> {
    // Root-relative and absolute forms share one key. Never decode, trim
    // or resolve paths. Reject network paths, escapes, queries and fragments.
    fn path(self, tenant_id: i64, origin: &str) -> Result<&'a str, Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::InvalidTenant);
        }
        let path = self.url.strip_prefix(origin).unwrap_or(self.url);
        let segments = path.strip_prefix('/').ok_or(Error::InvalidReference)?;
        if self.url.len() > LINK_MAX
            || segments.split('/').any(|part| {
                matches!(part, "" | "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
        {
            return Err(Error::InvalidReference);
        }
        Ok(path)
    }
}

/// Validate the whole proposal before returning any work. An omitted mapping
/// leaves a live reference unresolved. A revoked link is a tombstone only.
/// Repeated occurrences may share a mapping but must agree on source state.
pub fn verify<'a>(
    context: Context<'_>,
    sources: &[Source<'a>],
    mappings: &[Mapping<'a>],
) -> Result<Report<'a>, Error> {
    let Context {
        tenant_id,
        source_origin,
        target_origin,
    } = context;
    if tenant_id <= 0 {
        return Err(Error::InvalidTenant);
    }
    if !valid_origin(source_origin) || !valid_origin(target_origin) {
        return Err(Error::InvalidOrigin);
    }

    let mut proposals = BTreeMap::new();
    let mut destinations = BTreeMap::new();
    for &mapping in mappings {
        let source = mapping.source.path(tenant_id, source_origin)?;
        let target = mapping.target.path(tenant_id, target_origin)?;
        if proposals.insert(source, mapping).is_some() {
            return Err(Error::DuplicateMapping);
        }
        // Resources may converge. A replacement share must have its own identity.
        if let Some(previous) = destinations.insert(target, mapping.action) {
            if (previous, mapping.action) != (Action::Relink, Action::Relink) {
                return Err(Error::ReusedLink);
            }
        }
    }

    let mut report = Report {
        mapped: Vec::new(),
        unmapped: Vec::new(),
        revocations: Vec::new(),
    };
    let mut seen = BTreeMap::new();
    for &source in sources {
        let path = source.reference.path(tenant_id, source_origin)?;
        let previous = seen.insert(path, source.kind);
        if previous.is_some_and(|kind| kind != source.kind) {
            return Err(Error::ConflictingSource);
        }
        // Even on a new origin, do not recycle an old share path.
        if source.kind != SourceKind::Resource && destinations.contains_key(path) {
            return Err(Error::ReusedLink);
        }
        let Some(&mapping) = proposals.get(path) else {
            match source.kind {
                SourceKind::Revoked { revoked_at } if previous.is_none() => {
                    report.revocations.push(Revocation::Preserve {
                        source: source.reference,
                        revoked_at,
                    });
                }
                SourceKind::Revoked { .. } => {}
                _ => report.unmapped.push(source),
            }
            continue;
        };
        if previous.is_some() {
            continue;
        }
        match (source.kind, mapping.action) {
            (SourceKind::Resource, Action::Relink) => {}
            (SourceKind::Resource, Action::Reissue(_)) => return Err(Error::NotShareLink),
            (SourceKind::Revoked { .. }, _) => return Err(Error::RevokedLink),
            (SourceKind::Share(_), Action::Relink) => return Err(Error::ReissueRequired),
            (SourceKind::Share(Audience::Internal), Action::Reissue(Audience::External)) => {
                return Err(Error::ScopeWidening);
            }
            (SourceKind::Share(_), Action::Reissue(_)) => {
                report
                    .revocations
                    .push(Revocation::RevokeOnReissue(source.reference));
            }
        }
        report.mapped.push(mapping);
    }
    if report.mapped.len() != mappings.len() {
        return Err(Error::UnknownSource);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: Context<'static> = Context {
        tenant_id: 7,
        source_origin: "https://old.example",
        target_origin: "https://notes.example",
    };

    fn reference(url: &str) -> Reference<'_> {
        Reference {
            tenant_id: CONTEXT.tenant_id,
            url,
        }
    }

    fn source(url: &str, kind: SourceKind) -> Source<'_> {
        Source {
            reference: reference(url),
            kind,
        }
    }

    fn mapping<'a>(from: &'a str, to: &'a str, action: Action) -> Mapping<'a> {
        Mapping {
            source: reference(from),
            target: reference(to),
            action,
        }
    }

    #[test]
    fn internal_relinks_follow_inventory_order_independent_of_mapping_order() {
        let page = source("https://old.example/page/1", SourceKind::Resource);
        let file = source("/file/2", SourceKind::Resource);
        let a = mapping("/page/1", "https://notes.example/pages/a", Action::Relink);
        let b = mapping("/file/2", "/drive/b", Action::Relink);
        for proposals in [[a, b], [b, a]] {
            assert_eq!(
                verify(CONTEXT, &[page, file, page], &proposals),
                Ok(Report {
                    mapped: vec![a, b],
                    unmapped: vec![],
                    revocations: vec![]
                })
            );
        }
    }

    #[test]
    fn rejects_scheme_smuggling_and_foreign_origins_on_both_sides() {
        let page = source("/page", SourceKind::Resource);
        for bad in [
            "JaVaScRiPt:alert(1)",
            "java\nscript:alert(1)",
            " data:text/html,x",
            "data:text/plain,x",
            "file:///page",
            "//foreign.example/page",
            r"/\foreign.example",
            "/%2f%2fforeign.example",
            "/%252F",
            "/./page",
            "/a/../page",
            "/a//b",
            "/go?next=https://foreign.example",
            "/page#fragment",
            "/page\0",
            "https://foreign.example/page",
            "https://notes.example.evil/page",
            "https://notes.example@evil/page",
            "https://notes.example:443/page",
            "https://notes.example//evil",
            "http://notes.example/page",
        ] {
            let from = mapping(bad, "/new", Action::Relink);
            let to = mapping("/page", bad, Action::Relink);
            for proposal in [from, to] {
                assert_eq!(
                    verify(CONTEXT, &[page], &[proposal]),
                    Err(Error::InvalidReference),
                    "{bad:?}"
                );
            }
            assert_eq!(
                verify(CONTEXT, &[source(bad, SourceKind::Resource)], &[]),
                Err(Error::InvalidReference)
            );
        }
        let invalid = Context {
            target_origin: "https://notes.example@evil",
            ..CONTEXT
        };
        assert_eq!(verify(invalid, &[], &[]), Err(Error::InvalidOrigin));
    }

    #[test]
    fn internal_share_requires_explicit_reissue_and_never_becomes_public() {
        let share = source("/link/1", SourceKind::Share(Audience::Internal));
        let ordinary = mapping("/link/1", "/link/2", Action::Relink);
        let public = Mapping {
            action: Action::Reissue(Audience::External),
            ..ordinary
        };
        assert_eq!(
            verify(CONTEXT, &[share], &[ordinary]),
            Err(Error::ReissueRequired)
        );
        assert_eq!(
            verify(CONTEXT, &[share], &[public]),
            Err(Error::ScopeWidening)
        );

        let internal = Mapping {
            action: Action::Reissue(Audience::Internal),
            ..ordinary
        };
        assert_eq!(
            verify(CONTEXT, &[share, share], &[internal]),
            Ok(Report {
                mapped: vec![internal],
                unmapped: vec![],
                revocations: vec![Revocation::RevokeOnReissue(share.reference)],
            })
        );
    }

    #[test]
    fn narrowing_is_allowed_but_two_shares_cannot_use_one_replacement() {
        let a = source("/link/a", SourceKind::Share(Audience::External));
        let b = source("/link/b", SourceKind::Share(Audience::Internal));
        let action = Action::Reissue(Audience::Internal);
        let first = mapping("/link/a", "/link/new", action);
        let second = mapping("/link/b", "https://notes.example/link/new", action);
        assert_eq!(
            verify(CONTEXT, &[a], &[first]),
            Ok(Report {
                mapped: vec![first],
                unmapped: vec![],
                revocations: vec![Revocation::RevokeOnReissue(a.reference)],
            })
        );
        assert_eq!(
            verify(CONTEXT, &[a, b], &[first, second]),
            Err(Error::ReusedLink)
        );
    }

    #[test]
    fn preserves_revocation_and_refuses_to_revive_or_recycle_a_link() {
        let old = source("/link/1", SourceKind::Revoked { revoked_at: 123 });
        assert_eq!(
            verify(CONTEXT, &[old], &[]),
            Ok(Report {
                mapped: vec![],
                unmapped: vec![],
                revocations: vec![Revocation::Preserve {
                    source: old.reference,
                    revoked_at: 123
                }],
            })
        );
        let action = Action::Reissue(Audience::Internal);
        let revive = mapping("https://old.example/link/1", "/link/new", action);
        assert_eq!(verify(CONTEXT, &[old], &[revive]), Err(Error::RevokedLink));
        let active = source("/link/2", SourceKind::Share(Audience::External));
        let reuse = mapping("/link/2", "https://notes.example/link/1", action);
        assert_eq!(
            verify(CONTEXT, &[active, old], &[reuse]),
            Err(Error::ReusedLink)
        );
    }

    #[test]
    fn denies_cross_tenant_inventory_and_mapping_endpoints() {
        let page = source("/page", SourceKind::Resource);
        let foreign = Reference {
            tenant_id: 8,
            ..page.reference
        };
        let proposal = mapping("/page", "/new", Action::Relink);
        for bad in [
            Mapping {
                source: foreign,
                ..proposal
            },
            Mapping {
                target: foreign,
                ..proposal
            },
        ] {
            assert_eq!(verify(CONTEXT, &[page], &[bad]), Err(Error::InvalidTenant));
        }
        let other = Source {
            reference: foreign,
            ..page
        };
        assert_eq!(verify(CONTEXT, &[other], &[]), Err(Error::InvalidTenant));
        assert_eq!(
            verify(
                Context {
                    tenant_id: 0,
                    ..CONTEXT
                },
                &[],
                &[]
            ),
            Err(Error::InvalidTenant)
        );
    }

    #[test]
    fn unmapped_report_keeps_exact_occurrences_without_prefix_matching() {
        let page = source("/page/1", SourceKind::Resource);
        let missing = source("https://old.example/page/10", SourceKind::Resource);
        let share = source("/link/3", SourceKind::Share(Audience::Internal));
        let relink = mapping("/page/1", "/pages/a", Action::Relink);
        assert_eq!(
            verify(CONTEXT, &[missing, page, share, missing], &[relink]),
            Ok(Report {
                mapped: vec![relink],
                unmapped: vec![missing, share, missing],
                revocations: vec![],
            })
        );
    }

    #[test]
    fn rejects_ambiguous_or_unaccounted_mappings() {
        let page = source("/page", SourceKind::Resource);
        let a = mapping("/page", "/new", Action::Relink);
        let b = mapping("https://old.example/page", "/other", Action::Relink);
        assert_eq!(
            verify(CONTEXT, &[page], &[a, b]),
            Err(Error::DuplicateMapping)
        );
        assert_eq!(verify(CONTEXT, &[], &[a]), Err(Error::UnknownSource));
        let alias = source(
            "https://old.example/page",
            SourceKind::Share(Audience::Internal),
        );
        assert_eq!(
            verify(CONTEXT, &[page, alias], &[a]),
            Err(Error::ConflictingSource)
        );
    }
}
