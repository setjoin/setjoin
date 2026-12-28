//! Stage B for named links (#1001), member collections (#1002) and media (#1004).
//! Resolve the route, owner, revision and ACLs independently of request fields in
//! one current server snapshot. Advance the revision on any visibility change,
//! including expiry. Serialize disclosure or commit with revocation in the host.
//! Guards are single-use. No delivery, persistence or original-byte authority.
#![forbid(unsafe_code)]

use crate::{
    photo_scan_index as media, recent_shared_favorites as files, share_link_audience as link,
};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, NodeId, SpaceId};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// One member's projection of a single owner's space. Session generation,
/// snapshot revision and link generation are independent.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub space: SpaceId,
    pub owner: ActorId,
    pub actor: ActorId,
    pub generation: Generation,
    pub revision: u64,
}

pub struct Guard {
    binding: Binding,
    now: i64,
}

/// Live owner authority for exactly this link. Absence includes revocation,
/// loss of sharing rights and incomplete reads. Only grant ceilings can be
/// open-ended. All deadlines are exclusive Unix seconds.
pub struct ResendAcl<'a> {
    pub binding: Binding,
    pub current: link::LinkRef,
    pub grants: &'a [link::Grant],
    pub terms: link::Terms,
}

/// A fresh effective metadata decision for one current version. Omit a row
/// on revocation. A missing row never inherits access from the index.
#[derive(Clone, Copy)]
pub struct ReadGrant {
    pub binding: Binding,
    pub source: media::Source,
    pub expires_at: Option<i64>,
    pub access: files::Access,
}

impl Binding {
    fn contains(self, source: media::Source) -> bool {
        source.tenant_id == self.tenant_id && source.space == self.space
    }
}

pub struct Cursor<'q> {
    binding: Binding,
    inner: files::Cursor<'q>,
}

/// Identifiers only. Resolve metadata and previews again before use.
pub struct Page<'q> {
    pub total: usize,
    pub nodes: Vec<NodeId>,
    pub next: Option<Cursor<'q>>,
}

impl fmt::Debug for Page<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Page([redacted])")
    }
}

impl Guard {
    /// Bind a trusted route and server clock to a direct member.
    pub fn for_user(user: &UserPrincipal, binding: Binding, now: i64) -> Result<Self, Denied> {
        if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
            return Err(Denied);
        }
        Self::bind(
            user.domain_id(),
            user.user(),
            user.generation(),
            binding,
            now,
        )
    }

    fn bind(
        domain: Option<i64>,
        actor: ActorId,
        generation: Generation,
        binding: Binding,
        now: i64,
    ) -> Result<Self, Denied> {
        if binding.tenant_id <= 0
            || domain != Some(binding.tenant_id)
            || binding.actor != actor
            || generation.0 == 0
            || binding.generation != generation
            || binding.revision == 0
            || now < 0
        {
            return Err(Denied);
        }
        Ok(Self { binding, now })
    }

    /// Resolve the ACL anew on each attempt. Stage A checks the stored owner,
    /// revocation, previous offer and each recipient's exact link path before
    /// rotating the generation. Direct and inherited access cannot substitute.
    pub fn resend<'a>(
        self,
        state: &mut link::ShareLink,
        expected: link::LinkRef,
        offer: link::Offer<'_>,
        live: impl FnOnce(link::LinkRef) -> Option<ResendAcl<'a>>,
    ) -> Result<link::LinkRef, Denied> {
        let b = self.binding;
        if b.actor != b.owner
            || expected.target.tenant_id != b.tenant_id
            || expected.target.space_id != b.space.get()
            || expected.target.node_id <= 0
            || expected.link_id <= 0
            || expected.generation == 0
        {
            return Err(Denied);
        }
        let acl = live(expected).ok_or(Denied)?;
        let end = offer.terms.expires_at.ok_or(Denied)?;
        if acl.binding != b
            || acl.current != expected
            || end <= self.now
            || acl.terms.expires_at.is_some_and(|limit| end > limit)
            || (offer.terms.download && !acl.terms.download)
        {
            return Err(Denied);
        }
        let owner = link::Principal {
            tenant_id: b.tenant_id,
            identity: link::Identity::Member(b.owner.get()),
        };
        let snapshot = link::Live {
            link: acl.current,
            owner,
            now: self.now,
            grants: acl.grants,
        };
        state
            .resend(snapshot, owner, expected, offer)
            .map_err(|_| Denied)
    }

    /// Validate even suppressed grants before exposing any counts. There
    /// must be at most one current version and decision per node.
    fn readable(
        &self,
        grants: &[ReadGrant],
        limit: usize,
    ) -> Result<BTreeMap<NodeId, ReadGrant>, Denied> {
        if grants.len() > limit {
            return Err(Denied);
        }
        let mut rows = BTreeMap::new();
        for &grant in grants {
            let source = grant.source;
            if grant.binding != self.binding
                || !self.binding.contains(source)
                || grant.expires_at.is_some_and(|end| end <= 0)
                || rows.insert(source.node, grant).is_some()
            {
                return Err(Denied);
            }
        }
        rows.retain(|_, grant| {
            grant.access != files::Access::Denied
                && grant.expires_at.is_none_or(|end| self.now < end)
        });
        Ok(rows)
    }

    fn media_grants(
        self,
        items: &[media::Media<'_>],
        grants: &[ReadGrant],
    ) -> Result<BTreeMap<media::Source, media::Grant>, Denied> {
        if items.len() > media::MAX_ITEMS {
            return Err(Denied);
        }
        let readable = self.readable(grants, media::MAX_ITEMS)?;
        let mut allowed = BTreeMap::new();
        for item in items {
            let source = item.source;
            if !self.binding.contains(source) {
                return Err(Denied);
            }
            if !matches!(
                item.kind,
                media::Kind::Photo | media::Kind::Scan | media::Kind::MultiPagePdf { .. }
            ) || readable
                .get(&source.node)
                .is_none_or(|g| g.source != source)
            {
                continue;
            }
            allowed.insert(
                source,
                media::Grant {
                    actor: self.binding.actor,
                    generation: self.binding.generation,
                    source,
                    preview: false,
                    process_original: false,
                },
            );
        }
        Ok(allowed)
    }

    /// List or search within Recent, SharedWithMe, SharedByMe or Favorites
    /// (starred). Require a space even for empty pages. Filter before sorting,
    /// deduplication, totals and pagination. References never supply rights.
    pub fn page<'q>(
        self,
        items: &[files::File<'_>],
        references: &[files::Reference],
        grants: &[ReadGrant],
        query: files::Query<'q>,
        cursor: Option<Cursor<'_>>,
    ) -> Result<Page<'q>, Denied> {
        let b = self.binding;
        if items.len() > files::MAX_FILES
            || references.len() > files::MAX_REFERENCES
            || query.space != Some(b.space)
            || matches!(query.view, files::View::Search { within: None, .. })
            || references
                .iter()
                .any(|reference| reference.key.space != b.space)
            || cursor.as_ref().is_some_and(|c| c.binding != b)
        {
            return Err(Denied);
        }
        let scope = files::Scope {
            tenant_id: b.tenant_id,
            actor: b.actor,
            revision: b.revision,
        };
        let readable = self.readable(grants, files::MAX_FILES)?;
        let mut projected = items.to_vec();
        for file in &mut projected {
            if file.key.space != b.space {
                return Err(Denied);
            }
            if readable
                .get(&file.key.node)
                .is_none_or(|g| g.source.version != file.version)
            {
                file.access = files::Access::Denied;
            }
        }
        let page = files::plan_page(
            scope,
            &projected,
            references,
            query,
            cursor.map(|c| c.inner),
        )
        .map_err(|_| Denied)?;
        Ok(Page {
            total: page.total,
            nodes: page.hits.iter().map(|hit| hit.key().node).collect(),
            next: page.next.map(|inner| Cursor { binding: b, inner }),
        })
    }
}

/// A nonempty UTC calendar day, newest first. Day zero starts at the Unix epoch.
#[derive(Eq, PartialEq)]
pub struct Day {
    pub days_since_epoch: i64,
    pub originals: Vec<media::Source>,
}

impl fmt::Debug for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Day([redacted])")
    }
}

/// Group photos, scans and multi-page scan PDFs. Stage A applies the half-open
/// range, album membership, literal name filter and capture/import fallback.
/// No OCR or preview grant.
pub fn timeline(
    user: &UserPrincipal,
    binding: Binding,
    now: i64,
    items: &[media::Media<'_>],
    grants: &[ReadGrant],
    query: media::Query<'_>,
) -> Result<Vec<Day>, Denied> {
    let guard = Guard::for_user(user, binding, now)?;
    let scope = media::Scope::new(user, binding.tenant_id, binding.space).map_err(|_| Denied)?;
    let allowed = guard.media_grants(items, grants)?;
    let hits = scope
        .timeline(items, query, media::Capabilities::default(), |source| {
            allowed.get(&source).copied()
        })
        .map_err(|_| Denied)?;
    Ok(group_days(&hits))
}

fn group_days(hits: &[media::Hit]) -> Vec<Day> {
    let day = |hit: &media::Hit| hit.timestamp.div_euclid(86_400);
    hits.chunk_by(|a, b| day(a) == day(b))
        .map(|group| Day {
            days_since_epoch: day(&group[0]),
            originals: group.iter().map(|hit| hit.original).collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
