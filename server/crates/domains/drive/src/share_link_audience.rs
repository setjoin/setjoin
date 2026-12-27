//! F10 Stage A (#1001). Serialize one existing named link through one instance.
//! Supply fresh authenticated principals, complete server-resolved grants and
//! nondecreasing Unix seconds on every call. No signing, delivery or I/O.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RECIPIENTS: usize = 256;
pub const MAX_GRANTS: usize = 1024;

/// Uniform refusal, including missing identity and malformed snapshots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind {
    File,
    Folder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Target {
    pub tenant_id: i64,
    pub space_id: i64,
    pub node_id: i64,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct LinkRef {
    pub target: Target,
    pub link_id: i64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Identity {
    Member(i64),
    External(i64),
}

/// External IDs identify verified guests in the resource tenant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Principal {
    pub tenant_id: i64,
    pub identity: Identity,
}

impl Principal {
    fn validate(self, target: Target) -> Result<(), Denied> {
        let (Identity::Member(id) | Identity::External(id)) = self.identity;
        if self.tenant_id != target.tenant_id || id <= 0 {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Source {
    Direct(Target),
    /// Resolved by the host for this exact descendant.
    Inherited(Target),
    Link(LinkRef),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Terms {
    /// Exclusive. Only underlying grants may be open-ended.
    pub expires_at: Option<i64>,
    pub download: bool,
}

impl Terms {
    fn intersect(self, other: Self) -> Self {
        let expires_at = match (self.expires_at, other.expires_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            expires_at,
            download: self.download && other.download,
        }
    }
}

/// One effective ceiling per principal and source. Link ceilings include
/// the owner's current sharing limits and recipient eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    pub principal: Principal,
    pub source: Source,
    pub terms: Terms,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub link: LinkRef,
    pub owner: Principal,
    pub now: i64,
    pub grants: &'a [Grant],
}

#[derive(Clone, Copy)]
pub struct Offer<'a> {
    pub recipients: &'a [Principal],
    pub terms: Terms,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    View,
    Download,
}

pub type Audience = BTreeMap<(Principal, Source), Terms>;

pub struct ShareLink {
    current: LinkRef,
    owner: Principal,
    issued_at: i64,
    recipients: BTreeSet<Principal>,
    terms: Terms,
    revoked: bool,
}

impl ShareLink {
    /// Load trusted state, including its last generation and revocation bit.
    /// This does not establish any recipient's right to use the link.
    pub fn from_existing(
        current: LinkRef,
        owner: Principal,
        issued_at: i64,
        offer: Offer<'_>,
        revoked: bool,
    ) -> Result<Self, Denied> {
        let target = current.target;
        owner.validate(target)?;
        if target.tenant_id <= 0
            || target.space_id <= 0
            || target.node_id <= 0
            || current.link_id <= 0
            || current.generation == 0
            || !matches!(owner.identity, Identity::Member(_))
            || issued_at < 0
            || offer.terms.expires_at.ok_or(Denied)? <= issued_at
            || !(1..=MAX_RECIPIENTS).contains(&offer.recipients.len())
        {
            return Err(Denied);
        }
        let mut recipients = BTreeSet::new();
        for &principal in offer.recipients {
            principal.validate(target)?;
            if !recipients.insert(principal) {
                return Err(Denied);
            }
        }
        Ok(Self {
            current,
            owner,
            issued_at,
            recipients,
            terms: offer.terms,
            revoked,
        })
    }

    fn effective(&self, live: Live<'_>) -> Result<Audience, Denied> {
        if live.link != self.current
            || live.owner != self.owner
            || live.now < self.issued_at
            || live.grants.len() > MAX_GRANTS
        {
            return Err(Denied);
        }
        let mut rows = Audience::new();
        for grant in live.grants {
            grant.principal.validate(self.current.target)?;
            let valid_source = match grant.source {
                Source::Direct(target) | Source::Inherited(target) => target == self.current.target,
                Source::Link(link) => link == self.current,
            };
            if !valid_source
                || grant.terms.expires_at.is_some_and(|end| end <= 0)
                || rows
                    .insert((grant.principal, grant.source), grant.terms)
                    .is_some()
            {
                return Err(Denied);
            }
        }
        // Validate even expired and suppressed rows before filtering. Keep
        // deadlines and download permissions paired with their own source.
        rows.retain(|(principal, source), terms| {
            if matches!(source, Source::Link(_)) {
                if self.revoked || !self.recipients.contains(principal) {
                    return false;
                }
                *terms = terms.intersect(self.terms);
            }
            terms.expires_at.is_none_or(|end| live.now < end)
        });
        Ok(rows)
    }

    /// Only the current owner can inspect another principal's access.
    pub fn audience(&self, live: Live<'_>, actor: Principal) -> Result<Audience, Denied> {
        if actor != self.owner {
            return Err(Denied);
        }
        self.effective(live)
    }

    /// Check the exact path used for this attempt, including every download.
    /// Pass None for an unverified visitor, even with a valid link reference.
    pub fn check(
        &self,
        live: Live<'_>,
        actor: Option<Principal>,
        source: Source,
        action: Action,
    ) -> Result<Terms, Denied> {
        let actor = actor.ok_or(Denied)?;
        let rows = self.effective(live)?;
        let terms = rows.get(&(actor, source)).ok_or(Denied)?;
        if action == Action::Download && !terms.download {
            return Err(Denied);
        }
        Ok(*terms)
    }

    /// Replace only after the entire proposal fits the previous generation
    /// and every current ceiling. Reproject live grants for the new generation.
    pub fn resend(
        &mut self,
        live: Live<'_>,
        actor: Principal,
        expected: LinkRef,
        offer: Offer<'_>,
    ) -> Result<LinkRef, Denied> {
        if expected != self.current || self.revoked {
            return Err(Denied);
        }
        let rows = self.audience(live, actor)?;
        let next = LinkRef {
            generation: expected.generation.checked_add(1).ok_or(Denied)?,
            ..expected
        };
        let replacement = Self::from_existing(next, actor, live.now, offer, false)?;
        for &recipient in &replacement.recipients {
            let ceiling = rows
                .get(&(recipient, Source::Link(expected)))
                .ok_or(Denied)?;
            if ceiling.intersect(offer.terms) != offer.terms {
                return Err(Denied);
            }
        }
        *self = replacement;
        Ok(next)
    }

    /// Terminal for this link, including at generation exhaustion. Independent
    /// ACL access and previously downloaded plaintext remain unaffected.
    pub fn revoke(
        &mut self,
        live: Live<'_>,
        actor: Principal,
        expected: LinkRef,
    ) -> Result<(), Denied> {
        if expected != self.current {
            return Err(Denied);
        }
        self.audience(live, actor)?;
        self.revoked = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
