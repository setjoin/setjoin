//! Owner-side admission for recipient-bound external links. Serialize all
//! operations for a tenant through one guard. The caller supplies fresh grant
//! and revocation evidence independently of policy, authenticates recipients,
//! and owns durable enforcement across workers and restarts. Never pass a
//! bearer URL or token here. A decision authorizes only the checked operation.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, Generation},
};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::HashMap;

pub const MAX_TTL_SECS: i64 = 365 * 86_400;
pub const MAX_DOMAINS_PER_LIST: usize = 100;
/// Includes terminal IDs. Never evict a fence to make room for a new link.
pub const MAX_TENANT_SHARES: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    View,
    Download,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Issue { ttl_secs: i64 },
    Use,
}

/// Trusted binding to a unique, never-recycled share ID. Resolve the owner's
/// current sharing grant for this exact target. Supply both negative signals
/// even when the policy service or server clock is unavailable.
#[derive(Clone, Copy)]
pub struct LiveShare {
    pub tenant_id: i64,
    pub share_id: i64,
    pub owner: AuthorityKey,
    pub tenant_disabled: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub operation: Operation,
    /// Final bare address. On use this must be the verified recipient.
    pub recipient: &'a str,
    /// Maximum permission at issue, requested operation on use.
    pub access: Access,
}

/// Complete current policy. An empty allowlist grants nothing. Allow entries
/// match exactly. Deny entries also cover descendants at DNS label boundaries.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub allow: &'a [&'a str],
    pub deny: &'a [&'a str],
    pub max_ttl_secs: i64,
    pub allow_download: bool,
}

/// Internal reasons only. Return a uniform refusal to external callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Disabled,
    Revoked,
    Expired,
    InvalidTime,
    InvalidTtl,
    InvalidRecipient,
    InvalidPolicy,
    DomainDenied,
    DomainNotAllowed,
    DownloadDenied,
    AlreadyIssued,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub expires_at_secs: i64,
    pub access: Access,
}

struct Actor {
    authority: AuthorityKey,
    tenant_id: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            authority: AuthorityKey {
                actor: user.user(),
                scope: ResourceScope::User(user.user()),
                generation: user.generation(),
            },
            tenant_id: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(&self, tenant_id: i64) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.tenant_id != Some(tenant_id)
            || self.authority.generation == Generation(0)
            || i64::try_from(self.authority.generation.0).is_err()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Link {
    generation: Generation,
    recipient: CtOutput<Sha256>,
    access: Access,
    ttl_secs: i64,
    expires_at: i64,
    last_seen: i64,
}

enum State {
    Active(Link),
    Revoked,
    Expired,
}

struct Record {
    owner: ActorId,
    state: State,
}

pub struct GuestExternalSharingGuard {
    tenant_id: i64,
    disabled: bool,
    shares: HashMap<i64, Record>,
    public_suffix: fn(&str) -> Option<&str>,
}

impl GuestExternalSharingGuard {
    /// Supply a trusted Public Suffix List resolver including private suffixes
    /// (e.g. psl::suffix_str). Return None on lookup failure. Use lowercase
    /// ASCII DNS names, including A-labels for internationalized names.
    pub fn new(tenant_id: i64, public_suffix: fn(&str) -> Option<&str>) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            disabled: false,
            shares: HashMap::new(),
            public_suffix,
        })
    }

    /// Explicit administrative shutdown. Observing an already disabled tenant
    /// in live evidence does not require a second administrative grant.
    pub fn disable_tenant(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
    ) -> Result<(), Denial> {
        let actor = Actor::from(user);
        actor.require_direct_user(self.tenant_id)?;
        if user.user() != admin.actor()
            || user.generation() != admin.generation()
            || (admin.sod_enforced() && !admin.active_sod_classes().contains("security"))
            || admin
                .require_global_permission(&["sharing.manage"])
                .is_err()
        {
            return Err(Denial::Forbidden);
        }
        self.disabled = true;
        Ok(())
    }

    /// Use server time in whole Unix seconds. Return None from lookup for
    /// missing, stale or incomplete policy. No policy is read for a bad binding,
    /// terminal link, invalid clock or overflowing requested lifetime.
    pub fn evaluate<'a>(
        &mut self,
        user: &UserPrincipal,
        live: LiveShare,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(i64) -> Option<Policy<'a>>,
    ) -> Result<Decision, Denial> {
        self.evaluate_for(user.into(), live, request, now, lookup)
    }

    fn evaluate_for<'a>(
        &mut self,
        actor: Actor,
        live: LiveShare,
        request: Request<'_>,
        now: i64,
        lookup: impl FnOnce(i64) -> Option<Policy<'a>>,
    ) -> Result<Decision, Denial> {
        actor.require_direct_user(self.tenant_id)?;
        if live.tenant_id != self.tenant_id
            || live.share_id <= 0
            || actor.authority.check_current(live.owner).is_err()
        {
            return Err(Denial::Forbidden);
        }
        let existing = self.shares.get_mut(&live.share_id);
        if existing
            .as_ref()
            .is_some_and(|r| r.owner != live.owner.actor)
        {
            return Err(Denial::Forbidden);
        }
        if live.tenant_disabled {
            self.disabled = true;
        }
        if let Some(record) = existing.as_deref() {
            match record.state {
                State::Revoked => return Err(Denial::Revoked),
                State::Expired => return Err(Denial::Expired),
                State::Active(_) => {}
            }
        }
        if live.revoked {
            if let Some(record) = existing {
                record.state = State::Revoked;
            } else if self.insert(live, State::Revoked).is_err() {
                // A revoke can race issuance. If its tombstone cannot be
                // saved, close this tenant rather than lose the evidence.
                self.disabled = true;
            }
            return Err(Denial::Revoked);
        }
        if self.disabled {
            return Err(Denial::Disabled);
        }
        if now < 0 {
            return Err(Denial::InvalidTime);
        }

        let (ttl_secs, expires_at, current) = match (existing, request.operation) {
            (None, Operation::Use) => return Err(Denial::Forbidden),
            (None, Operation::Issue { ttl_secs }) => {
                if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let end = now.checked_add(ttl_secs).ok_or(Denial::InvalidTime)?;
                (ttl_secs, end, None)
            }
            (Some(record), operation) => {
                let State::Active(link) = &mut record.state else {
                    return Err(Denial::Forbidden);
                };
                if link.generation != live.owner.generation {
                    return Err(Denial::Forbidden);
                }
                if now >= link.expires_at {
                    record.state = State::Expired;
                    return Err(Denial::Expired);
                }
                if now < link.last_seen {
                    return Err(Denial::InvalidTime);
                }
                if matches!(operation, Operation::Issue { .. }) {
                    return Err(Denial::AlreadyIssued);
                }
                if link.access == Access::View && request.access == Access::Download {
                    return Err(Denial::DownloadDenied);
                }
                (link.ttl_secs, link.expires_at, Some(link))
            }
        };

        let (recipient, domain) = recipient(request.recipient)?;
        if current
            .as_ref()
            .is_some_and(|link| link.recipient != recipient)
        {
            return Err(Denial::Forbidden);
        }
        let policy = lookup(self.tenant_id)
            .filter(|p| p.tenant_id == self.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        policy.check(&domain, ttl_secs, request.access, self.public_suffix)?;
        match current {
            Some(link) => link.last_seen = now,
            None => self.insert(
                live,
                State::Active(Link {
                    generation: live.owner.generation,
                    recipient,
                    access: request.access,
                    ttl_secs,
                    expires_at,
                    last_seen: now,
                }),
            )?,
        }
        Ok(Decision {
            expires_at_secs: expires_at,
            access: request.access,
        })
    }

    fn insert(&mut self, live: LiveShare, state: State) -> Result<(), Denial> {
        if self.shares.len() >= MAX_TENANT_SHARES {
            return Err(Denial::Capacity);
        }
        self.shares.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.shares.insert(
            live.share_id,
            Record {
                owner: live.owner.actor,
                state,
            },
        );
        Ok(())
    }
}

fn domain(raw: &str) -> Option<String> {
    // Validate before URL parsing can decode escapes or map invisible input.
    if raw.len() > 253
        || !raw.contains('.')
        || !raw.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    match url::Host::parse(raw).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(raw) => Some(host),
        _ => None,
    }
}

fn recipient(raw: &str) -> Result<(CtOutput<Sha256>, String), Denial> {
    if raw.len() > 254 {
        return Err(Denial::InvalidRecipient);
    }
    let (local, host) = raw.split_once('@').ok_or(Denial::InvalidRecipient)?;
    if local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_{|}~`".contains(&b))
        })
    {
        return Err(Denial::InvalidRecipient);
    }
    let host = domain(host).ok_or(Denial::InvalidRecipient)?;
    let mut hash = Sha256::new();
    for byte in local.bytes() {
        hash.update([byte.to_ascii_lowercase()]);
    }
    hash.update(b"@");
    hash.update(host.as_bytes());
    Ok((CtOutput::new(hash.finalize()), host))
}

impl Policy<'_> {
    fn check(
        &self,
        recipient: &str,
        ttl_secs: i64,
        access: Access,
        public_suffix: fn(&str) -> Option<&str>,
    ) -> Result<(), Denial> {
        if !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || self.allow.len() > MAX_DOMAINS_PER_LIST
            || self.deny.len() > MAX_DOMAINS_PER_LIST
        {
            return Err(Denial::InvalidPolicy);
        }
        let rule = |raw: &str| {
            let host = domain(raw).ok_or(Denial::InvalidPolicy)?;
            let suffix = public_suffix(&host).ok_or(Denial::InvalidPolicy)?;
            if suffix.is_empty() || !host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.')) {
                return Err(Denial::InvalidPolicy);
            }
            Ok(host)
        };
        for raw in self.deny {
            let denied = rule(raw)?;
            if recipient == denied
                || recipient
                    .strip_suffix(&denied)
                    .is_some_and(|s| s.ends_with('.'))
            {
                return Err(Denial::DomainDenied);
            }
        }
        let mut allowed = false;
        for raw in self.allow {
            allowed |= recipient == rule(raw)?;
        }
        if !allowed {
            return Err(Denial::DomainNotAllowed);
        }
        if ttl_secs > self.max_ttl_secs {
            return Err(Denial::InvalidTtl);
        }
        if access == Access::Download && !self.allow_download {
            return Err(Denial::DownloadDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = GuestExternalSharingGuard;

    fn suffix(host: &str) -> Option<&str> {
        ["co.uk", "github.io", "example"]
            .into_iter()
            .find(|s| host.ends_with(s))
    }

    fn guard() -> Guard {
        Guard::new(7, suffix).unwrap()
    }

    fn actor() -> Actor {
        let id = ActorId::new(3).unwrap();
        Actor {
            authority: AuthorityKey {
                actor: id,
                scope: ResourceScope::User(id),
                generation: Generation(5),
            },
            tenant_id: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> LiveShare {
        LiveShare {
            tenant_id: 7,
            share_id: 1,
            owner: actor().authority,
            tenant_disabled: false,
            revoked: false,
        }
    }

    fn issue() -> Request<'static> {
        Request {
            operation: Operation::Issue { ttl_secs: 20 },
            recipient: "Guest.Name+Tag@Partner.Example",
            access: Access::View,
        }
    }

    fn view() -> Request<'static> {
        Request {
            operation: Operation::Use,
            recipient: "guest.name+tag@partner.example",
            ..issue()
        }
    }

    fn policy() -> Policy<'static> {
        Policy {
            tenant_id: 7,
            allow: &["PARTNER.example"],
            deny: &[],
            max_ttl_secs: 20,
            allow_download: true,
        }
    }

    fn load(tenant: i64) -> Option<Policy<'static>> {
        assert_eq!(tenant, 7);
        Some(policy())
    }

    fn no_lookup(_: i64) -> Option<Policy<'static>> {
        panic!("policy lookup must not run")
    }

    #[test]
    fn require_direct_user_before_evidence_or_policy() {
        assert!(Guard::new(0, suffix).is_err());
        let mut g = guard();
        let kill = LiveShare {
            tenant_disabled: true,
            revoked: true,
            ..live()
        };
        for bad in [
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(8),
                ..actor()
            },
            Actor {
                authority: AuthorityKey {
                    generation: Generation(0),
                    ..actor().authority
                },
                ..actor()
            },
            Actor {
                authority: AuthorityKey {
                    generation: Generation(u64::MAX),
                    ..actor().authority
                },
                ..actor()
            },
        ] {
            let target = LiveShare {
                owner: bad.authority,
                ..kill
            };
            assert_eq!(
                g.evaluate_for(bad, target, issue(), 1, no_lookup),
                Err(Forbidden)
            );
        }
        let other = ActorId::new(4).unwrap();
        for bad in [
            LiveShare {
                tenant_id: 8,
                ..kill
            },
            LiveShare {
                share_id: 0,
                ..kill
            },
            LiveShare {
                owner: AuthorityKey {
                    generation: Generation(6),
                    ..kill.owner
                },
                ..kill
            },
            LiveShare {
                owner: AuthorityKey {
                    actor: other,
                    ..kill.owner
                },
                ..kill
            },
            LiveShare {
                owner: AuthorityKey {
                    scope: ResourceScope::User(other),
                    ..kill.owner
                },
                ..kill
            },
        ] {
            assert_eq!(
                g.evaluate_for(actor(), bad, issue(), 1, no_lookup),
                Err(Forbidden)
            );
        }
        assert!(!g.disabled && g.shares.is_empty());
        assert_eq!(
            g.evaluate_for(actor(), live(), issue(), 1, |_| None),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.evaluate_for(actor(), live(), issue(), 1, |_| Some(Policy {
                tenant_id: 8,
                ..policy()
            })),
            Err(InvalidPolicy)
        );
        assert!(g.shares.is_empty());
    }

    #[test]
    fn deny_wins_on_exact_and_descendant_matches_only() {
        let policy = Policy {
            allow: &[
                "partner.example",
                "sub.partner.example",
                "notpartner.example",
            ],
            deny: &["PARTNER.EXAMPLE"],
            ..policy()
        };
        for name in ["partner.example", "sub.partner.example"] {
            assert_eq!(
                policy.check(name, 1, Access::View, suffix),
                Err(DomainDenied)
            );
        }
        assert_eq!(
            policy.check("notpartner.example", 1, Access::View, suffix),
            Ok(())
        );
        for name in ["x.notpartner.example", "partner.example.evil.example"] {
            assert_eq!(
                policy.check(name, 1, Access::View, suffix),
                Err(DomainNotAllowed)
            );
        }
        let empty = Policy {
            allow: &[],
            deny: &[],
            ..policy
        };
        assert_eq!(
            empty.check("partner.example", 1, Access::View, suffix),
            Err(DomainNotAllowed)
        );
    }

    #[test]
    fn malformed_or_overbroad_rules_fail_the_whole_snapshot() {
        let long = format!("{}.example", "a".repeat(64));
        for bad in [
            "*",
            "*.example",
            "example",
            "co.uk",
            "GitHub.io",
            "a.unknown",
            "a..example",
            "a.example.",
            ".example",
            "-a.example",
            "a-.example",
            "a%2eexample",
            "127.0.0.1",
            "127.1",
            "[::1]",
            "a.example:443",
            "https://a.example",
            "a@b.example",
            "a.example/path",
            "a.example\n",
            &long,
        ] {
            let allow = ["partner.example", bad];
            let deny = [bad];
            for p in [
                Policy {
                    allow: &allow,
                    ..policy()
                },
                Policy {
                    deny: &deny,
                    ..policy()
                },
            ] {
                assert_eq!(
                    p.check("partner.example", 1, Access::View, suffix),
                    Err(InvalidPolicy)
                );
            }
        }
        let large = ["partner.example"; MAX_DOMAINS_PER_LIST + 1];
        for p in [
            Policy {
                allow: &large,
                ..policy()
            },
            Policy {
                deny: &large,
                ..policy()
            },
        ] {
            assert_eq!(
                p.check("partner.example", 1, Access::View, suffix),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            policy().check("partner.example", 1, Access::View, |_| Some("ample")),
            Err(InvalidPolicy)
        );
        let p = Policy {
            allow: &["customer.co.uk"],
            ..policy()
        };
        assert_eq!(p.check("customer.co.uk", 1, Access::View, suffix), Ok(()));
    }

    #[test]
    fn strict_bare_addresses_and_opaque_results() {
        for raw in [
            "",
            "x",
            "x@",
            "@x.example",
            "x@y@x.example",
            ".x@y.example",
            "x..y@x.example",
            "x.@x.example",
            "g <x@x.example>",
            "x@127.1",
            "x@localhost",
            "x@%70artner.example",
            "x@x.example.",
            "x@*.example",
        ] {
            assert!(recipient(raw).is_err());
        }
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{202e}',
            '\u{200b}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(recipient(&format!("x{c}@partner.example")).is_err());
            assert!(recipient(&format!("x@part{c}ner.example")).is_err());
        }
        assert!(recipient(&format!("{}@partner.example", "x".repeat(65))).is_err());
        assert!(recipient(&"x".repeat(255)).is_err());
        let result = guard().evaluate_for(actor(), live(), issue(), 0, load);
        assert_eq!(
            format!("{result:?}"),
            "Ok(Decision { expires_at_secs: 20, access: View })"
        );
        let invalid = Request {
            recipient: "https://partner.example/private",
            ..issue()
        };
        let result = guard().evaluate_for(actor(), live(), invalid, 0, no_lookup);
        assert_eq!(format!("{result:?}"), "Err(InvalidRecipient)");
    }

    #[test]
    fn invalid_time_and_ttl_never_issue_or_clamp() {
        let mut g = guard();
        for now in [-1, i64::MAX - 19, i64::MAX] {
            assert_eq!(
                g.evaluate_for(actor(), live(), issue(), now, no_lookup),
                Err(InvalidTime)
            );
        }
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let req = Request {
                operation: Operation::Issue { ttl_secs },
                ..issue()
            };
            assert_eq!(
                g.evaluate_for(actor(), live(), req, 0, no_lookup),
                Err(InvalidTtl)
            );
            let p = Policy {
                max_ttl_secs: ttl_secs,
                ..policy()
            };
            assert_eq!(
                g.evaluate_for(actor(), live(), issue(), 0, |_| Some(p)),
                Err(InvalidPolicy)
            );
        }
        let shorter = Policy {
            max_ttl_secs: 19,
            ..policy()
        };
        assert_eq!(
            g.evaluate_for(actor(), live(), issue(), 0, |_| Some(shorter)),
            Err(InvalidTtl)
        );
        assert!(g.shares.is_empty());
        let max = g
            .evaluate_for(actor(), live(), issue(), i64::MAX - 20, load)
            .unwrap();
        assert_eq!(max.expires_at_secs, i64::MAX);
    }

    #[test]
    fn access_requires_original_recipient_generation_and_both_download_grants() {
        let mut g = guard();
        let download = Request {
            access: Access::Download,
            ..view()
        };
        let create = Request {
            access: Access::Download,
            ..issue()
        };
        let restricted = Policy {
            allow_download: false,
            ..policy()
        };
        assert_eq!(
            g.evaluate_for(actor(), live(), create, 0, |_| Some(restricted)),
            Err(DownloadDenied)
        );
        assert!(g.evaluate_for(actor(), live(), issue(), 0, load).is_ok());
        assert_eq!(
            g.evaluate_for(actor(), live(), download, 1, no_lookup),
            Err(DownloadDenied)
        );
        let other = Request {
            recipient: "other@partner.example",
            ..view()
        };
        assert_eq!(
            g.evaluate_for(actor(), live(), other, 1, no_lookup),
            Err(Forbidden)
        );
        let updated = AuthorityKey {
            generation: Generation(6),
            ..live().owner
        };
        assert_eq!(
            g.evaluate_for(
                Actor {
                    authority: updated,
                    ..actor()
                },
                LiveShare {
                    owner: updated,
                    ..live()
                },
                view(),
                1,
                no_lookup
            ),
            Err(Forbidden)
        );
        let second = LiveShare {
            share_id: 2,
            ..live()
        };
        assert!(g.evaluate_for(actor(), second, create, 0, load).is_ok());
        assert_eq!(
            g.evaluate_for(actor(), second, download, 1, load)
                .unwrap()
                .access,
            Access::Download
        );
        assert_eq!(
            g.evaluate_for(actor(), second, download, 2, |_| Some(restricted)),
            Err(DownloadDenied)
        );
        assert!(g
            .evaluate_for(actor(), second, view(), 2, |_| Some(restricted))
            .is_ok());
        let shorter = Policy {
            max_ttl_secs: 19,
            ..policy()
        };
        assert_eq!(
            g.evaluate_for(actor(), second, view(), 19, |_| Some(shorter)),
            Err(InvalidTtl)
        );
    }

    #[test]
    fn replay_cannot_extend_expiry_or_reopen_a_terminal_link() {
        let mut g = guard();
        assert_eq!(
            g.evaluate_for(actor(), live(), view(), 1, no_lookup),
            Err(Forbidden)
        );
        assert!(g.evaluate_for(actor(), live(), issue(), 1, load).is_ok());
        assert_eq!(
            g.evaluate_for(actor(), live(), issue(), 2, no_lookup),
            Err(AlreadyIssued)
        );
        assert_eq!(
            g.evaluate_for(actor(), live(), view(), 20, load)
                .unwrap()
                .expires_at_secs,
            21
        );
        assert_eq!(
            g.evaluate_for(actor(), live(), view(), 19, no_lookup),
            Err(InvalidTime)
        );
        assert_eq!(
            g.evaluate_for(actor(), live(), view(), 21, no_lookup),
            Err(Expired)
        );
        let revoked = LiveShare {
            revoked: true,
            ..live()
        };
        for target in [revoked, live()] {
            assert_eq!(
                g.evaluate_for(actor(), target, issue(), -1, no_lookup),
                Err(Expired)
            );
        }
    }

    #[test]
    fn live_policy_and_tenant_shutdown_reach_existing_links() {
        let mut g = guard();
        let other = LiveShare {
            share_id: 2,
            ..live()
        };
        for target in [live(), other] {
            assert!(g.evaluate_for(actor(), target, issue(), 0, load).is_ok());
        }
        let blocked = Policy {
            deny: &["partner.example"],
            ..policy()
        };
        assert_eq!(
            g.evaluate_for(actor(), live(), view(), 1, |_| Some(blocked)),
            Err(DomainDenied)
        );
        let off = LiveShare {
            tenant_disabled: true,
            ..live()
        };
        assert_eq!(
            g.evaluate_for(actor(), off, view(), -1, no_lookup),
            Err(Disabled)
        );
        assert_eq!(
            g.evaluate_for(actor(), other, view(), 2, no_lookup),
            Err(Disabled)
        );
        let revoke = LiveShare {
            revoked: true,
            ..other
        };
        assert_eq!(
            g.evaluate_for(actor(), revoke, view(), -1, no_lookup),
            Err(Revoked)
        );
        assert_eq!(
            g.evaluate_for(actor(), other, view(), 3, no_lookup),
            Err(Revoked)
        );
    }

    #[test]
    fn revocation_and_tenant_shutdown_latch_even_with_invalid_clocks() {
        for now in [-1, i64::MAX] {
            let mut g = guard();
            assert!(g.evaluate_for(actor(), live(), issue(), 5, load).is_ok());
            for id in [1, 2] {
                let target = LiveShare {
                    share_id: id,
                    ..live()
                };
                let revoked = LiveShare {
                    revoked: true,
                    ..target
                };
                assert_eq!(
                    g.evaluate_for(actor(), revoked, view(), now, no_lookup),
                    Err(Revoked)
                );
                for retry in [-1, 6, i64::MAX] {
                    assert_eq!(
                        g.evaluate_for(actor(), target, issue(), retry, no_lookup),
                        Err(Revoked)
                    );
                }
            }
            let off = LiveShare {
                tenant_disabled: true,
                ..live()
            };
            assert_eq!(
                g.evaluate_for(actor(), off, view(), now, no_lookup),
                Err(Revoked)
            );
            let fresh = LiveShare {
                share_id: 3,
                ..live()
            };
            for retry in [-1, 7] {
                assert_eq!(
                    g.evaluate_for(actor(), fresh, issue(), retry, no_lookup),
                    Err(Disabled)
                );
            }
        }
    }

    #[test]
    fn capacity_never_evicts_a_fence_or_drops_a_revocation() {
        let mut g = guard();
        for id in 1..=MAX_TENANT_SHARES {
            let target = LiveShare {
                share_id: id as i64,
                revoked: true,
                ..live()
            };
            assert_eq!(
                g.evaluate_for(actor(), target, view(), -1, no_lookup),
                Err(Revoked)
            );
        }
        let fresh = LiveShare {
            share_id: i64::MAX,
            ..live()
        };
        assert_eq!(
            g.evaluate_for(actor(), fresh, issue(), 0, load),
            Err(Capacity)
        );
        assert_eq!(
            g.evaluate_for(actor(), live(), issue(), 0, no_lookup),
            Err(Revoked)
        );
        let overflow = LiveShare {
            revoked: true,
            ..fresh
        };
        assert_eq!(
            g.evaluate_for(actor(), overflow, view(), -1, no_lookup),
            Err(Revoked)
        );
        assert_eq!(
            g.evaluate_for(actor(), fresh, issue(), 0, no_lookup),
            Err(Disabled)
        );
        assert_eq!(g.shares.len(), MAX_TENANT_SHARES);
        assert!(guard()
            .evaluate_for(actor(), fresh, issue(), 0, load)
            .is_ok());
    }
}
