//! In-memory preflight for one transport DLP rule generation. Serialize all
//! actors and retries through one guard. The caller supplies trusted live
//! evidence and commits fences, replay protection and enqueue atomically.
//! Show the checked tip only to the original sender. Send the checked admin
//! notice only to the expanded targets. No interpolation, links or extra copies.
//! Never log a snapshot, notification, replay key or principal.
#![forbid(unsafe_code)]

pub use crate::rule_action_throttle::MAX_DELIVERIES_PER_TRIGGER as MAX_ADMIN_RECIPIENTS;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const MAX_TEMPLATE_BYTES: usize = 512;
pub const MAX_TTL_SECONDS: i64 = 3_600;
pub const MAX_REPLAYS: usize = 4_096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Complete plain-text templates. Exact equality excludes free-form literals,
/// invisible modifiers, encoded redirects and even pre-expanded match values.
pub const REVIEW_TIP: &str =
    "This message may contain sensitive information. Review it before sending.";
pub const BLOCK_TIP: &str =
    "Your organization's policy blocks this message. Contact your administrator for help.";
pub const ADMIN_NOTICE: &str = "A data loss prevention rule matched. Review the incident.";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    /// Independent of the authenticated session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Inclusive per template, measured on the final UTF-8 bytes.
    pub max_template_bytes: usize,
    pub max_admin_recipients: usize,
    pub max_ttl_seconds: i64,
    pub allow_admin_notice: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    /// Exact, independently verified tenant DNS domains. No implicit subdomains.
    pub internal_domains: &'a [&'a str],
    pub limits: Limits,
}

/// Trusted classifier evidence. Keep the same opaque incident key and original
/// Unix timestamp across actors, retries and changes of recipient or template.
/// Never hash a sensitive value as the incident identifier.
#[derive(Clone, Copy)]
pub struct Incident {
    pub key_sha256: [u8; 32],
    pub matched_at: i64,
}

/// Report fences even when the policy or classifier lookup failed.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy<'a>>,
    pub incident: Option<Incident>,
    /// Current verified admin primary mailboxes eligible for this notification.
    pub approved_admins: &'a [&'a str],
}

/// Reserve the whole notification together. Admin recipients are the complete
/// post-expansion envelope, including any blind copies. A tip has no address
/// override. Matched values and redirect parameters stay outside this API.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub incident_sha256: [u8; 32],
    pub policy_tip: Option<&'a str>,
    pub admin_template: Option<&'a str>,
    pub admin_recipients: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Disabled,
    Revoked,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidIncident,
    InvalidTemplate,
    InvalidRecipient,
    Replay,
    Capacity,
}

const WRITE: &str = "security.write";
// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The catalog parity test checks both directions.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

// Private projection of sealed principals from the same live admission.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            // A union could splice OU-only write onto an unrestricted grant.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_write
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        domain: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global_write: admin.global_any(&[WRITE]),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

fn listed(value: &str, names: &[&str]) -> bool {
    names.iter().any(|name| name.eq_ignore_ascii_case(value))
}

fn valid_domain(tenant: i64, name: &str) -> bool {
    // Exclude IPv4 and mapped literals first. The shared DNS validator
    // rejects IPv6 punctuation and numeric aliases before authz applies the
    // url::Host::parse special-host grammar, including A-label validation.
    name.len() <= 253
        && !name
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_ipv4())
        && DomainPolicy::new(tenant, &[DomainRule::Exact(name)], &[], &[]).is_ok()
}

impl Policy<'_> {
    fn validate(self, ceiling: Limits, valid: impl Fn(&str) -> bool) -> Result<(), Denial> {
        let limits = self.limits;
        if !(1..=ceiling.max_template_bytes).contains(&limits.max_template_bytes)
            || !(1..=ceiling.max_admin_recipients).contains(&limits.max_admin_recipients)
            || !(1..=ceiling.max_ttl_seconds).contains(&limits.max_ttl_seconds)
            || (limits.allow_admin_notice && !ceiling.allow_admin_notice)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &name) in self.internal_domains.iter().enumerate() {
            if !valid(name)
                || self
                    .internal_domains
                    .iter()
                    .take(index)
                    .any(|d| name.eq_ignore_ascii_case(d))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

struct Floor<'a> {
    domains: Vec<&'a str>,
    limits: Limits,
}

impl Floor<'_> {
    /// Return the exclusive lower bound on match times under the new limits.
    fn tighten(&mut self, policy: Policy<'_>, now: i64) -> Result<i64, Denial> {
        if !self
            .domains
            .iter()
            .any(|d| listed(d, policy.internal_domains))
        {
            return Err(Denial::InvalidPolicy);
        }
        let held = &mut self.limits;
        let live = policy.limits;
        let ttl = held.max_ttl_seconds.min(live.max_ttl_seconds);
        let cutoff = now.checked_sub(ttl).ok_or(Denial::InvalidClock)?;
        self.domains.retain(|d| listed(d, policy.internal_domains));
        held.max_template_bytes = held.max_template_bytes.min(live.max_template_bytes);
        held.max_admin_recipients = held.max_admin_recipients.min(live.max_admin_recipients);
        held.max_ttl_seconds = ttl;
        held.allow_admin_notice &= live.allow_admin_notice;
        Ok(cutoff)
    }
}

struct Reservation {
    key: CtOutput<Sha256>,
    matched_at: i64,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    used: Vec<Reservation>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(
            Limits {
                max_template_bytes: MAX_TEMPLATE_BYTES,
                max_admin_recipients: MAX_ADMIN_RECIPIENTS,
                max_ttl_seconds: MAX_TTL_SECONDS,
                allow_admin_notice: true,
            },
            |name| valid_domain(binding.tenant_id, name),
        )?;
        let mut domains = Vec::new();
        domains
            .try_reserve_exact(ceiling.internal_domains.len())
            .map_err(|_| Denial::Capacity)?;
        domains.extend_from_slice(ceiling.internal_domains);
        Ok(Self {
            ceiling,
            held_floor: Floor {
                domains,
                limits: ceiling.limits,
            },
            terminal: None,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless, independent of admission. Only a stronger matching fence
    /// supersedes a latched stop. Quarantine is transient.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.disabled, Denial::Disabled),
            (live.revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Reserve once per incident. Use trusted UTC Unix seconds.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.ceiling.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.ceiling.binding {
            return Err(Denial::InvalidPolicy);
        }
        // A bounded exact subset inherits the validated DNS grammar.
        policy.validate(self.ceiling.limits, |name| {
            name.len() <= 253 && listed(name, self.ceiling.internal_domains)
        })?;

        // Commit the nonempty intersection even if this notification fails.
        // Invalid policy or time cannot advance the clock or evict replay keys.
        let cutoff = self.held_floor.tighten(policy, now)?;
        self.last_now = now;
        // Apply any shorter lifetime to prior reservations too. The same
        // cutoff rejects expired evidence even after its key is reclaimed.
        self.used.retain(|entry| entry.matched_at > cutoff);

        let incident = live.incident.ok_or(Denial::InvalidIncident)?;
        let key = CtOutput::<Sha256>::new(request.incident_sha256.into());
        if key == CtOutput::new([0; 32].into())
            || key != CtOutput::new(incident.key_sha256.into())
            || !(0..=now).contains(&incident.matched_at)
            || incident.matched_at <= cutoff
        {
            return Err(Denial::InvalidIncident);
        }
        request.validate(&self.held_floor, live.approved_admins)?;
        if self.used.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push(Reservation {
            key,
            matched_at: incident.matched_at,
        });
        Ok(())
    }
}

impl Request<'_> {
    fn validate(self, held: &Floor<'_>, approved: &[&str]) -> Result<(), Denial> {
        let cap = held.limits.max_template_bytes;
        if (self.policy_tip.is_none() && self.admin_template.is_none())
            || self
                .policy_tip
                .is_some_and(|s| s.len() > cap || !matches!(s, REVIEW_TIP | BLOCK_TIP))
            || self
                .admin_template
                .is_some_and(|s| s.len() > cap || s != ADMIN_NOTICE)
        {
            return Err(Denial::InvalidTemplate);
        }
        let targets = self.admin_recipients;
        if self.admin_template.is_none() && targets.is_empty() {
            return Ok(());
        }
        if self.admin_template.is_none()
            || !held.limits.allow_admin_notice
            || !(1..=held.limits.max_admin_recipients).contains(&targets.len())
            || !(1..=MAX_ADMIN_RECIPIENTS).contains(&approved.len())
        {
            return Err(Denial::InvalidRecipient);
        }
        // Only bare, expanded ASCII primary mailboxes. Keep dots and plus tags
        // significant and check every destination before reserving the key.
        for (index, &address) in targets.iter().enumerate() {
            if address.len() > 254 {
                return Err(Denial::InvalidRecipient);
            }
            let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRecipient)?;
            if local.len() > 64
                || !local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
                })
                || !listed(domain, &held.domains)
                || !listed(address, approved)
                || targets
                    .iter()
                    .take(index)
                    .any(|prior| address.eq_ignore_ascii_case(prior))
            {
                return Err(Denial::InvalidRecipient);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 42,
        generation: Generation(3),
    };
    const LIMITS: Limits = Limits {
        max_template_bytes: 128,
        max_admin_recipients: 3,
        max_ttl_seconds: 60,
        allow_admin_notice: true,
    };
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["home.test", "regional.test"],
        limits: LIMITS,
    };
    const INCIDENT: Incident = Incident {
        key_sha256: [1; 32],
        matched_at: 0,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
        incident: Some(INCIDENT),
        approved_admins: &[
            "case+dlp@home.test",
            "review@home.test",
            "case@regional.test",
        ],
    };
    const TIP: Request<'static> = Request {
        binding: BINDING,
        incident_sha256: INCIDENT.key_sha256,
        policy_tip: Some(REVIEW_TIP),
        admin_template: None,
        admin_recipients: &[],
    };
    const BOTH: Request<'static> = Request {
        admin_template: Some(ADMIN_NOTICE),
        admin_recipients: &["CASE+dlp@HOME.test"],
        ..TIP
    };

    fn reserve(
        g: &mut Guard<'_>,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.reserve_with(&live, request, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_cannot_read_or_change_stops() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                rule_id: 43,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = Guard::new(POLICY)?;
            let foreign = Request { binding, ..TIP };
            let hold = Snapshot {
                legal_hold: true,
                policy: None,
                ..LIVE
            };
            assert_eq!(
                g.observe(&Snapshot { binding, ..hold }),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.reserve_with(&hold, foreign, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            g.observe(&LIVE)?;
            let quarantine = Snapshot {
                quarantined: true,
                ..LIVE
            };
            assert_eq!(reserve(&mut g, quarantine, foreign, 0), Err(InvalidBinding));
            assert_eq!(g.observe(&hold), Err(LegalHold));
            assert_eq!(reserve(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.observe(&Snapshot { binding, ..LIVE }),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_supersede_only_weaker_evidence() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let stopped = Snapshot {
            revoked: true,
            policy: None,
            incident: None,
            quarantined: true,
            ..LIVE
        };
        for (live, reason) in [
            (stopped, Revoked),
            (
                Snapshot {
                    disabled: true,
                    ..stopped
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..stopped
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..stopped
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..stopped
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..stopped
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.reserve_with(&live, TIP, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&stopped), Err(reason));
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn unauthorized_requests_cannot_probe_quarantine_or_validation() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantine = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            quarantine,
            Snapshot {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(
                g.reserve_with(
                    &live,
                    Request {
                        policy_tip: None,
                        ..TIP
                    },
                    -1,
                    |_| Err(Forbidden)
                ),
                Err(Forbidden)
            );
        }
        assert_eq!(reserve(&mut g, quarantine, TIP, 50), Err(Quarantined));
        reserve(&mut g, LIVE, BOTH, 0)
    }

    #[test]
    fn invalid_ceilings_and_non_dns_pins_fail_closed() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::new(Policy { binding, ..POLICY }).err(),
                Some(InvalidBinding)
            );
        }
        for limits in [
            Limits {
                max_template_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_template_bytes: MAX_TEMPLATE_BYTES + 1,
                ..LIMITS
            },
            Limits {
                max_admin_recipients: 0,
                ..LIMITS
            },
            Limits {
                max_admin_recipients: MAX_ADMIN_RECIPIENTS + 1,
                ..LIMITS
            },
            Limits {
                max_ttl_seconds: 0,
                ..LIMITS
            },
            Limits {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                Guard::new(Policy { limits, ..POLICY }).err(),
                Some(InvalidPolicy)
            );
        }
        for name in [
            "",
            "test",
            "*.test",
            "a..test",
            "a.test.",
            "a.test:25",
            "a@b.test",
            "192.0.2.1",
            "0xc0000201",
            "0300.2.1",
            "a.123",
            "[::1]",
            "::ffff:192.0.2.1",
            "https://a.test",
            "xn--.test",
            "a%2etest",
        ] {
            assert_eq!(
                Guard::new(Policy {
                    internal_domains: &[name],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn disjoint_policy_and_bad_evidence_preserve_floor_clock_and_keys() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let home = Policy {
            internal_domains: &["HOME.TEST"],
            ..POLICY
        };
        reserve(
            &mut g,
            Snapshot {
                policy: Some(home),
                ..LIVE
            },
            BOTH,
            1,
        )?;
        let strict = Policy {
            limits: Limits {
                max_template_bytes: REVIEW_TIP.len(),
                max_ttl_seconds: 1,
                max_admin_recipients: 1,
                allow_admin_notice: false,
            },
            ..POLICY
        };
        let regional = Snapshot {
            policy: Some(Policy {
                internal_domains: &["regional.test"],
                ..strict
            }),
            ..LIVE
        };
        // Valid under the initial ceiling, disjoint only after the home pin.
        reserve(&mut Guard::new(POLICY)?, regional, TIP, 0)?;
        assert_eq!(reserve(&mut g, regional, TIP, 90), Err(InvalidPolicy));
        for policy in [
            None,
            Some(Policy {
                internal_domains: &[],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..strict
            }),
            Some(Policy {
                internal_domains: &["home.test", "new.test"],
                ..strict
            }),
            Some(Policy {
                binding: Binding {
                    rule_id: 41,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                limits: Limits {
                    max_template_bytes: 129,
                    ..LIMITS
                },
                ..strict
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { policy, ..LIVE }, TIP, 90),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let live = Snapshot {
                policy: Some(strict),
                ..LIVE
            };
            assert_eq!(reserve(&mut g, live, TIP, now), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.used.len(), 1);
        assert_eq!(g.held_floor.domains, ["home.test"]);
        assert_eq!(
            g.held_floor.limits.max_template_bytes,
            LIMITS.max_template_bytes
        );
        assert_eq!(g.held_floor.limits.max_admin_recipients, 3);
        assert_eq!(reserve(&mut g, LIVE, BOTH, 2), Err(Replay));
        Ok(())
    }

    #[test]
    fn shorter_ttl_reclaims_prior_keys_without_reopening_old_matches() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, TIP, 0)?;
        let live = Snapshot {
            policy: Some(Policy {
                limits: Limits {
                    max_ttl_seconds: 5,
                    ..LIMITS
                },
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(reserve(&mut g, live, TIP, 5), Err(InvalidIncident));
        assert!(g.used.is_empty());
        assert_eq!(reserve(&mut g, LIVE, TIP, 6), Err(InvalidIncident));
        Ok(())
    }

    #[test]
    fn stale_snapshot_cannot_restore_any_cap_domain_or_flag() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let tight = Policy {
            internal_domains: &["home.test"],
            limits: Limits {
                max_template_bytes: REVIEW_TIP.len(),
                max_admin_recipients: 1,
                max_ttl_seconds: 5,
                ..LIMITS
            },
            ..POLICY
        };
        let long = Request {
            policy_tip: Some(BLOCK_TIP),
            ..TIP
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(tight),
                    ..LIVE
                },
                long,
                0
            ),
            Err(InvalidTemplate)
        );
        assert_eq!(reserve(&mut g, LIVE, long, 0), Err(InvalidTemplate));
        for admin_recipients in [
            &["case@regional.test"][..],
            &["case+dlp@home.test", "review@home.test"],
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Request {
                        admin_recipients,
                        ..BOTH
                    },
                    1
                ),
                Err(InvalidRecipient)
            );
        }
        let no_admin = Policy {
            limits: Limits {
                allow_admin_notice: false,
                ..LIMITS
            },
            ..POLICY
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(no_admin),
                    ..LIVE
                },
                BOTH,
                1
            ),
            Err(InvalidRecipient)
        );
        assert_eq!(reserve(&mut g, LIVE, BOTH, 1), Err(InvalidRecipient));
        reserve(&mut g, LIVE, TIP, 4)?;
        assert_eq!(reserve(&mut g, LIVE, TIP, 5), Err(InvalidIncident));
        assert!(g.used.is_empty());
        Ok(())
    }

    #[test]
    fn only_complete_channel_specific_redacted_text_is_admitted() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for text in [
            "",
            " ",
            "matched value",
            "{match}",
            "{{MatchedSensitiveValue}}",
            "https://outside.test/path",
            "//outside.test",
            "mailto:a@outside.test",
            "<a href='https://outside.test'>Review</a>",
            "%2F%2Foutside.test",
            &format!("{REVIEW_TIP} private-match"),
            &"a".repeat(MAX_TEMPLATE_BYTES + 1),
        ] {
            for request in [
                Request {
                    policy_tip: Some(text),
                    ..BOTH
                },
                Request {
                    admin_template: Some(text),
                    ..BOTH
                },
            ] {
                let result = reserve(&mut g, LIVE, request, 0);
                assert_eq!(format!("{result:?}"), "Err(InvalidTemplate)");
            }
        }
        for request in [
            Request {
                policy_tip: None,
                ..TIP
            },
            Request {
                policy_tip: Some(ADMIN_NOTICE),
                ..TIP
            },
            Request {
                admin_template: Some(REVIEW_TIP),
                ..BOTH
            },
        ] {
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(InvalidTemplate));
        }
        assert!(g.used.is_empty());
        reserve(
            &mut g,
            LIVE,
            Request {
                policy_tip: None,
                ..BOTH
            },
            0,
        )?;
        reserve(
            &mut Guard::new(POLICY)?,
            LIVE,
            Request {
                policy_tip: Some(BLOCK_TIP),
                ..TIP
            },
            0,
        )
    }

    #[test]
    fn reject_invisible_bytes_even_at_template_and_mailbox_boundaries() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{202e}',
                '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let text = format!("{REVIEW_TIP}{c}");
            let request = Request {
                policy_tip: Some(&text),
                ..TIP
            };
            assert_eq!(reserve(&mut g, LIVE, request, 0), Err(InvalidTemplate));
            let address = format!("case{c}@home.test");
            let live = Snapshot {
                approved_admins: &[&address],
                ..LIVE
            };
            let request = Request {
                admin_recipients: &[&address],
                ..BOTH
            };
            assert_eq!(reserve(&mut g, live, request, 0), Err(InvalidRecipient));
            let name = format!("home{c}.test");
            assert_eq!(
                Guard::new(Policy {
                    internal_domains: &[&name],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        Ok(())
    }

    #[test]
    fn require_both_exact_domain_pin_and_verified_admin_for_every_destination() -> Result<(), Denial>
    {
        let mut g = Guard::new(POLICY)?;
        for address in [
            "a@sub.home.test",
            "a@home.test.other",
            "a@nothome.test",
            "a@home.test.",
            "a@outside.test",
            "a@b@home.test",
            "a..b@home.test",
            ".a@home.test",
            "a@outside.test, b@home.test",
            "<a@home.test>",
            "case+dlp@home.test",
        ] {
            let recipients = &["CASE+dlp@home.test", address];
            let live = Snapshot {
                approved_admins: recipients,
                ..LIVE
            };
            let request = Request {
                admin_recipients: recipients,
                ..BOTH
            };
            assert_eq!(reserve(&mut g, live, request, 0), Err(InvalidRecipient));
        }
        for request in [
            Request {
                admin_recipients: &[],
                ..BOTH
            },
            Request {
                admin_recipients: &["case@home.test"],
                ..BOTH
            },
            Request {
                admin_template: None,
                ..BOTH
            },
            Request {
                admin_recipients: &["case+dlp@home.test"; MAX_ADMIN_RECIPIENTS + 1],
                ..BOTH
            },
        ] {
            let result = reserve(&mut g, LIVE, request, 0);
            assert_eq!(format!("{result:?}"), "Err(InvalidRecipient)");
        }
        reserve(
            &mut g,
            LIVE,
            Request {
                admin_recipients: LIVE.approved_admins,
                ..BOTH
            },
            0,
        )
    }

    #[test]
    fn missing_zero_mismatched_or_invalidly_dated_incidents_never_reserve() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for incident in [
            None,
            Some(Incident {
                key_sha256: [0; 32],
                ..INCIDENT
            }),
            Some(Incident {
                key_sha256: [2; 32],
                ..INCIDENT
            }),
            Some(Incident {
                matched_at: -1,
                ..INCIDENT
            }),
            Some(Incident {
                matched_at: 1,
                ..INCIDENT
            }),
            Some(Incident {
                matched_at: i64::MAX,
                ..INCIDENT
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { incident, ..LIVE }, TIP, 0),
                Err(InvalidIncident)
            );
        }
        let zero = Incident {
            key_sha256: [0; 32],
            ..INCIDENT
        };
        let request = Request {
            incident_sha256: zero.key_sha256,
            ..TIP
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    incident: Some(zero),
                    ..LIVE
                },
                request,
                0
            ),
            Err(InvalidIncident)
        );
        reserve(&mut g, LIVE, TIP, 0)
    }

    #[test]
    fn full_cache_preserves_other_keys_and_reclaims_only_expired_entries() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        reserve(&mut g, LIVE, TIP, 0)?;
        let second = Incident {
            key_sha256: [2; 32],
            matched_at: 1,
        };
        let live = Snapshot {
            incident: Some(second),
            ..LIVE
        };
        let request = Request {
            incident_sha256: second.key_sha256,
            ..BOTH
        };
        reserve(&mut g, live, request, 1)?;
        assert_eq!(reserve(&mut g, LIVE, BOTH, 1), Err(Replay));

        // Fill remaining slots without performing a quadratic number of admissions.
        use sha2::Digest as _;
        for i in 2..MAX_REPLAYS {
            g.used.push(Reservation {
                key: CtOutput::new(Sha256::digest(i.to_be_bytes())),
                matched_at: 1,
            });
        }
        let third = Incident {
            key_sha256: [3; 32],
            matched_at: 59,
        };
        let fresh = Snapshot {
            incident: Some(third),
            ..LIVE
        };
        let next = Request {
            incident_sha256: third.key_sha256,
            ..TIP
        };
        assert_eq!(reserve(&mut g, fresh, next, 59), Err(Capacity));
        assert_eq!(reserve(&mut g, LIVE, TIP, 59), Err(Replay));
        reserve(&mut g, fresh, next, 60)?;
        assert_eq!(reserve(&mut g, live, request, 60), Err(Replay));
        assert_eq!(reserve(&mut g, LIVE, TIP, 60), Err(InvalidIncident));
        assert_eq!(reserve(&mut g, fresh, next, 61), Err(Replay));
        assert_eq!(g.used.len(), 1);
        Ok(())
    }

    #[test]
    fn exact_security_class_and_single_local_direct_role_are_required() {
        let actor = (ActorId::new(9).unwrap(), Generation(5));
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned()]);
        let a = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_write: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(a.require_direct_user(7), Ok(()));
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..a
            }
            .require_direct_user(7),
            Ok(())
        );
        let zero = (actor.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (actor.0, Generation(6)),
                ..a
            },
            Access {
                admin: (ActorId::new(10).unwrap(), actor.1),
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access { direct: false, ..a },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                global_write: true,
                ..a
            },
            Access {
                unconfined: false,
                ..a
            },
            Access { classes: None, ..a },
            Access {
                classes: Some(&BTreeSet::new()),
                ..a
            },
            Access {
                classes: Some(&BTreeSet::from(["system".into()])),
                ..a
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..a
            },
            Access {
                permissions: &BTreeSet::from(["mail.security".into()]),
                ..a
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "security.write.more",
            "mail.pipeline",
            "*",
        ] {
            let grants = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(
                Access {
                    permissions: &grants,
                    ..a
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn permission_subset_matches_canonical_security_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
