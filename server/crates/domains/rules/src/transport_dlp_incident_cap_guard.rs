//! Offline DLP incident preflight. Serialize all actors and retries through
//! one guard per tenant, rule and generation. The caller owns trusted match
//! evidence, final mailbox expansion (including blind copies), redaction and
//! atomic persistence of fences, reservations and enqueue across workers.
//! A denial stops the whole report. Never log inputs or reservation keys.
#![forbid(unsafe_code)]

pub use crate::rule_action_throttle::{
    MAX_DELIVERIES_PER_HOUR as MAX_PER_RULE, MAX_DELIVERIES_PER_TRIGGER as MAX_RECIPIENTS,
    WINDOW_SECONDS as MAX_WINDOW_SECONDS,
};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
pub use crate::transport_dlp_notify_cap_guard::MAX_SNIPPET_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "security.write";

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. A parity test guards against drift in either direction.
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    /// Rule revision, independent of the actor's session generation.
    pub generation: Generation,
}

/// Server-approved primary mailboxes and independently verified tenant DNS
/// names. Live snapshots can remove pins, lower the cap or require redaction.
/// Changing the window or adding a destination requires a new generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub internal_domains: &'a [&'a str],
    pub pinned_recipients: &'a [&'a str],
    pub max_per_rule: usize,
    pub window_seconds: i64,
    pub require_redaction: bool,
}

/// Supply lifecycle evidence even when policy or match lookup failed.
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
    /// Stable server incident key across retries, actors and destination changes.
    pub matched_incident_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub struct Report<'a> {
    pub binding: Binding,
    pub incident_sha256: [u8; 32],
    pub recipients: &'a [&'a str],
    /// Trusted renderer attestation covering both PII and message content.
    /// A redacted report uses a fixed marker and cannot carry free text.
    pub pii_and_content_redacted: bool,
    pub snippet: Option<&'a str>,
}

/// The only diagnostic surface.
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
    InvalidRecipient,
    RedactionRequired,
    InvalidSnippet,
    Replay,
    RuleLimit,
    Capacity,
}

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
    sod: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .sod
                .is_none_or(|classes| classes.len() != 1 || !classes.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated unrestricted assignment cannot widen an OU-only grant.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Restrictions<'a> {
    pins: Vec<&'a str>,
    max_per_rule: usize,
    require_redaction: bool,
}

struct Reservation {
    incident: CtOutput<Sha256>,
    deliveries: usize,
    expires: i64,
}

pub struct Guard<'a> {
    ceiling: Policy<'a>,
    held_floor: Restrictions<'a>,
    terminal: Option<Denial>,
    last_now: i64,
    window: VecDeque<Reservation>,
}

impl<'a> Guard<'a> {
    pub fn new(ceiling: Policy<'a>) -> Result<Self, Denial> {
        let binding = ceiling.binding;
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate()?;
        let mut pins = Vec::new();
        pins.try_reserve(ceiling.pinned_recipients.len())
            .map_err(|_| Denial::Capacity)?;
        pins.extend_from_slice(ceiling.pinned_recipients);
        Ok(Self {
            ceiling,
            held_floor: Restrictions {
                pins,
                max_per_rule: ceiling.max_per_rule,
                require_redaction: ceiling.require_redaction,
            },
            terminal: None,
            last_now: 0,
            window: VecDeque::new(),
        })
    }

    /// Clockless. Only stronger evidence supersedes a terminal denial.
    /// For incident emission, disabled takes precedence over revoked.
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

    /// Reserve one delivery per expanded mailbox, once per incident in the
    /// rolling window. Supply trusted UTC Unix seconds.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Report<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, request, now, |tenant| {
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
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        request: Report<'_>,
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
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate_against(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires = now
            .checked_add(policy.window_seconds)
            .ok_or(Denial::InvalidClock)?;

        // Only a fully validated policy and clock may tighten future attempts.
        // Keep that tightening even if this particular report is refused.
        self.last_now = now;
        let held = &mut self.held_floor;
        held.require_redaction |= policy.require_redaction;
        held.max_per_rule = held.max_per_rule.min(policy.max_per_rule);
        held.pins
            .retain(|pin| listed(pin, policy.pinned_recipients));

        let incident = request.validate(held, live.matched_incident_sha256)?;
        self.charge(incident, request.recipients.len(), now, expires)
    }

    fn charge(
        &mut self,
        incident: CtOutput<Sha256>,
        deliveries: usize,
        now: i64,
        expires: i64,
    ) -> Result<(), Denial> {
        // The fixed window and monotone clock keep expiry order. Each entry
        // consumes at least one unit, bounding both the scan and replay state.
        while self
            .window
            .front()
            .is_some_and(|entry| entry.expires <= now)
        {
            self.window.pop_front();
        }
        let mut total = deliveries;
        let mut replay = false;
        for entry in &self.window {
            replay |= entry.incident == incident;
            total = total
                .checked_add(entry.deliveries)
                .ok_or(Denial::RuleLimit)?;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if total > self.held_floor.max_per_rule {
            return Err(Denial::RuleLimit);
        }
        self.window.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.window.push_back(Reservation {
            incident,
            deliveries,
            expires,
        });
        Ok(())
    }
}

fn listed(value: &str, list: &[&str]) -> bool {
    list.iter().any(|other| value.eq_ignore_ascii_case(other))
}

fn valid_list(list: &[&str], limit: usize, valid: impl Fn(&str) -> bool) -> bool {
    (1..=limit).contains(&list.len())
        && list.iter().enumerate().all(|(i, value)| {
            valid(value)
                && !list
                    .iter()
                    .take(i)
                    .any(|other| value.eq_ignore_ascii_case(other))
        })
}

impl Policy<'_> {
    fn internal_mailbox(self, address: &str) -> bool {
        if address.len() > 254 {
            return false;
        }
        let Some((local, domain)) = address.split_once('@') else {
            return false;
        };
        local.len() <= 64
            && local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
            })
            && listed(domain, self.internal_domains)
    }

    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_PER_RULE).contains(&self.max_per_rule)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
            || !valid_list(self.internal_domains, MAX_DOMAINS, |name| {
                // The shared validator rejects all IP spellings before authz
                // applies the special-host parser used by url::Host::parse.
                DomainPolicy::new(self.binding.tenant_id, &[DomainRule::Exact(name)], &[], &[])
                    .is_ok()
            })
            || !valid_list(self.pinned_recipients, MAX_RECIPIENTS, |pin| {
                self.internal_mailbox(pin)
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn validate_against(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        // Exact subsets inherit the validated DNS grammar. Recheck each
        // mailbox against the live inventory in case a domain was removed.
        if self.binding != ceiling.binding
            || self.window_seconds != ceiling.window_seconds
            || !(1..=ceiling.max_per_rule).contains(&self.max_per_rule)
            || (ceiling.require_redaction && !self.require_redaction)
            || !valid_list(
                self.internal_domains,
                ceiling.internal_domains.len(),
                |name| name.len() <= 253 && listed(name, ceiling.internal_domains),
            )
            || !valid_list(
                self.pinned_recipients,
                ceiling.pinned_recipients.len(),
                |pin| self.internal_mailbox(pin) && listed(pin, ceiling.pinned_recipients),
            )
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

impl Report<'_> {
    fn validate(
        self,
        held: &Restrictions<'_>,
        matched: Option<[u8; 32]>,
    ) -> Result<CtOutput<Sha256>, Denial> {
        let incident = digest(self.incident_sha256);
        if incident == digest([0; 32])
            || incident != digest(matched.ok_or(Denial::InvalidIncident)?)
        {
            return Err(Denial::InvalidIncident);
        }
        if held.require_redaction && !self.pii_and_content_redacted {
            return Err(Denial::RedactionRequired);
        }
        if let Some(text) = self.snippet {
            if self.pii_and_content_redacted
                || text.len() > MAX_SNIPPET_BYTES
                || text.trim().is_empty()
                || text.chars().any(forbidden)
            {
                return Err(Denial::InvalidSnippet);
            }
        }
        // Resolved Setjoin primary addresses are ASCII case-insensitive.
        // Preserve dots and plus tags. Never infer approval from a domain.
        if !valid_list(self.recipients, held.pins.len(), |address| {
            address.len() <= 254 && listed(address, &held.pins)
        }) {
            return Err(Denial::InvalidRecipient);
        }
        Ok(incident)
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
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
    const POLICY: Policy<'static> = Policy {
        binding: BINDING,
        internal_domains: &["home.test", "regional.test"],
        pinned_recipients: &["security+dlp@home.test", "review@regional.test"],
        max_per_rule: 2,
        window_seconds: 60,
        require_redaction: false,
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
        matched_incident_sha256: Some([1; 32]),
    };
    const REPORT: Report<'static> = Report {
        binding: BINDING,
        incident_sha256: [1; 32],
        recipients: &["SECURITY+dlp@Home.test"],
        pii_and_content_redacted: true,
        snippet: None,
    };
    const TIGHT: Policy<'static> = Policy {
        internal_domains: &["home.test"],
        pinned_recipients: REPORT.recipients,
        max_per_rule: 1,
        require_redaction: true,
        ..POLICY
    };

    fn reserve(
        guard: &mut Guard<'_>,
        live: Snapshot<'_>,
        request: Report<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        guard.reserve_with(&live, request, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_neither_install_nor_disclose_fences() -> Result<(), Denial> {
        let stopped = Snapshot {
            disabled: true,
            policy: None,
            ..LIVE
        };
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
            let foreign = Report { binding, ..REPORT };
            for live in [
                stopped,
                Snapshot {
                    quarantined: true,
                    ..LIVE
                },
            ] {
                assert_eq!(
                    g.reserve_with(&live, foreign, -1, |_| unreachable!()),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.observe(&Snapshot { binding, ..live }),
                    Err(InvalidBinding)
                );
            }
            g.observe(&LIVE)?;
            assert_eq!(
                g.reserve_with(&stopped, REPORT, -1, |_| unreachable!()),
                Err(Disabled)
            );
            assert_eq!(reserve(&mut g, LIVE, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                reserve(&mut g, Snapshot { binding, ..LIVE }, REPORT, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.observe(&Snapshot { binding, ..LIVE }),
                Err(InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn clockless_fences_only_strengthen_even_without_grants_or_policy() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let stopped = Snapshot {
            revoked: true,
            quarantined: true,
            policy: None,
            ..LIVE
        };
        for (live, denial) in [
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
                g.reserve_with(&live, REPORT, i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(&LIVE), Err(denial));
            assert_eq!(g.observe(&stopped), Err(denial));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_inventory_and_usage() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let quarantined = Snapshot {
            quarantined: true,
            ..LIVE
        };
        for live in [
            quarantined,
            Snapshot {
                policy: None,
                ..LIVE
            },
            Snapshot {
                policy: Some(TIGHT),
                ..LIVE
            },
        ] {
            for now in [-1, 30, i64::MAX] {
                let invalid = Report {
                    recipients: &[],
                    ..REPORT
                };
                assert_eq!(
                    g.reserve_with(&live, invalid, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(reserve(&mut g, quarantined, REPORT, 5), Err(Quarantined));
        reserve(
            &mut g,
            LIVE,
            Report {
                recipients: POLICY.pinned_recipients,
                ..REPORT
            },
            0,
        )?;
        assert_eq!(
            g.reserve_with(&LIVE, REPORT, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn mandatory_redaction_cannot_be_relaxed_by_live_policy() -> Result<(), Denial> {
        let mut g = Guard::new(TIGHT)?;
        let weak = Policy {
            require_redaction: false,
            ..TIGHT
        };
        assert_eq!(
            reserve(
                &mut g,
                Snapshot {
                    policy: Some(weak),
                    ..LIVE
                },
                REPORT,
                10
            ),
            Err(InvalidPolicy)
        );
        let live = Snapshot {
            policy: Some(TIGHT),
            ..LIVE
        };
        let raw = Report {
            pii_and_content_redacted: false,
            ..REPORT
        };
        assert_eq!(reserve(&mut g, live, raw, 0), Err(RedactionRequired));
        reserve(&mut g, live, REPORT, 0)
    }

    #[test]
    fn only_complete_valid_policies_and_clocks_can_tighten() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let changed = Binding {
            rule_id: 43,
            ..BINDING
        };
        for policy in [
            None,
            Some(Policy {
                binding: changed,
                ..TIGHT
            }),
            Some(Policy {
                max_per_rule: 3,
                ..TIGHT
            }),
            Some(Policy {
                window_seconds: 30,
                ..TIGHT
            }),
            Some(Policy {
                internal_domains: &["regional.test"],
                ..TIGHT
            }),
            Some(Policy {
                internal_domains: &["home.test", "outside.test"],
                ..TIGHT
            }),
            Some(Policy {
                pinned_recipients: &["other@home.test"],
                ..TIGHT
            }),
            Some(Policy {
                pinned_recipients: &["security+dlp@home.test", "SECURITY+dlp@home.test"],
                ..TIGHT
            }),
        ] {
            assert_eq!(
                reserve(&mut g, Snapshot { policy, ..LIVE }, REPORT, 100),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        policy: Some(TIGHT),
                        ..LIVE
                    },
                    REPORT,
                    now
                ),
                Err(InvalidClock)
            );
        }
        let raw = Report {
            pii_and_content_redacted: false,
            snippet: Some("valid match"),
            recipients: POLICY.pinned_recipients,
            ..REPORT
        };
        reserve(&mut g, LIVE, raw, 0)?;
        let tight = Snapshot {
            policy: Some(TIGHT),
            ..LIVE
        };
        assert_eq!(reserve(&mut g, tight, raw, 60), Err(RedactionRequired));
        assert_eq!(reserve(&mut g, LIVE, REPORT, 59), Err(InvalidClock));
        assert_eq!(reserve(&mut g, LIVE, raw, 60), Err(RedactionRequired));
        assert_eq!(
            reserve(
                &mut g,
                LIVE,
                Report {
                    pii_and_content_redacted: false,
                    ..REPORT
                },
                60
            ),
            Err(RedactionRequired)
        );
        assert_eq!(
            reserve(
                &mut g,
                LIVE,
                Report {
                    recipients: &["review@regional.test"],
                    ..REPORT
                },
                60
            ),
            Err(InvalidRecipient)
        );
        reserve(&mut g, LIVE, REPORT, 60)?;
        assert_eq!(send(&mut g, 2, 61), Err(RuleLimit));
        Ok(())
    }

    fn send(g: &mut Guard<'_>, key: u8, now: i64) -> Result<(), Denial> {
        reserve(
            g,
            Snapshot {
                matched_incident_sha256: Some([key; 32]),
                ..LIVE
            },
            Report {
                incident_sha256: [key; 32],
                ..REPORT
            },
            now,
        )
    }

    #[test]
    fn replay_is_per_incident_and_expires_with_the_entire_charge() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        for matched_incident_sha256 in [None, Some([0; 32]), Some([2; 32])] {
            assert_eq!(
                reserve(
                    &mut g,
                    Snapshot {
                        matched_incident_sha256,
                        ..LIVE
                    },
                    REPORT,
                    0
                ),
                Err(InvalidIncident)
            );
        }
        assert_eq!(send(&mut g, 0, 0), Err(InvalidIncident));
        send(&mut g, 1, 0)?;
        let pair = Report {
            recipients: POLICY.pinned_recipients,
            ..REPORT
        };
        assert_eq!(reserve(&mut g, LIVE, pair, 5), Err(Replay));
        send(&mut g, 2, 10)?;
        assert_eq!(send(&mut g, 3, 59), Err(RuleLimit));
        assert_eq!(reserve(&mut g, LIVE, pair, 60), Err(RuleLimit));
        send(&mut g, 1, 60)?;
        assert_eq!(send(&mut g, 2, 69), Err(Replay));
        send(&mut g, 2, 70)?;
        reserve(&mut g, LIVE, pair, 130)?;
        assert_eq!(g.window.len(), 1);
        assert_eq!(send(&mut g, 3, 130), Err(RuleLimit));
        send(&mut g, 3, 190)?;
        Ok(())
    }

    #[test]
    fn reject_invalid_initial_bindings_limits_and_mailbox_inventories() {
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
        for policy in [
            Policy {
                max_per_rule: 0,
                ..POLICY
            },
            Policy {
                max_per_rule: MAX_PER_RULE + 1,
                ..POLICY
            },
            Policy {
                window_seconds: 0,
                ..POLICY
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &["home.test", "HOME.test"],
                ..TIGHT
            },
            Policy {
                internal_domains: &["home.test"; MAX_DOMAINS + 1],
                ..TIGHT
            },
            Policy {
                pinned_recipients: &[],
                ..POLICY
            },
            Policy {
                pinned_recipients: &["a@home.test"; MAX_RECIPIENTS + 1],
                ..POLICY
            },
            Policy {
                pinned_recipients: &["a@home.test", "A@HOME.test"],
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(policy).err(), Some(InvalidPolicy));
        }
        for domain in [
            "*.test",
            "home.test.",
            "home.test:25",
            "a..test",
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "[::ffff:7f00:1]",
            "xn--.test",
        ] {
            let pin = format!("security@{domain}");
            assert_eq!(
                Guard::new(Policy {
                    internal_domains: &[domain],
                    pinned_recipients: &[&pin],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        for address in [
            "x@outside.test",
            "x@sub.home.test",
            "x@home.test.evil",
            "x@@home.test",
            "x@home.test ",
            "x..y@home.test",
            "@home.test",
            "x@home.test,y@home.test",
            &format!("{}@home.test", "x".repeat(65)),
        ] {
            assert_eq!(
                Guard::new(Policy {
                    pinned_recipients: &[address],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn entire_expanded_envelope_must_be_a_nonempty_unique_subset_of_pins() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        let first = "security+dlp@home.test";
        for recipients in [
            &[] as &[&str],
            &[first, "SECURITY+DLP@HOME.TEST"],
            &[first, "security@home.test"],
            &[first, "unapproved@home.test"],
            &[first, "review@outside.test"],
            &[first, "review@sub.regional.test"],
            &[first, "review@regional.test.evil"],
        ] {
            assert_eq!(
                reserve(
                    &mut g,
                    LIVE,
                    Report {
                        recipients,
                        ..REPORT
                    },
                    0
                ),
                Err(InvalidRecipient)
            );
        }
        reserve(
            &mut g,
            LIVE,
            Report {
                recipients: POLICY.pinned_recipients,
                ..REPORT
            },
            0,
        )
    }

    #[test]
    fn reject_hidden_text_and_false_redaction_without_consuming_quota() -> Result<(), Denial> {
        let mut g = Guard::new(POLICY)?;
        fn raw(snippet: &str) -> Report<'_> {
            Report {
                pii_and_content_redacted: false,
                snippet: Some(snippet),
                ..REPORT
            }
        }
        assert_eq!(
            reserve(
                &mut g,
                LIVE,
                Report {
                    snippet: Some("match"),
                    ..REPORT
                },
                0
            ),
            Err(InvalidSnippet)
        );
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3000}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let text = format!("a{ch}b");
            assert_eq!(reserve(&mut g, LIVE, raw(&text), 0), Err(InvalidSnippet));
            let address = format!("{text}@home.test");
            assert_eq!(
                Guard::new(Policy {
                    pinned_recipients: &[&address],
                    ..POLICY
                })
                .err(),
                Some(InvalidPolicy)
            );
        }
        let text = "x".repeat(MAX_SNIPPET_BYTES);
        for value in ["", "   ", &format!("{text}x")] {
            assert_eq!(reserve(&mut g, LIVE, raw(value), 0), Err(InvalidSnippet));
        }
        reserve(&mut g, LIVE, raw(&text), 0)
    }

    #[test]
    fn direct_tenant_security_writer_requires_exact_sod_and_grant_reach() {
        let actor = (ActorId::new(9).unwrap(), Generation(5));
        let classes = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from([WRITE.to_owned()]);
        let access = Access {
            user: actor,
            admin: actor,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: Some(&classes),
            permissions: &grants,
        };
        assert_eq!(access.require_direct_user(7, |_| unreachable!()), Ok(()));
        let all = SECURITY_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        let full = Access {
            permissions: &all,
            ..access
        };
        assert_eq!(full.require_direct_user(7, |_| unreachable!()), Ok(()));
        let zero = (actor.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (actor.0, Generation(6)),
                ..access
            },
            Access {
                admin: (ActorId::new(8).unwrap(), actor.1),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                sod: None,
                ..access
            },
            Access {
                sod: Some(&BTreeSet::new()),
                ..access
            },
            Access {
                sod: Some(&BTreeSet::from(["system".into()])),
                ..access
            },
            Access {
                sod: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["mail.security".into()]),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "security.write.more",
            "mail.pipeline",
            "audit.read",
            "*",
        ] {
            let permissions = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            let bad = Access {
                permissions: &permissions,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for scoped in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(scoped.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                scoped.require_direct_user(7, |wanted| wanted == [WRITE]),
                Ok(())
            );
        }
    }

    #[test]
    fn security_permission_subset_includes_the_entire_canonical_class() {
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
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
