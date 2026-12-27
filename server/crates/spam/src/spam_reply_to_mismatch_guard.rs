//! Serialize one guard per receiving tenant and policy generation. Supply live
//! authority, Unix seconds and a stable tenant-keyed sender digest independently
//! of message content. Restore the policy, stops and sender history before reuse.
//! A denial stops scoring. Even a zero score leaves authentication, quarantine
//! and other delivery checks in force. Keep all outcomes internal.
#![forbid(unsafe_code)]

pub use crate::header_score_cap_guard::MAX_RULE_WEIGHT as MAX_SCORE;
use std::collections::{BTreeSet, HashSet};

pub const MAX_PARTNERS: usize = 256;
pub const MAX_SENDERS: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 7 * 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_HEADER_BYTES: usize = 998;
type Digest = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Nonempty set of exact destination domains. No suffix or wildcard grants.
    pub partner_domains: &'a [&'a str],
    /// Positive minimum for one unapproved mismatch. Two cost MAX_SCORE.
    pub mismatch_risk: f64,
    pub max_senders: usize,
    /// Fixed for this generation. Retries never extend a sender's window.
    pub window_seconds: i64,
}

#[derive(Clone, Copy, Default)]
pub struct Evidence {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub aborted: bool,
    pub quarantined: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Option<Policy<'a>>,
}

/// Preserve all occurrences after wire validation and unfolding. Supply one
/// From, at most one Reply-To and one bracketed Return-Path verified against
/// the SMTP reverse path. Route null reverse paths to separate bounce handling.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-derived, never a hash asserted by the sender or a client.
    pub sender_digest: Digest,
    pub from: &'a [&'a str],
    pub reply_to: &'a [&'a str],
    pub return_path: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidDigest,
    InvalidHeader,
    Capacity,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Verdict {
    pub score: f64,
}

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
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

/// Host macro helper. An OU grant cannot borrow reach from a second role.
#[doc(hidden)]
pub fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
) -> bool {
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || permissions.contains("users.impersonate")
        || !permissions.contains("security.write")
    {
        return false;
    }
    permissions
        .iter()
        .all(|p| SECURITY_PERMISSIONS.contains(&p.as_str()))
}

/// Construct in the mail-security host with sealed principals, url and sha2
/// (digest's mac feature enabled by hmac). Only tenant-scoped writers qualify.
#[macro_export]
macro_rules! spam_reply_to_mismatch_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_reply_to_mismatch_guard::ReplyToMismatchGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                user.domain_id() == Some(tenant_id)
                    && user.user().get() > 0
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
                    && admin.actor() == user.user()
                    && admin.generation() == user.generation()
                    && admin.global_permissions().is_empty()
                    && $crate::spam_reply_to_mismatch_guard::require_security(
                        tenant_id,
                        admin.enforced_domain_scope(),
                        admin.role_group_ids().len(),
                        admin.is_unconfined(),
                        admin.sod_enforced().then(|| admin.active_sod_classes()),
                        admin.permissions(),
                    )
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host)) if host == name)
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

struct Floor {
    partners: HashSet<String>,
    mismatch_risk: f64,
    max_senders: usize,
    window_seconds: i64,
}

impl Policy<'_> {
    fn validate(self, is_domain: fn(&str) -> bool) -> Result<Floor, Denial> {
        if !(1..=MAX_PARTNERS).contains(&self.partner_domains.len())
            || !(1..=MAX_SENDERS).contains(&self.max_senders)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.window_seconds)
            || !self.mismatch_risk.is_finite()
            || self.mismatch_risk <= 0.0
            || self.mismatch_risk > MAX_SCORE
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut partners = HashSet::new();
        partners
            .try_reserve(self.partner_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for &name in self.partner_domains {
            let domain = canonical_domain(name, is_domain, Denial::InvalidPolicy)?;
            if !partners.insert(domain) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Floor {
            partners,
            mismatch_risk: self.mismatch_risk,
            max_senders: self.max_senders,
            window_seconds: self.window_seconds,
        })
    }
}

impl Floor {
    // Intersect in the candidate. A rejected update must leave every old pin intact.
    fn intersect(mut self, held: &Self) -> Result<Self, Denial> {
        self.partners.retain(|name| held.partners.contains(name));
        if self.partners.is_empty() || self.window_seconds != held.window_seconds {
            return Err(Denial::InvalidPolicy);
        }
        self.mismatch_risk = self.mismatch_risk.max(held.mismatch_risk);
        self.max_senders = self.max_senders.min(held.max_senders);
        Ok(self)
    }

    fn score(&self, request: Request<'_>, is_domain: fn(&str) -> bool) -> Result<f64, Denial> {
        let ([from], [path]) = (request.from, request.return_path) else {
            return Err(Denial::InvalidHeader);
        };
        let author = mailbox(from, false, is_domain)?;
        let mismatch = |domain: &str| domain != author && !self.partners.contains(domain);
        let reply_mismatch = match request.reply_to {
            [] => false,
            [reply] => mismatch(&mailbox(reply, false, is_domain)?),
            _ => return Err(Denial::InvalidHeader),
        };
        let path_mismatch = mismatch(&mailbox(path, true, is_domain)?);
        Ok(match (reply_mismatch, path_mismatch) {
            (false, false) => 0.0,
            (true, true) => MAX_SCORE,
            _ => self.mismatch_risk,
        })
    }
}

// Accept only ASCII DNS names, never IP literals, IDNs or URL escapes. Run
// the host's special-host parser on the canonical spelling before matching.
fn canonical_domain(
    raw: &str,
    is_domain: fn(&str) -> bool,
    invalid: Denial,
) -> Result<String, Denial> {
    if raw.len() > 253
        || !raw.contains('.')
        || !raw.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid);
    }
    let mut name = String::new();
    name.try_reserve(raw.len()).map_err(|_| Denial::Capacity)?;
    name.push_str(raw);
    name.make_ascii_lowercase();
    if !is_domain(&name) {
        return Err(invalid);
    }
    Ok(name)
}

// Conservative RFC 5322 subset. Check before trimming: even one control,
// non-ASCII space, bidi mark, filler or variation selector invalidates it.
// No comments, address lists, encoded words or escapes in display names.
fn mailbox(raw: &str, path: bool, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    let invalid = Denial::InvalidHeader;
    if raw.len() > MAX_HEADER_BYTES || !raw.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(invalid);
    }
    let field = raw.trim_matches(' ');
    let address = match field.split_once('<') {
        None if !path => field,
        Some((display, rest)) => {
            if !display.is_empty() {
                if path || !display.ends_with(' ') {
                    return Err(invalid);
                }
                let text = display.trim_end_matches(' ');
                let name = match text.strip_prefix('"') {
                    None => text,
                    Some(quoted) => quoted.strip_suffix('"').ok_or(invalid)?,
                };
                if !name.bytes().any(|b| b.is_ascii_alphanumeric())
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b" '-".contains(&b))
                {
                    return Err(invalid);
                }
            }
            rest.strip_suffix('>').ok_or(invalid)?
        }
        None => return Err(invalid),
    };
    if address.len() > 254 {
        return Err(invalid);
    }
    let (local, domain) = address.split_once('@').ok_or(invalid)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
    {
        return Err(invalid);
    }
    canonical_domain(domain, is_domain, invalid)
}

struct Bucket<D> {
    sender: D,
    score: f64,
    expires_at: i64,
}

pub struct ReplyToMismatchGuard<User, Admin, D> {
    binding: Binding,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    require_direct_user: fn(&User, &Admin, i64) -> bool,
    is_domain: fn(&str) -> bool,
    ct_output: fn(Digest) -> D,
    buckets: Vec<Bucket<D>>,
}

impl<User, Admin, D: Eq> ReplyToMismatchGuard<User, Admin, D> {
    /// Trusted host macro hook. Never accept adapters from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy<'_>,
        require_direct_user: fn(&User, &Admin, i64) -> bool,
        is_domain: fn(&str) -> bool,
        ct_output: fn(Digest) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            held_floor: policy.validate(is_domain)?,
            terminal: None,
            last_now: 0,
            require_direct_user,
            is_domain,
            ct_output,
            buckets: Vec::new(),
        })
    }

    /// Observe every trusted stop even when the clock or policy is unavailable.
    /// Stronger evidence supersedes an earlier stop. Quarantine is reversible
    /// and can only be disclosed after authorization in evaluate.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let e = live.evidence;
        self.terminal = [
            (e.legal_hold, Denial::LegalHold),
            (e.immutable, Denial::Immutable),
            (e.locked, Denial::Locked),
            (e.compromised, Denial::Compromised),
            (e.revoked, Denial::Revoked),
            (e.disabled, Denial::Disabled),
            (e.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(present, reason)| (present || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    fn authorize(&self, user: &User, admin: &Admin) -> Result<(), Denial> {
        if !(self.require_direct_user)(user, admin, self.binding.tenant_id) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Compare Reply-To and Return-Path independently with From. A partner
    /// excuses only its own destination, never another mismatch or past risk.
    pub fn evaluate(
        &mut self,
        user: &User,
        admin: &Admin,
        request: Request<'_>,
        live: Live<'_>,
        now: i64,
    ) -> Result<Verdict, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        self.authorize(user, admin)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        let candidate = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.is_domain)?
            .intersect(&self.held_floor)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(candidate.window_seconds)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        let sender = (self.ct_output)(request.sender_digest);
        if sender == (self.ct_output)([0; 32]) {
            return Err(Denial::InvalidDigest);
        }
        let score = candidate.score(request, self.is_domain)?;
        self.held_floor = candidate;
        self.last_now = now;
        self.buckets.retain(|b| b.expires_at > now);
        if let Some(bucket) = self.buckets.iter_mut().find(|b| b.sender == sender) {
            bucket.score = bucket.score.max(score).max(self.held_floor.mismatch_risk);
            return Ok(Verdict {
                score: bucket.score,
            });
        }
        // Only mismatches consume slots. Never evict a live sender for a new one.
        if score > 0.0 {
            if self.buckets.len() >= self.held_floor.max_senders {
                return Err(Denial::Capacity);
            }
            self.buckets.try_reserve(1).map_err(|_| Denial::Capacity)?;
            self.buckets.push(Bucket {
                sender,
                score,
                expires_at,
            });
        }
        Ok(Verdict { score })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(2),
    };
    const POLICY: Policy<'static> = Policy {
        partner_domains: &["partner.test", "relay.test"],
        mismatch_risk: 5.0,
        max_senders: 2,
        window_seconds: 10,
    };
    const CLEAN: Request<'static> = Request {
        binding: BINDING,
        sender_digest: [1; 32],
        from: &["\"Accounts Team\" <a+b@Example.TEST>"],
        reply_to: &[],
        return_path: &["<bounce@example.test>"],
    };
    const RISK: Request<'static> = Request {
        reply_to: &["help@outside.test"],
        ..CLEAN
    };

    type Guard = ReplyToMismatchGuard<bool, bool, Digest>;

    // Stand in for the host's URL parser and sealed principal adapters.
    fn guard(binding: Binding, policy: Policy<'_>) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            |&user, &admin, tenant| user && admin && tenant == 7,
            |name| {
                name == name.to_ascii_lowercase()
                    && name
                        .rsplit_once('.')
                        .is_some_and(|(_, tld)| tld.bytes().all(|b| b.is_ascii_alphabetic()))
            },
            |bytes| bytes,
        )
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            policy: Some(POLICY),
            evidence: Evidence::default(),
        }
    }

    fn score(g: &mut Guard, req: Request<'_>, policy: Policy<'_>, now: i64) -> Result<f64, Denial> {
        g.evaluate(
            &true,
            &true,
            req,
            Live {
                policy: Some(policy),
                ..live()
            },
            now,
        )
        .map(|v| v.score)
    }

    #[test]
    fn both_bindings_precede_even_a_latched_stop() -> Result<(), Denial> {
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = guard(BINDING, POLICY)?;
            let mut stop = live();
            stop.evidence.aborted = true;
            stop.policy = None;
            let wrong = Request {
                binding: foreign,
                ..CLEAN
            };
            let other = Live {
                binding: foreign,
                ..stop
            };
            assert_eq!(
                g.evaluate(&false, &false, wrong, stop, -1),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(score(&mut g, CLEAN, POLICY, 0), Ok(0.0));
            assert_eq!(g.evaluate(&false, &false, CLEAN, stop, -1), Err(Aborted));
            assert_eq!(
                g.evaluate(&true, &true, wrong, live(), 1),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.evaluate(&true, &true, CLEAN, other, 1),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(other), Err(InvalidBinding));
            assert_eq!(g.observe(live()), Err(Aborted));
        }
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(guard(bad, POLICY).err(), Some(InvalidBinding));
        }
        Ok(())
    }

    #[test]
    fn clockless_evidence_can_only_strengthen() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let mut stop = Live {
            policy: None,
            ..live()
        };
        stop.evidence.aborted = true;
        assert_eq!(g.observe(stop), Err(Aborted));
        stop.evidence.revoked = true;
        assert_eq!(g.observe(stop), Err(Revoked));
        stop.evidence.disabled = true;
        assert_eq!(g.observe(stop), Err(Revoked));
        stop.evidence.compromised = true;
        assert_eq!(g.observe(stop), Err(Compromised));
        stop.evidence.locked = true;
        assert_eq!(g.observe(stop), Err(Locked));
        stop.evidence.immutable = true;
        assert_eq!(g.observe(stop), Err(Immutable));
        stop.evidence.legal_hold = true;
        assert_eq!(g.observe(stop), Err(LegalHold));
        assert_eq!(g.observe(live()), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn forbidden_precedes_quarantine_policy_clock_and_message() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let mut bad = Live {
            policy: None,
            ..live()
        };
        let missing = Request {
            from: &[],
            sender_digest: [0; 32],
            ..CLEAN
        };
        for quarantine in [false, true] {
            bad.evidence.quarantined = quarantine;
            assert_eq!(g.observe(bad), Ok(()));
            assert_eq!(g.evaluate(&false, &true, missing, bad, -1), Err(Forbidden));
            assert_eq!(g.evaluate(&true, &false, missing, bad, -1), Err(Forbidden));
        }
        assert_eq!(g.evaluate(&true, &true, missing, bad, -1), Err(Quarantined));
        assert_eq!(score(&mut g, CLEAN, POLICY, 0), Ok(0.0));
        Ok(())
    }

    #[test]
    fn scoped_security_writer_requires_exact_sod_and_one_unconfined_role() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let mut perms = BTreeSet::from(["security.write".to_owned()]);
        let check = |scope, roles, reach, sod, permissions: &BTreeSet<String>| {
            require_security(7, scope, roles, reach, sod, permissions)
        };
        let local = Some(7);
        let sod = Some(&classes);
        assert!(check(local, 1, true, sod, &perms));
        for scope in [None, Some(8)] {
            assert!(!check(scope, 1, true, sod, &perms));
        }
        for roles in [0, 2, usize::MAX] {
            assert!(!check(local, roles, true, sod, &perms));
        }
        assert!(!check(local, 1, false, sod, &perms));
        assert!(!check(local, 1, true, None, &perms));
        for wrong in [
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            assert!(!require_security(7, local, 1, true, Some(&wrong), &perms));
        }
        assert!(!check(local, 1, true, sod, &BTreeSet::new()));
        for grant in [
            "users.impersonate",
            "system.config",
            "*",
            "security.write.other",
        ] {
            perms.insert(grant.to_owned());
            assert!(!check(local, 1, true, sod, &perms));
            perms.remove(grant);
        }
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            security,
            SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect()
        );
        assert!(check(local, 1, true, sod, &security));
    }

    #[test]
    fn independent_exact_destinations_and_no_from_bypass() -> Result<(), Denial> {
        for (reply, path, expected) in [
            ("Support <x@EXAMPLE.test>", "<x@example.test>", 0.0),
            ("x@PARTNER.test", "<x@relay.test>", 0.0),
            ("x@sub.partner.test", "<x@relay.test>", 5.0),
            ("x@partner.test", "<x@partner.test.evil.test>", 5.0),
            ("x@example.test", "<x@elsewhere.test>", 5.0),
            ("x@outside.test", "<x@outside.test>", MAX_SCORE),
        ] {
            let mut g = guard(BINDING, POLICY)?;
            let req = Request {
                reply_to: &[reply],
                return_path: &[path],
                ..CLEAN
            };
            assert_eq!(score(&mut g, req, POLICY, 0), Ok(expected));
        }
        let mut g = guard(BINDING, POLICY)?;
        let spoof = Request {
            from: &["finance@partner.test"],
            return_path: &["<x@partner.test>"],
            ..RISK
        };
        assert_eq!(score(&mut g, spoof, POLICY, 0), Ok(5.0));
        Ok(())
    }

    #[test]
    fn diagnostics_contain_only_scores_or_fixed_reasons() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let ok = g.evaluate(&true, &true, RISK, live(), 0);
        assert_eq!(format!("{ok:?}"), "Ok(Verdict { score: 5.0 })");
        let spoof = Request {
            reply_to: &["finance@example.test <x@outside.test>"],
            ..CLEAN
        };
        let denied = g.evaluate(&true, &true, spoof, live(), 1);
        assert_eq!(format!("{denied:?}"), "Err(InvalidHeader)");
        Ok(())
    }

    #[test]
    fn malformed_or_repeated_fields_never_create_history() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let duplicate = &["a@example.test", "a@example.test"];
        for req in [
            Request { from: &[], ..RISK },
            Request {
                from: duplicate,
                ..RISK
            },
            Request {
                reply_to: duplicate,
                ..RISK
            },
            Request {
                return_path: &[],
                ..RISK
            },
            Request {
                return_path: &["<a@example.test>", "<b@relay.test>"],
                ..RISK
            },
            Request {
                return_path: &["Admin <x@partner.test>"],
                ..RISK
            },
            Request {
                return_path: &["<>"],
                ..RISK
            },
        ] {
            assert_eq!(score(&mut g, req, POLICY, 4), Err(InvalidHeader));
        }
        for bad in [
            "",
            "a@x.test,b@y.test",
            "a@x.test <b@y.test>",
            "\"a@x.test\" <b@y.test>",
            "=?UTF-8?Q?a=40x.test?= <b@y.test>",
            "Group: a@x.test;",
            "a@x.test (b@y.test)",
            "a..b@x.test",
            ".a@x.test",
            "@partner.test",
            "a@@x.test",
            "x@-x.test",
            "x@x..test",
            "x@x.test.",
            "x@x",
            "x@127.0.0.1",
            "x@0x7f.1",
            "x@0177.1",
            "x@[::1]",
            "x@%70artner.test",
            "x@XN--pple-43d.test",
            "x@sub.xN--abc.test",
            "x@p\u{0430}rtner.test",
            "Payp\u{0430}l <x@partner.test>",
            "x@x.test\r\nBcc: z@y.test",
            "<x@x.test> tail",
            "x <x@x.test><z@y.test>",
            &"a".repeat(MAX_HEADER_BYTES + 1),
            &format!("a@{}.test", "b".repeat(64)),
            &format!("{}@x.test", "a".repeat(65)),
        ] {
            let fields = &[bad];
            for req in [
                Request {
                    from: fields,
                    ..RISK
                },
                Request {
                    reply_to: fields,
                    ..RISK
                },
            ] {
                assert_eq!(score(&mut g, req, POLICY, 4), Err(InvalidHeader));
            }
        }
        assert!(g.buckets.is_empty());
        assert_eq!(g.last_now, 0);
        Ok(())
    }

    #[test]
    fn controls_and_invisibles_are_rejected_before_trimming() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{034f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{202e}',
                '\u{2066}', '\u{200d}', '\u{3000}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let req = Request {
                from: &[&format!("{c}Team <a@example.test>")],
                ..CLEAN
            };
            assert_eq!(score(&mut g, req, POLICY, 0), Err(InvalidHeader));
            let req = Request {
                reply_to: &[&format!("a@partner.test{c}")],
                ..CLEAN
            };
            assert_eq!(score(&mut g, req, POLICY, 0), Err(InvalidHeader));
            let req = Request {
                return_path: &[&format!("<a@{c}example.test>")],
                ..CLEAN
            };
            assert_eq!(score(&mut g, req, POLICY, 0), Err(InvalidHeader));
        }
        Ok(())
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_after_partial_tightening() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let tight = Policy {
            partner_domains: &["PARTNER.test", "new.test"],
            mismatch_risk: 8.0,
            ..POLICY
        };
        assert_eq!(score(&mut g, RISK, tight, 2), Ok(8.0));
        let disjoint = Policy {
            partner_domains: &["relay.test", "new.test"],
            mismatch_risk: MAX_SCORE,
            max_senders: 1,
            ..POLICY
        };
        assert_eq!(score(&mut g, CLEAN, disjoint, 100), Err(InvalidPolicy));
        assert_eq!(g.last_now, 2);
        assert_eq!(g.buckets.len(), 1);
        assert_eq!(score(&mut g, CLEAN, POLICY, 3), Ok(8.0));
        let second = Request {
            sender_digest: [2; 32],
            reply_to: &["a@relay.test"],
            ..CLEAN
        };
        assert_eq!(score(&mut g, second, POLICY, 3), Ok(8.0));
        let third = Request {
            sender_digest: [3; 32],
            reply_to: &["a@partner.test"],
            ..CLEAN
        };
        assert_eq!(score(&mut g, third, POLICY, 3), Ok(0.0));
        Ok(())
    }

    #[test]
    fn invalid_policy_clock_and_zero_digest_cannot_pin_a_floor() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        for mismatch_risk in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, MAX_SCORE + 1.0] {
            let bad = Policy {
                mismatch_risk,
                ..POLICY
            };
            assert_eq!(score(&mut g, RISK, bad, 100), Err(InvalidPolicy));
        }
        for bad in [
            Policy {
                partner_domains: &[],
                ..POLICY
            },
            Policy {
                partner_domains: &["partner.test", "PARTNER.TEST"],
                ..POLICY
            },
            Policy {
                partner_domains: &["partner.test", "xn--abc.test"],
                ..POLICY
            },
            Policy {
                partner_domains: &["partner.test", "*.test"],
                ..POLICY
            },
            Policy {
                partner_domains: &["partner.test"; MAX_PARTNERS + 1],
                ..POLICY
            },
            Policy {
                max_senders: MAX_SENDERS + 1,
                ..POLICY
            },
            Policy {
                max_senders: 0,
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
                window_seconds: 1,
                ..POLICY
            },
        ] {
            assert_eq!(score(&mut g, RISK, bad, 100), Err(InvalidPolicy));
        }
        let tight = Policy {
            mismatch_risk: MAX_SCORE,
            partner_domains: &["relay.test"],
            ..POLICY
        };
        for now in [-1, i64::MIN, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(score(&mut g, RISK, tight, now), Err(InvalidClock));
        }
        let zero = Request {
            sender_digest: [0; 32],
            ..RISK
        };
        assert_eq!(score(&mut g, zero, tight, 100), Err(InvalidDigest));
        assert!(g.buckets.is_empty());
        assert_eq!(score(&mut g, RISK, POLICY, 1), Ok(5.0));
        assert_eq!(score(&mut g, RISK, tight, 0), Err(InvalidClock));
        assert_eq!(score(&mut g, CLEAN, POLICY, 2), Ok(5.0));
        Ok(())
    }

    #[test]
    fn sender_peaks_are_isolated_and_reclaimed_at_exact_expiry() -> Result<(), Denial> {
        let mut g = guard(BINDING, POLICY)?;
        let second = Request {
            sender_digest: [2; 32],
            ..CLEAN
        };
        let third = Request {
            sender_digest: [3; 32],
            ..RISK
        };
        assert_eq!(score(&mut g, RISK, POLICY, 0), Ok(5.0));
        assert_eq!(score(&mut g, second, POLICY, 1), Ok(0.0));
        assert_eq!(
            score(
                &mut g,
                Request {
                    sender_digest: [2; 32],
                    ..RISK
                },
                POLICY,
                2
            ),
            Ok(5.0)
        );
        let both = Request {
            return_path: &["<a@elsewhere.test>"],
            ..RISK
        };
        assert_eq!(score(&mut g, both, POLICY, 8), Ok(MAX_SCORE));
        assert_eq!(score(&mut g, CLEAN, POLICY, 9), Ok(MAX_SCORE));
        assert_eq!(score(&mut g, third, POLICY, 9), Err(Capacity));
        assert_eq!(score(&mut g, third, POLICY, 10), Ok(5.0));
        assert_eq!(score(&mut g, CLEAN, POLICY, 10), Ok(0.0));
        assert_eq!(score(&mut g, second, POLICY, 10), Ok(5.0));
        assert_eq!(score(&mut g, second, POLICY, 12), Ok(0.0));
        assert_eq!(score(&mut g, CLEAN, POLICY, 20), Ok(0.0));
        assert!(g.buckets.is_empty());
        Ok(())
    }
}
