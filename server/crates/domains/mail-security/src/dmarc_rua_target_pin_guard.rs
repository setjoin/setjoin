//! Offline RFC 7489 §§6.2, 7.1 admission for a complete rua/ruf inventory.
//! Enroll the policy owner and trusted public suffix lookup (including private
//! rules) independently of the job. Serialize attempts per domain generation
//! and preserve the clock, policy, stops and unexpired replay keys on restart.
//! Send only the checked snapshot, before its exclusive deadline. The caller
//! owns discovery, DNS evidence, SMTP route safety and failure-report redaction.
#![forbid(unsafe_code)]

pub use crate::dkim_key_bits_floor_guard::State;
use crate::dkim_key_length_floor_guard::Scope;
pub use crate::dmarc_rua_size_cap_guard::{Binding, MAX_REPORT_BYTES};
pub use crate::dmarc_rua_target_guard::{TxtAnswer, MAX_RECORD_BYTES, MAX_URIS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_ORGS: usize = 64;
const MAX_REPLAYS: usize = 1024;
type Pin = CtOutput<Sha256>;
type PublicSuffix = fn(&str) -> Option<&str>;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Combined across both tags, before deduplication.
    pub max_uris: usize,
    /// Ceiling for both advertised limits and complete encoded reports.
    pub max_report_bytes: u64,
    /// Local upper bound on the usable lifetime of a positive TXT answer.
    pub max_auth_age_secs: u32,
    pub allow_ruf: bool,
    /// Exact registrable domains, including local destinations if permitted.
    pub allowed_org_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
    /// Complete trusted TXT answer per distinct external host, no overrides.
    pub authorizations: &'a [TxtAnswer<'a>],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted evaluation identity and deadline, fixed across retries.
    pub evaluation_sha256: [u8; 32],
    pub expires_at: i64,
    /// Complete, unsplit tag values. None means absent.
    pub rua: Option<&'a str>,
    pub ruf: Option<&'a str>,
    /// Trusted upper bound across all encoded messages in the batch.
    pub wire_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Summary {
    pub uris: usize,
    pub external_hosts: usize,
    pub expires_at: i64,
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
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidDigest,
    Expired,
    Replay,
    Capacity,
    InvalidRecord,
    TooManyUris,
    InvalidUri,
    InvalidSize,
    ReportTooLarge,
    RufDisabled,
    OrgNotAllowed,
    Unauthorized,
}

// Mirror the security column of admin-identity's private PERM_CLASSES,
// including shared reads. The catalog test checks equality across crates.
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Reach and permissions aggregate across assignments. They must originate
    // from a single tenant role, without borrowing a second role's OU reach.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Checks user.domain_id() == Some(tenant), a nonzero session generation
    // and direct authority. The resource generation is independent.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

fn pin(digest: [u8; 32]) -> Result<Pin, Denial> {
    let value = Pin::new(digest.into());
    if value == Pin::new(Default::default()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(value)
}

// Validate before URL normalization. Only canonical DNS names are eligible,
// excluding all IP forms, escapes and non-ASCII or invisible characters.
fn organization(name: &str, suffix: PublicSuffix) -> Option<&str> {
    if name.len() > 253
        || !name.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(
                    tld,
                    "alt"
                        | "arpa"
                        | "cluster"
                        | "corp"
                        | "home"
                        | "internal"
                        | "intra"
                        | "intranet"
                        | "invalid"
                        | "lan"
                        | "local"
                        | "localdomain"
                        | "localnet"
                        | "onion"
                        | "private"
                        | "svc"
                )
        })
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
    {
        return None;
    }
    // Take exactly one label to the left of the prevailing public suffix.
    let public = suffix(name)?;
    let prefix = name.strip_suffix(public)?.strip_suffix('.')?;
    match prefix.rsplit_once('.') {
        Some((parent, _)) => name.strip_prefix(parent)?.strip_prefix('.'),
        None => Some(name),
    }
}

struct Floor {
    max_uris: usize,
    max_report_bytes: u64,
    max_auth_age_secs: u32,
    allow_ruf: bool,
    orgs: Vec<Pin>,
}

impl Floor {
    fn new(policy: Policy<'_>, suffix: PublicSuffix) -> Result<Self, Denial> {
        let domains = policy.allowed_org_domains;
        if !(1..=MAX_URIS).contains(&policy.max_uris)
            || !(1..=MAX_REPORT_BYTES).contains(&policy.max_report_bytes)
            || !(1..=0x7fff_ffff).contains(&policy.max_auth_age_secs)
            || !(1..=MAX_ORGS).contains(&domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut orgs = Vec::new();
        orgs.try_reserve(domains.len())
            .map_err(|_| Denial::Capacity)?;
        for &domain in domains {
            if organization(domain, suffix) != Some(domain) {
                return Err(Denial::InvalidPolicy);
            }
            let digest = pin(Sha256::digest(domain).into())?;
            if orgs.contains(&digest) {
                return Err(Denial::InvalidPolicy);
            }
            orgs.push(digest);
        }
        Ok(Self {
            max_uris: policy.max_uris,
            max_report_bytes: policy.max_report_bytes,
            max_auth_age_secs: policy.max_auth_age_secs,
            allow_ruf: policy.allow_ruf,
            orgs,
        })
    }

    fn intersect(&self, policy: Policy<'_>, suffix: PublicSuffix) -> Result<Self, Denial> {
        let mut next = Self::new(policy, suffix)?;
        next.orgs.retain(|org| self.orgs.contains(org));
        if next.orgs.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.max_uris = self.max_uris.min(next.max_uris);
        next.max_report_bytes = self.max_report_bytes.min(next.max_report_bytes);
        next.max_auth_age_secs = self.max_auth_age_secs.min(next.max_auth_age_secs);
        next.allow_ruf &= self.allow_ruf;
        Ok(next)
    }
}

pub struct DmarcRuaTargetPinGuard<'a> {
    binding: Binding,
    policy_domain: &'a str,
    policy_org: &'a str,
    suffix: PublicSuffix,
    terminal: State,
    held_floor: Floor,
    last_now: i64,
    replays: Vec<(Pin, i64)>,
}

impl<'a> DmarcRuaTargetPinGuard<'a> {
    /// Use the canonical domain where the policy was found, without the
    /// _dmarc prefix or root dot. Keep the PSL snapshot fixed per generation.
    pub fn new(
        binding: Binding,
        policy_domain: &'a str,
        policy: Policy<'_>,
        public_suffix: fn(&str) -> Option<&str>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.domain_id <= 0
            || binding.generation == Generation(0)
            || policy_domain.len() > 253 - "_dmarc.".len()
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            policy_domain,
            policy_org: organization(policy_domain, public_suffix).ok_or(Denial::InvalidBinding)?,
            suffix: public_suffix,
            terminal: State::Active,
            held_floor: Floor::new(policy, public_suffix)?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless authority updates. Quarantine is reversible and visible
    /// only through an authorized check.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let reason = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(reason)
    }

    /// Supply fresh sealed principals and trusted Unix seconds. A valid
    /// evaluation key is consumed even if a target or proof is rejected.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Summary, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.intersect(live.policy, self.suffix)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Commit trusted evidence independently of the untrusted inventory.
        self.held_floor = floor;
        self.last_now = now;
        self.replays.retain(|(_, end)| *end > now);
        let key = pin(request.evaluation_sha256)?;
        if request.expires_at <= now || jiff::Timestamp::from_second(request.expires_at).is_err() {
            return Err(Denial::Expired);
        }
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, request.expires_at));
        self.check_targets(request, live.authorizations, now)
    }

    fn check_targets(
        &self,
        request: Request<'_>,
        answers: &[TxtAnswer<'_>],
        now: i64,
    ) -> Result<Summary, Denial> {
        let floor = &self.held_floor;
        let bytes = request
            .rua
            .map_or(0, str::len)
            .checked_add(request.ruf.map_or(0, str::len));
        if !matches!(bytes, Some(1..=MAX_RECORD_BYTES)) {
            return Err(Denial::InvalidRecord);
        }
        if request.ruf.is_some() && !floor.allow_ruf {
            return Err(Denial::RufDisabled);
        }
        if request.wire_bytes == 0 {
            return Err(Denial::InvalidSize);
        }
        if request.wire_bytes > floor.max_report_bytes {
            return Err(Denial::ReportTooLarge);
        }
        let mut uris = 0usize;
        let mut external = Vec::new();
        external
            .try_reserve(floor.max_uris)
            .map_err(|_| Denial::Capacity)?;
        for list in [request.rua, request.ruf].into_iter().flatten() {
            for entry in list.split(',') {
                uris = uris
                    .checked_add(1)
                    .filter(|&n| n <= floor.max_uris)
                    .ok_or(Denial::TooManyUris)?;
                // Only literal spaces may pad a list item. Never trim controls.
                let (host, limit) = parse_uri(entry.trim_matches(' '), floor.max_report_bytes)?;
                if request.wire_bytes > limit {
                    return Err(Denial::ReportTooLarge);
                }
                let org = organization(host, self.suffix).ok_or(Denial::InvalidUri)?;
                if !floor.orgs.contains(&pin(Sha256::digest(org).into())?) {
                    return Err(Denial::OrgNotAllowed);
                }
                if org != self.policy_org && !external.contains(&host) {
                    external.push(host);
                }
            }
        }
        // Exact cardinality plus a match for every distinct host excludes
        // surplus, ambiguous and duplicate answers, even across tag kinds.
        if answers.len() != external.len() {
            return Err(Denial::Unauthorized);
        }
        let mut expires_at = request.expires_at;
        for host in &external {
            let answer = answers
                .iter()
                .find(|answer| {
                    answer.owner.len() <= 254
                        && answer
                            .owner
                            .strip_prefix(self.policy_domain)
                            .and_then(|s| s.strip_prefix("._report._dmarc."))
                            .and_then(|s| s.strip_suffix('.'))
                            == Some(*host)
                })
                .ok_or(Denial::Unauthorized)?;
            if !matches!(answer.records, ["v=DMARC1" | "v=DMARC1;"])
                || !(0..=now).contains(&answer.observed_at)
                || !(1..=0x7fff_ffff).contains(&answer.ttl_secs)
            {
                return Err(Denial::Unauthorized);
            }
            let ttl = answer.ttl_secs.min(floor.max_auth_age_secs);
            let expiry = answer
                .observed_at
                .checked_add(i64::from(ttl))
                .filter(|&end| now < end)
                .ok_or(Denial::Unauthorized)?;
            expires_at = expires_at.min(expiry);
        }
        Ok(Summary {
            uris,
            external_hosts: external.len(),
            expires_at,
        })
    }
}

// Same restricted mailbox profile as dmarc_rua_target_guard. Never decode
// percent escapes, URI headers or alternate address spellings.
fn parse_uri(uri: &str, ceiling: u64) -> Result<(&str, u64), Denial> {
    let rest = uri.strip_prefix("mailto:").ok_or(Denial::InvalidUri)?;
    let (mailbox, limit) = match rest.split_once('!') {
        Some((mailbox, size)) => (mailbox, size_limit(size, ceiling)?),
        None => (rest, ceiling),
    };
    let (local, host) = mailbox.split_once('@').ok_or(Denial::InvalidUri)?;
    if mailbox.len() > 254
        || local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_+-".contains(&b))
        })
    {
        return Err(Denial::InvalidUri);
    }
    Ok((host, limit))
}

fn size_limit(value: &str, ceiling: u64) -> Result<u64, Denial> {
    let mut chars = value.chars();
    let (digits, factor) = match chars.next_back() {
        Some('k' | 'K') => (chars.as_str(), 1 << 10),
        Some('m' | 'M') => (chars.as_str(), 1 << 20),
        Some('g' | 'G') => (chars.as_str(), 1 << 30),
        Some('t' | 'T') => (chars.as_str(), 1 << 40),
        Some(c) if c.is_ascii_digit() => (value, 1),
        _ => return Err(Denial::InvalidSize),
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidSize);
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|&n| (1..=ceiling).contains(&n))
        .ok_or(Denial::InvalidSize)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(7),
    };
    const POLICY: Policy<'static> = Policy {
        max_uris: 3,
        max_report_bytes: 1 << 20,
        max_auth_age_secs: 120,
        allow_ruf: true,
        allowed_org_domains: &["sender.test", "collector.co.uk"],
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        authorizations: &[],
    };
    const LOCAL: &str = "mailto:reports+tag@mx.sender.test";
    const REMOTE: &str = "mailto:reports@mx.collector.co.uk!1K";
    const TXT: TxtAnswer<'static> = TxtAnswer {
        owner: "mail.sender.test._report._dmarc.mx.collector.co.uk.",
        records: &["v=DMARC1;"],
        observed_at: 1,
        ttl_secs: 60,
    };
    const EXTERNAL: Live<'static> = Live {
        authorizations: &[TXT],
        ..LIVE
    };

    fn suffix(name: &str) -> Option<&str> {
        ["co.uk", "test"].into_iter().find(|s| name.ends_with(s))
    }

    fn guard() -> Result<DmarcRuaTargetPinGuard<'static>, Denial> {
        DmarcRuaTargetPinGuard::new(BINDING, "mail.sender.test", POLICY, suffix)
    }

    fn request(key: u8, rua: &str) -> Request<'_> {
        Request {
            binding: BINDING,
            evaluation_sha256: [key; 32],
            expires_at: 100,
            rua: Some(rua),
            ruf: None,
            wire_bytes: 1024,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn binding_precedes_even_the_strongest_latch() -> Result<(), Denial> {
        let mut g = guard()?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                DmarcRuaTargetPinGuard::new(binding, "sender.test", POLICY, suffix),
                Err(InvalidBinding)
            ));
        }
        let stop = Live {
            state: State::LegalHold,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let foreign = Request {
                binding,
                ..request(1, LOCAL)
            };
            assert_eq!(g.check_with(stop, foreign, 0, allow), Err(InvalidBinding));
            assert_eq!(
                g.check_with(Live { binding, ..stop }, request(1, LOCAL), 0, allow),
                Err(InvalidBinding)
            );
            g.observe(BINDING, State::Active)?;
        }
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(
                g.check_with(Live { state, ..LIVE }, request(0, ""), i64::MAX, |_| Err(
                    Forbidden
                )),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
            if state == State::Compromised {
                assert_eq!(g.observe(BINDING, State::Revoked), Err(Compromised));
            }
        }
        let other = Binding {
            tenant_id: 2,
            ..BINDING
        };
        assert_eq!(g.observe(other, State::Active), Err(InvalidBinding));
        assert_eq!(
            g.check_with(
                LIVE,
                Request {
                    binding: other,
                    ..request(1, LOCAL)
                },
                1,
                allow
            ),
            Err(InvalidBinding)
        );
        Ok(())
    }

    #[test]
    fn authorization_hides_quarantine_and_precedes_all_admission_checks() -> Result<(), Denial> {
        let mut g = guard()?;
        let bad = Policy {
            max_uris: 0,
            ..POLICY
        };
        for state in [State::Quarantined, State::Active] {
            let live = Live {
                state,
                policy: bad,
                ..LIVE
            };
            assert_eq!(
                g.check_with(live, request(0, ""), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let paused = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(
            g.check_with(paused, request(1, LOCAL), 1, allow),
            Err(Quarantined)
        );
        assert_eq!(g.check_with(LIVE, request(1, LOCAL), 0, allow)?.uris, 1);
        Ok(())
    }

    #[test]
    fn security_catalog_and_single_local_role() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let catalog: BTreeSet<_> = source
            .split_once("];")
            .unwrap()
            .0
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(p, _)| p.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            catalog,
            SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect()
        );
        let classes = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let grants = BTreeSet::from(["mail.security".to_owned()]);
        let good = Some(&classes);
        let check = |scope, roles, reach, sod, perms: &BTreeSet<String>, global| {
            require_security(1, scope, roles, reach, sod, perms, global)
        };
        for perms in [&grants, &catalog] {
            assert_eq!(check(Some(1), 1, true, good, perms, false), Ok(()));
        }
        for (scope, roles, reach, sod, global) in [
            (None, 1, true, good, false),
            (Some(2), 1, true, good, false),
            (Some(1), 0, true, good, false),
            (Some(1), 2, true, good, false),
            (Some(1), 1, false, good, false),
            (Some(1), 1, true, None, false),
            (Some(1), 1, true, Some(&mixed), false),
            (Some(1), 1, true, good, true),
        ] {
            assert_eq!(
                check(scope, roles, reach, sod, &grants, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(Some(1), 1, true, good, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "queue.read",
            "audit.read",
            "mail.security.extra",
        ] {
            let mut perms = grants.clone();
            perms.insert(extra.to_owned());
            assert_eq!(check(Some(1), 1, true, good, &perms, false), Err(Forbidden));
        }
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_even_after_a_denial() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Policy {
            max_uris: 1,
            max_report_bytes: 1024,
            max_auth_age_secs: 3,
            allow_ruf: false,
            allowed_org_domains: &["collector.co.uk"],
        };
        assert_eq!(
            g.check_with(
                Live {
                    policy: tight,
                    ..LIVE
                },
                request(1, LOCAL),
                1,
                allow
            ),
            Err(OrgNotAllowed)
        );
        assert_eq!(
            g.check_with(LIVE, request(2, LOCAL), 1, allow),
            Err(OrgNotAllowed)
        );
        let both = Request {
            ruf: Some(REMOTE),
            ..request(3, REMOTE)
        };
        assert_eq!(g.check_with(EXTERNAL, both, 1, allow), Err(RufDisabled));
        assert_eq!(
            g.check_with(
                EXTERNAL,
                request(4, &format!("{REMOTE},{REMOTE}")),
                1,
                allow
            ),
            Err(TooManyUris)
        );
        assert_eq!(
            g.check_with(
                EXTERNAL,
                request(5, "mailto:a@mx.collector.co.uk!1025"),
                1,
                allow
            ),
            Err(InvalidSize)
        );
        assert_eq!(
            g.check_with(EXTERNAL, request(6, REMOTE), 3, allow)?
                .expires_at,
            4
        );
        assert_eq!(
            g.check_with(EXTERNAL, request(7, REMOTE), 4, allow),
            Err(Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn disjoint_invalid_and_bad_clock_snapshots_leave_all_fences_intact() -> Result<(), Denial> {
        let mut g = guard()?;
        let local = Policy {
            allowed_org_domains: &["sender.test"],
            ..POLICY
        };
        let job = Request {
            expires_at: 5,
            ..request(1, LOCAL)
        };
        let _ = g.check_with(
            Live {
                policy: local,
                ..LIVE
            },
            job,
            1,
            allow,
        )?;
        let tight = Policy {
            max_uris: 1,
            allow_ruf: false,
            ..POLICY
        };
        for policy in [
            Policy {
                allowed_org_domains: &["collector.co.uk"],
                ..tight
            },
            Policy {
                allowed_org_domains: &[],
                ..tight
            },
            Policy {
                allowed_org_domains: &["sender.test", "sender.test"],
                ..tight
            },
            Policy {
                allowed_org_domains: &["mx.sender.test"],
                ..tight
            },
            Policy {
                allowed_org_domains: &["co.uk"],
                ..tight
            },
            Policy {
                max_uris: MAX_URIS + 1,
                ..tight
            },
            Policy {
                max_report_bytes: 0,
                ..tight
            },
            Policy {
                max_auth_age_secs: 0,
                ..tight
            },
        ] {
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, request(2, LOCAL), 6, allow),
                Err(InvalidPolicy)
            );
        }
        for (now, denial) in [
            (-1, InvalidClock),
            (i64::MAX, InvalidClock),
            (0, ClockRegression),
        ] {
            assert_eq!(
                g.check_with(
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    request(2, LOCAL),
                    now,
                    allow
                ),
                Err(denial)
            );
        }
        assert_eq!(g.check_with(LIVE, job, 2, allow), Err(Replay));
        let both = Request {
            ruf: Some("mailto:f@sender.test"),
            ..request(2, LOCAL)
        };
        assert_eq!(g.check_with(LIVE, both, 2, allow)?.uris, 2);
        assert_eq!(
            g.check_with(EXTERNAL, request(3, REMOTE), 2, allow),
            Err(OrgNotAllowed)
        );
        Ok(())
    }

    #[test]
    fn proof_is_for_exact_policy_and_destination_hosts_across_both_tags() -> Result<(), Denial> {
        let mut g = guard()?;
        let list = format!("{LOCAL}, {REMOTE}");
        let both = Request {
            ruf: Some("mailto:f@mx.collector.co.uk"),
            ..request(1, &list)
        };
        let summary = g.check_with(EXTERNAL, both, 1, allow)?;
        assert_eq!(
            summary,
            Summary {
                uris: 3,
                external_hosts: 1,
                expires_at: 61
            }
        );
        assert_eq!(
            format!("{summary:?}"),
            "Summary { uris: 3, external_hosts: 1, expires_at: 61 }"
        );
        let failure = Request {
            rua: None,
            ruf: Some(REMOTE),
            ..request(2, LOCAL)
        };
        assert_eq!(g.check_with(LIVE, failure, 1, allow), Err(Unauthorized));
        let two = Request {
            ruf: Some("mailto:f@other.collector.co.uk"),
            ..request(3, REMOTE)
        };
        assert_eq!(
            g.check_with(
                Live {
                    authorizations: &[TXT, TXT],
                    ..LIVE
                },
                two,
                1,
                allow
            ),
            Err(Unauthorized)
        );
        let other = TxtAnswer {
            owner: "mail.sender.test._report._dmarc.other.collector.co.uk.",
            ttl_secs: 5,
            ..TXT
        };
        let two = Request {
            evaluation_sha256: [4; 32],
            ..two
        };
        assert_eq!(
            g.check_with(
                Live {
                    authorizations: &[other, TXT],
                    ..LIVE
                },
                two,
                1,
                allow
            )?
            .expires_at,
            6
        );
        for answer in [
            TxtAnswer {
                owner: "sender.test._report._dmarc.mx.collector.co.uk.",
                ..TXT
            },
            TxtAnswer {
                owner: "mail.sender.test._report._dmarc.collector.co.uk.",
                ..TXT
            },
            TxtAnswer {
                owner: "mail.sender.test._report._dmarc.mx.collector.co.uk",
                ..TXT
            },
            TxtAnswer {
                records: &["v=DMARC1", "v=DMARC1"],
                ..TXT
            },
            TxtAnswer {
                records: &["v=DMARC1;rua=mailto:a@other.test"],
                ..TXT
            },
            TxtAnswer {
                observed_at: 2,
                ..TXT
            },
            TxtAnswer {
                observed_at: -1,
                ..TXT
            },
            TxtAnswer { ttl_secs: 0, ..TXT },
        ] {
            let live = Live {
                authorizations: &[answer],
                ..LIVE
            };
            let result = guard()?.check_with(live, request(1, REMOTE), 1, allow);
            assert_eq!(format!("{result:?}"), "Err(Unauthorized)");
        }
        assert_eq!(
            g.check_with(EXTERNAL, request(5, REMOTE), 61, allow),
            Err(Unauthorized)
        );
        Ok(())
    }

    #[test]
    fn strict_mailto_binary_sizes_and_combined_bounds() -> Result<(), Denial> {
        let mut g = guard()?;
        let rua = format!("{LOCAL}!1m, {LOCAL}!1024");
        assert_eq!(g.check_with(LIVE, request(1, &rua), 0, allow)?.uris, 2);
        assert_eq!(
            g.check_with(
                LIVE,
                Request {
                    ruf: Some(&rua),
                    ..request(2, &rua)
                },
                0,
                allow
            ),
            Err(TooManyUris)
        );
        assert_eq!(
            g.check_with(LIVE, request(3, &format!("{LOCAL}!1023")), 0, allow),
            Err(ReportTooLarge)
        );
        let oversized = " ".repeat(MAX_RECORD_BYTES);
        assert_eq!(
            g.check_with(
                LIVE,
                Request {
                    ruf: Some(&oversized),
                    ..request(4, LOCAL)
                },
                0,
                allow
            ),
            Err(InvalidRecord)
        );
        for size in [
            "",
            "0",
            "0k",
            "-0.0",
            "+1024",
            "1 m",
            "2kb",
            "1!2",
            "2M",
            "16777216t",
            "18446744073709551616",
        ] {
            assert_eq!(size_limit(size, POLICY.max_report_bytes), Err(InvalidSize));
        }
        for uri in [
            "",
            "https://sender.test",
            "mailto:a@sender.test,",
            "mailto://a@sender.test",
            "mailto:a..b@sender.test",
            "mailto:a@b@sender.test",
            "mailto:a%0a@sender.test",
            "mailto:a@sender.test?bcc=b",
            "mailto:a@sender.test#x",
            "mailto:a@127.1",
            "mailto:a@[::1]",
            "mailto:a@co.uk",
            "mailto:a@sender.test.",
            "mailto:a@a..test",
            "mailto:a@localhost.sender.test",
            "mailto:a@metadata.sender.test",
            "mailto:a@othersender.test",
            "mailto:a@sender.test.other.test",
            "mailto:a@unknown.tld",
        ] {
            assert!(guard()?
                .check_with(LIVE, request(1, uri), 0, allow)
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_invisible_characters_before_normalization() -> Result<(), Denial> {
        for bad in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for uri in [
                format!("{bad}{LOCAL}"),
                format!("mailto:a{bad}@sender.test"),
                format!("mailto:a@sen{bad}der.test"),
                format!("{LOCAL}!1k{bad}"),
            ] {
                assert!(guard()?
                    .check_with(LIVE, request(1, &uri), 0, allow)
                    .is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn one_shot_attempts_are_isolated_and_expired_entries_reclaimed() -> Result<(), Denial> {
        let mut g = guard()?;
        assert_eq!(
            g.check_with(LIVE, request(0, LOCAL), 0, allow),
            Err(InvalidDigest)
        );
        for expires_at in [0, i64::MAX] {
            assert_eq!(
                g.check_with(
                    LIVE,
                    Request {
                        expires_at,
                        ..request(1, LOCAL)
                    },
                    0,
                    allow
                ),
                Err(Expired)
            );
        }
        assert_eq!(
            g.check_with(LIVE, request(1, ""), 0, allow),
            Err(InvalidRecord)
        );
        assert_eq!(g.check_with(LIVE, request(1, LOCAL), 0, allow), Err(Replay));
        let short = Request {
            expires_at: 1,
            ..request(2, LOCAL)
        };
        assert_eq!(g.check_with(LIVE, short, 0, allow)?.expires_at, 1);
        for n in 2..MAX_REPLAYS {
            let digest = Sha256::digest(n.to_be_bytes()).into();
            let _ = g.check_with(
                LIVE,
                Request {
                    evaluation_sha256: digest,
                    ..request(3, LOCAL)
                },
                0,
                allow,
            )?;
        }
        assert_eq!(
            g.check_with(LIVE, request(3, LOCAL), 0, allow),
            Err(Capacity)
        );
        assert_eq!(g.check_with(LIVE, request(3, LOCAL), 1, allow)?.uris, 1);
        assert_eq!(g.check_with(LIVE, request(1, LOCAL), 1, allow), Err(Replay));
        Ok(())
    }
}
