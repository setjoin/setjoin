//! SP-initiated SAML 2.0 Web SSO after pinned issuer, signature and audience
//! verification. Use `oidc_logout_uri_pin_provider!` for sealed principals,
//! SHA-256, CtOutput comparisons and canonical HTTPS validation.
//!
//! Serialize one guard per registration generation with trusted Unix seconds.
//! Before granting access, atomically consume the browser transaction and ID
//! in shared storage. Preserve live burns, clock, policy and terminal evidence
//! across restarts and replicas. Never log projections or expose denial details.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::saml_relay_state_pin_guard::{
    Binding, RelayStateProvider as LifetimeProvider, State,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::IpAddr;

pub const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
pub const MAX_LIFETIME_SECS: i64 = 300;
pub const MAX_SKEW_SECS: i64 = 60;
pub const MAX_RECIPIENTS: usize = 32;
pub const MAX_ENTRIES: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Unauthorized,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidPolicy,
    InvalidTime,
    InvalidAssertion,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Exact registered assertion consumer service URLs.
    pub recipients: &'a [&'a str],
    pub max_lifetime_secs: i64,
    pub clock_skew_secs: i64,
    pub max_entries: usize,
    /// Additional to the mandatory signature on the assertion itself.
    pub require_signed_response: bool,
}

impl<'a> Policy<'a> {
    pub const fn new(recipients: &'a [&'a str]) -> Self {
        Self {
            recipients,
            max_lifetime_secs: MAX_LIFETIME_SECS,
            clock_skew_secs: 30,
            max_entries: MAX_ENTRIES,
            require_signed_response: true,
        }
    }

    fn validate(self, provider: &impl LifetimeProvider) -> Result<(), Denial> {
        if !(1..=MAX_LIFETIME_SECS).contains(&self.max_lifetime_secs)
            || !(0..=MAX_SKEW_SECS).contains(&self.clock_skew_secs)
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
            || !(1..=MAX_RECIPIENTS).contains(&self.recipients.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &url) in self.recipients.iter().enumerate() {
            if !valid_acs(provider, url)
                || self.recipients.iter().take(index).any(|&old| old == url)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Trusted registration, actual ACS route and outstanding browser request.
/// Pin the exact signed element's XML ID digest independently at verification.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
    pub acs_url: &'a str,
    pub request_id: &'a str,
    pub assertion_id_sha256: Hash,
}

/// Project every SubjectConfirmation. Web SSO bearer data must omit NotBefore.
#[derive(Clone, Copy)]
pub struct SubjectConfirmation<'a> {
    pub method: &'a str,
    pub recipient: &'a str,
    pub in_response_to: &'a str,
    pub not_before: Option<i64>,
    pub not_on_or_after: i64,
}

/// Project only the signed Assertion, resolving NameID to a sealed local
/// subject upstream. Require both Conditions timestamps without defaults.
#[derive(Clone, Copy)]
pub struct VerifiedAssertion<'a> {
    pub subject: (ActorId, Generation),
    pub assertion_id: &'a str,
    pub not_before: i64,
    pub not_on_or_after: i64,
    pub confirmations: &'a [SubjectConfirmation<'a>],
}

/// Binding comes from the verification context. Supply None for any failed
/// verification, ambiguous XML, missing required fields or multiple assertions.
/// A missing optional response signature is distinct from a failed signature.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub destination: &'a str,
    pub in_response_to: &'a str,
    pub response_signature_verified: bool,
    pub assertion: Option<VerifiedAssertion<'a>>,
}

fn authorize<P: LifetimeProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<(ActorId, Generation), Denial> {
    // The host checks user.domain_id() == Some(tenant) on the sealed user.
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    let auth = provider.authority(user, admin);
    // The host supplies classes only for admin.sod_enforced(). A second
    // assignment must never lend its OU or domain reach to identity.write.
    if auth.user != auth.admin
        || auth.user.1 == Generation(0)
        || auth.admin_scope != Some(tenant)
        || auth.roles != 1
        || !auth.unconfined
        || auth.global_any
        || auth
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || auth.permissions.len() > SECURITY_PERMISSIONS.len()
        || !auth.permissions.contains(WRITE)
        || auth.permissions.contains("users.impersonate")
        || auth
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Unauthorized);
    }
    Ok(auth.user)
}

// Match the RelayState guard's native public unicast profile before the
// adapter checks url::Host::parse and byte-exact URL serialization.
fn public_address(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18 | 19, ..]
                )
        }
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn valid_acs(provider: &impl LifetimeProvider, raw: &str) -> bool {
    if raw.len() > 2048 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some((host, path)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    let valid_host = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        v6.parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| public_address(ip.into()))
    } else if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        public_address(ip.into())
    } else {
        host.contains('.')
            && !host.contains([':', '@', '%', '\\'])
            && host != "home.arpa"
            && ![
                ".localhost",
                ".local",
                ".internal",
                ".home.arpa",
                ".lan",
                ".localdomain",
            ]
            .iter()
            .any(|suffix| host.ends_with(suffix))
    };
    valid_host
        && !path.starts_with('/')
        && !path.contains("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        && provider.canonical_https(raw)
}

fn id_digest(provider: &impl LifetimeProvider, value: &str) -> Result<Hash, Denial> {
    let mut bytes = value.bytes();
    if value.len() > 512
        || !bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(Denial::InvalidAssertion);
    }
    let digest = provider.sha256(value);
    if provider.ct_eq(digest, ZERO) {
        return Err(Denial::InvalidAssertion);
    }
    Ok(digest)
}

struct Floor<'a> {
    recipients: Vec<&'a str>,
    max_lifetime_secs: i64,
    clock_skew_secs: i64,
    max_entries: usize,
    require_signed_response: bool,
}

struct Spent {
    digest: Hash,
    until: i64,
}

pub struct SamlAssertionLifetimeGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    terminal: State,
    held_floor: Floor<'a>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a, P: LifetimeProvider> SamlAssertionLifetimeGuard<'a, P> {
    pub fn new(binding: Binding<'a>, policy: Policy<'a>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !(1..=256).contains(&binding.sp_id.len())
            || !binding
                .sp_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\\')
        {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(&provider)?;
        let mut recipients = Vec::new();
        recipients
            .try_reserve_exact(policy.recipients.len())
            .map_err(|_| Denial::Capacity)?;
        recipients.extend_from_slice(policy.recipients);
        Ok(Self {
            binding,
            provider,
            terminal: State::Active,
            held_floor: Floor {
                recipients,
                max_lifetime_secs: policy.max_lifetime_secs,
                clock_skew_secs: policy.clock_skew_secs,
                max_entries: policy.max_entries,
                require_signed_response: policy.require_signed_response,
            },
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless authoritative observations can only raise terminal priority.
    /// Quarantine is transient and visible only after authorization.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        })
    }

    fn refresh(&mut self, policy: Policy<'_>, now: i64) -> Result<(), Denial> {
        policy.validate(&self.provider)?;
        let floor = &mut self.held_floor;
        if !floor
            .recipients
            .iter()
            .any(|url| policy.recipients.contains(url))
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }

        // Commit the complete intersection even if the assertion later fails.
        // Never shorten an existing burn when skew or capacity drops.
        floor
            .recipients
            .retain(|url| policy.recipients.contains(url));
        floor.max_lifetime_secs = floor.max_lifetime_secs.min(policy.max_lifetime_secs);
        floor.clock_skew_secs = floor.clock_skew_secs.min(policy.clock_skew_secs);
        floor.max_entries = floor.max_entries.min(policy.max_entries);
        floor.require_signed_response |= policy.require_signed_response;
        self.last_now = now;
        self.spent.retain(|entry| now < entry.until);
        Ok(())
    }

    fn deadline(
        &self,
        assertion: &VerifiedAssertion<'_>,
        bearer_end: i64,
        now: i64,
    ) -> Result<i64, Denial> {
        let start = assertion.not_before;
        let end = assertion.not_on_or_after;
        let lifetime = end.checked_sub(start).ok_or(Denial::InvalidTime)?;
        let skew = self.held_floor.clock_skew_secs;
        let latest_start = now.checked_add(skew).ok_or(Denial::InvalidTime)?;
        let until = end.checked_add(skew).ok_or(Denial::InvalidTime)?;
        let bearer_until = bearer_end.checked_add(skew).ok_or(Denial::InvalidTime)?;
        if !(0..=latest_start).contains(&start)
            || !(1..=self.held_floor.max_lifetime_secs).contains(&lifetime)
            || bearer_end <= start
            || until > MAX_UNIX_SECONDS
            || bearer_until > MAX_UNIX_SECONDS
            || now >= until.min(bearer_until)
        {
            return Err(Denial::InvalidTime);
        }
        Ok(until)
    }

    /// Admit and burn once for this tenant, SP and generation. A denied
    /// assertion never spends a new ID or evicts another live assertion.
    pub fn consume(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        let owner = authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let refreshed = self.refresh(live.policy, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        refreshed?;

        let assertion = request.assertion.ok_or(Denial::InvalidAssertion)?;
        let [bearer] = assertion.confirmations else {
            return Err(Denial::InvalidAssertion);
        };
        if assertion.subject != owner
            || (self.held_floor.require_signed_response && !request.response_signature_verified)
            || bearer.method != BEARER
            || bearer.not_before.is_some()
            || !self.held_floor.recipients.contains(&live.acs_url)
            || request.destination != live.acs_url
            || bearer.recipient != live.acs_url
        {
            return Err(Denial::InvalidAssertion);
        }

        let p = &self.provider;
        let expected = id_digest(p, live.request_id)?;
        let response = id_digest(p, request.in_response_to)?;
        let confirmation = id_digest(p, bearer.in_response_to)?;
        let digest = id_digest(p, assertion.assertion_id)?;
        if p.ct_eq(live.assertion_id_sha256, ZERO)
            | !p.ct_eq(digest, live.assertion_id_sha256)
            | !p.ct_eq(expected, response)
            | !p.ct_eq(expected, confirmation)
        {
            return Err(Denial::InvalidAssertion);
        }
        let until = self.deadline(&assertion, bearer.not_on_or_after, now)?;
        let mut replay = false;
        for entry in &self.spent {
            replay |= p.ct_eq(entry.digest, digest);
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= self.held_floor.max_entries {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent { digest, until });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use std::collections::BTreeSet;
    use Denial::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        sp_id: "urn:example:sp",
        generation: Generation(4),
    };
    const ACS: &str = "https://sp.example/acs";
    const OTHER: &str = "https://sp.example/other";
    const POLICY: Policy<'static> = Policy {
        clock_skew_secs: 10,
        require_signed_response: false,
        ..Policy::new(&[ACS, OTHER])
    };
    const BEARER_DATA: SubjectConfirmation<'static> = SubjectConfirmation {
        method: BEARER,
        recipient: ACS,
        in_response_to: "_request",
        not_before: None,
        not_on_or_after: 180,
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if value == "_zero" {
                return ZERO;
            }
            // This contracts helper hashes the ASCII XML ID subset verbatim.
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            crate::oauth_dpop_proof_provider!(@uri raw)
        }
    }

    impl JarProvider for Checks {
        type User = Option<i64>;

        fn require_direct_user(&self, user: &Self::User, tenant_id: i64) -> bool {
            *user == Some(tenant_id)
        }
    }

    type Owner = (ActorId, Generation);

    fn owner() -> Owner {
        (ActorId::new(5).unwrap(), Generation(3))
    }

    struct Admin {
        user: Owner,
        admin: Owner,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        global: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            user: owner(),
            admin: owner(),
            scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    impl LifetimeProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, _: &Self::User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: admin.user,
                admin: admin.admin,
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                global_any: admin.global,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
            }
        }
    }

    type Guard = SamlAssertionLifetimeGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, Checks).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            state: State::Active,
            policy: POLICY,
            acs_url: ACS,
            request_id: BEARER_DATA.in_response_to,
            assertion_id_sha256: Checks.sha256("_first"),
        }
    }

    fn assertion() -> VerifiedAssertion<'static> {
        VerifiedAssertion {
            subject: owner(),
            assertion_id: "_first",
            not_before: 100,
            not_on_or_after: 200,
            confirmations: &[BEARER_DATA],
        }
    }

    fn request(assertion: VerifiedAssertion<'_>) -> Request<'_> {
        Request {
            binding: BINDING,
            destination: ACS,
            in_response_to: BEARER_DATA.in_response_to,
            response_signature_verified: true,
            assertion: Some(assertion),
        }
    }

    fn consume(g: &mut Guard, l: Live<'_>, r: Request<'_>, now: i64) -> Result<(), Denial> {
        g.consume(&Some(7), &admin(), &l, &r, now)
    }

    #[test]
    fn foreign_bindings_cannot_observe_or_change_any_latch() {
        for foreign in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                sp_id: "urn:example:SP",
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut l = live();
            let mut r = request(assertion());
            r.binding = foreign;
            for state in [State::Quarantined, State::LegalHold] {
                l.state = state;
                assert_eq!(consume(&mut g, l, r, -1), Err(InvalidBinding));
            }
            assert_eq!(g.observe(foreign, State::LegalHold), Err(InvalidBinding));
            l.binding = foreign;
            assert_eq!(
                consume(&mut g, l, request(assertion()), 100),
                Err(InvalidBinding)
            );
            assert_eq!(consume(&mut g, live(), request(assertion()), 100), Ok(()));
            assert_eq!(g.observe(BINDING, State::Compromised), Err(Compromised));
            assert_eq!(consume(&mut g, live(), r, 100), Err(InvalidBinding));
            assert_eq!(g.observe(foreign, State::Active), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_observations_escalate_even_on_unauthorized_requests() {
        let mut g = guard();
        assert_eq!(g.observe(BINDING, State::Quarantined), Ok(()));
        let mut l = live();
        l.policy.max_entries = 0;
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Revoked, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            l.state = state;
            assert_eq!(
                g.consume(&None, &admin(), &l, &request(assertion()), i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(denial));
            assert_eq!(
                consume(&mut g, live(), request(assertion()), 100),
                Err(denial)
            );
        }
    }

    #[test]
    fn authorize_before_quarantine_policy_time_size_and_inventory() {
        let mut g = guard();
        let r = request(assertion());
        let mut l = live();
        l.policy.max_entries = 1;
        assert_eq!(consume(&mut g, l, r, 100), Ok(()));
        assert_eq!(g.consume(&None, &admin(), &l, &r, 100), Err(Unauthorized));
        l.policy.max_entries = 0;
        let oversized = "a".repeat(513);
        let bad = Request {
            in_response_to: &oversized,
            ..r
        };
        assert_eq!(
            g.consume(&Some(8), &admin(), &l, &bad, -1),
            Err(Unauthorized)
        );
        l.state = State::Quarantined;
        let zero = (owner().0, Generation(0));
        for invalid in [
            Admin {
                user: zero,
                admin: zero,
                ..admin()
            },
            Admin {
                admin: (owner().0, Generation(5)),
                ..admin()
            },
            Admin {
                admin: (ActorId::new(9).unwrap(), owner().1),
                ..admin()
            },
            Admin {
                scope: Some(8),
                ..admin()
            },
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["audit".into()])),
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["security".into(), "audit".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::new(),
                ..admin()
            },
        ] {
            assert_eq!(
                g.consume(&Some(7), &invalid, &l, &bad, -1),
                Err(Unauthorized)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "identity.write.extra",
            "unknown",
        ] {
            let mut invalid = admin();
            invalid.permissions.insert(extra.into());
            assert_eq!(
                g.consume(&Some(7), &invalid, &l, &bad, -1),
                Err(Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, l, bad, -1), Err(Quarantined));
        assert_eq!(consume(&mut g, live(), r, 100), Err(Replay));
    }

    #[test]
    fn complete_security_class_is_an_eligible_subset() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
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
        let all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_eq!(
            guard().consume(&Some(7), &all, &live(), &request(assertion()), 100),
            Ok(())
        );
    }

    #[test]
    fn skew_inclusive_start_exclusive_conditions_and_bearer_expiry() {
        for (skew, bearer_end, first, end) in [
            (0, 180, 100, 180),
            (10, 180, 90, 190),
            (10, 220, 90, 210),
            (MAX_SKEW_SECS, 200, 40, 260),
        ] {
            let l = Live {
                policy: Policy {
                    clock_skew_secs: skew,
                    ..POLICY
                },
                ..live()
            };
            let confirmations = [SubjectConfirmation {
                not_on_or_after: bearer_end,
                ..BEARER_DATA
            }];
            let r = request(VerifiedAssertion {
                confirmations: &confirmations,
                ..assertion()
            });
            for (now, expected) in [
                (first - 1, Err(InvalidTime)),
                (first, Ok(())),
                (end - 1, Ok(())),
                (end, Err(InvalidTime)),
            ] {
                let mut g = Guard::new(BINDING, l.policy, Checks).unwrap();
                assert_eq!(consume(&mut g, l, r, now), expected);
            }
        }
    }

    #[test]
    fn malformed_windows_and_overflow_never_burn() {
        let mut g = guard();
        for (start, end, bearer_end) in [
            (-1, 150, 120),
            (100, 100, 120),
            (100, 99, 120),
            (100, 401, 120),
            (100, 200, 100),
            (100, 200, -1),
            (i64::MIN, i64::MAX, 120),
            (100, i64::MAX, 120),
            (100, 200, i64::MAX),
        ] {
            let confirmations = [SubjectConfirmation {
                not_on_or_after: bearer_end,
                ..BEARER_DATA
            }];
            let a = VerifiedAssertion {
                not_before: start,
                not_on_or_after: end,
                confirmations: &confirmations,
                ..assertion()
            };
            assert_eq!(consume(&mut g, live(), request(a), 100), Err(InvalidTime));
        }
        let exact = VerifiedAssertion {
            not_on_or_after: 400,
            ..assertion()
        };
        assert_eq!(consume(&mut g, live(), request(exact), 100), Ok(()));
    }

    #[test]
    fn bearer_must_be_unique_correlated_and_bound_to_the_route() {
        let mut g = guard();
        let r = request(assertion());
        for bad in [
            Request {
                assertion: None,
                ..r
            },
            Request {
                destination: OTHER,
                ..r
            },
            Request {
                in_response_to: "_Request",
                ..r
            },
            Request {
                in_response_to: "",
                ..r
            },
            request(VerifiedAssertion {
                subject: (owner().0, Generation(4)),
                ..assertion()
            }),
            request(VerifiedAssertion {
                confirmations: &[],
                ..assertion()
            }),
            request(VerifiedAssertion {
                confirmations: &[BEARER_DATA, BEARER_DATA],
                ..assertion()
            }),
        ] {
            assert_eq!(consume(&mut g, live(), bad, 100), Err(InvalidAssertion));
        }
        for bad in [
            SubjectConfirmation {
                method: "bearer",
                ..BEARER_DATA
            },
            SubjectConfirmation {
                recipient: OTHER,
                ..BEARER_DATA
            },
            SubjectConfirmation {
                recipient: "https://sp.example/acs/",
                ..BEARER_DATA
            },
            SubjectConfirmation {
                in_response_to: "_Request",
                ..BEARER_DATA
            },
            SubjectConfirmation {
                in_response_to: "",
                ..BEARER_DATA
            },
            SubjectConfirmation {
                not_before: Some(100),
                ..BEARER_DATA
            },
        ] {
            let a = VerifiedAssertion {
                confirmations: &[bad],
                ..assertion()
            };
            assert_eq!(
                consume(&mut g, live(), request(a), 100),
                Err(InvalidAssertion)
            );
        }
        for l in [
            Live {
                request_id: "_Request",
                ..live()
            },
            Live {
                acs_url: OTHER,
                ..live()
            },
            Live {
                assertion_id_sha256: ZERO,
                ..live()
            },
            Live {
                assertion_id_sha256: Checks.sha256("_other"),
                ..live()
            },
        ] {
            assert_eq!(consume(&mut g, l, r, 100), Err(InvalidAssertion));
        }
        assert_eq!(consume(&mut g, live(), r, 100), Ok(()));
    }

    #[test]
    fn invalid_and_zero_ids_fail_even_when_all_sources_agree() {
        let mut g = guard();
        for bad in [
            "",
            "-0.0",
            "1id",
            "x:y",
            "_zero",
            "x\u{c}",
            "x\u{a0}",
            "x\u{34f}",
            "x\u{115f}",
            "x\u{1160}",
            "x\u{3164}",
            "x\u{ffa0}",
            "x\u{fe00}",
            "x\u{fe0f}",
            "x\u{e0100}",
            "x\u{e01ef}",
            &"x".repeat(513),
        ] {
            let a = VerifiedAssertion {
                assertion_id: bad,
                ..assertion()
            };
            let l = Live {
                assertion_id_sha256: Checks.sha256(bad),
                ..live()
            };
            assert_eq!(consume(&mut g, l, request(a), 100), Err(InvalidAssertion));

            let confirmations = [SubjectConfirmation {
                in_response_to: bad,
                ..BEARER_DATA
            }];
            let r = Request {
                in_response_to: bad,
                ..request(VerifiedAssertion {
                    confirmations: &confirmations,
                    ..assertion()
                })
            };
            let l = Live {
                request_id: bad,
                ..live()
            };
            assert_eq!(consume(&mut g, l, r, 100), Err(InvalidAssertion));
        }
        assert!(g.spent.is_empty());
    }

    #[test]
    fn only_bounded_registrations_and_canonical_acs_pins() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                sp_id: "",
                ..BINDING
            },
            Binding {
                sp_id: "urn:example:sp\u{115f}",
                ..BINDING
            },
            Binding {
                sp_id: &"x".repeat(257),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SamlAssertionLifetimeGuard::new(binding, POLICY, Checks),
                Err(InvalidBinding)
            ));
        }
        for bad in [
            "http://sp.example/acs",
            "https://sp.example/../acs",
            "https://sp.example//acs",
            "https://sp.example/acs#x",
            "https://sp.example/acs?x",
            "https://sp.example/%0c",
            "https://sp.example/\u{c}",
            "https://sp.example/\u{fe0f}",
            "https://sp.example/\u{2002}",
            "https://sp.example/\u{3164}",
            "https://sp.example/\u{e0100}",
            "https://sp.example:443/acs",
            "https://user@sp.example/acs",
            "https://sp.internal/acs",
            "https://sp..example/acs",
            "https://0x7f.1/acs",
            "https://[::1]/acs",
            "https://[::ffff:808:808]/acs",
        ] {
            let pins = [bad];
            let policy = Policy::new(&pins);
            assert!(matches!(
                SamlAssertionLifetimeGuard::new(BINDING, policy, Checks),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn quarantine_preserves_signed_response_requirement() {
        let mut g = guard();
        let mut paused = live();
        paused.state = State::Quarantined;
        paused.policy.require_signed_response = true;
        let signed = request(assertion());
        let unsigned = Request {
            response_signature_verified: false,
            ..signed
        };
        assert_eq!(consume(&mut g, paused, signed, 100), Err(Quarantined));
        assert_eq!(
            consume(&mut g, live(), unsigned, 101),
            Err(InvalidAssertion)
        );
        assert_eq!(consume(&mut g, live(), signed, 101), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_after_a_refusal() {
        let mut g = guard();
        let tight = Policy {
            recipients: &[ACS],
            max_lifetime_secs: 100,
            clock_skew_secs: 0,
            max_entries: 1,
            require_signed_response: true,
        };
        let l = Live {
            policy: tight,
            ..live()
        };
        let unsigned = Request {
            response_signature_verified: false,
            ..request(assertion())
        };
        assert_eq!(consume(&mut g, l, unsigned, 99), Err(InvalidAssertion));
        assert_eq!(consume(&mut g, live(), unsigned, 99), Err(InvalidAssertion));
        assert_eq!(
            consume(&mut g, live(), request(assertion()), 99),
            Err(InvalidTime)
        );
        let long = VerifiedAssertion {
            not_on_or_after: 201,
            ..assertion()
        };
        assert_eq!(
            consume(&mut g, live(), request(long), 100),
            Err(InvalidTime)
        );

        let other = Live {
            acs_url: OTHER,
            ..live()
        };
        let data = [SubjectConfirmation {
            recipient: OTHER,
            ..BEARER_DATA
        }];
        let a = VerifiedAssertion {
            confirmations: &data,
            ..assertion()
        };
        let r = Request {
            destination: OTHER,
            ..request(a)
        };
        assert_eq!(consume(&mut g, other, r, 100), Err(InvalidAssertion));
        assert_eq!(consume(&mut g, live(), request(assertion()), 100), Ok(()));
        let next = VerifiedAssertion {
            assertion_id: "_second",
            ..assertion()
        };
        let l = Live {
            assertion_id_sha256: Checks.sha256("_second"),
            ..live()
        };
        assert_eq!(consume(&mut g, l, request(next), 100), Err(Capacity));
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_bad_clock_commit_nothing() {
        let mut g = guard();
        let r = request(assertion());
        let base = Policy {
            recipients: &[ACS],
            ..POLICY
        };
        let l = Live {
            policy: base,
            ..live()
        };
        assert_eq!(consume(&mut g, l, r, 100), Ok(()));
        let tight = Policy {
            max_lifetime_secs: 1,
            max_entries: 1,
            clock_skew_secs: 0,
            require_signed_response: true,
            ..POLICY
        };
        // OTHER was provisioned and is valid alone, but was already removed.
        let disjoint = Policy {
            recipients: &[OTHER],
            ..tight
        };
        assert!(Guard::new(BINDING, disjoint, Checks).is_ok());
        for policy in [
            disjoint,
            Policy {
                recipients: &[],
                ..tight
            },
            Policy {
                recipients: &[ACS, ACS],
                ..tight
            },
            Policy {
                recipients: &[ACS, "invalid"],
                ..tight
            },
            Policy {
                max_lifetime_secs: 0,
                ..tight
            },
            Policy {
                max_lifetime_secs: i64::MAX,
                ..tight
            },
            Policy {
                clock_skew_secs: -1,
                ..tight
            },
            Policy {
                clock_skew_secs: MAX_SKEW_SECS + 1,
                ..tight
            },
            Policy {
                max_entries: 0,
                ..tight
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..tight
            },
        ] {
            assert_eq!(
                consume(&mut g, Live { policy, ..l }, r, 500),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                consume(&mut g, Live { policy: tight, ..l }, r, now),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.recipients, [ACS]);
        assert_eq!(g.held_floor.max_entries, base.max_entries);
        assert_eq!(g.held_floor.max_lifetime_secs, base.max_lifetime_secs);
        assert_eq!(g.held_floor.clock_skew_secs, base.clock_skew_secs);
        assert!(!g.held_floor.require_signed_response);
        assert_eq!(consume(&mut g, l, r, 100), Err(Replay));
    }

    #[test]
    fn epoch_burn_follows_the_assertion_across_requests_within_one_binding() {
        let mut g = guard();
        let a = VerifiedAssertion {
            not_before: 0,
            ..assertion()
        };
        assert_eq!(consume(&mut g, live(), request(a), -1), Err(InvalidTime));
        assert_eq!(consume(&mut g, live(), request(a), 0), Ok(()));

        let mut l = Live {
            request_id: "_fresh",
            ..live()
        };
        let data = [SubjectConfirmation {
            in_response_to: l.request_id,
            ..BEARER_DATA
        }];
        let mut r = request(VerifiedAssertion {
            confirmations: &data,
            ..a
        });
        r.in_response_to = l.request_id;
        assert_eq!(consume(&mut g, l, r, 1), Err(Replay));

        l.binding.sp_id = "urn:example:second";
        r.binding = l.binding;
        let mut other = Guard::new(l.binding, POLICY, Checks).unwrap();
        assert_eq!(consume(&mut other, l, r, 1), Ok(()));
        assert_eq!(consume(&mut g, live(), request(a), 1), Err(Replay));
    }

    #[test]
    fn burns_are_per_id_and_survive_skew_tightening_until_original_expiry() {
        let mut g = guard();
        let mut l = live();
        l.policy.max_entries = 2;
        let first = request(assertion());
        assert_eq!(consume(&mut g, l, first, 100), Ok(()));
        assert_eq!(consume(&mut g, l, first, 100), Err(Replay));

        let renewed = VerifiedAssertion {
            not_before: 100,
            not_on_or_after: 300,
            confirmations: &[SubjectConfirmation {
                not_on_or_after: 300,
                ..BEARER_DATA
            }],
            ..assertion()
        };
        let second = VerifiedAssertion {
            assertion_id: "_second",
            ..renewed
        };
        let another = Live {
            assertion_id_sha256: Checks.sha256("_second"),
            ..l
        };
        assert_eq!(consume(&mut g, another, request(second), 101), Ok(()));
        l.policy.clock_skew_secs = 0;
        assert_eq!(consume(&mut g, l, request(renewed), 209), Err(Replay));
        let third = VerifiedAssertion {
            assertion_id: "_third",
            ..renewed
        };
        let next = Live {
            assertion_id_sha256: Checks.sha256("_third"),
            ..l
        };
        assert_eq!(consume(&mut g, next, request(third), 209), Err(Capacity));
        assert_eq!(consume(&mut g, next, request(third), 210), Ok(()));
        assert_eq!(consume(&mut g, another, request(second), 210), Err(Replay));
        assert_eq!(consume(&mut g, l, request(renewed), 209), Err(InvalidTime));
        assert_eq!(g.spent.len(), 2);
    }
}
