//! SAML subject admission after signature, issuer, audience, request and
//! conditions verification. Project the same signed assertion throughout.
//! The IdP must issue non-reassignable pairwise values for persistent IDs.
//! Syntax alone cannot establish that property. Never link accounts by email.
//!
//! Serialize checks and observations per registration generation. Replicas
//! and restarts require shared durable replay, lifecycle, clock and policy
//! state. Never log inputs or expose internal denial distinctions to peers.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{LogoutUriProvider as NameIdProvider, State};
use super::saml_assertion_window_guard::MAX_WINDOW_SECONDS;
use setjoin_contracts::ids::Generation;
use std::net::IpAddr;

pub const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
pub const EMAIL_ADDRESS: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
pub const UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
pub const MAX_NAME_ID_BYTES: usize = 256;
pub const MAX_ENTRIES: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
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
    InvalidNameId,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    /// Registered IdP entity ID, also the exact NameQualifier pin.
    pub idp_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_formats: &'a [&'a str],
    pub require_immutable: bool,
    pub max_name_id_bytes: usize,
    /// Exclusive age limit measured from the signed IssueInstant.
    pub max_age_seconds: i64,
    pub max_entries: usize,
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self {
            allowed_formats: &[PERSISTENT],
            require_immutable: true,
            max_name_id_bytes: MAX_NAME_ID_BYTES,
            max_age_seconds: 300,
            max_entries: MAX_ENTRIES,
        }
    }
}

/// Authoritative policy and independently pinned SHA-256 of the canonical
/// signed assertion. Never copy the pin from the incoming projection.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
    pub assertion_sha256: Hash,
}

#[derive(Clone, Copy)]
pub struct NameId<'a> {
    pub format: &'a str,
    pub name_qualifier: &'a str,
    pub sp_name_qualifier: &'a str,
    pub value: &'a str,
}

/// Supply all NameIDs from the single verified Subject, without trimming,
/// defaulting absent attributes or decoding the value a second time. Reject
/// ambiguous XML and SPProvidedID upstream. Times are signed Unix seconds.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub assertion_sha256: Hash,
    pub issued_at: i64,
    pub not_on_or_after: i64,
    pub name_ids: &'a [NameId<'a>],
}

fn authorize<P: NameIdProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<(), Denial> {
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    // The adapter exposes classes only for admin.sod_enforced(). Match the
    // actor and session generation independently of the IdP generation.
    let auth = provider.authority(user, admin);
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
    Ok(())
}

// Entity IDs are compared as registered, never dereferenced or normalized.
fn valid_entity(provider: &impl NameIdProvider, raw: &str) -> bool {
    if !(1..=1024).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if let Some(urn) = raw.strip_prefix("urn:") {
        return urn.split_once(':').is_some_and(|(ns, name)| {
            (2..=32).contains(&ns.len())
                && !ns.starts_with('-')
                && !ns.ends_with('-')
                && ns.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~:/".contains(&b))
        });
    }
    let Some((authority, _)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    // Refuse mapped literals before the host adapter calls url::Host::parse.
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, _)) = rest.split_once(']') else {
            return false;
        };
        if !host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip == ip.to_canonical())
        {
            return false;
        }
    }
    provider.canonical_https(raw)
}

const PERSISTENT_BIT: u8 = 1;
fn format_bit(urn: &str) -> Option<u8> {
    match urn {
        PERSISTENT => Some(PERSISTENT_BIT),
        EMAIL_ADDRESS => Some(2),
        UNSPECIFIED => Some(4),
        _ => None,
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    formats: u8,
    require_immutable: bool,
    max_name_id_bytes: usize,
    max_age_seconds: i64,
    max_entries: usize,
}

impl Floor {
    fn from_policy(policy: Policy<'_>) -> Result<Self, Denial> {
        if !(1..=3).contains(&policy.allowed_formats.len())
            || !(1..=MAX_NAME_ID_BYTES).contains(&policy.max_name_id_bytes)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.max_age_seconds)
            || !(1..=MAX_ENTRIES).contains(&policy.max_entries)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut formats = 0;
        for urn in policy.allowed_formats {
            let bit = format_bit(urn).ok_or(Denial::InvalidPolicy)?;
            if formats & bit != 0 {
                return Err(Denial::InvalidPolicy);
            }
            formats |= bit;
        }
        if policy.require_immutable {
            formats &= PERSISTENT_BIT;
            if formats == 0 {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self {
            formats,
            require_immutable: policy.require_immutable,
            max_name_id_bytes: policy.max_name_id_bytes,
            max_age_seconds: policy.max_age_seconds,
            max_entries: policy.max_entries,
        })
    }

    fn intersect(self, policy: Policy<'_>) -> Result<Self, Denial> {
        let live = Self::from_policy(policy)?;
        let formats = self.formats & live.formats;
        if formats == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            formats,
            require_immutable: self.require_immutable || live.require_immutable,
            max_name_id_bytes: self.max_name_id_bytes.min(live.max_name_id_bytes),
            max_age_seconds: self.max_age_seconds.min(live.max_age_seconds),
            max_entries: self.max_entries.min(live.max_entries),
        })
    }

    fn accepts(self, id: &NameId<'_>) -> bool {
        let Some(bit) = format_bit(id.format) else {
            return false;
        };
        if self.formats & bit == 0
            || (self.require_immutable && id.format != PERSISTENT)
            || !(1..=self.max_name_id_bytes).contains(&id.value.len())
        {
            return false;
        }
        // A persistent label cannot turn an email, escaped address or URI
        // into an opaque ID. Use the same token subset for legacy unspecified.
        if id.format != EMAIL_ADDRESS {
            return id
                .value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b));
        }
        // Explicit legacy opt-in only. Limit addresses to ASCII dot-atoms.
        let Some((local, domain)) = id.value.split_once('@') else {
            return false;
        };
        local.len() <= 64
            && local.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
            })
            && domain.contains('.')
            && domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }
}

struct Spent {
    digest: Hash,
    issued_at: i64,
    not_on_or_after: i64,
}

impl Spent {
    // A tighter age limit shortens existing slots too. The clock watermark
    // and held floor prevent a reclaimed assertion from becoming valid again.
    fn valid_at(&self, now: i64, max_age: i64) -> bool {
        self.issued_at >= 0
            && self.not_on_or_after <= MAX_UNIX_SECONDS
            && now < self.not_on_or_after
            && now
                .checked_sub(self.issued_at)
                .is_some_and(|age| (0..max_age).contains(&age))
    }
}

/// Use the host's `oidc_logout_uri_pin_provider!` for sealed tenant-local
/// principals, SHA-256 CtOutput equality and canonical HTTPS checks.
pub struct SamlNameIdFormatPinGuard<'a, P> {
    binding: Binding<'a>,
    sp_entity_id: &'a str,
    provider: P,
    terminal: State,
    held_floor: Floor,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a, P: NameIdProvider> SamlNameIdFormatPinGuard<'a, P> {
    /// Pin both qualifiers for the lifetime of this IdP generation.
    pub fn new(
        binding: Binding<'a>,
        sp_entity_id: &'a str,
        policy: Policy<'_>,
        provider: P,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !valid_entity(&provider, binding.idp_id)
            || !valid_entity(&provider, sp_entity_id)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            sp_entity_id,
            provider,
            terminal: State::Active,
            held_floor: Floor::from_policy(policy)?,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Import trusted lifecycle evidence without a clock, policy or request.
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

    fn refresh(&mut self, policy: Policy<'_>, now: i64) -> Result<Floor, Denial> {
        let floor = self.held_floor.intersect(policy)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        self.held_floor = floor;
        self.last_now = now;
        self.spent
            .retain(|entry| entry.valid_at(now, floor.max_age_seconds));
        Ok(floor)
    }

    /// Sample trusted Unix seconds under the registration lock. Commit a
    /// valid tightening even if the accompanying assertion is later refused.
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
        authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let floor = self.refresh(live.policy, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = floor?;

        let p = &self.provider;
        let digest = request.assertion_sha256;
        if p.ct_eq(live.assertion_sha256, ZERO)
            | p.ct_eq(digest, ZERO)
            | !p.ct_eq(live.assertion_sha256, digest)
        {
            return Err(Denial::InvalidAssertion);
        }
        let [id] = request.name_ids else {
            return Err(Denial::InvalidNameId);
        };
        if id.name_qualifier != self.binding.idp_id
            || id.sp_name_qualifier != self.sp_entity_id
            || !floor.accepts(id)
        {
            return Err(Denial::InvalidNameId);
        }
        let candidate = Spent {
            digest,
            issued_at: request.issued_at,
            not_on_or_after: request.not_on_or_after,
        };
        if !candidate.valid_at(now, floor.max_age_seconds) {
            return Err(Denial::InvalidTime);
        }

        let mut replay = false;
        for entry in &self.spent {
            replay |= p.ct_eq(entry.digest, digest);
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= floor.max_entries {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(candidate);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use setjoin_contracts::ids::ActorId;
    use std::cell::Cell;
    use std::collections::BTreeSet;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        idp_id: "urn:example:idp",
        generation: Generation(9),
    };
    const SP: &str = "https://sp.example/metadata";
    const POLICY: Policy<'static> = Policy {
        allowed_formats: &[PERSISTENT, EMAIL_ADDRESS, UNSPECIFIED],
        require_immutable: false,
        max_name_id_bytes: MAX_NAME_ID_BYTES,
        max_age_seconds: 300,
        max_entries: MAX_ENTRIES,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        assertion_sha256: [1; 32],
    };
    const ID: NameId<'static> = NameId {
        format: PERSISTENT,
        name_qualifier: BINDING.idp_id,
        sp_name_qualifier: SP,
        value: "pW5k_72-aQx9",
    };
    const EMAIL: NameId<'static> = NameId {
        format: EMAIL_ADDRESS,
        value: "example@id.example",
        ..ID
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        assertion_sha256: LIVE.assertion_sha256,
        issued_at: 0,
        not_on_or_after: 100,
        name_ids: &[ID],
    };

    #[derive(Default)]
    struct Checks {
        comparisons: Cell<usize>,
    }

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            self.comparisons.set(self.comparisons.get() + 1);
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            crate::oauth_dpop_proof_provider!(@uri raw)
        }
    }

    struct User {
        direct_domain: Option<i64>,
        actor: ActorId,
        generation: Generation,
    }

    fn user() -> User {
        User {
            direct_domain: Some(7),
            actor: ActorId::new(17).unwrap(),
            generation: Generation(3),
        }
    }

    impl JarProvider for Checks {
        type User = User;

        fn require_direct_user(&self, user: &User, tenant_id: i64) -> bool {
            user.direct_domain == Some(tenant_id)
        }
    }

    struct Admin {
        actor: ActorId,
        generation: Generation,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        global: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            actor: user().actor,
            generation: user().generation,
            scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    impl NameIdProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, user: &User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: (user.actor, user.generation),
                admin: (admin.actor, admin.generation),
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                global_any: admin.global,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
            }
        }
    }

    type Guard = SamlNameIdFormatPinGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, SP, POLICY, Checks::default()).unwrap()
    }

    fn consume(
        g: &mut Guard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.consume(&user(), &admin(), &live, &request, now)
    }

    fn subject(g: &mut Guard, id: NameId<'_>) -> Result<(), Denial> {
        consume(
            g,
            LIVE,
            Request {
                name_ids: &[id],
                ..FIRST
            },
            0,
        )
    }

    #[test]
    fn provisioning_requires_a_valid_generation_and_exact_entity_pins() {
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
                idp_id: "",
                ..BINDING
            },
            Binding {
                idp_id: "urn:example:idp\u{fe0f}",
                ..BINDING
            },
            Binding {
                idp_id: "https://[::ffff:192.0.2.1]/",
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, SP, POLICY, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
        for sp in [
            "",
            "urn:bad",
            "https://SP.example/",
            "https://sp.example/\u{c}",
        ] {
            assert!(matches!(
                Guard::new(BINDING, sp, POLICY, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn mismatched_bindings_neither_reveal_nor_change_state() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
            Binding {
                idp_id: "urn:example:IdP",
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..FIRST };
            let held = Live {
                state: State::LegalHold,
                ..LIVE
            };
            assert_eq!(
                g.observe(binding, State::Revoked),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                consume(&mut g, held, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                consume(&mut g, Live { binding, ..held }, FIRST, 0),
                Err(Denial::InvalidBinding)
            );
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                consume(&mut g, quarantine, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Revoked));
            assert_eq!(
                consume(&mut g, held, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.observe(binding, State::LegalHold),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_evidence_escalates_without_authority_policy_or_clock() {
        let mut g = guard();
        let denied = User {
            direct_domain: None,
            ..user()
        };
        for (state, denial) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let live = Live {
                state,
                policy: Policy {
                    max_entries: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.consume(&denied, &admin(), &live, &FIRST, i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(denial));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(BINDING, State::Compromised),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Compromised));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let bad = Live {
            policy: Policy {
                max_entries: 0,
                ..POLICY
            },
            ..LIVE
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..bad
        };
        let empty = Request {
            name_ids: &[],
            ..FIRST
        };
        for direct_domain in [None, Some(8)] {
            let other = User {
                direct_domain,
                ..user()
            };
            assert_eq!(
                g.consume(&other, &admin(), &bad, &empty, -1),
                Err(Denial::Unauthorized)
            );
        }
        let zero = User {
            generation: Generation(0),
            ..user()
        };
        let zero_admin = Admin {
            generation: Generation(0),
            ..admin()
        };
        assert_eq!(
            g.consume(&zero, &zero_admin, &LIVE, &FIRST, 0),
            Err(Denial::Unauthorized)
        );
        for invalid in [
            Admin {
                actor: ActorId::new(18).unwrap(),
                ..admin()
            },
            Admin {
                generation: BINDING.generation,
                ..admin()
            },
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                scope: Some(8),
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
                global: true,
                ..admin()
            },
            Admin {
                unconfined: false,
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
                permissions: BTreeSet::from(["security.write".into()]),
                ..admin()
            },
        ] {
            for live in [quarantine, bad, LIVE] {
                assert_eq!(
                    g.consume(&user(), &invalid, &live, &empty, -1),
                    Err(Denial::Unauthorized)
                );
            }
        }
        for permission in ["users.impersonate", "audit.read", "identity.write.extra"] {
            let mut invalid = admin();
            invalid.permissions.insert(permission.into());
            assert_eq!(
                g.consume(&user(), &invalid, &LIVE, &FIRST, 0),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(
            consume(&mut g, quarantine, empty, -1),
            Err(Denial::Quarantined)
        );
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
    }

    #[test]
    fn full_security_subset_and_distinct_resource_generation_are_valid() {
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
        assert_ne!(user().generation, BINDING.generation);
        assert_eq!(guard().consume(&user(), &all, &LIVE, &FIRST, 0), Ok(()));
    }

    #[test]
    fn exact_formats_and_immutable_profile() {
        for format in [
            "",
            "persistent",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:Persistent",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent ",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified:extra",
        ] {
            assert_eq!(
                subject(&mut guard(), NameId { format, ..ID }),
                Err(Denial::InvalidNameId)
            );
        }
        for id in [
            EMAIL,
            NameId {
                format: UNSPECIFIED,
                ..ID
            },
        ] {
            assert_eq!(subject(&mut guard(), id), Ok(()));
            let mut strict = Guard::new(BINDING, SP, Policy::default(), Checks::default()).unwrap();
            assert_eq!(subject(&mut strict, id), Err(Denial::InvalidNameId));
            assert_eq!(subject(&mut strict, ID), Ok(()));
        }
        for value in [
            "",
            " ",
            EMAIL.value,
            "example%40id.example",
            "mailto:example",
            "x\\y",
        ] {
            assert_eq!(
                subject(&mut guard(), NameId { value, ..ID }),
                Err(Denial::InvalidNameId)
            );
        }
        for value in [
            "a@@b.example",
            "@b.example",
            "a..b@c.example",
            "x@y.",
            ID.value,
        ] {
            assert_eq!(
                subject(&mut guard(), NameId { value, ..EMAIL }),
                Err(Denial::InvalidNameId)
            );
        }
        let maximum = "x".repeat(MAX_NAME_ID_BYTES);
        assert_eq!(
            subject(
                &mut guard(),
                NameId {
                    value: &maximum,
                    ..ID
                }
            ),
            Ok(())
        );
        let oversized = "x".repeat(MAX_NAME_ID_BYTES + 1);
        assert_eq!(
            subject(
                &mut guard(),
                NameId {
                    value: &oversized,
                    ..ID
                }
            ),
            Err(Denial::InvalidNameId)
        );
    }

    #[test]
    fn exactly_one_subject_with_both_registered_qualifiers() {
        let mut g = guard();
        for name_ids in [&[][..], &[ID, ID], &[EMAIL, ID]] {
            assert_eq!(
                consume(&mut g, LIVE, Request { name_ids, ..FIRST }, 0),
                Err(Denial::InvalidNameId)
            );
        }
        for id in [
            NameId {
                name_qualifier: "",
                ..ID
            },
            NameId {
                sp_name_qualifier: "",
                ..ID
            },
            NameId {
                name_qualifier: "urn:example:IdP",
                ..ID
            },
            NameId {
                sp_name_qualifier: "https://sp.example/metadata/",
                ..ID
            },
            NameId {
                name_qualifier: SP,
                sp_name_qualifier: BINDING.idp_id,
                ..ID
            },
        ] {
            assert_eq!(subject(&mut g, id), Err(Denial::InvalidNameId));
        }
        assert_eq!(subject(&mut g, ID), Ok(()));
    }

    #[test]
    fn invisible_characters_are_never_trimmed_or_normalized() {
        let mut g = guard();
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("abc{c}xyz");
            let email = format!("a{c}@id.example");
            let format = format!("{PERSISTENT}{c}");
            let idp = format!("{}{c}", BINDING.idp_id);
            let sp = format!("{SP}{c}");
            for id in [
                NameId {
                    value: &value,
                    ..ID
                },
                NameId {
                    value: &email,
                    ..EMAIL
                },
                NameId {
                    format: &format,
                    ..ID
                },
                NameId {
                    name_qualifier: &idp,
                    ..ID
                },
                NameId {
                    sp_name_qualifier: &sp,
                    ..ID
                },
            ] {
                assert_eq!(subject(&mut g, id), Err(Denial::InvalidNameId));
            }
        }
        assert!(g.spent.is_empty());
    }

    #[test]
    fn digest_pin_and_projection_are_both_nonzero_and_match_in_full() {
        let mut g = guard();
        let mut altered = LIVE.assertion_sha256;
        altered[31] ^= 1;
        for (pin, digest) in [
            (ZERO, ZERO),
            (ZERO, altered),
            (altered, ZERO),
            (LIVE.assertion_sha256, altered),
        ] {
            let live = Live {
                assertion_sha256: pin,
                ..LIVE
            };
            let request = Request {
                assertion_sha256: digest,
                ..FIRST
            };
            g.provider.comparisons.set(0);
            assert_eq!(
                consume(&mut g, live, request, 0),
                Err(Denial::InvalidAssertion)
            );
            assert_eq!(g.provider.comparisons.get(), 3);
            assert!(g.spent.is_empty());
        }
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
    }

    #[test]
    fn quarantine_preserves_immutable_subject_requirement() {
        let mut g = guard();
        let mut paused = LIVE;
        paused.state = State::Quarantined;
        paused.policy.require_immutable = true;
        assert_eq!(consume(&mut g, paused, FIRST, 0), Err(Denial::Quarantined));
        assert_eq!(subject(&mut g, EMAIL), Err(Denial::InvalidNameId));
        assert_eq!(subject(&mut g, ID), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_restore_formats_mutability_or_any_limit() {
        let mut g = guard();
        let tight = Policy {
            allowed_formats: &[PERSISTENT, EMAIL_ADDRESS],
            max_age_seconds: 5,
            max_entries: 1,
            max_name_id_bytes: ID.value.len(),
            ..POLICY
        };
        let invalid = Request {
            name_ids: &[],
            ..FIRST
        };
        let live = Live {
            policy: tight,
            ..LIVE
        };
        assert_eq!(
            consume(&mut g, live, invalid, 0),
            Err(Denial::InvalidNameId)
        );
        assert_eq!(
            subject(
                &mut g,
                NameId {
                    format: UNSPECIFIED,
                    ..ID
                }
            ),
            Err(Denial::InvalidNameId)
        );
        let strict = Policy {
            require_immutable: true,
            ..POLICY
        };
        assert_eq!(
            consume(
                &mut g,
                Live {
                    policy: strict,
                    ..LIVE
                },
                invalid,
                0
            ),
            Err(Denial::InvalidNameId)
        );
        assert_eq!(
            subject(
                &mut g,
                NameId {
                    value: "a@b.co",
                    ..EMAIL
                }
            ),
            Err(Denial::InvalidNameId)
        );
        assert_eq!(
            subject(
                &mut g,
                NameId {
                    value: "pW5k_72-aQx9x",
                    ..ID
                }
            ),
            Err(Denial::InvalidNameId)
        );
        assert!(g.held_floor.require_immutable);
        assert_eq!(consume(&mut g, LIVE, FIRST, 4), Ok(()));
        let next = Live {
            assertion_sha256: [2; 32],
            ..LIVE
        };
        let request = Request {
            assertion_sha256: [2; 32],
            issued_at: 4,
            ..FIRST
        };
        assert_eq!(consume(&mut g, next, request, 4), Err(Denial::Capacity));
        assert_eq!(consume(&mut g, LIVE, FIRST, 5), Err(Denial::InvalidTime));
        assert_eq!(consume(&mut g, next, request, 5), Ok(()));
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_for_effectively_empty_overlap() {
        for (held, proposed) in [
            (
                Policy {
                    allowed_formats: &[PERSISTENT],
                    ..POLICY
                },
                &[EMAIL_ADDRESS][..],
            ),
            (
                Policy {
                    require_immutable: true,
                    ..POLICY
                },
                &[EMAIL_ADDRESS, UNSPECIFIED][..],
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                consume(
                    &mut g,
                    Live {
                        policy: held,
                        ..LIVE
                    },
                    FIRST,
                    1
                ),
                Ok(())
            );
            let original = g.held_floor;
            let disjoint = Policy {
                allowed_formats: proposed,
                max_entries: 1,
                max_age_seconds: 1,
                max_name_id_bytes: 8,
                ..POLICY
            };
            assert!(Floor::from_policy(disjoint).is_ok());
            assert_eq!(
                consume(
                    &mut g,
                    Live {
                        policy: disjoint,
                        ..LIVE
                    },
                    FIRST,
                    200
                ),
                Err(Denial::InvalidPolicy)
            );
            assert!(g.held_floor == original);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.spent.len(), 1);
            assert_eq!(consume(&mut g, LIVE, FIRST, 2), Err(Denial::Replay));
        }
    }

    #[test]
    fn malformed_policies_and_clocks_never_change_floor_time_or_spends() {
        let mut g = guard();
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Ok(()));
        let original = g.held_floor;
        for policy in [
            Policy {
                allowed_formats: &[],
                ..POLICY
            },
            Policy {
                allowed_formats: &[PERSISTENT, PERSISTENT],
                ..POLICY
            },
            Policy {
                allowed_formats: &[PERSISTENT, "emailAddress"],
                ..POLICY
            },
            Policy {
                allowed_formats: &[UNSPECIFIED],
                require_immutable: true,
                ..POLICY
            },
            Policy {
                max_age_seconds: i64::MAX,
                ..POLICY
            },
            Policy {
                max_age_seconds: 0,
                ..POLICY
            },
            Policy {
                max_name_id_bytes: 0,
                ..POLICY
            },
            Policy {
                max_name_id_bytes: usize::MAX,
                ..POLICY
            },
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                consume(&mut g, Live { policy, ..LIVE }, FIRST, 200),
                Err(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Policy::default(),
            ..LIVE
        };
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(consume(&mut g, tight, FIRST, now), Err(Denial::InvalidTime));
        }
        assert!(g.held_floor == original);
        assert_eq!(g.last_now, 1);
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Err(Denial::Replay));
    }

    #[test]
    fn signed_window_excludes_future_expired_and_extreme_times() {
        let mut g = guard();
        for (issued_at, not_on_or_after) in [
            (-1, 10),
            (2, 10),
            (0, 1),
            (0, -1),
            (i64::MIN, 10),
            (0, i64::MAX),
        ] {
            let req = Request {
                issued_at,
                not_on_or_after,
                ..FIRST
            };
            assert_eq!(consume(&mut g, LIVE, req, 1), Err(Denial::InvalidTime));
        }
        assert_eq!(consume(&mut g, LIVE, FIRST, 99), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 100), Err(Denial::InvalidTime));
        assert!(g.spent.is_empty());
    }

    #[test]
    fn replay_is_scoped_to_digest_and_expired_slots_are_reclaimed() {
        let mut g = guard();
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(Denial::Replay));
        let next = Live {
            assertion_sha256: [2; 32],
            ..LIVE
        };
        let request = Request {
            assertion_sha256: [2; 32],
            issued_at: 2,
            ..FIRST
        };
        assert_eq!(consume(&mut g, next, request, 2), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Err(Denial::Replay));
        let tight = Policy {
            max_age_seconds: 3,
            max_entries: 1,
            ..POLICY
        };
        assert_eq!(
            consume(
                &mut g,
                Live {
                    policy: tight,
                    ..next
                },
                request,
                3
            ),
            Err(Denial::Replay)
        );
        assert_eq!(g.spent.len(), 1);
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Err(Denial::InvalidTime));
        assert_eq!(consume(&mut g, LIVE, FIRST, 3), Err(Denial::InvalidTime));
        assert_eq!(consume(&mut g, next, request, 5), Err(Denial::InvalidTime));
        assert!(g.spent.is_empty());
    }
}
