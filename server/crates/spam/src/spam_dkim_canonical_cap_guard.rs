//! RFC 6376 hygiene for one locally verified full-body signature. Serialize
//! checks per receiving tenant and generation, before recipient fanout. The
//! host owns fresh authority, verification and durable replay history. Never
//! use inbound Authentication-Results or combine tags across signatures.
//! A successful check alone cannot authorize delivery.
#![forbid(unsafe_code)]

#[doc(hidden)]
pub use crate::spam_spf_helo_align_guard::Access;
pub use crate::spam_spf_helo_align_guard::{Binding, Generation, Status};

pub const MAX_HEADERS: usize = 256;
pub const MAX_RECEIPTS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_H_BYTES: usize = 16 * 1024;
const MAX_NAME_BYTES: usize = 997;

pub const RSA_SHA256: u8 = 1;
pub const ED25519_SHA256: u8 = 2;
pub const RSA_SHA1: u8 = 4;
const SHA256: u8 = RSA_SHA256 | ED25519_SHA256;
const ALGORITHMS: u8 = SHA256 | RSA_SHA1;

pub const RELAXED_RELAXED: u8 = 1;
pub const RELAXED_SIMPLE: u8 = 2;
pub const SIMPLE_RELAXED: u8 = 4;
pub const SIMPLE_SIMPLE: u8 = 8;
const CANONICALIZATIONS: u8 = RELAXED_RELAXED | RELAXED_SIMPLE | SIMPLE_RELAXED | SIMPLE_SIMPLE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Count every h= occurrence, including repeated field names.
    pub max_signed_headers: usize,
    /// Bitwise unions of algorithms and complete header/body pairs respectively.
    pub allowed_algorithms: u8,
    pub allowed_canonicalizations: u8,
    pub require_sha256: bool,
    pub require_relaxed: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_signed_headers: MAX_HEADERS,
            allowed_algorithms: SHA256,
            allowed_canonicalizations: RELAXED_RELAXED,
            require_sha256: true,
            require_relaxed: true,
        }
    }
}

impl Policy {
    // Project requirements into the masks before testing for an empty set.
    // Validate unknown bits first, even when a stricter policy would hide them.
    fn validate(mut self) -> Result<Self, Denial> {
        if !(1..=MAX_HEADERS).contains(&self.max_signed_headers)
            || self.allowed_algorithms & !ALGORITHMS != 0
            || self.allowed_canonicalizations & !CANONICALIZATIONS != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        if self.require_sha256 {
            self.allowed_algorithms &= SHA256;
        }
        if self.require_relaxed {
            self.allowed_canonicalizations &= RELAXED_RELAXED;
        }
        if self.allowed_algorithms == 0 || self.allowed_canonicalizations == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let live = live.validate()?;
        Self {
            max_signed_headers: self.max_signed_headers.min(live.max_signed_headers),
            allowed_algorithms: self.allowed_algorithms & live.allowed_algorithms,
            allowed_canonicalizations: self.allowed_canonicalizations
                & live.allowed_canonicalizations,
            require_sha256: self.require_sha256 || live.require_sha256,
            require_relaxed: self.require_relaxed || live.require_relaxed,
        }
        .validate()
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub status: Status,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Project every a=, c= and h= occurrence in wire order from the same
    /// verified signature. Preserve duplicates and spelling. Unfold first.
    pub tags: &'a [(&'a str, &'a str)],
    /// All field names in wire order after MIME preflight, excluding the
    /// signature under test. Never deduplicate or pass field values.
    pub header_names: &'a [&'a str],
    /// Trusted one-use verifier receipt bound to this signature and message.
    /// The host must expire it within REPLAY_SECONDS of issuance.
    pub receipt_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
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
    InvalidEvidence,
    InvalidTags,
    InvalidAlgorithm,
    InvalidCanonicalization,
    InvalidHeader,
    HeaderLimit,
    MissingFrom,
    Oversigned,
    Replay,
    Capacity,
}

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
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

fn require_direct_user(access: &Access<'_>) -> bool {
    access.direct && access.user.0 > 0 && access.user.1 != 0 && access.admin == access.user
}

fn authorize(access: Access<'_>, binding: Binding) -> Result<(), Denial> {
    if !require_direct_user(&access)
        || access.admin_scope != Some(binding.tenant_id)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("mail.security")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the mail-security host using sealed principals and sha2 0.10
/// with digest's mac feature. No sender, domain or selector is needed.
#[macro_export]
macro_rules! spam_dkim_canonical_cap_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_dkim_canonical_cap_guard::DkimCanonicalCapGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_dkim_canonical_cap_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined() && admin.ou_reach().is_none(),
                    global_any: admin.global_any(&["mail.security"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

struct Receipt<D> {
    key: D,
    expires_at: i64,
}

pub struct DkimCanonicalCapGuard<U, A, D> {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    receipts: Vec<Receipt<D>>,
    access: Project<U, A>,
    digest: fn([u8; 32]) -> D,
}

impl<U, A, D: Eq> DkimCanonicalCapGuard<U, A, D> {
    /// Trusted host adapter for the constructor macro. Never accept adapters
    /// from requests. Use full-width CtOutput for all receipt comparisons.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        access: Project<U, A>,
        digest: fn([u8; 32]) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            held_floor: policy.validate()?,
            terminal: None,
            last_now: 0,
            receipts: Vec::new(),
            access,
            digest,
        })
    }

    /// Feed trusted terminal evidence even without an actor or clock.
    /// Stronger evidence supersedes earlier stops. Quarantine is transient.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let s = live.status;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        self.terminal.map_or(Ok(()), Err)
    }

    /// Valid tightening survives rejected mail. Only successful checks consume
    /// receipts. A retry cannot extend the original receipt's expiry.
    pub fn check(
        &mut self,
        user: &U,
        admin: &A,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(
            (self.access)(user, admin, self.binding.tenant_id),
            self.binding,
        )?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = self.held_floor.intersect(live.policy)?;
        let expires_at = now
            .checked_add(REPLAY_SECONDS)
            .filter(|&end| now >= 0 && now >= self.last_now && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;

        self.held_floor = policy;
        self.last_now = now;
        self.receipts.retain(|entry| entry.expires_at > now);
        let key = (self.digest)(request.receipt_sha256);
        if key == (self.digest)([0; 32]) {
            return Err(Denial::InvalidEvidence);
        }
        if self.receipts.iter().any(|entry| entry.key == key) {
            return Err(Denial::Replay);
        }
        check_tags(request, policy)?;
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push(Receipt { key, expires_at });
        Ok(())
    }
}

fn check_tags(request: Request<'_>, policy: Policy) -> Result<(), Denial> {
    if request.tags.len() != 3 {
        return Err(Denial::InvalidTags);
    }
    let mut algorithm = None;
    let mut canonicalization = None;
    let mut signed = None;
    for &(name, value) in request.tags {
        let slot = match name {
            "a" => &mut algorithm,
            "c" => &mut canonicalization,
            "h" => &mut signed,
            _ => return Err(Denial::InvalidTags),
        };
        if slot.replace(value).is_some() {
            return Err(Denial::InvalidTags);
        }
    }
    let algorithm = match algorithm {
        Some("rsa-sha256") => RSA_SHA256,
        Some("ed25519-sha256") => ED25519_SHA256,
        Some("rsa-sha1") => RSA_SHA1,
        _ => return Err(Denial::InvalidAlgorithm),
    };
    if policy.allowed_algorithms & algorithm == 0 {
        return Err(Denial::InvalidAlgorithm);
    }
    // A lone "relaxed" implies simple body canonicalization in RFC 6376.
    // Require explicit pairs even when legacy modes are enabled.
    let pair = match canonicalization {
        Some("relaxed/relaxed") => RELAXED_RELAXED,
        Some("relaxed/simple") => RELAXED_SIMPLE,
        Some("simple/relaxed") => SIMPLE_RELAXED,
        Some("simple/simple") => SIMPLE_SIMPLE,
        _ => return Err(Denial::InvalidCanonicalization),
    };
    if policy.allowed_canonicalizations & pair == 0 {
        return Err(Denial::InvalidCanonicalization);
    }
    check_headers(
        signed.ok_or(Denial::InvalidTags)?,
        request.header_names,
        policy.max_signed_headers,
    )
}

// Narrow RFC 5322 ftext to exclude tag delimiters too. No Unicode folding
// or general whitespace trimming at this boundary.
fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b':' | b';' | b'='))
}

fn check_headers(signed: &str, names: &[&str], limit: usize) -> Result<(), Denial> {
    if signed.len() > MAX_H_BYTES || names.len() > MAX_HEADERS {
        return Err(Denial::HeaderLimit);
    }
    let mut remaining = Vec::new();
    remaining
        .try_reserve(names.len())
        .map_err(|_| Denial::Capacity)?;
    let mut from = false;
    for &name in names {
        if !valid_name(name) {
            return Err(Denial::InvalidHeader);
        }
        if name.eq_ignore_ascii_case("from") {
            if from {
                return Err(Denial::InvalidHeader);
            }
            from = true;
        }
        remaining.push(name);
    }
    if !from {
        return Err(Denial::MissingFrom);
    }

    // RFC 6376 §5.4.2 selects repeated fields bottom-up. This profile
    // additionally rejects every reference to an absent occurrence.
    let mut signed_from = false;
    for (index, field) in signed.split(':').enumerate() {
        if index >= limit {
            return Err(Denial::HeaderLimit);
        }
        let field = field.trim_matches([' ', '\t']);
        if !valid_name(field) {
            return Err(Denial::InvalidHeader);
        }
        let occurrence = remaining
            .iter_mut()
            .rev()
            .find(|name| name.eq_ignore_ascii_case(field))
            .ok_or(Denial::Oversigned)?;
        *occurrence = "";
        signed_from |= field.eq_ignore_ascii_case("from");
    }
    signed_from.then_some(()).ok_or(Denial::MissingFrom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(2),
    };
    const LOOSE: Policy = Policy {
        max_signed_headers: MAX_HEADERS,
        allowed_algorithms: ALGORITHMS,
        allowed_canonicalizations: CANONICALIZATIONS,
        require_sha256: false,
        require_relaxed: false,
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        tags: &[
            ("c", "relaxed/relaxed"),
            ("h", "From:Subject"),
            ("a", "rsa-sha256"),
        ],
        header_names: &["From", "Subject", "Received", "RECEIVED"],
        receipt_sha256: [1; 32],
    };

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            policy,
            status: Status::default(),
        }
    }

    fn tags<'a>(a: &'a str, c: &'a str, h: &'a str) -> [(&'a str, &'a str); 3] {
        [("a", a), ("c", c), ("h", h)]
    }

    struct Admin {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Admin, tenant: i64) -> Access<'a> {
        Access {
            user: (3, 2),
            admin: (3, 2),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    // Only tests substitute plain arrays for the host's CtOutput.
    type Guard = DkimCanonicalCapGuard<bool, Admin, [u8; 32]>;

    fn build(binding: Binding, policy: Policy) -> Result<Guard, Denial> {
        Guard::with_host(binding, policy, project, |bytes| bytes)
    }

    fn submit(g: &mut Guard, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.check(&true, &admin(), live(LOOSE), req, now)
    }

    #[test]
    fn binding_is_checked_before_observation_and_disclosure() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(build(binding, LOOSE), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
        ] {
            let mut g = build(BINDING, LOOSE)?;
            let mut stop = live(LOOSE);
            stop.status.revoked = true;
            let foreign = Request { binding, ..REQUEST };
            let foreign_stop = Live { binding, ..stop };
            assert_eq!(g.observe(foreign_stop), Err(BindingMismatch));
            assert_eq!(
                g.check(&false, &admin(), stop, foreign, -1),
                Err(BindingMismatch)
            );
            submit(&mut g, REQUEST, 0)?;
            assert_eq!(g.check(&false, &admin(), stop, REQUEST, -1), Err(Revoked));
            assert_eq!(g.observe(foreign_stop), Err(BindingMismatch));
            assert_eq!(submit(&mut g, foreign, 1), Err(BindingMismatch));
            assert_eq!(
                g.check(&true, &admin(), foreign_stop, REQUEST, 1),
                Err(BindingMismatch)
            );
            assert_eq!(submit(&mut g, REQUEST, 1), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_upgrade_and_never_clear() -> Result<(), Denial> {
        let mut g = build(BINDING, LOOSE)?;
        let mut event = live(Policy {
            max_signed_headers: 0,
            ..LOOSE
        });
        event.status.aborted = true;
        assert_eq!(g.observe(event), Err(Aborted));
        event.status.disabled = true;
        assert_eq!(g.observe(event), Err(Disabled));
        event.status.revoked = true;
        assert_eq!(g.observe(event), Err(Revoked));
        event.status.compromised = true;
        assert_eq!(g.observe(event), Err(Compromised));
        event.status.locked = true;
        assert_eq!(g.observe(event), Err(Locked));
        event.status.immutable = true;
        assert_eq!(g.observe(event), Err(Immutable));
        event.status.legal_hold = true;
        assert_eq!(g.observe(event), Err(LegalHold));
        assert_eq!(g.observe(live(LOOSE)), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_inventory() -> Result<(), Denial> {
        let mut g = build(BINDING, LOOSE)?;
        let mut bad = live(Policy {
            max_signed_headers: 0,
            ..LOOSE
        });
        let invalid = Request {
            tags: &[],
            receipt_sha256: [0; 32],
            ..REQUEST
        };
        assert_eq!(g.check(&false, &admin(), bad, invalid, -1), Err(Forbidden));
        assert_eq!(
            g.check(&false, &admin(), live(LOOSE), invalid, 8),
            Err(Forbidden)
        );
        bad.status.quarantined = true;
        assert_eq!(g.check(&false, &admin(), bad, invalid, -1), Err(Forbidden));
        assert_eq!(g.check(&true, &admin(), bad, invalid, -1), Err(Quarantined));
        let foreign = Request {
            binding: Binding {
                tenant_id: 8,
                ..BINDING
            },
            ..REQUEST
        };
        assert_eq!(
            g.check(&true, &admin(), bad, foreign, -1),
            Err(BindingMismatch)
        );
        submit(&mut g, REQUEST, 0)?;
        assert_eq!(
            g.check(&false, &admin(), live(LOOSE), REQUEST, 1),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn only_one_direct_tenant_role_and_exact_security_subset() {
        let admin = admin();
        let valid = || project(&true, &admin, BINDING.tenant_id);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        assert_eq!(
            authorize(
                Access {
                    user: (3, 9),
                    admin: (3, 9),
                    ..valid()
                },
                BINDING
            ),
            Ok(())
        );
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..valid()
            },
            Access {
                user: (3, 0),
                admin: (3, 0),
                ..valid()
            },
            Access {
                admin: (4, 2),
                ..valid()
            },
            Access {
                admin: (3, 1),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global_any: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
            Access {
                permissions: &BTreeSet::new(),
                ..valid()
            },
        ] {
            assert_eq!(authorize(access, BINDING), Err(Forbidden));
        }
        for extra in ["users.impersonate", "audit.read", "mail.security.other"] {
            let permissions = BTreeSet::from(["mail.security".into(), extra.into()]);
            assert_eq!(
                authorize(
                    Access {
                        permissions: &permissions,
                        ..valid()
                    },
                    BINDING
                ),
                Err(Forbidden)
            );
        }

        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, table) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = table.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
        let all = security.into_iter().map(String::from).collect();
        assert_eq!(
            authorize(
                Access {
                    permissions: &all,
                    ..valid()
                },
                BINDING
            ),
            Ok(())
        );
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_after_denial() -> Result<(), Denial> {
        let mut g = build(BINDING, LOOSE)?;
        let tight = Policy {
            max_signed_headers: 1,
            allowed_algorithms: ED25519_SHA256 | RSA_SHA1,
            require_sha256: true,
            require_relaxed: true,
            ..LOOSE
        };
        assert_eq!(
            g.check(&true, &admin(), live(tight), REQUEST, 10),
            Err(InvalidAlgorithm)
        );
        for (a, c, h, reason) in [
            ("rsa-sha1", "relaxed/relaxed", "from", InvalidAlgorithm),
            ("rsa-sha256", "relaxed/relaxed", "from", InvalidAlgorithm),
            (
                "ed25519-sha256",
                "relaxed/simple",
                "from",
                InvalidCanonicalization,
            ),
            (
                "ed25519-sha256",
                "relaxed/relaxed",
                "from:subject",
                HeaderLimit,
            ),
        ] {
            let req = Request {
                tags: &tags(a, c, h),
                ..REQUEST
            };
            assert_eq!(submit(&mut g, req, 11), Err(reason));
        }
        let req = Request {
            tags: &tags("ed25519-sha256", "relaxed/relaxed", "from"),
            ..REQUEST
        };
        submit(&mut g, req, 11)?;
        assert_eq!(g.held_floor, tight.validate()?);
        Ok(())
    }

    #[test]
    fn disjoint_algorithms_or_canonicalizations_cannot_mutate_state() -> Result<(), Denial> {
        let held = Policy {
            allowed_algorithms: RSA_SHA256,
            ..Policy::default()
        };
        let mut g = build(BINDING, held)?;
        submit(&mut g, REQUEST, 1)?;
        for policy in [
            Policy {
                allowed_algorithms: ED25519_SHA256,
                max_signed_headers: 1,
                ..LOOSE
            },
            Policy {
                allowed_algorithms: RSA_SHA1,
                ..LOOSE
            },
            Policy {
                allowed_canonicalizations: SIMPLE_RELAXED | RELAXED_SIMPLE,
                max_signed_headers: 1,
                ..LOOSE
            },
        ] {
            policy.validate()?;
            let result = g.check(&true, &admin(), live(policy), REQUEST, REPLAY_SECONDS + 2);
            assert_eq!(result, Err(InvalidPolicy));
            assert_eq!((g.held_floor, g.last_now, g.receipts.len()), (held, 1, 1));
        }
        assert_eq!(submit(&mut g, REQUEST, 2), Err(Replay));
        Ok(())
    }

    #[test]
    fn invalid_policies_and_bad_clocks_cannot_poison_floors() -> Result<(), Denial> {
        let mut g = build(BINDING, LOOSE)?;
        submit(&mut g, REQUEST, 10)?;
        let tight = Policy {
            max_signed_headers: 1,
            ..Policy::default()
        };
        for policy in [
            Policy {
                max_signed_headers: 0,
                ..tight
            },
            Policy {
                max_signed_headers: MAX_HEADERS + 1,
                ..tight
            },
            Policy {
                allowed_algorithms: 0,
                ..tight
            },
            Policy {
                allowed_algorithms: u8::MAX,
                ..tight
            },
            Policy {
                allowed_algorithms: RSA_SHA1,
                ..tight
            },
            Policy {
                allowed_canonicalizations: 0,
                ..tight
            },
            Policy {
                allowed_canonicalizations: u8::MAX,
                ..tight
            },
            Policy {
                allowed_canonicalizations: SIMPLE_SIMPLE,
                ..tight
            },
        ] {
            assert!(matches!(build(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                g.check(&true, &admin(), live(policy), REQUEST, 999),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.check(&true, &admin(), live(tight), REQUEST, now),
                Err(InvalidClock)
            );
        }
        assert_eq!((g.held_floor, g.last_now, g.receipts.len()), (LOOSE, 10, 1));
        assert_eq!(submit(&mut g, REQUEST, 10), Err(Replay));
        Ok(())
    }

    #[test]
    fn allowlists_match_whole_pairs_and_exact_algorithms() -> Result<(), Denial> {
        let policy = Policy {
            allowed_canonicalizations: RELAXED_SIMPLE | SIMPLE_RELAXED,
            allowed_algorithms: ED25519_SHA256,
            ..LOOSE
        };
        let mut g = build(BINDING, LOOSE)?;
        for c in ["relaxed/relaxed", "simple/simple"] {
            let req = Request {
                tags: &tags("ed25519-sha256", c, "from"),
                ..REQUEST
            };
            assert_eq!(
                g.check(&true, &admin(), live(policy), req, 0),
                Err(InvalidCanonicalization)
            );
        }
        for a in ["rsa-sha1", "rsa-sha256"] {
            let req = Request {
                tags: &tags(a, "relaxed/simple", "from"),
                ..REQUEST
            };
            assert_eq!(submit(&mut g, req, 1), Err(InvalidAlgorithm));
        }
        for (c, id) in [("relaxed/simple", 1), ("simple/relaxed", 2)] {
            let req = Request {
                tags: &tags("ed25519-sha256", c, "from"),
                receipt_sha256: [id; 32],
                ..REQUEST
            };
            submit(&mut g, req, 1)?;
        }
        Ok(())
    }

    #[test]
    fn strict_tags_have_no_implicit_defaults_aliases_or_extra_components() -> Result<(), Denial> {
        let mut g = build(BINDING, Policy::default())?;
        for c in [
            "",
            "relaxed",
            "simple",
            "simple/simple",
            "relaxed/simple",
            "simple/relaxed",
            "relaxed/relaxed/simple",
            "relaxed/relaxed;c=simple",
            "relaxed /relaxed",
            "relaxed//relaxed",
            "relaxed/relaxed\0",
            "RELAXED/RELAXED",
        ] {
            let req = Request {
                tags: &tags("rsa-sha256", c, "from"),
                ..REQUEST
            };
            assert_eq!(submit(&mut g, req, 0), Err(InvalidCanonicalization));
        }
        for a in [
            "",
            "rsa-sha1",
            "rsa-sha256 ",
            "ed25519",
            "rsa-sha256;a=rsa-sha1",
        ] {
            let req = Request {
                tags: &tags(a, "relaxed/relaxed", "from"),
                ..REQUEST
            };
            assert_eq!(submit(&mut g, req, 0), Err(InvalidAlgorithm));
        }
        let a = ("a", "rsa-sha256");
        let c = ("c", "relaxed/relaxed");
        let h = ("h", "from");
        for tags in [
            &[a, h][..],
            &[a, c, c],
            &[a, a, h],
            &[c, h, h],
            &[a, c, h, ("c", "simple/simple")],
            &[a, ("C", "relaxed/relaxed"), h],
        ] {
            assert_eq!(
                submit(&mut g, Request { tags, ..REQUEST }, 0),
                Err(InvalidTags)
            );
        }
        submit(&mut g, REQUEST, 0)?;
        let req = Request {
            tags: &tags("ed25519-sha256", "relaxed/relaxed", "from"),
            receipt_sha256: [2; 32],
            ..REQUEST
        };
        submit(&mut g, req, 0)
    }

    #[test]
    fn header_coverage_consumes_each_occurrence_once() {
        let names = REQUEST.header_names;
        let check = |h| check_headers(h, names, 4);
        assert_eq!(check(" \tfROm : Received:\tRECEIVED:subject "), Ok(()));
        assert_eq!(check("subject"), Err(MissingFrom));
        assert_eq!(check_headers("from", &["Subject"], 1), Err(MissingFrom));
        assert_eq!(
            check_headers("from", &["from", "FROM"], 1),
            Err(InvalidHeader)
        );
        for h in [
            "from:FROM",
            "from:to",
            "from:subject:Subject",
            "from:received:RECEIVED:received",
        ] {
            assert_eq!(check(h), Err(Oversigned));
        }
        for h in [
            "",
            "from:",
            ":from",
            "from::subject",
            "fr om",
            "from;h=subject",
            "from:\r\n subject",
        ] {
            assert_eq!(check(h), Err(InvalidHeader));
        }
        assert_eq!(
            check_headers("from:received:received", names, 2),
            Err(HeaderLimit)
        );
        assert_eq!(
            check_headers("from", &["from", "bad:name"], 1),
            Err(InvalidHeader)
        );
    }

    #[test]
    fn malformed_whitespace_and_invisibles_never_fold_away() {
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2007}',
            '\u{2028}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("from{c}");
            assert_eq!(check_headers(&name, &["from"], 1), Err(InvalidHeader));
            assert_eq!(
                check_headers("from", &["from", &name], 1),
                Err(InvalidHeader)
            );
            let pair = format!("relaxed/relaxed{c}");
            let req = Request {
                tags: &tags("rsa-sha256", &pair, "from"),
                ..REQUEST
            };
            assert_eq!(
                check_tags(req, Policy::default()),
                Err(InvalidCanonicalization)
            );
        }
    }

    #[test]
    fn header_count_and_byte_caps_are_inclusive() {
        let mut names = vec!["received"; MAX_HEADERS - 1];
        names.push("from");
        let h = names.join(":");
        assert_eq!(check_headers(&h, &names, MAX_HEADERS), Ok(()));
        assert_eq!(check_headers(&h, &names, MAX_HEADERS - 1), Err(HeaderLimit));
        names.push("extra");
        assert_eq!(check_headers("from", &names, MAX_HEADERS), Err(HeaderLimit));
        let h = format!("from{}", " ".repeat(MAX_H_BYTES - 4));
        assert_eq!(check_headers(&h, &["from"], 1), Ok(()));
        assert_eq!(check_headers(&(h + " "), &["from"], 1), Err(HeaderLimit));
        let long = "X".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(
            check_headers("from", &["from", &long], 1),
            Err(InvalidHeader)
        );
    }

    #[test]
    fn replay_is_per_receipt_and_never_refreshes_on_retry() -> Result<(), Denial> {
        let mut g = build(BINDING, Policy::default())?;
        let zero = Request {
            receipt_sha256: [0; 32],
            ..REQUEST
        };
        assert_eq!(submit(&mut g, zero, 0), Err(InvalidEvidence));
        submit(&mut g, REQUEST, 0)?;
        let second = Request {
            receipt_sha256: [2; 32],
            ..REQUEST
        };
        submit(&mut g, second, 1)?;
        assert_eq!(submit(&mut g, REQUEST, REPLAY_SECONDS - 1), Err(Replay));
        submit(&mut g, REQUEST, REPLAY_SECONDS)?;
        assert_eq!(submit(&mut g, second, REPLAY_SECONDS), Err(Replay));
        assert_eq!(g.receipts.len(), 2);
        Ok(())
    }

    #[test]
    fn full_cache_preserves_live_entries_and_reclaims_expired_ones() -> Result<(), Denial> {
        let mut g = build(BINDING, Policy::default())?;
        for i in 1..=MAX_RECEIPTS {
            let mut key = [0; 32];
            key[..size_of::<usize>()].copy_from_slice(&i.to_be_bytes());
            g.receipts.push(Receipt {
                key,
                expires_at: REPLAY_SECONDS,
            });
        }
        assert_eq!(submit(&mut g, REQUEST, 0), Err(Capacity));
        assert_eq!(g.receipts.len(), MAX_RECEIPTS);
        submit(&mut g, REQUEST, REPLAY_SECONDS)?;
        assert_eq!(g.receipts.len(), 1);
        Ok(())
    }
}
