//! Strict RFC 2045 preflight for one original, CRLF-framed MIME entity.
//! Inspect every child independently before unfolding or decoding. The host
//! supplies live authority and one immutable, expiring scan key per entity.
//! Serialize calls per tenant and generation. The host owns durable replay
//! protection, lifecycle evidence and policy persistence across restarts.
//!
//! This profile requires lowercase, single-line transfer tokens with at most
//! one space after the colon. Missing CTE means 7bit unless explicitly
//! forbidden. Identity text must be safe UTF-8. Only SP is horizontal space.
//! Binary bytes and decoded attachments remain opaque to this wire check.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard as headers;
use crate::transfer_enc_smuggle_guard as transfer;
use std::collections::BTreeSet;

pub use transfer::Encoding;

pub const SEVEN_BIT: u8 = 1;
pub const EIGHT_BIT: u8 = 2;
pub const BINARY: u8 = 4;
pub const QUOTED_PRINTABLE: u8 = 8;
pub const BASE64: u8 = 16;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty union of the five encoding bits above.
    pub allowed_encodings: u8,
    pub require_explicit_cte: bool,
    /// Includes field terminators, excludes the empty separator line.
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
    /// Maximum remaining validity of a scan key at admission.
    pub max_ttl_seconds: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        allowed_encodings: SEVEN_BIT | EIGHT_BIT | BINARY | QUOTED_PRINTABLE | BASE64,
        require_explicit_cte: false,
        max_header_bytes: transfer::Policy::MAX.max_header_bytes,
        max_body_bytes: transfer::Policy::MAX.max_body_bytes,
        max_ttl_seconds: 86_400,
    };

    fn validate(self) -> Result<(), Denial> {
        if self.allowed_encodings == 0
            || self.allowed_encodings & !Self::MAX.allowed_encodings != 0
            || !(1..=Self::MAX.max_header_bytes).contains(&self.max_header_bytes)
            || !(1..=Self::MAX.max_body_bytes).contains(&self.max_body_bytes)
            || !(1..=Self::MAX.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_encodings = self.allowed_encodings & live.allowed_encodings;
        if allowed_encodings == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_encodings,
            require_explicit_cte: self.require_explicit_cte || live.require_explicit_cte,
            max_header_bytes: self.max_header_bytes.min(live.max_header_bytes),
            max_body_bytes: self.max_body_bytes.min(live.max_body_bytes),
            max_ttl_seconds: self.max_ttl_seconds.min(live.max_ttl_seconds),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: u64,
}

/// Ordered by increasing precedence across successive observations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Stopped(Terminal),
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Stops remain observable during a policy lookup failure.
    pub policy: Option<Policy>,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted digest of the server-issued scan key, never sender input.
    pub scan_digest: [u8; 32],
    /// Exclusive expiry in Unix seconds, fixed when the key was issued.
    pub expires_at: i64,
    /// True only for direct children of multipart/digest.
    pub digest_part: bool,
    pub raw: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidScan,
    Replay,
    Capacity,
    Transfer(transfer::Error),
    MissingEncoding,
    NonCanonicalEncoding,
    DisallowedEncoding,
    InvalidText,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME transfer check failed ({self:?})")
    }
}

impl std::error::Error for Denial {}

// Security column of admin-identity's private PERM_CLASSES, including
// permissions shared with other classes. The parity test guards this copy.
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

/// Borrowed projection from the trusted host macro.
#[doc(hidden)]
pub struct Access<'a> {
    pub user: (i64, u64),
    pub admin: (i64, u64),
    pub direct: bool,
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.user.0 <= 0
            || self.user.1 != binding.generation
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        // A second role could supply OU reach unrelated to mail.security.
        if self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Construct in the host with sealed setjoin-authz principals and sha2 0.10
/// (digest's mac feature enabled by the host's hmac dependency).
#[macro_export]
macro_rules! mime_cte_smuggle_ban_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::mime_cte_smuggle_ban_guard::Guard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::mime_cte_smuggle_ban_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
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

pub struct Guard<U, A, D> {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Policy,
    last_now: i64,
    receipts: Vec<(D, i64)>,
    project: Project<U, A>,
    digest: fn([u8; 32]) -> D,
}

impl<U, A, D: Eq> Guard<U, A, D> {
    /// Construction hook for the host macro. Never accept request-provided adapters.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        approved: Policy,
        project: Project<U, A>,
        digest: fn([u8; 32]) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        approved.validate()?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: approved,
            last_now: 0,
            receipts: Vec::new(),
            project,
            digest,
        })
    }

    /// Record matching terminal evidence even without an actor or a clock.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        self.terminal
            .map_or(Ok(()), |reason| Err(Denial::Stopped(reason)))
    }

    pub fn inspect(
        &mut self,
        user: &U,
        admin: &A,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Encoding, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        (self.project)(user, admin, self.binding.tenant_id).authorize(self.binding)?;
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Valid tightening survives quarantine, a replay and a failed parse.
        self.held_floor = policy;
        self.last_now = now;
        self.receipts.retain(|(_, end)| *end > now);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        let key = (self.digest)(request.scan_digest);
        if key == (self.digest)([0; 32])
            || request.expires_at > MAX_UNIX_SECONDS
            || !request
                .expires_at
                .checked_sub(now)
                .is_some_and(|ttl| (1..=policy.max_ttl_seconds).contains(&ttl))
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|(seen, _)| seen == &key) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        let encoding = screen(request.raw, request.digest_part, policy)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((key, request.expires_at));
        Ok(encoding)
    }
}

fn screen(raw: &[u8], digest_part: bool, policy: Policy) -> Result<Encoding, Denial> {
    // Prove singleton uniqueness, field syntax, composite restrictions and
    // complete wire validity before interpreting any individual field.
    let limits = transfer::Policy {
        max_header_bytes: policy.max_header_bytes,
        max_body_bytes: policy.max_body_bytes,
    };
    let encoding = if digest_part {
        transfer::inspect_digest_part(raw, limits)
    } else {
        transfer::inspect(raw, limits)
    }
    .map_err(Denial::Transfer)?;
    let (bit, token) = match encoding {
        Encoding::SevenBit => (SEVEN_BIT, "7bit"),
        Encoding::EightBit => (EIGHT_BIT, "8bit"),
        Encoding::Binary => (BINARY, "binary"),
        Encoding::QuotedPrintable => (QUOTED_PRINTABLE, "quoted-printable"),
        Encoding::Base64 => (BASE64, "base64"),
    };
    if policy.allowed_encodings & bit == 0 {
        return Err(Denial::DisallowedEncoding);
    }

    // The transfer check guarantees a bounded separator and UTF-8 headers.
    let mut lines = raw.split_inclusive(|&byte| byte == b'\n');
    let mut explicit = false;
    let mut in_cte = false;
    for wire in &mut lines {
        if wire == b"\r\n" {
            break;
        }
        let line = wire.strip_suffix(b"\r\n").ok_or(Denial::InvalidText)?;
        let text = safe_text(line)?;
        if text.starts_with(' ') {
            if in_cte {
                return Err(Denial::NonCanonicalEncoding);
            }
            continue;
        }
        let (name, value) = text.split_once(':').ok_or(Denial::InvalidText)?;
        in_cte = name.eq_ignore_ascii_case("Content-Transfer-Encoding");
        if in_cte {
            if value.strip_prefix(' ').unwrap_or(value) != token {
                return Err(Denial::NonCanonicalEncoding);
            }
            explicit = true;
        }
    }
    if policy.require_explicit_cte && !explicit {
        return Err(Denial::MissingEncoding);
    }
    if matches!(
        encoding,
        Encoding::SevenBit | Encoding::EightBit | Encoding::QuotedPrintable
    ) {
        for wire in lines {
            let line = wire.strip_suffix(b"\r\n").unwrap_or(wire);
            let text = safe_text(line)?;
            headers::validate_unfolded_value(text).map_err(|_| Denial::InvalidText)?;
        }
    }
    Ok(encoding)
}

fn safe_text(line: &[u8]) -> Result<&str, Denial> {
    let text = std::str::from_utf8(line).map_err(|_| Denial::InvalidText)?;
    if text.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err(Denial::InvalidText);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: 3,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(Policy::MAX),
    };
    const RAW: &[u8] = b"Content-Transfer-Encoding: 7bit\r\n\r\nok";

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: BINDING,
            scan_digest: [key; 32],
            expires_at: 10,
            digest_part: false,
            raw: RAW,
        }
    }

    struct Grants {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn grants() -> Grants {
        Grants {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    fn project<'a>(direct: &bool, admin: &'a Grants, tenant: i64) -> Access<'a> {
        Access {
            user: (1, 3),
            admin: (1, 3),
            direct: *direct,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    fn guard() -> Guard<bool, Grants, [u8; 32]> {
        Guard::with_host(BINDING, Policy::MAX, project, std::convert::identity).unwrap()
    }

    #[test]
    fn security_permissions_match_the_owning_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
    }

    #[test]
    fn direct_tenant_role_and_exact_security_class_are_required() {
        let mut admin = grants();
        let valid = || project(&true, &admin, 7);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (2, 3),
                ..valid()
            },
            Access {
                admin: (1, 4),
                ..valid()
            },
            Access {
                user: (1, 4),
                admin: (1, 4),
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
        ] {
            assert_eq!(access.authorize(BINDING), Err(Denial::Forbidden));
        }
        admin.permissions = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(project(&true, &admin, 7).authorize(BINDING), Ok(()));
        for p in ["users.impersonate", "audit.read", "unknown", "mail.*"] {
            admin.permissions = BTreeSet::from(["mail.security".into(), p.into()]);
            assert_eq!(
                project(&true, &admin, 7).authorize(BINDING),
                Err(Denial::Forbidden)
            );
        }
        admin.permissions = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            project(&true, &admin, 7).authorize(BINDING),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn foreign_requests_neither_observe_nor_disclose_stops() {
        let mut guard = guard();
        let other = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let stopped = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..LIVE
        };
        let foreign = || Request {
            binding: other,
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&false, &grants(), &stopped, foreign(), -1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: other,
                ..stopped
            }),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(guard.observe(&LIVE), Ok(()));
        for reason in [
            Terminal::Disabled,
            Terminal::Revoked,
            Terminal::Compromised,
            Terminal::Locked,
            Terminal::Immutable,
            Terminal::LegalHold,
        ] {
            let live = Live {
                state: State::Stopped(reason),
                ..stopped
            };
            assert_eq!(
                guard.inspect(&false, &grants(), &live, request(0), -1),
                Err(Denial::Stopped(reason))
            );
            assert_eq!(guard.observe(&LIVE), Err(Denial::Stopped(reason)));
        }
        assert_eq!(
            guard.observe(&Live {
                state: State::Stopped(Terminal::Revoked),
                ..LIVE
            }),
            Err(Denial::Stopped(Terminal::LegalHold))
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, foreign(), 1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: other,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_wire_checks() {
        let mut guard = guard();
        let tight = Policy {
            max_body_bytes: 1,
            ..Policy::MAX
        };
        let live = Live {
            state: State::Quarantined,
            policy: Some(tight),
            ..LIVE
        };
        let foreign = Request {
            binding: Binding {
                generation: 4,
                ..BINDING
            },
            ..request(1)
        };
        assert_eq!(
            guard.inspect(&false, &grants(), &live, foreign, 1),
            Err(Denial::InvalidBinding)
        );
        for snapshot in [
            live,
            Live {
                policy: None,
                ..live
            },
            LIVE,
        ] {
            for now in [-1, 5, i64::MAX] {
                assert_eq!(
                    guard.inspect(&false, &grants(), &snapshot, request(0), now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!((guard.held_floor, guard.last_now), (Policy::MAX, 0));
        assert_eq!(
            guard.inspect(&true, &grants(), &live, request(1), 2),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 2),
            Err(Denial::Transfer(transfer::Error::BodyBytesLimit))
        );
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_even_after_a_denial() {
        let mut guard = guard();
        let tight = Policy {
            allowed_encodings: SEVEN_BIT,
            require_explicit_cte: true,
            max_header_bytes: 33,
            max_body_bytes: 2,
            max_ttl_seconds: 5,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        assert_eq!(
            guard.inspect(&true, &grants(), &live, request(1), 4),
            Err(Denial::InvalidScan)
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 4),
            Err(Denial::InvalidScan)
        );
        for (raw, denial) in [
            (b"X: a\r\n\r\nok".as_slice(), Denial::MissingEncoding),
            (
                b"Content-Transfer-Encoding: 8bit\r\n\r\nok",
                Denial::DisallowedEncoding,
            ),
            (
                b"Content-Transfer-Encoding: 7bit\r\n\r\nabc",
                Denial::Transfer(transfer::Error::BodyBytesLimit),
            ),
            (
                b"X: a\r\nContent-Transfer-Encoding: 7bit\r\n\r\nok",
                Denial::Transfer(transfer::Error::HeaderBytesLimit),
            ),
        ] {
            assert_eq!(
                guard.inspect(&true, &grants(), &LIVE, Request { raw, ..request(1) }, 5),
                Err(denial)
            );
        }
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 5),
            Ok(Encoding::SevenBit)
        );
        assert_eq!(guard.held_floor, tight);
    }

    #[test]
    fn disjoint_invalid_and_bad_clock_updates_are_atomic_including_replay() {
        let mut guard = guard();
        let held = Policy {
            allowed_encodings: SEVEN_BIT | BASE64,
            ..Policy::MAX
        };
        let live = Live {
            policy: Some(held),
            ..LIVE
        };
        assert_eq!(
            guard.inspect(&true, &grants(), &live, request(1), 2),
            Ok(Encoding::SevenBit)
        );
        let candidate = Policy {
            max_body_bytes: 1,
            ..Policy::MAX
        };
        for policy in [
            None,
            Some(Policy {
                allowed_encodings: EIGHT_BIT | BINARY,
                ..candidate
            }),
            Some(Policy {
                allowed_encodings: 0,
                ..candidate
            }),
            Some(Policy {
                allowed_encodings: 128 | SEVEN_BIT,
                ..candidate
            }),
            Some(Policy {
                max_header_bytes: 0,
                ..candidate
            }),
            Some(Policy {
                max_body_bytes: usize::MAX,
                ..candidate
            }),
            Some(Policy {
                max_ttl_seconds: 0,
                ..candidate
            }),
        ] {
            assert_eq!(
                guard.inspect(&true, &grants(), &Live { policy, ..LIVE }, request(2), 20),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 1, i64::MAX] {
            let live = Live {
                policy: Some(candidate),
                ..LIVE
            };
            assert_eq!(
                guard.inspect(&true, &grants(), &live, request(2), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (held, 2));
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 3),
            Err(Denial::Replay)
        );
        let intersect = Policy {
            allowed_encodings: SEVEN_BIT | EIGHT_BIT,
            ..Policy::MAX
        };
        assert_eq!(
            guard.inspect(
                &true,
                &grants(),
                &Live {
                    policy: Some(intersect),
                    ..LIVE
                },
                request(2),
                3
            ),
            Ok(Encoding::SevenBit)
        );
        assert_eq!(guard.held_floor.allowed_encodings, SEVEN_BIT);
    }

    #[test]
    fn scan_keys_are_nonzero_independent_and_expire_exclusively() {
        let mut guard = guard();
        for bad in [
            request(0),
            Request {
                expires_at: 0,
                ..request(1)
            },
            Request {
                expires_at: i64::MAX,
                ..request(1)
            },
        ] {
            assert_eq!(
                guard.inspect(&true, &grants(), &LIVE, bad, 0),
                Err(Denial::InvalidScan)
            );
        }
        let second = || Request {
            expires_at: 11,
            ..request(2)
        };
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 0),
            Ok(Encoding::SevenBit)
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, request(1), 9),
            Err(Denial::Replay)
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, second(), 9),
            Ok(Encoding::SevenBit)
        );
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, second(), 10),
            Err(Denial::Replay)
        );
        assert_eq!(guard.receipts.len(), 1);
        assert_eq!(
            guard.inspect(&true, &grants(), &LIVE, second(), 11),
            Err(Denial::InvalidScan)
        );
        assert!(guard.receipts.is_empty());
    }

    #[test]
    fn full_cache_never_evicts_live_keys_and_recovers_at_expiry() {
        use sha2::{Digest, Sha256};

        let mut guard = guard();
        let admin = grants();
        for id in 1..=MAX_RECEIPTS {
            let mut scan = request(1);
            scan.scan_digest = Sha256::digest(id.to_be_bytes()).into();
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, scan, 0),
                Ok(Encoding::SevenBit)
            );
        }
        let fresh = || Request {
            expires_at: 20,
            ..request(2)
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, fresh(), 9),
            Err(Denial::Capacity)
        );
        assert_eq!(guard.receipts.len(), MAX_RECEIPTS);
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, fresh(), 10),
            Ok(Encoding::SevenBit)
        );
        assert_eq!(guard.receipts.len(), 1);
    }

    fn part(token: &str, body: &str) -> Vec<u8> {
        format!("Content-Transfer-Encoding: {token}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn only_exact_allowed_tokens_and_policy_checked_implicit_seven_bit() {
        for (token, bit, encoding) in [
            ("7bit", SEVEN_BIT, Encoding::SevenBit),
            ("8bit", EIGHT_BIT, Encoding::EightBit),
            ("binary", BINARY, Encoding::Binary),
            (
                "quoted-printable",
                QUOTED_PRINTABLE,
                Encoding::QuotedPrintable,
            ),
            ("base64", BASE64, Encoding::Base64),
        ] {
            let raw = part(token, "YWJj");
            let only = Policy {
                allowed_encodings: bit,
                ..Policy::MAX
            };
            let without = Policy {
                allowed_encodings: Policy::MAX.allowed_encodings & !bit,
                ..Policy::MAX
            };
            assert_eq!(screen(&raw, false, only), Ok(encoding));
            assert_eq!(
                screen(&raw, false, without),
                Err(Denial::DisallowedEncoding)
            );
        }
        let raw = b"X: x\r\n\r\nContent-Transfer-Encoding: base64";
        assert_eq!(screen(raw, false, Policy::MAX), Ok(Encoding::SevenBit));
        let policy = Policy {
            allowed_encodings: BASE64,
            ..Policy::MAX
        };
        assert_eq!(screen(raw, false, policy), Err(Denial::DisallowedEncoding));
        for token in [
            "",
            "BASE64",
            "base64 ",
            " 7bit",
            "base64url",
            "x-base64",
            "base64,7bit",
            "7bit (safe)",
            "quoted_printable",
            "\"binary\"",
            "8bit;",
            "base\r\n 64",
            "\r\n 7bit",
            "=?utf-8?Q?7bit?=",
        ] {
            assert!(screen(&part(token, ""), false, Policy::MAX).is_err());
        }
    }

    #[test]
    fn duplicate_conflicting_hidden_and_malformed_fields_fail_closed() {
        for token in ["7bit", "8bit", "base64", "unknown"] {
            let raw = format!("Content-Transfer-Encoding: 7bit\r\nX: a\r\ncOntent-Transfer-ENCODING: {token}\r\n\r\n");
            assert_eq!(
                screen(raw.as_bytes(), false, Policy::MAX),
                Err(Denial::Transfer(transfer::Error::Headers(
                    headers::HeaderError::DuplicateSingleton
                )))
            );
        }
        for fields in [
            "Content-Transfer-Encoding : 7bit",
            "X: a\r\n Content-Transfer-Encoding: 7bit",
            "X: a\nContent-Transfer-Encoding: 7bit",
            "Content-Type: text/plain\r\ncontent-type: message/global",
            "Content-Type: multipart /mixed",
        ] {
            let raw = format!("{fields}\r\n\r\n");
            assert!(screen(raw.as_bytes(), false, Policy::MAX).is_err());
        }
    }

    #[test]
    fn all_composite_subtypes_and_implicit_digest_children_ban_encoding() {
        let blocked = Err(Denial::Transfer(transfer::Error::EncodedContainer));
        for token in ["base64", "quoted-printable"] {
            assert_eq!(screen(&part(token, "YWJj"), true, Policy::MAX), blocked);
            for kind in [
                "MuLTipart/mixed; boundary=x",
                "multipart/future",
                "message/rfc822",
                "MESSAGE/global",
                "message/other",
            ] {
                let raw = format!(
                    "Content-Type: {kind}\r\nContent-Transfer-Encoding: {token}\r\n\r\nYWJj"
                );
                assert_eq!(screen(raw.as_bytes(), false, Policy::MAX), blocked);
            }
            let leaf = format!("Content-Type: application/message\r\nContent-Transfer-Encoding: {token}\r\n\r\nYWJj");
            assert!(screen(leaf.as_bytes(), true, Policy::MAX).is_ok());
        }
    }

    #[test]
    fn line_limits_count_octets_without_crlf_and_wire_syntax_is_checked() {
        for length in [998, 999] {
            let raw = format!("X:{}\r\n\r\n", "a".repeat(length - 2));
            assert_eq!(
                screen(raw.as_bytes(), false, Policy::MAX).is_ok(),
                length == 998
            );
        }
        for (token, limit) in [
            ("7bit", 998),
            ("8bit", 998),
            ("quoted-printable", 76),
            ("base64", 76),
        ] {
            let line = "A".repeat(limit);
            assert!(screen(
                &part(token, &format!("{line}\r\n{line}")),
                false,
                Policy::MAX
            )
            .is_ok());
            assert_eq!(
                screen(&part(token, &format!("{line}A")), false, Policy::MAX),
                Err(Denial::Transfer(transfer::Error::LineTooLong))
            );
        }
        for (token, body) in [
            ("7bit", "é"),
            ("8bit", "a\nb"),
            ("base64", "YR=="),
            ("base64", "YQ==YQ=="),
            ("quoted-printable", "a=\r\n"),
        ] {
            assert!(screen(&part(token, body), false, Policy::MAX).is_err());
        }
        assert!(screen(&part("8bit", "café"), false, Policy::MAX).is_ok());
        assert_eq!(
            screen(
                b"Content-Transfer-Encoding: binary\r\n\r\n\xff\0",
                false,
                Policy::MAX
            ),
            Ok(Encoding::Binary)
        );
    }

    #[test]
    fn controls_spaces_bidi_fillers_and_variations_are_rejected_before_cleanup() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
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
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let raw = format!("X: a{c}b\r\n\r\n");
            assert!(screen(raw.as_bytes(), false, Policy::MAX).is_err());
            assert!(screen(&part(&format!("7bit{c}"), ""), false, Policy::MAX).is_err());
            assert!(screen(&part("8bit", &format!("a{c}b")), false, Policy::MAX).is_err());
        }
    }

    #[test]
    fn diagnostics_are_fixed_categories_only() {
        for token in ["7bit", "private-token", "base64"] {
            let raw = format!(
                "From: private-sender\r\nContent-Transfer-Encoding: {token}\r\n\r\nprivate-body!"
            );
            let result = screen(raw.as_bytes(), false, Policy::MAX);
            assert!(!format!("{result:?}").contains("private"));
            if let Err(error) = result {
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2045_0000_0096),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_wire_never_widens_shared_admission(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut entity = RAW.to_vec();
            entity.extend_from_slice(&raw);
            for bytes in [&raw, &entity] {
                if let Ok(encoding) = screen(bytes, false, Policy::MAX) {
                    prop_assert_eq!(transfer::inspect(bytes, transfer::Policy::MAX), Ok(encoding));
                }
            }
        }
    }
}
