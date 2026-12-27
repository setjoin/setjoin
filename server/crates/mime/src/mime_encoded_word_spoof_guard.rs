//! Inspect one original, unfolded, unstructured field value. The host checks
//! wire framing first and supplies a unique, immutable scan key per field.
//! Keep one serialized guard per tenant and resource generation. The host
//! owns durable policy, stop and replay state across restarts.
//!
//! Only SP separates tokens. Decoded controls are always forbidden. Relaxing
//! the RFC 2047 length limit still bounds each word by one physical line.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES, MAX_LINE_BYTES};
pub use crate::mime_cte_smuggle_ban_guard::{Access, Binding, State, Terminal};
use crate::rfc2047_encoded_word_cap_guard as words;
use base64::{engine::general_purpose::STANDARD, Engine};
pub use words::{Error as WordError, Input, Report, MAX_WORD_BYTES};

pub const UTF_8: u8 = 1;
pub const US_ASCII: u8 = 2;
pub const ISO_8859_1: u8 = 4;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty subset of UTF_8, US_ASCII and ISO_8859_1.
    pub allowed_charsets: u8,
    /// Count the complete wire word, including both delimiters.
    pub strict_length: bool,
    pub max_words: usize,
    /// UTF-8 size of the entire rendered field, including retained spaces.
    pub max_decoded_bytes: usize,
    /// Inclusive upper bound on the remaining lifetime of a scan key.
    pub max_ttl_seconds: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        allowed_charsets: UTF_8 | US_ASCII | ISO_8859_1,
        strict_length: false,
        max_words: words::Policy::MAX.max_words,
        max_decoded_bytes: words::Policy::MAX.max_decoded_bytes,
        max_ttl_seconds: 86_400,
    };

    fn validate(self) -> Result<(), Denial> {
        if self.allowed_charsets == 0
            || self.allowed_charsets & !Self::MAX.allowed_charsets != 0
            || !(1..=Self::MAX.max_words).contains(&self.max_words)
            || !(1..=Self::MAX.max_decoded_bytes).contains(&self.max_decoded_bytes)
            || !(1..=Self::MAX.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let allowed_charsets = self.allowed_charsets & live.allowed_charsets;
        if allowed_charsets == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            allowed_charsets,
            strict_length: self.strict_length || live.strict_length,
            max_words: self.max_words.min(live.max_words),
            max_decoded_bytes: self.max_decoded_bytes.min(live.max_decoded_bytes),
            max_ttl_seconds: self.max_ttl_seconds.min(live.max_ttl_seconds),
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            strict_length: true,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Terminal evidence remains authoritative during a policy lookup failure.
    pub policy: Option<Policy>,
}

pub struct Request<'a> {
    pub binding: Binding,
    /// Digest of a server-issued key, independent of sender-controlled data.
    pub scan_digest: [u8; 32],
    /// Exclusive Unix expiry fixed at issuance.
    pub expires_at: i64,
    pub input: Input<'a>,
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
    Word(WordError),
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME encoded-word check failed ({self:?})")
    }
}

impl std::error::Error for Denial {}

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

fn require_direct_user(access: &Access<'_>) -> Result<(), Denial> {
    // The session generation belongs to the actor, independently of the field.
    if !access.direct || access.user.0 <= 0 || access.user.1 == 0 || access.user != access.admin {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(&access)?;
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || access.permissions.contains("users.impersonate")
        || !access.permissions.contains("mail.security")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the trusted host with sealed setjoin-authz principals and
/// sha2 0.10 (digest's mac feature enabled by the host's hmac dependency).
#[macro_export]
macro_rules! mime_encoded_word_spoof_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::mime_encoded_word_spoof_guard::Guard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::mime_encoded_word_spoof_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: !admin.global_permissions().is_empty(),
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
    /// Host macro hook. Never source either adapter from request data.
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

    /// Accept matching terminal evidence even without an actor, policy or clock.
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
    ) -> Result<Report, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        authorize((self.project)(user, admin, tenant), tenant)?;
        let policy = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Commit both together. A rejected field cannot undo valid tightening.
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
        let report = screen(request.input, policy).map_err(Denial::Word)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((key, request.expires_at));
        Ok(report)
    }
}

fn safe_text(text: &str) -> Result<(), WordError> {
    validate_unfolded_value(text).map_err(|_| WordError::InvalidText)?;
    if text.chars().any(|c| c != ' ' && c.is_whitespace()) {
        return Err(WordError::InvalidText);
    }
    Ok(())
}

fn charge(report: &mut Report, bytes: usize, policy: Policy) -> Result<(), WordError> {
    report.decoded_bytes = report
        .decoded_bytes
        .checked_add(bytes)
        .filter(|&n| n <= policy.max_decoded_bytes)
        .ok_or(WordError::DecodedBytesLimit)?;
    Ok(())
}

fn screen(input: Input<'_>, policy: Policy) -> Result<Report, WordError> {
    let Input::UnfoldedHeader(value) = input else {
        return Err(WordError::ParameterInput);
    };
    if value.len() > MAX_FIELD_BYTES {
        return Err(WordError::FieldTooLarge);
    }
    let mut rest = std::str::from_utf8(value).map_err(|_| WordError::InvalidText)?;
    safe_text(rest)?;
    let mut report = Report::default();
    let mut run = Vec::new();
    let mut scratch = [0; MAX_LINE_BYTES];
    while !rest.is_empty() {
        let end = rest.find(' ').unwrap_or(rest.len());
        let (token, tail) = rest.split_at_checked(end).ok_or(WordError::InvalidWord)?;
        rest = tail.trim_start_matches(' ');
        if token.starts_with("=?") {
            report.words = report
                .words
                .checked_add(1)
                .filter(|&n| n <= policy.max_words)
                .ok_or(WordError::WordLimit)?;
            if token.len() > MAX_LINE_BYTES
                || (policy.strict_length && token.len() > MAX_WORD_BYTES)
            {
                return Err(WordError::WordTooLong);
            }
            let (octets, size) = decode(token, policy.allowed_charsets, &mut scratch)?;
            charge(&mut report, size, policy)?;
            run.try_reserve(octets.len())
                .map_err(|_| WordError::Allocation)?;
            run.extend_from_slice(octets);
            // RFC 2047 section 6.2 elides SP only between adjacent words.
            if rest.starts_with("=?") {
                continue;
            }
            // Detect markers and disguised UTF-8 even across Latin-1 words.
            if run.windows(2).any(|pair| pair == b"=?") {
                return Err(WordError::NestedWord);
            }
            for chunk in run.utf8_chunks() {
                safe_text(chunk.valid())?;
            }
            run.clear();
        } else {
            if token.contains("=?") {
                return Err(WordError::InvalidWord);
            }
            charge(&mut report, token.len(), policy)?;
        }
        let gap = tail
            .len()
            .checked_sub(rest.len())
            .ok_or(WordError::InvalidWord)?;
        charge(&mut report, gap, policy)?;
    }
    Ok(report)
}

// The fixed 75-byte sibling decoders cannot admit longer compatibility words.
// Both modes use the same grammar and require complete characters per word.
fn decode<'a>(
    token: &str,
    allowed: u8,
    scratch: &'a mut [u8],
) -> Result<(&'a [u8], usize), WordError> {
    let inner = token
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
        .ok_or(WordError::InvalidWord)?;
    let (label, rest) = inner.split_once('?').ok_or(WordError::InvalidWord)?;
    let (encoding, payload) = rest.split_once('?').ok_or(WordError::InvalidWord)?;
    if label.is_empty() || payload.is_empty() || payload.contains('?') {
        return Err(WordError::InvalidWord);
    }
    let charset = if label.eq_ignore_ascii_case("UTF-8") {
        UTF_8
    } else if label.eq_ignore_ascii_case("US-ASCII") {
        US_ASCII
    } else if label.eq_ignore_ascii_case("ISO-8859-1") {
        ISO_8859_1
    } else {
        return Err(WordError::UnsupportedCharset);
    };
    if allowed & charset == 0 {
        return Err(WordError::UnsupportedCharset);
    }
    let len = match encoding {
        "B" | "b" => STANDARD
            .decode_slice(payload, scratch)
            .map_err(|_| WordError::InvalidBase64)?,
        "Q" | "q" => decode_q(payload, scratch)?,
        _ => return Err(WordError::InvalidWord),
    };
    let octets = scratch.get(..len).ok_or(WordError::InvalidWord)?;
    if charset == ISO_8859_1 {
        // Map directly, preserving C1 controls instead of aliasing Windows-1252.
        let mut size = 0usize;
        for &octet in octets {
            let c = char::from(octet);
            safe_text(c.encode_utf8(&mut [0; 4]))?;
            size = size
                .checked_add(c.len_utf8())
                .ok_or(WordError::DecodedBytesLimit)?;
        }
        return Ok((octets, size));
    }
    if charset == US_ASCII && !octets.is_ascii() {
        return Err(WordError::InvalidText);
    }
    safe_text(std::str::from_utf8(octets).map_err(|_| WordError::InvalidText)?)?;
    Ok((octets, len))
}

fn decode_q(payload: &str, scratch: &mut [u8]) -> Result<usize, WordError> {
    let mut input = payload.bytes();
    let mut written = 0usize;
    while let Some(byte) = input.next() {
        let decoded = match byte {
            b'_' => b' ',
            b'=' => {
                let mut hex = || {
                    input
                        .next()
                        .and_then(|b| char::from(b).to_digit(16))
                        .ok_or(WordError::InvalidQ)
                };
                u8::try_from((hex()? << 4) | hex()?).map_err(|_| WordError::InvalidQ)?
            }
            b if b.is_ascii_graphic() => b,
            _ => return Err(WordError::InvalidQ),
        };
        *scratch.get_mut(written).ok_or(WordError::InvalidQ)? = decoded;
        written = written.checked_add(1).ok_or(WordError::InvalidQ)?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::collections::BTreeSet;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: 42,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(Policy::MAX),
    };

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
            user: (1, 9),
            admin: (1, 9),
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

    fn request(key: u8, field: &[u8]) -> Request<'_> {
        Request {
            binding: BINDING,
            scan_digest: [key; 32],
            expires_at: 10,
            input: Input::UnfoldedHeader(field),
        }
    }

    fn check(value: &str) -> Result<Report, WordError> {
        screen(Input::UnfoldedHeader(value.as_bytes()), Policy::default())
    }

    #[test]
    fn security_subset_matches_the_authoritative_class_table() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, tail) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = tail.split_once("];").unwrap();
        let keys: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(keys, SECURITY_PERMISSIONS);

        let mut admin = grants();
        admin.permissions = keys.into_iter().map(String::from).collect();
        assert_eq!(authorize(project(&true, &admin, 7), 7), Ok(()));
        for other in ["audit.read", "mail.*", "users.impersonate", "unknown"] {
            admin.permissions = BTreeSet::from(["mail.security".into(), other.into()]);
            assert_eq!(
                authorize(project(&true, &admin, 7), 7),
                Err(Denial::Forbidden)
            );
        }
        admin.permissions = BTreeSet::from(["security.write".into()]);
        assert_eq!(
            authorize(project(&true, &admin, 7), 7),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn direct_actor_and_admin_share_a_nonzero_session_independent_of_resource() {
        let admin = grants();
        let valid = || project(&true, &admin, BINDING.tenant_id);
        let mixed = BTreeSet::from(["security".into(), "system".into()]);
        assert_ne!(valid().user.1, BINDING.generation);
        assert_eq!(authorize(valid(), 7), Ok(()));
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 9),
                admin: (0, 9),
                ..valid()
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..valid()
            },
            Access {
                admin: (2, 9),
                ..valid()
            },
            Access {
                admin: (1, 8),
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
            assert_eq!(authorize(access, 7), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn both_bindings_precede_terminal_observation_and_disclosure() {
        let mut guard = guard();
        let admin = grants();
        let other = Binding {
            generation: 43,
            ..BINDING
        };
        let foreign = || Request {
            binding: other,
            ..request(1, b"")
        };
        let stopped = |reason| Live {
            state: State::Stopped(reason),
            policy: None,
            ..LIVE
        };
        let hold = stopped(Terminal::LegalHold);
        assert_eq!(
            guard.inspect(&false, &admin, &hold, foreign(), -1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: other,
                ..hold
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
            let denial = Err(Denial::Stopped(reason));
            assert_eq!(
                guard.inspect(&false, &admin, &stopped(reason), request(0, b""), -1),
                denial
            );
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, request(1, b""), 0),
                denial
            );
            assert_eq!(
                guard.observe(&stopped(Terminal::Disabled)),
                Err(Denial::Stopped(reason))
            );
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, foreign(), 0),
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
    }

    #[test]
    fn quarantine_and_invalid_inputs_never_bypass_authorization() {
        let mut guard = guard();
        let admin = grants();
        let tight = Policy {
            max_decoded_bytes: 1,
            ..Policy::default()
        };
        let quarantine = Live {
            state: State::Quarantined,
            policy: Some(tight),
            ..LIVE
        };
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let oversized = vec![0; MAX_FIELD_BYTES + 1];
        assert_eq!(
            guard.inspect(
                &true,
                &admin,
                &quarantine,
                Request {
                    binding: foreign,
                    ..request(1, b"")
                },
                1
            ),
            Err(Denial::InvalidBinding)
        );
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            for now in [-1, 1, i64::MAX] {
                assert_eq!(
                    guard.inspect(&false, &admin, &live, request(0, &oversized), now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!((guard.held_floor, guard.last_now), (Policy::MAX, 0));
        assert_eq!(
            guard.inspect(&true, &admin, &quarantine, request(0, &oversized), 1),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1, b"xx"), 2),
            Err(Denial::Word(WordError::DecodedBytesLimit))
        );
        assert_eq!(guard.held_floor, tight);
    }

    #[test]
    fn a_denied_scan_still_latches_every_limit_against_stale_policy() {
        let mut guard = guard();
        let admin = grants();
        let tight = Policy {
            allowed_charsets: UTF_8,
            strict_length: true,
            max_words: 1,
            max_decoded_bytes: 64,
            max_ttl_seconds: 5,
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for snapshot in [live, LIVE] {
            assert_eq!(
                guard.inspect(&true, &admin, &snapshot, request(1, b"x"), 4),
                Err(Denial::InvalidScan)
            );
        }
        for (value, error) in [
            ("=?US-ASCII?Q?a?=".to_owned(), WordError::UnsupportedCharset),
            (
                format!("=?UTF-8?Q?{}?=", "a".repeat(64)),
                WordError::WordTooLong,
            ),
            (
                "=?UTF-8?Q?a?= =?UTF-8?Q?b?=".to_owned(),
                WordError::WordLimit,
            ),
            ("a".repeat(65), WordError::DecodedBytesLimit),
        ] {
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, request(1, value.as_bytes()), 5),
                Err(Denial::Word(error))
            );
        }
        assert!(guard
            .inspect(&true, &admin, &LIVE, request(1, b"=?UTF-8?Q?a?="), 5)
            .is_ok());
        assert_eq!(guard.held_floor, tight);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_time_leave_both_floors_and_keys_intact() {
        let mut guard = guard();
        let admin = grants();
        let held = Policy {
            allowed_charsets: UTF_8 | US_ASCII,
            ..Policy::MAX
        };
        let live = Live {
            policy: Some(held),
            ..LIVE
        };
        assert!(guard
            .inspect(&true, &admin, &live, request(1, b"a"), 2)
            .is_ok());
        let next = Policy {
            max_words: 1,
            ..Policy::default()
        };
        let disjoint = Policy {
            allowed_charsets: ISO_8859_1,
            ..next
        };
        assert_eq!(disjoint.validate(), Ok(()));
        for policy in [
            None,
            Some(disjoint),
            Some(Policy {
                allowed_charsets: 0,
                ..next
            }),
            Some(Policy {
                allowed_charsets: 128 | UTF_8,
                ..next
            }),
            Some(Policy {
                max_words: 0,
                ..next
            }),
            Some(Policy {
                max_words: usize::MAX,
                ..next
            }),
            Some(Policy {
                max_decoded_bytes: 0,
                ..next
            }),
            Some(Policy {
                max_decoded_bytes: usize::MAX,
                ..next
            }),
            Some(Policy {
                max_ttl_seconds: 0,
                ..next
            }),
            Some(Policy {
                max_ttl_seconds: i64::MAX,
                ..next
            }),
        ] {
            assert_eq!(
                guard.inspect(
                    &true,
                    &admin,
                    &Live { policy, ..LIVE },
                    request(2, b"a"),
                    20
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 1, i64::MAX] {
            let update = Live {
                policy: Some(next),
                ..LIVE
            };
            assert_eq!(
                guard.inspect(&true, &admin, &update, request(2, b"a"), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (held, 2));
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1, b"a"), 3),
            Err(Denial::Replay)
        );
        let overlap = Policy {
            allowed_charsets: UTF_8 | ISO_8859_1,
            ..next
        };
        let update = Live {
            policy: Some(overlap),
            ..LIVE
        };
        assert!(guard
            .inspect(&true, &admin, &update, request(2, b"a"), 3)
            .is_ok());
        assert_eq!(guard.held_floor.allowed_charsets, UTF_8);
    }

    #[test]
    fn replay_is_per_nonzero_key_and_reclaimed_at_exclusive_expiry() {
        let mut guard = guard();
        let admin = grants();
        for bad in [
            request(0, b"a"),
            Request {
                expires_at: 0,
                ..request(1, b"a")
            },
            Request {
                expires_at: i64::MIN,
                ..request(1, b"a")
            },
            Request {
                expires_at: i64::MAX,
                ..request(1, b"a")
            },
        ] {
            assert_eq!(
                guard.inspect(&true, &admin, &LIVE, bad, 0),
                Err(Denial::InvalidScan)
            );
        }
        let second = || Request {
            expires_at: 20,
            ..request(2, b"a")
        };
        assert!(guard
            .inspect(&true, &admin, &LIVE, request(1, b"a"), 0)
            .is_ok());
        assert!(guard.inspect(&true, &admin, &LIVE, second(), 1).is_ok());
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1, b"b"), 9),
            Err(Denial::Replay)
        );
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, second(), 10),
            Err(Denial::Replay)
        );
        assert_eq!(guard.receipts.len(), 1);
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, request(1, b"a"), 10),
            Err(Denial::InvalidScan)
        );
        guard.receipts.resize(MAX_RECEIPTS, ([3; 32], 11));
        let fresh = || Request {
            expires_at: 15,
            ..request(4, b"x")
        };
        assert_eq!(
            guard.inspect(&true, &admin, &LIVE, fresh(), 10),
            Err(Denial::Capacity)
        );
        assert!(guard.inspect(&true, &admin, &LIVE, fresh(), 11).is_ok());
        assert_eq!(guard.receipts.len(), 2);
    }

    #[test]
    fn strict_and_compatibility_word_limits_include_the_entire_wire_form() {
        let q = |n| format!("=?UTF-8?Q?{}?=", "x".repeat(n));
        let exact = q(63);
        assert_eq!(exact.len(), 75);
        assert_eq!(
            check(&exact),
            Ok(Report {
                words: 1,
                decoded_bytes: 63
            })
        );
        let relaxed = |s: &str| screen(Input::UnfoldedHeader(s.as_bytes()), Policy::MAX);
        for long in [
            q(64),
            format!("=?UTF-8?B?{}?=", STANDARD.encode([b'a'; 46])),
        ] {
            assert_eq!(long.len(), 76);
            assert_eq!(check(&long), Err(WordError::WordTooLong));
            assert!(relaxed(&long).is_ok());
        }
        assert!(relaxed(&q(MAX_LINE_BYTES - 12)).is_ok());
        assert_eq!(
            relaxed(&q(MAX_LINE_BYTES - 11)),
            Err(WordError::WordTooLong)
        );
        assert_eq!(
            relaxed(&q(64).replace("?=", "=0D?=")),
            Err(WordError::InvalidText)
        );
        assert_eq!(
            check(&"x".repeat(MAX_FIELD_BYTES + 1)),
            Err(WordError::FieldTooLarge)
        );
    }

    #[test]
    fn count_rendered_utf8_bytes_and_only_elide_spaces_between_words() {
        let field = "  名 =?uS-AsCiI?q?A_B=5f?=   =?UtF-8?b?w6k=?= =?iso-8859-1?Q?=E9?= x ";
        let size = "  名 A B_éé x ".len();
        let limited = |max_words, max_decoded_bytes| {
            screen(
                Input::UnfoldedHeader(field.as_bytes()),
                Policy {
                    max_words,
                    max_decoded_bytes,
                    ..Policy::default()
                },
            )
        };
        assert_eq!(
            limited(3, size),
            Ok(Report {
                words: 3,
                decoded_bytes: size
            })
        );
        assert_eq!(limited(2, size), Err(WordError::WordLimit));
        assert_eq!(limited(3, size - 1), Err(WordError::DecodedBytesLimit));
        let limit = Policy::MAX.max_words;
        let many = vec!["=?UTF-8?Q?a?="; limit].join(" ");
        assert_eq!(
            check(&many),
            Ok(Report {
                words: limit,
                decoded_bytes: limit
            })
        );
        assert_eq!(
            check(&format!("{many} =?UTF-8?B?!!?=")),
            Err(WordError::WordLimit)
        );
        assert_eq!(check(""), Ok(Report::default()));
    }

    #[test]
    fn reject_aliases_obsolete_charsets_bad_framing_and_malformed_transfers() {
        for label in [
            "UTF-7",
            "UTF7",
            "UTF-16",
            "UTF8",
            "ascii",
            "latin1",
            "utf-8*en",
            "windows-1252",
            "IBM037",
        ] {
            assert_eq!(
                check(&format!("=?{label}?Q?a?=")),
                Err(WordError::UnsupportedCharset)
            );
        }
        for value in [
            "=?",
            "=??Q?a?=",
            "=?UTF-8?Q??=",
            "=?UTF-8?Q?x?",
            "=?UTF-8?X?a?=",
            "=?UTF-8?Q?a b?=",
            "=?UTF-8?Q?a?b?=",
            "prefix=?UTF-8?Q?a?=",
            "=?UTF-8?Q?a?=suffix",
            "=?UTF-8?Q?a?==?UTF-8?Q?b?=",
            "=?US-ASCII?B?w6k=?=",
            "=?UTF-8?Q?=C3?= =?UTF-8?Q?=A9?=",
            "=?UTF-8?Q?=C0=80?=",
            "=?UTF-8?Q?=ED=A0=80?=",
        ] {
            assert!(check(value).is_err());
        }
        for q in ["=", "=2", "=+1", "==", "=gg", "é"] {
            assert_eq!(check(&format!("=?UTF-8?Q?{q}?=")), Err(WordError::InvalidQ));
        }
        for b in ["YQ", "YQ=", "YR==", "YQ==YQ==", "!!!!", "-_=="] {
            assert_eq!(
                check(&format!("=?UTF-8?B?{b}?=")),
                Err(WordError::InvalidBase64)
            );
        }
        assert_eq!(
            screen(Input::Rfc2231Parameter(b"=?UTF-8?Q?a?="), Policy::default()),
            Err(WordError::ParameterInput)
        );
    }

    #[test]
    fn no_literal_or_decoded_header_injection_or_invisible_text() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200e}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let text = format!("a{c}b");
            let b = STANDARD.encode(&text);
            let q: String = text.bytes().map(|b| format!("={b:02X}")).collect();
            for value in [text, format!("=?UTF-8?B?{b}?="), format!("=?UTF-8?Q?{q}?=")] {
                assert_eq!(check(&value), Err(WordError::InvalidText));
            }
        }
        for raw in [
            "=?UTF-8?Q?a=0d=0ABcc:_x?=",
            "=?UTF-8?B?DQpCY2M6IHg=?=",
            "=?US-ASCII?Q?=0A?=",
            "=?ISO-8859-1?Q?=00?=",
            "=?ISO-8859-1?Q?=0C?=",
            "=?ISO-8859-1?Q?=85?=",
            "=?ISO-8859-1?Q?=EF=BB?= =?ISO-8859-1?B?vw==?=",
        ] {
            assert_eq!(check(raw), Err(WordError::InvalidText));
        }
        assert_eq!(
            check("=?UTF-8?Q?=3D?=  =?US-ASCII?B?Pw==?="),
            Err(WordError::NestedWord)
        );
    }

    #[test]
    fn diagnostics_only_expose_categories_and_counts() {
        let mut guard = guard();
        let admin = grants();
        let payload = STANDARD.encode("private-text");
        let value = format!("private-sender =?UTF-8?B?{payload}?=");
        let report = guard
            .inspect(&true, &admin, &LIVE, request(1, value.as_bytes()), 0)
            .unwrap();
        let bad = format!("{value} =?private-label?Q?private-body?=");
        let error = guard
            .inspect(&true, &admin, &LIVE, request(2, bad.as_bytes()), 0)
            .unwrap_err();
        let diagnostics = format!("{report:?} {error:?} {error}");
        for marker in [
            "private-text",
            "private-sender",
            "private-body",
            "private-label",
            &payload,
        ] {
            assert!(!diagnostics.contains(marker));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2047_0075_0002_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn both_transfers_agree_with_strict_depth_guard(
            bytes in proptest::collection::vec(any::<u8>(), 1..=21)
        ) {
            use crate::mime_encoded_word_depth_guard as depth;
            let q: String = bytes.iter().map(|b| format!("={b:02X}")).collect();
            let b = STANDARD.encode(&bytes);
            let word = format!("=?UTF-8?B?{b}?=");
            let expected = depth::inspect(depth::Input::UnfoldedHeader(word.as_bytes()), depth::Policy::MAX, 0);
            prop_assert_eq!(check(&word).map_err(depth::Error::Word), expected);
            prop_assert_eq!(check(&format!("=?UTF-8?Q?{q}?=")), check(&word));
        }
    }
}
