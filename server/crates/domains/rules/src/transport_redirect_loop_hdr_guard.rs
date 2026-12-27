//! Offline redirect admission for one transport rule generation. Serialize all
//! attempts, including retries, through the same guard. Carry the branch ID,
//! ingress time and returned count in trusted queue metadata, independently of
//! the message. Never reconstruct a fresh branch from missing headers. The
//! marker authenticates this exact binding and cannot migrate to another rule.
//!
//! The caller owns destination and cycle checks, durable fences and atomic
//! enqueue of the updated headers and count. A reservation survives failed
//! handoff. Stop on any denial or loss of trusted history.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::rule_action_throttle::MAX_HOPS;
use crate::rule_action_throttle::{MAX_DELIVERIES_PER_HOUR, WINDOW_SECONDS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

pub const HEADER: &str = "X-Setjoin-Loop-Hop";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    /// Inclusive of the proposed redirect. Only tighten within a generation.
    pub max_hops: usize,
}

/// Supply confirmed terminal evidence even on a partial policy read.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    /// Unique server-issued branch identity, independent of RFC Message-ID.
    pub message_id: [u8; 16],
    /// Immutable UTC Unix seconds. Branches expire after
    /// [one throttle window](crate::rule_action_throttle::WINDOW_SECONDS).
    pub issued_at: i64,
    /// Only a proven original has Some(0). Unknown history is None.
    pub hop_count: Option<usize>,
}

/// Content-free reasons. Only the edited message carries the wire value.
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
    InvalidTrace,
    Replay,
    HopLimit,
    InvalidHeaders,
    ConflictingMarker,
    InvalidMarker,
    Capacity,
}

// Exact system column of admin-identity's private PERM_CLASSES, including
// shared reads. The parity test below guards against drift.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_pipeline: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [permission] = PIPELINE;
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || !self.unconfined
            || self.roles == 0
            || self.admin_scope.is_some_and(|id| id != tenant)
            // One unrelated unrestricted role cannot widen a scoped grant.
            || (!self.global_pipeline && (self.admin_scope != Some(tenant) || self.roles != 1))
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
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
        global_pipeline: admin.global_any(&PIPELINE),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

struct History {
    expires_at: i64,
    // A rejected attempt closes only this branch until its original expiry.
    expected: Option<usize>,
}

pub struct Guard<'a> {
    binding: Binding,
    key: &'a [u8; 32],
    terminal: Option<Denial>,
    held_floor: usize,
    last_now: Option<i64>,
    history: HashMap<[u8; 16], History>,
}

impl<'a> Guard<'a> {
    /// Pin a dedicated secret for the lifetime of this generation.
    pub fn new(binding: Binding, key: &'a [u8; 32]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if digest(*key) == digest([0; 32]) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            key,
            terminal: None,
            held_floor: MAX_HOPS,
            last_now: None,
            history: HashMap::new(),
        })
    }

    /// Clockless. Stronger evidence supersedes an earlier stop. Quarantine
    /// is reversible and visible only during authorized admission.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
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

    /// Supply live sealed principals from one admission and the complete
    /// unfolded header block with duplicates intact. Failure leaves it intact.
    pub fn apply(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request,
        headers: &mut Vec<(String, String)>,
        now: i64,
    ) -> Result<usize, Denial> {
        self.apply_with(live, request, headers, now, |tenant| {
            authorize(user, admin, tenant)
        })
    }

    fn apply_with(
        &mut self,
        live: &Snapshot,
        request: Request,
        headers: &mut Vec<(String, String)>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<usize, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding || !(1..=MAX_HOPS).contains(&policy.max_hops) {
            return Err(Denial::InvalidPolicy);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }

        // Retain validated restrictions even if the message fails. Never
        // reclaim history using a rejected clock or policy snapshot.
        self.held_floor = self.held_floor.min(policy.max_hops);
        if self.last_now != Some(now) {
            self.history.retain(|_, entry| entry.expires_at > now);
            self.last_now = Some(now);
        }
        if request.message_id == [0; 16] || !(0..=now).contains(&request.issued_at) {
            return Err(Denial::InvalidTrace);
        }
        let expires_at = request
            .issued_at
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| now < end)
            .ok_or(Denial::InvalidTrace)?;
        if !self.history.contains_key(&request.message_id) {
            if self.history.len() >= MAX_DELIVERIES_PER_HOUR {
                return Err(Denial::Capacity);
            }
            self.history.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        let entry = self.history.entry(request.message_id).or_insert(History {
            expires_at,
            expected: request.hop_count,
        });
        let expected = entry.expected.take();
        let count = request.hop_count.ok_or(Denial::InvalidTrace)?;
        if entry.expires_at != expires_at || expected != Some(count) {
            return Err(Denial::Replay);
        }
        let next = count
            .checked_add(1)
            .filter(|&n| n <= self.held_floor)
            .ok_or(Denial::HopLimit)?;
        stamp(headers, self.key, request, count, next)?;
        entry.expected = Some(next);
        Ok(next)
    }
}

fn digest(bytes: [u8; 32]) -> CtOutput<Sha256> {
    CtOutput::new(bytes.into())
}

// RFC 2104, fixed 32-byte key and 64-byte SHA-256 block. All fields after
// the domain separator are fixed width. No address or rule ID goes on wire.
fn tag(key: &[u8; 32], request: Request, hops: usize) -> Result<CtOutput<Sha256>, Denial> {
    let pad = |byte| {
        let mut block = [byte; 64];
        for (slot, k) in block.iter_mut().zip(key) {
            *slot ^= k;
        }
        block
    };
    let Binding {
        tenant_id,
        rule_id,
        generation,
    } = request.binding;
    let hops = u64::try_from(hops).map_err(|_| Denial::HopLimit)?;
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(b"setjoin-redirect-loop-hop:v1\0")
        .chain_update(tenant_id.to_be_bytes())
        .chain_update(rule_id.to_be_bytes())
        .chain_update(generation.0.to_be_bytes())
        .chain_update(request.message_id)
        .chain_update(request.issued_at.to_be_bytes())
        .chain_update(hops.to_be_bytes())
        .finalize();
    let result = CtOutput::<Sha256>::new(
        Sha256::new()
            .chain_update(pad(0x5c))
            .chain_update(inner)
            .finalize(),
    );
    if result == digest([0; 32]) {
        return Err(Denial::InvalidMarker);
    }
    Ok(result)
}

// Canonical v1:<positive decimal count>:<64 lowercase hex digits>. The
// independent queue count selects the expected MAC even on a fresh guard.
fn verify(value: &str, key: &[u8; 32], request: Request, count: usize) -> Result<(), Denial> {
    use Denial::InvalidMarker;
    let (number, hex) = value
        .strip_prefix("v1:")
        .and_then(|rest| rest.split_once(':'))
        .ok_or(InvalidMarker)?;
    if number.starts_with('0')
        || !number.bytes().all(|b| b.is_ascii_digit())
        || number.parse::<usize>() != Ok(count)
    {
        return Err(InvalidMarker);
    }
    let supplied = digest(Digest::from_hex(hex).map_err(|_| InvalidMarker)?.0);
    if supplied == digest([0; 32]) || supplied != tag(key, request, count)? {
        return Err(InvalidMarker);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn conflicting(name: &str) -> bool {
    const PREFIX: &str = "X-Setjoin-";
    const MARKERS: &[&str] = &[
        "X-Loop",
        "X-MS-Exchange-Transport-Rules-Loop",
        "X-MS-Exchange-Inbox-Rules-Loop",
        "X-MS-Exchange-ForwardingLoop",
    ];
    MARKERS.iter().any(|m| name.eq_ignore_ascii_case(m))
        || (name
            .get(..PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
            && name
                .split('-')
                .any(|p| p.eq_ignore_ascii_case("loop") || p.eq_ignore_ascii_case("hop")))
}

fn wire_bytes(name: &str, value: &str) -> Result<usize, Denial> {
    name.len()
        .checked_add(2) // ": "
        .and_then(|n| n.checked_add(value.len()))
        .filter(|&n| n <= MAX_LINE_BYTES)
        .and_then(|n| n.checked_add(2)) // CRLF
        .ok_or(Denial::InvalidHeaders)
}

fn stamp(
    headers: &mut Vec<(String, String)>,
    key: &[u8; 32],
    request: Request,
    count: usize,
    next: usize,
) -> Result<(), Denial> {
    use Denial::*;
    if headers.len() > MAX_HEADERS {
        return Err(InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut marker = None;
    for (index, (name, value)) in headers.iter().enumerate() {
        let size = wire_bytes(name, value)?;
        remaining = remaining.checked_sub(size).ok_or(InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.chars().any(forbidden)
        {
            return Err(InvalidHeaders);
        }
        if name.eq_ignore_ascii_case(HEADER) {
            if marker.replace((index, value, size)).is_some() {
                return Err(ConflictingMarker);
            }
        } else if conflicting(name) {
            return Err(ConflictingMarker);
        }
    }

    match marker {
        None if count != 0 => return Err(InvalidMarker),
        None if headers.len() == MAX_HEADERS => return Err(InvalidHeaders),
        None => {}
        Some(_) if count == 0 => return Err(InvalidMarker),
        Some((_, value, size)) => {
            verify(value, key, request, count)?;
            remaining = remaining.checked_add(size).ok_or(InvalidHeaders)?;
        }
    }

    let mac = tag(key, request, next)?.into_bytes();
    let mut value = String::new();
    // "v1:", up to 20 decimal digits, ":", 64 hex digits.
    value.try_reserve_exact(88).map_err(|_| Capacity)?;
    write!(value, "v1:{next}:{mac:x}").map_err(|_| Capacity)?;
    if wire_bytes(HEADER, &value)? > remaining {
        return Err(InvalidHeaders);
    }
    if let Some((index, _, _)) = marker {
        headers.get_mut(index).ok_or(InvalidHeaders)?.1 = value;
    } else {
        let mut name = String::new();
        name.try_reserve_exact(HEADER.len()).map_err(|_| Capacity)?;
        name.push_str(HEADER);
        headers.try_reserve(1).map_err(|_| Capacity)?;
        headers.push((name, value));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 31,
        generation: Generation(3),
    };
    const OTHER: Binding = Binding {
        rule_id: 32,
        ..BINDING
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        max_hops: 3,
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        disabled: false,
        revoked: false,
        quarantined: false,
        policy: Some(POLICY),
    };
    const REQUEST: Request = Request {
        binding: BINDING,
        message_id: [11; 16],
        issued_at: 0,
        hop_count: Some(0),
    };
    const KEY: &[u8; 32] = &[23; 32];
    // Independently computed with HMACSHA256 over the fixed-width v1 fields.
    const FIRST: &str = "v1:1:2fa3895ccea6be0d0b3562e9ffd880adcd2828bd5054d368058974a9cb12affd";

    fn guard() -> Result<Guard<'static>, Denial> {
        Guard::new(BINDING, KEY)
    }

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    fn apply(
        g: &mut Guard<'_>,
        request: Request,
        headers: &mut Vec<(String, String)>,
    ) -> Result<usize, Denial> {
        g.apply_with(&LIVE, request, headers, 0, |_| Ok(()))
    }

    #[test]
    fn binding_before_latches_and_clockless_priority() -> Result<(), Denial> {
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
            assert!(matches!(Guard::new(binding, KEY), Err(InvalidBinding)));
        }
        assert!(matches!(Guard::new(BINDING, &[0; 32]), Err(InvalidPolicy)));
        let mut g = guard()?;
        let foreign = Request {
            binding: OTHER,
            ..REQUEST
        };
        let hold = Snapshot {
            legal_hold: true,
            ..LIVE
        };
        assert_eq!(
            g.apply_with(&hold, foreign, &mut vec![], -1, |_| Err(Forbidden)),
            Err(InvalidBinding)
        );
        g.observe(&LIVE)?;
        for (snapshot, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    revoked: true,
                    disabled: true,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Snapshot {
                    compromised: true,
                    ..LIVE
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: true,
                    ..LIVE
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..LIVE
                },
                Immutable,
            ),
            (hold, LegalHold),
        ] {
            let partial = Snapshot {
                policy: None,
                ..snapshot
            };
            assert_eq!(
                g.apply_with(&partial, REQUEST, &mut vec![], i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
            assert_eq!(
                g.observe(&Snapshot {
                    binding: OTHER,
                    ..hold
                }),
                Err(InvalidBinding)
            );
            assert_eq!(apply(&mut g, foreign, &mut vec![]), Err(InvalidBinding));
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_headers() -> Result<(), Denial> {
        let mut g = guard()?;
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
            LIVE,
        ] {
            for now in [-1, 0, i64::MAX] {
                assert_eq!(
                    g.apply_with(
                        &live,
                        REQUEST,
                        &mut vec![field("X-Loop", "")],
                        now,
                        |_| Err(Forbidden)
                    ),
                    Err(Forbidden)
                );
            }
        }
        g.observe(&quarantined)?;
        assert_eq!(
            g.apply_with(&quarantined, REQUEST, &mut vec![], 0, |_| Ok(())),
            Err(Quarantined)
        );
        assert_eq!(
            g.apply_with(
                &quarantined,
                Request {
                    binding: OTHER,
                    ..REQUEST
                },
                &mut vec![],
                0,
                |_| Ok(())
            ),
            Err(InvalidBinding)
        );
        assert_eq!(g.last_now, None);
        assert!(g.history.is_empty());
        assert_eq!(apply(&mut g, REQUEST, &mut vec![]), Ok(1));
        Ok(())
    }

    #[test]
    fn exact_system_permissions_and_direct_pipeline_scope() -> Result<(), Denial> {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .ok_or(Forbidden)?;
        let (table, _) = source.split_once("];").ok_or(Forbidden)?;
        let canonical: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(name, _)| name.split('"').nth(1))
            .collect();
        assert_eq!(canonical, SYSTEM_PERMISSIONS.iter().copied().collect());

        let identity = (ActorId::new(9).map_err(|_| Forbidden)?, Generation(8));
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let access = Access {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_pipeline: false,
            classes: Some(&set(&["system"])),
            permissions: &set(&["mail.pipeline", "users.read"]),
        };
        access.require_direct_user(7)?;
        Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..access
        }
        .require_direct_user(7)?;
        for limited in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(limited.require_direct_user(7), Err(Forbidden));
            Access {
                global_pipeline: true,
                ..limited
            }
            .require_direct_user(7)?;
        }
        let zero = (identity.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (identity.0, Generation(9)),
                ..access
            },
            Access {
                admin: (ActorId::new(4).map_err(|_| Forbidden)?, identity.1),
                ..access
            },
            Access {
                direct: false,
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
                admin_scope: Some(8),
                global_pipeline: true,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&set(&["security"])),
                ..access
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..access
            },
            Access {
                permissions: &set(&["users.read"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "users.impersonate"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "mail.security"]),
                ..access
            },
            Access {
                permissions: &set(&["mail.pipeline", "mail.pipeline.extra"]),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        Ok(())
    }

    #[test]
    fn known_answer_and_inclusive_ceiling() -> Result<(), Denial> {
        let mut g = guard()?;
        let mut headers = vec![field("Subject", "Hello 世界")];
        assert_eq!(apply(&mut g, REQUEST, &mut headers), Ok(1));
        assert_eq!(
            headers,
            [field("Subject", "Hello 世界"), field(HEADER, FIRST)]
        );
        headers[1].0.make_ascii_lowercase();
        for count in 1..3 {
            let request = Request {
                hop_count: Some(count),
                ..REQUEST
            };
            assert_eq!(apply(&mut g, request, &mut headers), Ok(count + 1));
            assert_eq!(headers.len(), 2);
            assert!(headers[1].1.starts_with(&format!("v1:{}:", count + 1)));
        }
        let before = headers.clone();
        assert_eq!(
            apply(
                &mut g,
                Request {
                    hop_count: Some(3),
                    ..REQUEST
                },
                &mut headers
            ),
            Err(HopLimit)
        );
        assert_eq!(headers, before);
        assert_eq!(
            apply(
                &mut guard()?,
                Request {
                    hop_count: Some(usize::MAX),
                    ..REQUEST
                },
                &mut vec![]
            ),
            Err(HopLimit)
        );
        Ok(())
    }

    #[test]
    fn bad_policy_or_time_cannot_advance_clock_relax_or_tighten() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Snapshot {
            policy: Some(Policy {
                max_hops: 1,
                ..POLICY
            }),
            ..LIVE
        };
        for policy in [
            None,
            Some(Policy {
                max_hops: 0,
                ..POLICY
            }),
            Some(Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            }),
            Some(Policy {
                binding: OTHER,
                max_hops: 1,
            }),
        ] {
            assert_eq!(
                g.apply_with(
                    &Snapshot { policy, ..LIVE },
                    REQUEST,
                    &mut vec![],
                    99,
                    |_| Ok(())
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.apply_with(&tight, REQUEST, &mut vec![], now, |_| Ok(())),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, None);
        assert_eq!(g.held_floor, MAX_HOPS);
        let mut headers = vec![];
        assert_eq!(apply(&mut g, REQUEST, &mut headers), Ok(1));
        let bad = Request {
            message_id: [12; 16],
            ..REQUEST
        };
        assert_eq!(
            g.apply_with(&tight, bad, &mut vec![field("X-Loop", "")], 2, |_| Ok(())),
            Err(ConflictingMarker)
        );
        let continued = Request {
            hop_count: Some(1),
            ..REQUEST
        };
        assert_eq!(
            g.apply_with(&LIVE, continued, &mut headers, 1, |_| Ok(())),
            Err(InvalidClock)
        );
        assert_eq!(
            g.apply_with(&LIVE, continued, &mut headers, 2, |_| Ok(())),
            Err(HopLimit)
        );
        Ok(())
    }

    #[test]
    fn no_header_or_counter_reset_and_replays_are_branch_local() -> Result<(), Denial> {
        let next = Request {
            hop_count: Some(1),
            ..REQUEST
        };
        let mut g = guard()?;
        let mut headers = vec![];
        apply(&mut g, REQUEST, &mut headers)?;
        assert_eq!(apply(&mut g, REQUEST, &mut vec![]), Err(Replay));
        assert_eq!(apply(&mut g, next, &mut headers), Err(Replay));
        assert_eq!(
            apply(
                &mut g,
                Request {
                    message_id: [12; 16],
                    ..REQUEST
                },
                &mut vec![]
            ),
            Ok(1)
        );

        let mut g = guard()?;
        assert_eq!(apply(&mut g, next, &mut vec![]), Err(InvalidMarker));
        assert_eq!(apply(&mut g, REQUEST, &mut vec![]), Err(Replay));
        assert_eq!(
            apply(&mut guard()?, REQUEST, &mut headers),
            Err(InvalidMarker)
        );
        let mut g = guard()?;
        let mut stale = headers.clone();
        assert_eq!(apply(&mut g, next, &mut headers), Ok(2));
        assert_eq!(apply(&mut g, next, &mut stale), Err(Replay));
        Ok(())
    }

    #[test]
    fn reject_forgery_noncanonical_counts_and_cross_binding_reuse() -> Result<(), Denial> {
        let next = Request {
            hop_count: Some(1),
            ..REQUEST
        };
        for value in [
            FIRST.replace("v1:1:", "v1:01:"),
            FIRST.replace(":1:", ":+1:"),
            FIRST.replace(":1:", ":0:"),
            FIRST.replace(":1:", ":2:"),
            FIRST.replace("2fa3", "3fa3"),
            FIRST.replace("2fa3", "2FA3"),
            FIRST.replace("v1", "v2"),
            format!("v1:1:{}", "0".repeat(64)),
            format!("{FIRST} "),
            format!("{FIRST},{FIRST}"),
            String::new(),
        ] {
            let mut headers = vec![field(HEADER, &value)];
            assert_eq!(apply(&mut guard()?, next, &mut headers), Err(InvalidMarker));
            assert_eq!(headers, [field(HEADER, &value)]);
        }
        for binding in [
            OTHER,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let live = Snapshot {
                binding,
                policy: Some(Policy { binding, ..POLICY }),
                ..LIVE
            };
            let mut g = Guard::new(binding, KEY)?;
            assert_eq!(
                g.apply_with(
                    &live,
                    Request { binding, ..next },
                    &mut vec![field(HEADER, FIRST)],
                    0,
                    |_| Ok(())
                ),
                Err(InvalidMarker)
            );
        }
        for other in [
            Request {
                message_id: [12; 16],
                ..next
            },
            Request {
                issued_at: 1,
                ..next
            },
            Request {
                hop_count: Some(2),
                ..next
            },
        ] {
            assert_eq!(
                guard()?.apply_with(&LIVE, other, &mut vec![field(HEADER, FIRST)], 1, |_| Ok(())),
                Err(InvalidMarker)
            );
        }
        assert_eq!(
            apply(
                &mut Guard::new(BINDING, &[9; 32])?,
                next,
                &mut vec![field(HEADER, FIRST)]
            ),
            Err(InvalidMarker)
        );
        Ok(())
    }

    #[test]
    fn duplicates_conflicts_and_invisible_fields_are_atomic_denials() -> Result<(), Denial> {
        for name in [
            "x-SETJOIN-loop-hop",
            "X-Loop",
            "X-Setjoin-Loop",
            "X-Setjoin-Redirect-Hop",
            "X-Setjoin-Transport-Rule-Loop",
            "X-MS-Exchange-ForwardingLoop",
        ] {
            let mut headers = vec![field(HEADER, FIRST), field(name, FIRST)];
            let before = headers.clone();
            assert_eq!(
                apply(
                    &mut guard()?,
                    Request {
                        hop_count: Some(1),
                        ..REQUEST
                    },
                    &mut headers
                ),
                Err(ConflictingMarker)
            );
            assert_eq!(headers, before);
        }
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{00a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            for invalid in [
                field("Subject", &format!("a{c}b")),
                field(&format!("{HEADER}{c}"), "x"),
            ] {
                assert_eq!(
                    apply(&mut guard()?, REQUEST, &mut vec![invalid]),
                    Err(InvalidHeaders)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn input_and_final_wire_limits() -> Result<(), Denial> {
        let full = field("X", &"a".repeat(MAX_LINE_BYTES - 3));
        for mut headers in [
            vec![field("X", ""); MAX_HEADERS],
            vec![field("X", &"a".repeat(MAX_LINE_BYTES - 2))],
            vec![full.clone(); 66],
        ] {
            assert_eq!(
                apply(&mut guard()?, REQUEST, &mut headers),
                Err(InvalidHeaders)
            );
        }
        let mut headers = vec![full; 65];
        let available = MAX_HEADER_BYTES - 65000 - wire_bytes(HEADER, FIRST)? - 5;
        headers.push(field("X", &"a".repeat(available + 1)));
        assert_eq!(
            apply(&mut guard()?, REQUEST, &mut headers),
            Err(InvalidHeaders)
        );
        headers.last_mut().ok_or(InvalidHeaders)?.1.pop();
        assert_eq!(apply(&mut guard()?, REQUEST, &mut headers), Ok(1));
        Ok(())
    }

    #[test]
    fn last_hop_needs_room_for_the_extra_decimal_digit() -> Result<(), Denial> {
        let live = Snapshot {
            policy: Some(Policy {
                max_hops: MAX_HOPS,
                ..POLICY
            }),
            ..LIVE
        };
        let mut g = guard()?;
        let mut headers = vec![];
        for count in 0..9 {
            let request = Request {
                hop_count: Some(count),
                ..REQUEST
            };
            assert_eq!(
                g.apply_with(&live, request, &mut headers, 0, |_| Ok(())),
                Ok(count + 1)
            );
        }
        let request = Request {
            hop_count: Some(9),
            ..REQUEST
        };
        let mut fitting = headers.clone();
        assert_eq!(
            g.apply_with(&live, request, &mut fitting, 0, |_| Ok(())),
            Ok(10)
        );
        assert!(fitting[0].1.starts_with("v1:10:"));
        assert_eq!(
            g.apply_with(
                &live,
                Request {
                    hop_count: Some(10),
                    ..REQUEST
                },
                &mut fitting,
                0,
                |_| Ok(())
            ),
            Err(HopLimit)
        );

        // A fresh guard still requires the signed ninth hop and accounts
        // for both the removed line and its longer replacement.
        let available = MAX_HEADER_BYTES - wire_bytes(HEADER, &headers[0].1)?;
        let line = MAX_LINE_BYTES + 2;
        headers.extend(vec![field("X", &"a".repeat(line - 5)); available / line]);
        headers.push(field("X", &"a".repeat(available % line - 5)));
        let before = headers.clone();
        assert_eq!(
            guard()?.apply_with(&live, request, &mut headers, 0, |_| Ok(())),
            Err(InvalidHeaders)
        );
        assert_eq!(headers, before);
        Ok(())
    }

    #[test]
    fn bounded_history_reclaims_only_expired_branches() -> Result<(), Denial> {
        for bad in [
            Request {
                issued_at: -1,
                ..REQUEST
            },
            Request {
                issued_at: 1,
                ..REQUEST
            },
            Request {
                message_id: [0; 16],
                ..REQUEST
            },
            Request {
                hop_count: None,
                ..REQUEST
            },
        ] {
            assert_eq!(apply(&mut guard()?, bad, &mut vec![]), Err(InvalidTrace));
        }
        let mut g = guard()?;
        for id in 1..=MAX_DELIVERIES_PER_HOUR {
            g.history.insert(
                (id as u128).to_be_bytes(),
                History {
                    expires_at: WINDOW_SECONDS,
                    expected: None,
                },
            );
        }
        assert_eq!(apply(&mut g, REQUEST, &mut vec![]), Err(Capacity));
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut vec![], i64::MAX, |_| Ok(())),
            Err(InvalidClock)
        );
        assert_eq!(g.history.len(), MAX_DELIVERIES_PER_HOUR);
        assert_eq!(
            g.apply_with(&LIVE, REQUEST, &mut vec![], WINDOW_SECONDS, |_| Ok(())),
            Err(InvalidTrace)
        );
        let fresh = Request {
            issued_at: WINDOW_SECONDS,
            message_id: [12; 16],
            ..REQUEST
        };
        assert_eq!(
            g.apply_with(&LIVE, fresh, &mut vec![], WINDOW_SECONDS, |_| Ok(())),
            Ok(1)
        );
        assert_eq!(g.history.len(), 1);
        Ok(())
    }
}
