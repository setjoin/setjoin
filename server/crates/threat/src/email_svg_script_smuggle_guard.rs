//! Offline mail preflight for one complete, transfer-decoded UTF-8 SVG.
//! Bind the original bytes before reference expansion. Screen every attachment
//! and inline SVG subtree, and check the containing HTML separately. A pass
//! neither sanitizes markup nor releases quarantine.
//!
//! Serialize retries on one guard per immutable part. The caller owns durable
//! stops, policy floors and replay protection across processes and restarts.
#![forbid(unsafe_code)]

use crate::svg_script_attach_guard as svg;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
pub use svg::{Denial as SvgDenial, MAX_BYTES, MAX_DEPTH, MAX_ELEMENTS};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Placement {
    Attachment,
    Inline,
}

#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub part_id: i64,
    pub generation: Generation,
    pub placement: Placement,
    /// Server-computed SHA-256 of the complete decoded SVG.
    pub sha256: [u8; 32],
}

impl Binding {
    fn digest(self) -> CtOutput<Sha256> {
        CtOutput::new(self.sha256.into())
    }

    fn matches(self, other: Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.message_id == other.message_id
            && self.part_id == other.part_id
            && self.generation == other.generation
            && self.placement == other.placement
            && self.digest() == other.digest()
    }
}

/// Stronger evidence supersedes weaker stops in declaration order.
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

/// Inclusive budgets. The root counts at depth one, including an empty root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
    pub max_depth: usize,
    pub allow_attachment: bool,
    pub allow_inline: bool,
}

impl Limits {
    fn validated(self) -> Result<Self, Denial> {
        if !(1..=MAX_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_ELEMENTS).contains(&self.max_elements)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || !(self.allow_attachment || self.allow_inline)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validated()?;
        Self {
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_elements: self.max_elements.min(live.max_elements),
            max_depth: self.max_depth.min(live.max_depth),
            allow_attachment: self.allow_attachment && live.allow_attachment,
            allow_inline: self.allow_inline && live.allow_inline,
        }
        .validated()
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    /// Report trusted stops even when policy lookup failed.
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Server-issued scan ID with an immutable exclusive expiry in UTC seconds.
    pub scan_id: i64,
    pub expires_at: i64,
    pub bytes: &'a [u8],
}

/// Fixed internal reasons only. Do not expose diagnostics to senders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Stopped(Terminal),
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    Quarantined,
    PlacementDenied,
    InvalidScan,
    Replay,
    Capacity,
    Svg(SvgDenial),
}

pub struct EmailSvgScriptSmuggleGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailSvgScriptSmuggleGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.part_id <= 0
            || binding.generation == Generation(0)
            || binding.digest() == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor.validated()?,
            last_now: None,
            receipts: Vec::new(),
        })
    }

    /// Clockless observation of trusted terminal evidence. Quarantine is
    /// reversible and only visible to an authorized inspector.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !self.binding.matches(live.binding) {
            return Err(Denial::InvalidBinding);
        }
        if let State::Stopped(reason) = live.state {
            self.terminal = self.terminal.max(Some(reason));
        }
        match self.terminal {
            Some(reason) => Err(Denial::Stopped(reason)),
            None => Ok(()),
        }
    }

    /// Use sealed principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.binding.matches(request.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;

        let policy = live
            .policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(Denial::InvalidPolicy)?;
        let floor = self.held_floor.intersect(policy.limits)?;
        if !(0..MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|t| now < t) {
            return Err(Denial::InvalidClock);
        }
        // Commit only a valid, nonempty intersection. Tighten even on quarantine
        // or a rejected scan, and never revive expired IDs on clock rollback.
        self.held_floor = floor;
        self.last_now = Some(now);
        self.receipts.retain(|&(_, end)| now < end);
        if matches!(live.state, State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        let allowed = match self.binding.placement {
            Placement::Attachment => floor.allow_attachment,
            Placement::Inline => floor.allow_inline,
        };
        if !allowed {
            return Err(Denial::PlacementDenied);
        }
        if request.scan_id <= 0
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidScan);
        }
        if self.receipts.iter().any(|&(id, _)| id == request.scan_id) {
            return Err(Denial::Replay);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(Denial::Capacity);
        }
        if request.bytes.len() > floor.max_bytes {
            return Err(Denial::Svg(SvgDenial::ByteLimit));
        }
        if CtOutput::<Sha256>::new(Sha256::digest(request.bytes)) != self.binding.digest() {
            return Err(Denial::InvalidBinding);
        }
        screen(request.bytes, floor).map_err(Denial::Svg)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// The shared static SVG parser handles structure, declarations, invisible
// characters, references and active content. It only permits literal local
// fragments, so no URL or host ever needs parsing or resolution.
fn screen(bytes: &[u8], limits: Limits) -> Result<(), SvgDenial> {
    svg::inspect(
        bytes,
        svg::Limits {
            max_bytes: limits.max_bytes,
            max_elements: limits.max_elements,
            max_depth: limits.max_depth,
        },
    )?;

    // Mail also excludes a leading BOM and XML's three layout controls,
    // including zero-padded numeric references in text and quoted values.
    let xml = std::str::from_utf8(bytes).map_err(|_| SvgDenial::InvalidEncoding)?;
    if xml.starts_with('\u{feff}')
        || bytes.iter().any(u8::is_ascii_control)
        || xml.split("&#").skip(1).any(layout_reference)
        || xml.split('-').skip(1).any(zero_fraction)
    {
        return Err(SvgDenial::Obfuscation);
    }
    Ok(())
}

fn layout_reference(reference: &str) -> bool {
    let Some((number, _)) = reference.split_once(';') else {
        return false;
    };
    if let Some(hex) = number.strip_prefix('x') {
        matches!(hex.trim_start_matches('0'), "9" | "a" | "A" | "d" | "D")
    } else {
        matches!(number.trim_start_matches('0'), "9" | "10" | "13")
    }
}

// Reject negative decimal zero without floating-point rounding or mistaking
// a small nonzero coordinate such as -0.01 for zero.
fn zero_fraction(after_minus: &str) -> bool {
    after_minus
        .trim_start_matches('0')
        .strip_prefix('.')
        .is_some_and(|digits| {
            digits.starts_with('0')
                && !digits
                    .trim_start_matches('0')
                    .starts_with(|c: char| c.is_ascii_digit())
        })
}

// Exact security projection of admin-identity's private PERM_CLASSES, including
// shared permissions. The parity test below detects changes to that table.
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

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.global_any(SECURITY_PERMISSIONS),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_any: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
) -> Result<(), Denial> {
    // With multiple roles the unconfined grant could be unrelated to mail.security.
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

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_elements: MAX_ELEMENTS,
        max_depth: MAX_DEPTH,
        allow_attachment: true,
        allow_inline: true,
    };
    const SAFE: &[u8] = b"<svg><g><path d='M-0.01 2'/></g></svg>";
    const TENANT: i64 = 7;

    fn fixture(
        bytes: &[u8],
        placement: Placement,
    ) -> (EmailSvgScriptSmuggleGuard, Live, Request<'_>) {
        let binding = Binding {
            tenant_id: TENANT,
            message_id: 12,
            part_id: 3,
            generation: Generation(1),
            placement,
            sha256: Sha256::digest(bytes).into(),
        };
        let live = Live {
            binding,
            state: State::Active,
            policy: Some(policy(LIMITS)),
        };
        let request = Request {
            binding,
            scan_id: 1,
            expires_at: 100,
            bytes,
        };
        (
            EmailSvgScriptSmuggleGuard::new(binding, LIMITS).unwrap(),
            live,
            request,
        )
    }

    fn policy(limits: Limits) -> Policy {
        Policy {
            tenant_id: TENANT,
            limits,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, TENANT);
        Ok(())
    }

    fn scan(bytes: &[u8], placement: Placement) -> Result<(), Denial> {
        let (mut guard, live, request) = fixture(bytes, placement);
        guard.check(&live, request, 0, allow)
    }

    #[test]
    fn accepts_static_svg_and_only_local_fragment_links() {
        let svg = concat!(
            "<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink'>",
            "<title>A &amp; B &#x4E2D;</title><defs><path id='p' d='M0 1'/></defs>",
            "<use href='#p'/><use xlink:href='#p'/></svg>"
        );
        for placement in [Placement::Attachment, Placement::Inline] {
            assert_eq!(scan(svg.as_bytes(), placement), Ok(()));
            assert_eq!(scan(SAFE, placement), Ok(()));
            for key in ["href", "xlink:href"] {
                for value in [
                    "javascript:x",
                    "JaVaScRiPt&#58;x",
                    "data:image/svg+xml,x",
                    "DATA:text/html,x",
                    "http://example.test",
                    "HTTPS://example.test",
                    "h&#x74;tps://example.test",
                    "//example.test",
                    "../x",
                    " #p",
                    "&#35;p",
                    "",
                ] {
                    let input = format!("<svg xmlns:xlink='http://www.w3.org/1999/xlink'><image {key}='{value}'/></svg>");
                    assert!(matches!(
                        scan(input.as_bytes(), placement),
                        Err(Denial::Svg(
                            SvgDenial::ExternalReference | SvgDenial::UnsafeUri
                        ))
                    ));
                }
            }
        }
    }

    #[test]
    fn blocks_active_content_declarations_and_parser_ambiguity() {
        use SvgDenial::*;
        for (xml, reason) in [
            ("<svg><script/></svg>", Script),
            ("<svg><ns:ScRiPt/></svg>", Script),
            ("<svg><foreignObject/></svg>", ForeignObject),
            ("<svg><x:FoReIgNoBjEcT/></svg>", ForeignObject),
            ("<svg aria-label='>' OnLoad='x'/>", EventHandler),
            ("<svg><g ns:oNbegin='x'/></svg>", EventHandler),
            ("<svg onfuture='x'/>", EventHandler),
            ("<!DOCTYPE svg SYSTEM 'file:///example'><svg/>", Declaration),
            (
                "<!DoCtYpE svg [<!ENTITY x '&x;&x;'>]><svg>&x;</svg>",
                Declaration,
            ),
            (
                "<svg><!ENTITY x SYSTEM 'https://example.test'></svg>",
                Declaration,
            ),
            (
                "<svg><animate attributeName='href'/></svg>",
                UnsupportedContent,
            ),
            ("<svg><style/></svg>", UnsupportedContent),
            ("<svg><g></svg>", MalformedSvg),
            ("<svg/><svg/>", MalformedSvg),
            ("", MalformedSvg),
        ] {
            for placement in [Placement::Attachment, Placement::Inline] {
                assert_eq!(scan(xml.as_bytes(), placement), Err(Denial::Svg(reason)));
            }
        }
        assert_eq!(
            scan(b"<svg/>\xff", Placement::Inline),
            Err(Denial::Svg(InvalidEncoding))
        );
    }

    #[test]
    fn controls_invisibles_and_negative_zero_fail_closed() {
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
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            for value in [
                c.to_string(),
                format!("&#000{};", u32::from(c)),
                format!("&#x00{:X};", u32::from(c)),
            ] {
                let xml = format!("<svg aria-label='a{value}b'/>");
                assert_eq!(
                    scan(xml.as_bytes(), Placement::Inline),
                    Err(Denial::Svg(SvgDenial::Obfuscation))
                );
            }
        }
        for xml in [
            "\u{feff}<svg/>",
            "<svg width='-0.0'/>",
            "<svg><path d='M1 -00.000'/></svg>",
        ] {
            assert_eq!(
                scan(xml.as_bytes(), Placement::Attachment),
                Err(Denial::Svg(SvgDenial::Obfuscation))
            );
        }
    }

    #[test]
    fn checks_bindings_before_observing_or_disclosing_stops() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        let key = request.binding;
        let quarantine = Live {
            state: State::Quarantined,
            ..live
        };
        let stopped = Live {
            state: State::Stopped(Terminal::LegalHold),
            policy: None,
            ..live
        };
        let foreign = [
            Binding {
                tenant_id: 8,
                ..key
            },
            Binding {
                message_id: 13,
                ..key
            },
            Binding { part_id: 4, ..key },
            Binding {
                generation: Generation(2),
                ..key
            },
            Binding {
                placement: Placement::Attachment,
                ..key
            },
            Binding {
                sha256: [0; 32],
                ..key
            },
            Binding {
                sha256: [1; 32],
                ..key
            },
        ];
        for binding in foreign {
            for current in [&quarantine, &stopped] {
                assert_eq!(
                    guard.check(current, Request { binding, ..request }, 0, allow),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(
                guard.observe(&Live { binding, ..stopped }),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(guard.terminal, None);
        assert_eq!(guard.last_now, None);
        assert_eq!(
            guard.observe(&stopped),
            Err(Denial::Stopped(Terminal::LegalHold))
        );
        for binding in foreign {
            assert_eq!(
                guard.check(&live, Request { binding, ..request }, 0, allow),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                guard.observe(&Live { binding, ..live }),
                Err(Denial::InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..key
            },
            Binding {
                message_id: -1,
                ..key
            },
            Binding { part_id: 0, ..key },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                sha256: [0; 32],
                ..key
            },
        ] {
            assert!(matches!(
                EmailSvgScriptSmuggleGuard::new(binding, LIMITS),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn terminal_evidence_precedes_authorization_and_only_strengthens() {
        use Terminal::*;
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            let stopped = Live {
                state: State::Stopped(reason),
                policy: None,
                ..live
            };
            let expected = Err(Denial::Stopped(reason));
            assert_eq!(
                guard.check(&stopped, request, -1, |_| Err(Denial::Forbidden)),
                expected
            );
            assert_eq!(
                guard.observe(&Live {
                    state: State::Stopped(Disabled),
                    ..live
                }),
                expected
            );
            assert_eq!(guard.observe(&live), expected);
        }
    }

    #[test]
    fn forbidden_precedes_quarantine_policy_clock_and_content() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Attachment);
        let tight = Limits {
            max_bytes: 1,
            ..LIMITS
        };
        for state in [State::Active, State::Quarantined] {
            for (policy, now) in [(None, -1), (Some(policy(tight)), 10)] {
                let current = Live {
                    state,
                    policy,
                    ..live
                };
                assert_eq!(
                    guard.check(&current, request, now, |_| Err(Denial::Forbidden)),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(guard.held_floor, LIMITS);
        assert_eq!(guard.last_now, None);
        let quarantine = Live {
            state: State::Quarantined,
            policy: Some(policy(tight)),
            ..live
        };
        assert_eq!(guard.observe(&quarantine), Ok(()));
        assert_eq!(
            guard.check(&quarantine, request, 0, allow),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            guard.check(&live, request, 1, allow),
            Err(Denial::Svg(SvgDenial::ByteLimit))
        );
    }

    #[test]
    fn disjoint_floor_and_bad_snapshots_cannot_advance_time_or_evict_receipts() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        let held = Limits {
            allow_attachment: false,
            ..LIMITS
        };
        let initial = Live {
            policy: Some(policy(held)),
            ..live
        };
        assert_eq!(guard.check(&initial, request, 1, allow), Ok(()));
        let tight = Limits {
            max_bytes: 1,
            ..LIMITS
        };
        let disjoint = Limits {
            allow_inline: false,
            ..tight
        };
        assert_eq!(disjoint.validated(), Ok(disjoint));
        for bad in [
            None,
            Some(Policy {
                tenant_id: 8,
                limits: tight,
            }),
            Some(policy(disjoint)),
            Some(policy(Limits {
                allow_inline: false,
                allow_attachment: false,
                ..tight
            })),
            Some(policy(Limits {
                max_bytes: 0,
                ..tight
            })),
            Some(policy(Limits {
                max_bytes: usize::MAX,
                ..tight
            })),
            Some(policy(Limits {
                max_elements: 0,
                ..tight
            })),
            Some(policy(Limits {
                max_elements: usize::MAX,
                ..tight
            })),
            Some(policy(Limits {
                max_depth: 0,
                ..tight
            })),
            Some(policy(Limits {
                max_depth: usize::MAX,
                ..tight
            })),
        ] {
            assert_eq!(
                guard.check(
                    &Live {
                        policy: bad,
                        ..live
                    },
                    request,
                    101,
                    allow
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                guard.check(
                    &Live {
                        policy: Some(policy(tight)),
                        ..live
                    },
                    request,
                    now,
                    allow
                ),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.held_floor, held);
        assert_eq!(guard.receipts, [(1, 100)]);
        assert_eq!(guard.check(&live, request, 2, allow), Err(Denial::Replay));
        assert_eq!(
            guard.check(
                &live,
                Request {
                    scan_id: 2,
                    ..request
                },
                2,
                allow
            ),
            Ok(())
        );
        assert_eq!(guard.held_floor, held);
    }

    #[test]
    fn budgets_include_empty_elements_and_tightening_survives_a_denial() {
        let exact = Limits {
            max_bytes: SAFE.len(),
            max_depth: 3,
            max_elements: 3,
            ..LIMITS
        };
        for (limits, denial) in [
            (
                Limits {
                    max_bytes: SAFE.len() - 1,
                    ..exact
                },
                Denial::Svg(SvgDenial::ByteLimit),
            ),
            (
                Limits {
                    max_depth: 2,
                    ..exact
                },
                Denial::Svg(SvgDenial::DepthLimit),
            ),
            (
                Limits {
                    max_elements: 2,
                    ..exact
                },
                Denial::Svg(SvgDenial::ElementLimit),
            ),
            (
                Limits {
                    allow_attachment: false,
                    ..exact
                },
                Denial::PlacementDenied,
            ),
        ] {
            let (mut guard, live, request) = fixture(SAFE, Placement::Attachment);
            assert_eq!(
                guard.check(
                    &Live {
                        policy: Some(policy(exact)),
                        ..live
                    },
                    request,
                    0,
                    allow
                ),
                Ok(())
            );
            let next = Request {
                scan_id: 2,
                ..request
            };
            assert_eq!(
                guard.check(
                    &Live {
                        policy: Some(policy(limits)),
                        ..live
                    },
                    next,
                    1,
                    allow
                ),
                Err(denial)
            );
            assert_eq!(guard.check(&live, next, 2, allow), Err(denial));
            assert_eq!(guard.held_floor, limits);
        }
    }

    #[test]
    fn replay_is_per_part_bounded_and_reclaimed_at_exclusive_expiry() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Attachment);
        for invalid in [
            Request {
                scan_id: 0,
                ..request
            },
            Request {
                expires_at: 0,
                ..request
            },
            Request {
                expires_at: i64::MAX,
                ..request
            },
        ] {
            assert_eq!(
                guard.check(&live, invalid, 0, allow),
                Err(Denial::InvalidScan)
            );
        }
        assert_eq!(
            guard.check(
                &live,
                Request {
                    bytes: b"<svg/>",
                    ..request
                },
                0,
                allow
            ),
            Err(Denial::InvalidBinding)
        );
        assert!(guard.receipts.is_empty());
        for id in 1..=MAX_RECEIPTS {
            let scan_id = i64::try_from(id).unwrap();
            assert_eq!(
                guard.check(&live, Request { scan_id, ..request }, 0, allow),
                Ok(())
            );
        }
        assert_eq!(guard.check(&live, request, 99, allow), Err(Denial::Replay));
        let (mut other, snapshot, same_id) = fixture(SAFE, Placement::Inline);
        assert_eq!(other.check(&snapshot, same_id, 0, allow), Ok(()));
        let next = Request {
            scan_id: 1000,
            expires_at: 101,
            ..request
        };
        assert_eq!(guard.check(&live, next, 99, allow), Err(Denial::Capacity));
        assert_eq!(
            guard.check(&live, request, 100, allow),
            Err(Denial::InvalidScan)
        );
        assert_eq!(guard.check(&live, next, 100, allow), Ok(()));
        assert_eq!(guard.receipts, [(1000, 101)]);
        assert_eq!(
            guard.check(&live, request, 99, allow),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn permission_subset_matches_the_security_column_of_perm_classes() {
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
    fn requires_one_unconfined_tenant_role_and_enforced_security_class() {
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["audit".to_owned(), "security".to_owned()]);
        let mail = BTreeSet::from(["mail.security".to_owned()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let scope = Some(TENANT);
        let classes = Some(&security);
        let forbidden = Err(Denial::Forbidden);
        for perms in [&mail, &all] {
            assert_eq!(
                require_security(TENANT, scope, 1, true, false, classes, perms),
                Ok(())
            );
        }
        for (domain, roles, unconfined, global, sod) in [
            (None, 1, true, false, classes),
            (Some(8), 1, true, false, classes),
            (scope, 0, true, false, classes),
            (scope, 2, true, false, classes),
            (scope, 1, false, false, classes),
            (scope, 1, true, true, classes),
            (scope, 1, true, false, None),
            (scope, 1, true, false, Some(&mixed)),
        ] {
            assert_eq!(
                require_security(TENANT, domain, roles, unconfined, global, sod, &mail),
                forbidden
            );
        }
        for permission in ["users.impersonate", "audit.read", "mail.*", "unknown"] {
            let mut perms = mail.clone();
            perms.insert(permission.to_owned());
            assert_eq!(
                require_security(TENANT, scope, 1, true, false, classes, &perms),
                forbidden
            );
        }
        assert_eq!(
            require_security(TENANT, scope, 1, true, false, classes, &BTreeSet::new()),
            forbidden
        );
    }

    #[test]
    fn diagnostics_do_not_echo_sender_url_or_markup() {
        let input = b"<svg><title>private@example.test</title><image href='https://example.test/private'/></svg>";
        assert_eq!(
            format!("{:?}", scan(input, Placement::Attachment)),
            "Err(Svg(ExternalReference))"
        );
    }
}
