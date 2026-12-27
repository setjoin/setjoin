//! Offline mail preflight for one complete, transfer-decoded UTF-8 SVG.
//! Check every attachment and inline subtree before reference expansion, and
//! screen the containing HTML separately. Never treat a pass as sanitization.
//! Serialize retries per immutable message part. The caller owns durable stops,
//! policy floors and replay protection across processes and restarts.
#![forbid(unsafe_code)]

pub use crate::email_svg_script_smuggle_guard::{Binding, Placement, Request};
use crate::svg_script_attach_guard as svg;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
pub use svg::{Denial as SvgDenial, MAX_BYTES, MAX_DEPTH, MAX_ELEMENTS};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RECEIPTS: usize = 256;

fn matches_binding(bound: Binding, candidate: Binding) -> bool {
    bound.tenant_id == candidate.tenant_id
        && bound.message_id == candidate.message_id
        && bound.generation == candidate.generation
        && bound.part_id == candidate.part_id
        && bound.placement == candidate.placement
        && digest(bound) == digest(candidate)
}

fn digest(binding: Binding) -> CtOutput<Sha256> {
    CtOutput::new(binding.sha256.into())
}

/// Stronger evidence supersedes weaker stops in declaration order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Terminal {
    Disabled,
    Revoked,
    /// Permanent quarantine of this immutable generation.
    Quarantined,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    /// Reversible administrative pause, disclosed only after authorization.
    Quarantined,
    Stopped(Terminal),
}

/// Bit positions for permitted descendants. The mandatory outer svg is
/// structural and does not make otherwise disjoint policies overlap.
pub const ELEMENTS: [&str; 26] = [
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "a",
    "image",
    "title",
    "desc",
    "text",
    "tspan",
    "textPath",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polygon",
    "polyline",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "pattern",
    "marker",
];
pub const ALL_ELEMENTS: u32 = (1 << ELEMENTS.len()) - 1;

pub fn element_bit(name: &str) -> Option<u32> {
    let index = ELEMENTS.iter().position(|&element| element == name)?;
    1u32.checked_shl(u32::try_from(index).ok()?)
}

/// Inclusive budgets. The root counts at depth one, including an empty root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
    pub max_depth: usize,
    pub allowed_elements: u32,
    pub allow_attachment: bool,
    pub allow_inline: bool,
}

impl Limits {
    fn validated(self) -> Result<Self, Denial> {
        if !(1..=MAX_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_ELEMENTS).contains(&self.max_elements)
            || !(1..=MAX_DEPTH).contains(&self.max_depth)
            || self.allowed_elements == 0
            || self.allowed_elements & !ALL_ELEMENTS != 0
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
            allowed_elements: self.allowed_elements & live.allowed_elements,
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

pub struct EmailSvgScriptUriBanGuard {
    binding: Binding,
    terminal: Option<Terminal>,
    held_floor: Limits,
    last_now: Option<i64>,
    receipts: Vec<(i64, i64)>,
}

impl EmailSvgScriptUriBanGuard {
    pub fn new(binding: Binding, floor: Limits) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.message_id <= 0
            || binding.part_id <= 0
            || binding.generation == Generation(0)
            || digest(binding) == CtOutput::new([0; 32].into())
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

    /// Clockless trusted evidence. A permanent quarantine supersedes
    /// revocation. Reversible pauses are handled separately in inspect.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if !matches_binding(self.binding, live.binding) {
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
        if !matches_binding(self.binding, request.binding) {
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
        if CtOutput::<Sha256>::new(Sha256::digest(request.bytes)) != digest(self.binding) {
            return Err(Denial::InvalidBinding);
        }
        screen(request.bytes, floor).map_err(Denial::Svg)?;
        self.receipts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.receipts.push((request.scan_id, request.expires_at));
        Ok(())
    }
}

// The shared parser enforces balanced structure, static elements and attributes,
// rejects DTDs before expansion and accepts only literal local fragments. This
// rules out every host spelling, including legacy IPv4 and mapped IPv6.
fn screen(bytes: &[u8], limits: Limits) -> Result<(), SvgDenial> {
    let verdict = svg::inspect(
        bytes,
        svg::Limits {
            max_bytes: limits.max_bytes,
            max_elements: limits.max_elements,
            max_depth: limits.max_depth,
        },
    );
    if verdict == Err(SvgDenial::ExternalReference) {
        let xml = std::str::from_utf8(bytes).map_err(|_| SvgDenial::InvalidEncoding)?;
        return Err(classify_external(xml));
    }
    verdict?;
    let xml = std::str::from_utf8(bytes).map_err(|_| SvgDenial::InvalidEncoding)?;
    check_mail_text(xml)?;

    // Only after validation: the parser excludes literal '<' in attribute
    // values and comments, and requires an exact svg root. Charge nested svg
    // like any other descendant. A quoted '>' never ends the scan.
    let starts = xml
        .split('<')
        .skip(1)
        .filter(|tag| !tag.starts_with(['/', '!', '?']));
    for tag in starts.skip(1) {
        let (name, _) = tag
            .split_once([' ', '/', '>'])
            .ok_or(SvgDenial::MalformedSvg)?;
        let bit = element_bit(name).ok_or(SvgDenial::UnsupportedContent)?;
        if limits.allowed_elements & bit == 0 {
            return Err(SvgDenial::UnsupportedContent);
        }
    }
    Ok(())
}

// Rejection diagnostics only. The shared HTTP check uses url::Host::parse
// semantics via reqwest and classifies IPs after IpAddr::to_canonical().
// Even a canonical public host remains an external reference. Never fetch it.
fn classify_external(xml: &str) -> SvgDenial {
    use crate::qr_phish_redirect_guard as targets;

    for mut tag in xml
        .split('<')
        .skip(1)
        .filter(|s| !s.starts_with(['/', '!', '?']))
    {
        while let Some(index) = tag.find(['>', '\'', '"']) {
            let Some((head, quoted)) = tag.split_at_checked(index) else {
                break;
            };
            let Some(quote @ ('\'' | '"')) = quoted.chars().next() else {
                break;
            };
            let Some((value, tail)) = quoted.strip_prefix(quote).and_then(|s| s.split_once(quote))
            else {
                break;
            };
            tag = tail;
            let key = head
                .trim_ascii_end()
                .strip_suffix('=')
                .and_then(|s| s.split_ascii_whitespace().next_back());
            if !matches!(key, Some("href" | "xlink:href")) || value.starts_with('#') {
                continue;
            }
            let policy = targets::DecodePolicy {
                max_qr_codes: 1,
                max_payload_bytes: targets::MAX_PAYLOAD_BYTES,
                max_decoded_bytes: targets::MAX_PAYLOAD_BYTES,
            };
            return match targets::inspect_message(policy, &[value.as_bytes()]) {
                Ok(()) => SvgDenial::ExternalReference,
                Err(targets::Denial::AtCapacity) => SvgDenial::Capacity,
                Err(_) => SvgDenial::UnsafeUri,
            };
        }
    }
    SvgDenial::ExternalReference
}

// Inspect one layer of numeric references without expanding entities or
// copying the document. XML permits layout controls which mail forbids.
// Track decimal zero lexically so a tiny nonzero fraction never rounds to zero.
fn check_mail_text(xml: &str) -> Result<(), SvgDenial> {
    enum Number {
        Other,
        Minus,
        Point,
        ZeroFraction,
    }
    use Number::*;
    if xml.starts_with('\u{feff}') {
        return Err(SvgDenial::Obfuscation);
    }
    let mut number = Other;
    let mut chars = xml.chars();
    while let Some(mut c) = chars.next() {
        if c == '&' {
            if let Some(reference) = chars.as_str().strip_prefix('#') {
                let (number, tail) = reference.split_once(';').ok_or(SvgDenial::Obfuscation)?;
                let (digits, radix) = number
                    .strip_prefix('x')
                    .map_or((number, 10), |hex| (hex, 16));
                c = u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or(SvgDenial::Obfuscation)?;
                chars = tail.chars();
            }
        }
        number = match (number, c) {
            (_, c) if c.is_control() => return Err(SvgDenial::Obfuscation),
            (ZeroFraction, '1'..='9') => Other,
            (ZeroFraction | Point, '0') => ZeroFraction,
            (ZeroFraction, _) => return Err(SvgDenial::Obfuscation),
            (_, '-') | (Minus, '0') => Minus,
            (Minus, '.') => Point,
            _ => Other,
        };
    }
    if matches!(number, ZeroFraction) {
        return Err(SvgDenial::Obfuscation);
    }
    Ok(())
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
        allowed_elements: ALL_ELEMENTS,
        allow_attachment: true,
        allow_inline: true,
    };
    const SAFE: &[u8] = b"<svg><g><path d='M-0.01 2'/></g></svg>";
    const TENANT: i64 = 7;

    fn fixture(
        bytes: &[u8],
        placement: Placement,
    ) -> (EmailSvgScriptUriBanGuard, Live, Request<'_>) {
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
            EmailSvgScriptUriBanGuard::new(binding, LIMITS).unwrap(),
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
    fn only_local_fragments_survive_in_either_placement() {
        let header = "<svg xmlns:xlink='http://www.w3.org/1999/xlink'>";
        for placement in [Placement::Inline, Placement::Attachment] {
            for attr in ["href", "xlink:href"] {
                let safe = format!("{header}<path id='p'/><use {attr}='#p'/></svg>");
                assert_eq!(scan(safe.as_bytes(), placement), Ok(()));
                for target in [
                    "javascript:x",
                    "jAvA&#x53;cript&#58;x",
                    "data:text/html,x",
                    "data:image/svg+xml,x",
                    "https://example.org/icon#p",
                    "//example.org",
                    "https://[::ffff:192.0.2.1]/",
                    "http://0x7f000001/",
                    "https://user@example.org/",
                    "h&#116;tps://example.org",
                    "file:///icon",
                    "../p",
                    "&#35;p",
                    "#",
                    "",
                ] {
                    let xml = format!("{header}<use {attr}='{target}'/></svg>");
                    assert!(matches!(
                        scan(xml.as_bytes(), placement),
                        Err(Denial::Svg(
                            SvgDenial::ExternalReference | SvgDenial::UnsafeUri
                        ))
                    ));
                }
            }
        }
    }

    #[test]
    fn public_hosts_and_obscured_ip_literals_are_both_denied() {
        for (href, expected) in [
            ("https://example.org/icon", SvgDenial::ExternalReference),
            ("https://[::ffff:192.0.2.1]/", SvgDenial::UnsafeUri),
            ("http://0x7f000001/", SvgDenial::UnsafeUri),
        ] {
            let xml = format!("<svg xmlns:xlink='http://www.w3.org/1999/xlink'><use href='#p'/><image aria-label='>' xlink:href = \"{href}\"/></svg>");
            assert_eq!(
                scan(xml.as_bytes(), Placement::Inline),
                Err(Denial::Svg(expected))
            );
        }
    }

    #[test]
    fn active_ambiguous_or_expanding_markup_is_never_admitted() {
        for xml in [
            "<svg><script/></svg>",
            "<svg><ns:sCrIpT/></svg>",
            "<svg><foreignObject/></svg>",
            "<svg><x:FoReIgNoBjEcT/></svg>",
            "<svg><animate attributeName='href'/></svg>",
            "<svg><set/></svg>",
            "<svg onload='x'/>",
            "<svg aria-label='>' ns:oNbegin='x'/>",
            "<svg><g ONfuture = 'x'/></svg>",
            "<svg style='color:red'/>",
            "<svg xml:base='https://example.org/'><use href='#p'/></svg>",
            "<svg><path fill='url(//example.org)'/></svg>",
            "<!DOCTYPE svg [<!ENTITY a '&a;&a;'>]><svg>&a;</svg>",
            "<svg><title>&unknown;</title></svg>",
            "<svg><g></svg>",
            "<svg/><svg/>",
            "",
        ] {
            for placement in [Placement::Attachment, Placement::Inline] {
                assert!(matches!(
                    scan(xml.as_bytes(), placement),
                    Err(Denial::Svg(_))
                ));
            }
        }
        assert_eq!(
            scan(b"<svg/>\xff", Placement::Inline),
            Err(Denial::Svg(SvgDenial::InvalidEncoding))
        );
    }

    #[test]
    fn controls_invisibles_and_negative_zero_fail_closed() {
        assert_eq!(
            scan(
                b"<svg><title>&#45;&#48;&#46;01</title></svg>",
                Placement::Inline
            ),
            Ok(())
        );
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
            "<svg aria-label='&#45;0.0'/>",
            "<svg><title>&#x2d;&#48;&#46;&#x30;</title></svg>",
            "<svg><path d='M1 -00.000'/></svg>",
        ] {
            assert_eq!(
                scan(xml.as_bytes(), Placement::Attachment),
                Err(Denial::Svg(SvgDenial::Obfuscation))
            );
        }
    }

    #[test]
    fn foreign_bindings_neither_set_nor_disclose_stops() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        let key = request.binding;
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
                EmailSvgScriptUriBanGuard::new(binding, LIMITS),
                Err(Denial::InvalidBinding)
            ));
        }
        let stopped = Live {
            state: State::Stopped(Terminal::Quarantined),
            policy: None,
            ..live
        };
        for expected in [None, Some(Terminal::Quarantined)] {
            for binding in [
                Binding {
                    tenant_id: 9,
                    ..key
                },
                Binding {
                    message_id: 13,
                    ..key
                },
                Binding {
                    generation: Generation(2),
                    ..key
                },
                Binding { part_id: 7, ..key },
                Binding {
                    placement: Placement::Attachment,
                    ..key
                },
                Binding {
                    sha256: [1; 32],
                    ..key
                },
            ] {
                let foreign = Request { binding, ..request };
                assert_eq!(
                    guard.check(&stopped, foreign, -1, allow),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    guard.observe(&Live { binding, ..stopped }),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(guard.terminal, expected);
            }
            assert_eq!(
                guard.observe(&stopped),
                Err(Denial::Stopped(Terminal::Quarantined))
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_authorization_and_only_strengthens() {
        use Terminal::*;
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        for reason in [
            Disabled,
            Revoked,
            Quarantined,
            Compromised,
            Locked,
            Immutable,
            LegalHold,
        ] {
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
    fn disjoint_or_invalid_policy_and_bad_clocks_preserve_floor_time_and_receipts() {
        let (mut guard, live, request) = fixture(SAFE, Placement::Inline);
        let held = Limits {
            allowed_elements: element_bit("g").unwrap() | element_bit("path").unwrap(),
            allow_attachment: false,
            ..LIMITS
        };
        let snapshot = |limits| Live {
            policy: Some(policy(limits)),
            ..live
        };
        assert_eq!(guard.check(&snapshot(held), request, 1, allow), Ok(()));
        let tight = Limits {
            max_bytes: 1,
            ..LIMITS
        };
        let disjoint = Limits {
            allowed_elements: element_bit("circle").unwrap(),
            ..tight
        };
        assert_eq!(disjoint.validated(), Ok(disjoint));
        for bad in [
            disjoint,
            Limits {
                allow_inline: false,
                ..tight
            },
            Limits {
                allowed_elements: 0,
                ..tight
            },
            Limits {
                allowed_elements: u32::MAX,
                ..tight
            },
            Limits {
                max_depth: usize::MAX,
                ..tight
            },
            Limits {
                max_elements: 0,
                ..tight
            },
            Limits {
                max_bytes: 0,
                ..tight
            },
        ] {
            assert_eq!(
                guard.check(&snapshot(bad), request, 101, allow),
                Err(Denial::InvalidPolicy)
            );
        }
        for bad in [
            None,
            Some(Policy {
                tenant_id: 9,
                limits: tight,
            }),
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
                guard.check(&snapshot(tight), request, now, allow),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.held_floor, held);
        assert_eq!(guard.receipts, [(1, 100)]);
        assert_eq!(guard.check(&live, request, 2, allow), Err(Denial::Replay));
    }

    #[test]
    fn stale_looser_snapshots_cannot_undo_any_limit_even_after_denial() {
        let exact = Limits {
            max_bytes: SAFE.len(),
            max_depth: 3,
            max_elements: 3,
            ..LIMITS
        };
        for (placement, tight, denial) in [
            (
                Placement::Inline,
                Limits {
                    max_bytes: SAFE.len() - 1,
                    ..exact
                },
                Denial::Svg(SvgDenial::ByteLimit),
            ),
            (
                Placement::Inline,
                Limits {
                    max_depth: 2,
                    ..exact
                },
                Denial::Svg(SvgDenial::DepthLimit),
            ),
            (
                Placement::Inline,
                Limits {
                    max_elements: 2,
                    ..exact
                },
                Denial::Svg(SvgDenial::ElementLimit),
            ),
            (
                Placement::Inline,
                Limits {
                    allowed_elements: element_bit("g").unwrap(),
                    ..exact
                },
                Denial::Svg(SvgDenial::UnsupportedContent),
            ),
            (
                Placement::Inline,
                Limits {
                    allow_inline: false,
                    ..exact
                },
                Denial::PlacementDenied,
            ),
            (
                Placement::Attachment,
                Limits {
                    allow_attachment: false,
                    ..exact
                },
                Denial::PlacementDenied,
            ),
        ] {
            let (mut guard, live, request) = fixture(SAFE, placement);
            let snapshot = |limits| Live {
                policy: Some(policy(limits)),
                ..live
            };
            assert_eq!(guard.check(&snapshot(exact), request, 0, allow), Ok(()));
            let next = Request {
                scan_id: 2,
                ..request
            };
            assert_eq!(guard.check(&snapshot(tight), next, 1, allow), Err(denial));
            assert_eq!(guard.check(&live, next, 2, allow), Err(denial));
            assert_eq!(guard.held_floor, tight);
        }
    }

    #[test]
    fn mandatory_root_does_not_exempt_nested_svg_or_hide_descendants() {
        let only_g = Limits {
            allowed_elements: element_bit("g").unwrap(),
            ..LIMITS
        };
        assert_eq!(
            screen(b"<?xml version='1.0'?><!--ok--><svg><g/></svg>", only_g),
            Ok(())
        );
        for xml in [
            "<svg><svg/></svg>",
            "<svg aria-label='>'><!--ok--><g><path/></g></svg>",
        ] {
            assert_eq!(
                screen(xml.as_bytes(), only_g),
                Err(SvgDenial::UnsupportedContent)
            );
        }
        assert_eq!(element_bit("script"), None);
        assert_eq!(element_bit("animate"), None);
        assert_eq!(element_bit("foreignObject"), None);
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
        let input = b"<svg><title>private@example.test</title><image href='https://example.org/private'/></svg>";
        assert_eq!(
            format!("{:?}", scan(input, Placement::Attachment)),
            "Err(Svg(ExternalReference))"
        );
    }
}
