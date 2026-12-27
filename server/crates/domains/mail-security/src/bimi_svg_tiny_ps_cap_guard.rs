//! Offline admission of a single administrative BIMI logo update. Serialize
//! checks and trusted observations per domain generation. Preserve stops,
//! policy, time and unexpired job keys across restarts. Cap the transport
//! after decompression and use only the exact bytes checked here.
//!
//! Discovery, network safety and VMC path validation belong upstream. No
//! domain spelling, fetch URL or certificate is needed at this boundary.
#![forbid(unsafe_code)]

pub use crate::bimi_svg_policy_guard::MAX_SVG_BYTES;
use crate::bimi_svg_policy_guard::{validate_svg, SvgError};
pub use crate::bimi_vmc_issuer_pin_guard::{Approver, Binding};
use crate::dkim_key_length_floor_guard::Scope;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_REPLAYS: usize = 1024;
type Pin = CtOutput<Sha256>;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_svg_bytes: usize,
    pub require_vmc: bool,
    /// Optional independently enrolled SHA-256 pin on the complete logo.
    pub logo_sha256: Option<[u8; 32]>,
}

impl Policy {
    pub const STRICT: Self = Self {
        max_svg_bytes: MAX_SVG_BYTES,
        require_vmc: true,
        logo_sha256: None,
    };

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        if !(1..=MAX_SVG_BYTES).contains(&live.max_svg_bytes) {
            return Err(Denial::InvalidPolicy);
        }
        // Each pin is a singleton allowlist. A different pin needs a new
        // generation. A conflict must leave the existing floor usable.
        if let Some(bytes) = live.logo_sha256 {
            let pin = nonzero(bytes).ok_or(Denial::InvalidPolicy)?;
            if self
                .logo_sha256
                .is_some_and(|held| Pin::new(held.into()) != pin)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self {
            max_svg_bytes: self.max_svg_bytes.min(live.max_svg_bytes),
            require_vmc: self.require_vmc || live.require_vmc,
            logo_sha256: self.logo_sha256.or(live.logo_sha256),
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

/// Only an independent verifier of the path, purpose, current validity,
/// revocation and domain for this live binding may supply the unique signed
/// logotype digest. A verification failure is never an absent certificate.
#[derive(Clone, Copy)]
pub enum Vmc {
    Absent,
    Untrusted,
    Verified { signed_svg_sha256: [u8; 32] },
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    pub vmc: Vmc,
}

/// The trusted job issuer binds a unique key and exclusive Unix expiry to
/// one immutable update. Neither field may be changed on retry.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub job_sha256: [u8; 32],
    pub expires_at: i64,
    pub svg: &'a [u8],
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
    TooLarge,
    InvalidSvg,
    PinMismatch,
    UntrustedVmc,
}

pub struct TinyPsCapGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Pin, i64)>,
}

impl TinyPsCapGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        let baseline = Policy {
            require_vmc: false,
            ..Policy::STRICT
        };
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: baseline.intersect(policy)?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Deliver trusted terminal evidence even without a clock or an update.
    /// A quarantine affects only the current authorized request.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::LegalHold => Denial::LegalHold,
            State::Immutable => Denial::Immutable,
            State::Locked => Denial::Locked,
            State::Compromised => Denial::Compromised,
            State::Revoked => Denial::Revoked,
            State::Disabled => Denial::Disabled,
            State::Active | State::Quarantined => return Ok(()),
        })
    }

    /// Supply freshly sealed principals, trusted live evidence and Unix seconds.
    pub fn check(
        &mut self,
        approver: Approver<'_>,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, approver))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Valid restrictions survive even if this job fails. Consume the
        // key before parsing so a rejected job cannot retry different bytes.
        self.held_floor = floor;
        self.last_now = now;
        self.replays.retain(|(_, expiry)| *expiry > now);
        let key = nonzero(request.job_sha256).ok_or(Denial::InvalidDigest)?;
        if request.expires_at <= now || jiff::Timestamp::from_second(request.expires_at).is_err() {
            return Err(Denial::Expired);
        }
        if self.replays.iter().any(|(used, _)| used == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, request.expires_at));

        check_logo(request.svg, floor, live.vmc)
    }
}

fn nonzero(bytes: [u8; 32]) -> Option<Pin> {
    let digest = Pin::new(bytes.into());
    (digest != Pin::new([0; 32].into())).then_some(digest)
}

fn check_logo(svg: &[u8], floor: Policy, vmc: Vmc) -> Result<(), Denial> {
    if svg.len() > floor.max_svg_bytes {
        return Err(Denial::TooLarge);
    }
    // The shared bounded XML grammar requires baseProfile="tiny-ps" and
    // allows only static geometry, paint and inert title/description text.
    validate_svg(svg).map_err(|error| match error {
        SvgError::TooLarge => Denial::TooLarge,
        SvgError::ResourceLimit => Denial::Capacity,
        SvgError::InvalidSvg | SvgError::TooDeep => Denial::InvalidSvg,
    })?;
    let xml = std::str::from_utf8(svg).map_err(|_| Denial::InvalidSvg)?;
    if xml.chars().any(forbidden) {
        return Err(Denial::InvalidSvg);
    }
    reject_negative_zero(xml)?;

    let actual = nonzero(Sha256::digest(svg).into()).ok_or(Denial::InvalidDigest)?;
    if floor
        .logo_sha256
        .is_some_and(|pin| Pin::new(pin.into()) != actual)
    {
        return Err(Denial::PinMismatch);
    }
    match vmc {
        Vmc::Absent if !floor.require_vmc => Ok(()),
        Vmc::Verified { signed_svg_sha256 } => {
            let signed = nonzero(signed_svg_sha256).ok_or(Denial::InvalidDigest)?;
            if signed != actual {
                return Err(Denial::PinMismatch);
            }
            Ok(())
        }
        Vmc::Absent | Vmc::Untrusted => Err(Denial::UntrustedVmc),
    }
}

fn forbidden(c: char) -> bool {
    (!c.is_ascii() && c.is_whitespace())
        || matches!(c,
            '\u{c}' | '\u{00ad}' | '\u{034f}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200d}'
            | '\u{2060}'..='\u{2065}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}' | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}'
        )
}

// Only inspect markup after the grammar has excluded exponents and entity
// references. A minus can delimit adjacent operands in SVG path data.
fn reject_negative_zero(mut xml: &str) -> Result<(), Denial> {
    while let Some((_, markup)) = xml.split_once('<') {
        // Inert sections can contain apparent tags and signed decimals.
        let (body, end) = if let Some(body) = markup.strip_prefix("!--") {
            (body, "-->")
        } else if let Some(body) = markup.strip_prefix("![CDATA[") {
            (body, "]]>")
        } else {
            (markup, ">")
        };
        let (tag, tail) = body.split_once(end).ok_or(Denial::InvalidSvg)?;
        xml = tail;
        if end == ">"
            && tag.split('-').skip(1).any(|s| {
                s.split(|c: char| !c.is_ascii_digit() && c != '.')
                    .next()
                    .is_some_and(|n| n.contains('0') && n.bytes().all(|b| matches!(b, b'0' | b'.')))
            })
        {
            return Err(Denial::InvalidSvg);
        }
    }
    Ok(())
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// Keep shared reads in the subset, and fail closed on unknown permissions.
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

fn authorize(tenant: i64, Approver { user, admin }: Approver<'_>) -> Result<(), Denial> {
    // Checks sealed user.domain_id() == Some(tenant), nonzero generation,
    // and excludes guests, agents and impersonated sessions.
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // A second assignment could splice an OU grant with unrelated reach.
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
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const OPTIONAL: Policy = Policy {
        require_vmc: false,
        ..Policy::STRICT
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: OPTIONAL,
        vmc: Vmc::Absent,
    };
    const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;
    const JOB: Request<'static> = Request {
        binding: BINDING,
        job_sha256: [1; 32],
        expires_at: 100,
        svg: SVG.as_bytes(),
    };

    fn verified(svg: &[u8]) -> Vmc {
        Vmc::Verified {
            signed_svg_sha256: Sha256::digest(svg).into(),
        }
    }

    fn run(g: &mut TinyPsCapGuard, live: Live, job: Request<'_>, now: i64) -> Result<(), Denial> {
        g.check_with(live, job, now, |tenant| {
            assert_eq!(tenant, BINDING.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn binding_precedes_observation_and_every_latch() -> Result<(), Denial> {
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
            assert_eq!(
                TinyPsCapGuard::new(binding, OPTIONAL).err(),
                Some(InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                domain_id: 5,
                ..BINDING
            },
            Binding {
                generation: Generation(6),
                ..BINDING
            },
        ] {
            let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
            let foreign = Request { binding, ..JOB };
            let stop = Live {
                state: State::Compromised,
                ..LIVE
            };
            assert_eq!(g.observe(binding, State::LegalHold), Err(InvalidBinding));
            assert_eq!(run(&mut g, stop, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                run(&mut g, Live { binding, ..stop }, JOB, 0),
                Err(InvalidBinding)
            );
            run(&mut g, LIVE, JOB, 0)?;
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(run(&mut g, quarantine, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.check_with(stop, JOB, -1, |_| unreachable!()),
                Err(Compromised)
            );
            assert_eq!(g.observe(binding, State::Active), Err(InvalidBinding));
            assert_eq!(
                g.check_with(LIVE, foreign, 0, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(run(&mut g, LIVE, JOB, 1), Err(Compromised));
        }
        Ok(())
    }

    #[test]
    fn clockless_stops_only_escalate() -> Result<(), Denial> {
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        g.observe(BINDING, State::Quarantined)?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            assert_eq!(g.observe(BINDING, state), Err(reason));
            assert_eq!(g.observe(BINDING, State::Disabled), Err(reason));
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
            assert_eq!(
                g.check_with(LIVE, JOB, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_replay_and_size() -> Result<(), Denial> {
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        let bad = Policy {
            max_svg_bytes: 0,
            ..Policy::STRICT
        };
        let tighter = Policy {
            max_svg_bytes: 1,
            ..Policy::STRICT
        };
        let quarantine = Live {
            state: State::Quarantined,
            policy: bad,
            ..LIVE
        };
        for (live, now) in [
            (quarantine, -1),
            (
                Live {
                    policy: bad,
                    ..LIVE
                },
                10,
            ),
            (LIVE, -1),
            (
                Live {
                    policy: tighter,
                    ..LIVE
                },
                10,
            ),
        ] {
            assert_eq!(
                g.check_with(live, JOB, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(run(&mut g, quarantine, JOB, -1), Err(Quarantined));
        run(&mut g, LIVE, JOB, 0)?;
        assert_eq!(
            g.check_with(LIVE, JOB, 1, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_clock_or_disjoint_pin_cannot_change_state() -> Result<(), Denial> {
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        let pin = Some(Sha256::digest(JOB.svg).into());
        let pinned = Live {
            policy: Policy {
                logo_sha256: pin,
                ..OPTIONAL
            },
            ..LIVE
        };
        run(&mut g, pinned, JOB, 2)?;

        for policy in [
            Policy {
                max_svg_bytes: 0,
                ..Policy::STRICT
            },
            Policy {
                max_svg_bytes: MAX_SVG_BYTES + 1,
                ..Policy::STRICT
            },
            Policy {
                logo_sha256: Some([0; 32]),
                ..Policy::STRICT
            },
        ] {
            assert_eq!(
                TinyPsCapGuard::new(BINDING, policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                run(&mut g, Live { policy, ..LIVE }, JOB, 101),
                Err(InvalidPolicy)
            );
        }
        let other = Policy {
            max_svg_bytes: SVG.len() - 1,
            logo_sha256: Some([2; 32]),
            ..Policy::STRICT
        };
        // Independently valid, but its intersection with the held pin is empty.
        TinyPsCapGuard::new(BINDING, other)?;
        assert_eq!(
            run(
                &mut g,
                Live {
                    policy: other,
                    ..LIVE
                },
                JOB,
                101
            ),
            Err(InvalidPolicy)
        );
        let strict = Live {
            policy: Policy::STRICT,
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(run(&mut g, strict, JOB, now), Err(InvalidClock));
        }
        assert_eq!(run(&mut g, strict, JOB, 1), Err(ClockRegression));
        assert_eq!(run(&mut g, LIVE, JOB, 2), Err(Replay));
        let next = Request {
            job_sha256: [2; 32],
            ..JOB
        };
        run(&mut g, LIVE, next, 3)?;
        let changed = SVG.replace("Brand", "Other");
        let job = Request {
            job_sha256: [3; 32],
            svg: changed.as_bytes(),
            ..JOB
        };
        assert_eq!(run(&mut g, LIVE, job, 3), Err(PinMismatch));
        Ok(())
    }

    #[test]
    fn held_vmc_requirement_binds_the_unmodified_bytes() -> Result<(), Denial> {
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        let strict = Live {
            policy: Policy::STRICT,
            ..LIVE
        };
        assert_eq!(run(&mut g, strict, JOB, 0), Err(UntrustedVmc));
        let job = |n| Request {
            job_sha256: [n; 32],
            ..JOB
        };
        assert_eq!(run(&mut g, LIVE, job(2), 1), Err(UntrustedVmc));
        let valid = Live {
            vmc: verified(JOB.svg),
            ..LIVE
        };
        run(&mut g, valid, job(3), 2)?;
        let changed = format!("{SVG}\n");
        assert_eq!(
            run(
                &mut g,
                valid,
                Request {
                    svg: changed.as_bytes(),
                    ..job(4)
                },
                2
            ),
            Err(PinMismatch)
        );
        for policy in [OPTIONAL, Policy::STRICT] {
            assert_eq!(
                check_logo(JOB.svg, policy, Vmc::Untrusted),
                Err(UntrustedVmc)
            );
            assert_eq!(
                check_logo(JOB.svg, policy, verified(b"other")),
                Err(PinMismatch)
            );
            let zero = Vmc::Verified {
                signed_svg_sha256: [0; 32],
            };
            assert_eq!(check_logo(JOB.svg, policy, zero), Err(InvalidDigest));
        }
        Ok(())
    }

    #[test]
    fn inclusive_byte_limit_and_retained_tightening() -> Result<(), Denial> {
        assert_eq!(MAX_SVG_BYTES, 32 * 1024);
        let mut svg = JOB.svg.to_vec();
        svg.resize(MAX_SVG_BYTES, b' ');
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        run(&mut g, LIVE, Request { svg: &svg, ..JOB }, 0)?;
        svg.push(0xff);
        let large = Request {
            job_sha256: [2; 32],
            svg: &svg,
            ..JOB
        };
        assert_eq!(run(&mut g, LIVE, large, 1), Err(TooLarge));
        let policy = Policy {
            max_svg_bytes: SVG.len(),
            ..OPTIONAL
        };
        let live = Live { policy, ..LIVE };
        let longer = format!("{SVG} ");
        let job = Request {
            svg: longer.as_bytes(),
            job_sha256: [3; 32],
            ..JOB
        };
        assert_eq!(run(&mut g, live, job, 1), Err(TooLarge));
        assert_eq!(
            run(
                &mut g,
                LIVE,
                Request {
                    job_sha256: [4; 32],
                    ..job
                },
                1
            ),
            Err(TooLarge)
        );
        run(
            &mut g,
            LIVE,
            Request {
                job_sha256: [5; 32],
                ..JOB
            },
            1,
        )
    }

    #[test]
    fn malformed_profile_active_content_and_invisible_characters_fail_closed() {
        let reject = |bytes: &[u8]| {
            assert_eq!(
                check_logo(bytes, Policy::STRICT, verified(bytes)),
                Err(InvalidSvg)
            );
        };
        reject(b"");
        reject(&[0xff]);
        for (from, to) in [
            ("tiny-ps", "Tiny-PS"),
            ("tiny-ps", "tiny"),
            ("baseProfile", "baseprofile"),
            ("baseProfile=\"tiny-ps\"", ""),
            ("<svg ", "<svg baseProfile='tiny-ps' "),
            ("<svg ", "<svg onload='x' "),
            ("0 0 8 8", "-0.0 0 8 8"),
            ("0 0 8 8", "0 0 8 9"),
            ("<circle ", "<circle cx='-.00' "),
            (
                "<circle ",
                "<circle fill='url(https://assets.example.org/logo)' ",
            ),
            ("<circle ", "<circle style='fill:u&#114;l(x)' "),
            ("</svg>", ""),
        ] {
            reject(SVG.replace(from, to).as_bytes());
        }
        for prefix in [
            "<!DOCTYPE svg>",
            "<!ENTITY x 'x'>",
            "<?xml-stylesheet href='x'?>",
        ] {
            reject(format!("{prefix}{SVG}").as_bytes());
        }
        for extra in [
            "<script/>",
            "<svg:script/>",
            "<image/>",
            "<foreignObject/>",
            "<animate/>",
            "<animateMotion/>",
            "<animateTransform/>",
            "<set/>",
            "<use href='#id'/>",
            "<g xlink:href='x'/>",
            "<style>@import url(x)</style>",
            "<path d='M1-0.00L1 2'/>",
        ] {
            reject(SVG.replace("</svg>", &format!("{extra}</svg>")).as_bytes());
        }
        for c in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{202e}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject(SVG.replace("Brand", &format!("Brand{c}")).as_bytes());
        }
        let valid = SVG
            .replace("Brand", "Brand-0<!---0.0--><![CDATA[<g x='-0'/>]]>")
            .replace("<circle ", "\n<circle cx='-0.5' ");
        assert_eq!(check_logo(valid.as_bytes(), OPTIONAL, Vmc::Absent), Ok(()));
        reject(valid.replace("-0.5", "-0.0").as_bytes());
    }

    #[test]
    fn denials_omit_logo_content_and_certificate_evidence() {
        let svg = SVG.replace("Brand", "https://brand.example.org/logo.svg");
        let mismatch = check_logo(svg.as_bytes(), Policy::STRICT, verified(JOB.svg));
        assert_eq!(format!("{mismatch:?}"), "Err(PinMismatch)");
        let invalid = svg.replace("circle", "image");
        let result = check_logo(invalid.as_bytes(), OPTIONAL, Vmc::Absent);
        assert_eq!(format!("{result:?}"), "Err(InvalidSvg)");
    }

    #[test]
    fn one_shot_jobs_reclaim_expired_slots_without_evicting_live_keys() -> Result<(), Denial> {
        let mut g = TinyPsCapGuard::new(BINDING, OPTIONAL)?;
        let zero = Request {
            job_sha256: [0; 32],
            ..JOB
        };
        assert_eq!(run(&mut g, LIVE, zero, 0), Err(InvalidDigest));
        for expires_at in [0, i64::MAX] {
            assert_eq!(
                run(&mut g, LIVE, Request { expires_at, ..JOB }, 0),
                Err(Expired)
            );
        }
        let bad = Request {
            svg: b"",
            expires_at: 5,
            ..JOB
        };
        assert_eq!(run(&mut g, LIVE, bad, 0), Err(InvalidSvg));
        assert_eq!(run(&mut g, LIVE, JOB, 1), Err(Replay));
        let keyed = |index: usize| Request {
            job_sha256: Sha256::digest(index.to_be_bytes()).into(),
            ..JOB
        };
        for index in 1..MAX_REPLAYS {
            run(&mut g, LIVE, keyed(index), 1)?;
        }
        assert_eq!(run(&mut g, LIVE, keyed(0), 4), Err(Capacity));
        run(&mut g, LIVE, keyed(0), 5)?;
        assert_eq!(run(&mut g, LIVE, keyed(1), 5), Err(Replay));
        assert_eq!(run(&mut g, LIVE, JOB, 5), Err(Capacity));
        assert_eq!(run(&mut g, LIVE, bad, 4), Err(ClockRegression));
        Ok(())
    }

    #[test]
    fn only_a_single_local_unconfined_security_role_qualifies() {
        let tenant = BINDING.tenant_id;
        let local = Some(tenant);
        let classes = BTreeSet::from(["security".to_owned()]);
        let good = Some(&classes);
        let perms = BTreeSet::from(["mail.security".to_owned()]);
        let check = |scope, roles, unconfined, sod, permissions, global| {
            require_security(tenant, scope, roles, unconfined, sod, permissions, global)
        };
        assert_eq!(check(local, 1, true, good, &perms, false), Ok(()));
        for scope in [None, Some(7)] {
            assert_eq!(check(scope, 1, true, good, &perms, false), Err(Forbidden));
        }
        for roles in [0, 2] {
            assert_eq!(
                check(local, roles, true, good, &perms, false),
                Err(Forbidden)
            );
        }
        assert_eq!(check(local, 1, true, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 1, false, good, &perms, false), Err(Forbidden));
        let audit = BTreeSet::from(["audit".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        for sod in [None, Some(&audit), Some(&mixed)] {
            assert_eq!(check(local, 1, true, sod, &perms, false), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.pipeline",
            "audit.read",
            "mail.unknown",
        ] {
            let mixed = BTreeSet::from(["mail.security".to_owned(), extra.to_owned()]);
            assert_eq!(
                require_security(tenant, local, 1, true, good, &mixed, false),
                Err(Forbidden)
            );
        }
        let mut all: BTreeSet<_> = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            require_security(tenant, local, 1, true, good, &all, false),
            Ok(())
        );
        all.remove("mail.security");
        assert_eq!(
            require_security(tenant, local, 1, true, good, &all, false),
            Err(Forbidden)
        );
    }

    #[test]
    fn security_subset_matches_the_role_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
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
    }
}
