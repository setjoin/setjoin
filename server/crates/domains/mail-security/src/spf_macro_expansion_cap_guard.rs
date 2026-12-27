//! RFC 7208 §§4.6.4 and 7. Serialize checks and authority events per tenant
//! generation. Preserve the terminal, policy, clock and replay state across
//! restarts. A trusted job identifies one effective sender domain evaluation.
//! The evaluator selects records, evaluates matches and supplies DNS results.
//! Only resolve the exact admitted absolute name, without search suffixes,
//! further expansion or logging. Admission alone never authenticates mail.
#![forbid(unsafe_code)]

use crate::dkim_key_length_floor_guard::Scope;
pub use crate::spf_eval_depth_guard::{
    DnsOutcome, DnsTerm, GuardError as EvalError, MAX_DNS_LOOKUPS, MAX_VOID_LOOKUPS,
};
use crate::spf_eval_depth_guard::{PtrPolicy, SpfEvalGuard};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

const MAX_TEMPLATE: usize = 1024;
const MAX_NAME: usize = 253;
const MAX_REPLAYS: usize = 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Local hard cap across terms and MX/PTR address follow-ups combined.
    pub max_dns_lookups: u8,
    /// Zero refuses even the first void answer.
    pub max_void_lookups: u8,
    /// Active include and redirect edges. Root depth is zero.
    pub max_depth: u8,
    /// Ban PTR and p, and restrict DNS macros to whole d/o suffixes.
    pub strict: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_dns_lookups: MAX_DNS_LOOKUPS,
            max_void_lookups: MAX_VOID_LOOKUPS,
            max_depth: MAX_DNS_LOOKUPS,
            strict: true,
        }
    }
}

impl Policy {
    fn validate(self, held: Self) -> Result<(), Denial> {
        if !(1..=held.max_dns_lookups).contains(&self.max_dns_lookups)
            || self.max_void_lookups > held.max_void_lookups
            || !(1..=held.max_depth).contains(&self.max_depth)
            || (held.strict && !self.strict)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Ordered by severity. The SPF-specific disable overrides revocation.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Disabled,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Trusted job metadata and original envelope inputs. Bind the unique digest
/// and exclusive expiry to the same immutable job across retries. Use
/// postmaster@HELO for a null reverse path. Never derive authority from mail.
pub struct Request<'a> {
    pub binding: Binding,
    pub evaluation_sha256: [u8; 32],
    pub expires_at: i64,
    pub sender: &'a str,
    pub client: IpAddr,
    pub helo: &'a str,
    pub receiver: &'a str,
}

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
    ClockRegression,
    InvalidDigest,
    Expired,
    Replay,
    Capacity,
    InvalidSender,
    InvalidDomain,
    InvalidMacro,
    UnsafeMacro,
    TooLong,
    DepthLimit,
    Dns(EvalError),
}

impl From<EvalError> for Denial {
    fn from(value: EvalError) -> Self {
        Self::Dns(value)
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub dns_lookups: u8,
    pub void_lookups: u8,
    pub peak_depth: u8,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// Include shared permissions. An unknown grant disqualifies the whole set.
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
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        // An unrelated unconfined assignment cannot widen an OU-only grant.
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&crate::MAIL_SECURITY))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Includes the sealed user.domain_id() == Some(tenant) check, nonzero
    // session generation and exclusion of guests, agents and impersonation.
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
        |wanted| admin.global_any(wanted),
    )
}

type Key = CtOutput<Sha256>;

pub struct SpfMacroExpansionCapGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl SpfMacroExpansionCapGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(Policy {
            strict: false,
            ..Policy::default()
        })?;
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: policy,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Deliver trusted stops even without a job, principal, policy or clock.
    /// Quarantine is request-local and checked only after authorization.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if state >= State::Revoked {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::LegalHold => Denial::LegalHold,
            State::Immutable => Denial::Immutable,
            State::Locked => Denial::Locked,
            State::Compromised => Denial::Compromised,
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Active | State::Quarantined => return Ok(()),
        })
    }

    /// Start after selecting the root TXT record. Supply fresh authority and
    /// trusted Unix seconds. Submit every reached DNS term, including hits
    /// from cache, through the same evaluation. Propagate every refusal.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        now: i64,
        run: impl FnOnce(&mut Evaluation<'_>) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        self.check_with(
            live,
            request,
            now,
            |tenant| authorize(tenant, user, admin),
            run,
        )
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
        run: impl FnOnce(&mut Evaluation<'_>) -> Result<(), Denial>,
    ) -> Result<Summary, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.held_floor)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        self.held_floor = live.policy;
        self.last_now = now;

        // Consume the job before any resolver call. Failed evaluations cannot
        // be retried with a fresh DNS allowance or evict other live jobs.
        let key = Key::new(request.evaluation_sha256.into());
        if key == Key::new(Default::default()) {
            return Err(Denial::InvalidDigest);
        }
        if request.expires_at <= now || jiff::Timestamp::from_second(request.expires_at).is_err() {
            return Err(Denial::Expired);
        }
        self.replays.retain(|(_, expiry)| *expiry > now);
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, request.expires_at));

        let mut evaluation = Evaluation::new(request, live.policy, now)?;
        run(&mut evaluation)?;
        evaluation.finish()
    }
}

fn hostname(raw: &str) -> Result<String, Denial> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > MAX_NAME {
        return Err(Denial::TooLong);
    }
    if !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidDomain);
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name) => Ok(host),
        _ => Err(Denial::InvalidDomain),
    }
}

/// A single root and all of its descendants. The shared evaluator owns
/// active-path cycle checks, redirect finality and the MX/PTR address cap.
pub struct Evaluation<'a> {
    eval: SpfEvalGuard,
    policy: Policy,
    local: &'a str,
    origin: String,
    helo: String,
    receiver: String,
    client: IpAddr,
    now: i64,
    children: Vec<String>,
    peak_depth: u8,
    dns_lookups: u8,
    ptr_pending: bool,
    validated: Option<String>,
    explained: bool,
    failure: Option<Denial>,
}

impl<'a> Evaluation<'a> {
    fn new(request: Request<'a>, policy: Policy, now: i64) -> Result<Self, Denial> {
        let client = request.client.to_canonical();
        if request.sender.len() > 254 {
            return Err(Denial::InvalidSender);
        }
        let (local, domain) = request
            .sender
            .split_once('@')
            .ok_or(Denial::InvalidSender)?;
        if local.len() > 64
            || domain.ends_with('.')
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_+".contains(&b))
            })
        {
            return Err(Denial::InvalidSender);
        }
        let origin = hostname(domain)?;
        let ptr = if policy.strict {
            PtrPolicy::Strict
        } else {
            PtrPolicy::Allow
        };
        Ok(Self {
            eval: SpfEvalGuard::new(&origin, ptr)?,
            policy,
            local,
            origin,
            helo: hostname(request.helo)?,
            receiver: hostname(request.receiver)?,
            client,
            now,
            children: Vec::new(),
            peak_depth: 0,
            dns_lookups: 0,
            ptr_pending: false,
            validated: None,
            explained: false,
            failure: None,
        })
    }

    fn step(&mut self, run: impl FnOnce(&mut Self) -> Result<(), Denial>) -> Result<(), Denial> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        let result = if self.explained {
            Err(EvalError::InvalidSequence.into())
        } else {
            run(self)
        };
        result.inspect_err(|&reason| self.failure = Some(reason))
    }

    // SpfEvalGuard counts RFC terms. Also bound actual resolver calls so a
    // chain of MX or PTR answers cannot multiply the local query allowance.
    fn charge(&mut self) -> Result<(), Denial> {
        self.dns_lookups = self
            .dns_lookups
            .checked_add(1)
            .filter(|&n| n <= self.policy.max_dns_lookups)
            .ok_or(EvalError::LookupLimit)?;
        Ok(())
    }

    fn record(&mut self, outcome: DnsOutcome) -> Result<(), Denial> {
        if matches!(outcome, DnsOutcome::NxDomain | DnsOutcome::NoData)
            && self.eval.void_lookups() >= self.policy.max_void_lookups
        {
            return Err(EvalError::VoidLimit.into());
        }
        Ok(self.eval.record_result(outcome)?)
    }

    /// For PTR the operand is the comparison domain. For an include or
    /// redirect, Answer means exactly one usable child policy was selected.
    pub fn lookup(
        &mut self,
        term: DnsTerm,
        template: &str,
        resolve: impl FnOnce(&str) -> DnsOutcome,
    ) -> Result<(), Denial> {
        self.step(|this| {
            this.charge()?;
            let child = matches!(term, DnsTerm::Include | DnsTerm::Redirect);
            let depth = u8::try_from(this.children.len()).map_err(|_| Denial::DepthLimit)?;
            let next = if child {
                let next = depth
                    .checked_add(1)
                    .filter(|&n| n <= this.policy.max_depth)
                    .ok_or(Denial::DepthLimit)?;
                this.children.try_reserve(1).map_err(|_| Denial::Capacity)?;
                next
            } else {
                depth
            };
            let mut name = this.expand(template, false)?;
            if name.ends_with('.') {
                name.pop();
            }
            name.make_ascii_lowercase();
            // Validates every expanded label, the full length and URL host
            // classification before exposing the operand to the resolver.
            this.eval.begin_lookup(term, &name)?;
            let outcome = resolve(&name);
            this.record(outcome)?;
            this.ptr_pending = term == DnsTerm::Ptr && outcome == DnsOutcome::Answer;
            if term == DnsTerm::Ptr {
                this.validated = None;
            }
            if child {
                this.children.push(name);
                this.peak_depth = this.peak_depth.max(next);
            }
            Ok(())
        })
    }

    /// Charge each MX/PTR address follow-up. Only flag a positive address
    /// answer selected by the evaluator as forward-confirmed for this client.
    /// The p macro can reuse that answer without implicit resolver activity.
    pub fn address(
        &mut self,
        host: &str,
        resolve: impl FnOnce(&str) -> (DnsOutcome, bool),
    ) -> Result<(), Denial> {
        self.step(|this| {
            this.charge()?;
            let name = hostname(host)?;
            this.eval.begin_address(&name)?;
            let (outcome, confirmed) = resolve(&name);
            this.record(outcome)?;
            if confirmed {
                if !this.ptr_pending || outcome != DnsOutcome::Answer {
                    return Err(EvalError::InvalidSequence.into());
                }
                this.validated = Some(name);
            }
            Ok(())
        })
    }

    pub fn leave_policy(&mut self) -> Result<(), Denial> {
        self.step(|this| {
            this.eval.leave_policy()?;
            this.children.pop().ok_or(EvalError::InvalidSequence)?;
            Ok(())
        })
    }

    /// Validate a final exp explanation locally. Never publish its contents.
    pub fn explanation(&mut self, template: &str) -> Result<(), Denial> {
        self.step(|this| {
            this.expand(template, true)?;
            this.explained = true;
            Ok(())
        })
    }

    fn finish(self) -> Result<Summary, Denial> {
        if let Some(reason) = self.failure {
            return Err(reason);
        }
        let summary = Summary {
            dns_lookups: self.dns_lookups,
            void_lookups: self.eval.void_lookups(),
            peak_depth: self.peak_depth,
        };
        self.eval.finish()?;
        Ok(summary)
    }

    fn expand(&self, template: &str, explanation: bool) -> Result<String, Denial> {
        if template.len() > MAX_TEMPLATE {
            return Err(Denial::TooLong);
        }
        // Check the original bytes before parsing, including ignored parts.
        if template.is_empty()
            || !template
                .bytes()
                .all(|b| b.is_ascii_graphic() || (explanation && b == b' '))
        {
            return Err(Denial::InvalidMacro);
        }
        let mut output = String::new();
        output
            .try_reserve_exact(MAX_NAME + 1)
            .map_err(|_| Denial::Capacity)?;
        let mut scratch = String::new();
        scratch
            .try_reserve_exact(254)
            .map_err(|_| Denial::Capacity)?;
        let mut rest = template;
        while let Some((literal, tail)) = rest.split_once('%') {
            literal_text(&mut output, literal)?;
            if explanation {
                if let Some(escape @ ('%' | '_' | '-')) = tail.chars().next() {
                    append(
                        &mut output,
                        match escape {
                            '%' => "%",
                            '_' => " ",
                            _ => "%20",
                        },
                    )?;
                    rest = tail.strip_prefix(escape).ok_or(Denial::InvalidMacro)?;
                    continue;
                }
            }
            let (body, suffix) = tail
                .strip_prefix('{')
                .and_then(|s| s.split_once('}'))
                .ok_or(Denial::InvalidMacro)?;
            let transform = Transform::parse(body)?;
            if !explanation
                && self.policy.strict
                && (!matches!(body, "d" | "o")
                    || !(output.is_empty() || output.ends_with('.'))
                    || !matches!(suffix, "" | "."))
            {
                return Err(Denial::UnsafeMacro);
            }
            scratch.clear();
            let value = self.value(transform.letter, explanation, &mut scratch)?;
            transform.apply(value, &mut output)?;
            rest = suffix;
        }
        literal_text(&mut output, rest)?;
        if output.len() > MAX_NAME && (explanation || !output.ends_with('.')) {
            return Err(Denial::TooLong);
        }
        Ok(output)
    }

    fn value<'b>(
        &'b self,
        letter: char,
        explanation: bool,
        scratch: &'b mut String,
    ) -> Result<&'b str, Denial> {
        match letter.to_ascii_lowercase() {
            's' => write!(scratch, "{}@{}", self.local, self.origin),
            'l' => return Ok(self.local),
            'o' => return Ok(&self.origin),
            'd' => return Ok(self.children.last().unwrap_or(&self.origin)),
            'h' => return Ok(&self.helo),
            'v' => {
                return Ok(if self.client.is_ipv4() {
                    "in-addr"
                } else {
                    "ip6"
                })
            }
            'i' => match self.client {
                IpAddr::V4(ip) => write!(scratch, "{ip}"),
                IpAddr::V6(ip) => {
                    for byte in ip.octets() {
                        if !scratch.is_empty() {
                            scratch.push('.');
                        }
                        write!(scratch, "{:x}.{:x}", byte >> 4, byte & 15)
                            .map_err(|_| Denial::Capacity)?;
                    }
                    Ok(())
                }
            },
            'p' if !self.policy.strict => {
                return self.validated.as_deref().ok_or(Denial::UnsafeMacro)
            }
            'c' if explanation => write!(scratch, "{}", self.client),
            'r' if explanation => return Ok(&self.receiver),
            't' if explanation => write!(scratch, "{}", self.now),
            _ => return Err(Denial::UnsafeMacro),
        }
        .map_err(|_| Denial::Capacity)?;
        Ok(scratch)
    }
}

fn literal_text(output: &mut String, literal: &str) -> Result<(), Denial> {
    if literal.contains(['{', '}']) {
        return Err(Denial::InvalidMacro);
    }
    append(output, literal)
}

fn append(output: &mut String, value: &str) -> Result<(), Denial> {
    if output
        .len()
        .checked_add(value.len())
        .is_none_or(|n| n > MAX_NAME + 1)
    {
        return Err(Denial::TooLong);
    }
    output.push_str(value);
    Ok(())
}

struct Transform<'a> {
    letter: char,
    parts: Option<usize>,
    reverse: bool,
    delimiters: &'a str,
}

impl<'a> Transform<'a> {
    fn parse(body: &'a str) -> Result<Self, Denial> {
        let mut chars = body.chars();
        let letter = chars.next().ok_or(Denial::InvalidMacro)?;
        if !"slodiphvcrt".contains(letter.to_ascii_lowercase()) {
            return Err(Denial::InvalidMacro);
        }
        let mut parts = None;
        while let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(10)) {
            chars.next();
            let count = parts
                .unwrap_or(0usize)
                .checked_mul(10)
                .and_then(|n| n.checked_add(digit as usize))
                .ok_or(Denial::InvalidMacro)?;
            parts = Some(count);
        }
        let rest = chars.as_str();
        let delimiters = rest.strip_prefix(['r', 'R']).unwrap_or(rest);
        if parts == Some(0) || !delimiters.bytes().all(|b| b".-+,/_=".contains(&b)) {
            return Err(Denial::InvalidMacro);
        }
        Ok(Self {
            letter,
            parts,
            reverse: delimiters.len() != rest.len(),
            delimiters: if delimiters.is_empty() {
                "."
            } else {
                delimiters
            },
        })
    }

    // RFC 7208 §7.3 reverses before keeping the rightmost components.
    // Preserve empty components. A second pass avoids a vector of substrings.
    fn apply(&self, value: &str, output: &mut String) -> Result<(), Denial> {
        let fields = value.split(|c| self.delimiters.contains(c));
        let total = fields.clone().count();
        let skip = total.saturating_sub(self.parts.unwrap_or(total));
        let mut iter = fields;
        for index in 0..total {
            let field = if self.reverse {
                iter.next_back()
            } else {
                iter.next()
            }
            .ok_or(Denial::InvalidMacro)?;
            if index < skip {
                continue;
            }
            if index > skip {
                append(output, ".")?;
            }
            if self.letter.is_ascii_lowercase() {
                append(output, field)?;
                continue;
            }
            for b in field.bytes() {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    append(output, char::from(b).encode_utf8(&mut [0; 4]))?;
                } else {
                    if output.len().checked_add(3).is_none_or(|n| n > MAX_NAME + 1) {
                        return Err(Denial::TooLong);
                    }
                    write!(output, "%{b:02X}").map_err(|_| Denial::Capacity)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;
    use DnsOutcome::{Answer, NoData, NxDomain};
    use DnsTerm::{Exists, Include, Mx, Ptr, Redirect, A};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(2),
    };
    const COMPAT: Policy = Policy {
        max_dns_lookups: 10,
        max_void_lookups: 2,
        max_depth: 10,
        strict: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: COMPAT,
    };

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            evaluation_sha256: [1; 32],
            expires_at: 90,
            sender: "Ada+tag@Mail.Example.org",
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            helo: "smtp.example.org",
            receiver: "mx.example.net",
        }
    }

    fn guard() -> Result<SpfMacroExpansionCapGuard, Denial> {
        SpfMacroExpansionCapGuard::new(BINDING, COMPAT)
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(
        g: &mut SpfMacroExpansionCapGuard,
        live: Live,
        req: Request<'_>,
        now: i64,
    ) -> Result<Summary, Denial> {
        g.check_with(live, req, now, allow, |e| e.lookup(A, "%{d}", |_| Answer))
    }

    #[test]
    fn foreign_bindings_neither_read_nor_set_latches() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SpfMacroExpansionCapGuard::new(binding, COMPAT),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard()?;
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
            let stop = Live {
                state: State::LegalHold,
                ..LIVE
            };
            assert_eq!(
                check(
                    &mut g,
                    stop,
                    Request {
                        binding,
                        ..request()
                    },
                    0
                ),
                Err(InvalidBinding)
            );
            assert_eq!(
                check(&mut g, Live { binding, ..stop }, request(), 0),
                Err(InvalidBinding)
            );
            g.observe(BINDING, State::Active)?;
        }
        assert_eq!(g.observe(BINDING, State::Disabled), Err(Disabled));
        let foreign = Binding {
            tenant_id: 9,
            ..BINDING
        };
        assert_eq!(g.observe(foreign, State::LegalHold), Err(InvalidBinding));
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    binding: foreign,
                    ..request()
                },
                1
            ),
            Err(InvalidBinding)
        );
        assert_eq!(g.observe(BINDING, State::Active), Err(Disabled));
        Ok(())
    }

    #[test]
    fn stops_upgrade_without_a_clock_or_grants() -> Result<(), Denial> {
        let mut g = guard()?;
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::Disabled, Disabled),
            (State::Revoked, Disabled),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let live = Live {
                state,
                policy: Policy {
                    max_depth: 0,
                    ..COMPAT
                },
                ..LIVE
            };
            assert_eq!(
                g.check_with(live, request(), -1, |_| panic!("auth"), |_| panic!("DNS")),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Quarantined), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn scope_precedes_quarantine_clock_policy_and_payload() -> Result<(), Denial> {
        let mut g = guard()?;
        for state in [State::Active, State::Quarantined] {
            let live = Live {
                state,
                policy: Policy {
                    max_depth: 0,
                    ..COMPAT
                },
                ..LIVE
            };
            let bad = Request {
                sender: "",
                evaluation_sha256: [0; 32],
                ..request()
            };
            assert_eq!(
                g.check_with(live, bad, i64::MAX, |_| Err(Forbidden), |_| panic!("DNS")),
                Err(Forbidden)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(check(&mut g, quarantine, request(), 0), Err(Quarantined));
        assert!(check(&mut g, LIVE, request(), 0).is_ok());
        Ok(())
    }

    #[test]
    fn policy_and_clock_commit_together_and_never_clamp() -> Result<(), Denial> {
        let mut g = guard()?;
        let tight = Policy {
            strict: true,
            max_depth: 1,
            max_dns_lookups: 2,
            max_void_lookups: 0,
        };
        for policy in [
            Policy {
                max_dns_lookups: 0,
                ..tight
            },
            Policy {
                max_dns_lookups: 11,
                ..tight
            },
            Policy {
                max_void_lookups: 3,
                ..tight
            },
            Policy {
                max_depth: 0,
                ..tight
            },
            Policy {
                max_depth: 11,
                ..tight
            },
        ] {
            assert!(matches!(
                SpfMacroExpansionCapGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, request(), 80),
                Err(InvalidPolicy)
            );
        }
        let live = Live {
            policy: tight,
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(check(&mut g, live, request(), now), Err(InvalidClock));
        }
        assert_eq!((g.held_floor, g.last_now), (COMPAT, 0));
        assert_eq!(
            check(
                &mut g,
                live,
                Request {
                    sender: "",
                    ..request()
                },
                5
            ),
            Err(InvalidSender)
        );
        for policy in [
            Policy {
                max_depth: 2,
                ..tight
            },
            Policy {
                max_dns_lookups: 3,
                ..tight
            },
            Policy {
                max_void_lookups: 1,
                ..tight
            },
            Policy {
                strict: false,
                ..tight
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..LIVE }, request(), 30),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, live, request(), 4), Err(ClockRegression));
        assert_eq!((g.held_floor, g.last_now), (tight, 5));
        Ok(())
    }

    #[test]
    fn replay_is_per_job_and_capacity_reclaims_only_expired_entries() -> Result<(), Denial> {
        let mut g = guard()?;
        let keyed = |id: usize, expires_at| Request {
            evaluation_sha256: <Sha256 as sha2::Digest>::digest(id.to_be_bytes()).into(),
            expires_at,
            ..request()
        };
        assert_eq!(
            check(
                &mut g,
                LIVE,
                Request {
                    evaluation_sha256: [0; 32],
                    ..request()
                },
                0
            ),
            Err(InvalidDigest)
        );
        assert_eq!(check(&mut g, LIVE, keyed(1, i64::MAX), 0), Err(Expired));
        assert_eq!(
            g.check_with(LIVE, keyed(0, 5), 0, allow, |e| e.lookup(
                A,
                "%{q}",
                |_| panic!("DNS")
            )),
            Err(InvalidMacro)
        );
        assert_eq!(check(&mut g, LIVE, keyed(0, 5), 1), Err(Replay));
        for id in 1..MAX_REPLAYS {
            assert!(check(&mut g, LIVE, keyed(id, 10), 1).is_ok());
        }
        assert_eq!(
            check(&mut g, LIVE, keyed(MAX_REPLAYS, 10), 4),
            Err(Capacity)
        );
        assert_eq!(check(&mut g, LIVE, keyed(0, 5), 5), Err(Expired));
        assert!(check(&mut g, LIVE, keyed(MAX_REPLAYS, 10), 5).is_ok());
        assert_eq!(check(&mut g, LIVE, keyed(1, 10), 5), Err(Replay));
        Ok(())
    }

    #[test]
    fn both_recursive_edges_share_one_budget_and_restore_d() -> Result<(), Denial> {
        let summary = guard()?.check_with(LIVE, request(), 0, allow, |e| {
            e.lookup(Include, "_spf.%{d}", |target| {
                assert_eq!(target, "_spf.mail.example.org");
                Answer
            })?;
            e.lookup(Redirect, "c.%{d}", |target| {
                assert_eq!(target, "c._spf.mail.example.org");
                Answer
            })?;
            e.lookup(A, "%{o}", |target| {
                assert_eq!(target, "mail.example.org");
                Answer
            })?;
            e.leave_policy()?;
            e.leave_policy()?;
            for _ in 0..7 {
                e.lookup(Exists, "%{d}", |target| {
                    assert_eq!(target, "mail.example.org");
                    Answer
                })?;
            }
            Ok(())
        })?;
        assert_eq!(
            summary,
            Summary {
                dns_lookups: 10,
                void_lookups: 0,
                peak_depth: 2
            }
        );
        let result = guard()?.check_with(LIVE, request(), 0, allow, |e| {
            for _ in 0..10 {
                e.lookup(Include, "a.%{d}", |_| Answer)?;
            }
            let _ = e.lookup(A, "%{d}", |_| panic!("eleventh term"));
            Ok(())
        });
        assert_eq!(result, Err(Dns(EvalError::LookupLimit)));
        Ok(())
    }

    #[test]
    fn lower_limits_cycles_and_incomplete_paths_fail_closed() -> Result<(), Denial> {
        let policy = Policy {
            max_depth: 1,
            max_dns_lookups: 2,
            max_void_lookups: 0,
            ..COMPAT
        };
        let mut e = Evaluation::new(request(), policy, 0)?;
        e.lookup(Include, "child.example.org", |_| Answer)?;
        assert_eq!(
            e.lookup(Redirect, "other.example.org", |_| panic!("DNS")),
            Err(DepthLimit)
        );
        let mut e = Evaluation::new(request(), policy, 0)?;
        for _ in 0..2 {
            e.lookup(A, "%{d}", |_| Answer)?;
        }
        assert_eq!(
            e.lookup(Mx, "%{d}", |_| panic!("DNS")),
            Err(Dns(EvalError::LookupLimit))
        );
        let mut e = Evaluation::new(request(), policy, 0)?;
        assert_eq!(
            e.lookup(A, "%{d}", |_| NxDomain),
            Err(Dns(EvalError::VoidLimit))
        );
        for term in [Include, Redirect] {
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            e.lookup(term, "child.example.org", |_| Answer)?;
            assert_eq!(
                e.lookup(term, "MAIL.example.org.", |_| panic!("cycle")),
                Err(Dns(EvalError::Cycle))
            );
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            e.lookup(term, "child.example.org", |_| Answer)?;
            assert_eq!(e.finish(), Err(Dns(EvalError::InvalidSequence)));
        }
        Ok(())
    }

    #[test]
    fn address_lookups_cannot_multiply_the_query_cap() -> Result<(), Denial> {
        for term in [Mx, Ptr] {
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            e.lookup(term, "%{d}", |_| Answer)?;
            for _ in 1..MAX_DNS_LOOKUPS {
                e.address("mx.example.org", |_| (Answer, false))?;
            }
            assert_eq!(
                e.address("mx.example.org", |_| panic!("eleventh query")),
                Err(Dns(EvalError::LookupLimit))
            );
            assert_eq!(e.finish(), Err(Dns(EvalError::LookupLimit)));
        }
        Ok(())
    }

    #[test]
    fn empty_answers_share_void_limit_with_address_queries() -> Result<(), Denial> {
        let mut e = Evaluation::new(request(), COMPAT, 0)?;
        e.lookup(A, "%{d}", |_| NxDomain)?;
        e.lookup(Mx, "%{d}", |_| Answer)?;
        e.address("mx.example.org", |_| (NoData, false))?;
        assert_eq!(e.eval.void_lookups(), 2);
        assert_eq!(
            e.lookup(Exists, "%{d}", |_| NoData),
            Err(Dns(EvalError::VoidLimit))
        );
        assert_eq!(e.finish(), Err(Dns(EvalError::VoidLimit)));
        Ok(())
    }

    #[test]
    fn ptr_requires_opt_in_and_budgeted_forward_confirmation() -> Result<(), Denial> {
        let mut e = Evaluation::new(request(), Policy::default(), 0)?;
        for spec in [
            "%{p}",
            "%{P2r}",
            "%{ptr}",
            "%{PTR}",
            "%{d}.other.example",
            "%{l}.example.org",
        ] {
            assert!(e.expand(spec, false).is_err());
        }
        assert_eq!(e.expand("%{P}", true), Err(UnsafeMacro));
        assert_eq!(
            e.lookup(Ptr, "%{d}", |_| panic!("PTR")),
            Err(Dns(EvalError::PtrForbidden))
        );
        let mut e = Evaluation::new(request(), COMPAT, 0)?;
        assert_eq!(e.expand("%{p}", false), Err(UnsafeMacro));
        e.lookup(Ptr, "%{d}", |_| Answer)?;
        e.address("client.example.org", |_| (Answer, false))?;
        assert_eq!(e.expand("%{p}", false), Err(UnsafeMacro));
        e.address("valid.example.org", |_| (Answer, true))?;
        e.lookup(A, "%{P}", |target| {
            assert_eq!(target, "valid.example.org");
            Answer
        })?;
        assert_eq!(e.finish()?.dns_lookups, 4);
        Ok(())
    }

    #[test]
    fn transforms_preserve_order_context_and_escaping() -> Result<(), Denial> {
        let mapped = Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped();
        let e = Evaluation::new(
            Request {
                client: IpAddr::V6(mapped),
                ..request()
            },
            COMPAT,
            42,
        )?;
        for (template, expected) in [
            ("%{s}", "Ada+tag@mail.example.org"),
            ("%{S}", "Ada%2Btag%40mail.example.org"),
            ("%{l1+}", "tag"),
            ("%{lR-+,/_=}", "tag.Ada"),
            ("%{o2}", "example.org"),
            ("%{d2r}", "example.mail"),
            ("%{iR}.%{v}", "7.2.0.192.in-addr"),
            ("%{h}", "smtp.example.org"),
            ("%{c} %_%-%% %{r} %{t}", "192.0.2.7  %20% mx.example.net 42"),
        ] {
            assert_eq!(e.expand(template, true)?, expected);
        }
        for letter in ["c", "R", "t"] {
            assert_eq!(
                e.expand(&format!("%{{{letter}}}.example.org"), false),
                Err(UnsafeMacro)
            );
        }
        let e = Evaluation::new(
            Request {
                client: IpAddr::V6(Ipv6Addr::LOCALHOST),
                ..request()
            },
            COMPAT,
            0,
        )?;
        assert_eq!(e.expand("%{i}", false)?.len(), 63);
        assert_eq!(e.expand("%{i2}.%{v}", false)?, "0.1.ip6");
        Ok(())
    }

    #[test]
    fn malformed_tokens_and_invisibles_never_reach_dns() -> Result<(), Denial> {
        for template in [
            "",
            "%",
            "%_",
            "%%",
            "%-",
            "%d",
            "%{}",
            "%{{d}}",
            "%{d",
            "%{d}}",
            "{d}",
            "%{z}",
            "%{ptr}",
            "%{d0}",
            "%{d00}",
            "%{d-1}",
            "%{i:}",
            "%{drr}",
            "%{dr2}",
            "%{d9999999999999999999999999}",
            "%{d }",
            "%{i%{d}}",
            "%{d}%{x}",
        ] {
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            assert!(e.lookup(A, template, |_| panic!("DNS")).is_err());
        }
        for ch in (0u8..=31).chain(127..=159).map(char::from).chain([
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let text = format!("a{ch}.example.org");
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            assert_eq!(e.expand(&text, true), Err(InvalidMacro));
            assert!(e.lookup(A, &text, |_| panic!("DNS")).is_err());
            assert!(Evaluation::new(
                Request {
                    helo: &text,
                    ..request()
                },
                COMPAT,
                0
            )
            .is_err());
            let sender = format!("a{ch}@example.org");
            assert!(Evaluation::new(
                Request {
                    sender: &sender,
                    ..request()
                },
                COMPAT,
                0
            )
            .is_err());
        }
        Ok(())
    }

    #[test]
    fn validates_the_expanded_name_and_never_truncates() -> Result<(), Denial> {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(long.len(), MAX_NAME);
        let mut e = Evaluation::new(request(), COMPAT, 0)?;
        e.lookup(A, &format!("{long}."), |name| {
            assert_eq!(name, long);
            Answer
        })?;
        e.lookup(
            A,
            &format!("{}%{{l1+}}.example.org", "a".repeat(60)),
            |_| Answer,
        )?;
        for bad in [
            format!("a{long}"),
            format!("{long}b"),
            format!("{label}b.example.org"),
            format!("{}%{{l1+}}.example.org", "a".repeat(61)),
            "a".repeat(MAX_TEMPLATE + 1),
            "%{d}".repeat(20),
            "a..example.org".into(),
            "127.1".into(),
            "0x7f000001".into(),
            "%{s}.example.org".into(),
            "%{d}..".into(),
        ] {
            let mut e = Evaluation::new(request(), COMPAT, 0)?;
            assert!(e.lookup(A, &bad, |_| panic!("DNS")).is_err());
        }
        Ok(())
    }

    #[test]
    fn results_expose_counts_and_fixed_reasons_only() -> Result<(), Denial> {
        let summary = guard()?.check_with(LIVE, request(), 0, allow, |e| {
            e.explanation("%{s} %{c} %{d}")
        })?;
        let bad = guard()?.check_with(LIVE, request(), 0, allow, |e| {
            e.lookup(A, "%{s}.secret.example", |_| panic!("DNS"))
        });
        assert!(bad.is_err());
        let text = format!("{summary:?} {bad:?}");
        for private in ["Ada", "tag", "example", "secret", "192.0.2", "mail", "@"] {
            assert!(!text.contains(private));
        }
        Ok(())
    }

    #[test]
    fn security_grants_match_the_canonical_permission_catalog() {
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

    #[test]
    fn only_unconfined_single_class_mail_security_grants_qualify() {
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("audit")]);
        let perms = BTreeSet::from([String::from("mail.security")]);
        let tenant = BINDING.tenant_id;
        let local = Some(tenant);
        let check = |scope, roles, unconfined, sod, permissions: &BTreeSet<String>, global| {
            require_security(
                tenant,
                scope,
                roles,
                unconfined,
                sod,
                permissions,
                |wanted| {
                    assert_eq!(wanted, ["mail.security"]);
                    global
                },
            )
        };
        let good = Some(&classes);
        assert_eq!(check(local, 1, true, good, &perms, false), Ok(()));
        assert_eq!(check(None, 2, true, good, &perms, true), Ok(()));
        assert_eq!(check(None, 1, true, good, &perms, false), Err(Forbidden));
        assert_eq!(check(local, 2, true, good, &perms, false), Err(Forbidden));
        assert_eq!(check(Some(9), 1, true, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 0, true, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 1, false, good, &perms, true), Err(Forbidden));
        assert_eq!(check(local, 1, true, None, &perms, true), Err(Forbidden));
        assert_eq!(
            check(local, 1, true, Some(&mixed), &perms, true),
            Err(Forbidden)
        );
        for other in [
            "mail.security.extra",
            "users.impersonate",
            "domains.write",
            "audit.read",
        ] {
            let mut invalid = perms.clone();
            invalid.insert(other.into());
            assert_eq!(check(local, 1, true, good, &invalid, true), Err(Forbidden));
        }
    }
}
