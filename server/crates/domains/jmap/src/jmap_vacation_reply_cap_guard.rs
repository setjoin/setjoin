//! Process-local RFC 8621 §8 preflight. Serialize one guard per tenant with
//! the writer and delivery queue. Supply the complete resolved singleton after
//! patching, and recheck the stored settings and live evidence before enqueue.
//! Restore terminal evidence, policy floors and charges from authoritative
//! state on restart or roster changes. A successful reply consumes its slot
//! even if enqueue later fails. Send with a null reverse path and
//! Auto-Submitted: auto-replied, only to the verified reverse path.
#![forbid(unsafe_code)]

use crate::mailbox_import_quota_guard::MAX_MAILBOXES_PER_TENANT;
pub use crate::vacation_response_guard::{
    Body, ExternalAudience, Schedule, Scope, SenderKind, VacationResponse, COOLDOWN_SECS,
    MAX_BODY_BYTES, MAX_DURATION_SECS, MAX_SENDERS, MAX_SUBJECT_BYTES,
};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_smtp::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use setjoin_smtp::inbound::loop_breaker::LoopBreaker;
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{HashMap, VecDeque};

const MAX_DATE: i64 = 253_402_300_799; // Last second of UTC year 9999.
const MAX_HEADERS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_SELF_ADDRESSES: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Fresh evidence from the same admission. A delegate with submit permission
/// is still ineligible to configure the owner's vacation response.
pub struct Proof {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Proof {
    pub fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.user != self.mailbox_actor
            || self.account_id != binding.account_id
            || !self.owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Replies use a rolling 24-hour window. One owner cannot exhaust all slots.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub ban_external: bool,
    pub max_duration_secs: i64,
    /// Aggregate UTF-8 bytes across all internal and external alternatives.
    pub max_body_bytes: usize,
    pub per_user_day: usize,
    pub per_tenant_day: usize,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.tenant_id != ceiling.tenant_id
            || (ceiling.ban_external && !self.ban_external)
            || !(1..=MAX_DURATION_SECS).contains(&self.max_duration_secs)
            || self.max_duration_secs > ceiling.max_duration_secs
            || !(1..=MAX_BODY_BYTES).contains(&self.max_body_bytes)
            || self.max_body_bytes > ceiling.max_body_bytes
            || !(1..=MAX_SENDERS).contains(&self.per_tenant_day)
            || self.per_tenant_day > ceiling.per_tenant_day
            || !(1..self.per_tenant_day).contains(&self.per_user_day)
            || self.per_user_day > ceiling.per_user_day
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.ban_external |= live.ban_external;
        self.max_duration_secs = self.max_duration_secs.min(live.max_duration_secs);
        self.max_body_bytes = self.max_body_bytes.min(live.max_body_bytes);
        self.per_user_day = self.per_user_day.min(live.per_user_day);
        self.per_tenant_day = self.per_tenant_day.min(live.per_tenant_day);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Unavailable,
    Revoked,
    Wiped,
    Cloned,
    Replay,
}

/// Server evidence independent of the request. Replay denotes a compromised
/// binding, never an ordinary repeat delivery from a sender.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Trusted delivery evidence. Require a verified bare SMTP reverse path,
/// directory classification, all owner aliases and complete unfolded fields
/// in original order, including duplicates. Never infer locality from headers.
pub struct Message<'a> {
    pub binding: Binding,
    pub sender: &'a str,
    pub kind: SenderKind,
    pub self_addresses: &'a [&'a str],
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Wiped,
    Cloned,
    Replay,
    InvalidTime,
    InvalidPolicy,
    InvalidSchedule,
    Inactive,
    ExternalForbidden,
    InvalidSubject,
    InvalidBody,
    Suppressed,
    Cooldown,
    UserLimit,
    TenantLimit,
    Capacity,
}

struct Account {
    binding: Binding,
    terminal: Option<Denial>,
}

struct Charge {
    expires: i64,
    account_id: MailboxId,
    user_id: ActorId,
    sender: CtOutput<Sha256>,
}

pub struct Guard {
    accounts: HashMap<MailboxId, Account>,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl Guard {
    /// Only a trusted roster allocates lifecycle slots. Terminal observations
    /// never allocate or compete with replies for capacity.
    pub fn new(ceiling: Policy, roster: &[Binding]) -> Result<Self, Denial> {
        ceiling.validate(ceiling)?;
        if !(1..=MAX_MAILBOXES_PER_TENANT).contains(&roster.len()) {
            return Err(Denial::Capacity);
        }
        let mut accounts = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in roster {
            if binding.tenant_id != ceiling.tenant_id || binding.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            let account = Account {
                binding,
                terminal: None,
            };
            if accounts.insert(binding.account_id, account).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        Ok(Self {
            accounts,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Clockless evidence intake even without a usable principal or policy.
    /// Success conveys no permission. Stronger fences supersede weaker ones.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        let binding = live.binding;
        if binding.tenant_id != self.ceiling.tenant_id || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        let account = self
            .accounts
            .get_mut(&binding.account_id)
            .filter(|a| a.binding == binding)
            .ok_or(Denial::Forbidden)?;
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Wiped, Denial::Wiped),
            (live.state == State::Cloned, Denial::Cloned),
            (live.state == State::Replay, Denial::Replay),
        ] {
            if present || account.terminal == Some(reason) {
                account.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// A set never spends or resets a reply allowance. A valid tighter tenant
    /// restriction survives even when the proposed settings violate it.
    pub fn validate_set(
        &mut self,
        proof: &Proof,
        live: Live,
        response: VacationResponse<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(proof, live, response, None, now)
    }

    fn check(
        &mut self,
        proof: &Proof,
        live: Live,
        response: VacationResponse<'_>,
        message: Option<&Message<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        // Always record matching server evidence. A misrouted request must
        // not learn the terminal state of another account.
        let observation = self.observe(live);
        if response.scope.tenant_id != live.binding.tenant_id
            || response.scope.account_id != live.binding.account_id
            || message.is_some_and(|m| m.binding != live.binding)
        {
            return Err(Denial::Forbidden);
        }
        observation?;
        proof.require_direct_user(live.binding)?;
        if live.state != State::Active {
            return Err(Denial::Forbidden);
        }
        if !(0..=MAX_DATE).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        self.held_floor.tighten(policy);
        self.last_now = now;
        validate_response(response, self.held_floor, now)
    }

    /// Revalidate the complete stored response before reserving one reply.
    pub fn admit_reply(
        &mut self,
        proof: &Proof,
        live: Live,
        response: VacationResponse<'_>,
        message: &Message<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(proof, live, response, Some(message), now)?;
        if response.schedule.is_none_or(|s| now < s.from_date) {
            return Err(Denial::Inactive);
        }
        match (message.kind, response.external_audience) {
            (SenderKind::Internal, _)
            | (SenderKind::ExternalContact, ExternalAudience::Contacts)
            | (_, ExternalAudience::All) => {}
            _ => return Err(Denial::ExternalForbidden),
        }
        let sender = message.sender_key()?;
        let expires = now.checked_add(COOLDOWN_SECS).ok_or(Denial::InvalidTime)?;
        // Fixed TTL and a monotonic clock keep the single bounded queue in
        // expiry order. A denial never refreshes a key or evicts a live one.
        while self.charges.front().is_some_and(|c| c.expires <= now) {
            self.charges.pop_front();
        }
        let Binding {
            user_id,
            account_id,
            ..
        } = live.binding;
        let mut used = 0usize;
        for charge in &self.charges {
            if charge.account_id == account_id && charge.sender == sender {
                return Err(Denial::Cooldown);
            }
            if charge.user_id == user_id {
                used = used.checked_add(1).ok_or(Denial::Capacity)?;
            }
        }
        if used >= self.held_floor.per_user_day {
            return Err(Denial::UserLimit);
        }
        if self.charges.len() >= self.held_floor.per_tenant_day {
            return Err(Denial::TenantLimit);
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            expires,
            account_id,
            user_id,
            sender,
        });
        Ok(())
    }
}

fn validate_response(
    response: VacationResponse<'_>,
    policy: Policy,
    now: i64,
) -> Result<(), Denial> {
    // None is an explicit disable. Enabled responses always have two resolved
    // Unix-second bounds, including an immediate start resolved at set time.
    if let Some(Schedule { from_date, to_date }) = response.schedule {
        let span = to_date
            .checked_sub(from_date)
            .ok_or(Denial::InvalidSchedule)?;
        if from_date < 0
            || to_date > MAX_DATE
            || to_date <= now
            || !(1..=policy.max_duration_secs).contains(&span)
        {
            return Err(Denial::InvalidSchedule);
        }
        if policy.ban_external && response.external_audience != ExternalAudience::None {
            return Err(Denial::ExternalForbidden);
        }
    }
    if response.subject.is_some_and(|s| {
        s.len() > MAX_SUBJECT_BYTES || s.trim().is_empty() || s.chars().any(forbidden)
    }) {
        return Err(Denial::InvalidSubject);
    }
    let mut remaining = policy.max_body_bytes;
    for body in [response.body, response.external_body] {
        for (value, html) in [(body.text, false), (body.html, true)] {
            let Some(value) = value else { continue };
            remaining = remaining
                .checked_sub(value.len())
                .ok_or(Denial::InvalidBody)?;
            if value.trim().is_empty()
                || value.chars().any(forbidden)
                || !safe_fragment(value, html)
            {
                return Err(Denial::InvalidBody);
            }
        }
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (!c.is_ascii() && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Only literal, attribute-free formatting. No URI schemes, network paths,
// CSS, comments or numeric/unknown character references. The text alternative
// may also be used as a fallback in HTML, so it cannot carry markup.
fn safe_fragment(value: &str, html: bool) -> bool {
    if html
        && (value.contains('\\')
            || value.contains("//")
            || value.split_inclusive(':').any(|part| {
                // A URI scheme starts with a letter. Keep times like 09:30.
                part.strip_suffix(':').is_some_and(|before| {
                    before
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                        .any(|c| c.is_ascii_alphabetic())
                })
            })
            || value
                .as_bytes()
                .windows(4)
                .any(|w| w.eq_ignore_ascii_case(b"www.")))
    {
        return false;
    }
    for tail in value.split('&').skip(1) {
        if tail.starts_with('#')
            || (tail.starts_with(|c: char| c.is_ascii_alphabetic())
                && !["amp;", "lt;", "gt;", "quot;", "apos;"]
                    .iter()
                    .any(|name| tail.starts_with(name)))
        {
            return false;
        }
    }
    value.split('<').skip(1).all(|part| {
        html && part.split_once('>').is_some_and(|(tag, _)| {
            matches!(tag, "br" | "br/" | "br /")
                || matches!(
                    tag.strip_prefix('/').unwrap_or(tag),
                    "p" | "b" | "i" | "strong" | "em" | "ul" | "ol" | "li"
                )
        })
    })
}

fn mailbox(address: &str) -> Result<(&str, &str), Denial> {
    if address.len() > MAX_MAILBOX_BYTES
        || address.starts_with('<')
        || address.trim_ascii() != address
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return Err(Denial::Suppressed);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::Suppressed)?;
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    if base.is_empty()
        || base.eq_ignore_ascii_case("mailer-daemon")
        || base.eq_ignore_ascii_case("postmaster")
        || !domain.contains('.')
        || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
    {
        return Err(Denial::Suppressed);
    }
    Ok((base, domain))
}

impl Message<'_> {
    fn reject_self(&self, (local, domain): (&str, &str)) -> Result<(), Denial> {
        if !(1..=MAX_SELF_ADDRESSES).contains(&self.self_addresses.len()) {
            return Err(Denial::Suppressed);
        }
        for &address in self.self_addresses {
            let (owner, host) = mailbox(address)?;
            if owner.eq_ignore_ascii_case(local) && host.eq_ignore_ascii_case(domain) {
                return Err(Denial::Suppressed);
            }
        }
        Ok(())
    }

    fn sender_key(&self) -> Result<CtOutput<Sha256>, Denial> {
        let (local, domain) = mailbox(self.sender)?;
        self.reject_self((local, domain))?;
        self.check_headers()?;
        // Fold ASCII case and group plus tags for both self checks and TTL.
        // The bounded bare address fits on the stack. Retain only its digest.
        let mut canonical = [0u8; MAX_MAILBOX_BYTES];
        let bytes = local
            .bytes()
            .chain(std::iter::once(b'@'))
            .chain(domain.bytes());
        for (slot, byte) in canonical.iter_mut().zip(bytes) {
            *slot = byte.to_ascii_lowercase();
        }
        let digest = Sha256::new()
            .chain_update(self.binding.tenant_id.to_be_bytes())
            .chain_update(canonical)
            .finalize();
        let key = CtOutput::<Sha256>::new(digest);
        if key == CtOutput::new([0; 32].into()) {
            return Err(Denial::Suppressed);
        }
        Ok(key)
    }

    fn check_headers(&self) -> Result<(), Denial> {
        if self.headers.len() > MAX_HEADERS {
            return Err(Denial::Suppressed);
        }
        let mut remaining = MAX_HEADER_BYTES;
        let mut seen_auto = false;
        let mut seen_path = false;
        let mut seen_from = false;
        let mut seen_sender = false;
        for &(name, raw) in self.headers {
            remaining = remaining
                .checked_sub(name.len())
                .and_then(|n| n.checked_sub(raw.len()))
                .and_then(|n| n.checked_sub(4))
                .ok_or(Denial::Suppressed)?;
            let value = raw.trim_matches([' ', '\t']);
            if raw.chars().any(|c| c != '\t' && forbidden(c))
                || name
                    .get(..5)
                    .is_some_and(|p| p.eq_ignore_ascii_case("List-"))
                || name.eq_ignore_ascii_case("X-Loop")
                || name.eq_ignore_ascii_case("X-Autoreply")
                || name.eq_ignore_ascii_case("X-Autorespond")
            {
                return Err(Denial::Suppressed);
            }
            if name.eq_ignore_ascii_case("From") || name.eq_ignore_ascii_case("Sender") {
                // Headers can veto a reply, never select its destination.
                let seen = if name.eq_ignore_ascii_case("From") {
                    &mut seen_from
                } else {
                    &mut seen_sender
                };
                if std::mem::replace(seen, true) {
                    return Err(Denial::Suppressed);
                }
                let address = match value.split_once('<') {
                    Some((display, path)) if !display.contains(['@', '>', ',', ';', ':']) => {
                        path.strip_suffix('>').ok_or(Denial::Suppressed)?
                    }
                    Some(_) => return Err(Denial::Suppressed),
                    None => value,
                };
                self.reject_self(mailbox(address)?)?;
            } else if name.eq_ignore_ascii_case("Auto-Submitted") {
                if seen_auto || !value.eq_ignore_ascii_case("no") {
                    return Err(Denial::Suppressed);
                }
                seen_auto = true;
            } else if name.eq_ignore_ascii_case("Return-Path") {
                let path = value.strip_prefix('<').and_then(|p| p.strip_suffix('>'));
                if seen_path || !path.is_some_and(|p| p.eq_ignore_ascii_case(self.sender)) {
                    return Err(Denial::Suppressed);
                }
                seen_path = true;
            } else if name.eq_ignore_ascii_case("Precedence") {
                if !value.eq_ignore_ascii_case("normal") {
                    return Err(Denial::Suppressed);
                }
            } else if name.eq_ignore_ascii_case("X-Auto-Response-Suppress")
                && !value.split(',').all(|token| {
                    ["None", "DR", "NDR", "DSN", "RN", "NRN"]
                        .iter()
                        .any(|v| token.trim_matches([' ', '\t']).eq_ignore_ascii_case(v))
                })
            {
                return Err(Denial::Suppressed);
            }
        }
        let assessment = LoopBreaker::default()
            .check(self.headers, self.sender)
            .map_err(|_| Denial::Suppressed)?;
        if assessment.suppress.auto_reply || assessment.suppress.oof {
            return Err(Denial::Suppressed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        ban_external: false,
        max_duration_secs: 4 * COOLDOWN_SECS,
        max_body_bytes: 256,
        per_user_day: 2,
        per_tenant_day: 3,
    };

    fn binding(account: i64, user: i64) -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(account).unwrap(),
            user_id: ActorId::new(user).unwrap(),
            generation: Generation(7),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(2, 3),
            legal_hold: false,
            immutable: false,
            locked: false,
            state: State::Active,
            policy: Some(POLICY),
        }
    }

    fn proof(b: Binding) -> Proof {
        Proof {
            domain_id: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account_id: b.account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn settings(b: Binding) -> VacationResponse<'static> {
        VacationResponse {
            scope: Scope {
                tenant_id: b.tenant_id,
                account_id: b.account_id,
            },
            schedule: Some(Schedule {
                from_date: 0,
                to_date: POLICY.max_duration_secs,
            }),
            subject: Some("Away"),
            body: Body {
                text: Some("Back soon"),
                html: Some("<p>Back <b>soon</b></p>"),
            },
            external_body: Body::default(),
            external_audience: ExternalAudience::None,
        }
    }

    fn message(b: Binding) -> Message<'static> {
        Message {
            binding: b,
            sender: "First+tag@Example.test",
            kind: SenderKind::Internal,
            self_addresses: &["owner@example.test", "alias@example.test"],
            headers: &[("Auto-Submitted", "\tNo "), ("Subject", "one\ttwo")],
        }
    }

    fn guard() -> Guard {
        Guard::new(POLICY, &[live().binding]).unwrap()
    }

    impl Guard {
        fn set(&mut self, l: Live, now: i64) -> Result<(), Denial> {
            self.validate_set(&proof(l.binding), l, settings(l.binding), now)
        }

        fn reply(&mut self, b: Binding, sender: &str, now: i64) -> Result<(), Denial> {
            self.admit_reply(
                &proof(b),
                Live {
                    binding: b,
                    ..live()
                },
                settings(b),
                &Message {
                    sender,
                    ..message(b)
                },
                now,
            )
        }
    }

    #[test]
    fn binding_is_checked_before_disclosing_or_changing_any_latch() {
        let b = live().binding;
        let zero = Binding {
            generation: Generation(0),
            ..b
        };
        for invalid in [&[zero][..], &[b, b], &[Binding { tenant_id: 2, ..b }]] {
            assert!(matches!(Guard::new(POLICY, invalid), Err(Forbidden)));
        }
        assert!(matches!(
            Guard::new(POLICY, &vec![b; MAX_MAILBOXES_PER_TENANT + 1]),
            Err(Capacity)
        ));
        let mut g = guard();
        for binding in [
            zero,
            binding(4, 3),
            binding(2, 4),
            Binding { tenant_id: 2, ..b },
            Binding {
                generation: Generation(8),
                ..b
            },
        ] {
            let wrong = Live {
                binding,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(wrong), Err(Forbidden));
            assert_eq!(g.observe(live()), Ok(()));
            let mut held = guard();
            assert_eq!(
                held.observe(Live {
                    legal_hold: true,
                    ..live()
                }),
                Err(LegalHold)
            );
            assert_eq!(held.observe(wrong), Err(Forbidden));
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_policy_and_only_strengthens() {
        let b = live().binding;
        let other = binding(4, 5);
        for (state, reason) in [
            (State::Revoked, Revoked),
            (State::Cloned, Cloned),
            (State::Wiped, Wiped),
            (State::Replay, Replay),
        ] {
            let mut g = Guard::new(POLICY, &[b, other]).unwrap();
            let lost = Live {
                state,
                policy: None,
                ..live()
            };
            assert_eq!(
                g.admit_reply(&proof(other), lost, settings(b), &message(b), -1),
                Err(reason)
            );
            assert_eq!(
                g.set(
                    Live {
                        state: State::Quarantined,
                        ..live()
                    },
                    i64::MAX
                ),
                Err(reason)
            );
            assert_eq!(g.set(live(), 1), Err(reason));
            assert_eq!(
                g.observe(Live {
                    locked: true,
                    ..lost
                }),
                Err(Locked)
            );
            assert_eq!(
                g.observe(Live {
                    immutable: true,
                    ..lost
                }),
                Err(Immutable)
            );
            assert_eq!(
                g.observe(Live {
                    legal_hold: true,
                    ..lost
                }),
                Err(LegalHold)
            );
            assert_eq!(g.set(live(), -1), Err(LegalHold));
            assert_eq!(
                g.set(
                    Live {
                        binding: other,
                        ..live()
                    },
                    0
                ),
                Ok(())
            );
        }
        let mut g = guard();
        let both = Live {
            legal_hold: true,
            state: State::Revoked,
            policy: None,
            ..live()
        };
        assert_eq!(
            g.validate_set(&proof(b), both, settings(other), -1),
            Err(Forbidden)
        );
        assert_eq!(g.observe(live()), Err(LegalHold));
        let mut g = guard();
        assert_eq!(g.set(both, i64::MAX), Err(LegalHold));
        assert_eq!(g.observe(live()), Err(LegalHold));
    }

    #[test]
    fn direct_owner_only_and_quarantine_is_temporary() {
        let b = live().binding;
        let mut g = guard();
        for invalid in [
            Proof {
                domain_id: None,
                ..proof(b)
            },
            Proof {
                domain_id: Some(2),
                ..proof(b)
            },
            Proof {
                owner: false,
                ..proof(b)
            },
            Proof {
                guest: true,
                ..proof(b)
            },
            Proof {
                agent: true,
                ..proof(b)
            },
            Proof {
                impersonated: true,
                ..proof(b)
            },
            Proof {
                mailbox_actor: (b.user_id, Generation(0)),
                ..proof(b)
            },
            Proof {
                user: (b.user_id, Generation(8)),
                ..proof(b)
            },
            proof(binding(2, 4)),
            proof(binding(4, 3)),
        ] {
            assert_eq!(
                g.validate_set(&invalid, live(), settings(b), 11),
                Err(Forbidden)
            );
        }
        let other = binding(3, 4);
        assert_eq!(
            g.validate_set(&proof(b), live(), settings(other), 11),
            Err(Forbidden)
        );
        assert_eq!(
            g.admit_reply(&proof(b), live(), settings(b), &message(other), 11),
            Err(Forbidden)
        );
        for state in [State::Quarantined, State::Unavailable] {
            assert_eq!(g.set(Live { state, ..live() }, 12), Err(Forbidden));
        }
        assert_eq!(g.set(live(), 0), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_install_a_ban_or_age_a_charge() {
        let b = live().binding;
        let mut g = guard();
        assert_eq!(g.reply(b, "one@example.test", 5), Ok(()));
        let banned = Policy {
            ban_external: true,
            ..POLICY
        };
        for policy in [
            None,
            Some(Policy {
                tenant_id: 9,
                ..banned
            }),
            Some(Policy {
                max_duration_secs: 0,
                ..banned
            }),
            Some(Policy {
                max_duration_secs: POLICY.max_duration_secs + 1,
                ..banned
            }),
            Some(Policy {
                max_body_bytes: 0,
                ..banned
            }),
            Some(Policy {
                max_body_bytes: POLICY.max_body_bytes + 1,
                ..banned
            }),
            Some(Policy {
                per_user_day: 0,
                ..banned
            }),
            Some(Policy {
                per_user_day: POLICY.per_tenant_day,
                ..banned
            }),
            Some(Policy {
                per_tenant_day: POLICY.per_tenant_day + 1,
                ..banned
            }),
            Some(Policy {
                per_tenant_day: usize::MAX,
                ..banned
            }),
        ] {
            assert_eq!(
                g.set(Live { policy, ..live() }, COOLDOWN_SECS + 5),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_DATE + 1, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                g.set(
                    Live {
                        policy: Some(banned),
                        ..live()
                    },
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(g.last_now, 5);
        assert!(g.held_floor == POLICY);
        assert_eq!(g.reply(b, "one@example.test", 5), Err(Cooldown));
        for bad in [
            Policy {
                max_duration_secs: MAX_DURATION_SECS + 1,
                ..POLICY
            },
            Policy {
                max_body_bytes: MAX_BODY_BYTES + 1,
                ..POLICY
            },
            Policy {
                per_tenant_day: MAX_SENDERS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(bad, &[b]), Err(InvalidPolicy)));
        }
    }

    #[test]
    fn external_ban_survives_a_refused_edit_and_stale_policy_across_accounts() {
        let b = live().binding;
        let other = binding(4, 5);
        let mut g = Guard::new(POLICY, &[b, other]).unwrap();
        let restricted = Policy {
            ban_external: true,
            per_user_day: 1,
            ..POLICY
        };
        let ban = Live {
            policy: Some(restricted),
            ..live()
        };
        let mut external = settings(b);
        external.external_audience = ExternalAudience::Contacts;
        assert_eq!(
            g.validate_set(&proof(b), ban, external, 0),
            Err(ExternalForbidden)
        );
        external.external_audience = ExternalAudience::All;
        assert_eq!(
            g.validate_set(&proof(b), live(), external, 1),
            Err(ExternalForbidden)
        );
        external.schedule = None;
        assert_eq!(g.validate_set(&proof(b), live(), external, 1), Ok(()));
        let other_live = Live {
            binding: other,
            ..live()
        };
        let mut request = settings(other);
        request.external_audience = ExternalAudience::All;
        let sender = Message {
            kind: SenderKind::ExternalContact,
            ..message(other)
        };
        assert_eq!(
            g.admit_reply(&proof(other), other_live, request, &sender, 1),
            Err(ExternalForbidden)
        );
        assert_eq!(g.reply(other, sender.sender, 1), Ok(()));
        assert_eq!(g.reply(other, "two@example.test", 1), Err(UserLimit));
    }

    #[test]
    fn schedule_is_bounded_half_open_and_never_wraps() {
        let b = live().binding;
        let scheduled = |from_date, to_date| VacationResponse {
            schedule: Some(Schedule { from_date, to_date }),
            ..settings(b)
        };
        let mut g = guard();
        for (from, to) in [
            (i64::MIN, i64::MAX),
            (-1, 20),
            (0, 1),
            (2, 2),
            (3, 2),
            (0, POLICY.max_duration_secs + 1),
            (MAX_DATE, MAX_DATE + 1),
        ] {
            assert_eq!(
                g.validate_set(&proof(b), live(), scheduled(from, to), 1),
                Err(InvalidSchedule)
            );
        }
        let future = scheduled(10, 11);
        for request in [
            VacationResponse {
                schedule: None,
                ..settings(b)
            },
            future,
        ] {
            assert_eq!(g.validate_set(&proof(b), live(), request, 2), Ok(()));
            assert_eq!(
                g.admit_reply(&proof(b), live(), request, &message(b), 2),
                Err(Inactive)
            );
        }
        assert_eq!(
            g.admit_reply(&proof(b), live(), future, &message(b), 10),
            Ok(())
        );
        assert_eq!(
            g.admit_reply(&proof(b), live(), future, &message(b), 11),
            Err(InvalidSchedule)
        );
    }

    #[test]
    fn body_budget_counts_all_variants_in_bytes_and_never_expands() {
        let b = live().binding;
        let mut g = guard();
        let small = Policy {
            max_body_bytes: 12,
            ..POLICY
        };
        let l = Live {
            policy: Some(small),
            ..live()
        };
        let mut response = settings(b);
        response.body = Body {
            text: Some("é"),
            html: Some("<p>x</p>"),
        };
        response.external_body.text = Some("é");
        assert_eq!(g.validate_set(&proof(b), l, response, 0), Ok(()));
        response.external_body.html = Some("x");
        assert_eq!(
            g.validate_set(&proof(b), live(), response, 0),
            Err(InvalidBody)
        );
        response.external_body = Body::default();
        response.body = Body::default();
        let subject = "x".repeat(MAX_SUBJECT_BYTES);
        response.subject = Some(&subject);
        assert_eq!(g.validate_set(&proof(b), live(), response, 0), Ok(()));
        let oversized = "x".repeat(MAX_SUBJECT_BYTES + 1);
        response.subject = Some(&oversized);
        assert_eq!(
            g.validate_set(&proof(b), live(), response, 0),
            Err(InvalidSubject)
        );
    }

    #[test]
    fn controls_fillers_and_selectors_cannot_hide_in_single_line_fields() {
        let b = live().binding;
        let mut g = guard();
        for c in "\0\r\n\u{c}\u{7f}\u{85}\u{a0}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{200b}\
            \u{2028}\u{202e}\u{2066}\u{3000}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e01ef}".chars() {
            let value = format!("x{c}y");
            let mut request = settings(b);
            request.subject = Some(&value);
            assert_eq!(g.validate_set(&proof(b),live(),request,0), Err(InvalidSubject));
            request.subject = None;
            request.external_body.html = Some(&value);
            assert_eq!(g.validate_set(&proof(b),live(),request,0), Err(InvalidBody));
            let mail = Message { headers: &[("Subject",&value)], ..message(b) };
            assert_eq!(g.admit_reply(&proof(b),live(),settings(b),&mail,0),Err(Suppressed));
        }
        assert_eq!(g.reply(b, "person@example.test", 0), Ok(()));
    }

    #[test]
    fn markup_and_uri_denials_are_content_free_even_for_unused_alternatives() {
        let b = live().binding;
        let mut g = guard();
        let mut r = settings(b);
        r.body.html = Some("<p>Tom &amp; Sam<br />away until 09:30</p>");
        assert_eq!(g.validate_set(&proof(b), live(), r, 0), Ok(()));
        for value in [
            "<sCrIpT>private</script>",
            "<p onload=x>",
            "<a href='x'>x</a>",
            "<img src=x>",
            "<svg/onload=x>",
            "<style>x</style>",
            "<!-- -->",
            "<p",
            "<p>javascript:private</p>",
            "data:text/html,private",
            "mailto:x@example.test",
            "https://example.test",
            "//example.test",
            "WWW.example.test",
            "cid:private",
            "java&#115;cript&#58;private",
            "x&colon;y",
            "&#x202e;",
        ] {
            r.external_body.html = Some(value);
            assert_eq!(
                format!("{:?}", g.validate_set(&proof(b), live(), r, 0)),
                "Err(InvalidBody)"
            );
        }
        r.external_body = Body::default();
        r.body.text = Some("<script>private</script>");
        assert_eq!(g.validate_set(&proof(b), live(), r, 0), Err(InvalidBody));
    }

    #[test]
    fn automated_or_ambiguous_mail_never_consumes_a_slot() {
        let b = live().binding;
        let mut g = guard();
        let mail = message(b);
        let long = "x".repeat(MAX_HEADER_BYTES);
        for headers in [
            &[("Auto-Submitted", "auto-replied")][..],
            &[("auto-submitted", "no"), ("Auto-Submitted", "no")],
            &[("Precedence", "\tBulk ")],
            &[("LiSt-Id", "example")],
            &[("From", "Owner <alias+tag@example.test>")],
            &[("Sender", "Mailer-Daemon@example.test")],
            &[("Sender", mail.sender), ("sender", mail.sender)],
            &[("X-Auto-Response-Suppress", "NDR,\tOOF")],
            &[("X-Auto-Response-Suppress", "AutoReply")],
            &[("X-Auto-Response-Suppress", "All")],
            &[("Delivered-To", mail.sender)],
            &[("X-Loop", "yes")],
            &[("Return-Path", "<>")],
            &[("Return-Path", "<other@example.test>")],
            &[("Subject", &long)],
            &[("Subject", ""); MAX_HEADERS + 1],
            &[("Received", "hop"); 31],
        ] {
            let request = Message { headers, ..mail };
            assert_eq!(
                g.admit_reply(&proof(b), live(), settings(b), &request, 1),
                Err(Suppressed)
            );
        }
        for sender in [
            "",
            "<>",
            "x@@example.test",
            "x@127.1",
            "x@0177.0.0.1",
            "x@127.0.0.1",
            "x@xn--.test",
            "ALIAS+tag@example.test",
            "POSTMASTER@example.test",
            "mailer-daemon+tag@example.test",
            "x@example.test\r\n",
        ] {
            assert_eq!(format!("{:?}", g.reply(b, sender, 1)), "Err(Suppressed)");
        }
        assert!(g.charges.is_empty());
        assert_eq!(g.reply(b, mail.sender, 1), Ok(()));
    }

    #[test]
    fn sender_classification_cannot_widen_external_audience() {
        let b = live().binding;
        let mut g = guard();
        let mut r = settings(b);
        let mut mail = Message {
            kind: SenderKind::ExternalContact,
            ..message(b)
        };
        assert_eq!(
            g.admit_reply(&proof(b), live(), r, &mail, 0),
            Err(ExternalForbidden)
        );
        r.external_audience = ExternalAudience::Contacts;
        mail.kind = SenderKind::ExternalOther;
        assert_eq!(
            g.admit_reply(&proof(b), live(), r, &mail, 0),
            Err(ExternalForbidden)
        );
        mail.kind = SenderKind::ExternalContact;
        assert_eq!(g.admit_reply(&proof(b), live(), r, &mail, 0), Ok(()));
    }

    #[test]
    fn cooldown_is_per_account_and_user_limit_spans_accounts_until_exact_expiry() {
        let b = live().binding;
        let same_user = binding(5, 3);
        let other = binding(6, 7);
        let mut g = Guard::new(POLICY, &[b, same_user, other]).unwrap();
        let sender = message(b).sender;
        assert_eq!(g.reply(b, sender, 0), Ok(()));
        assert_eq!(g.set(live(), 1), Ok(()));
        assert_eq!(g.reply(b, "first@EXAMPLE.TEST", 1), Err(Cooldown));
        assert_eq!(g.reply(same_user, sender, 1), Ok(()));
        assert_eq!(g.reply(b, "two@example.test", 1), Err(UserLimit));
        assert_eq!(g.reply(other, sender, 1), Ok(()));
        assert_eq!(g.reply(other, "two@example.test", 1), Err(TenantLimit));
        assert_eq!(g.reply(b, sender, COOLDOWN_SECS - 1), Err(Cooldown));
        assert_eq!(g.reply(b, sender, COOLDOWN_SECS), Ok(()));
        assert_eq!(g.reply(same_user, sender, COOLDOWN_SECS), Err(Cooldown));
        assert_eq!(
            g.reply(other, "two@example.test", COOLDOWN_SECS + 1),
            Ok(())
        );
        assert_eq!(g.charges.len(), 2);
    }
}
