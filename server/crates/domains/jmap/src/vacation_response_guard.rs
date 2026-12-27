//! Preflight for the resolved VacationResponse/set singleton and individual
//! replies. Recheck current ownership, policy and settings under the writer's
//! lock. Share one guard across transports. Its charges are process-local and
//! lost on restart. Delivery still owns loop suppression and durable throttling.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_smtp::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use setjoin_smtp::inbound::loop_breaker::LoopBreaker;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};

/// Match delivery's rolling day, independent of changes to the schedule.
pub const COOLDOWN_SECS: i64 = 86_400;
pub const MAX_DURATION_SECS: i64 = 365 * COOLDOWN_SECS;
pub const MAX_SUBJECT_BYTES: usize = 256;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_SENDERS: usize = 16_384;
/// Last whole second representable by a four-digit UTCDate.
const MAX_DATE: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: MailboxId,
}

/// Current server policy. Count sender/mailbox pairs across the whole tenant.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub allow_external: bool,
    pub max_duration_secs: i64,
    pub senders_per_tenant: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ExternalAudience {
    None,
    Contacts,
    All,
}

/// Absolute Unix seconds. Resolve an immediate start once at set time.
#[derive(Clone, Copy)]
pub struct Schedule {
    pub from_date: i64,
    pub to_date: i64,
}

#[derive(Clone, Copy, Default)]
pub struct Body<'a> {
    pub text: Option<&'a str>,
    pub html: Option<&'a str>,
}

/// Complete result after applying the patch, including unchanged bodies.
/// None means explicitly disabled. An enabled response requires both bounds.
#[derive(Clone, Copy)]
pub struct VacationResponse<'a> {
    pub scope: Scope,
    pub schedule: Option<Schedule>,
    pub external_audience: ExternalAudience,
    pub subject: Option<&'a str>,
    pub body: Body<'a>,
    pub external_body: Body<'a>,
}

#[derive(Clone, Copy)]
pub enum SenderKind {
    Internal,
    ExternalContact,
    ExternalOther,
}

/// Trusted bare envelope address and classification for this owner. Use
/// None for missing or ambiguous evidence. Never infer locality from headers.
#[derive(Clone, Copy)]
pub struct Sender<'a> {
    pub scope: Scope,
    pub address: &'a str,
    pub kind: SenderKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidSchedule,
    Inactive,
    ExternalForbidden,
    InvalidSubject,
    InvalidBody,
    InvalidSender,
    Cooldown,
    TenantLimit,
    Capacity,
}

#[derive(Clone, Copy)]
struct Admission {
    tenant_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Admission {
    fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(self, scope: Scope, policy: Policy) -> Result<(), Denial> {
        if scope.tenant_id <= 0
            || self.tenant_id != Some(scope.tenant_id)
            || policy.tenant_id != scope.tenant_id
            || self.account_id != scope.account_id
            || self.user.1 == Generation(0)
            || self.user != self.mailbox_actor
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

/// Validate the singleton without consuming a reply allowance.
pub fn validate_set(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    policy: Policy,
    response: VacationResponse<'_>,
    now: i64,
) -> Result<(), Denial> {
    response.validate(Admission::new(user, mailbox), policy, now)
}

impl VacationResponse<'_> {
    fn validate(self, actor: Admission, policy: Policy, now: i64) -> Result<(), Denial> {
        actor.require_direct_user(self.scope, policy)?;
        if !(0..=MAX_DATE).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=MAX_DURATION_SECS).contains(&policy.max_duration_secs)
            || !(1..MAX_SENDERS).contains(&policy.senders_per_tenant)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let Some(window) = self.schedule {
            let duration = window
                .to_date
                .checked_sub(window.from_date)
                .ok_or(Denial::InvalidSchedule)?;
            if window.from_date < 0
                || window.to_date > MAX_DATE
                || window.to_date <= now
                || !(1..=policy.max_duration_secs).contains(&duration)
            {
                return Err(Denial::InvalidSchedule);
            }
        }
        if !policy.allow_external && self.external_audience != ExternalAudience::None {
            return Err(Denial::ExternalForbidden);
        }
        if self
            .subject
            .is_some_and(|s| !valid_text(s, MAX_SUBJECT_BYTES))
        {
            return Err(Denial::InvalidSubject);
        }
        for body in [self.body, self.external_body] {
            // Delivery can use text as the HTML fallback. Reject raw markup
            // there too. Validate even currently unselected alternatives.
            if body.text.is_some_and(|s| !valid_body(s) || s.contains('<'))
                || body.html.is_some_and(|s| !valid_body(s) || !safe_html(s))
            {
                return Err(Denial::InvalidBody);
            }
        }
        Ok(())
    }
}

fn valid_text(text: &str, limit: usize) -> bool {
    text.len() <= limit && !text.trim().is_empty() && !text.chars().any(forbidden)
}

fn forbidden(c: char) -> bool {
    c.is_control()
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

// Character references can reintroduce controls and invisible characters.
// Allow the basic escapes and literal ampersands that cannot start a reference.
fn valid_body(text: &str) -> bool {
    valid_text(text, MAX_BODY_BYTES)
        && text.split('&').skip(1).all(|tail| {
            // Numeric references and the legacy soft hyphen can omit ';'.
            if tail.starts_with('#') || tail.starts_with("shy") {
                return false;
            }
            let Some((name, _)) = tail.split_once(';') else {
                return true;
            };
            !name.bytes().all(|b| b.is_ascii_alphanumeric())
                || matches!(name, "amp" | "lt" | "gt" | "quot" | "apos")
        })
}

// Admit only literal formatting tags without attributes. Every '<' must
// start one. No rewriting, URL parsing, entity decoding or partial recovery.
fn safe_html(html: &str) -> bool {
    html.split('<').skip(1).all(|part| {
        let Some((tag, _)) = part.split_once('>') else {
            return false;
        };
        matches!(tag, "br" | "br/" | "br /")
            || matches!(
                tag.strip_prefix('/').unwrap_or(tag),
                "p" | "b" | "i" | "strong" | "em" | "ul" | "ol" | "li"
            )
    })
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key {
    scope: Scope,
    sender: [u8; 32],
}

impl Sender<'_> {
    fn key(self) -> Result<Key, Denial> {
        let address = self.address;
        // SMTP checks ASCII dot-atoms and DNS labels. Exclude its optional
        // header whitespace and wrappers, numeric hosts and invalid A-labels.
        if address.len() > MAX_MAILBOX_BYTES
            || address.starts_with('<')
            || address.trim_ascii() != address
            || LoopBreaker::default().check(&[], address).is_err()
        {
            return Err(Denial::InvalidSender);
        }
        let (_, domain) = address.split_once('@').ok_or(Denial::InvalidSender)?;
        if !domain.contains('.')
            || !matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
        {
            return Err(Denial::InvalidSender);
        }
        let mut canonical = String::new();
        canonical
            .try_reserve(address.len())
            .map_err(|_| Denial::Capacity)?;
        canonical.push_str(address);
        canonical.make_ascii_lowercase();
        let sender: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        if sender == [0; 32] {
            return Err(Denial::InvalidSender);
        }
        Ok(Key {
            scope: self.scope,
            sender,
        })
    }
}

#[derive(Default)]
pub struct VacationResponseGuard {
    last_seen: i64,
    active: HashSet<Key>,
    expirations: VecDeque<(i64, Key)>,
    tenants: HashMap<i64, usize>,
}

impl VacationResponseGuard {
    /// Sample Unix seconds under the guard's lock. Charge once on success,
    /// even if subsequent delivery fails. Reconfiguration never resets a key.
    pub fn admit_reply(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        policy: Policy,
        response: VacationResponse<'_>,
        sender: Option<Sender<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit_for(Admission::new(user, mailbox), policy, response, sender, now)
    }

    fn admit_for(
        &mut self,
        actor: Admission,
        policy: Policy,
        response: VacationResponse<'_>,
        sender: Option<Sender<'_>>,
        now: i64,
    ) -> Result<(), Denial> {
        response.validate(actor, policy, now)?;
        let sender = sender
            .filter(|s| s.scope == response.scope)
            .ok_or(Denial::Forbidden)?;
        if now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        let expires = now.checked_add(COOLDOWN_SECS).ok_or(Denial::InvalidTime)?;
        if response
            .schedule
            .is_none_or(|window| now < window.from_date)
        {
            return Err(Denial::Inactive);
        }
        match (sender.kind, response.external_audience) {
            (SenderKind::Internal, _)
            | (SenderKind::ExternalContact, ExternalAudience::Contacts)
            | (_, ExternalAudience::All) => {}
            _ => return Err(Denial::ExternalForbidden),
        }
        let key = sender.key()?;
        self.last_seen = now;
        self.expire(now)?;
        if self.active.contains(&key) {
            return Err(Denial::Cooldown);
        }
        let tenant = key.scope.tenant_id;
        let count = self.tenants.get(&tenant).copied().unwrap_or(0);
        let next = count
            .checked_add(1)
            .filter(|&n| n <= policy.senders_per_tenant)
            .ok_or(Denial::TenantLimit)?;
        if self.active.len() >= MAX_SENDERS {
            return Err(Denial::Capacity);
        }
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.expirations
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        if count == 0 {
            self.tenants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.active.insert(key);
        self.expirations.push_back((expires, key));
        self.tenants.insert(tenant, next);
        Ok(())
    }

    // Fixed cooldown and a monotonic clock keep expiry order FIFO.
    fn expire(&mut self, now: i64) -> Result<(), Denial> {
        while let Some(&(expires, key)) = self.expirations.front() {
            if expires > now {
                break;
            }
            let tenant = key.scope.tenant_id;
            let count = self.tenants.get_mut(&tenant).ok_or(Denial::Capacity)?;
            let remaining = count.checked_sub(1).ok_or(Denial::Capacity)?;
            if !self.active.remove(&key) {
                return Err(Denial::Capacity);
            }
            *count = remaining;
            if remaining == 0 {
                self.tenants.remove(&tenant);
            }
            self.expirations.pop_front();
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
        allow_external: false,
        max_duration_secs: 3 * COOLDOWN_SECS,
        senders_per_tenant: 2,
    };

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
        }
    }

    fn actor() -> Admission {
        let user = (ActorId::new(3).unwrap(), Generation(4));
        Admission {
            tenant_id: Some(1),
            user,
            mailbox_actor: user,
            account_id: scope().account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn response() -> VacationResponse<'static> {
        VacationResponse {
            scope: scope(),
            schedule: Some(Schedule {
                from_date: 0,
                to_date: POLICY.max_duration_secs,
            }),
            external_audience: ExternalAudience::None,
            subject: Some("Away"),
            body: Body {
                text: Some("Back on Tuesday"),
                html: Some("<p>Back on <strong>Tuesday</strong><br />谢谢</p>"),
            },
            external_body: Body::default(),
        }
    }

    fn sender() -> Sender<'static> {
        Sender {
            scope: scope(),
            address: "First.Last@Example.test",
            kind: SenderKind::Internal,
        }
    }

    impl VacationResponseGuard {
        fn reply(&mut self, now: i64) -> Result<(), Denial> {
            self.admit_for(actor(), POLICY, response(), Some(sender()), now)
        }
    }

    #[test]
    fn only_same_generation_direct_owner_in_sealed_tenant_can_charge() {
        let mut guard = VacationResponseGuard::default();
        assert_eq!(guard.reply(1), Ok(()));
        let a = actor();
        let zero = (a.user.0, Generation(0));
        for invalid in [
            Admission {
                tenant_id: None,
                ..a
            },
            Admission {
                tenant_id: Some(2),
                ..a
            },
            Admission {
                user: zero,
                mailbox_actor: zero,
                ..a
            },
            Admission {
                mailbox_actor: (a.user.0, Generation(5)),
                ..a
            },
            Admission {
                mailbox_actor: (ActorId::new(5).unwrap(), a.user.1),
                ..a
            },
            Admission {
                account_id: MailboxId::new(9).unwrap(),
                ..a
            },
            Admission { owner: false, ..a },
            Admission { guest: true, ..a },
            Admission {
                impersonated: true,
                ..a
            },
            Admission { agent: true, ..a },
        ] {
            for now in [-1, COOLDOWN_SECS + 1, i64::MAX] {
                assert_eq!(
                    guard.admit_for(invalid, POLICY, response(), Some(sender()), now),
                    Err(Forbidden)
                );
            }
        }
        let other = Scope {
            tenant_id: 2,
            ..scope()
        };
        let policy = Policy {
            tenant_id: 2,
            ..POLICY
        };
        let request = VacationResponse {
            scope: other,
            ..response()
        };
        assert_eq!(request.validate(a, policy, 1), Err(Forbidden));
        assert_eq!(response().validate(a, policy, 1), Err(Forbidden));
        for evidence in [
            None,
            Some(Sender {
                scope: other,
                ..sender()
            }),
        ] {
            assert_eq!(
                guard.admit_for(a, POLICY, response(), evidence, COOLDOWN_SECS + 1),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.last_seen, 1);
        assert_eq!(guard.reply(2), Err(Cooldown));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_age_a_charge() {
        let mut guard = VacationResponseGuard::default();
        assert_eq!(guard.reply(1), Ok(()));
        for policy in [
            Policy {
                max_duration_secs: 0,
                ..POLICY
            },
            Policy {
                max_duration_secs: MAX_DURATION_SECS + 1,
                ..POLICY
            },
            Policy {
                senders_per_tenant: 0,
                ..POLICY
            },
            Policy {
                senders_per_tenant: MAX_SENDERS,
                ..POLICY
            },
            Policy {
                senders_per_tenant: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit_for(
                    actor(),
                    policy,
                    response(),
                    Some(sender()),
                    COOLDOWN_SECS + 1
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 1, i64::MAX] {
            assert_eq!(guard.reply(now), Err(InvalidTime));
        }
        assert_eq!(guard.last_seen, 1);
        assert_eq!(guard.reply(1), Err(Cooldown));
    }

    #[test]
    fn bounded_half_open_schedule_and_explicit_disable() {
        let scheduled = |from_date, to_date| VacationResponse {
            schedule: Some(Schedule { from_date, to_date }),
            ..response()
        };
        for (from, to) in [
            (i64::MIN, i64::MAX),
            (1, i64::MIN),
            (-1, 10),
            (0, 1),
            (5, 5),
            (5, 4),
            (0, POLICY.max_duration_secs + 1),
            (MAX_DATE, MAX_DATE + 1),
        ] {
            assert_eq!(
                scheduled(from, to).validate(actor(), POLICY, 1),
                Err(InvalidSchedule)
            );
        }
        let disabled = VacationResponse {
            schedule: None,
            ..response()
        };
        let future = scheduled(10, 11);
        let mut guard = VacationResponseGuard::default();
        for settings in [disabled, future] {
            assert_eq!(settings.validate(actor(), POLICY, 1), Ok(()));
            assert_eq!(
                guard.admit_for(actor(), POLICY, settings, Some(sender()), 1),
                Err(Inactive)
            );
        }
        assert_eq!(
            guard.admit_for(actor(), POLICY, future, Some(sender()), 10),
            Ok(())
        );
        assert_eq!(
            guard.admit_for(actor(), POLICY, future, Some(sender()), 11),
            Err(InvalidSchedule)
        );
        assert_eq!(guard.reply(11), Err(Cooldown));
    }

    #[test]
    fn external_policy_applies_to_settings_and_live_sender_classification() {
        let enabled = Policy {
            allow_external: true,
            ..POLICY
        };
        for external_audience in [
            ExternalAudience::None,
            ExternalAudience::Contacts,
            ExternalAudience::All,
        ] {
            let settings = VacationResponse {
                external_audience,
                ..response()
            };
            if external_audience != ExternalAudience::None {
                assert_eq!(
                    settings.validate(actor(), POLICY, 0),
                    Err(ExternalForbidden)
                );
            }
            for kind in [
                SenderKind::Internal,
                SenderKind::ExternalContact,
                SenderKind::ExternalOther,
            ] {
                let evidence = Some(Sender { kind, ..sender() });
                let mut guard = VacationResponseGuard::default();
                let allowed = match kind {
                    SenderKind::Internal => true,
                    SenderKind::ExternalContact => external_audience != ExternalAudience::None,
                    SenderKind::ExternalOther => external_audience == ExternalAudience::All,
                };
                if !matches!(kind, SenderKind::Internal) {
                    assert_eq!(
                        guard.admit_for(actor(), POLICY, settings, evidence, 1),
                        Err(ExternalForbidden)
                    );
                }
                let result = guard.admit_for(actor(), enabled, settings, evidence, 0);
                assert_eq!(
                    result,
                    if allowed {
                        Ok(())
                    } else {
                        Err(ExternalForbidden)
                    }
                );
                assert_eq!(guard.active.len(), usize::from(allowed));
            }
        }
    }

    fn reject_body(value: &str) {
        for body in [
            Body {
                text: Some(value),
                html: None,
            },
            Body {
                text: None,
                html: Some(value),
            },
        ] {
            for settings in [
                VacationResponse { body, ..response() },
                VacationResponse {
                    external_body: body,
                    ..response()
                },
            ] {
                assert_eq!(settings.validate(actor(), POLICY, 0), Err(InvalidBody));
            }
        }
    }

    #[test]
    fn controls_invisibles_and_byte_limits_apply_to_all_alternatives() {
        for c in "\0\t\r\n\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{200b}\u{2028}\
                  \u{202e}\u{2066}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e0fff}"
            .chars()
        {
            let value = format!("out{c}today");
            reject_body(&value);
            let settings = VacationResponse {
                subject: Some(&value),
                ..response()
            };
            assert_eq!(settings.validate(actor(), POLICY, 0), Err(InvalidSubject));
        }
        let subject = "a".repeat(MAX_SUBJECT_BYTES);
        let text = "é".repeat(MAX_BODY_BYTES / 2);
        let mut settings = response();
        settings.subject = Some(&subject);
        settings.body.text = Some(&text);
        assert_eq!(settings.validate(actor(), POLICY, 0), Ok(()));
        let too_long = subject + "x";
        let oversized = VacationResponse {
            subject: Some(&too_long),
            ..response()
        };
        assert_eq!(oversized.validate(actor(), POLICY, 0), Err(InvalidSubject));
        reject_body(&(text + "x"));
        reject_body("   ");
    }

    #[test]
    fn active_and_ambiguous_markup_is_never_repaired_or_echoed() {
        for value in [
            "<ScRiPt>alert(1)</ScRiPt>",
            "<script/src=x>",
            "<p onclick='x'>private</p>",
            "<svg/onload=x>",
            "<img src=x onerror=x>",
            "<a href='java&#115;cript:x'>x</a>",
            "<style>@import 'x'</style>",
            "<iframe srcdoc='x'>",
            "<!--<script>-->",
            "<p><scr<script>ipt>",
            "private<p",
            "out&#x202e;today",
            "out&#65039today",
            "out&ZeroWidthSpace;today",
            "out&NewLine;today",
        ] {
            reject_body(value);
        }
        let mut settings = response();
        settings.body.html = Some("<p>Tom &amp; Sam &lt;team&gt;</p>");
        assert_eq!(settings.validate(actor(), POLICY, 0), Ok(()));
        settings.body.html = Some("<script>private</script>");
        assert_eq!(
            format!("{:?}", settings.validate(actor(), POLICY, 0)),
            "Err(InvalidBody)"
        );
    }

    #[test]
    fn invalid_envelopes_do_not_leak_or_move_the_clock() {
        let mut guard = VacationResponseGuard::default();
        for address in [
            "",
            "<>",
            " x@example.test",
            "<x@example.test>",
            "x..y@example.test",
            "x@xn--.test",
            "x@bad_label.test",
            "x@127.0.0.1",
            "x@%65xample.test",
            "x@@example.test",
            "x@example.test\r\n",
            "x\u{115f}@example.test",
            "x\u{e0100}@example.test",
            &"x".repeat(MAX_MAILBOX_BYTES + 1),
        ] {
            let invalid = Sender {
                address,
                ..sender()
            };
            let result = guard.admit_for(actor(), POLICY, response(), Some(invalid), 10);
            assert_eq!(format!("{result:?}"), "Err(InvalidSender)");
        }
        assert_eq!(guard.reply(0), Ok(()));
    }

    #[test]
    fn cooldown_folds_local_and_domain_case_and_denials_do_not_extend_it() {
        let mut guard = VacationResponseGuard::default();
        assert_eq!(guard.reply(0), Ok(()));
        let folded = Sender {
            address: "first.last@EXAMPLE.TEST",
            ..sender()
        };
        let later = COOLDOWN_SECS - 1;
        assert_eq!(
            guard.admit_for(actor(), POLICY, response(), Some(folded), later),
            Err(Cooldown)
        );
        assert_eq!(guard.reply(later - 1), Err(InvalidTime));
        let distinct = Sender {
            address: "other@example.test",
            ..sender()
        };
        assert_eq!(
            guard.admit_for(actor(), POLICY, response(), Some(distinct), later),
            Ok(())
        );
        assert_eq!(guard.reply(COOLDOWN_SECS), Ok(()));
        assert_eq!(guard.active.len(), 2);
        assert_eq!(guard.expirations.len(), 2);
    }

    fn charge(
        guard: &mut VacationResponseGuard,
        tenant_id: i64,
        account: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let account_id = MailboxId::new(account).unwrap();
        let scope = Scope {
            tenant_id,
            account_id,
        };
        guard.admit_for(
            Admission {
                tenant_id: Some(tenant_id),
                account_id,
                ..actor()
            },
            Policy {
                tenant_id,
                ..POLICY
            },
            VacationResponse {
                scope,
                ..response()
            },
            Some(Sender { scope, ..sender() }),
            now,
        )
    }

    #[test]
    fn tenant_cap_spans_mailboxes_and_never_evicts_live_senders() {
        let mut guard = VacationResponseGuard::default();
        assert_eq!(charge(&mut guard, 1, 1, 0), Ok(()));
        assert_eq!(charge(&mut guard, 1, 2, 1), Ok(()));
        assert_eq!(charge(&mut guard, 1, 3, 1), Err(TenantLimit));
        assert_eq!(charge(&mut guard, 2, 1, 1), Ok(()));
        assert_eq!(charge(&mut guard, 1, 3, COOLDOWN_SECS), Ok(()));
        assert_eq!(guard.reply(COOLDOWN_SECS), Err(Cooldown));
        assert_eq!(guard.reply(2 * COOLDOWN_SECS), Ok(()));
        assert_eq!(guard.tenants.len(), 1);
        assert_eq!(guard.active.len(), 1);
    }

    #[test]
    fn global_capacity_fails_closed_until_expiry() {
        let mut guard = VacationResponseGuard::default();
        for tenant in 1..=i64::try_from(MAX_SENDERS).unwrap() {
            assert_eq!(charge(&mut guard, tenant, 1, 0), Ok(()));
        }
        assert_eq!(guard.reply(1), Err(Capacity));
        assert_eq!(charge(&mut guard, 1, 1, 1), Err(Cooldown));
        assert_eq!(guard.reply(COOLDOWN_SECS), Ok(()));
        assert_eq!(guard.tenants.len(), 1);
        assert_eq!(guard.expirations.len(), 1);
    }
}
