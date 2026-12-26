//! Process-local admission for one RFC 3461 failure or delay report.
//! Share a guard across producers. Check after the planner selects a recipient
//! and before enqueueing. Only Ok permits sending, with MAIL FROM:<> and the
//! verified original reverse-path as the sole RCPT. The planner owns per-RCPT
//! terminal and duplicate suppression. Restarts and other processes require
//! external coordination.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::{Action, Origin};
use crate::dsn_policy_gate::{self, Context, DsnPolicyGate, Receipt};
use crate::dsn_rate_guard::{Attempt, RecipientEvidence};
use crate::inbound::dmarc_align::{Evaluation, Policy};
use crate::inbound::loop_breaker::{self, LoopBreaker};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

pub use crate::bounce_dsn_rate_guard::{MAX_EVENTS, MAX_WINDOW_SECS};
pub use crate::relay_hop_guard::MAX_HOPS;

const MAX_HEADERS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_MAILBOX_BYTES: usize = 254;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Inclusive count of incoming Received fields, before adding our hop.
    pub max_hops: usize,
    pub window_secs: i64,
    /// One case-folded reverse-path within a tenant, across both actions.
    pub per_sender: usize,
    /// Also bounds distinct live sender buckets in this tenant.
    pub per_tenant: usize,
    /// Global live reports. Each tenant must leave room for another tenant.
    pub capacity: usize,
}

/// All evidence must come from the same trusted delivery record. Never infer
/// authorization or DMARC alignment from message headers.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub attempt: Attempt<'a>,
    /// Missing, inconclusive and failed evaluations all suppress reports.
    pub dmarc: Option<Evaluation>,
    /// Local classification, independent of any list headers.
    pub bulk: bool,
    /// Complete unfolded fields, including duplicates. None if unavailable.
    pub headers: Option<&'a [(&'a str, &'a str)]>,
    pub action: Action,
    /// The accepted RCPT's NOTIFY parameter alone, or "" when omitted.
    pub notify: &'a str,
}

/// Remote diagnostics are deliberately absent from the input and output.
/// Render only this fixed text, even when the remote reply appears benign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Summary {
    Failure,
    Delay,
}

impl Summary {
    pub const fn text(self) -> &'static str {
        match self {
            Self::Failure => "Delivery failed.",
            Self::Delay => "Delivery delayed.",
        }
    }

    /// The transport adds the angle brackets.
    pub const fn mail_from(self) -> &'static str {
        ""
    }
}

/// Internal outcomes only. Never reflect quota or authentication state to peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidLimits,
    InvalidTenant,
    InvalidTime,
    ClockRegression,
    NullSender,
    UnverifiedSender,
    UnverifiedRecipients,
    TargetMismatch,
    DmarcNotPassed,
    InvalidMailbox,
    InvalidNotify,
    NotRequested,
    InvalidHeaders,
    Suppressed,
    TooManyHops,
    SenderLimit,
    TenantLimit,
    Capacity,
}

fn unsafe_header_char(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn automated_mail(name: &str, value: &str) -> bool {
    if name.eq_ignore_ascii_case("Precedence") {
        // A trailing comment or another token must not hide a list marker.
        return value
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| {
                ["bulk", "list", "junk", "auto_reply"]
                    .iter()
                    .any(|token| word.eq_ignore_ascii_case(token))
            });
    }
    ["List-", "X-List-"].iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    }) || [
        "Mailing-List",
        "X-Mailing-List",
        "X-BeenThere",
        "X-Autoreply",
        "X-Autorespond",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

fn check_headers(headers: &[(&str, &str)], sender: &str, max_hops: usize) -> Result<(), Rejection> {
    if headers.len() > MAX_HEADERS {
        return Err(Rejection::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto = false;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3)) // colon and CRLF
            .ok_or(Rejection::InvalidHeaders)?;
        if name.len() > 997 || value.chars().any(unsafe_header_char) {
            return Err(Rejection::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") && std::mem::replace(&mut seen_auto, true) {
            return Err(Rejection::Suppressed);
        }
        if automated_mail(name, value) {
            return Err(Rejection::Suppressed);
        }
    }
    // Count all Received fields, detect routing cycles and honor RFC 3834,
    // Precedence and X-Auto-Response-Suppress, including mixed-case tokens.
    let assessment =
        LoopBreaker { max_hops }
            .check(headers, sender)
            .map_err(|reason| match reason {
                loop_breaker::Rejection::TooManyHops => Rejection::TooManyHops,
                loop_breaker::Rejection::InvalidHeader => Rejection::InvalidHeaders,
                loop_breaker::Rejection::InvalidRecipient => Rejection::InvalidMailbox,
                _ => Rejection::Suppressed,
            })?;
    if assessment.suppress.non_delivery_report || assessment.suppress.delivery_report {
        return Err(Rejection::Suppressed);
    }
    Ok(())
}

impl Request<'_> {
    fn validate(self, max_hops: usize) -> Result<Summary, Rejection> {
        let attempt = self.attempt;
        let sender = attempt.original_sender;
        if matches!(sender, "" | "<>") {
            return Err(Rejection::NullSender);
        }
        if attempt.origin != Origin::AcceptedVerifiedSender {
            return Err(Rejection::UnverifiedSender);
        }
        if attempt.recipients != RecipientEvidence::Verified {
            return Err(Rejection::UnverifiedRecipients);
        }
        if !self
            .dmarc
            .is_some_and(|result| result.passed() && result.disposition == Policy::None)
        {
            return Err(Rejection::DmarcNotPassed);
        }
        if self.bulk {
            return Err(Rejection::Suppressed);
        }
        let summary = match self.action {
            Action::Failed => Summary::Failure,
            Action::Delayed => Summary::Delay,
            _ => return Err(Rejection::NotRequested),
        };
        if self.notify.len() > "NOTIFY=SUCCESS,FAILURE,DELAY".len()
            || self.notify.contains(' ')
            || (!self.notify.is_empty()
                && !self
                    .notify
                    .split_once('=')
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case("NOTIFY")))
        {
            return Err(Rejection::InvalidNotify);
        }
        // The shared gate validates bare ASCII mailboxes and DNS hosts via
        // reqwest's url::Host parser. Never request a body or pass ORCPT.
        let context = Context {
            origin: attempt.origin,
            original_sender: sender,
            message_bytes: 0,
            bulk: self.bulk,
            action: self.action,
        };
        match DsnPolicyGate::default().evaluate(context, "", self.notify) {
            Ok(Receipt::Headers(_)) => {}
            Ok(_) => return Err(Rejection::NotRequested),
            Err(dsn_policy_gate::Error::InvalidSender) => return Err(Rejection::InvalidMailbox),
            Err(_) => return Err(Rejection::InvalidNotify),
        }
        // Case-fold the local part only for quotas. A redirect differing
        // even in local-part case is not authorized by the original sender.
        let (local, domain) = sender.split_once('@').ok_or(Rejection::InvalidMailbox)?;
        if attempt.rcpt_to.len() > MAX_MAILBOX_BYTES
            || !attempt
                .rcpt_to
                .split_once('@')
                .is_some_and(|(user, host)| user == local && host.eq_ignore_ascii_case(domain))
        {
            return Err(Rejection::TargetMismatch);
        }
        check_headers(
            self.headers.ok_or(Rejection::InvalidHeaders)?,
            sender,
            max_hops,
        )?;
        Ok(summary)
    }
}

// Retain no envelope text. The fixed-width tenant prefix separates tenants.
type SenderKey = [u8; 32];

fn sender_key(attempt: Attempt<'_>) -> SenderKey {
    let mut sender = [0; MAX_MAILBOX_BYTES];
    for (dest, byte) in sender.iter_mut().zip(attempt.original_sender.bytes()) {
        *dest = byte.to_ascii_lowercase();
    }
    Sha256::new()
        .chain_update(attempt.tenant_id.to_be_bytes())
        .chain_update(sender)
        .finalize()
        .into()
}

struct Event {
    expires_at: i64,
    tenant: i64,
    sender: SenderKey,
}

/// Every live counter has at least one event in the shared expiry queue.
pub struct DsnRelayCapGuard {
    limits: Limits,
    last_seen: i64,
    events: VecDeque<Event>,
    tenants: HashMap<i64, usize>,
    senders: HashMap<SenderKey, usize>,
}

impl DsnRelayCapGuard {
    pub fn new(limits: Limits) -> Result<Self, Rejection> {
        if !(1..=MAX_HOPS).contains(&limits.max_hops)
            || !(1..=MAX_WINDOW_SECS).contains(&limits.window_secs)
            || !(2..=MAX_EVENTS).contains(&limits.capacity)
            || !(1..limits.capacity).contains(&limits.per_tenant)
            || !(1..=limits.per_tenant).contains(&limits.per_sender)
        {
            return Err(Rejection::InvalidLimits);
        }
        Ok(Self {
            limits,
            last_seen: 0,
            events: VecDeque::new(),
            tenants: HashMap::new(),
            senders: HashMap::new(),
        })
    }

    fn expire(&mut self, now: i64) -> Result<(), Rejection> {
        while let Some(event) = self.events.front() {
            if event.expires_at > now {
                break;
            }
            let tenant = self
                .tenants
                .get_mut(&event.tenant)
                .ok_or(Rejection::Capacity)?;
            let sender = self
                .senders
                .get_mut(&event.sender)
                .ok_or(Rejection::Capacity)?;
            let remaining = tenant.checked_sub(1).ok_or(Rejection::Capacity)?;
            *sender = sender.checked_sub(1).ok_or(Rejection::Capacity)?;
            *tenant = remaining;
            if remaining == 0 {
                self.tenants.remove(&event.tenant);
            }
            if *sender == 0 {
                self.senders.remove(&event.sender);
            }
            self.events.pop_front();
        }
        Ok(())
    }

    /// Sample monotonic seconds under the guard's lock. Charge both caps in
    /// (now - window_secs, now] or neither. Eligible quota refusals also
    /// fence rollback. Invalid requests cannot advance the clock or expire keys.
    pub fn try_acquire(&mut self, request: Request<'_>, now: i64) -> Result<Summary, Rejection> {
        let tenant = request.attempt.tenant_id;
        if tenant <= 0 {
            return Err(Rejection::InvalidTenant);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires_at = now
            .checked_add(self.limits.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if now < self.last_seen {
            return Err(Rejection::ClockRegression);
        }
        let summary = request.validate(self.limits.max_hops)?;
        let sender = sender_key(request.attempt);
        self.last_seen = now;
        self.expire(now)?;

        let sent = self.senders.get(&sender).copied().unwrap_or(0);
        let total = self.tenants.get(&tenant).copied().unwrap_or(0);
        if sent >= self.limits.per_sender {
            return Err(Rejection::SenderLimit);
        }
        if total >= self.limits.per_tenant {
            return Err(Rejection::TenantLimit);
        }
        if self.events.len() >= self.limits.capacity {
            return Err(Rejection::Capacity);
        }
        let sent = sent.checked_add(1).ok_or(Rejection::Capacity)?;
        let total = total.checked_add(1).ok_or(Rejection::Capacity)?;
        self.events
            .try_reserve(1)
            .and_then(|()| self.senders.try_reserve(usize::from(sent == 1)))
            .and_then(|()| self.tenants.try_reserve(usize::from(total == 1)))
            .map_err(|_| Rejection::Capacity)?;
        self.senders.insert(sender, sent);
        self.tenants.insert(tenant, total);
        self.events.push_back(Event {
            expires_at,
            tenant,
            sender,
        });
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const LIMITS: Limits = Limits {
        max_hops: 2,
        window_secs: 10,
        per_sender: 2,
        per_tenant: 3,
        capacity: 4,
    };
    const PASS: Evaluation = Evaluation {
        spf_aligned: true,
        dkim_aligned: false,
        sampled: true,
        disposition: Policy::None,
    };
    const SENDER: &str = "Sender+tag@example.test";

    fn request(tenant_id: i64, sender: &str) -> Request<'_> {
        Request {
            attempt: Attempt {
                tenant_id,
                original_sender: sender,
                origin: Origin::AcceptedVerifiedSender,
                recipients: RecipientEvidence::Verified,
                rcpt_to: sender,
            },
            dmarc: Some(PASS),
            bulk: false,
            headers: Some(&[]),
            action: Action::Failed,
            notify: "",
        }
    }

    #[test]
    fn invalid_limits_are_never_adjusted() {
        for limits in [
            Limits {
                max_hops: 0,
                ..LIMITS
            },
            Limits {
                max_hops: MAX_HOPS + 1,
                ..LIMITS
            },
            Limits {
                window_secs: 0,
                ..LIMITS
            },
            Limits {
                window_secs: -1,
                ..LIMITS
            },
            Limits {
                window_secs: MAX_WINDOW_SECS + 1,
                ..LIMITS
            },
            Limits {
                per_sender: 0,
                ..LIMITS
            },
            Limits {
                per_sender: 4,
                ..LIMITS
            },
            Limits {
                per_tenant: 0,
                ..LIMITS
            },
            Limits {
                per_tenant: 4,
                ..LIMITS
            },
            Limits {
                capacity: 1,
                ..LIMITS
            },
            Limits {
                capacity: MAX_EVENTS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(DsnRelayCapGuard::new(limits).err(), Some(InvalidLimits));
        }
        assert!(DsnRelayCapGuard::new(Limits {
            window_secs: MAX_WINDOW_SECS,
            max_hops: MAX_HOPS,
            per_sender: MAX_EVENTS - 1,
            per_tenant: MAX_EVENTS - 1,
            capacity: MAX_EVENTS,
        })
        .is_ok());
    }

    #[test]
    fn require_verified_envelope_and_independent_dmarc_pass() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        for null in ["", "<>"] {
            assert_eq!(guard.try_acquire(request(1, null), 30), Err(NullSender));
        }
        for origin in [Origin::Rejected, Origin::Unverified] {
            let mut r = request(1, SENDER);
            r.attempt.origin = origin;
            assert_eq!(guard.try_acquire(r, 30), Err(UnverifiedSender));
        }
        for recipients in [RecipientEvidence::Unverified, RecipientEvidence::Forged] {
            let mut r = request(1, SENDER);
            r.attempt.recipients = recipients;
            assert_eq!(guard.try_acquire(r, 30), Err(UnverifiedRecipients));
        }
        for dmarc in [
            None,
            Some(Evaluation {
                disposition: Policy::Reject,
                ..PASS
            }),
            Some(Evaluation {
                spf_aligned: false,
                sampled: false,
                ..PASS
            }),
        ] {
            let r = Request {
                dmarc,
                headers: Some(&[("Authentication-Results", "mx.example.test; dmarc=pass")]),
                ..request(1, SENDER)
            };
            assert_eq!(guard.try_acquire(r, 30), Err(DmarcNotPassed));
        }
        let mut r = request(1, SENDER);
        r.dmarc = Some(Evaluation {
            spf_aligned: false,
            dkim_aligned: true,
            ..PASS
        });
        assert_eq!(guard.try_acquire(r, 0), Ok(Summary::Failure));
    }

    #[test]
    fn reject_invalid_mailboxes_and_redirects() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        for bad in [
            " x@example.test",
            "<x@example.test>",
            "x..y@example.test",
            "x@localhost",
            "x@xn--a.example",
            "x@192.0.2.1",
            "x@0x7f.1",
            "x@a.test/other",
            "x\u{3164}@example.test",
            "x@example.test\r\n",
            &"x".repeat(255),
        ] {
            assert_eq!(guard.try_acquire(request(1, bad), 0), Err(InvalidMailbox));
        }
        let mut r = request(1, SENDER);
        for target in [
            "sender+tag@example.test",
            "Sender@example.test",
            "Sender+tag@other.test",
        ] {
            r.attempt.rcpt_to = target;
            assert_eq!(guard.try_acquire(r, 0), Err(TargetMismatch));
        }
        r.attempt.rcpt_to = "Sender+tag@EXAMPLE.TEST";
        assert_eq!(guard.try_acquire(r, 0), Ok(Summary::Failure));
    }

    #[test]
    fn only_requested_reports_have_fixed_summaries_and_null_return_paths() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        let mut r = request(1, SENDER);
        r.headers = Some(&[
            (
                "Diagnostic-Code",
                "smtp; 550 private@example.test unreachable",
            ),
            ("Subject", "private subject"),
        ]);
        for notify in ["NOTIFY=NEVER", "NOTIFY=SUCCESS", "NOTIFY=DELAY"] {
            r.notify = notify;
            assert_eq!(guard.try_acquire(r, 0), Err(NotRequested));
        }
        for notify in [
            "NOTIFY=",
            "NOTIFY=never,failure",
            "NOTIFY=delay,DELAY",
            "NOTIFY=FAILURE\r\n",
            "ORCPT=rfc822;x@example.test",
            &"x".repeat(4097),
        ] {
            assert_eq!(
                guard.try_acquire(Request { notify, ..r }, 0),
                Err(InvalidNotify)
            );
        }
        r.notify = "NOTIFY=SUCCESS";
        r.action = Action::Delivered;
        assert_eq!(guard.try_acquire(r, 0), Err(NotRequested));
        r.notify = "";
        r.action = Action::Delayed;
        assert_eq!(guard.try_acquire(r, 0), Err(NotRequested));
        r.notify = "nOtIfY=Delay,FAILURE";
        let delay = guard.try_acquire(r, 0).unwrap();
        assert_eq!(delay.text(), "Delivery delayed.");
        assert_eq!(delay.mail_from(), "");
        let failure = guard.try_acquire(request(1, SENDER), 0).unwrap();
        assert_eq!(failure.text(), "Delivery failed.");
        assert_eq!(failure.mail_from(), "");
        assert_eq!(guard.try_acquire(r, 0), Err(SenderLimit));
    }

    #[test]
    fn suppression_and_hop_limit_apply_before_charging() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        let r = request(1, SENDER);
        assert_eq!(
            guard.try_acquire(Request { bulk: true, ..r }, 0),
            Err(Suppressed)
        );
        for field in [
            ("Auto-Submitted", "auto-replied; owner-email=x@example.test"),
            ("AUTO-SUBMITTED", "auto-generated"),
            ("Auto-Submitted", "unknown"),
            ("Precedence", "\tBuLk"),
            ("Precedence", "list"),
            ("Precedence", "List (distribution)"),
            ("lISt-Id", ""),
            ("X-List-Id", "x"),
            ("List-Unsubscribe", "x"),
            ("Mailing-List", "x"),
            ("X-Mailing-List", "x"),
            ("X-Auto-Response-Suppress", "OOF,\tNDR"),
            ("X-Loop", SENDER),
            ("Delivered-To", SENDER),
        ] {
            assert_eq!(
                guard.try_acquire(
                    Request {
                        headers: Some(&[field]),
                        ..r
                    },
                    0
                ),
                Err(Suppressed)
            );
        }
        let auto = ("auto-submitted", "\tNo ; param=value");
        let hop = ("ReCeIvEd", "by\tmx.example.test");
        for (fields, error) in [([auto, hop, auto], Suppressed), ([hop; 3], TooManyHops)] {
            assert_eq!(
                guard.try_acquire(
                    Request {
                        headers: Some(&fields),
                        ..r
                    },
                    0
                ),
                Err(error)
            );
        }
        assert!(guard.events.is_empty());
        assert_eq!(
            guard.try_acquire(
                Request {
                    headers: Some(&[auto, hop, hop]),
                    ..r
                },
                0
            ),
            Ok(Summary::Failure)
        );
    }

    #[test]
    fn require_complete_bounded_single_line_headers() {
        let r = request(1, SENDER);
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        let long = "x".repeat(MAX_HEADER_BYTES);
        for headers in [
            None,
            Some(&[("bad name", "")][..]),
            Some(&[("X", long.as_str())][..]),
            Some(&[("X", ""); MAX_HEADERS + 1][..]),
        ] {
            assert_eq!(
                guard.try_acquire(Request { headers, ..r }, 0),
                Err(InvalidHeaders)
            );
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let value = format!("plain{c}text");
            let fields = [("Subject", value.as_str())];
            let headers = Some(&fields[..]);
            assert_eq!(
                guard.try_acquire(Request { headers, ..r }, 0),
                Err(InvalidHeaders)
            );
        }
        assert!(guard.events.is_empty());
    }

    #[test]
    fn exact_sliding_caps_share_case_variants_and_reclaim_idle_keys() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        let a = request(1, SENDER);
        let b = request(1, "other@example.test");
        let c = request(1, "third@example.test");
        let other = request(2, SENDER);
        assert!(guard.try_acquire(a, 0).is_ok());
        assert!(guard.try_acquire(a, 4).is_ok());
        assert_eq!(
            guard.try_acquire(request(1, "sender+TAG@EXAMPLE.TEST"), 5),
            Err(SenderLimit)
        );
        assert!(guard.try_acquire(b, 6).is_ok());
        assert_eq!(guard.try_acquire(c, 6), Err(TenantLimit));
        assert!(guard.try_acquire(other, 6).is_ok());
        assert_eq!(guard.try_acquire(request(3, SENDER), 9), Err(Capacity));
        assert_eq!((guard.tenants.len(), guard.senders.len()), (2, 3));
        assert_eq!(guard.try_acquire(a, 8), Err(ClockRegression));
        assert!(guard.try_acquire(a, 10).is_ok());
        assert_eq!(guard.try_acquire(a, 13), Err(SenderLimit));
        assert!(guard.try_acquire(c, 14).is_ok());
        assert!(guard.try_acquire(other, 24).is_ok());
        assert_eq!(
            (guard.tenants.len(), guard.senders.len(), guard.events.len()),
            (1, 1, 1)
        );
    }

    #[test]
    fn invalid_scope_clock_and_evidence_cannot_age_or_poison_the_window() {
        let mut guard = DsnRelayCapGuard::new(LIMITS).unwrap();
        let r = request(1, SENDER);
        assert!(guard.try_acquire(r, 1).is_ok());
        for tenant in [0, -1] {
            assert_eq!(
                guard.try_acquire(request(tenant, SENDER), 20),
                Err(InvalidTenant)
            );
        }
        for time in [-1, i64::MIN, i64::MAX, i64::MAX - 9] {
            assert_eq!(guard.try_acquire(r, time), Err(InvalidTime));
        }
        assert_eq!(
            guard.try_acquire(Request { dmarc: None, ..r }, 20),
            Err(DmarcNotPassed)
        );
        assert!(guard.try_acquire(r, 1).is_ok());
        assert_eq!(guard.try_acquire(r, 10), Err(SenderLimit));
        assert_eq!(
            guard.try_acquire(request(2, SENDER), 9),
            Err(ClockRegression)
        );
        assert!(guard.try_acquire(r, i64::MAX - LIMITS.window_secs).is_ok());
    }
}
