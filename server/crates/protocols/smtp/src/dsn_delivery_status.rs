//! Offline RFC 3461 notification selection for one envelope. Keep the planner
//! across retries and submit each delivery pass as one batch. The caller owns
//! durable replay protection, header rendering and SMTP transport.
#![forbid(unsafe_code)]

pub use crate::dsn_generator::Action;
use crate::inbound::loop_breaker::{LoopBreaker, Suppression};

pub const MAX_FULL_BODY_BYTES: usize = 64 * 1024;
const MAX_RECIPIENTS: usize = 1000;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidParameter,
    InvalidMailbox,
    InvalidHeaders,
    InvalidRecipientCount,
    InvalidUpdate,
    InvalidStatus,
}

/// Parse only the DSN parameters of one command. Bound the entire tail
/// before scanning even an unknown key. An empty tail means no options.
fn parameters(tail: &str) -> Result<impl Iterator<Item = (&str, &str)>, Error> {
    if tail.len() > 4096 || tail.trim_matches(' ') != tail {
        return Err(Error::InvalidParameter);
    }
    let mut fields = [None; 2];
    for (index, field) in tail.split_terminator(' ').enumerate() {
        let slot = fields.get_mut(index).ok_or(Error::InvalidParameter)?;
        *slot = Some(field.split_once('=').ok_or(Error::InvalidParameter)?);
    }
    Ok(fields.into_iter().flatten())
}

// Preserve case and xtext verbatim, including escaped '+' and '='. Inspect
// escapes so neither raw nor escaped control octets reach a report field.
// The allowed high nibbles exclude C0 and C1. Exclude DEL separately.
fn valid_xtext(value: &str) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => match (bytes.next(), bytes.next()) {
                (Some(high @ (b'2'..=b'7' | b'A'..=b'F')), Some(low))
                    if (low.is_ascii_digit() || matches!(low, b'A'..=b'F'))
                        && (high, low) != (b'7', b'F') => {}
                _ => return false,
            },
            b'=' => return false,
            b'!'..=b'~' => {}
            _ => return false,
        }
    }
    !value.is_empty()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Return {
    Headers,
    Full,
}

#[derive(Debug, Clone, Copy)]
pub struct MailOptions<'a> {
    ret: Return,
    envid: Option<&'a str>,
}

impl<'a> MailOptions<'a> {
    /// Omitted RET defaults to HDRS to minimize reflected data.
    pub fn parse(tail: &'a str) -> Result<Self, Error> {
        let mut ret = None;
        let mut envid = None;
        for (key, value) in parameters(tail)? {
            if key.eq_ignore_ascii_case("RET") && ret.is_none() {
                ret = Some(if value.eq_ignore_ascii_case("FULL") {
                    Return::Full
                } else if value.eq_ignore_ascii_case("HDRS") {
                    Return::Headers
                } else {
                    return Err(Error::InvalidParameter);
                });
            } else if key.eq_ignore_ascii_case("ENVID")
                && envid.is_none()
                && value.len() <= 100
                && valid_xtext(value)
            {
                envid = Some(value);
            } else {
                return Err(Error::InvalidParameter);
            }
        }
        Ok(Self {
            ret: ret.unwrap_or(Return::Headers),
            envid,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Notify {
    success: bool,
    failure: bool,
    delay: bool,
}

impl Notify {
    fn parse(value: &str) -> Result<Self, Error> {
        let mut notify = Self::default();
        if value.eq_ignore_ascii_case("NEVER") {
            return Ok(notify);
        }
        for token in value.split(',') {
            let flag = if token.eq_ignore_ascii_case("SUCCESS") {
                &mut notify.success
            } else if token.eq_ignore_ascii_case("FAILURE") {
                &mut notify.failure
            } else if token.eq_ignore_ascii_case("DELAY") {
                &mut notify.delay
            } else {
                return Err(Error::InvalidParameter);
            };
            if *flag {
                return Err(Error::InvalidParameter);
            }
            *flag = true;
        }
        Ok(notify)
    }

    fn allows(self, action: Action, suppress: Suppression) -> bool {
        match action {
            Action::Delayed => self.delay && !suppress.non_delivery_report,
            Action::Failed => self.failure && !suppress.non_delivery_report,
            Action::Delivered | Action::Expanded | Action::Relayed => {
                self.success && !suppress.delivery_report
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RcptOptions<'a> {
    notify: Notify,
    orcpt: Option<&'a str>,
}

impl<'a> RcptOptions<'a> {
    /// Omitted NOTIFY requests failure only. ORCPT is opaque metadata,
    /// never an address for routing the notification.
    pub fn parse(tail: &'a str) -> Result<Self, Error> {
        let mut notify = None;
        let mut orcpt = None;
        for (key, value) in parameters(tail)? {
            if key.eq_ignore_ascii_case("NOTIFY") && notify.is_none() {
                notify = Some(Notify::parse(value)?);
            } else if key.eq_ignore_ascii_case("ORCPT") && orcpt.is_none() && value.len() <= 500 {
                let (kind, address) = value.split_once(';').ok_or(Error::InvalidParameter)?;
                if kind.is_empty()
                    || !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || !valid_xtext(address)
                {
                    return Err(Error::InvalidParameter);
                }
                orcpt = Some(value);
            } else {
                return Err(Error::InvalidParameter);
            }
        }
        Ok(Self {
            notify: notify.unwrap_or(Notify {
                failure: true,
                ..Notify::default()
            }),
            orcpt,
        })
    }
}

/// Trusted local evidence. SMTP acceptance alone cannot vouch for MAIL FROM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Rejected,
    Unverified,
    /// The message was accepted and the submitting principal was authorized
    /// to use this exact reverse-path. A domain match alone is insufficient.
    AcceptedVerifiedSender,
}

#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub address: &'a str,
    pub options: RcptOptions<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update<'a> {
    /// Zero-based accepted RCPT position. Duplicate addresses may have
    /// different notification requests and original recipients.
    pub index: usize,
    pub action: Action,
    pub status: &'a str,
}

impl Update<'_> {
    // Match dsn_generator's enhanced codes, including expired 4.x.x failures.
    fn valid_status(self) -> bool {
        if self.status.len() > 9 {
            return false;
        }
        let mut parts = self.status.split('.');
        let class = parts.next();
        let valid_class = match self.action {
            Action::Failed => matches!(class, Some("4" | "5")),
            Action::Delayed => class == Some("4"),
            Action::Delivered | Action::Relayed | Action::Expanded => class == Some("2"),
        };
        let number = |s: &str| {
            (1..=3).contains(&s.len())
                && (s.len() == 1 || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        };
        valid_class
            && parts.next().is_some_and(number)
            && parts.next().is_some_and(number)
            && parts.next().is_none()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecipientStatus<'a> {
    pub final_recipient: &'a str,
    /// Original-Recipient, including its address type, in SMTP wire form.
    pub orcpt: Option<&'a str>,
    pub update: Update<'a>,
}

pub struct DsnPlan<'a> {
    rcpt_to: &'a str,
    /// Original-Envelope-Id in SMTP wire form.
    pub envid: Option<&'a str>,
    pub recipients: Vec<RecipientStatus<'a>>,
    /// None means HDRS. The renderer supplies the original filtered headers
    /// separately. Never attach a partial body as a complete original.
    pub body: Option<Vec<u8>>,
}

impl<'a> DsnPlan<'a> {
    pub fn ret(&self) -> Return {
        if self.body.is_some() {
            Return::Full
        } else {
            Return::Headers
        }
    }

    pub const fn reverse_path(&self) -> &'static str {
        "<>"
    }

    pub const fn mail_from(&self) -> &'static str {
        ""
    }

    pub const fn rcpt_to(&self) -> &'a str {
        self.rcpt_to
    }
}

#[derive(Clone, Default)]
struct State {
    delayed: bool,
    expanded: bool,
    closed: bool,
}

impl State {
    // RFC 3464 section 2.3.3: expansion can still be followed by a
    // delay or failure. It already accounts for the success notification.
    fn advance(&mut self, action: Action) -> bool {
        if self.closed {
            return false;
        }
        match action {
            Action::Delayed => !std::mem::replace(&mut self.delayed, true),
            Action::Expanded => !std::mem::replace(&mut self.expanded, true),
            Action::Delivered | Action::Relayed | Action::Failed => {
                self.closed = true;
                action == Action::Failed || !self.expanded
            }
        }
    }
}

pub struct DsnPlanner<'a> {
    sender: &'a str,
    envid: Option<&'a str>,
    recipients: &'a [Recipient<'a>],
    states: Vec<State>,
    suppress: Suppression,
    body: Option<Vec<u8>>,
}

fn bare_mailbox(address: &str) -> bool {
    address.len() <= 254 && !address.starts_with('<') && address.trim_ascii() == address
}

impl<'a> DsnPlanner<'a> {
    /// Supply all unfolded original headers, including duplicates, and the
    /// original body separately. Never substitute empty headers when the
    /// original fields are unavailable. None suppresses the entire envelope.
    pub fn new(
        origin: Origin,
        sender: &'a str,
        mail: MailOptions<'a>,
        recipients: &'a [Recipient<'a>],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Option<Self>, Error> {
        if origin != Origin::AcceptedVerifiedSender || matches!(sender, "" | "<>") {
            return Ok(None);
        }
        if !(1..=MAX_RECIPIENTS).contains(&recipients.len()) {
            return Err(Error::InvalidRecipientCount);
        }
        let checker = LoopBreaker::default();
        if !bare_mailbox(sender)
            || recipients
                .iter()
                .any(|r| !bare_mailbox(r.address) || checker.check(&[], r.address).is_err())
        {
            return Err(Error::InvalidMailbox);
        }
        let mut remaining = MAX_HEADER_BYTES;
        let mut seen_auto = false;
        let mut duplicate_auto = false;
        for &(name, value) in headers {
            remaining = remaining
                .checked_sub(name.len())
                .and_then(|n| n.checked_sub(value.len()))
                .and_then(|n| n.checked_sub(3))
                .ok_or(Error::InvalidHeaders)?;
            if name.eq_ignore_ascii_case("Auto-Submitted") {
                duplicate_auto |= seen_auto;
                seen_auto = true;
            }
        }
        // The report's sole destination is the original reverse-path.
        let suppress = checker
            .check(headers, sender)
            .map_err(|error| match error {
                crate::inbound::loop_breaker::Rejection::InvalidRecipient => Error::InvalidMailbox,
                _ => Error::InvalidHeaders,
            })?
            .suppress;
        if duplicate_auto {
            return Ok(None);
        }
        let requested = |action| {
            recipients
                .iter()
                .any(|r| r.options.notify.allows(action, suppress))
        };
        let failure = requested(Action::Failed);
        if !failure && !requested(Action::Delivered) && !requested(Action::Delayed) {
            return Ok(None);
        }
        let retain = failure && mail.ret == Return::Full && body.len() <= MAX_FULL_BODY_BYTES;
        Ok(Some(Self {
            sender,
            envid: mail.envid,
            recipients,
            states: vec![State::default(); recipients.len()],
            suppress,
            body: retain.then(|| body.to_vec()),
        }))
    }

    /// Validate the whole pass before advancing any recipient. Emit at most
    /// one delay, expansion and terminal outcome per RCPT, in envelope order.
    /// Even a filtered terminal outcome closes the recipient.
    pub fn plan<'b>(&mut self, updates: &[Update<'b>]) -> Result<Option<DsnPlan<'b>>, Error>
    where
        'a: 'b,
    {
        if updates.len() > self.recipients.len() {
            return Err(Error::InvalidUpdate);
        }
        let mut staged = vec![None; self.recipients.len()];
        for &update in updates {
            let slot = staged.get_mut(update.index).ok_or(Error::InvalidUpdate)?;
            if slot.replace(update).is_some() {
                return Err(Error::InvalidUpdate);
            }
            if !update.valid_status() {
                return Err(Error::InvalidStatus);
            }
        }
        let mut recipients = Vec::new();
        let mut failed = false;
        for ((recipient, state), update) in self.recipients.iter().zip(&mut self.states).zip(staged)
        {
            let Some(update) = update else { continue };
            if state.advance(update.action)
                && recipient
                    .options
                    .notify
                    .allows(update.action, self.suppress)
            {
                failed |= update.action == Action::Failed;
                recipients.push(RecipientStatus {
                    final_recipient: recipient.address,
                    orcpt: recipient.options.orcpt,
                    update,
                });
            }
        }
        // Move the only copy into the first failure report. Release it on
        // completion even when every failure notification was filtered.
        let body = if failed { self.body.take() } else { None };
        if self.states.iter().all(|state| state.closed) {
            self.body = None;
        }
        Ok((!recipients.is_empty()).then_some(DsnPlan {
            rcpt_to: self.sender,
            envid: self.envid,
            recipients,
            body,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const SENDER: &str = "sender+tag@example.test";
    const VERIFIED: Origin = Origin::AcceptedVerifiedSender;
    const ALL: &str = "NOTIFY=success,Delay,FAILURE";
    const FAILED: Update<'static> = Update {
        index: 0,
        action: Action::Failed,
        status: "5.1.1",
    };
    const DELAYED: Update<'static> = Update {
        index: 0,
        action: Action::Delayed,
        status: "4.4.1",
    };
    const DELIVERED: Update<'static> = Update {
        index: 0,
        action: Action::Delivered,
        status: "2.0.0",
    };

    fn rcpt(tail: &str) -> Recipient<'_> {
        Recipient {
            address: "user@example.test",
            options: RcptOptions::parse(tail).unwrap(),
        }
    }

    fn planner<'a>(
        recipients: &'a [Recipient<'a>],
        params: &'a str,
        body: &[u8],
    ) -> DsnPlanner<'a> {
        DsnPlanner::new(
            VERIFIED,
            SENDER,
            MailOptions::parse(params).unwrap(),
            recipients,
            &[],
            body,
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn parameters_are_command_specific_unique_and_bounded() {
        for tail in [
            "RET",
            "RET=",
            "RET=ALL",
            "RET=FULL ret=HDRS",
            "RET=FULL RET=FULL",
            "ENVID=a ENVID=b",
            "NOTIFY=FAILURE",
            "ORCPT=x;y",
            "ENVID=",
            "RET=FULL\tENVID=x",
            "RET=FULL ENVID=x BOGUS",
            " RET=FULL",
            "RET=FULL ",
        ] {
            assert!(MailOptions::parse(tail).is_err(), "{tail:?}");
        }
        for tail in [
            "NOTIFY=",
            "NOTIFY=SUCCESS,",
            "NOTIFY=,FAILURE",
            "NOTIFY=delay,,success",
            "NOTIFY=never,failure",
            "NOTIFY=delay,never",
            "NOTIFY=success,SUCCESS",
            "NOTIFY=other",
            "notify=NEVER NOTIFY=NEVER",
            "RET=HDRS",
            "ENVID=id",
            "ORCPT=x",
            "ORCPT=;x",
            "ORCPT=a@b;x",
            "ORCPT=x;",
            "ORCPT=x;y orcpt=x;z",
        ] {
            assert!(RcptOptions::parse(tail).is_err(), "{tail:?}");
        }
        for bad in [
            "a=b",
            "+",
            "+A",
            "+gg",
            "+2b",
            "+00",
            "+09",
            "+0D+0A",
            "+1F",
            "+7F",
            "a b",
            "é",
            "\0",
            "\r\nBcc:x",
            "\u{7f}",
        ] {
            assert!(MailOptions::parse(&format!("ENVID={bad}")).is_err());
            assert!(RcptOptions::parse(&format!("ORCPT=rfc822;{bad}")).is_err());
        }
        let id = format!("ENVID={}", "A".repeat(100));
        let original = format!("ORCPT=rfc822;{}", "A".repeat(493));
        assert!(MailOptions::parse(&id).is_ok());
        assert!(RcptOptions::parse(&original).is_ok());
        assert!(MailOptions::parse(&format!("{id}x")).is_err());
        assert!(RcptOptions::parse(&format!("{original}x")).is_err());
        assert!(RcptOptions::parse(&"x".repeat(4097)).is_err());
    }

    #[test]
    fn null_untrusted_automatic_and_suppressed_mail_cannot_bounce() {
        let recipients = [rcpt(ALL)];
        let mail = MailOptions::parse("RET=FULL").unwrap();
        let attempt = |origin, sender, headers: &[(&str, &str)]| {
            DsnPlanner::new(origin, sender, mail, &recipients, headers, b"private")
        };
        for sender in ["", "<>"] {
            assert!(attempt(VERIFIED, sender, &[]).unwrap().is_none());
        }
        for origin in [Origin::Rejected, Origin::Unverified] {
            assert!(attempt(origin, SENDER, &[]).unwrap().is_none());
        }
        for value in ["", "auto-generated", "AUTO-replied; x=y", "unknown"] {
            assert!(attempt(VERIFIED, SENDER, &[("aUtO-submitted", value)])
                .unwrap()
                .is_none());
        }
        assert!(attempt(
            VERIFIED,
            SENDER,
            &[("Auto-Submitted", "no"), ("auto-submitted", "auto-replied")]
        )
        .unwrap()
        .is_none());
        assert!(
            attempt(VERIFIED, SENDER, &[("X-Auto-Response-Suppress", "DSN")])
                .unwrap()
                .is_none()
        );
        let mut allowed = attempt(
            VERIFIED,
            SENDER,
            &[
                ("Auto-Submitted", " No ; x=y"),
                ("Reply-To", "other@example.test"),
            ],
        )
        .unwrap()
        .unwrap();
        let plan = allowed.plan(&[FAILED]).unwrap().unwrap();
        assert_eq!(plan.rcpt_to(), SENDER);
        assert_eq!(plan.reverse_path(), "<>");
        assert_eq!(plan.mail_from(), "");
        assert!(attempt(VERIFIED, plan.mail_from(), &[]).unwrap().is_none());
    }

    #[test]
    fn duplicate_auto_submitted_suppresses_only_after_envelope_validation() {
        let mail = MailOptions::parse("").unwrap();
        let recipients = [rcpt(ALL)];
        let attempt = |sender, last| {
            DsnPlanner::new(
                VERIFIED,
                sender,
                mail,
                &recipients,
                &[("Auto-Submitted", "no"), ("auto-submitted", "no"), last],
                &[],
            )
        };
        let valid = ("Subject", "hello");
        assert!(matches!(attempt(SENDER, valid), Ok(None)));
        assert!(matches!(
            attempt("bad..local@example.test", valid),
            Err(Error::InvalidMailbox)
        ));
        let oversized = "x".repeat(MAX_HEADER_BYTES);
        for last in [
            ("Bad Name", "value"),
            ("Subject", "bad\r\nFrom: x"),
            ("Subject", oversized.as_str()),
            ("X-Loop", SENDER),
        ] {
            assert!(matches!(attempt(SENDER, last), Err(Error::InvalidHeaders)));
        }
    }

    #[test]
    fn rejects_unsafe_paths_headers_and_fanout() {
        let mail = MailOptions::parse("").unwrap();
        let recipients = [rcpt("")];
        for address in [
            "a@b,other@c",
            "<a@b>",
            " a@b",
            "a..b@test",
            "a@test\r\nBcc:x",
        ] {
            assert!(DsnPlanner::new(VERIFIED, address, mail, &recipients, &[], &[]).is_err());
            let bad = [Recipient {
                address,
                ..rcpt("")
            }];
            assert!(DsnPlanner::new(VERIFIED, SENDER, mail, &bad, &[], &[]).is_err());
        }
        for value in ["no\r\nFrom: x", &"x".repeat(MAX_HEADER_BYTES)] {
            assert!(DsnPlanner::new(
                VERIFIED,
                SENDER,
                mail,
                &recipients,
                &[("Auto-Submitted", value)],
                &[]
            )
            .is_err());
        }
        for count in [0, MAX_RECIPIENTS + 1] {
            let many = vec![rcpt(""); count];
            assert!(DsnPlanner::new(VERIFIED, SENDER, mail, &many, &[], &[]).is_err());
        }
    }

    #[test]
    fn filters_in_envelope_order_preserving_xtext_and_duplicate_addresses() {
        let recipients = [
            rcpt("NOTIFY=never"),
            rcpt("orcpt=RFC822;Ab+2BC@test notify=success"),
            rcpt("NOTIFY=Delay ORCPT=rfc822;B+3Dx@test"),
            rcpt(""),
            rcpt("NOTIFY=FAILURE"),
        ];
        let mut state = planner(&recipients, "envid=Ab+20+3D+2B ReT=hDrS", b"secret");
        let updates = [
            Update {
                index: 4,
                ..DELIVERED
            },
            Update { index: 3, ..FAILED },
            Update {
                index: 2,
                ..DELAYED
            },
            Update {
                index: 1,
                ..DELIVERED
            },
            FAILED,
        ];
        let plan = state.plan(&updates).unwrap().unwrap();
        assert_eq!(plan.envid, Some("Ab+20+3D+2B"));
        assert_eq!(plan.ret(), Return::Headers);
        assert_eq!(plan.recipients.len(), 3);
        assert_eq!(plan.recipients[0].update, updates[3]);
        assert_eq!(plan.recipients[0].orcpt, Some("RFC822;Ab+2BC@test"));
        assert_eq!(plan.recipients[1].update, updates[2]);
        assert_eq!(plan.recipients[1].orcpt, Some("rfc822;B+3Dx@test"));
        assert_eq!(plan.recipients[2].update, updates[1]);
        assert_eq!(plan.recipients[2].orcpt, None);
        assert!(state.plan(&updates).unwrap().is_none());
        // A filtered success also closes that RCPT.
        assert!(state
            .plan(&[Update { index: 4, ..FAILED }])
            .unwrap()
            .is_none());
    }

    #[test]
    fn notify_defaults_and_each_event_are_independent() {
        for (params, expected) in [
            ("", [false, true, false]),
            ("NOTIFY=NEVER", [false; 3]),
            ("NOTIFY=FAILURE", [false, true, false]),
            ("NOTIFY=DELAY", [false, false, true]),
            ("NOTIFY=SUCCESS", [true, false, false]),
            (ALL, [true; 3]),
        ] {
            for (event, selected) in [DELIVERED, FAILED, DELAYED].into_iter().zip(expected) {
                let recipients = [rcpt(params)];
                let state = DsnPlanner::new(
                    VERIFIED,
                    SENDER,
                    MailOptions::parse("").unwrap(),
                    &recipients,
                    &[],
                    b"hidden",
                )
                .unwrap();
                let plan = state.and_then(|mut state| state.plan(&[event]).unwrap());
                assert_eq!(plan.is_some(), selected);
                assert!(plan.is_none_or(|p| p.body.is_none()));
            }
        }
    }

    #[test]
    fn expansion_and_delay_can_precede_one_final_failure() {
        let recipients = [rcpt(ALL)];
        let mut state = planner(&recipients, "RET=FULL", b"body");
        for event in [
            Update {
                action: Action::Expanded,
                ..DELIVERED
            },
            DELAYED,
            Update {
                status: "4.4.7",
                ..FAILED
            },
        ] {
            let plan = state.plan(&[event]).unwrap().unwrap();
            assert_eq!(plan.body.is_some(), event.action == Action::Failed);
            assert!(state.plan(&[event]).unwrap().is_none());
        }
        assert!(state.plan(&[DELIVERED]).unwrap().is_none());
        let mut state = planner(&recipients, "RET=FULL", b"hidden");
        let relayed = Update {
            action: Action::Relayed,
            ..DELIVERED
        };
        assert!(state.plan(&[relayed]).unwrap().unwrap().body.is_none());
        assert!(state.plan(&[FAILED]).unwrap().is_none());
    }

    #[test]
    fn full_body_is_bounded_and_moved_once_across_all_passes() {
        let recipients = [rcpt(""); 3];
        let body = vec![0xff; MAX_FULL_BODY_BYTES];
        let mut state = planner(&recipients, "RET=full", &body);
        let first = state
            .plan(&[FAILED, Update { index: 1, ..FAILED }])
            .unwrap()
            .unwrap();
        assert_eq!(first.recipients.len(), 2);
        assert_eq!(first.body.as_deref(), Some(body.as_slice()));
        let last = state
            .plan(&[Update { index: 2, ..FAILED }])
            .unwrap()
            .unwrap();
        assert_eq!(last.ret(), Return::Headers);
        let large = vec![0; MAX_FULL_BODY_BYTES + 1];
        let mut state = planner(&recipients, "RET=FULL", &large);
        assert!(state.body.is_none());
        assert!(state.plan(&[FAILED]).unwrap().unwrap().body.is_none());
    }

    #[test]
    fn maximum_fanout_returns_one_report_and_replays_are_silent() {
        let recipients = vec![rcpt(ALL); MAX_RECIPIENTS];
        let mut state = planner(&recipients, "RET=FULL", b"one copy");
        let updates: Vec<_> = (0..MAX_RECIPIENTS)
            .rev()
            .map(|index| Update { index, ..FAILED })
            .collect();
        let report = state.plan(&updates).unwrap().unwrap();
        assert_eq!(report.recipients.len(), MAX_RECIPIENTS);
        assert!(report
            .recipients
            .iter()
            .enumerate()
            .all(|(index, r)| r.update.index == index));
        assert_eq!(report.body.unwrap(), b"one copy");
        assert!(state.plan(&updates).unwrap().is_none());
    }

    #[test]
    fn invalid_pass_never_consumes_an_earlier_update() {
        let recipients = [rcpt(ALL); 2];
        let mut state = planner(&recipients, "RET=FULL", b"original");
        for bad in [
            FAILED,
            Update {
                index: usize::MAX,
                ..FAILED
            },
        ] {
            assert_eq!(state.plan(&[FAILED, bad]).err(), Some(Error::InvalidUpdate));
        }
        for status in ["5.1.1", "4.0", "4.1.1.1", "4.01.1", "4.1.1000", "4.1.1\r\n"] {
            let bad = Update {
                index: 1,
                status,
                ..DELAYED
            };
            assert_eq!(state.plan(&[FAILED, bad]).err(), Some(Error::InvalidStatus));
        }
        assert_eq!(
            state.plan(&[FAILED]).unwrap().unwrap().body.unwrap(),
            b"original"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3461_3464),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_parameter_values_never_export_raw_controls(value in ".{0,128}") {
            let id = format!("ENVID={value}");
            let address = format!("ORCPT=rfc822;{value}");
            let mail = MailOptions::parse(&id);
            let rcpt = RcptOptions::parse(&address);
            if value.chars().any(char::is_control) || !value.is_ascii() {
                prop_assert!(mail.is_err() && rcpt.is_err());
            }
            if let Ok(mail) = mail {
                prop_assert!(mail.envid.is_some_and(|v| v.len() <= 100 && v.bytes().all(|b| b.is_ascii_graphic())));
            }
            if let Ok(rcpt) = rcpt {
                prop_assert!(rcpt.orcpt.is_some_and(|v| v.len() <= 500 && v.bytes().all(|b| b.is_ascii_graphic())));
            }
        }
    }
}
