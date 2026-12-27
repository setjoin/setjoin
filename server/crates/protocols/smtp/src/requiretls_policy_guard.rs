//! RFC 8689 checks after TLS negotiation. Keep one guard per connection,
//! including across RSET and pool reuse. A terminal failure retires that
//! connection. Retry only on a fresh connection with the same admitted mail.
//!
//! The listener owns envelope syntax, routing and send authorization. Supply
//! the complete unfolded headers before adding our Received field at admission,
//! and the final fields before outbound MAIL. Never retry by removing a directive.
//! Use nondecreasing UTC Unix seconds for certificate validity on each connection.
#![forbid(unsafe_code)]

use crate::outbound::connector_policy::TransportEvidence;
use crate::requiretls_policy::{self, Inbound, MessagePolicy, MxLookup, RelayHop};
use crate::tls_cipher_floor::{self, Direction, MinimumVersion, TlsSession};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

pub use crate::rcpt_limit_window_guard::MAX_RECIPIENTS;
pub use crate::relay_hop_guard::MAX_HOPS;

const MAX_HEADERS: usize = 256;
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Upgrade ordinary mail to REQUIRETLS for every subsequent hop.
    pub require_tls: bool,
    /// Inclusive of our own Received field.
    pub max_hops: usize,
    pub max_recipients: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Downgraded,
    Aborted,
}

/// Trusted evidence for this connection only, refreshed on every check.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: State,
    /// None includes plaintext, an incomplete handshake and fallback attempts.
    pub tls: Option<TlsSession>,
    /// The TLS stack verified the serving certificate and identity.
    pub certificate_verified: bool,
    /// Exact capability offered in the current EHLO after TLS.
    pub post_tls_requiretls: bool,
}

pub enum Source<'a> {
    Submission(&'a UserPrincipal),
    /// Only for a separately authorized receiving connector.
    TrustedRelay,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    /// Every REQUIRETLS token from MAIL, including duplicates and any "=value".
    pub requiretls_parameters: &'a [&'a str],
    /// Preserve duplicate fields and original values without RFC 2047 decoding.
    pub headers: &'a [(&'a str, &'a str)],
    /// Actual number of accepted RCPT commands, including duplicates.
    pub recipient_count: usize,
}

/// Keep with the original envelope and body across retries and MX changes.
#[must_use]
pub struct Admitted {
    tenant_id: i64,
    generation: Generation,
    policy: MessagePolicy,
    hops: usize,
    recipient_count: usize,
}

impl Admitted {
    pub fn policy(&self) -> MessagePolicy {
        self.policy
    }
}

/// Current destination-specific proofs for one RCPT on this TLS connection.
/// MTA-STS requires enforced policy and PKIX. DANE requires a verified TLSA match.
#[derive(Clone, Copy)]
pub struct Recipient {
    pub mx: MxLookup,
    pub mta_sts_enforced: bool,
    pub dane_verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Downgraded,
    Aborted,
    InvalidHeaders,
    Directive(requiretls_policy::Rejection),
    HeaderChanged,
    TenantRequiresTls,
    TooManyHops,
    InvalidRecipientCount,
    Capacity,
    Deferred(requiretls_policy::Deferral),
}

pub struct RequireTlsPolicyGuard {
    binding: Binding,
    last_now: i64,
    negotiated: Option<(u16, bool)>,
    terminal: Option<Rejection>,
}

impl RequireTlsPolicyGuard {
    pub fn new(binding: Binding) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            binding,
            last_now: 0,
            negotiated: None,
            terminal: None,
        })
    }

    /// Record a downgrade or abort even when authorization, policy or the
    /// clock is unavailable. Success here alone never permits SMTP traffic.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Rejection> {
        if live.binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.state == State::Aborted {
            return self.stop(Rejection::Aborted);
        }
        let Some(tls) = live.tls else {
            return self.stop(Rejection::Downgraded);
        };
        if live.state == State::Downgraded
            || !live.certificate_verified
            || tls.certificate.is_none()
            || !matches!(tls.version, 0x0303 | 0x0304)
            || self.negotiated.is_some_and(|(version, advertised)| {
                tls.version < version || (advertised && !live.post_tls_requiretls)
            })
        {
            return self.stop(Rejection::Downgraded);
        }
        Ok(())
    }

    fn stop(&mut self, reason: Rejection) -> Result<(), Rejection> {
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check_session(
        &mut self,
        live: Snapshot,
        policy: Policy,
        now: i64,
        direction: Direction,
    ) -> Result<(), Rejection> {
        if !(1..=MAX_HOPS).contains(&policy.max_hops)
            || !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
        {
            return Err(Rejection::InvalidPolicy);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        if now < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        let floor = tls_cipher_floor::Policy {
            direction,
            minimum_version: MinimumVersion::Tls12,
        };
        match tls_cipher_floor::evaluate(floor, live.tls, now) {
            Ok(()) => {
                self.negotiated = live.tls.map(|tls| (tls.version, live.post_tls_requiretls));
                self.last_now = now;
                Ok(())
            }
            Err(tls_cipher_floor::Rejection::InvalidTime) => Err(Rejection::InvalidTime),
            Err(_) => self.stop(Rejection::Downgraded),
        }
    }

    /// Check the whole transaction before accepting DATA or BDAT LAST.
    pub fn admit(
        &mut self,
        live: Snapshot,
        policy: Policy,
        now: i64,
        source: Source<'_>,
        message: Message<'_>,
    ) -> Result<Admitted, Rejection> {
        self.observe(live)?;
        if let Source::Submission(user) = source {
            require_direct_user(self.binding, user)?;
        }
        self.check_session(live, policy, now, Direction::Inbound)?;
        if !(1..=policy.max_recipients).contains(&message.recipient_count) {
            return Err(Rejection::InvalidRecipientCount);
        }
        let (hops, header) = inspect_headers(message.headers, policy.max_hops, 1)?;
        let inbound = if live.post_tls_requiretls {
            Inbound::TlsWithRequireTls
        } else {
            Inbound::Tls
        };
        let directive =
            MessagePolicy::from_smtp(inbound, message.requiretls_parameters, header.as_slice())
                .map_err(Rejection::Directive)?;
        Ok(Admitted {
            tenant_id: self.binding.tenant_id,
            generation: self.binding.generation,
            policy: effective_policy(directive, policy)?,
            hops,
            recipient_count: message.recipient_count,
        })
    }

    /// Check the final headers and every RCPT in this outgoing batch before
    /// MAIL. Only a complete result permits sending. Append the returned
    /// mail_from_parameter once for the batch. Never use a partial result.
    pub fn relay(
        &mut self,
        live: Snapshot,
        policy: Policy,
        now: i64,
        mail: &Admitted,
        headers: &[(&str, &str)],
        recipients: &[Recipient],
    ) -> Result<Vec<requiretls_policy::Receipt>, Rejection> {
        self.observe(live)?;
        if mail.tenant_id != self.binding.tenant_id || mail.generation != self.binding.generation {
            return Err(Rejection::InvalidBinding);
        }
        self.check_session(live, policy, now, Direction::Outbound)?;
        if !(1..=policy.max_recipients).contains(&recipients.len())
            || recipients.len() > mail.recipient_count
        {
            return Err(Rejection::InvalidRecipientCount);
        }
        let (hops, header) = inspect_headers(headers, policy.max_hops, 0)?;
        let outgoing = MessagePolicy::from_smtp(Inbound::Tls, &[], header.as_slice())
            .map_err(Rejection::Directive)?;
        if hops < mail.hops
            || (outgoing == MessagePolicy::TlsRequiredNo)
                != (mail.policy == MessagePolicy::TlsRequiredNo)
        {
            return Err(Rejection::HeaderChanged);
        }
        let directive = effective_policy(mail.policy, policy)?;
        let mut receipts = Vec::new();
        receipts
            .try_reserve_exact(recipients.len())
            .map_err(|_| Rejection::Capacity)?;
        for recipient in recipients {
            let hop = RelayHop {
                mx: recipient.mx,
                transport: Some(TransportEvidence::Tls {
                    dane_verified: recipient.dane_verified,
                    mta_sts_enforced: recipient.mta_sts_enforced,
                }),
                post_tls_requiretls: live.post_tls_requiretls,
            };
            receipts
                .push(requiretls_policy::evaluate(directive, hop).map_err(Rejection::Deferred)?);
        }
        Ok(receipts)
    }
}

fn require_direct_user(binding: Binding, user: &UserPrincipal) -> Result<(), Rejection> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Rejection::InvalidBinding);
    }
    Ok(())
}

fn effective_policy(directive: MessagePolicy, policy: Policy) -> Result<MessagePolicy, Rejection> {
    match (directive, policy.require_tls) {
        (MessagePolicy::TlsRequiredNo, true) => Err(Rejection::TenantRequiresTls),
        (_, true) => Ok(MessagePolicy::RequireTls),
        (_, false) => Ok(directive),
    }
}

fn inspect_headers<'a>(
    fields: &[(&str, &'a str)],
    max_hops: usize,
    mut hops: usize,
) -> Result<(usize, Option<&'a str>), Rejection> {
    if fields.len() > MAX_HEADERS {
        return Err(Rejection::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut header = None;
    for &(name, value) in fields {
        let size = name
            .len()
            .checked_add(value.len())
            .and_then(|n| n.checked_add(3)) // colon and CRLF
            .filter(|&n| n <= MAX_FIELD_BYTES)
            .ok_or(Rejection::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(size)
            .ok_or(Rejection::InvalidHeaders)?;
        if !(1..=997).contains(&name.len())
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(unsafe_header_char)
        {
            return Err(Rejection::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("Received") {
            hops = hops
                .checked_add(1)
                .filter(|&n| n <= max_hops)
                .ok_or(Rejection::TooManyHops)?;
        } else if name.eq_ignore_ascii_case("TLS-Required") && header.replace(value).is_some() {
            return Err(Rejection::Directive(
                requiretls_policy::Rejection::InvalidTlsRequiredHeader,
            ));
        }
    }
    Ok((hops, header))
}

fn unsafe_header_char(c: char) -> bool {
    (c.is_control() && c != '\t')
        || (!c.is_ascii() && c.is_whitespace())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requiretls_policy::{Deferral, Rejection as DirectiveError};
    use crate::tls_cipher_floor::{KeyExchange, Validity};
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 12,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        require_tls: false,
        max_hops: 2,
        max_recipients: 2,
    };
    const STRICT: Policy = Policy {
        require_tls: true,
        ..POLICY
    };
    const TLS: TlsSession = TlsSession {
        version: 0x0304,
        cipher_suite: 0x1301,
        key_exchange: KeyExchange::Ecdhe,
        compression_method: 0,
        certificate: Some(Validity {
            not_before: 0,
            not_after: 500,
        }),
    };
    const TLS12: TlsSession = TlsSession {
        version: 0x0303,
        cipher_suite: 0xc02f,
        ..TLS
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        state: State::Active,
        tls: Some(TLS),
        certificate_verified: true,
        post_tls_requiretls: true,
    };
    const OUT: Snapshot = Snapshot {
        binding: Binding {
            conn_id: 13,
            ..BINDING
        },
        ..LIVE
    };
    const MAIL: Message<'static> = Message {
        requiretls_parameters: &[],
        headers: &[],
        recipient_count: 2,
    };
    const TRACE: (&str, &str) = ("rECeived", "by relay.test");
    const NO: (&str, &str) = ("tLs-ReQuIrEd", " \tnO\t");
    const DANE: Recipient = Recipient {
        mx: MxLookup::Secure,
        mta_sts_enforced: false,
        dane_verified: true,
    };

    fn admit(policy: Policy, message: Message<'_>) -> Result<Admitted, Rejection> {
        RequireTlsPolicyGuard::new(BINDING)?.admit(LIVE, policy, 0, Source::TrustedRelay, message)
    }

    #[test]
    fn binding_precedes_both_observation_and_disclosure() -> Result<(), Rejection> {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                RequireTlsPolicyGuard::new(binding).err(),
                Some(InvalidBinding)
            );
        }
        let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            OUT.binding,
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let wrong = Snapshot {
                binding,
                state: State::Aborted,
                ..LIVE
            };
            assert_eq!(guard.observe(wrong), Err(InvalidBinding));
            guard.observe(LIVE)?;
            let mut stopped = RequireTlsPolicyGuard::new(BINDING)?;
            assert_eq!(
                stopped.observe(Snapshot {
                    state: State::Downgraded,
                    ..LIVE
                }),
                Err(Downgraded)
            );
            assert_eq!(stopped.observe(wrong), Err(InvalidBinding));
            assert_eq!(stopped.observe(LIVE), Err(Downgraded));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_beats_bad_policy_clock_and_later_recovery() -> Result<(), Rejection> {
        let invalid = Policy {
            max_hops: 0,
            ..POLICY
        };
        for (live, reason) in [
            (
                Snapshot {
                    state: State::Aborted,
                    tls: None,
                    ..LIVE
                },
                Aborted,
            ),
            (
                Snapshot {
                    state: State::Downgraded,
                    ..LIVE
                },
                Downgraded,
            ),
            (Snapshot { tls: None, ..LIVE }, Downgraded),
            (
                Snapshot {
                    certificate_verified: false,
                    ..LIVE
                },
                Downgraded,
            ),
            (
                Snapshot {
                    tls: Some(TlsSession {
                        certificate: None,
                        ..TLS
                    }),
                    ..LIVE
                },
                Downgraded,
            ),
        ] {
            let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
            assert_eq!(
                guard
                    .admit(live, invalid, -1, Source::TrustedRelay, MAIL)
                    .err(),
                Some(reason)
            );
            assert_eq!(guard.observe(LIVE), Err(reason));
            assert_eq!(
                guard
                    .admit(LIVE, POLICY, 1, Source::TrustedRelay, MAIL)
                    .err(),
                Some(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn only_verified_tls12_and_tls13_survive_reuse() -> Result<(), Rejection> {
        for version in [0, 0x0301, 0x0302, 0x0305, u16::MAX] {
            let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
            let live = Snapshot {
                tls: Some(TlsSession { version, ..TLS }),
                ..LIVE
            };
            assert_eq!(guard.observe(live), Err(Downgraded));
        }
        for live in [
            Snapshot {
                tls: Some(TLS12),
                ..LIVE
            },
            Snapshot {
                post_tls_requiretls: false,
                ..LIVE
            },
        ] {
            let mut fresh = RequireTlsPolicyGuard::new(BINDING)?;
            let _mail = fresh.admit(live, POLICY, 0, Source::TrustedRelay, MAIL)?;
            let mut reused = RequireTlsPolicyGuard::new(BINDING)?;
            let _mail = reused.admit(LIVE, POLICY, 0, Source::TrustedRelay, MAIL)?;
            assert_eq!(reused.observe(live), Err(Downgraded));
            assert_eq!(reused.observe(LIVE), Err(Downgraded));
        }
        let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
        assert_eq!(
            guard
                .admit(LIVE, POLICY, 501, Source::TrustedRelay, MAIL)
                .err(),
            Some(Downgraded)
        );
        assert_eq!(guard.observe(LIVE), Err(Downgraded));
        Ok(())
    }

    #[test]
    fn bad_policy_and_clock_cannot_poison_watermark() -> Result<(), Rejection> {
        let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
        let mut check = |policy, now| {
            guard
                .admit(LIVE, policy, now, Source::TrustedRelay, MAIL)
                .map(|_| ())
        };
        check(POLICY, 0)?;
        check(POLICY, 10)?;
        for max_hops in [0, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(
                check(Policy { max_hops, ..POLICY }, 400),
                Err(InvalidPolicy)
            );
        }
        for max_recipients in [0, MAX_RECIPIENTS + 1, usize::MAX] {
            assert_eq!(
                check(
                    Policy {
                        max_recipients,
                        ..POLICY
                    },
                    i64::MAX
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(POLICY, -1), Err(InvalidTime));
        assert_eq!(check(POLICY, i64::MAX), Err(InvalidTime));
        assert_eq!(check(POLICY, 9), Err(ClockRegression));
        check(POLICY, 10)
    }

    #[test]
    fn directives_are_exact_unique_and_transaction_local() -> Result<(), Rejection> {
        let mut guard = RequireTlsPolicyGuard::new(BINDING)?;
        let mut check = |live, params: &[&str], headers: &[(&str, &str)]| {
            let message = Message {
                requiretls_parameters: params,
                headers,
                ..MAIL
            };
            guard
                .admit(live, POLICY, 1, Source::TrustedRelay, message)
                .map(|m| m.policy())
        };
        let unadvertised = Snapshot {
            post_tls_requiretls: false,
            ..LIVE
        };
        assert_eq!(
            check(unadvertised, &["REQUIRETLS"], &[]),
            Err(Directive(DirectiveError::RequireTlsNotAdvertised))
        );
        assert_eq!(
            check(LIVE, &["ReQuIrEtLs"], &[]),
            Ok(MessagePolicy::RequireTls)
        );
        assert_eq!(
            check(LIVE, &["REQUIRETLS"], &[NO]),
            Err(Directive(DirectiveError::ConflictingDirectives))
        );
        for params in [
            &["REQUIRETLS", "requiretls"][..],
            &["REQUIRETLS=1"],
            &[" REQUIRETLS"],
        ] {
            assert_eq!(
                check(LIVE, params, &[]),
                Err(Directive(DirectiveError::InvalidRequireTlsParameter))
            );
        }
        assert_eq!(
            check(LIVE, &[], &[NO, ("TLS-Required", "No")]),
            Err(Directive(DirectiveError::InvalidTlsRequiredHeader))
        );
        for value in [
            "",
            "Yes",
            "No, No",
            "N\to",
            "No (comment)",
            "=?ascii?Q?No?=",
        ] {
            assert_eq!(
                check(LIVE, &[], &[("TLS-Required", value)]),
                Err(Directive(DirectiveError::InvalidTlsRequiredHeader))
            );
        }
        assert_eq!(check(LIVE, &[], &[NO]), Ok(MessagePolicy::TlsRequiredNo));
        assert_eq!(check(LIVE, &[], &[]), Ok(MessagePolicy::Unspecified));
        Ok(())
    }

    #[test]
    fn header_limits_and_injection_apply_even_to_unrelated_fields() {
        for field in [
            ("TLS-Required ", "No"),
            ("TLS-Required:", "No"),
            ("", "No"),
            ("Subject", "text\r\nTLS-Required: No"),
            ("Subject", "text\n"),
        ] {
            assert_eq!(inspect_headers(&[field], 1, 0), Err(InvalidHeaders));
        }
        for c in [
            '\0',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                inspect_headers(&[("Subject", &format!("a{c}b"))], 1, 0),
                Err(InvalidHeaders)
            );
        }
        assert_eq!(inspect_headers(&[("Subject", "a\tb")], 1, 0), Ok((0, None)));
        assert_eq!(
            inspect_headers(&[("X", ""); MAX_HEADERS + 1], 1, 0),
            Err(InvalidHeaders)
        );
        let value = "x".repeat(MAX_FIELD_BYTES - 4);
        assert_eq!(
            inspect_headers(&[("X", value.as_str()); 16], 1, 0),
            Ok((0, None))
        );
        assert_eq!(
            inspect_headers(&[("X", value.as_str()); 17], 1, 0),
            Err(InvalidHeaders)
        );
        assert_eq!(
            inspect_headers(&[("X", &format!("{value}x"))], 1, 0),
            Err(InvalidHeaders)
        );
    }

    #[test]
    fn every_recipient_and_the_local_hop_count() -> Result<(), Rejection> {
        let ceiling = Policy {
            max_hops: MAX_HOPS,
            max_recipients: MAX_RECIPIENTS,
            ..POLICY
        };
        let mail = admit(
            ceiling,
            Message {
                headers: &[TRACE; MAX_HOPS - 1],
                recipient_count: MAX_RECIPIENTS,
                ..MAIL
            },
        )?;
        assert_eq!(
            admit(
                ceiling,
                Message {
                    headers: &[TRACE; MAX_HOPS],
                    ..MAIL
                }
            )
            .err(),
            Some(TooManyHops)
        );
        for recipient_count in [0, MAX_RECIPIENTS + 1, usize::MAX] {
            assert_eq!(
                admit(
                    ceiling,
                    Message {
                        recipient_count,
                        ..MAIL
                    }
                )
                .err(),
                Some(InvalidRecipientCount)
            );
        }
        let mut guard = RequireTlsPolicyGuard::new(OUT.binding)?;
        let headers = &[TRACE; MAX_HOPS];
        assert_eq!(
            guard
                .relay(OUT, ceiling, 1, &mail, headers, &[DANE; MAX_RECIPIENTS])?
                .len(),
            MAX_RECIPIENTS
        );
        assert_eq!(
            guard.relay(OUT, ceiling, 1, &mail, headers, &[]),
            Err(InvalidRecipientCount)
        );
        assert_eq!(
            guard.relay(OUT, POLICY, 1, &mail, headers, &[DANE]),
            Err(TooManyHops)
        );
        assert_eq!(
            guard.relay(OUT, POLICY, 1, &mail, &[TRACE], &[DANE]),
            Err(HeaderChanged)
        );
        Ok(())
    }

    #[test]
    fn mandate_and_envelope_survive_retries_and_policy_changes() -> Result<(), Rejection> {
        for mail in [
            admit(STRICT, MAIL)?,
            admit(
                POLICY,
                Message {
                    requiretls_parameters: &["requiretls"],
                    ..MAIL
                },
            )?,
        ] {
            let mut guard = RequireTlsPolicyGuard::new(OUT.binding)?;
            let missing = Snapshot {
                post_tls_requiretls: false,
                ..OUT
            };
            assert_eq!(
                guard.relay(missing, POLICY, 1, &mail, &[TRACE], &[DANE]),
                Err(Deferred(Deferral::RequireTlsUnavailable))
            );
            let receipts = guard.relay(OUT, POLICY, 2, &mail, &[TRACE], &[DANE; 2])?;
            assert_eq!(receipts.len(), 2);
            assert!(receipts
                .iter()
                .all(|r| r.mail_from_parameter() == Some("REQUIRETLS")));
            assert_eq!(
                guard.relay(OUT, POLICY, 2, &mail, &[TRACE, NO], &[DANE]),
                Err(HeaderChanged)
            );
            assert_eq!(
                guard.relay(OUT, POLICY, 2, &mail, &[TRACE], &[DANE; 3]),
                Err(InvalidRecipientCount)
            );
        }
        Ok(())
    }

    #[test]
    fn tls_required_no_never_overrides_tenant_or_transport_security() -> Result<(), Rejection> {
        let message = Message {
            headers: &[NO],
            ..MAIL
        };
        assert_eq!(admit(STRICT, message).err(), Some(TenantRequiresTls));
        let mail = admit(POLICY, message)?;
        let mut guard = RequireTlsPolicyGuard::new(OUT.binding)?;
        let live = Snapshot {
            post_tls_requiretls: false,
            ..OUT
        };
        let fields = &[TRACE, NO];
        assert_eq!(
            guard.relay(live, STRICT, 1, &mail, fields, &[DANE]),
            Err(TenantRequiresTls)
        );
        assert_eq!(
            guard.relay(live, POLICY, 1, &mail, &[TRACE], &[DANE]),
            Err(HeaderChanged)
        );
        assert_eq!(
            guard.relay(live, POLICY, 1, &mail, &[TRACE, NO, NO], &[DANE]),
            Err(Directive(DirectiveError::InvalidTlsRequiredHeader))
        );
        let insecure = Recipient {
            mx: MxLookup::Insecure,
            ..DANE
        };
        assert_eq!(
            guard.relay(live, POLICY, 1, &mail, fields, &[DANE, insecure]),
            Err(Deferred(Deferral::UnauthenticatedMx))
        );
        let receipts = guard.relay(live, POLICY, 1, &mail, fields, &[DANE])?;
        assert!(receipts.iter().all(|r| r.mail_from_parameter().is_none()));
        let plain = Snapshot { tls: None, ..live };
        assert_eq!(
            guard.relay(plain, POLICY, -1, &mail, fields, &[DANE]),
            Err(Downgraded)
        );
        assert_eq!(
            guard.relay(live, POLICY, 2, &mail, fields, &[DANE]),
            Err(Downgraded)
        );
        Ok(())
    }

    #[test]
    fn queued_mail_cannot_cross_tenants_or_generations() -> Result<(), Rejection> {
        let mail = admit(POLICY, MAIL)?;
        for binding in [
            Binding {
                tenant_id: 8,
                ..OUT.binding
            },
            Binding {
                generation: Generation(4),
                ..OUT.binding
            },
        ] {
            let mut guard = RequireTlsPolicyGuard::new(binding)?;
            let live = Snapshot { binding, ..OUT };
            assert_eq!(
                guard.relay(live, POLICY, 100, &mail, &[TRACE], &[DANE]),
                Err(InvalidBinding)
            );
            assert_eq!(guard.last_now, 0);
        }
        Ok(())
    }

    #[test]
    fn relay_strengthens_ordinary_mail_without_echoing_header_data() -> Result<(), Rejection> {
        let mail = admit(POLICY, MAIL)?;
        let mut guard = RequireTlsPolicyGuard::new(OUT.binding)?;
        let private = "private-user@private-domain.test";
        let headers = &[TRACE, ("To", private)];
        let receipts = guard.relay(OUT, STRICT, 0, &mail, headers, &[DANE])?;
        assert_eq!(
            receipts.first().and_then(|r| r.mail_from_parameter()),
            Some("REQUIRETLS")
        );
        assert!(!format!("{receipts:?}").contains("private"));
        let error = guard.relay(
            OUT,
            STRICT,
            0,
            &mail,
            &[TRACE, ("TLS-Required", private)],
            &[DANE],
        );
        assert_eq!(
            error,
            Err(Directive(DirectiveError::InvalidTlsRequiredHeader))
        );
        assert!(!format!("{error:?}").contains("private"));
        Ok(())
    }
}
