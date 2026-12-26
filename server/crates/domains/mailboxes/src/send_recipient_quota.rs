//! Exchange message limits for one authorized mailbox. Use live directory,
//! transport and usage data, independent of request fields. A reducer must
//! recheck the projection under lock and commit the charge with submission.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

pub const WINDOW_SECONDS: u64 = 86_400;
pub const MAX_BASE64_PARTS: usize = 256;

/// Evaluator ceilings. Deployments must supply their own positive limits.
pub const MAX_LIMITS: Limits = Limits {
    max_send_bytes: 150 * 1024 * 1024,
    max_receive_bytes: 150 * 1024 * 1024,
    max_recipients_per_message: 1_000,
    max_external_per_day: 10_000,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mailbox {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidLimits,
    InvalidMessage,
    InvalidRecipient,
    InvalidHistory,
    Overflow,
    MaxSendSize,
    MaxReceiveSize,
    MaxRecipientsPerMessage,
    ExternalBudgetExceeded,
    ClockRegression,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_send_bytes: u64,
    pub max_receive_bytes: u64,
    pub max_recipients_per_message: usize,
    pub max_external_per_day: usize,
}

impl Limits {
    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_send_bytes).contains(&self.max_send_bytes)
            || !(1..=ceiling.max_receive_bytes).contains(&self.max_receive_bytes)
            || !(1..=ceiling.max_recipients_per_message).contains(&self.max_recipients_per_message)
            || !(1..=ceiling.max_external_per_day).contains(&self.max_external_per_day)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }
}

/// A tenant can tighten any limit. Copy unchanged fields from the base limits.
#[derive(Clone, Copy, Debug)]
pub struct TenantOverride {
    pub tenant_id: i64,
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug)]
pub enum MessageSize<'a> {
    /// Complete serialized message, including headers and MIME framing.
    Wire(u64),
    /// Supply the wire size of everything outside the base64 leaves, including
    /// each part's headers, boundary CRLFs and the closing delimiter. Each
    /// entry is one independently padded, unencoded payload length.
    Mime {
        other_wire_bytes: u64,
        base64_parts: &'a [u64],
    },
}

impl MessageSize<'_> {
    pub fn wire_bytes(self) -> Result<u64, Error> {
        match self {
            Self::Wire(0)
            | Self::Mime {
                other_wire_bytes: 0,
                ..
            } => Err(Error::InvalidMessage),
            Self::Wire(bytes) => Ok(bytes),
            Self::Mime {
                other_wire_bytes,
                base64_parts,
            } => {
                if base64_parts.len() > MAX_BASE64_PARTS {
                    return Err(Error::InvalidMessage);
                }
                let mut total = other_wire_bytes;
                for &raw in base64_parts {
                    // Match setjoin_mime's 76-column encoder. CRLF separates
                    // lines, and the surrounding MIME framing ends the part.
                    let encoded = raw.div_ceil(3).checked_mul(4).ok_or(Error::Overflow)?;
                    let folds = encoded.checked_sub(1).map_or(0, |last| last / 76);
                    let breaks = folds.checked_mul(2).ok_or(Error::Overflow)?;
                    total = total
                        .checked_add(encoded)
                        .and_then(|n| n.checked_add(breaks))
                        .ok_or(Error::Overflow)?;
                }
                Ok(total)
            }
        }
    }
}

/// Apply the same delivery count to the message cap and external charge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Counting {
    Raw,
    /// Use only when delivery also collapses ASCII case variants of the
    /// same primary address within a message.
    Deduplicated,
}

/// Supply all expanded envelope recipients, including Bcc, with aliases
/// resolved and locality determined by the trusted routing directory.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub address: &'a str,
    pub external: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendUsage {
    pub wire_bytes: u64,
    pub raw_recipients: usize,
    pub unique_recipients: usize,
    pub external_charged: usize,
    pub external_used_24h: usize,
}

// Match the mailbox rule policy's bare ASCII dot-atom and DNS address subset.
fn recipient_key(address: &str) -> Result<String, Error> {
    if address.len() > 254 {
        return Err(Error::InvalidRecipient);
    }
    let (local, domain) = address.split_once('@').ok_or(Error::InvalidRecipient)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidRecipient);
    }
    Ok(address.to_ascii_lowercase())
}

pub struct Policy {
    mailbox: Mailbox,
    limits: Limits,
    counting: Counting,
}

impl Policy {
    pub fn new(
        mailbox: Mailbox,
        base: Limits,
        tenant: Option<TenantOverride>,
        counting: Counting,
    ) -> Result<Self, Error> {
        if mailbox.tenant_id <= 0 || mailbox.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        base.validate(MAX_LIMITS)?;
        let limits = if let Some(tenant) = tenant {
            if tenant.tenant_id != mailbox.tenant_id {
                return Err(Error::InvalidScope);
            }
            tenant.limits.validate(base)?;
            tenant.limits
        } else {
            base
        };
        Ok(Self {
            mailbox,
            limits,
            counting,
        })
    }

    /// Inbound delivery checks MaxReceiveSize without spending sender quota.
    pub fn check_receive(&self, target: Mailbox, size: MessageSize<'_>) -> Result<u64, Error> {
        if target != self.mailbox {
            return Err(Error::InvalidScope);
        }
        let bytes = size.wire_bytes()?;
        if bytes > self.limits.max_receive_bytes {
            return Err(Error::MaxReceiveSize);
        }
        Ok(bytes)
    }

    fn count(&self, recipients: &[Recipient<'_>]) -> Result<(usize, usize), Error> {
        if recipients.is_empty() {
            return Err(Error::InvalidRecipient);
        }
        // Bound work even when every entry collapses to one destination.
        if recipients.len() > MAX_LIMITS.max_recipients_per_message {
            return Err(Error::MaxRecipientsPerMessage);
        }
        let mut unique = BTreeMap::new();
        let mut external = 0usize;
        for recipient in recipients {
            let key = recipient_key(recipient.address)?;
            let previous = unique.insert(key, recipient.external);
            if previous.is_some_and(|old| old != recipient.external) {
                return Err(Error::InvalidRecipient);
            }
            if recipient.external && (previous.is_none() || self.counting == Counting::Raw) {
                external = external.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        let counted = match self.counting {
            Counting::Raw => recipients.len(),
            Counting::Deduplicated => unique.len(),
        };
        if counted > self.limits.max_recipients_per_message {
            return Err(Error::MaxRecipientsPerMessage);
        }
        Ok((unique.len(), external))
    }

    /// Project one send into the caller's in-memory window. Only accepted
    /// projections spend budget. A valid sender's clock advances even on
    /// denial. Discard uncommitted projections before retrying a submission.
    pub fn evaluate_send(
        &self,
        sender: Mailbox,
        window: &mut ExternalWindow,
        now_seconds: u64,
        size: MessageSize<'_>,
        recipients: &[Recipient<'_>],
    ) -> Result<SendUsage, Error> {
        if sender != self.mailbox || sender != window.mailbox {
            return Err(Error::InvalidScope);
        }
        window.advance(now_seconds)?;
        let wire_bytes = size.wire_bytes()?;
        if wire_bytes > self.limits.max_send_bytes {
            return Err(Error::MaxSendSize);
        }
        let (unique_recipients, external_charged) = self.count(recipients)?;
        window.charge(external_charged, self.limits.max_external_per_day)?;
        Ok(SendUsage {
            wire_bytes,
            raw_recipients: recipients.len(),
            unique_recipients,
            external_charged,
            external_used_24h: window.used,
        })
    }
}

/// One accepted external send. Repeated sends to the same address count again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Charge {
    pub at_seconds: u64,
    pub external: usize,
}

/// One mailbox's rolling (now - 24h, now] window, in Unix seconds.
/// Keep this window across policy changes, including a lowered daily limit.
pub struct ExternalWindow {
    mailbox: Mailbox,
    last_observed: u64,
    charges: VecDeque<Charge>,
    used: usize,
}

impl ExternalWindow {
    /// Restore a complete oldest-first snapshot with its independent clock
    /// high-water mark. Supply an empty slice only for known zero usage.
    pub fn from_history(
        mailbox: Mailbox,
        last_observed: u64,
        history: &[Charge],
    ) -> Result<Self, Error> {
        if mailbox.tenant_id <= 0 || mailbox.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if history.len() > MAX_LIMITS.max_external_per_day {
            return Err(Error::InvalidHistory);
        }
        let mut window = Self {
            mailbox,
            last_observed: 0,
            charges: VecDeque::new(),
            used: 0,
        };
        for charge in history {
            if !(1..=MAX_LIMITS.max_recipients_per_message).contains(&charge.external) {
                return Err(Error::InvalidHistory);
            }
            window.advance(charge.at_seconds)?;
            window.charge(charge.external, MAX_LIMITS.max_external_per_day)?;
        }
        window.advance(last_observed)?;
        Ok(window)
    }

    /// Preserve this timestamp independently of charges, including after
    /// denials and internal-only sends, when rebuilding a window.
    pub fn last_observed(&self) -> u64 {
        self.last_observed
    }

    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.last_observed {
            return Err(Error::ClockRegression);
        }
        while let Some(oldest) = self.charges.front() {
            let age = now
                .checked_sub(oldest.at_seconds)
                .ok_or(Error::ClockRegression)?;
            if age < WINDOW_SECONDS {
                break;
            }
            self.used = self
                .used
                .checked_sub(oldest.external)
                .ok_or(Error::InvalidHistory)?;
            self.charges.pop_front();
        }
        self.last_observed = now;
        Ok(())
    }

    fn charge(&mut self, external: usize, limit: usize) -> Result<(), Error> {
        if external == 0 {
            return Ok(());
        }
        let projected = self.used.checked_add(external).ok_or(Error::Overflow)?;
        if projected > limit {
            return Err(Error::ExternalBudgetExceeded);
        }
        // Each entry costs at least one unit, so the daily ceiling also
        // bounds the queue even with many sends in the same second.
        self.charges.push_back(Charge {
            at_seconds: self.last_observed,
            external,
        });
        self.used = projected;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 7,
    };
    const LIMITS: Limits = Limits {
        max_send_bytes: 100,
        max_receive_bytes: 120,
        max_recipients_per_message: 2,
        max_external_per_day: 2,
    };
    const LOCAL: Recipient<'_> = Recipient {
        address: "a@example.org",
        external: false,
    };
    const REMOTE: Recipient<'_> = Recipient {
        address: "b@example.net",
        external: true,
    };
    const DUP: Recipient<'_> = Recipient {
        address: "B@Example.NET",
        ..REMOTE
    };
    const SMALL: MessageSize<'_> = MessageSize::Wire(1);

    fn policy(counting: Counting) -> Result<Policy, Error> {
        Policy::new(
            OWNER,
            MAX_LIMITS,
            Some(TenantOverride {
                tenant_id: OWNER.tenant_id,
                limits: LIMITS,
            }),
            counting,
        )
    }

    fn mime(parts: &[u64]) -> MessageSize<'_> {
        MessageSize::Mime {
            other_wire_bytes: 20,
            base64_parts: parts,
        }
    }

    #[test]
    fn padding_and_folding_restart_for_each_leaf() {
        for (raw, encoded) in [
            (0, 0),
            (1, 4),
            (2, 4),
            (3, 4),
            (4, 8),
            (57, 76),
            (58, 82),
            (114, 154),
            (115, 160),
        ] {
            assert_eq!(mime(&[raw]).wire_bytes(), Ok(20 + encoded));
        }
        assert_eq!(mime(&[1, 1, 1]).wire_bytes(), Ok(32));
        assert_eq!(mime(&[57, 57]).wire_bytes(), Ok(172));
        assert_eq!(mime(&[0; MAX_BASE64_PARTS]).wire_bytes(), Ok(20));
        assert_eq!(
            mime(&[0; MAX_BASE64_PARTS + 1]).wire_bytes(),
            Err(Error::InvalidMessage)
        );
    }

    #[test]
    fn missing_framing_and_overflows_fail_closed() {
        for size in [
            MessageSize::Wire(0),
            MessageSize::Mime {
                other_wire_bytes: 0,
                base64_parts: &[1],
            },
        ] {
            assert_eq!(size.wire_bytes(), Err(Error::InvalidMessage));
        }
        for size in [
            mime(&[u64::MAX]),
            // The base64 alphabet fits, but adding the folds overflows.
            mime(&[(u64::MAX / 4) * 3 - 30]),
            MessageSize::Mime {
                other_wire_bytes: u64::MAX - 4,
                base64_parts: &[1, 1],
            },
        ] {
            assert_eq!(size.wire_bytes(), Err(Error::Overflow));
        }
    }

    #[test]
    fn independent_inclusive_wire_limits_and_no_charge_for_refusals() -> Result<(), Error> {
        let policy = policy(Counting::Raw)?;
        let mut window = ExternalWindow::from_history(OWNER, 0, &[])?;
        assert_eq!(policy.check_receive(OWNER, mime(&[58])), Ok(102));
        assert_eq!(policy.check_receive(OWNER, MessageSize::Wire(120)), Ok(120));
        assert_eq!(
            policy.check_receive(OWNER, MessageSize::Wire(121)),
            Err(Error::MaxReceiveSize)
        );
        assert_eq!(
            policy.check_receive(OWNER, mime(&[57, 57])),
            Err(Error::MaxReceiveSize)
        );
        for size in [
            mime(&[58]),
            MessageSize::Wire(101),
            MessageSize::Wire(u64::MAX),
        ] {
            assert_eq!(
                policy.evaluate_send(OWNER, &mut window, 0, size, &[REMOTE]),
                Err(Error::MaxSendSize)
            );
        }
        let usage = policy.evaluate_send(OWNER, &mut window, 0, mime(&[57, 1]), &[REMOTE])?;
        assert_eq!(usage.wire_bytes, 100);
        assert_eq!(usage.external_used_24h, 1);
        Ok(())
    }

    #[test]
    fn counting_mode_controls_cap_and_actual_external_deliveries() -> Result<(), Error> {
        let mut window = ExternalWindow::from_history(OWNER, 0, &[])?;
        let raw = policy(Counting::Raw)?;
        let distinct = policy(Counting::Deduplicated)?;
        let recipients = [REMOTE, LOCAL, DUP];
        assert_eq!(
            raw.evaluate_send(OWNER, &mut window, 1, SMALL, &recipients),
            Err(Error::MaxRecipientsPerMessage)
        );
        assert_eq!(
            distinct.evaluate_send(OWNER, &mut window, 1, SMALL, &recipients)?,
            SendUsage {
                wire_bytes: 1,
                raw_recipients: 3,
                unique_recipients: 2,
                external_charged: 1,
                external_used_24h: 1,
            }
        );
        assert_eq!(
            raw.evaluate_send(OWNER, &mut window, 1, SMALL, &[REMOTE, DUP]),
            Err(Error::ExternalBudgetExceeded)
        );
        let usage = raw.evaluate_send(OWNER, &mut window, 1, SMALL, &[REMOTE])?;
        assert_eq!(usage.external_used_24h, 2);
        let too_many = vec![LOCAL; MAX_LIMITS.max_recipients_per_message + 1];
        assert_eq!(
            distinct.evaluate_send(OWNER, &mut window, 1, SMALL, &too_many),
            Err(Error::MaxRecipientsPerMessage)
        );
        Ok(())
    }

    #[test]
    fn rejects_empty_malformed_or_inconsistent_recipient_sets() -> Result<(), Error> {
        let mut window = ExternalWindow::from_history(OWNER, 0, &[])?;
        let long = "x".repeat(255);
        for counting in [Counting::Raw, Counting::Deduplicated] {
            let policy = policy(counting)?;
            let mut check = |recipients: &[Recipient<'_>]| {
                assert_eq!(
                    policy.evaluate_send(OWNER, &mut window, 0, SMALL, recipients),
                    Err(Error::InvalidRecipient)
                );
            };
            check(&[]);
            check(&[
                REMOTE,
                Recipient {
                    external: false,
                    ..DUP
                },
            ]);
            for address in [
                "",
                "@example.org",
                "a..b@example.org",
                "a@a@b",
                "a@-bad",
                "a@b\r\n",
                &long,
            ] {
                check(&[REMOTE, Recipient { address, ..LOCAL }]);
            }
        }
        assert_eq!(window.used, 0);
        Ok(())
    }

    #[test]
    fn rolling_expiry_is_per_send_and_survives_clock_regression() -> Result<(), Error> {
        let policy = policy(Counting::Raw)?;
        let mut window = ExternalWindow::from_history(
            OWNER,
            10,
            &[Charge {
                at_seconds: 5,
                external: 1,
            }],
        )?;
        let mut send = |now, recipient| {
            policy
                .evaluate_send(OWNER, &mut window, now, SMALL, &[recipient])
                .map(|u| u.external_used_24h)
        };
        assert_eq!(send(10, REMOTE), Ok(2));
        assert_eq!(send(WINDOW_SECONDS, LOCAL), Ok(2));
        assert_eq!(
            send(WINDOW_SECONDS + 4, REMOTE),
            Err(Error::ExternalBudgetExceeded)
        );
        assert_eq!(send(WINDOW_SECONDS + 3, LOCAL), Err(Error::ClockRegression));
        assert_eq!(send(WINDOW_SECONDS + 5, REMOTE), Ok(2));
        assert_eq!(
            send(WINDOW_SECONDS + 4, REMOTE),
            Err(Error::ClockRegression)
        );
        assert_eq!(
            send(WINDOW_SECONDS + 9, REMOTE),
            Err(Error::ExternalBudgetExceeded)
        );
        assert_eq!(send(WINDOW_SECONDS + 10, REMOTE), Ok(2));
        assert_eq!(send(u64::MAX, REMOTE), Ok(1));
        assert_eq!(send(0, REMOTE), Err(Error::ClockRegression));
        Ok(())
    }

    #[test]
    fn lower_limit_preserves_existing_charges_but_allows_local_delivery() -> Result<(), Error> {
        let mut window = ExternalWindow::from_history(
            OWNER,
            0,
            &[Charge {
                at_seconds: 0,
                external: 3,
            }],
        )?;
        let policy = policy(Counting::Raw)?;
        assert_eq!(
            policy.evaluate_send(OWNER, &mut window, 1, SMALL, &[REMOTE]),
            Err(Error::ExternalBudgetExceeded)
        );
        let usage = policy.evaluate_send(OWNER, &mut window, 1, SMALL, &[LOCAL])?;
        assert_eq!(usage.external_used_24h, 3);
        assert_eq!(usage.external_charged, 0);
        assert_eq!(window.charges.len(), 1);
        Ok(())
    }

    #[test]
    fn full_window_can_be_restored_without_resetting_the_clock() -> Result<(), Error> {
        let policy = Policy::new(OWNER, MAX_LIMITS, None, Counting::Raw)?;
        let history = vec![
            Charge {
                at_seconds: 0,
                external: 1
            };
            MAX_LIMITS.max_external_per_day
        ];
        let mut window = ExternalWindow::from_history(OWNER, 0, &history)?;
        assert_eq!(
            policy.evaluate_send(OWNER, &mut window, 50, SMALL, &[REMOTE]),
            Err(Error::ExternalBudgetExceeded)
        );
        let mut restored = ExternalWindow::from_history(OWNER, window.last_observed(), &history)?;
        assert_eq!(
            policy.evaluate_send(OWNER, &mut restored, 49, SMALL, &[LOCAL]),
            Err(Error::ClockRegression)
        );
        let recipients = vec![REMOTE; MAX_LIMITS.max_recipients_per_message];
        let usage =
            policy.evaluate_send(OWNER, &mut restored, WINDOW_SECONDS, SMALL, &recipients)?;
        assert_eq!(usage.external_used_24h, recipients.len());
        assert_eq!(usage.unique_recipients, 1);
        Ok(())
    }

    #[test]
    fn rejects_future_unordered_and_unbounded_history() {
        let charge = Charge {
            at_seconds: 1,
            external: 1,
        };
        let later = Charge {
            at_seconds: 2,
            ..charge
        };
        let restore = |history: &[Charge]| ExternalWindow::from_history(OWNER, 1, history).err();
        assert_eq!(restore(&[later]), Some(Error::ClockRegression));
        assert_eq!(
            restore(&[
                charge,
                Charge {
                    at_seconds: 0,
                    ..charge
                }
            ]),
            Some(Error::ClockRegression)
        );
        for external in [0, MAX_LIMITS.max_recipients_per_message + 1, usize::MAX] {
            assert_eq!(
                restore(&[Charge { external, ..charge }]),
                Some(Error::InvalidHistory)
            );
        }
        assert_eq!(
            restore(&vec![charge; MAX_LIMITS.max_external_per_day + 1]),
            Some(Error::InvalidHistory)
        );
        assert_eq!(
            restore(
                &[Charge {
                    external: 1_000,
                    ..charge
                }; 11]
            ),
            Some(Error::ExternalBudgetExceeded)
        );
    }

    #[test]
    fn policy_and_history_must_match_the_authorized_mailbox() -> Result<(), Error> {
        let policy = policy(Counting::Raw)?;
        let mut window = ExternalWindow::from_history(OWNER, 0, &[])?;
        for foreign in [
            Mailbox {
                tenant_id: 2,
                ..OWNER
            },
            Mailbox {
                mailbox_id: 8,
                ..OWNER
            },
        ] {
            assert_eq!(
                policy.check_receive(foreign, SMALL),
                Err(Error::InvalidScope)
            );
            assert_eq!(
                policy.evaluate_send(foreign, &mut window, 1, SMALL, &[REMOTE]),
                Err(Error::InvalidScope)
            );
            let mut other = ExternalWindow::from_history(foreign, 0, &[])?;
            assert_eq!(
                policy.evaluate_send(OWNER, &mut other, 1, SMALL, &[REMOTE]),
                Err(Error::InvalidScope)
            );
        }
        assert_eq!(window.last_observed(), 0);
        for invalid in [
            Mailbox {
                tenant_id: 0,
                ..OWNER
            },
            Mailbox {
                mailbox_id: -1,
                ..OWNER
            },
        ] {
            assert_eq!(
                Policy::new(invalid, LIMITS, None, Counting::Raw).err(),
                Some(Error::InvalidScope)
            );
            assert_eq!(
                ExternalWindow::from_history(invalid, 0, &[]).err(),
                Some(Error::InvalidScope)
            );
        }
        let foreign = TenantOverride {
            tenant_id: 2,
            limits: LIMITS,
        };
        assert_eq!(
            Policy::new(OWNER, MAX_LIMITS, Some(foreign), Counting::Raw).err(),
            Some(Error::InvalidScope)
        );
        Ok(())
    }

    #[test]
    fn tenant_overrides_cannot_disable_or_raise_any_limit() {
        let build = |base, limits| {
            Policy::new(
                OWNER,
                base,
                Some(TenantOverride {
                    tenant_id: 1,
                    limits,
                }),
                Counting::Raw,
            )
        };
        assert!(build(LIMITS, LIMITS).is_ok());
        for ceiling in [LIMITS, MAX_LIMITS] {
            for bad in [
                Limits {
                    max_send_bytes: 0,
                    ..ceiling
                },
                Limits {
                    max_receive_bytes: 0,
                    ..ceiling
                },
                Limits {
                    max_recipients_per_message: 0,
                    ..ceiling
                },
                Limits {
                    max_external_per_day: 0,
                    ..ceiling
                },
                Limits {
                    max_send_bytes: ceiling.max_send_bytes + 1,
                    ..ceiling
                },
                Limits {
                    max_receive_bytes: ceiling.max_receive_bytes + 1,
                    ..ceiling
                },
                Limits {
                    max_recipients_per_message: ceiling.max_recipients_per_message + 1,
                    ..ceiling
                },
                Limits {
                    max_external_per_day: ceiling.max_external_per_day + 1,
                    ..ceiling
                },
            ] {
                assert_eq!(build(ceiling, bad).err(), Some(Error::InvalidLimits));
                if ceiling == MAX_LIMITS {
                    assert_eq!(build(bad, LIMITS).err(), Some(Error::InvalidLimits));
                }
            }
        }
    }
}
