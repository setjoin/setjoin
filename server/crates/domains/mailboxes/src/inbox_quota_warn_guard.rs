//! Primary mailbox storage admission and Exchange quota alerts. Bind one guard
//! to the live policy for an authorized mailbox. Recheck under lock at write
//! time and feed only committed usage to the alert state machine, in order.
//! A failed or retried projection must never consume an alert.
#![forbid(unsafe_code)]

use crate::mailbox_quota::{Disposition, MailboxQuotas, QuotaError, Store};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mailbox {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

/// Keep the storage row's identity independent of the requested target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub mailbox: Mailbox,
    pub used_bytes: u64,
}

/// Only trusted internal routing may classify system mail or a non-delivery
/// report. External mail, including bounces and null senders, is normal mail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryKind {
    Normal,
    System,
    NonDeliveryReport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Zero when submission stores no copy in this mailbox.
    Send { sent_copy_bytes: u64 },
    Deliver {
        kind: DeliveryKind,
        incoming_bytes: u64,
    },
}

/// Inclusive thresholds, ordered by severity. The strongest tier wins ties.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Tier {
    Normal,
    IssueWarning,
    ProhibitSend,
    ProhibitSendReceive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidHysteresis,
    InvalidTime,
    Quota(QuotaError),
    SendProhibited(Tier),
    ReceiveProhibited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub tier: Tier,
    /// At most one alert, even when a single change crosses several limits.
    pub alert: Option<Tier>,
}

pub struct QuotaGuard {
    mailbox: Mailbox,
    quotas: MailboxQuotas,
    hysteresis_bytes: u64,
    latched: Tier,
    last_observed_at: i64,
}

impl QuotaGuard {
    /// The primary Thresholds constructor enforces warning <= send <= receive.
    /// Require a positive band that still allows an empty mailbox to rearm.
    pub fn new(
        mailbox: Mailbox,
        quotas: MailboxQuotas,
        hysteresis_bytes: u64,
    ) -> Result<Self, Error> {
        if mailbox.tenant_id <= 0 || mailbox.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if hysteresis_bytes == 0
            || quotas
                .evaluate(Store::Primary, hysteresis_bytes, 0)
                .map_err(Error::Quota)?
                != Disposition::Allow
        {
            return Err(Error::InvalidHysteresis);
        }
        Ok(Self {
            mailbox,
            quotas,
            hysteresis_bytes,
            latched: Tier::Normal,
            last_observed_at: 0,
        })
    }

    fn tier(&self, used: u64, added: u64) -> Result<Tier, Error> {
        // The shared evaluator checks used + added before comparing limits.
        match self.quotas.evaluate(Store::Primary, used, added) {
            Ok(Disposition::Allow) => Ok(Tier::Normal),
            Ok(Disposition::Warn) => Ok(Tier::IssueWarning),
            Ok(Disposition::DenySend) => Ok(Tier::ProhibitSend),
            Ok(Disposition::DenyAll) => Ok(Tier::ProhibitSendReceive),
            Err(error) => Err(Error::Quota(error)),
        }
    }

    /// Return the projected tier only on admission. A trusted delivery may
    /// bypass the receive prohibition, never scope or byte accounting.
    pub fn evaluate(
        &self,
        target: Mailbox,
        usage: Usage,
        operation: Operation,
    ) -> Result<Tier, Error> {
        if target != self.mailbox || usage.mailbox != self.mailbox {
            return Err(Error::InvalidScope);
        }
        match operation {
            Operation::Send { sent_copy_bytes } => {
                let tier = self.tier(usage.used_bytes, sent_copy_bytes)?;
                if tier >= Tier::ProhibitSend {
                    return Err(Error::SendProhibited(tier));
                }
                Ok(tier)
            }
            Operation::Deliver {
                kind,
                incoming_bytes,
            } => {
                let tier = self.tier(usage.used_bytes, incoming_bytes)?;
                match kind {
                    DeliveryKind::Normal if tier == Tier::ProhibitSendReceive => {
                        Err(Error::ReceiveProhibited)
                    }
                    DeliveryKind::Normal
                    | DeliveryKind::System
                    | DeliveryKind::NonDeliveryReport => Ok(tier),
                }
            }
        }
    }

    /// Use nondecreasing UTC Unix seconds. Escalate immediately, but rearm
    /// each alert only once usage falls more than hysteresis_bytes below its
    /// threshold. Admission always follows the actual tier, even during recovery.
    pub fn observe(&mut self, usage: Usage, now: i64) -> Result<Observation, Error> {
        if usage.mailbox != self.mailbox {
            return Err(Error::InvalidScope);
        }
        if now < 0 || now < self.last_observed_at {
            return Err(Error::InvalidTime);
        }
        let tier = self.tier(usage.used_bytes, 0)?;
        let alert = (tier > self.latched).then_some(tier);
        let next = if tier < self.latched {
            // The upper edge tests which existing alerts are still in band.
            // Above u64::MAX no representable threshold can have cleared.
            match usage.used_bytes.checked_add(self.hysteresis_bytes) {
                Some(edge) => self.latched.min(self.tier(edge, 0)?),
                None => self.latched,
            }
        } else {
            tier
        };
        self.latched = next;
        self.last_observed_at = now;
        Ok(Observation { tier, alert })
    }
}

#[cfg(test)]
mod tests {
    use super::Tier::{IssueWarning, Normal, ProhibitSend, ProhibitSendReceive};
    use super::*;
    use crate::mailbox_quota::Thresholds;

    const MAILBOX: Mailbox = Mailbox {
        tenant_id: 7,
        mailbox_id: 11,
    };

    fn usage(used_bytes: u64) -> Usage {
        Usage {
            mailbox: MAILBOX,
            used_bytes,
        }
    }

    fn delivery(kind: DeliveryKind, incoming_bytes: u64) -> Operation {
        Operation::Deliver {
            kind,
            incoming_bytes,
        }
    }

    fn quotas(warning: u64, send: u64, receive: u64) -> Result<MailboxQuotas, Error> {
        let other = Thresholds::new(1, 2, 3).map_err(Error::Quota)?;
        Ok(MailboxQuotas {
            primary: Thresholds::new(warning, send, receive).map_err(Error::Quota)?,
            in_place_archive: other,
            recoverable_items: other,
        })
    }

    fn guard() -> Result<QuotaGuard, Error> {
        QuotaGuard::new(MAILBOX, quotas(100, 120, 140)?, 5)
    }

    #[test]
    fn invalid_policies_and_scopes_fail_before_use() -> Result<(), Error> {
        for limits in [quotas(11, 10, 20), quotas(10, 21, 20)] {
            assert_eq!(limits, Err(Error::Quota(QuotaError::InvalidThresholdOrder)));
        }
        let limits = quotas(100, 120, 140)?;
        for gap in [0, 100, 101, u64::MAX] {
            assert_eq!(
                QuotaGuard::new(MAILBOX, limits, gap).err(),
                Some(Error::InvalidHysteresis)
            );
        }
        for (tenant_id, mailbox_id) in [(0, 1), (-1, 1), (1, 0), (1, -1)] {
            let mailbox = Mailbox {
                tenant_id,
                mailbox_id,
            };
            assert_eq!(
                QuotaGuard::new(mailbox, limits, 5).err(),
                Some(Error::InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn projected_primary_usage_gates_each_direction_inclusively() -> Result<(), Error> {
        let guard = guard()?;
        for (used, tier) in [
            (98, Normal),
            (99, IssueWarning),
            (118, IssueWarning),
            (119, ProhibitSend),
            (138, ProhibitSend),
            (139, ProhibitSendReceive),
            (150, ProhibitSendReceive),
        ] {
            let send = Operation::Send { sent_copy_bytes: 1 };
            let receive = delivery(DeliveryKind::Normal, 1);
            let (outbound, inbound) = match tier {
                Normal | IssueWarning => (Ok(tier), Ok(tier)),
                ProhibitSend => (Err(Error::SendProhibited(tier)), Ok(tier)),
                ProhibitSendReceive => (
                    Err(Error::SendProhibited(tier)),
                    Err(Error::ReceiveProhibited),
                ),
            };
            assert_eq!(guard.evaluate(MAILBOX, usage(used), send), outbound);
            assert_eq!(guard.evaluate(MAILBOX, usage(used), receive), inbound);
        }
        assert_eq!(
            guard.evaluate(MAILBOX, usage(120), Operation::Send { sent_copy_bytes: 0 }),
            Err(Error::SendProhibited(ProhibitSend))
        );
        Ok(())
    }

    #[test]
    fn tied_thresholds_raise_only_the_strongest_alert() -> Result<(), Error> {
        for (limits, expected) in [
            (quotas(100, 100, 140)?, ProhibitSend),
            (quotas(80, 100, 100)?, ProhibitSendReceive),
            (quotas(100, 100, 100)?, ProhibitSendReceive),
        ] {
            let mut guard = QuotaGuard::new(MAILBOX, limits, 5)?;
            let first = guard.observe(usage(100), 0)?;
            assert_eq!(first.tier, expected);
            assert_eq!(first.alert, Some(expected));
            assert_eq!(guard.observe(usage(100), 0)?.alert, None);
        }
        Ok(())
    }

    #[test]
    fn exemptions_preserve_tier_and_all_projections_check_overflow() -> Result<(), Error> {
        let mut guard = guard()?;
        for kind in [DeliveryKind::System, DeliveryKind::NonDeliveryReport] {
            assert_eq!(
                guard.evaluate(MAILBOX, usage(u64::MAX - 1), delivery(kind, 1)),
                Ok(ProhibitSendReceive)
            );
        }
        for operation in [
            delivery(DeliveryKind::Normal, 1),
            delivery(DeliveryKind::System, 1),
            delivery(DeliveryKind::NonDeliveryReport, 1),
            Operation::Send { sent_copy_bytes: 1 },
        ] {
            assert_eq!(
                guard.evaluate(MAILBOX, usage(u64::MAX), operation),
                Err(Error::Quota(QuotaError::UsageOverflow))
            );
        }
        assert_eq!(
            guard.evaluate(MAILBOX, usage(90), delivery(DeliveryKind::Normal, 50)),
            Err(Error::ReceiveProhibited)
        );
        assert_eq!(guard.observe(usage(100), 1)?.alert, Some(IssueWarning));
        Ok(())
    }

    #[test]
    fn foreign_targets_and_rows_cannot_use_exemptions_or_reset_alerts() -> Result<(), Error> {
        let mut guard = guard()?;
        assert_eq!(guard.observe(usage(120), 1)?.alert, Some(ProhibitSend));
        for foreign in [
            Mailbox {
                tenant_id: 8,
                ..MAILBOX
            },
            Mailbox {
                mailbox_id: 12,
                ..MAILBOX
            },
        ] {
            let row = Usage {
                mailbox: foreign,
                used_bytes: 0,
            };
            let exempt = delivery(DeliveryKind::NonDeliveryReport, 200);
            for (target, snapshot) in [(foreign, usage(0)), (MAILBOX, row), (foreign, row)] {
                assert_eq!(
                    guard.evaluate(target, snapshot, exempt),
                    Err(Error::InvalidScope)
                );
            }
            assert_eq!(guard.observe(row, 10), Err(Error::InvalidScope));
        }
        assert_eq!(guard.observe(usage(120), 2)?.alert, None);
        Ok(())
    }

    #[test]
    fn time_errors_do_not_rearm_alerts_or_advance_the_clock() -> Result<(), Error> {
        let mut guard = guard()?;
        assert_eq!(guard.observe(usage(100), -1), Err(Error::InvalidTime));
        assert_eq!(guard.observe(usage(100), 5)?.alert, Some(IssueWarning));
        assert_eq!(guard.observe(usage(0), 4), Err(Error::InvalidTime));
        assert_eq!(guard.observe(usage(100), 5)?.alert, None);
        Ok(())
    }

    #[test]
    fn recovery_rearms_each_level_without_delaying_admission() -> Result<(), Error> {
        let mut guard = guard()?;
        for (used, tier, alert) in [
            (100, IssueWarning, Some(IssueWarning)),
            (95, Normal, None),
            (100, IssueWarning, None),
            (120, ProhibitSend, Some(ProhibitSend)),
            (115, IssueWarning, None),
            (120, ProhibitSend, None),
            (140, ProhibitSendReceive, Some(ProhibitSendReceive)),
            (135, ProhibitSend, None),
            (140, ProhibitSendReceive, None),
            (134, ProhibitSend, None),
            (140, ProhibitSendReceive, Some(ProhibitSendReceive)),
            (114, IssueWarning, None),
            (120, ProhibitSend, Some(ProhibitSend)),
            (94, Normal, None),
            (100, IssueWarning, Some(IssueWarning)),
        ] {
            assert_eq!(
                guard.observe(usage(used), 1)?,
                Observation { tier, alert },
                "usage {used}"
            );
        }
        assert_eq!(
            guard.observe(usage(150), 2)?.alert,
            Some(ProhibitSendReceive)
        );
        assert_eq!(guard.observe(usage(138), 3)?.alert, None);
        assert_eq!(
            guard.evaluate(MAILBOX, usage(138), delivery(DeliveryKind::Normal, 1)),
            Ok(ProhibitSend)
        );
        assert_eq!(guard.observe(usage(119), 4)?.alert, None);
        assert_eq!(
            guard.evaluate(MAILBOX, usage(119), Operation::Send { sent_copy_bytes: 0 }),
            Ok(IssueWarning)
        );
        Ok(())
    }

    #[test]
    fn overlapping_bands_never_latch_an_unreached_tier() -> Result<(), Error> {
        let mut guard = QuotaGuard::new(MAILBOX, quotas(100, 101, 102)?, 5)?;
        assert_eq!(guard.observe(usage(100), 1)?.alert, Some(IssueWarning));
        assert_eq!(guard.observe(usage(99), 2)?.alert, None);
        assert_eq!(guard.observe(usage(101), 3)?.alert, Some(ProhibitSend));
        assert_eq!(
            guard.observe(usage(102), 4)?.alert,
            Some(ProhibitSendReceive)
        );
        assert_eq!(guard.observe(usage(96), 5)?.alert, None);
        assert_eq!(guard.observe(usage(101), 6)?.alert, None);
        assert_eq!(
            guard.observe(usage(102), 7)?.alert,
            Some(ProhibitSendReceive)
        );
        Ok(())
    }

    #[test]
    fn recovery_near_maximum_usage_cannot_wrap_and_reset() -> Result<(), Error> {
        let mut guard = QuotaGuard::new(MAILBOX, quotas(100, 120, u64::MAX)?, 5)?;
        assert_eq!(
            guard.observe(usage(u64::MAX), 0)?.alert,
            Some(ProhibitSendReceive)
        );
        assert_eq!(guard.observe(usage(u64::MAX - 1), 1)?.alert, None);
        assert_eq!(guard.observe(usage(u64::MAX), 2)?.alert, None);
        assert_eq!(guard.observe(usage(u64::MAX - 6), 3)?.alert, None);
        assert_eq!(
            guard.observe(usage(u64::MAX), 4)?.alert,
            Some(ProhibitSendReceive)
        );
        Ok(())
    }
}
