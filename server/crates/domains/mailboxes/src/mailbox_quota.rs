//! Evaluate projected byte usage independently for each mailbox store.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    Primary,
    InPlaceArchive,
    RecoverableItems,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Allow,
    Warn,
    DenySend,
    DenyAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    InvalidThresholdOrder,
    UsageOverflow,
}

/// Inclusive byte limits for one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    issue_warning: u64,
    prohibit_send: u64,
    prohibit_send_receive: u64,
}

impl Thresholds {
    pub fn new(
        issue_warning: u64,
        prohibit_send: u64,
        prohibit_send_receive: u64,
    ) -> Result<Self, QuotaError> {
        if issue_warning > prohibit_send || prohibit_send > prohibit_send_receive {
            return Err(QuotaError::InvalidThresholdOrder);
        }
        Ok(Self {
            issue_warning,
            prohibit_send,
            prohibit_send_receive,
        })
    }

    fn disposition(self, projected_bytes: u64) -> Disposition {
        if projected_bytes >= self.prohibit_send_receive {
            Disposition::DenyAll
        } else if projected_bytes >= self.prohibit_send {
            Disposition::DenySend
        } else if projected_bytes >= self.issue_warning {
            Disposition::Warn
        } else {
            Disposition::Allow
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxQuotas {
    pub primary: Thresholds,
    pub in_place_archive: Thresholds,
    pub recoverable_items: Thresholds,
}

impl MailboxQuotas {
    /// Supply usage for the selected store only. The strictest limit reached
    /// by the projected total wins, including when multiple limits coincide.
    pub fn evaluate(
        &self,
        store: Store,
        used_bytes: u64,
        incoming_bytes: u64,
    ) -> Result<Disposition, QuotaError> {
        let thresholds = match store {
            Store::Primary => self.primary,
            Store::InPlaceArchive => self.in_place_archive,
            Store::RecoverableItems => self.recoverable_items,
        };
        let projected = used_bytes
            .checked_add(incoming_bytes)
            .ok_or(QuotaError::UsageOverflow)?;
        Ok(thresholds.disposition(projected))
    }
}

#[cfg(test)]
mod tests {
    use super::{Disposition::*, MailboxQuotas, QuotaError, Store, Thresholds};

    #[test]
    fn rejects_either_inverted_pair() {
        for limits in [Thresholds::new(11, 10, 20), Thresholds::new(10, 21, 20)] {
            assert_eq!(limits, Err(QuotaError::InvalidThresholdOrder));
        }
    }

    #[test]
    fn applies_inclusive_limits_to_projected_usage_per_store() -> Result<(), QuotaError> {
        let quotas = MailboxQuotas {
            primary: Thresholds::new(10, 20, 30)?,
            in_place_archive: Thresholds::new(40, 50, 60)?,
            recoverable_items: Thresholds::new(70, 80, 90)?,
        };
        for (store, used) in [
            (Store::Primary, 9),
            (Store::InPlaceArchive, 39),
            (Store::RecoverableItems, 69),
        ] {
            for (incoming, expected) in [
                (0, Allow),
                (1, Warn),
                (10, Warn),
                (11, DenySend),
                (20, DenySend),
                (21, DenyAll),
                (100, DenyAll),
            ] {
                assert_eq!(
                    quotas.evaluate(store, used, incoming),
                    Ok(expected),
                    "{store:?} with {incoming} incoming bytes"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn equal_limits_apply_the_strictest_disposition() -> Result<(), QuotaError> {
        assert_eq!(Thresholds::new(10, 10, 20)?.disposition(10), DenySend);
        assert_eq!(Thresholds::new(10, 20, 20)?.disposition(20), DenyAll);
        assert_eq!(Thresholds::new(0, 0, 0)?.disposition(0), DenyAll);
        Ok(())
    }

    #[test]
    fn distinguishes_maximum_usage_from_overflow() -> Result<(), QuotaError> {
        let limits = Thresholds::new(10, 20, u64::MAX)?;
        let quotas = MailboxQuotas {
            primary: limits,
            in_place_archive: limits,
            recoverable_items: limits,
        };
        assert_eq!(
            quotas.evaluate(Store::Primary, u64::MAX - 1, 1),
            Ok(DenyAll)
        );
        assert_eq!(
            quotas.evaluate(Store::Primary, u64::MAX, 1),
            Err(QuotaError::UsageOverflow)
        );
        Ok(())
    }
}
