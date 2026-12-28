//! EX13-20 preflight for live messages and mailbox counter changes.
//! Supply trusted, independent snapshots and refresh access on every attempt.
//! Recheck under the reducer's lock. A required preimage must commit with the
//! mutation, or the original must remain intact. History is append-only.

pub use crate::inbox_quota_warn_guard::Tier;

/// The generation pins the owner's current grant to this mailbox.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

/// Resolve from the authenticated principal and live grant, never request IDs.
#[derive(Clone, Copy)]
pub enum Access {
    Active(Binding),
    Revoked,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    UnknownHold,
    Held,
    InvalidLimits,
    InvalidUsage,
    InvalidCounter,
    ProhibitSend,
    ProhibitSendReceive,
}

/// Match the original message, including its partition key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ItemKey {
    pub binding: Binding,
    pub message_id: i64,
    pub received_at_micros: i64,
}

#[derive(Clone, Copy)]
pub struct Holds {
    pub item: ItemKey,
    pub litigation: Option<bool>,
    pub item_held: Option<bool>,
    /// Effective retention protection, including unexpired tags and hold policies.
    pub retention: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Edit,
    AttachmentChange,
    SoftDelete,
    Recover,
    HardPurge,
}

/// Capture the original message, MIME reference and attachments in this folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Capture {
    None,
    Versions,
    Deletions,
}

/// Effective byte limits after resolving mailbox overrides and tenant defaults.
#[derive(Clone, Copy)]
pub struct Limits {
    pub binding: Binding,
    pub issue_warning: i64,
    pub prohibit_send: i64,
    pub prohibit_send_receive: i64,
}

#[derive(Clone, Copy)]
pub struct Daily {
    /// UTC day number since the Unix epoch.
    pub reset_day: i32,
    pub sent_today: i32,
}

#[derive(Clone, Copy)]
pub struct Usage {
    pub binding: Binding,
    pub used_bytes: i64,
    pub daily: Daily,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub projected_bytes: i64,
    pub tier: Tier,
    /// Notify only on a committed upward crossing.
    pub issue_warning: bool,
}

impl Access {
    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        if !matches!(self, Self::Active(live) if live == binding)
            || binding.tenant_id <= 0
            || binding.company_id <= 0
            || binding.mailbox_id <= 0
            || binding.owner_id <= 0
            || binding.generation <= 0
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Check the live message only. Release never permits rewriting captured versions.
    pub fn check_hold(
        self,
        target: ItemKey,
        holds: Holds,
        change: Change,
    ) -> Result<Capture, Denial> {
        self.authorize(target.binding)?;
        if target.message_id <= 0 || target != holds.item {
            return Err(Denial::Forbidden);
        }
        let (Some(litigation), Some(item), Some(retention)) =
            (holds.litigation, holds.item_held, holds.retention)
        else {
            return Err(Denial::UnknownHold);
        };
        if !(litigation || item || retention) {
            return Ok(Capture::None);
        }
        match change {
            Change::HardPurge => Err(Denial::Held),
            Change::SoftDelete => Ok(Capture::Deletions),
            Change::Edit | Change::AttachmentChange | Change::Recover => Ok(Capture::Versions),
        }
    }

    /// Check one atomic counter transition. Supply the proposed absolute daily
    /// counters, including for a reset, and the signed change in mailbox bytes.
    /// A zero delta still checks submission. Cleanup grants no purge authority.
    pub fn check_quota(
        self,
        limits: Limits,
        usage: Usage,
        byte_delta: i64,
        next: Daily,
    ) -> Result<Decision, Denial> {
        self.authorize(usage.binding)?;
        if limits.binding != usage.binding {
            return Err(Denial::Forbidden);
        }
        if limits.issue_warning <= 0
            || limits.issue_warning >= limits.prohibit_send
            || limits.prohibit_send >= limits.prohibit_send_receive
        {
            return Err(Denial::InvalidLimits);
        }
        let old = usage.daily;
        if old.reset_day < 0
            || next.reset_day < old.reset_day
            || old.sent_today < 0
            || next.sent_today < 0
            || (next.reset_day == old.reset_day && next.sent_today < old.sent_today)
        {
            return Err(Denial::InvalidCounter);
        }
        let projected_bytes = usage
            .used_bytes
            .checked_add(byte_delta)
            .ok_or(Denial::InvalidUsage)?;
        if usage.used_bytes < 0 || projected_bytes < 0 {
            return Err(Denial::InvalidUsage);
        }

        let tier = if projected_bytes >= limits.prohibit_send_receive {
            Tier::ProhibitSendReceive
        } else if projected_bytes >= limits.prohibit_send {
            Tier::ProhibitSend
        } else if projected_bytes >= limits.issue_warning {
            Tier::IssueWarning
        } else {
            Tier::Normal
        };
        // A lowered limit must still allow cleanup and a daily reset to zero.
        if byte_delta > 0 && tier == Tier::ProhibitSendReceive {
            return Err(Denial::ProhibitSendReceive);
        }
        let sending = next.sent_today > old.sent_today
            || (next.reset_day > old.reset_day && next.sent_today > 0);
        if sending && tier >= Tier::ProhibitSend {
            return Err(Denial::ProhibitSend);
        }
        Ok(Decision {
            projected_bytes,
            tier,
            issue_warning: usage.used_bytes < limits.issue_warning && tier >= Tier::IssueWarning,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Binding = Binding {
        tenant_id: 1,
        company_id: 2,
        mailbox_id: 3,
        owner_id: 4,
        generation: 5,
    };
    const ACCESS: Access = Access::Active(OWNER);
    const ITEM: ItemKey = ItemKey {
        binding: OWNER,
        message_id: 6,
        received_at_micros: 700,
    };
    const CLEAR: Holds = Holds {
        item: ITEM,
        litigation: Some(false),
        item_held: Some(false),
        retention: Some(false),
    };
    const LIMITS: Limits = Limits {
        binding: OWNER,
        issue_warning: 10,
        prohibit_send: 20,
        prohibit_send_receive: 30,
    };
    const TODAY: Daily = daily(10, 2);

    const fn daily(reset_day: i32, sent_today: i32) -> Daily {
        Daily {
            reset_day,
            sent_today,
        }
    }

    fn usage(used_bytes: i64) -> Usage {
        Usage {
            binding: OWNER,
            used_bytes,
            daily: TODAY,
        }
    }

    #[test]
    fn every_hold_source_fences_purge_and_selects_the_preimage() {
        for mask in 0..8 {
            let holds = Holds {
                litigation: Some(mask & 1 != 0),
                item_held: Some(mask & 2 != 0),
                retention: Some(mask & 4 != 0),
                ..CLEAR
            };
            for (change, held) in [
                (Change::Edit, Ok(Capture::Versions)),
                (Change::AttachmentChange, Ok(Capture::Versions)),
                (Change::Recover, Ok(Capture::Versions)),
                (Change::SoftDelete, Ok(Capture::Deletions)),
                (Change::HardPurge, Err(Denial::Held)),
            ] {
                let expected = if mask == 0 { Ok(Capture::None) } else { held };
                assert_eq!(ACCESS.check_hold(ITEM, holds, change), expected);
            }
        }
    }

    #[test]
    fn incomplete_lookups_never_establish_release() {
        for holds in [
            Holds {
                litigation: None,
                ..CLEAR
            },
            Holds {
                item_held: None,
                ..CLEAR
            },
            Holds {
                retention: None,
                ..CLEAR
            },
        ] {
            for change in [Change::Edit, Change::HardPurge] {
                assert_eq!(
                    ACCESS.check_hold(ITEM, holds, change),
                    Err(Denial::UnknownHold)
                );
            }
        }
    }

    #[test]
    fn hold_evidence_must_match_both_message_keys() {
        for item in [
            ItemKey {
                message_id: 7,
                ..ITEM
            },
            ItemKey {
                received_at_micros: 701,
                ..ITEM
            },
        ] {
            let holds = Holds { item, ..CLEAR };
            assert_eq!(
                ACCESS.check_hold(ITEM, holds, Change::HardPurge),
                Err(Denial::Forbidden)
            );
        }
        let invalid = ItemKey {
            message_id: 0,
            ..ITEM
        };
        let holds = Holds {
            item: invalid,
            ..CLEAR
        };
        assert_eq!(
            ACCESS.check_hold(invalid, holds, Change::Edit),
            Err(Denial::Forbidden)
        );
    }

    fn bindings(value: i64) -> [Binding; 5] {
        [
            Binding {
                tenant_id: value,
                ..OWNER
            },
            Binding {
                company_id: value,
                ..OWNER
            },
            Binding {
                mailbox_id: value,
                ..OWNER
            },
            Binding {
                owner_id: value,
                ..OWNER
            },
            Binding {
                generation: value,
                ..OWNER
            },
        ]
    }

    #[test]
    fn foreign_or_stale_rows_fail_before_policy_details() {
        for binding in bindings(99) {
            let item = ItemKey { binding, ..ITEM };
            let holds = Holds {
                item,
                litigation: None,
                ..CLEAR
            };
            for target in [ITEM, item] {
                assert_eq!(
                    ACCESS.check_hold(target, holds, Change::Edit),
                    Err(Denial::Forbidden)
                );
            }
            let limits = Limits {
                binding,
                issue_warning: 0,
                ..LIMITS
            };
            let foreign = Usage {
                binding,
                ..usage(-1)
            };
            for (policy, row) in [(limits, usage(1)), (LIMITS, foreign), (limits, foreign)] {
                assert_eq!(
                    ACCESS.check_quota(policy, row, 1, TODAY),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn matching_nonpositive_ids_cannot_grant_access() {
        for binding in bindings(0).into_iter().chain(bindings(-1)) {
            let access = Access::Active(binding);
            let item = ItemKey { binding, ..ITEM };
            let holds = Holds { item, ..CLEAR };
            let limits = Limits { binding, ..LIMITS };
            let row = Usage {
                binding,
                ..usage(1)
            };
            assert_eq!(
                access.check_hold(item, holds, Change::HardPurge),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                access.check_quota(limits, row, 1, TODAY),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn revoked_and_unavailable_access_deny_even_cleanup() {
        for access in [Access::Revoked, Access::Unavailable] {
            assert_eq!(
                access.check_hold(ITEM, CLEAR, Change::HardPurge),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                access.check_quota(LIMITS, usage(40), -1, TODAY),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn limits_must_be_positive_and_strictly_increasing() {
        for (issue_warning, prohibit_send, prohibit_send_receive) in [
            (-1, 2, 3),
            (0, 2, 3),
            (1, 1, 3),
            (2, 1, 3),
            (1, 2, 2),
            (1, 3, 2),
        ] {
            let limits = Limits {
                issue_warning,
                prohibit_send,
                prohibit_send_receive,
                ..LIMITS
            };
            assert_eq!(
                ACCESS.check_quota(limits, usage(0), 0, TODAY),
                Err(Denial::InvalidLimits)
            );
        }
    }

    #[test]
    fn projected_tiers_are_inclusive_and_warnings_only_fire_on_crossing() {
        for (used, delta, tier, issue_warning) in [
            (0, 9, Tier::Normal, false),
            (9, 1, Tier::IssueWarning, true),
            (10, 9, Tier::IssueWarning, false),
            (9, 11, Tier::ProhibitSend, true),
            (19, 1, Tier::ProhibitSend, false),
            (20, 9, Tier::ProhibitSend, false),
            (30, 0, Tier::ProhibitSendReceive, false),
            (40, -10, Tier::ProhibitSendReceive, false),
            (30, -20, Tier::IssueWarning, false),
            (10, -10, Tier::Normal, false),
        ] {
            assert_eq!(
                ACCESS.check_quota(LIMITS, usage(used), delta, TODAY),
                Ok(Decision {
                    projected_bytes: used + delta,
                    tier,
                    issue_warning
                })
            );
        }
    }

    #[test]
    fn growth_reaching_receive_limit_wins_even_on_a_send() {
        for (used, delta) in [(29, 1), (0, 31), (30, 1)] {
            for next in [TODAY, daily(10, 3)] {
                assert_eq!(
                    ACCESS.check_quota(LIMITS, usage(used), delta, next),
                    Err(Denial::ProhibitSendReceive)
                );
            }
        }
    }

    #[test]
    fn send_checks_projected_usage_with_or_without_a_sent_copy() {
        for next in [daily(10, 3), daily(11, 1), daily(11, 2), daily(15, 3)] {
            assert!(ACCESS.check_quota(LIMITS, usage(18), 1, next).is_ok());
            for (used, delta) in [(19, 1), (20, 0), (30, 0), (32, -1)] {
                assert_eq!(
                    ACCESS.check_quota(LIMITS, usage(used), delta, next),
                    Err(Denial::ProhibitSend)
                );
            }
        }
    }

    #[test]
    fn zero_reset_is_allowed_but_never_unblocks_the_following_send() {
        let reset = daily(11, 0);
        for used in [20, 30, 40] {
            assert!(ACCESS.check_quota(LIMITS, usage(used), 0, reset).is_ok());
            let row = Usage {
                daily: reset,
                ..usage(used)
            };
            assert_eq!(
                ACCESS.check_quota(LIMITS, row, 0, daily(11, 1)),
                Err(Denial::ProhibitSend)
            );
        }
    }

    #[test]
    fn rejects_negative_or_regressing_counters() {
        for (old, next) in [
            (daily(-1, 0), TODAY),
            (daily(10, -1), TODAY),
            (TODAY, daily(9, 3)),
            (TODAY, daily(10, 1)),
            (TODAY, daily(11, -1)),
        ] {
            let row = Usage {
                daily: old,
                ..usage(0)
            };
            assert_eq!(
                ACCESS.check_quota(LIMITS, row, 0, next),
                Err(Denial::InvalidCounter)
            );
        }
    }

    #[test]
    fn invalid_bytes_cannot_wrap_or_be_repaired_by_a_delta() {
        for (used, delta) in [(-1, 2), (1, -2), (0, i64::MIN), (i64::MAX, 1)] {
            assert_eq!(
                ACCESS.check_quota(LIMITS, usage(used), delta, TODAY),
                Err(Denial::InvalidUsage)
            );
        }
    }
}
