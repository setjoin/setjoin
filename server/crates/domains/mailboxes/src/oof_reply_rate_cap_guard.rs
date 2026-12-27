//! Final in-memory reservation after OOF schedule and audience checks. Share
//! one guard per authorized mailbox generation across retries and deliveries.
//! Start empty only with known zero usage. Durable enforcement requires the
//! caller to serialize reservations, lifecycle changes and enqueue.
//!
//! Supply the SMTP reverse path and every unfolded field, including duplicates.
//! Dispatch only on success, using the null reverse path and Auto-Submitted
//! marker from `crate::oof_engine::AutoReply`. An uncertain send still spends the slot.
#![forbid(unsafe_code)]

use crate::mailbox_alias_limit_guard::MAX_ALIASES;
use crate::oof_engine::Incoming;
pub use crate::oof_external_scope_guard::Binding;
use crate::oof_suppression_ledger::{LedgerError, OofScope, OofSuppressionLedger};
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::{
    validate_unfolded_value, MAX_FIELDS, MAX_FIELD_BYTES,
};
use std::collections::VecDeque;

const DAY: i64 = 86_400;
const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.
const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_DAILY_REPLIES: usize = 10_000;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Positive inclusive cap over the preceding 24 hours.
    pub daily_cap: usize,
    /// Complete directory inventory, primary address followed by all aliases.
    pub mailbox_addresses: &'a [&'a str],
}

/// Preserve positive lifecycle evidence even when other reads fail.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub locked: Option<bool>,
    pub revoked: Option<bool>,
    pub active: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    SelfSend,
    DailyCap,
    Ledger(LedgerError),
}

struct Session {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    direct: bool,
}

impl Session {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.owner != self.user
            || self.mailbox != binding.mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct OofReplyRateCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    senders: OofSuppressionLedger,
    daily: VecDeque<i64>,
}

fn scope(binding: Binding) -> OofScope {
    OofScope {
        mailbox_id: binding.mailbox_id,
        oof_epoch: binding.generation.0,
    }
}

impl OofReplyRateCapGuard {
    /// Keep a dedicated random key and a fixed sender window for the binding.
    /// The ledger bounds both window and capacity and never evicts live keys.
    pub fn new(
        binding: Binding,
        key: &[u8; 32],
        window_secs: i64,
        max_senders: usize,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        let senders = OofSuppressionLedger::new(scope(binding), key, window_secs, max_senders)
            .map_err(|_| Denial::InvalidPolicy)?;
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            senders,
            daily: VecDeque::new(),
        })
    }

    /// Observe trusted evidence without a clock, policy or usable session.
    /// Clearance cannot erase a fence. Stronger evidence upgrades the reason.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.locked == Some(true), Denial::Locked),
            (live.revoked == Some(true), Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply fresh sealed owner principals and nondecreasing UTC Unix seconds.
    /// No address, header or reply content is returned or retained.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        message: &Incoming<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.reserve_with(live, message, now, || Session {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            owner: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
        })
    }

    fn reserve_with(
        &mut self,
        live: &Snapshot<'_>,
        message: &Incoming<'_>,
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        session().require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let expiry = now.checked_add(DAY).ok_or(Denial::InvalidTime)?;
        if !live.active
            || live.hold != Some(Hold::None)
            || live.locked != Some(false)
            || live.revoked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        let sender = envelope_address(message.reverse_path)
            .ok_or(Denial::Ledger(LedgerError::InvalidReversePath))?;
        if policy
            .mailbox_addresses
            .iter()
            .any(|a| a.eq_ignore_ascii_case(sender))
        {
            return Err(Denial::SelfSend);
        }
        check_header_text(message.headers).map_err(Denial::Ledger)?;

        // Stage the daily charge before reserving a sender. Don't discard
        // history on a loop header or leave a sender charged on a full day.
        let expired = self.daily.partition_point(|&until| until <= now);
        let used = self
            .daily
            .len()
            .checked_sub(expired)
            .ok_or(Denial::InvalidTime)?;
        if used >= policy.daily_cap {
            return Err(Denial::DailyCap);
        }
        if expired == 0 {
            self.daily
                .try_reserve(1)
                .map_err(|_| Denial::Ledger(LedgerError::AllocationFailed))?;
        }
        // The ledger checks all loop fields, hashes the ASCII-lowercased
        // envelope, and reclaims expired sender keys before testing capacity.
        let result = self.senders.reserve(scope(self.binding), now, message);
        // Keep the clock aligned even when reclaiming expired keys did not
        // leave room for this sender. Loop suppressions never reach that step.
        if matches!(
            result,
            Ok(())
                | Err(LedgerError::AlreadyReplied
                    | LedgerError::CapacityReached
                    | LedgerError::AllocationFailed)
        ) {
            self.last_now = now;
        }
        result.map_err(Denial::Ledger)?;
        for _ in 0..expired {
            self.daily.pop_front();
        }
        self.daily.push_back(expiry);
        Ok(())
    }
}

impl Policy<'_> {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_DAILY_REPLIES).contains(&self.daily_cap)
            || !(1..=MAX_ALIASES + 1).contains(&self.mailbox_addresses.len())
            || !self.mailbox_addresses.iter().all(|a| valid_address(a))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn envelope_address(path: &str) -> Option<&str> {
    if path.len() > 256 {
        return None;
    }
    let path = path.trim_matches(' ');
    let address = match path.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => path,
    };
    valid_address(address).then_some(address)
}

// Use the same bare dot-atom subset on both sides of self comparison.
fn valid_address(address: &str) -> bool {
    if address.len() > 254 {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
    {
        return false;
    }
    // As in mailbox_alias_limit_guard, use authz's url::Host parser after
    // excluding numeric endings, including shortened, octal and hex IPv4.
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    if last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    let mut url = String::new();
    if url.try_reserve("https://".len() + 253).is_err() {
        return false;
    }
    url.push_str("https://");
    url.push_str(domain);
    setjoin_authz::ssrf::valid_url(&url)
}

// Bound the extra pass independently. Leave duplicate detection and RFC
// 3834 keyword/parameter handling to the shared suppression ledger.
fn check_header_text(headers: &[(&str, &str)]) -> Result<(), LedgerError> {
    if headers.len() > MAX_FIELDS {
        return Err(LedgerError::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    for &(name, value) in headers {
        let size = name
            .len()
            .checked_add(value.len())
            .filter(|&n| n <= MAX_FIELD_BYTES)
            .ok_or(LedgerError::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(size)
            .ok_or(LedgerError::InvalidHeaders)?;
        let tokens = name.eq_ignore_ascii_case("Precedence")
            || name.eq_ignore_ascii_case("X-Auto-Response-Suppress");
        if validate_unfolded_value(value).is_err()
            || value.chars().any(|c| !c.is_ascii() && c.is_whitespace())
            || (tokens
                && (!value.bytes().any(|b| b.is_ascii_alphanumeric())
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_ \t,;()".contains(&b))))
        {
            return Err(LedgerError::InvalidHeaders);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;
    use crate::oof_engine::SenderKind;
    use crate::oof_suppression_ledger::{MAX_ENTRIES, MAX_TTL_SECS};

    const KEY: [u8; 32] = [7; 32];
    const FIRST: &str = "first@example.net";
    const SECOND: &str = "second@example.net";
    const THIRD: &str = "third@example.net";

    fn snapshot(cap: usize) -> Snapshot<'static> {
        Snapshot {
            binding: Binding {
                tenant_id: 3,
                mailbox_id: MailboxId::new(5).unwrap(),
                actor_id: ActorId::new(7).unwrap(),
                generation: Generation(2),
            },
            hold: Some(Hold::None),
            locked: Some(false),
            revoked: Some(false),
            active: true,
            policy: Some(Policy {
                tenant_id: 3,
                daily_cap: cap,
                mailbox_addresses: &["owner@example.org", "alias@example.org"],
            }),
        }
    }

    fn session() -> Session {
        let b = snapshot(1).binding;
        Session {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            owner: (b.actor_id, b.generation),
            mailbox: b.mailbox_id,
            direct: true,
        }
    }

    fn incoming(reverse_path: &str) -> Incoming<'_> {
        Incoming {
            reverse_path,
            headers: &[],
            sender_kind: SenderKind::UnknownExternal,
        }
    }

    #[test]
    fn invalid_binding_key_window_or_capacity_cannot_start_a_guard() {
        let b = snapshot(1).binding;
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                OofReplyRateCapGuard::new(invalid, &KEY, 10, 1),
                Err(InvalidScope)
            ));
        }
        for (key, window, capacity) in [
            ([0; 32], 10, 1),
            (KEY, 0, 1),
            (KEY, MAX_TTL_SECS + 1, 1),
            (KEY, 10, 0),
            (KEY, 10, MAX_ENTRIES + 1),
        ] {
            assert!(matches!(
                OofReplyRateCapGuard::new(b, &key, window, capacity),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn only_matching_evidence_can_set_or_reveal_a_fence() -> Result<(), Denial> {
        let live = snapshot(1);
        let b = live.binding;
        let mut guard = OofReplyRateCapGuard::new(b, &KEY, 10, 1)?;
        for binding in [
            Binding { tenant_id: 4, ..b },
            Binding {
                mailbox_id: MailboxId::new(6).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(3),
                ..b
            },
            Binding {
                actor_id: ActorId::new(8).unwrap(),
                ..b
            },
        ] {
            let foreign = Snapshot {
                binding,
                hold: Some(Hold::Discovery),
                ..live
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidScope));
        }
        guard.observe(&live)?;
        let revoked = Snapshot {
            revoked: Some(true),
            active: false,
            policy: None,
            ..live
        };
        assert_eq!(guard.observe(&revoked), Err(Revoked));
        let foreign = Snapshot {
            binding: Binding { tenant_id: 4, ..b },
            ..live
        };
        assert_eq!(guard.observe(&foreign), Err(InvalidScope));
        assert_eq!(guard.observe(&live), Err(Revoked));
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        assert_eq!(guard.observe(&locked), Err(Locked));
        assert_eq!(guard.observe(&revoked), Err(Locked));
        let held = Snapshot {
            hold: Some(Hold::Litigation),
            ..locked
        };
        assert_eq!(guard.observe(&held), Err(LegalHold));
        assert_eq!(guard.observe(&live), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_incomplete_policy() -> Result<(), Denial> {
        let live = snapshot(1);
        for (hold, locked, reason) in [
            (None, None, Revoked),
            (None, Some(true), Locked),
            (Some(Hold::Discovery), Some(true), LegalHold),
        ] {
            let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 10, 1)?;
            let fenced = Snapshot {
                hold,
                locked,
                revoked: Some(true),
                active: false,
                policy: None,
                ..live
            };
            for (state, now) in [(&fenced, i64::MAX), (&live, -1), (&live, 0)] {
                assert_eq!(
                    guard.reserve_with(state, &incoming("<>"), now, || panic!("early auth")),
                    Err(reason)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn direct_owner_and_complete_live_evidence_are_required() -> Result<(), Denial> {
        let live = snapshot(1);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 10, 1)?;
        let msg = incoming(FIRST);
        for denied in [
            Session {
                domain: None,
                ..session()
            },
            Session {
                domain: Some(4),
                ..session()
            },
            Session {
                direct: false,
                ..session()
            },
            Session {
                user: (live.binding.actor_id, Generation(0)),
                ..session()
            },
            Session {
                owner: (ActorId::new(8).unwrap(), Generation(2)),
                ..session()
            },
            Session {
                mailbox: MailboxId::new(6).unwrap(),
                ..session()
            },
        ] {
            assert_eq!(
                guard.reserve_with(&live, &msg, 50, || denied),
                Err(Forbidden)
            );
        }
        for incomplete in [
            Snapshot {
                active: false,
                ..live
            },
            Snapshot { hold: None, ..live },
            Snapshot {
                locked: None,
                ..live
            },
            Snapshot {
                revoked: None,
                ..live
            },
        ] {
            assert_eq!(
                guard.reserve_with(&incomplete, &msg, 50, session),
                Err(Unavailable)
            );
        }
        guard.reserve_with(&live, &msg, 0, session)
    }

    #[test]
    fn invalid_policy_and_clock_cannot_age_out_history() -> Result<(), Denial> {
        let live = snapshot(MAX_DAILY_REPLIES);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 10, 1)?;
        let msg = incoming(FIRST);
        guard.reserve_with(&live, &msg, 5, session)?;
        let p = live.policy.unwrap();
        for policy in [
            None,
            Some(Policy { daily_cap: 0, ..p }),
            Some(Policy {
                daily_cap: MAX_DAILY_REPLIES + 1,
                ..p
            }),
            Some(Policy { tenant_id: 4, ..p }),
            Some(Policy {
                mailbox_addresses: &[],
                ..p
            }),
            Some(Policy {
                mailbox_addresses: &[FIRST, "bad"],
                ..p
            }),
            Some(Policy {
                mailbox_addresses: &[FIRST; MAX_ALIASES + 2],
                ..p
            }),
        ] {
            let invalid = Snapshot { policy, ..live };
            assert_eq!(
                guard.reserve_with(&invalid, &msg, MAX_TIME, session),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX, MAX_TIME + 1] {
            assert_eq!(
                guard.reserve_with(&live, &msg, now, session),
                Err(InvalidTime)
            );
        }
        assert_eq!(guard.last_now, 5);
        assert_eq!(guard.daily.len(), 1);
        assert_eq!(
            guard.reserve_with(&live, &msg, 6, session),
            Err(Ledger(LedgerError::AlreadyReplied))
        );
        guard.reserve_with(&live, &msg, 15, session)
    }

    #[test]
    fn only_valid_non_self_reverse_paths_can_spend_a_slot() -> Result<(), Denial> {
        let live = snapshot(1);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, DAY, 1)?;
        for path in [
            "",
            "<>",
            " <> ",
            "< >",
            "a..b@example.org",
            "a@-bad.org",
            "a@0300.0.2.1",
            "a@0xC0.0x02",
            "a@192.1",
            "a@xn--.test",
            "a@host.test\r\n",
            "\tfirst@example.net",
            "a\u{3164}@example.org",
            "<first@example.net",
            &" ".repeat(257),
        ] {
            let msg = Incoming {
                headers: &[("From", FIRST), ("Reply-To", FIRST)],
                ..incoming(path)
            };
            assert_eq!(
                guard.reserve_with(&live, &msg, 0, session),
                Err(Ledger(LedgerError::InvalidReversePath))
            );
        }
        for path in ["OWNER@EXAMPLE.org", " <Alias@Example.ORG> "] {
            assert_eq!(
                guard.reserve_with(&live, &incoming(path), 0, session),
                Err(SelfSend)
            );
        }
        guard.reserve_with(&live, &incoming(FIRST), 0, session)
    }

    #[test]
    fn repeated_and_ambiguous_loop_fields_never_spend_budget() -> Result<(), Denial> {
        use LedgerError::{AutoSubmitted, InvalidHeaders, MailingList, ResponseSuppressed};
        let live = snapshot(1);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, DAY, 1)?;
        for (field, reason) in [
            (("auto-submitted", "auto-generated"), AutoSubmitted),
            (("Auto-Submitted", "auto-replied"), AutoSubmitted),
            (("Auto-Submitted", "no; x=y, auto-replied"), AutoSubmitted),
            (("Auto-Submitted", ""), AutoSubmitted),
            (("Precedence", "normal, BuLK"), MailingList),
            (("precedence", "junk (digest)"), MailingList),
            (("PRECEDENCE", "normal\tlist"), MailingList),
            (("Precedence", "\"bulk\""), InvalidHeaders),
            (("List-ID", ""), MailingList),
            (("X-Auto-Response-Suppress", "DR, OOF"), ResponseSuppressed),
        ] {
            let msg = Incoming {
                headers: &[
                    ("Subject", "private subject"),
                    ("Precedence", "normal"),
                    field,
                ],
                ..incoming(FIRST)
            };
            let result = guard.reserve_with(&live, &msg, 0, session);
            assert_eq!(result, Err(Ledger(reason)));
            let diagnostic = format!("{result:?}");
            assert!(!diagnostic.contains(FIRST) && !diagnostic.contains("private subject"));
        }
        for repeated in ["NO", "auto-replied"] {
            let msg = Incoming {
                headers: &[("Auto-Submitted", "no"), ("AUTO-SUBMITTED", repeated)],
                ..incoming(FIRST)
            };
            assert_eq!(
                guard.reserve_with(&live, &msg, 0, session),
                Err(Ledger(AutoSubmitted))
            );
        }
        let manual = Incoming {
            headers: &[
                ("Subject", "one\ttwo"),
                ("Auto-Submitted", "\tNo ; x=y"),
                ("Precedence", "normal"),
            ],
            ..incoming(FIRST)
        };
        guard.reserve_with(&live, &manual, 0, session)
    }

    #[test]
    fn unfolded_fields_are_bounded_and_reject_invisible_text() {
        let invalid = Err(LedgerError::InvalidHeaders);
        for value in [
            "\r",
            "\n",
            "\x0c",
            "\u{85}",
            "\u{a0}",
            "\u{200b}",
            "\u{202e}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            &"a".repeat(MAX_FIELD_BYTES),
        ] {
            assert_eq!(check_header_text(&[("Subject", value)]), invalid);
        }
        assert_eq!(check_header_text(&[("X", ""); MAX_FIELDS + 1]), invalid);
        let field = "x".repeat(MAX_FIELD_BYTES - 1);
        assert_eq!(check_header_text(&[("X", field.as_str()); 5]), invalid);
    }

    #[test]
    fn loop_fields_cannot_expire_either_reservation() -> Result<(), Denial> {
        let live = snapshot(2);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 10, 2)?;
        guard.reserve_with(&live, &incoming(FIRST), 1, session)?;
        let automated = Incoming {
            headers: &[("Auto-Submitted", "auto-replied")],
            ..incoming(SECOND)
        };
        assert_eq!(
            guard.reserve_with(&live, &automated, MAX_TIME, session),
            Err(Ledger(LedgerError::AutoSubmitted))
        );
        assert_eq!(guard.last_now, 1);
        assert_eq!(guard.daily.len(), 1);
        assert_eq!(
            guard.reserve_with(&live, &incoming(FIRST), 2, session),
            Err(Ledger(LedgerError::AlreadyReplied))
        );
        guard.reserve_with(&live, &incoming(SECOND), 2, session)?;
        assert_eq!(
            guard.reserve_with(&live, &incoming(THIRD), 11, session),
            Err(DailyCap)
        );
        Ok(())
    }

    #[test]
    fn sender_deadlines_reclaim_capacity_without_extending_retries() -> Result<(), Denial> {
        let live = snapshot(3);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 10, 2)?;
        guard.reserve_with(&live, &incoming(FIRST), 0, session)?;
        guard.reserve_with(&live, &incoming(SECOND), 2, session)?;
        let retry = incoming(" <FIRST@Example.NET> ");
        assert_eq!(
            guard.reserve_with(&live, &retry, 8, session),
            Err(Ledger(LedgerError::AlreadyReplied))
        );
        assert_eq!(
            guard.reserve_with(&live, &incoming(THIRD), 9, session),
            Err(Ledger(LedgerError::CapacityReached))
        );
        guard.reserve_with(&live, &incoming(THIRD), 10, session)?;
        assert_eq!(guard.daily.len(), 3);
        Ok(())
    }

    #[test]
    fn rolling_day_counts_repeats_across_midnight_and_live_cap_changes() -> Result<(), Denial> {
        let live = snapshot(2);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, 2, 2)?;
        guard.reserve_with(&live, &incoming(FIRST), DAY - 1, session)?;
        assert_eq!(
            guard.reserve_with(&snapshot(1), &incoming(SECOND), DAY, session),
            Err(DailyCap)
        );
        guard.reserve_with(&live, &incoming(FIRST), DAY + 1, session)?;
        assert_eq!(
            guard.reserve_with(&live, &incoming(SECOND), 2 * DAY - 2, session),
            Err(DailyCap)
        );
        guard.reserve_with(&live, &incoming(SECOND), 2 * DAY - 1, session)?;
        assert_eq!(
            guard.reserve_with(&live, &incoming(THIRD), 2 * DAY, session),
            Err(DailyCap)
        );
        guard.reserve_with(&live, &incoming(THIRD), 2 * DAY + 1, session)
    }

    #[test]
    fn daily_expiry_never_clears_a_longer_sender_window() -> Result<(), Denial> {
        let live = snapshot(1);
        let mut guard = OofReplyRateCapGuard::new(live.binding, &KEY, DAY * 2, 2)?;
        guard.reserve_with(&live, &incoming(FIRST), 0, session)?;
        assert_eq!(
            guard.reserve_with(&live, &incoming(FIRST), DAY, session),
            Err(Ledger(LedgerError::AlreadyReplied))
        );
        guard.reserve_with(&live, &incoming(SECOND), DAY, session)?;
        guard.reserve_with(&live, &incoming(FIRST), DAY * 2, session)
    }
}
