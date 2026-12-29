//! In-memory OOF history. Keep one ledger per mailbox across deliveries.
//! The caller checks the active window, self-send, audience and delivery policy
//! first. Only the trusted settings owner advances the epoch. A body edit or
//! a delivery retry must keep the current epoch.
#![forbid(unsafe_code)]

use crate::oof_engine::Incoming;
use ring::hmac;
use setjoin_contracts::ids::MailboxId;
use std::collections::{HashSet, VecDeque};

pub const MAX_ENTRIES: usize = 65_536;
pub const MAX_TTL_SECS: i64 = 366 * 86_400;
const MAX_HEADERS: usize = 256;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_ADDRESS_BYTES: usize = 254;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OofScope {
    pub mailbox_id: MailboxId,
    /// Positive, monotonically increasing generation of the OOF window.
    pub oof_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerError {
    InvalidConfig,
    ScopeMismatch,
    InvalidTime,
    InvalidReversePath,
    InvalidHeaders,
    AutoSubmitted,
    MailingList,
    ResponseSuppressed,
    AlreadyReplied,
    CapacityReached,
    AllocationFailed,
    DigestFailed,
}

type SenderDigest = [u8; 32];

/// Fixed TTL and nondecreasing time keep deadlines in insertion order.
/// The set and queue expire in lockstep without retaining sender addresses.
pub struct OofSuppressionLedger {
    scope: OofScope,
    key: hmac::Key,
    ttl_secs: i64,
    max_entries: usize,
    last_now: i64,
    live: HashSet<SenderDigest>,
    deadlines: VecDeque<(i64, SenderDigest)>,
}

impl OofSuppressionLedger {
    /// Supply a dedicated random key. Never replace the ledger or rotate the
    /// key mid-window as doing so would discard live suppression history.
    pub fn new(
        scope: OofScope,
        key: &[u8; 32],
        ttl_secs: i64,
        max_entries: usize,
    ) -> Result<Self, LedgerError> {
        if scope.oof_epoch == 0
            || key == &[0; 32]
            || !(1..=MAX_TTL_SECS).contains(&ttl_secs)
            || !(1..=MAX_ENTRIES).contains(&max_entries)
        {
            return Err(LedgerError::InvalidConfig);
        }
        Ok(Self {
            scope,
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            ttl_secs,
            max_entries,
            last_now: 0,
            live: HashSet::new(),
            deadlines: VecDeque::new(),
        })
    }

    /// Reapplying the current settings preserves all deadlines. Delayed
    /// settings updates cannot roll back the epoch and reopen a reply loop.
    pub fn advance_epoch(&mut self, next: OofScope) -> Result<(), LedgerError> {
        if next.mailbox_id != self.scope.mailbox_id || next.oof_epoch < self.scope.oof_epoch {
            return Err(LedgerError::ScopeMismatch);
        }
        if next != self.scope {
            self.live.clear();
            self.deadlines.clear();
            self.scope = next;
        }
        Ok(())
    }

    /// Reserve before dispatch, including when the eventual send outcome is
    /// unknown. Only success permits a reply. Use trusted UTC Unix seconds and
    /// all unfolded fields, preserving duplicates. Retries never extend TTL.
    pub fn reserve(
        &mut self,
        scope: OofScope,
        now: i64,
        message: &Incoming<'_>,
    ) -> Result<(), LedgerError> {
        if scope != self.scope {
            return Err(LedgerError::ScopeMismatch);
        }
        if now < self.last_now {
            return Err(LedgerError::InvalidTime);
        }
        let deadline = now
            .checked_add(self.ttl_secs)
            .ok_or(LedgerError::InvalidTime)?;
        let sender = sender_address(message.reverse_path).ok_or(LedgerError::InvalidReversePath)?;
        check_headers(message.headers)?;
        let digest = self.sender_digest(sender)?;

        self.last_now = now;
        while let Some(&(expires, expired)) = self.deadlines.front() {
            if expires > now {
                break;
            }
            self.deadlines.pop_front();
            self.live.remove(&expired);
        }
        if self.live.contains(&digest) {
            return Err(LedgerError::AlreadyReplied);
        }
        if self.live.len() >= self.max_entries {
            return Err(LedgerError::CapacityReached);
        }
        // Reserve both allocations before publishing either half of the entry.
        self.live
            .try_reserve(1)
            .map_err(|_| LedgerError::AllocationFailed)?;
        self.deadlines
            .try_reserve(1)
            .map_err(|_| LedgerError::AllocationFailed)?;
        self.live.insert(digest);
        self.deadlines.push_back((deadline, digest));
        Ok(())
    }

    fn sender_digest(&self, sender: &str) -> Result<SenderDigest, LedgerError> {
        let mut buffer = [0; MAX_ADDRESS_BYTES];
        let canonical = buffer
            .get_mut(..sender.len())
            .ok_or(LedgerError::InvalidReversePath)?;
        canonical.copy_from_slice(sender.as_bytes());
        canonical.make_ascii_lowercase();

        let mut mac = hmac::Context::with_key(&self.key);
        mac.update(b"setjoin/oof/sender/v1\0");
        mac.update(&self.scope.mailbox_id.get().to_be_bytes());
        mac.update(&self.scope.oof_epoch.to_be_bytes());
        mac.update(canonical);
        mac.sign()
            .as_ref()
            .try_into()
            .map_err(|_| LedgerError::DigestFailed)
    }
}

// Accept only a bare or bracketed ASCII dot-atom SMTP envelope address.
// Never fall back to a message header, including for a null reverse path.
fn sender_address(path: &str) -> Option<&str> {
    if path.len() > 256 {
        return None;
    }
    let path = path.trim_matches([' ', '\t']);
    let address = match path.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => path,
    };
    let (local, domain) = address.split_once('@')?;
    if address.len() > MAX_ADDRESS_BYTES
        || local.len() > 64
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
        return None;
    }
    Some(address)
}

fn check_headers(headers: &[(&str, &str)]) -> Result<(), LedgerError> {
    if headers.len() > MAX_HEADERS {
        return Err(LedgerError::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto = false;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|left| left.checked_sub(value.len()))
            .ok_or(LedgerError::InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value
                .chars()
                .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(LedgerError::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto || !explicitly_manual(value) {
                return Err(LedgerError::AutoSubmitted);
            }
            seen_auto = true;
        } else if name
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("List-"))
            || name.eq_ignore_ascii_case("Mailing-List")
            || name.eq_ignore_ascii_case("X-Mailing-List")
            || (name.eq_ignore_ascii_case("Precedence")
                && has_token(value, &["bulk", "list", "junk", "auto_reply"]))
        {
            return Err(LedgerError::MailingList);
        } else if name.eq_ignore_ascii_case("X-Auto-Response-Suppress")
            && has_token(value, &["All", "OOF", "AutoReply"])
        {
            return Err(LedgerError::ResponseSuppressed);
        }
    }
    Ok(())
}

// Accept RFC 3834 "no" with simple token parameters. Suppress ambiguous
// syntax, including coalesced duplicate values such as "no; x=y, auto-replied".
pub(super) fn explicitly_manual(value: &str) -> bool {
    fn token(value: &str) -> bool {
        let value = value.trim_matches([' ', '\t']);
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_graphic() && !br#"()<>@,;:\"/[]?="#.contains(&b))
    }
    let mut parts = value.split(';');
    parts
        .next()
        .is_some_and(|v| v.trim_matches([' ', '\t']).eq_ignore_ascii_case("no"))
        && parts.all(|part| {
            part.split_once('=')
                .is_some_and(|(k, v)| token(k) && token(v))
        })
}

fn has_token(value: &str, tokens: &[&str]) -> bool {
    value
        .split([',', ';', ' ', '\t', '(', ')'])
        .any(|part| tokens.iter().any(|token| part.eq_ignore_ascii_case(token)))
}

#[cfg(test)]
mod tests {
    use super::LedgerError::*;
    use super::*;
    use crate::oof_engine::{AutoReply, SenderKind};

    const KEY: [u8; 32] = [7; 32];
    const FIRST: &str = "first@example.org";

    fn scope(id: i64, oof_epoch: u64) -> OofScope {
        OofScope {
            mailbox_id: MailboxId::new(id).expect("positive fixture ID"),
            oof_epoch,
        }
    }

    fn incoming(reverse_path: &str) -> Incoming<'_> {
        Incoming {
            reverse_path,
            sender_kind: SenderKind::UnknownExternal,
            headers: &[],
        }
    }

    #[test]
    fn canonical_envelope_is_keyed_by_mailbox_epoch_and_secret() -> Result<(), LedgerError> {
        let current = scope(23, 1);
        let mut ledger = OofSuppressionLedger::new(current, &KEY, 10, 2)?;
        let message = Incoming {
            headers: &[("From", "unrelated@example.org")],
            ..incoming(" <First@EXAMPLE.org> ")
        };
        ledger.reserve(current, 10, &message)?;
        assert_eq!(
            ledger.reserve(current, 11, &incoming(FIRST)),
            Err(AlreadyReplied)
        );
        // Independent HMAC-SHA256 fixture for mailbox 23, epoch 1 and FIRST.
        let expected = [
            0x9c, 0xc2, 0x6b, 0xcf, 0x0f, 0xb2, 0x45, 0x96, 0xd1, 0xea, 0xf6, 0x00, 0x73, 0x7f,
            0x73, 0xbc, 0x95, 0x69, 0xde, 0xd8, 0xf4, 0xba, 0x35, 0x5b, 0x0c, 0x3d, 0xf5, 0xdb,
            0xd1, 0x5b, 0xe1, 0x9a,
        ];
        assert!(ledger.live.contains(&expected));
        for (other, key) in [(scope(24, 1), KEY), (scope(23, 2), KEY), (current, [2; 32])] {
            let mut independent = OofSuppressionLedger::new(other, &key, 10, 1)?;
            independent.reserve(other, 11, &incoming(FIRST))?;
            assert!(!independent.live.contains(&expected));
        }
        ledger.reserve(current, 11, &incoming("first+tag@example.org"))
    }

    #[test]
    fn capacity_reclaims_only_expired_slots_and_retries_do_not_refresh() -> Result<(), LedgerError>
    {
        let s = scope(1, 1);
        let mut ledger = OofSuppressionLedger::new(s, &KEY, 10, 2)?;
        let first = incoming(FIRST);
        let second = incoming("b@example.org");
        let third = incoming("c@example.org");
        ledger.reserve(s, 0, &first)?;
        ledger.reserve(s, 4, &second)?;
        assert_eq!(ledger.reserve(s, 8, &third), Err(CapacityReached));
        assert_eq!(ledger.reserve(s, 9, &first), Err(AlreadyReplied));
        ledger.reserve(s, 10, &third)?;
        assert_eq!(ledger.reserve(s, 13, &second), Err(AlreadyReplied));
        assert_eq!(ledger.reserve(s, 13, &first), Err(CapacityReached));
        ledger.reserve(s, 14, &second)?;
        ledger.reserve(s, 24, &first)?;
        assert_eq!(ledger.live.len(), 1);
        assert_eq!(ledger.deadlines.len(), 1);
        Ok(())
    }

    #[test]
    fn only_newer_settings_for_this_mailbox_reset_ttl() -> Result<(), LedgerError> {
        let old = scope(1, 1);
        let new = scope(1, 2);
        let mut ledger = OofSuppressionLedger::new(old, &KEY, 10, 1)?;
        let m = incoming(FIRST);
        ledger.reserve(old, 0, &m)?;
        ledger.advance_epoch(old)?;
        assert_eq!(ledger.advance_epoch(scope(2, 2)), Err(ScopeMismatch));
        assert_eq!(ledger.reserve(new, 1, &m), Err(ScopeMismatch));
        assert_eq!(ledger.reserve(old, 1, &m), Err(AlreadyReplied));
        ledger.advance_epoch(new)?;
        ledger.reserve(new, 2, &m)?;
        assert_eq!(ledger.advance_epoch(old), Err(ScopeMismatch));
        assert_eq!(ledger.reserve(old, 3, &m), Err(ScopeMismatch));
        assert_eq!(ledger.reserve(scope(2, 2), 3, &m), Err(ScopeMismatch));
        assert_eq!(ledger.reserve(new, 10, &m), Err(AlreadyReplied));
        ledger.reserve(new, 12, &m)
    }

    #[test]
    fn suppresses_loops_without_occupying_history() -> Result<(), LedgerError> {
        let s = scope(1, 1);
        let mut ledger = OofSuppressionLedger::new(s, &KEY, 10, 1)?;
        for (header, reason) in [
            (AutoReply::AUTO_SUBMITTED, AutoSubmitted),
            (("AUTO-SUBMITTED", "auto-generated; x=y"), AutoSubmitted),
            (("Auto-Submitted", ""), AutoSubmitted),
            (("Auto-Submitted", "unknown"), AutoSubmitted),
            (("Auto-Submitted", "no;"), AutoSubmitted),
            (("Auto-Submitted", "no; x=y, auto-replied"), AutoSubmitted),
            (("List-Id", ""), MailingList),
            (
                ("lIST-Unsubscribe", "<mailto:list@example.org>"),
                MailingList,
            ),
            (("Mailing-List", "list"), MailingList),
            (("Precedence", " BuLk "), MailingList),
            (("Precedence", "junk, list"), MailingList),
            (("Precedence", "normal, Auto_Reply"), MailingList),
            (("Subject", "a\u{2028}b"), InvalidHeaders),
            (("Subject", "a\u{2029}b"), InvalidHeaders),
            (("X-Auto-Response-Suppress", "DR, oOf"), ResponseSuppressed),
        ] {
            let m = Incoming {
                headers: &[header],
                ..incoming(FIRST)
            };
            assert_eq!(ledger.reserve(s, 0, &m), Err(reason));
        }
        for repeated in ["no", "auto-replied"] {
            let m = Incoming {
                headers: &[("Auto-Submitted", "no"), ("auto-submitted", repeated)],
                ..incoming(FIRST)
            };
            assert_eq!(ledger.reserve(s, 0, &m), Err(AutoSubmitted));
        }
        let normal = Incoming {
            headers: &[("Auto-Submitted", " No ; x=y"), ("Precedence", "normal")],
            ..incoming(FIRST)
        };
        ledger.reserve(s, 0, &normal)
    }

    #[test]
    fn malformed_or_null_paths_never_use_from() -> Result<(), LedgerError> {
        let s = scope(1, 1);
        let mut ledger = OofSuppressionLedger::new(s, &KEY, 10, 1)?;
        for path in [
            "",
            AutoReply::REVERSE_PATH,
            " <> ",
            "< >",
            "a@",
            "@b",
            "x@@b",
            "a@b\r\n",
            "<a@b",
            "x y@b",
            "x..y@b",
            "x@-b",
            "x@b..c",
            "x@b>",
            "user <a@b>",
            &format!("{}@b", "x".repeat(65)),
            &format!("a@{}", "b".repeat(64)),
            &format!("{}a@b", " ".repeat(256)),
        ] {
            let m = Incoming {
                headers: &[("From", FIRST)],
                ..incoming(path)
            };
            assert_eq!(ledger.reserve(s, 0, &m), Err(InvalidReversePath));
        }
        let label = "b".repeat(63);
        let max = format!("<{}@{label}.{label}.{}>", "a".repeat(64), "c".repeat(61));
        assert_eq!(max.len(), 256);
        ledger.reserve(s, 0, &incoming(&max))
    }

    #[test]
    fn invalid_or_oversize_headers_fail_closed() {
        assert_eq!(
            check_headers(&[("X", ""); MAX_HEADERS + 1]),
            Err(InvalidHeaders)
        );
        assert_eq!(
            check_headers(&[("X", &"a".repeat(MAX_HEADER_BYTES))]),
            Err(InvalidHeaders)
        );
        assert_eq!(check_headers(&[("List-Id ", "list")]), Err(InvalidHeaders));
        assert_eq!(
            check_headers(&[("X", "ok\r\nList-Id: list")]),
            Err(InvalidHeaders)
        );
        assert_eq!(
            check_headers(&[("X", &"a".repeat(MAX_HEADER_BYTES - 1))]),
            Ok(())
        );
    }

    #[test]
    fn bad_time_cannot_expire_live_history() -> Result<(), LedgerError> {
        let s = scope(1, 1);
        let mut ledger = OofSuppressionLedger::new(s, &KEY, 10, 1)?;
        let m = incoming(FIRST);
        assert_eq!(ledger.reserve(s, -1, &m), Err(InvalidTime));
        ledger.reserve(s, 5, &m)?;
        assert_eq!(ledger.reserve(s, 4, &m), Err(InvalidTime));
        assert_eq!(ledger.reserve(s, i64::MAX, &m), Err(InvalidTime));
        assert_eq!(ledger.reserve(s, 14, &m), Err(AlreadyReplied));
        ledger.reserve(s, 15, &m)
    }

    #[test]
    fn rejects_unbounded_or_unset_configuration() {
        for (epoch, key, ttl, cap) in [
            (0, KEY, 10, 1),
            (1, [0; 32], 10, 1),
            (1, KEY, 0, 1),
            (1, KEY, -1, 1),
            (1, KEY, MAX_TTL_SECS + 1, 1),
            (1, KEY, 10, 0),
            (1, KEY, 10, MAX_ENTRIES + 1),
        ] {
            assert!(matches!(
                OofSuppressionLedger::new(scope(1, epoch), &key, ttl, cap),
                Err(InvalidConfig)
            ));
        }
        assert!(OofSuppressionLedger::new(scope(1, 1), &KEY, MAX_TTL_SECS, MAX_ENTRIES).is_ok());
    }
}
