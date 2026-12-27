//! RFC 7889 admission for one authenticated APPEND or MULTIAPPEND command.
//! Resolve the destination before sending a continuation. Stage each accepted
//! chunk privately and discard the whole command on error, EOF or revocation.
//! Finishing validates lengths only. Recheck rights, policy and quota before
//! committing all messages together.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::multiappend_batch_plan::{MAX_BATCH_BYTES, MAX_LITERAL_BYTES, MAX_MESSAGES};
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;

/// Match the transport's scratch buffer. Never allocate by declared length.
pub const MAX_CHUNK_BYTES: usize = 4096;

/// Trusted policy for the authenticated tenant. All configured limits must
/// be positive and within the listener's hard literal ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub server_bytes: u64,
    pub tenant_bytes: u64,
    /// Set when limits can vary between destinations in this session.
    pub per_mailbox: bool,
}

/// Current ACL and policy from the same resolved destination.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
    /// Required in per-mailbox mode. None is valid only for a uniform policy.
    pub mailbox_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidPolicy,
    InvalidLiteral,
    /// Reply with tagged `NO [TOOBIG]` without sending a continuation.
    TooBig,
    InvalidCount,
    BatchTooLarge,
    IncompleteLiteral,
    InvalidChunk,
    Overflow,
    Aborted,
}

fn checked_limit(bytes: u64) -> Result<u64, Error> {
    if !(1..=MAX_LITERAL_BYTES).contains(&bytes) {
        return Err(Error::InvalidPolicy);
    }
    Ok(bytes)
}

impl Policy {
    fn uniform_limit(self) -> Result<u64, Error> {
        if self.tenant_id <= 0 {
            return Err(Error::InvalidPolicy);
        }
        Ok(checked_limit(self.server_bytes)?.min(checked_limit(self.tenant_bytes)?))
    }

    /// Authenticated CAPABILITY token. Never advertise a mailbox's value here.
    pub fn capability(self) -> Result<String, Error> {
        let limit = self.uniform_limit()?;
        if self.per_mailbox {
            Ok("APPENDLIMIT".to_owned())
        } else {
            Ok(format!("APPENDLIMIT={limit}"))
        }
    }

    /// Numeric STATUS APPENDLIMIT value for the exact authenticated target.
    /// Require lookup, read and insert before revealing even a policy error.
    pub fn status_limit(self, target: Folder, snapshot: Snapshot<'_>) -> Result<u64, Error> {
        if target.tenant_id <= 0
            || target.tenant_id != self.tenant_id
            || target.key.user_id <= 0
            || target.key.mailbox_id <= 0
            || target.key.tag_id <= 0
            || target != snapshot.folder
            || snapshot.read_only
            || !snapshot.rights.allows(Permission::Lookup)
            || !snapshot.rights.allows(Permission::Read)
            || !snapshot.rights.allows(Permission::Insert)
        {
            return Err(Error::AccessDenied);
        }
        let limit = self.uniform_limit()?;
        match (self.per_mailbox, snapshot.mailbox_bytes) {
            (false, None) => Ok(limit),
            (true, Some(bytes)) => Ok(limit.min(checked_limit(bytes)?)),
            _ => Err(Error::InvalidPolicy),
        }
    }

    /// Use a fresh snapshot for each command, even after a successful STATUS.
    pub fn start(self, target: Folder, snapshot: Snapshot<'_>) -> Result<Guard, Error> {
        Ok(Guard {
            limit: self.status_limit(target, snapshot)?,
            batch: Some(Totals::default()),
            remaining: 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub messages: usize,
    pub bytes: u64,
}

/// Constant space for the whole command. Taking the batch before each
/// transition makes every error terminal, including a late cancellation.
pub struct Guard {
    limit: u64,
    batch: Option<Totals>,
    remaining: usize,
}

impl Guard {
    /// Pass only the decimal digits inside the synchronizing literal marker.
    /// Check before continuation or allocation. Returns the first read bound.
    pub fn begin_literal(&mut self, digits: &str) -> Result<usize, Error> {
        let mut batch = self.batch.take().ok_or(Error::Aborted)?;
        if self.remaining != 0 {
            return Err(Error::IncompleteLiteral);
        }
        // IMAP "number" is unsigned 32-bit. Bound even a run of leading zeros.
        if digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidLiteral);
        }
        let bytes = u64::from(digits.parse::<u32>().map_err(|_| Error::InvalidLiteral)?);
        if bytes == 0 {
            return Err(Error::InvalidLiteral);
        }
        if bytes > self.limit {
            return Err(Error::TooBig);
        }
        batch.messages = batch.messages.checked_add(1).ok_or(Error::Overflow)?;
        if batch.messages > MAX_MESSAGES {
            return Err(Error::InvalidCount);
        }
        batch.bytes = batch.bytes.checked_add(bytes).ok_or(Error::Overflow)?;
        if batch.bytes > MAX_BATCH_BYTES {
            return Err(Error::BatchTooLarge);
        }
        self.remaining = usize::try_from(bytes).map_err(|_| Error::Overflow)?;
        self.batch = Some(batch);
        Ok(self.remaining.min(MAX_CHUNK_BYTES))
    }

    /// Charge actual octets before staging them. Returns the next read bound,
    /// or zero when this literal is complete. Exclude framing and final CRLF.
    pub fn charge(&mut self, bytes: usize) -> Result<usize, Error> {
        let batch = self.batch.take().ok_or(Error::Aborted)?;
        if !(1..=MAX_CHUNK_BYTES).contains(&bytes) {
            return Err(Error::InvalidChunk);
        }
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(Error::InvalidChunk)?;
        self.batch = Some(batch);
        Ok(self.remaining.min(MAX_CHUNK_BYTES))
    }

    /// Consume once the parser has verified the command terminator.
    pub fn finish(self) -> Result<Totals, Error> {
        let batch = self.batch.ok_or(Error::Aborted)?;
        if self.remaining != 0 {
            return Err(Error::IncompleteLiteral);
        }
        if batch.messages == 0 {
            return Err(Error::InvalidCount);
        }
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;

    const TARGET: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const POLICY: Policy = Policy {
        tenant_id: TARGET.tenant_id,
        server_bytes: MAX_LITERAL_BYTES,
        tenant_bytes: MAX_LITERAL_BYTES,
        per_mailbox: true,
    };

    fn snapshot(rights: &EffectiveRights, mailbox_bytes: Option<u64>) -> Snapshot<'_> {
        Snapshot {
            folder: TARGET,
            rights,
            read_only: false,
            mailbox_bytes,
        }
    }

    fn guard() -> Result<Guard, Error> {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        POLICY.start(TARGET, snapshot(&rights, Some(MAX_LITERAL_BYTES)))
    }

    #[test]
    fn capability_distinguishes_uniform_and_variable_limits() -> Result<(), Error> {
        let uniform = Policy {
            tenant_bytes: 300,
            per_mailbox: false,
            ..POLICY
        };
        let rights = evaluate(DelegateRole::Author.grant(), "");
        let dest = snapshot(&rights, None);
        assert_eq!(uniform.capability()?, "APPENDLIMIT=300");
        assert_eq!(uniform.status_limit(TARGET, dest)?, 300);
        assert_eq!(
            uniform.start(TARGET, dest)?.begin_literal("301"),
            Err(Error::TooBig)
        );
        assert_eq!(POLICY.capability()?, "APPENDLIMIT");
        assert_eq!(POLICY.status_limit(TARGET, dest), Err(Error::InvalidPolicy));
        assert_eq!(
            uniform.status_limit(TARGET, snapshot(&rights, Some(100))),
            Err(Error::InvalidPolicy)
        );
        Ok(())
    }

    #[test]
    fn tightest_limit_applies_to_each_message_independently() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Author.grant(), "");
        for (server_bytes, tenant_bytes, mailbox) in [(5, 7, 9), (9, 5, 7), (7, 9, 5)] {
            let policy = Policy {
                server_bytes,
                tenant_bytes,
                ..POLICY
            };
            let dest = snapshot(&rights, Some(mailbox));
            assert_eq!(policy.status_limit(TARGET, dest)?, 5);
            let mut batch = policy.start(TARGET, dest)?;
            for _ in 0..2 {
                assert_eq!(batch.begin_literal("5")?, 5);
                assert_eq!(batch.charge(5)?, 0);
            }
            assert_eq!(
                batch.finish()?,
                Totals {
                    messages: 2,
                    bytes: 10
                }
            );
            assert_eq!(
                policy.start(TARGET, dest)?.begin_literal("6"),
                Err(Error::TooBig)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_caps_cannot_be_hidden_by_a_smaller_valid_limit() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        for invalid in [0, MAX_LITERAL_BYTES + 1, u64::MAX] {
            for policy in [
                Policy {
                    server_bytes: invalid,
                    ..POLICY
                },
                Policy {
                    tenant_bytes: invalid,
                    ..POLICY
                },
            ] {
                assert_eq!(policy.capability(), Err(Error::InvalidPolicy));
                assert_eq!(
                    policy.status_limit(TARGET, snapshot(&rights, Some(1))),
                    Err(Error::InvalidPolicy)
                );
            }
            assert!(matches!(
                POLICY.start(TARGET, snapshot(&rights, Some(invalid))),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn lookup_read_and_insert_required_before_disclosing_a_value_or_policy_failure() {
        for rights in [
            evaluate(Grant::Revoked, ""),
            evaluate(Grant::Active(&[Permission::Insert]), ""),
            evaluate(DelegateRole::Author.grant(), "-l"),
            evaluate(DelegateRole::Author.grant(), "-r"),
            evaluate(DelegateRole::Reviewer.grant(), ""),
            evaluate(DelegateRole::Owner.grant(), "-i"),
            evaluate(Grant::Active(&[Permission::Post]), ""),
        ] {
            for cap in [None, Some(1), Some(0), Some(u64::MAX)] {
                let dest = snapshot(&rights, cap);
                assert_eq!(POLICY.status_limit(TARGET, dest), Err(Error::AccessDenied));
                assert!(matches!(
                    POLICY.start(TARGET, dest),
                    Err(Error::AccessDenied)
                ));
            }
        }
    }

    #[test]
    fn read_only_and_foreign_snapshots_are_denied() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut dest = snapshot(&rights, Some(10));
        let key = TARGET.key;
        for foreign in [
            FolderKey { user_id: 5, ..key },
            FolderKey {
                mailbox_id: 5,
                ..key
            },
            FolderKey { tag_id: 5, ..key },
        ] {
            dest.folder.key = foreign;
            assert_eq!(POLICY.status_limit(TARGET, dest), Err(Error::AccessDenied));
        }
        dest.folder = Folder {
            tenant_id: 5,
            ..TARGET
        };
        assert_eq!(
            POLICY.status_limit(dest.folder, dest),
            Err(Error::AccessDenied)
        );
        dest.folder = TARGET;
        dest.read_only = true;
        assert!(matches!(
            POLICY.start(TARGET, dest),
            Err(Error::AccessDenied)
        ));
    }

    #[test]
    fn malformed_zero_and_overflowing_lengths_cancel_earlier_messages() -> Result<(), Error> {
        for digits in [
            "",
            "0",
            "000",
            "-1",
            "+1",
            "1+",
            " 1",
            "1\r\n",
            "1\0",
            "1.0",
            "00000000001",
            "4294967296",
            "18446744073709551616",
        ] {
            let mut batch = guard()?;
            batch.begin_literal("1")?;
            batch.charge(1)?;
            assert_eq!(batch.begin_literal(digits), Err(Error::InvalidLiteral));
            assert_eq!(batch.begin_literal("1"), Err(Error::Aborted));
            assert_eq!(batch.finish(), Err(Error::Aborted));
        }
        assert_eq!(guard()?.begin_literal("4294967295"), Err(Error::TooBig));
        Ok(())
    }

    #[test]
    fn read_bounds_track_short_reads_and_stop_at_the_literal_boundary() -> Result<(), Error> {
        let mut batch = guard()?;
        assert_eq!(batch.begin_literal("4100")?, MAX_CHUNK_BYTES);
        assert_eq!(batch.charge(1)?, MAX_CHUNK_BYTES);
        assert_eq!(batch.charge(MAX_CHUNK_BYTES)?, 3);
        assert_eq!(batch.charge(3)?, 0);
        assert_eq!(batch.finish()?.bytes, 4100);
        Ok(())
    }

    #[test]
    fn invalid_reads_abort_and_truncation_never_finishes() -> Result<(), Error> {
        assert_eq!(guard()?.charge(1), Err(Error::InvalidChunk));
        for (digits, chunk) in [
            ("1", 0),
            ("1", 2),
            ("5000", MAX_CHUNK_BYTES + 1),
            ("1", usize::MAX),
        ] {
            let mut batch = guard()?;
            batch.begin_literal(digits)?;
            assert_eq!(batch.charge(chunk), Err(Error::InvalidChunk));
            assert_eq!(batch.charge(1), Err(Error::Aborted));
            assert_eq!(batch.finish(), Err(Error::Aborted));
        }
        let mut batch = guard()?;
        batch.begin_literal("2")?;
        batch.charge(1)?;
        assert_eq!(batch.finish(), Err(Error::IncompleteLiteral));
        let mut batch = guard()?;
        batch.begin_literal("2")?;
        assert_eq!(batch.begin_literal("1"), Err(Error::IncompleteLiteral));
        assert_eq!(batch.finish(), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn batch_count_is_bounded_before_the_next_read() -> Result<(), Error> {
        assert_eq!(guard()?.finish(), Err(Error::InvalidCount));
        for extra in [false, true] {
            let mut batch = guard()?;
            for _ in 0..MAX_MESSAGES {
                batch.begin_literal("1")?;
                batch.charge(1)?;
            }
            if extra {
                assert_eq!(batch.begin_literal("1"), Err(Error::InvalidCount));
                assert_eq!(batch.finish(), Err(Error::Aborted));
            } else {
                assert_eq!(batch.finish()?.messages, MAX_MESSAGES);
            }
        }
        Ok(())
    }

    #[test]
    fn batch_byte_ceiling_is_inclusive_and_checked_before_continuation() -> Result<(), Error> {
        for extra in [false, true] {
            let mut batch = guard()?;
            for _ in 0..2 {
                let mut bound = batch.begin_literal("50000000")?;
                while bound != 0 {
                    assert!(bound <= MAX_CHUNK_BYTES);
                    bound = batch.charge(bound)?;
                }
            }
            if extra {
                assert_eq!(batch.begin_literal("1"), Err(Error::BatchTooLarge));
                assert_eq!(batch.finish(), Err(Error::Aborted));
            } else {
                assert_eq!(batch.finish()?.bytes, MAX_BATCH_BYTES);
            }
        }
        Ok(())
    }
}
