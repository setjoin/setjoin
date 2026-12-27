//! All-or-nothing preflight for a strictly decoded RFC 8621 Email/import.
//! Preserve creation IDs and mailboxIds before deduplication. Only the server
//! supplies live account state, blob measurements and effective folder grants.
//! Keep one guard per owner binding across calls and replay terminal evidence
//! before reuse. The writer must recheck the same pins, grants and fences under
//! lock and reserve quota separately before committing any imports.
#![forbid(unsafe_code)]

use crate::email_set_batch_cap_guard::MAX_MIME_BYTES;
pub use crate::mailbox_import_quota_guard::{Binding, Import, MAX_FOLDER_REFS};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::HashSet;

pub const MAX_EMAILS: usize = 50;
pub const MAX_BATCH_BYTES: u64 = MAX_MIME_BYTES * MAX_EMAILS as u64;
/// Local ceiling on the permitted difference in either direction.
pub const MAX_SKEW_SECS: u64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_emails: usize,
    pub max_blob_bytes: u64,
    pub max_batch_bytes: u64,
    pub max_received_at_skew_secs: u64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_EMAILS).contains(&self.max_emails)
            || !(1..=MAX_MIME_BYTES).contains(&self.max_blob_bytes)
            || !(self.max_blob_bytes..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
            || self.max_received_at_skew_secs > MAX_SKEW_SECS
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independent, current server observations. Only affirm writable for an
/// enabled, unprotected account with known access. Report both terminal
/// facts even if the policy or principals are unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub revoked: bool,
    pub writable: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Email<'a> {
    pub creation_id: &'a str,
    /// Strictly decoded UTCDate in Unix seconds. Omission defaults to now.
    pub received_at: Option<i64>,
    /// The same decoded blobId and mailboxIds used for quota reservation.
    pub import: Import<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub account_id: MailboxId,
    pub emails: &'a [Email<'a>],
}

/// Fixed categories only. No mail content, IDs, positions or partial usage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    LegalHold,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    InvalidCreationId,
    DuplicateCreationId,
    InvalidReceivedAt,
    InvalidMailboxIds,
    InvalidBlob,
    BlobTooLarge,
    BatchTooLarge,
    Overflow,
    Capacity,
}

#[derive(Clone, Copy)]
struct Admission {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
}

impl Admission {
    fn require_direct_user(self, binding: Binding, requested: MailboxId) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.owner, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
            || requested != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct EmailImportMimeCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl EmailImportMimeCapGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless delivery of committed evidence, including between requests.
    /// A hold takes precedence over revocation. Temporary loss of write access
    /// denies the current attempt without permanently closing the binding.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if live.legal_hold {
            self.terminal = Some(Denial::LegalHold);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !live.writable {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Admission {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
        })
    }

    fn check(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        admission: impl FnOnce() -> Admission,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        admission().require_direct_user(self.binding, request.account_id)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        live.policy.validate()?;
        validate_batch(live, request.emails, now)?;
        self.last_now = now;
        Ok(())
    }
}

fn validate_batch(live: Live, emails: &[Email<'_>], now: i64) -> Result<(), Denial> {
    if emails.is_empty() || emails.len() > live.policy.max_emails {
        return Err(Denial::InvalidBatch);
    }

    let mut creations = HashSet::new();
    creations
        .try_reserve(emails.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = MAX_FOLDER_REFS;
    let mut folders = HashSet::new();
    let zero = CtOutput::<Sha256>::new([0; 32].into());
    let empty = CtOutput::<Sha256>::new(Sha256::digest([]));
    for email in emails {
        let id = email.creation_id;
        if !(1..=255).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidCreationId);
        }
        if !creations.insert(id) {
            return Err(Denial::DuplicateCreationId);
        }
        if let Some(at) = email.received_at {
            if !(0..=MAX_UNIX_SECONDS).contains(&at)
                || now.abs_diff(at) > live.policy.max_received_at_skew_secs
            {
                return Err(Denial::InvalidReceivedAt);
            }
        }

        let item = email.import;
        remaining = remaining
            .checked_sub(item.targets.len())
            .ok_or(Denial::InvalidMailboxIds)?;
        if item.targets.is_empty() {
            return Err(Denial::InvalidMailboxIds);
        }
        folders.clear();
        folders
            .try_reserve(item.targets.len())
            .map_err(|_| Denial::Capacity)?;
        for target in item.targets {
            if target.folder_id <= 0 || !folders.insert(target.folder_id) {
                return Err(Denial::InvalidMailboxIds);
            }
            let grant = target.grant.ok_or(Denial::Forbidden)?;
            if grant.binding != live.binding
                || grant.folder_id != target.folder_id
                || !grant.may_add_items
            {
                return Err(Denial::Forbidden);
            }
        }

        let blob = item.verified.ok_or(Denial::Forbidden)?;
        let digest = CtOutput::<Sha256>::new(item.blob_id.into());
        if blob.binding != live.binding
            || digest == zero
            || digest == empty
            || digest != CtOutput::new(blob.sha256.into())
        {
            return Err(Denial::Forbidden);
        }
    }

    // Reveal size failures only after every reference has been authorized.
    // Count the stored MIME bytes once per creation, even for repeated blobs.
    let mut total = 0_u64;
    for email in emails {
        let bytes = email.import.verified.ok_or(Denial::Forbidden)?.bytes;
        if bytes == 0 {
            return Err(Denial::InvalidBlob);
        }
        total = total.checked_add(bytes).ok_or(Denial::Overflow)?;
        if bytes > live.policy.max_blob_bytes {
            return Err(Denial::BlobTooLarge);
        }
    }
    if total > live.policy.max_batch_bytes {
        return Err(Denial::BatchTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_import_quota_guard::{Blob, FolderGrant, Target};

    const POLICY: Policy = Policy {
        max_emails: MAX_EMAILS,
        max_blob_bytes: 5,
        max_batch_bytes: 200,
        max_received_at_skew_secs: 10,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            owner: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn foreign_bindings() -> [Binding; 4] {
        let b = binding();
        [
            Binding { tenant_id: 9, ..b },
            Binding {
                account_id: MailboxId::new(9).unwrap(),
                ..b
            },
            Binding {
                owner: ActorId::new(9).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(9),
                ..b
            },
        ]
    }

    fn admission() -> Admission {
        let b = binding();
        Admission {
            domain: Some(b.tenant_id),
            user: (b.owner, b.generation),
            mailbox_actor: (b.owner, b.generation),
            account: b.account_id,
            direct_owner: true,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            legal_hold: false,
            revoked: false,
            writable: true,
            policy: POLICY,
        }
    }

    fn guard() -> EmailImportMimeCapGuard {
        EmailImportMimeCapGuard::new(binding()).unwrap()
    }

    fn target(folder_id: i64) -> Target {
        Target {
            folder_id,
            grant: Some(FolderGrant {
                binding: binding(),
                folder_id,
                may_add_items: true,
            }),
        }
    }

    fn blob() -> Blob {
        Blob {
            binding: binding(),
            sha256: [7; 32],
            bytes: 4,
        }
    }

    fn email<'a>(creation_id: &'a str, targets: &'a [Target]) -> Email<'a> {
        Email {
            creation_id,
            received_at: None,
            import: Import {
                blob_id: blob().sha256,
                verified: Some(blob()),
                targets,
            },
        }
    }

    fn request<'a>(emails: &'a [Email<'a>]) -> Request<'a> {
        Request {
            account_id: binding().account_id,
            emails,
        }
    }

    #[test]
    fn requires_positive_tenant_generation_and_same_direct_owner() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                EmailImportMimeCapGuard::new(b),
                Err(Denial::BindingMismatch)
            ));
        }
        let a = admission();
        let other = ActorId::new(9).unwrap();
        let foreign = MailboxId::new(9).unwrap();
        for invalid in [
            Admission { domain: None, ..a },
            Admission {
                domain: Some(9),
                ..a
            },
            Admission {
                user: (other, a.user.1),
                mailbox_actor: (other, a.user.1),
                ..a
            },
            Admission {
                user: (a.user.0, Generation(0)),
                ..a
            },
            Admission {
                mailbox_actor: (other, a.user.1),
                ..a
            },
            Admission {
                mailbox_actor: (a.user.0, Generation(9)),
                ..a
            },
            Admission {
                account: foreign,
                ..a
            },
            Admission {
                direct_owner: false,
                ..a
            },
        ] {
            assert_eq!(
                guard().check(live(), request(&[]), -1, || invalid),
                Err(Denial::Forbidden)
            );
        }
        let wrong = Request {
            account_id: foreign,
            emails: &[],
        };
        assert_eq!(
            guard().check(live(), wrong, -1, admission),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn only_matching_observations_can_close_or_read_a_latch() {
        let mut guard = guard();
        let held = Live {
            legal_hold: true,
            ..live()
        };
        for binding in foreign_bindings() {
            assert_eq!(
                guard.observe(Live { binding, ..held }),
                Err(Denial::BindingMismatch)
            );
        }
        let blocked = Live {
            writable: false,
            ..live()
        };
        assert_eq!(guard.observe(blocked), Err(Denial::Forbidden));
        assert_eq!(guard.observe(live()), Ok(()));
        assert_eq!(guard.observe(held), Err(Denial::LegalHold));
        for binding in foreign_bindings() {
            assert_eq!(
                guard.observe(Live { binding, ..live() }),
                Err(Denial::BindingMismatch)
            );
        }
        assert_eq!(guard.observe(blocked), Err(Denial::LegalHold));
    }

    #[test]
    fn terminal_evidence_survives_bad_auth_clock_policy_and_stale_live_state() {
        for (legal_hold, revoked, expected) in [
            (false, true, Denial::Revoked),
            (true, false, Denial::LegalHold),
            (true, true, Denial::LegalHold),
        ] {
            let mut guard = guard();
            let closed = Live {
                legal_hold,
                revoked,
                writable: false,
                policy: Policy {
                    max_emails: 0,
                    ..POLICY
                },
                ..live()
            };
            let result = guard.check(closed, request(&[]), -1, || panic!("authorization ran"));
            assert_eq!(result, Err(expected));
            assert_eq!(
                guard.check(live(), request(&[]), i64::MAX, admission),
                Err(expected)
            );
            assert_eq!(
                guard.observe(Live {
                    legal_hold: true,
                    ..live()
                }),
                Err(Denial::LegalHold)
            );
            assert_eq!(
                guard.observe(Live {
                    revoked: true,
                    ..live()
                }),
                Err(Denial::LegalHold)
            );
        }
    }

    #[test]
    fn invalid_policy_or_clock_never_moves_the_floor() {
        let mut guard = guard();
        let targets = [target(5)];
        let batch = [email("a", &targets)];
        let req = request(&batch);
        assert_eq!(guard.check(live(), req, 0, admission), Ok(()));
        for policy in [
            Policy {
                max_emails: 0,
                ..POLICY
            },
            Policy {
                max_emails: MAX_EMAILS + 1,
                ..POLICY
            },
            Policy {
                max_blob_bytes: 0,
                ..POLICY
            },
            Policy {
                max_blob_bytes: MAX_MIME_BYTES + 1,
                max_batch_bytes: MAX_BATCH_BYTES,
                ..POLICY
            },
            Policy {
                max_batch_bytes: POLICY.max_blob_bytes - 1,
                ..POLICY
            },
            Policy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_received_at_skew_secs: MAX_SKEW_SECS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.check(Live { policy, ..live() }, req, 500, admission),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check(live(), req, now, admission),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(guard.check(live(), req, 10, admission), Ok(()));
        assert_eq!(
            guard.check(live(), req, 9, admission),
            Err(Denial::InvalidClock)
        );
        assert_eq!(guard.check(live(), req, 10, admission), Ok(()));
    }

    #[test]
    fn batch_count_and_creation_ids_are_checked_before_deduplication() {
        let targets = [target(5), target(6)];
        let ids: Vec<_> = (0..=50).map(|n| format!("c_{n}-A")).collect();
        let mut batch: Vec<_> = ids.iter().map(|id| email(id, &targets)).collect();
        let mut guard = guard();
        assert_eq!(
            guard.check(live(), request(&[]), 1, admission),
            Err(Denial::InvalidBatch)
        );
        assert_eq!(
            guard.check(live(), request(&batch), 1, admission),
            Err(Denial::InvalidBatch)
        );
        batch.pop();
        assert_eq!(guard.check(live(), request(&batch), 1, admission), Ok(()));
        let lower = Live {
            policy: Policy {
                max_emails: 49,
                ..POLICY
            },
            ..live()
        };
        assert_eq!(
            guard.check(lower, request(&batch), 1, admission),
            Err(Denial::InvalidBatch)
        );
        let dup = [
            email("a", &targets),
            email("A", &targets),
            email("a", &targets),
        ];
        assert_eq!(
            guard.check(live(), request(&dup), 2, admission),
            Err(Denial::DuplicateCreationId)
        );
        for id in [
            "",
            "a b",
            "a\u{000c}",
            "a\u{3164}",
            "a\u{fe0f}",
            "a\u{202e}",
            &"x".repeat(256),
        ] {
            let batch = [email(id, &targets)];
            assert_eq!(
                guard.check(live(), request(&batch), 2, admission),
                Err(Denial::InvalidCreationId)
            );
        }
        let id = "x".repeat(255);
        let batch = [email(&id, &targets)];
        assert_eq!(guard.check(live(), request(&batch), 1, admission), Ok(()));
    }

    #[test]
    fn received_at_checks_both_inclusive_edges_without_clock_overflow() {
        let targets = [target(5)];
        let check = |now, received_at| {
            let batch = [Email {
                received_at,
                ..email("c", &targets)
            }];
            guard().check(live(), request(&batch), now, admission)
        };
        for at in [None, Some(90), Some(110)] {
            assert_eq!(check(100, at), Ok(()));
        }
        for at in [i64::MIN, -1, 89, 111, i64::MAX] {
            assert_eq!(check(100, Some(at)), Err(Denial::InvalidReceivedAt));
        }
        assert_eq!(check(0, Some(-1)), Err(Denial::InvalidReceivedAt));
        assert_eq!(
            check(MAX_UNIX_SECONDS, Some(MAX_UNIX_SECONDS + 1)),
            Err(Denial::InvalidReceivedAt)
        );
    }

    #[test]
    fn each_mailbox_id_needs_its_own_effective_grant_in_the_bound_account() {
        let check = |targets: &[Target]| validate_batch(live(), &[email("c", targets)], 1);
        assert_eq!(check(&[]), Err(Denial::InvalidMailboxIds));
        assert_eq!(check(&[target(0)]), Err(Denial::InvalidMailboxIds));
        assert_eq!(
            check(&[target(5), target(5)]),
            Err(Denial::InvalidMailboxIds)
        );
        let valid = target(6);
        let grant = valid.grant.unwrap();
        for invalid in [
            None,
            Some(FolderGrant {
                may_add_items: false,
                ..grant
            }),
            Some(FolderGrant {
                folder_id: 5,
                ..grant
            }),
        ] {
            assert_eq!(
                check(&[
                    target(5),
                    Target {
                        grant: invalid,
                        ..valid
                    }
                ]),
                Err(Denial::Forbidden)
            );
        }
        for binding in foreign_bindings() {
            let denied = Target {
                grant: Some(FolderGrant { binding, ..grant }),
                ..valid
            };
            assert_eq!(check(&[target(5), denied]), Err(Denial::Forbidden));
        }

        let full: Vec<_> = (1..=MAX_FOLDER_REFS).map(|n| target(n as i64)).collect();
        assert_eq!(check(&full), Ok(()));
        let extra = [target(1)];
        let over = [email("a", &full), email("b", &extra)];
        assert_eq!(
            validate_batch(live(), &over, 1),
            Err(Denial::InvalidMailboxIds)
        );
    }

    #[test]
    fn missing_foreign_mismatched_and_zero_pins_mask_size_errors() {
        let targets = [target(5)];
        let mut first = email("a", &targets);
        first.import.verified = Some(Blob { bytes: 6, ..blob() });
        let check = |id, verified| {
            let mut last = email("b", &targets);
            last.import.blob_id = id;
            last.import.verified = verified;
            let result = validate_batch(live(), &[first, last], 1);
            assert_eq!(result, Err(Denial::Forbidden));
            assert_eq!(format!("{result:?}"), "Err(Forbidden)");
        };
        check(blob().sha256, None);
        check([8; 32], Some(blob()));
        check([0; 32], Some(blob()));
        check(
            blob().sha256,
            Some(Blob {
                sha256: [0; 32],
                ..blob()
            }),
        );
        for sha256 in [[0; 32], Sha256::digest([]).into()] {
            check(sha256, Some(Blob { sha256, ..blob() }));
        }
        for binding in foreign_bindings() {
            check(blob().sha256, Some(Blob { binding, ..blob() }));
        }
    }

    #[test]
    fn measured_bytes_charge_every_occurrence_and_never_wrap() {
        let targets = [target(5)];
        let mut live = live();
        live.policy.max_batch_bytes = 8;
        let sized = |id, bytes| {
            let mut item = email(id, &targets);
            item.import.verified = Some(Blob { bytes, ..blob() });
            item
        };
        assert_eq!(validate_batch(live, &[sized("a", 5)], 0), Ok(()));
        for (bytes, expected) in [
            (0, Err(Denial::InvalidBlob)),
            (4, Ok(())),
            (5, Err(Denial::BatchTooLarge)),
            (6, Err(Denial::BlobTooLarge)),
            (u64::MAX, Err(Denial::Overflow)),
        ] {
            let batch = [sized("a", 4), sized("b", bytes)];
            assert_eq!(validate_batch(live, &batch, 0), expected);
        }
    }
}
