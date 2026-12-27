//! Setjoin ActiveSync wipe acknowledgement extension. Only the enrolled device
//! key can sign the pending challenge. An acknowledgement proves receipt, never
//! execution or permission to resume sync. All times are trusted Unix seconds.
//! Challenges and approvals have a five-minute maximum lifetime, exclusive
//! at expiry. Approval must postdate confirmed execution.
//!
//! Resolve the live binding independently of request fields. Keep the signed
//! evidence in protected storage with the wipe ledger across restarts. Only
//! Receipt and Denial are suitable for logs.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::WipeLevel;
use crate::remote_wipe_ledger::{Binding, Receipt as Evidence, Record, State, StoreError, Wipe};
use setjoin_authz::es256::{VerifyingKey, SIGNATURE_LEN};
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::ActorId;
use sha2::{Digest, Sha256};

const MAX_AGE_SECS: i64 = 300;

/// One cryptographically random server nonce per pending command. Never
/// extend a challenge on retry. Issue a new nonce when replacing an expired one.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Challenge {
    pub wipe: Wipe,
    pub nonce: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

impl Challenge {
    /// ES256 signs this domain-separated, fixed-width binary message. Integers
    /// are big endian. Both enrollment and command generations are mandatory.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let enrollment = self.wipe.binding.enrollment;
        let level = match self.wipe.level {
            WipeLevel::Account => 1,
            WipeLevel::Device => 2,
        };
        [
            b"setjoin/eas/wipe-ack/v1\0".as_slice(),
            &self.wipe.binding.tenant_id.to_be_bytes(),
            &enrollment.owner.get().to_be_bytes(),
            &enrollment.device_id().to_be_bytes(),
            &enrollment.generation.get().to_be_bytes(),
            &self.wipe.generation.to_be_bytes(),
            &self.wipe.operation.0,
            &[level],
            &self.nonce,
            &self.issued_at.to_be_bytes(),
            &self.expires_at.to_be_bytes(),
        ]
        .concat()
    }
}

/// Untrusted echo and raw P-256 r || s signature. Reject missing or incorrectly
/// sized fields at decoding. No key or authorization comes from the report.
pub struct Acknowledgement {
    pub challenge: Challenge,
    pub signature: [u8; SIGNATURE_LEN],
}

/// Authoritative enrollment and ledger head. Retain the original public key
/// for historical verification even after revoking the device credential.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Snapshot {
    pub head: Record,
    pub challenge: Challenge,
    pub device_key: VerifyingKey,
    pub token_sha256: [u8; 32],
    pub ack_signature: Option<[u8; SIGNATURE_LEN]>,
}

/// Binding and digest of a newly issued, still quarantined credential.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Replacement {
    pub binding: Binding,
    pub token_sha256: [u8; 32],
}

/// Bind reads to authenticated reach. For both writes, recheck authorization
/// and compare the entire snapshot in one reducer transaction with the audit.
/// A stale read or lost race must fail. Return Ok only on confirmed commit.
pub trait Store {
    fn load(&mut self, live: Binding) -> Result<Snapshot, StoreError>;

    /// Atomically claim the nonce once across generations and append the
    /// signed Acked head. Return Conflict for a previously claimed nonce
    /// even if a challenge was mistakenly reissued. Keep the token fenced.
    fn consume_nonce(&mut self, expected: &Snapshot, next: &Snapshot) -> Result<(), StoreError>;

    /// Recheck live global mam.write, consume this wiped head once, retain
    /// all prior token revocations and reject any previously issued token.
    /// Install only the exact approved replacement in quarantine.
    fn replace(
        &mut self,
        expected: &Snapshot,
        replacement: Replacement,
        approved_by: ActorId,
        approved_at: i64,
    ) -> Result<(), StoreError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt {
    Acknowledged,
    ReplacementQuarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    InvalidHistory,
    NotPending,
    ChallengeMismatch,
    InvalidWindow,
    InvalidSignature,
    NonceReplay,
    ExecutionRequired,
    StaleCredential,
    ApprovalRequired,
    Storage(StoreError),
}

impl Snapshot {
    fn state(&self, live: Binding) -> Result<State, Denial> {
        if self.head.wipe.binding != live || self.challenge.wipe != self.head.wipe {
            return Err(Denial::WrongBinding);
        }
        if self.token_sha256 == [0; 32] || self.challenge.nonce == [0; 32] {
            return Err(Denial::InvalidHistory);
        }
        self.head
            .audit_summary()
            .map(|summary| summary.state)
            .map_err(|_| Denial::InvalidHistory)
    }

    fn evidence(&self, signature: &[u8; SIGNATURE_LEN], at: i64) -> Result<Evidence, Denial> {
        let challenge = self.challenge;
        let pending = self.head.pending_at.ok_or(Denial::NotPending)?;
        if challenge.issued_at < pending
            || at < challenge.issued_at
            || at >= challenge.expires_at
            || !matches!(
                challenge.expires_at.checked_sub(challenge.issued_at),
                Some(1..=MAX_AGE_SECS)
            )
        {
            return Err(Denial::InvalidWindow);
        }
        let message = challenge.signing_bytes();
        if !self.device_key.verify(&message, signature) {
            return Err(Denial::InvalidSignature);
        }
        let sha256 = Sha256::new()
            .chain_update(message)
            .chain_update(signature)
            .finalize()
            .into();
        Ok(Evidence { sha256, at })
    }
}

/// A failed verification leaves the challenge usable. After a successful
/// commit even an identical signature is refused, including after restart.
pub fn acknowledge(
    store: &mut impl Store,
    live: Binding,
    proof: &Acknowledgement,
    now: i64,
) -> Result<Receipt, Denial> {
    let row = store.load(live).map_err(Denial::Storage)?;
    match row.state(live)? {
        State::Acked | State::Wiped => return Err(Denial::NonceReplay),
        State::Pending if row.ack_signature.is_none() => {}
        _ => return Err(Denial::NotPending),
    }
    if proof.challenge != row.challenge {
        return Err(Denial::ChallengeMismatch);
    }
    let mut next = row;
    next.head.ack = Some(row.evidence(&proof.signature, now)?);
    next.ack_signature = Some(proof.signature);
    next.state(live)?;
    store.consume_nonce(&row, &next).map_err(Denial::Storage)?;
    Ok(Receipt::Acknowledged)
}

/// Single-use approval from an explicit admin action. Bind both ends of
/// the replacement, including the new credential, before handing it off.
pub struct Approval {
    actor: ActorId,
    wipe: Wipe,
    replacement: Replacement,
    at: i64,
}

// As in remote_wipe_ledger, only the live RBAC principal can grant authority
// outside this module's tests.
mod sealed {
    use super::*;

    pub trait Principal {
        fn global_actor(&self, required: &[&str]) -> Option<ActorId>;
    }

    impl Principal for AdminPrincipal {
        fn global_actor(&self, required: &[&str]) -> Option<ActorId> {
            self.require_global_permission(required)
                .ok()
                .map(|grant| grant.actor())
        }
    }
}

impl Approval {
    pub fn authorize(
        principal: &impl sealed::Principal,
        wipe: Wipe,
        replacement: Replacement,
        now: i64,
    ) -> Result<Self, Denial> {
        let actor = principal
            .global_actor(&crate::MAM_WRITE)
            .ok_or(Denial::ApprovalRequired)?;
        Ok(Self {
            actor,
            wipe,
            replacement,
            at: now,
        })
    }
}

/// Follow MobileDevice's replacement rules. Never reactivate the wiped token,
/// even with approval. Recheck the original proof at its recorded receipt time
/// so legacy or unrelated ledger evidence cannot clear the fence.
pub fn reenroll(
    store: &mut impl Store,
    live: Binding,
    replacement: Replacement,
    approval: Option<Approval>,
    now: i64,
) -> Result<Receipt, Denial> {
    let approval = approval.ok_or(Denial::ApprovalRequired)?;
    let row = store.load(live).map_err(Denial::Storage)?;
    if row.state(live)? != State::Wiped {
        return Err(Denial::ExecutionRequired);
    }
    let executed = row.head.execution.ok_or(Denial::ExecutionRequired)?;
    if approval.wipe != row.head.wipe
        || approval.replacement != replacement
        || approval.at <= executed.at
        || !matches!(now.checked_sub(approval.at), Some(0..MAX_AGE_SECS))
    {
        return Err(Denial::ApprovalRequired);
    }
    let old = live.enrollment;
    let new = replacement.binding.enrollment;
    if replacement.binding.tenant_id != live.tenant_id || new.owner != old.owner {
        return Err(Denial::WrongBinding);
    }
    if new.device_id() == old.device_id()
        || new.generation <= old.generation
        || replacement.token_sha256 == [0; 32]
        || replacement.token_sha256 == row.token_sha256
    {
        return Err(Denial::StaleCredential);
    }
    let ack = row.head.ack.ok_or(Denial::InvalidHistory)?;
    let signature = row.ack_signature.ok_or(Denial::InvalidHistory)?;
    if row.evidence(&signature, ack.at)? != ack {
        return Err(Denial::InvalidHistory);
    }
    store
        .replace(&row, replacement, approval.actor, approval.at)
        .map_err(Denial::Storage)?;
    Ok(Receipt::ReplacementQuarantined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::Enrollment;
    use setjoin_contracts::ids::OperationId;

    // Public test vector generated independently with Node crypto (P-256,
    // SHA-256, IEEE P1363) over the exact values in pending().
    const KEY: [u8; 65] = [
        4, 100, 192, 194, 173, 63, 98, 197, 74, 123, 190, 159, 3, 18, 218, 114, 84, 65, 88, 163,
        18, 67, 226, 38, 59, 202, 7, 10, 37, 27, 172, 37, 229, 250, 61, 24, 217, 102, 8, 67, 61,
        157, 239, 165, 88, 207, 70, 159, 208, 155, 48, 250, 152, 5, 130, 111, 149, 20, 17, 145, 60,
        24, 202, 12, 245,
    ];
    const SIGNATURE: [u8; 64] = [
        75, 9, 88, 58, 174, 132, 124, 234, 222, 6, 195, 146, 225, 13, 35, 19, 40, 150, 13, 218,
        136, 187, 156, 68, 66, 32, 114, 216, 79, 73, 76, 3, 23, 207, 222, 164, 161, 79, 251, 95,
        233, 31, 80, 50, 167, 196, 63, 80, 171, 29, 138, 172, 215, 145, 76, 130, 251, 63, 84, 220,
        212, 192, 235, 54,
    ];
    const ACK_DIGEST: [u8; 32] = [
        164, 207, 192, 141, 55, 54, 158, 15, 170, 121, 37, 233, 165, 86, 196, 96, 137, 123, 68, 92,
        140, 104, 180, 153, 240, 213, 4, 72, 54, 107, 101, 143,
    ];

    fn binding(owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id: 11,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn pending() -> Snapshot {
        let wipe = Wipe {
            binding: binding(21, 31, 41),
            generation: 1,
            operation: OperationId([5; 16]),
            level: WipeLevel::Device,
        };
        Snapshot {
            head: Record {
                wipe,
                issued_by: ActorId::new(51).unwrap(),
                issued_at: 100,
                pending_at: Some(101),
                ack: None,
                execution: None,
                cancellation: None,
            },
            challenge: Challenge {
                wipe,
                nonce: [7; 32],
                issued_at: 102,
                expires_at: 202,
            },
            device_key: VerifyingKey::from_sec1(&KEY).unwrap(),
            token_sha256: [8; 32],
            ack_signature: None,
        }
    }

    fn proof(row: Snapshot) -> Acknowledgement {
        Acknowledgement {
            challenge: row.challenge,
            signature: SIGNATURE,
        }
    }

    struct Memory {
        row: Snapshot,
        stale: Option<Snapshot>,
        claimed_nonce: Option<[u8; 32]>,
        lost_reply: bool,
        replaced: bool,
    }

    impl Memory {
        fn new(row: Snapshot) -> Self {
            Self {
                row,
                stale: None,
                claimed_nonce: row.head.ack.map(|_| row.challenge.nonce),
                lost_reply: false,
                replaced: false,
            }
        }
    }

    impl Store for Memory {
        fn load(&mut self, _: Binding) -> Result<Snapshot, StoreError> {
            Ok(self.stale.take().unwrap_or(self.row))
        }

        fn consume_nonce(
            &mut self,
            expected: &Snapshot,
            next: &Snapshot,
        ) -> Result<(), StoreError> {
            if expected != &self.row || self.claimed_nonce == Some(expected.challenge.nonce) {
                return Err(StoreError::Conflict);
            }
            self.claimed_nonce = Some(expected.challenge.nonce);
            self.row = *next;
            if self.lost_reply {
                return Err(StoreError::UnknownCommit);
            }
            Ok(())
        }

        fn replace(
            &mut self,
            expected: &Snapshot,
            replacement: Replacement,
            approved_by: ActorId,
            approved_at: i64,
        ) -> Result<(), StoreError> {
            if expected != &self.row || self.replaced {
                return Err(StoreError::Conflict);
            }
            assert!(replacement == fresh());
            assert_eq!(approved_by.get(), 52);
            assert_eq!(approved_at, 300);
            self.replaced = true;
            Ok(())
        }
    }

    #[test]
    fn valid_signature_commits_once_without_attesting_execution() {
        let row = pending();
        let live = row.head.wipe.binding;
        let mut store = Memory::new(row);
        let result = acknowledge(&mut store, live, &proof(row), 102).unwrap();
        assert_eq!(format!("{result:?}"), "Acknowledged");
        assert_eq!(store.row.head.audit_summary().unwrap().state, State::Acked);
        assert_eq!(store.row.head.ack.unwrap().sha256, ACK_DIGEST);
        assert_eq!(store.row.ack_signature, Some(SIGNATURE));
        let mut restarted = Memory::new(store.row);
        assert_eq!(
            acknowledge(&mut restarted, live, &proof(row), 103),
            Err(Denial::NonceReplay)
        );
        assert!(restarted.row == store.row);
    }

    #[test]
    fn prior_nonce_claim_blocks_even_a_valid_pending_command() {
        let row = pending();
        let mut store = Memory::new(row);
        // The current head is pending, but an earlier command spent this nonce.
        store.claimed_nonce = Some(row.challenge.nonce);
        assert_eq!(
            acknowledge(&mut store, row.head.wipe.binding, &proof(row), 110),
            Err(Denial::Storage(StoreError::Conflict))
        );
        assert!(store.row == row);
    }

    #[test]
    fn lost_commit_reply_and_racing_ack_never_report_success() {
        let row = pending();
        let live = row.head.wipe.binding;
        let mut store = Memory::new(row);
        store.lost_reply = true;
        assert_eq!(
            acknowledge(&mut store, live, &proof(row), 110),
            Err(Denial::Storage(StoreError::UnknownCommit))
        );
        store.stale = Some(row);
        assert_eq!(
            acknowledge(&mut store, live, &proof(row), 111),
            Err(Denial::Storage(StoreError::Conflict))
        );
        assert_eq!(
            acknowledge(&mut store, live, &proof(row), 112),
            Err(Denial::NonceReplay)
        );
        assert_eq!(store.row.head.ack.unwrap().at, 110);
    }

    #[test]
    fn signature_covers_both_generations_identity_command_nonce_and_window() {
        let original = pending();
        let changes: [fn(&mut Challenge); 10] = [
            |c| c.wipe.binding.tenant_id = 12,
            |c| c.wipe.binding = binding(22, 31, 41),
            |c| c.wipe.binding = binding(21, 32, 41),
            |c| c.wipe.binding = binding(21, 31, 42),
            |c| c.wipe.generation = 2,
            |c| c.wipe.operation = OperationId([6; 16]),
            |c| c.wipe.level = WipeLevel::Account,
            |c| c.nonce = [9; 32],
            |c| c.issued_at = 103,
            |c| c.expires_at = 203,
        ];
        for change in changes {
            let mut row = original;
            change(&mut row.challenge);
            row.head.wipe = row.challenge.wipe;
            let live = row.head.wipe.binding;
            let mut store = Memory::new(row);
            assert_eq!(
                acknowledge(&mut store, live, &proof(original), 110),
                Err(Denial::ChallengeMismatch)
            );
            // Match every field in storage while retaining the old signature.
            assert_eq!(
                acknowledge(&mut store, live, &proof(row), 110),
                Err(Denial::InvalidSignature)
            );
            assert!(store.row == row);
        }
    }

    #[test]
    fn failures_do_not_burn_the_nonce() {
        let row = pending();
        let live = row.head.wipe.binding;
        let mut store = Memory::new(row);
        assert_eq!(
            acknowledge(&mut store, binding(21, 31, 42), &proof(row), 110),
            Err(Denial::WrongBinding)
        );
        for now in [i64::MIN, 101, 202, i64::MAX] {
            assert_eq!(
                acknowledge(&mut store, live, &proof(row), now),
                Err(Denial::InvalidWindow)
            );
        }
        let mut bad = proof(row);
        bad.signature[63] ^= 1;
        assert_eq!(
            acknowledge(&mut store, live, &bad, 110),
            Err(Denial::InvalidSignature)
        );
        assert!(store.row == row);
        assert_eq!(
            acknowledge(&mut store, live, &proof(row), 201),
            Ok(Receipt::Acknowledged)
        );
    }

    #[test]
    fn missing_or_inconsistent_authority_fails_closed() {
        let changes: [fn(&mut Snapshot); 8] = [
            |r| r.challenge.nonce = [0; 32],
            |r| r.challenge.expires_at = i64::MAX,
            |r| r.challenge.issued_at = 100,
            |r| r.head.pending_at = None,
            |r| r.head.pending_at = Some(99),
            |r| r.head.wipe.generation = 2,
            |r| r.token_sha256 = [0; 32],
            |r| r.ack_signature = Some(SIGNATURE),
        ];
        for change in changes {
            let mut row = pending();
            change(&mut row);
            let mut store = Memory::new(row);
            assert!(acknowledge(&mut store, row.head.wipe.binding, &proof(row), 110).is_err());
            assert!(store.row == row);
        }
    }

    fn wiped() -> Snapshot {
        let mut row = pending();
        row.head.ack = Some(Evidence {
            sha256: ACK_DIGEST,
            at: 110,
        });
        row.ack_signature = Some(SIGNATURE);
        row.head.execution = Some(Evidence {
            sha256: [9; 32],
            at: 250,
        });
        row
    }

    fn fresh() -> Replacement {
        Replacement {
            binding: binding(21, 32, 42),
            token_sha256: [10; 32],
        }
    }

    struct Principal {
        global_permissions: &'static [&'static str],
    }

    impl sealed::Principal for Principal {
        fn global_actor(&self, required: &[&str]) -> Option<ActorId> {
            assert_eq!(required, ["mam.write"]);
            self.global_permissions
                .iter()
                .any(|permission| required.contains(permission))
                .then(|| ActorId::new(52).unwrap())
        }
    }

    fn approval(row: Snapshot, replacement: Replacement, at: i64) -> Approval {
        let admin = Principal {
            global_permissions: &["mam.write"],
        };
        Approval::authorize(&admin, row.head.wipe, replacement, at).unwrap()
    }

    #[test]
    fn approval_requires_global_mam_write_and_binds_the_approver() {
        let row = wiped();
        for global_permissions in [&[][..], &["mam.read"]] {
            let principal = Principal { global_permissions };
            assert_eq!(
                Approval::authorize(&principal, row.head.wipe, fresh(), 300).err(),
                Some(Denial::ApprovalRequired)
            );
        }
        let grant = approval(row, fresh(), 300);
        assert_eq!(grant.actor.get(), 52);
        assert_ne!(grant.actor, row.head.issued_by);
        assert!(grant.wipe == row.head.wipe);
        assert!(grant.replacement == fresh());
        assert_eq!(grant.at, 300);
    }

    #[test]
    fn fresh_approval_allows_only_one_quarantined_replacement() {
        let row = wiped();
        let live = row.head.wipe.binding;
        let mut store = Memory::new(row);
        let grant = || Some(approval(row, fresh(), 300));
        let result = reenroll(&mut store, live, fresh(), grant(), 301).unwrap();
        assert_eq!(format!("{result:?}"), "ReplacementQuarantined");
        assert_eq!(
            reenroll(&mut store, live, fresh(), grant(), 302),
            Err(Denial::Storage(StoreError::Conflict))
        );
        assert_eq!(
            acknowledge(&mut store, live, &proof(row), 303),
            Err(Denial::NonceReplay)
        );
    }

    #[test]
    fn approval_must_be_fresh_and_specific_to_both_ends() {
        let row = wiped();
        let live = row.head.wipe.binding;
        let mut store = Memory::new(row);
        let mut wrong_command = row;
        wrong_command.head.wipe.generation = 2;
        let mut wrong_token = fresh();
        wrong_token.token_sha256 = [11; 32];
        let mut wrong_device = fresh();
        wrong_device.binding = binding(21, 33, 42);
        // Still within the age limit, but not strictly after execution.
        let simultaneous = Some(approval(row, fresh(), 250));
        assert_eq!(
            reenroll(&mut store, live, fresh(), simultaneous, 251),
            Err(Denial::ApprovalRequired)
        );
        for grant in [
            None,
            Some(approval(wrong_command, fresh(), 300)),
            Some(approval(row, wrong_token, 300)),
            Some(approval(row, wrong_device, 300)),
            Some(approval(row, fresh(), 299)),
            Some(approval(row, fresh(), 600)),
        ] {
            assert_eq!(
                reenroll(&mut store, live, fresh(), grant, 599),
                Err(Denial::ApprovalRequired)
            );
        }
        assert!(!store.replaced);
    }

    #[test]
    fn even_approved_replacements_require_fresh_credentials_and_same_owner() {
        let row = wiped();
        let mut store = Memory::new(row);
        let changes: [fn(&mut Replacement); 7] = [
            |r| r.token_sha256 = [8; 32],
            |r| r.token_sha256 = [0; 32],
            |r| r.binding.tenant_id = 12,
            |r| r.binding = binding(22, 32, 42),
            |r| r.binding = binding(21, 31, 42),
            |r| r.binding = binding(21, 32, 41),
            |r| r.binding = binding(21, 32, 40),
        ];
        for change in changes {
            let mut new = fresh();
            change(&mut new);
            let grant = Some(approval(row, new, 300));
            assert!(reenroll(&mut store, row.head.wipe.binding, new, grant, 301).is_err());
        }
        assert!(!store.replaced);
    }

    #[test]
    fn ack_alone_or_unverified_history_never_clears_the_fence() {
        let changes: [fn(&mut Snapshot); 5] = [
            |r| r.head.execution = None,
            |r| r.head.ack = None,
            |r| r.ack_signature = None,
            |r| r.ack_signature = Some([0; 64]),
            |r| r.head.ack.as_mut().unwrap().sha256 = [1; 32],
        ];
        for change in changes {
            let mut row = wiped();
            change(&mut row);
            let mut store = Memory::new(row);
            let grant = Some(approval(row, fresh(), 300));
            assert!(reenroll(&mut store, row.head.wipe.binding, fresh(), grant, 301).is_err());
            assert!(!store.replaced);
        }
    }
}
