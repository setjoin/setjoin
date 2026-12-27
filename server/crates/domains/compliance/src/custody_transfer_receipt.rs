//! In-memory custody of one verified eDiscovery export. The caller supplies the
//! authorized tenant's holds, case pin and initial custodian. Authenticate each
//! party's acknowledgment independently and retain the latest receipt separately
//! from the transfer records. Unkeyed checksums alone cannot prove identity or
//! detect a rewritten history without that trusted receipt.
#![forbid(unsafe_code)]

use crate::ediscovery_export_manifest::{ExportManifest, ExportObject, ManifestError};
use crate::ediscovery_hold::HoldManager;
use setjoin_contracts::ids::{ActorId, Digest};
use sha2::{Digest as _, Sha256};
use std::fmt;

pub const MAX_TRANSFERS: usize = 4096;
const GENESIS: Digest = Digest([0; 32]);

/// The manifest pin must come from the authorized case record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportScope {
    pub tenant_id: i64,
    pub case_id: i64,
    pub manifest_digest: Digest,
}

/// Identifying evidence stays out of receipts and diagnostics.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Handoff {
    pub scope: ExportScope,
    pub sequence: i64,
    pub parent_digest: Digest,
    pub sender: ActorId,
    pub recipient: ActorId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    Sender,
    Recipient,
}

impl Handoff {
    /// V1 commits to the role, scope, chain position and ordered parties.
    /// Integers are big-endian i64, digests are raw SHA-256 bytes.
    pub fn acknowledgment_digest(&self, party: Party) -> Digest {
        let role = match party {
            Party::Sender => 1_u8,
            Party::Recipient => 2_u8,
        };
        let hash = Sha256::new()
            .chain_update(b"setjoin/ediscovery-custody/ack/v1\0")
            .chain_update([role])
            .chain_update(self.scope.tenant_id.to_be_bytes())
            .chain_update(self.scope.case_id.to_be_bytes())
            .chain_update(self.scope.manifest_digest.0)
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(self.parent_digest.0)
            .chain_update(self.sender.get().to_be_bytes())
            .chain_update(self.recipient.get().to_be_bytes())
            .finalize();
        Digest(hash.into())
    }
}

/// Bind the checksum acknowledged by the party to its verified principal.
#[derive(Clone, Copy)]
pub struct Acknowledgment {
    pub actor: ActorId,
    pub digest: Digest,
}

#[derive(Clone, Copy)]
pub struct Transfer {
    pub handoff: Handoff,
    pub sent: Acknowledgment,
    pub received: Acknowledgment,
}

/// Only the sequence and the domain-separated checksum leave the ledger.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub sequence: i64,
    pub checksum: Digest,
}

impl fmt::Debug for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receipt")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    InvalidManifest(ManifestError),
    SelfTransfer,
    SequenceOverflow,
    InvalidSequence,
    WrongParent,
    WrongCustodian,
    InvalidAcknowledgment,
    InvalidCount,
    ReceiptMismatch,
}

/// Keeps a fixed-size export scope, current custodian and latest receipt.
#[derive(Clone)]
pub struct CustodyLedger {
    scope: ExportScope,
    custodian: ActorId,
    head: Option<Receipt>,
}

impl CustodyLedger {
    /// Verify the canonical manifest, active bindings and complete delivered
    /// inventory before permitting the first handoff.
    pub fn new(
        scope: ExportScope,
        custodian: ActorId,
        manifest: &ExportManifest,
        holds: &HoldManager,
        objects: &[ExportObject<'_>],
    ) -> Result<Self, Error> {
        // The manifest verifier enforces a single case across all entries.
        if scope.tenant_id <= 0
            || scope.case_id <= 0
            || scope.manifest_digest == GENESIS
            || manifest.entries.first().map(|e| e.binding.scope.case_id) != Some(scope.case_id)
        {
            return Err(Error::InvalidScope);
        }
        manifest
            .verify(scope.manifest_digest, holds, objects)
            .map_err(Error::InvalidManifest)?;
        Ok(Self {
            scope,
            custodian,
            head: None,
        })
    }

    fn next_link(&self) -> Result<(i64, Digest), Error> {
        match self.head {
            None => Ok((1, GENESIS)),
            Some(head) => Ok((
                head.sequence
                    .checked_add(1)
                    .ok_or(Error::SequenceOverflow)?,
                head.checksum,
            )),
        }
    }

    /// Construct the next proposal without consuming a sequence number.
    pub fn propose(&self, recipient: ActorId) -> Result<Handoff, Error> {
        if recipient == self.custodian {
            return Err(Error::SelfTransfer);
        }
        let (sequence, parent_digest) = self.next_link()?;
        Ok(Handoff {
            scope: self.scope,
            sequence,
            parent_digest,
            sender: self.custodian,
            recipient,
        })
    }

    /// Both parties must acknowledge this exact proposal. Failure leaves
    /// custody, the parent checksum and the next sequence unchanged.
    pub fn append(&mut self, transfer: &Transfer) -> Result<Receipt, Error> {
        let handoff = &transfer.handoff;
        if handoff.scope != self.scope {
            return Err(Error::InvalidScope);
        }
        let (sequence, parent_digest) = self.next_link()?;
        if handoff.sequence != sequence {
            return Err(Error::InvalidSequence);
        }
        if handoff.parent_digest != parent_digest {
            return Err(Error::WrongParent);
        }
        if handoff.sender != self.custodian {
            return Err(Error::WrongCustodian);
        }
        if handoff.sender == handoff.recipient {
            return Err(Error::SelfTransfer);
        }
        if transfer.sent.actor != handoff.sender
            || transfer.received.actor != handoff.recipient
            || transfer.sent.digest != handoff.acknowledgment_digest(Party::Sender)
            || transfer.received.digest != handoff.acknowledgment_digest(Party::Recipient)
        {
            return Err(Error::InvalidAcknowledgment);
        }
        let hash = Sha256::new()
            .chain_update(b"setjoin/ediscovery-custody/receipt/v1\0")
            .chain_update(transfer.sent.digest.0)
            .chain_update(transfer.received.digest.0)
            .finalize();
        let receipt = Receipt {
            sequence,
            checksum: Digest(hash.into()),
        };
        self.custodian = handoff.recipient;
        self.head = Some(receipt);
        Ok(receipt)
    }

    /// Replay a nonempty range from this state through an independently
    /// retained inclusive end. Never advance the ledger or return partial counts.
    pub fn verify(&self, transfers: &[Transfer], expected_head: Receipt) -> Result<usize, Error> {
        if !(1..=MAX_TRANSFERS).contains(&transfers.len()) {
            return Err(Error::InvalidCount);
        }
        let mut replay = self.clone();
        for transfer in transfers {
            replay.append(transfer)?;
        }
        if replay.head != Some(expected_head) {
            return Err(Error::ReceiptMismatch);
        }
        Ok(transfers.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custodian_bundle::HoldSnapshot;
    use crate::ediscovery_export_manifest::ExportItem;
    use crate::ediscovery_hold::{HoldBinding, HoldScope};

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn bundle() -> (
        ExportScope,
        HoldManager,
        ExportManifest,
        ExportObject<'static>,
    ) {
        let binding = HoldBinding {
            hold_id: 31,
            scope: HoldScope {
                case_id: 11,
                custodian_id: 22,
                mailbox_id: 44,
                search_id: None,
            },
            placed_at_unix_seconds: 66,
        };
        let mut holds = HoldManager::default();
        holds.place(binding).unwrap();
        let item = ExportItem {
            binding,
            snapshot: HoldSnapshot {
                case_id: 11,
                custodian_id: 22,
                hold_epoch: 77,
                max_indexable_bytes: 88,
            },
            item_id: 1001,
            bytes: b"abc",
        };
        let manifest = ExportManifest::build(&holds, &[item]).unwrap();
        let scope = ExportScope {
            tenant_id: 7,
            case_id: 11,
            manifest_digest: Digest::from_hex(
                "c682ee994f381918a4d3dbde963da95919a0b4f010443f4ef18c757e8db1d92a",
            )
            .unwrap(),
        };
        let object = ExportObject {
            sha256: Digest(Sha256::digest(item.bytes).into()),
            bytes: item.bytes,
        };
        (scope, holds, manifest, object)
    }

    fn fresh() -> CustodyLedger {
        let (scope, holds, manifest, object) = bundle();
        CustodyLedger::new(scope, actor(101), &manifest, &holds, &[object]).unwrap()
    }

    fn acknowledged(handoff: Handoff) -> Transfer {
        Transfer {
            handoff,
            sent: Acknowledgment {
                actor: handoff.sender,
                digest: handoff.acknowledgment_digest(Party::Sender),
            },
            received: Acknowledgment {
                actor: handoff.recipient,
                digest: handoff.acknowledgment_digest(Party::Recipient),
            },
        }
    }

    #[test]
    fn canonical_checksums_and_minimal_receipt() {
        let mut ledger = fresh();
        let first = acknowledged(ledger.propose(actor(202)).unwrap());
        assert_eq!(first.handoff.parent_digest, GENESIS);
        assert_eq!(
            first.sent.digest,
            Digest::from_hex("71d20ff427583298ab767464c912e0a7e3bc8def623ca3fa082442b4670023ca")
                .unwrap()
        );
        assert_eq!(
            first.received.digest,
            Digest::from_hex("498210a5c1bc5c71d1a8798ecdc210d1307dac906029f6fb838a0c8f17e76694")
                .unwrap()
        );
        let receipt = ledger.append(&first).unwrap();
        let Receipt { sequence, checksum } = receipt;
        assert_eq!(sequence, 1);
        assert_eq!(
            checksum,
            Digest::from_hex("b55452f4792eff6751bc5bd39c244f03a8de82acf8a120d02102d8ec794f3176")
                .unwrap()
        );
        assert_eq!(format!("{receipt:?}"), "Receipt { sequence: 1, .. }");
        let second = acknowledged(ledger.propose(actor(303)).unwrap());
        assert_eq!(second.handoff.sender, actor(202));
        assert_eq!(second.handoff.parent_digest, checksum);
        let end = ledger.append(&second).unwrap();
        assert_eq!(end.sequence, 2);
        assert_eq!(
            end.checksum,
            Digest::from_hex("b3bcfb93f4ebf1a75e365c1c96c8306ae9f9314c93de7d2f5500c45e6db30d5e")
                .unwrap()
        );
        assert_eq!(fresh().verify(&[first, second], end), Ok(2));
    }

    #[test]
    fn admission_requires_the_pinned_case_and_complete_verified_export() {
        let (scope, holds, manifest, object) = bundle();
        let check = |scope, holds: &HoldManager, objects: &[ExportObject<'_>]| {
            CustodyLedger::new(scope, actor(101), &manifest, holds, objects).err()
        };
        for invalid in [
            ExportScope {
                tenant_id: 0,
                ..scope
            },
            ExportScope {
                case_id: -1,
                ..scope
            },
            ExportScope {
                case_id: 12,
                ..scope
            },
            ExportScope {
                manifest_digest: GENESIS,
                ..scope
            },
        ] {
            assert_eq!(check(invalid, &holds, &[object]), Some(Error::InvalidScope));
        }
        let wrong = ExportScope {
            manifest_digest: object.sha256,
            ..scope
        };
        assert_eq!(
            check(wrong, &holds, &[object]),
            Some(Error::InvalidManifest(ManifestError::DigestMismatch))
        );
        assert_eq!(
            check(scope, &HoldManager::default(), &[object]),
            Some(Error::InvalidManifest(ManifestError::HoldMismatch))
        );
        assert_eq!(
            check(scope, &holds, &[]),
            Some(Error::InvalidManifest(ManifestError::InventoryMismatch))
        );
        let altered = ExportObject {
            bytes: b"abd",
            ..object
        };
        assert_eq!(
            check(scope, &holds, &[altered]),
            Some(Error::InvalidManifest(ManifestError::ContentMismatch))
        );
    }

    #[test]
    fn two_distinct_principals_must_acknowledge_the_same_proposal_in_their_roles() {
        let mut ledger = fresh();
        let proposal = ledger.propose(actor(202)).unwrap();
        let valid = acknowledged(proposal);
        assert_eq!(ledger.propose(actor(101)).err(), Some(Error::SelfTransfer));
        let self_ack = acknowledged(Handoff {
            recipient: proposal.sender,
            ..proposal
        });
        assert_eq!(ledger.append(&self_ack), Err(Error::SelfTransfer));

        let edits: &[fn(&mut Transfer)] = &[
            |t| t.received.actor = t.sent.actor,
            |t| t.sent.actor = t.received.actor,
            |t| t.sent.actor = actor(303),
            |t| t.received.actor = actor(303),
            |t| t.sent.digest = GENESIS,
            |t| t.received.digest = GENESIS,
            |t| t.received.digest = t.sent.digest,
            |t| t.sent.digest = t.received.digest,
            |t| {
                t.handoff.recipient = actor(303);
                t.received = acknowledged(t.handoff).received;
            },
        ];
        for edit in edits {
            let mut changed = valid;
            edit(&mut changed);
            assert_eq!(ledger.append(&changed), Err(Error::InvalidAcknowledgment));
            assert!(ledger.propose(actor(202)).unwrap() == proposal);
        }
        assert_eq!(ledger.append(&valid).unwrap().sequence, 1);
    }

    #[test]
    fn even_recomputed_acknowledgments_cannot_rebind_or_skip_a_link() {
        let mut ledger = fresh();
        let first = acknowledged(ledger.propose(actor(202)).unwrap());
        let head = ledger.append(&first).unwrap();
        assert_eq!(ledger.append(&first), Err(Error::InvalidSequence));
        let next = ledger.propose(actor(303)).unwrap();
        let scope = next.scope;
        for foreign in [
            ExportScope {
                tenant_id: 8,
                ..scope
            },
            ExportScope {
                case_id: 12,
                ..scope
            },
            ExportScope {
                manifest_digest: head.checksum,
                ..scope
            },
        ] {
            let changed = acknowledged(Handoff {
                scope: foreign,
                ..next
            });
            assert_ne!(changed.sent.digest, acknowledged(next).sent.digest);
            assert_eq!(ledger.append(&changed), Err(Error::InvalidScope));
        }
        for sequence in [i64::MIN, 0, 1, 3, i64::MAX] {
            let changed = acknowledged(Handoff { sequence, ..next });
            assert_eq!(ledger.append(&changed), Err(Error::InvalidSequence));
        }
        let splice = acknowledged(Handoff {
            parent_digest: GENESIS,
            ..next
        });
        assert_eq!(ledger.append(&splice), Err(Error::WrongParent));
        let previous = acknowledged(Handoff {
            sender: actor(101),
            ..next
        });
        assert_eq!(ledger.append(&previous), Err(Error::WrongCustodian));
        assert_eq!(ledger.head, Some(head));
        assert_eq!(ledger.append(&acknowledged(next)).unwrap().sequence, 2);
    }

    #[test]
    fn returning_to_the_same_parties_requires_fresh_acknowledgments() {
        let mut ledger = fresh();
        let outbound = acknowledged(ledger.propose(actor(202)).unwrap());
        ledger.append(&outbound).unwrap();
        let returned = acknowledged(ledger.propose(actor(101)).unwrap());
        ledger.append(&returned).unwrap();
        let next = acknowledged(ledger.propose(actor(202)).unwrap());
        for stale in [
            Transfer {
                sent: outbound.sent,
                ..next
            },
            Transfer {
                received: outbound.received,
                ..next
            },
        ] {
            assert_eq!(ledger.append(&stale), Err(Error::InvalidAcknowledgment));
        }
        assert_eq!(ledger.append(&next).unwrap().sequence, 3);
    }

    #[test]
    fn replay_checks_the_independent_end_and_preserves_the_start() {
        let reader = fresh();
        let mut ledger = reader.clone();
        let first = acknowledged(ledger.propose(actor(202)).unwrap());
        let start = ledger.append(&first).unwrap();
        let retained = ledger.clone();
        let second = acknowledged(ledger.propose(actor(303)).unwrap());
        let end = ledger.append(&second).unwrap();
        let fork = acknowledged(retained.propose(actor(404)).unwrap());
        assert_eq!(reader.verify(&[first], end), Err(Error::ReceiptMismatch));
        assert_eq!(
            reader.verify(&[first, second], start),
            Err(Error::ReceiptMismatch)
        );
        assert_eq!(
            reader.verify(&[first, fork], end),
            Err(Error::ReceiptMismatch)
        );
        assert_eq!(
            reader.verify(&[second, first], end),
            Err(Error::InvalidSequence)
        );
        assert_eq!(
            reader.verify(&[first, first], end),
            Err(Error::InvalidSequence)
        );
        assert_eq!(retained.verify(&[second], end), Ok(1));
        assert_eq!(retained.head, Some(start));
        assert_eq!(reader.head, None);
    }

    #[test]
    fn work_and_sequence_limits_fail_closed() {
        let mut ledger = fresh();
        let first = acknowledged(ledger.propose(actor(202)).unwrap());
        let head = ledger.append(&first).unwrap();
        assert_eq!(ledger.verify(&[], head), Err(Error::InvalidCount));
        assert_eq!(
            ledger.verify(&vec![first; MAX_TRANSFERS + 1], head),
            Err(Error::InvalidCount)
        );
        let last = Receipt {
            sequence: i64::MAX,
            ..head
        };
        ledger.head = Some(last);
        let next = acknowledged(Handoff {
            sender: actor(202),
            recipient: actor(303),
            ..first.handoff
        });
        assert_eq!(ledger.append(&next), Err(Error::SequenceOverflow));
        assert_eq!(ledger.head, Some(last));
    }
}
