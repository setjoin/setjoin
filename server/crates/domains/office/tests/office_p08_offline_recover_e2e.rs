//! P08 (#1065) exercises local edit publication and restart through the public journal API.

use std::time::UNIX_EPOCH;

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_office::office_offline_journal::{
    Error, Journal, Scope, State, MAX_EDITS, MAX_PAYLOAD_BYTES,
};

// P08 stores magic and scope digest, then length, sequence, revision and checksum
// around each payload. The final seal is a frame with an empty payload.
const HEADER_BYTES: usize = 4 + 32;
const FRAME_OVERHEAD: usize = 4 + 8 + 8 + 32;

fn scope() -> Scope {
    Scope {
        tenant_id: 11,
        user_id: ActorId::new(12).unwrap(),
        space_id: SpaceId::new(13).unwrap(),
        document_id: NodeId::new(14).unwrap(),
        session_id: "e47bd845-2b57-4e9f-a425-77f37b5a8c01".into(),
        base_revision: VersionId::new(15).unwrap(),
    }
}

fn image(journal: &Journal, active: &Scope) -> Vec<u8> {
    let mut bytes = Vec::new();
    journal.persist(active, &mut bytes).unwrap();
    bytes
}

#[test]
fn interrupted_publication_preserves_the_previous_edit_and_allows_an_exact_retry() {
    let active = scope();
    let mut journal = Journal::new(&active).unwrap();
    assert_eq!(journal.append(&active, b"draft"), Ok(1));
    let published = image(&journal, &active);
    let second_frame = published.len() - FRAME_OVERHEAD;

    let replacement = b"updated\0\xff";
    assert_eq!(journal.append(&active, replacement), Ok(2));
    let mut short = vec![0; second_frame + FRAME_OVERHEAD + replacement.len() - 1];
    assert_eq!(
        journal.persist(&active, short.as_mut_slice()),
        Err(Error::Storage)
    );
    let mut partial = Journal::recover(&active, &short).unwrap();
    let (state, prefix) = partial.local(&active).unwrap();
    assert_eq!(
        state,
        State::Damaged {
            offset: second_frame
        }
    );
    assert_eq!(prefix.len(), 1);
    assert_eq!(prefix[0].payload, b"draft");
    assert_eq!(partial.append(&active, b"new"), Err(Error::Damaged));
    let mut output = Vec::new();
    assert_eq!(partial.persist(&active, &mut output), Err(Error::Damaged));
    assert!(output.is_empty());

    let mut restarted = Journal::recover(&active, &published).unwrap();
    assert_eq!(restarted.local(&active).unwrap().0, State::Ready);
    assert_eq!(restarted.append(&active, replacement), Ok(2));
    let retry = image(&restarted, &active);
    assert_eq!(retry, image(&journal, &active));
    let recovered = Journal::recover(&active, &retry).unwrap();
    let (state, edits) = recovered.local(&active).unwrap();
    assert_eq!(state, State::Ready);
    assert_eq!(edits.len(), 2);
    assert_eq!(edits[0].payload, b"draft");
    assert_eq!(edits[1].payload, replacement);
    assert_eq!(edits[1].sequence, 2);
    assert_eq!(edits[1].base_revision, active.base_revision);
}

#[test]
fn recovery_stops_at_the_first_bad_frame_even_with_an_intact_suffix() {
    let active = scope();
    let mut journal = Journal::new(&active).unwrap();
    assert_eq!(journal.append(&active, b"first"), Ok(1));
    assert_eq!(journal.append(&active, b"second"), Ok(2));
    assert_eq!(journal.append(&active, b"third"), Ok(3));
    let saved = image(&journal, &active);
    assert_eq!(
        Journal::recover(&active, &saved[..HEADER_BYTES - 1]).err(),
        Some(Error::InvalidHeader)
    );

    let offset = HEADER_BYTES + FRAME_OVERHEAD + b"first".len();
    let mut oversized = saved.clone();
    let length = (MAX_PAYLOAD_BYTES as u32 + 1).to_be_bytes();
    oversized[offset..offset + length.len()].copy_from_slice(&length);
    let mut corrupted = saved.clone();
    corrupted[offset + FRAME_OVERHEAD + b"second".len() - 1] ^= 1;
    for damaged in [oversized, corrupted] {
        let recovered = Journal::recover(&active, &damaged).unwrap();
        let (state, edits) = recovered.local(&active).unwrap();
        assert_eq!(state, State::Damaged { offset });
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].payload, b"first");
    }

    let offset = saved.len() - FRAME_OVERHEAD;
    let mut trailing = saved.clone();
    trailing.push(0);
    for damaged in [&saved[..offset], &saved[..saved.len() - 1], &trailing[..]] {
        let recovered = Journal::recover(&active, damaged).unwrap();
        let (state, edits) = recovered.local(&active).unwrap();
        assert_eq!(state, State::Damaged { offset });
        assert_eq!(edits.len(), 3);
        assert_eq!(edits[2].payload, b"third");
    }
}

#[test]
fn recovered_edits_stay_local_to_the_pinned_scope_without_a_write_grant() {
    let active = scope();
    let mut journal = Journal::new(&active).unwrap();
    assert_eq!(journal.append(&active, b""), Err(Error::EmptyEdit));
    assert_eq!(journal.append(&active, b"private draft"), Ok(1));
    let saved = image(&journal, &active);
    let mut recovered = Journal::recover(&active, &saved).unwrap();

    for other in [
        Scope {
            tenant_id: 21,
            ..active.clone()
        },
        Scope {
            user_id: ActorId::new(22).unwrap(),
            ..active.clone()
        },
        Scope {
            space_id: SpaceId::new(23).unwrap(),
            ..active.clone()
        },
        Scope {
            document_id: NodeId::new(24).unwrap(),
            ..active.clone()
        },
        Scope {
            session_id: "e47bd845-2b57-4e9f-a425-77f37b5a8c02".into(),
            ..active.clone()
        },
        Scope {
            base_revision: VersionId::new(25).unwrap(),
            ..active.clone()
        },
    ] {
        assert_eq!(
            Journal::recover(&other, &saved).err(),
            Some(Error::WrongScope)
        );
        assert_eq!(recovered.local(&other).err(), Some(Error::WrongScope));
        assert_eq!(recovered.append(&other, b"edit"), Err(Error::WrongScope));
    }
    assert_eq!(
        recovered
            .reconnect(&active, UNIX_EPOCH, UNIX_EPOCH, None)
            .err(),
        Some(Error::Denied)
    );
    assert_eq!(image(&recovered, &active), saved);
    assert_eq!(recovered.append(&active, b"still offline"), Ok(2));
}

#[test]
fn edit_count_limit_survives_restart_with_payload_capacity_to_spare() {
    let active = scope();
    let mut journal = Journal::new(&active).unwrap();
    for sequence in 1..=MAX_EDITS as u64 {
        assert_eq!(
            journal.append(&active, &sequence.to_be_bytes()),
            Ok(sequence)
        );
    }
    assert_eq!(journal.append(&active, b"x"), Err(Error::Limit));
    let saved = image(&journal, &active);
    drop(journal);

    let mut recovered = Journal::recover(&active, &saved).unwrap();
    let (state, edits) = recovered.local(&active).unwrap();
    assert_eq!(state, State::Ready);
    assert_eq!(edits.len(), 65_536);
    for (index, edit) in edits.iter().enumerate() {
        let sequence = index as u64 + 1;
        assert_eq!(edit.sequence, sequence);
        assert_eq!(edit.base_revision, active.base_revision);
        assert_eq!(edit.payload, sequence.to_be_bytes());
    }
    assert_eq!(recovered.append(&active, b"x"), Err(Error::Limit));
    assert_eq!(image(&recovered, &active), saved);
}

#[test]
fn restart_restores_the_exact_remaining_payload_budget_across_edits() {
    let active = scope();
    let mut journal = Journal::new(&active).unwrap();
    let chunk = vec![0xa5; 1024 * 1024];
    for sequence in 1..=63 {
        assert_eq!(journal.append(&active, &chunk), Ok(sequence));
    }
    assert_eq!(journal.append(&active, &chunk[1..]), Ok(64));
    assert_eq!(journal.append(&active, b"ab"), Err(Error::Limit));
    let mut saved = Vec::with_capacity(HEADER_BYTES + 65 * FRAME_OVERHEAD + MAX_PAYLOAD_BYTES);
    journal.persist(&active, &mut saved).unwrap();
    drop(journal);

    let mut recovered = Journal::recover(&active, &saved).unwrap();
    drop(saved);
    assert_eq!(recovered.append(&active, b"ab"), Err(Error::Limit));
    assert_eq!(recovered.append(&active, b"a"), Ok(65));
    assert_eq!(recovered.append(&active, b"b"), Err(Error::Limit));
    let (state, edits) = recovered.local(&active).unwrap();
    assert_eq!(state, State::Ready);
    assert_eq!(edits.len(), 65);
    assert_eq!(
        edits.iter().map(|edit| edit.payload.len()).sum::<usize>(),
        MAX_PAYLOAD_BYTES
    );
    assert_eq!(edits[63].payload, chunk[1..]);
    assert_eq!(edits[64].payload, b"a");
}
