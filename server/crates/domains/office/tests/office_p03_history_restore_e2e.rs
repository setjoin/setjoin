//! P03 (#1061) exercises the in-memory history with host-supplied document bytes.

mod support;

use std::time::{Duration, UNIX_EPOCH};

use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId};
use setjoin_office::coauthor::DocumentId;
use setjoin_office::office_history_restore::{
    Access, Entry, Error, Grant, History, Protections, RestoreOutcome, Scope, Snapshot, Version,
};
use setjoin_office_docx::Document;
use sha2::{Digest as _, Sha256};

fn access(generation: Generation, can_write: bool) -> Access {
    let grant = Grant {
        actor: ActorId::new(17).unwrap(),
        scope: Scope {
            tenant_id: 1,
            document: DocumentId {
                account_id: MailboxId::new(2).unwrap(),
                space_id: SpaceId::new(3).unwrap(),
                node_id: NodeId::new(4).unwrap(),
                epoch: Generation(5),
            },
        },
        generation,
        expires_at: UNIX_EPOCH + Duration::from_secs(120),
        can_write,
    };
    Access {
        actor: grant.actor,
        scope: grant.scope,
        current_generation: generation,
        now: UNIX_EPOCH + Duration::from_secs(60),
        grant: Some(grant),
        deleted: false,
        protections: Protections::default(),
    }
}

fn edit(scope: Scope, revision: u64, author: i64, bytes: &[u8]) -> Entry {
    Entry {
        version: Version {
            scope,
            revision,
            sha256: Digest(Sha256::digest(bytes).into()),
        },
        author: ActorId::new(author).unwrap(),
        recorded_at: UNIX_EPOCH + Duration::from_secs(revision),
        deleted: false,
        protections: Protections::default(),
        restored_from: None,
    }
}

fn snapshot(entry: Entry, bytes: &[u8]) -> Snapshot<'_> {
    Snapshot {
        version: entry.version,
        bytes: Some(bytes),
    }
}

#[test]
fn restoring_the_middle_docx_edit_appends_a_verified_copy_and_keeps_the_timeline() {
    let original = support::package(support::BODY, None);
    let mut doc = Document::open(&original).unwrap();
    doc.set_paragraph_text(0, "Reviewed draft").unwrap();
    let reviewed = doc.save().unwrap();
    doc.set_paragraph_text(0, "Later rewrite").unwrap();
    let latest = doc.save().unwrap();

    let reader = access(Generation(8), false);
    let scope = reader.scope;
    let first = edit(scope, 1, 11, &original);
    let mut chosen = edit(scope, 4, 12, &reviewed);
    chosen.protections.legal_hold = true;
    let mut head = edit(scope, 9, 11, &latest);
    head.protections.delete_protected = true;
    let before = [first, chosen, head];
    let mut history = History::load(scope, before.to_vec()).unwrap();
    let timeline = history.timeline(reader).unwrap();
    assert_eq!(timeline, &before);
    let source = snapshot(timeline[1], &reviewed);
    let base = snapshot(timeline[2], &latest);
    let pin = history.pin_diff(reader, source, base).unwrap();
    assert_eq!(pin.source(), chosen.version);
    assert_eq!(pin.base(), head.version);
    assert_eq!(history.restore(reader, pin, source), Err(Error::Denied));

    let mut writer = access(Generation(9), true);
    writer.now += Duration::from_secs(10);
    let wrong_bytes = snapshot(chosen, &latest);
    assert_eq!(
        history.restore(writer, pin, wrong_bytes),
        Err(Error::Integrity)
    );
    assert_eq!(history.timeline(writer).unwrap(), &before);

    let expected = Entry {
        version: Version {
            revision: 10,
            ..chosen.version
        },
        author: writer.actor,
        recorded_at: writer.now,
        deleted: false,
        protections: Protections {
            legal_hold: true,
            delete_protected: true,
        },
        restored_from: Some(4),
    };
    assert_eq!(
        history.restore(writer, pin, snapshot(chosen, &reviewed)),
        Ok(RestoreOutcome::Published(expected))
    );
    let after = history.timeline(writer).unwrap();
    assert_eq!(after, &[first, chosen, head, expected]);

    // Reopen the host's content by the published digest and verify it against the reloaded head.
    let reloaded = History::load(scope, after.to_vec()).unwrap();
    let restored = *reloaded.timeline(writer).unwrap().last().unwrap();
    let bytes = [&original, &reviewed, &latest]
        .into_iter()
        .find(|bytes| Digest(Sha256::digest(bytes).into()) == restored.version.sha256)
        .unwrap();
    let comparison = reloaded
        .pin_diff(writer, base, snapshot(restored, bytes))
        .unwrap();
    assert_eq!(comparison.base(), expected.version);
    let reopened = Document::open(bytes).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "Reviewed draft");
    assert_eq!(paragraphs[1].text(), "untouched");
}

#[test]
fn a_concurrent_edit_with_the_chosen_bytes_still_requires_explicit_review() {
    let writer = access(Generation(8), true);
    let scope = writer.scope;
    let chosen = edit(scope, 1, 11, b"draft");
    let head = edit(scope, 2, 12, b"rewrite");
    let history = History::load(scope, vec![chosen, head]).unwrap();
    let source = snapshot(chosen, b"draft");
    let pin = history
        .pin_diff(writer, source, snapshot(head, b"rewrite"))
        .unwrap();

    let mut concurrent = edit(scope, 3, 13, b"draft");
    concurrent.recorded_at = writer.now + Duration::from_secs(1);
    concurrent.protections.delete_protected = true;
    let entries = [chosen, head, concurrent];
    let mut latest = History::load(scope, entries.to_vec()).unwrap();
    let mut live = access(Generation(9), true);
    live.now = concurrent.recorded_at + Duration::from_secs(1);
    live.protections.legal_hold = true;
    assert_eq!(
        latest.restore(live, pin, snapshot(concurrent, b"draft")),
        Err(Error::Integrity)
    );
    assert_eq!(
        latest.restore(live, pin, source),
        Ok(RestoreOutcome::Branch {
            proposal: pin,
            current: concurrent.version,
            protections: Protections {
                legal_hold: true,
                delete_protected: true,
            },
        })
    );
    assert_eq!(latest.timeline(live).unwrap(), &entries);
}
