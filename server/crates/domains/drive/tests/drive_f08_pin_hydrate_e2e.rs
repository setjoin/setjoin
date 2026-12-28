//! Files-On-Demand lifecycle across the public Drive cache API (#1151).

use setjoin_drive::files_on_demand_policy::{
    FileState::{CloudOnly, DirtyLocal, Evicting, Hydrated, PinnedLocal},
    FilesOnDemandPolicy, PolicyError,
    PolicyError::{DigestMismatch, InvalidTransition, Pinned, QuotaExceeded, UnsyncedChanges},
};
use setjoin_drive::git_blob_gc_plan::BlobDigest;
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> BlobDigest {
    Sha256::digest(bytes).into()
}

#[test]
fn each_download_must_verify_before_pinning_even_after_eviction() -> Result<(), PolicyError> {
    let mut cache = FilesOnDemandPolicy::new(8);
    let file = 11;
    let first = digest(b"v1");
    let next = digest(b"v2");

    assert_eq!(cache.hydrate(file, b"v", first), Err(DigestMismatch));
    assert_eq!(cache.state(file), CloudOnly);
    assert_eq!(cache.used_bytes(), 0);
    assert_eq!(cache.set_pinned(file, true), Err(InvalidTransition));

    cache.hydrate(file, b"v1", first)?;
    assert_eq!(cache.state(file), Hydrated);
    cache.set_pinned(file, true)?;
    cache.set_pinned(file, true)?;
    assert_eq!(cache.hydrate(file, b"v2", next), Err(InvalidTransition));
    assert_eq!(cache.state(file), PinnedLocal);
    assert_eq!(cache.begin_eviction(file), Err(Pinned));
    assert_eq!(cache.finish_eviction(file), Err(InvalidTransition));
    assert_eq!(cache.used_bytes(), 2);

    cache.set_pinned(file, false)?;
    assert_eq!(cache.state(file), Hydrated);
    assert_eq!(cache.used_bytes(), 2);
    cache.begin_eviction(file)?;
    cache.finish_eviction(file)?;
    assert_eq!(cache.state(file), CloudOnly);
    assert_eq!(cache.used_bytes(), 0);

    assert_eq!(cache.hydrate(file, b"v1", next), Err(DigestMismatch));
    assert_eq!(cache.state(file), CloudOnly);
    assert_eq!(cache.set_pinned(file, true), Err(InvalidTransition));
    cache.hydrate(file, b"v2", next)?;
    assert_eq!(cache.finish_eviction(file), Err(InvalidTransition));
    assert_eq!(cache.state(file), Hydrated);
    assert_eq!(cache.used_bytes(), 2);
    Ok(())
}

#[test]
fn rejected_growth_preserves_the_last_edit_and_its_pin() -> Result<(), PolicyError> {
    let mut cache = FilesOnDemandPolicy::new(7);
    let draft = 21;
    let peer = 22;
    cache.hydrate(draft, b"v1", digest(b"v1"))?;
    cache.hydrate(peer, b"ref", digest(b"ref"))?;
    cache.set_pinned(draft, true)?;
    cache.mark_dirty(draft, b"old")?;
    cache.mark_dirty(draft, b"edit")?;
    assert_eq!(cache.used_bytes(), 7);
    assert_eq!(cache.mark_dirty(draft, b"extra"), Err(QuotaExceeded));
    assert_eq!(cache.state(draft), DirtyLocal { pinned: true });
    assert_eq!(cache.used_bytes(), 7);

    // Neither a late upload nor the refused replacement can clear this edit.
    for stale in [digest(b"old"), digest(b"extra")] {
        assert_eq!(cache.confirm_sync(draft, stale), Err(DigestMismatch));
        assert_eq!(cache.begin_eviction(draft), Err(UnsyncedChanges));
    }
    cache.set_pinned(draft, false)?;
    assert_eq!(cache.state(draft), DirtyLocal { pinned: false });
    assert_eq!(cache.begin_eviction(draft), Err(UnsyncedChanges));
    cache.set_pinned(draft, true)?;
    cache.confirm_sync(draft, digest(b"edit"))?;
    assert_eq!(cache.state(draft), PinnedLocal);
    assert_eq!(cache.begin_eviction(draft), Err(Pinned));
    assert_eq!(cache.used_bytes(), 7);

    cache.set_pinned(draft, false)?;
    cache.begin_eviction(draft)?;
    cache.finish_eviction(draft)?;
    assert_eq!(cache.state(peer), Hydrated);
    assert_eq!(cache.used_bytes(), 3);
    Ok(())
}

#[test]
fn overlapping_evictions_release_space_only_for_completed_removals() -> Result<(), PolicyError> {
    let mut cache = FilesOnDemandPolicy::new(6);
    let small = 31;
    let large = 32;
    let incoming = 33;
    cache.hydrate(small, b"ab", digest(b"ab"))?;
    cache.hydrate(large, b"data", digest(b"data"))?;
    cache.begin_eviction(large)?;
    cache.begin_eviction(small)?;
    assert_eq!(cache.state(large), Evicting);
    assert_eq!(cache.set_pinned(large, true), Err(InvalidTransition));
    assert_eq!(cache.mark_dirty(large, b"x"), Err(InvalidTransition));
    assert_eq!(
        cache.hydrate(incoming, b"x", digest(b"x")),
        Err(QuotaExceeded)
    );
    assert_eq!(cache.used_bytes(), 6);

    cache.finish_eviction(small)?;
    assert_eq!(cache.state(small), CloudOnly);
    assert_eq!(cache.state(large), Evicting);
    assert_eq!(cache.used_bytes(), 4);
    cache.cancel_eviction(large)?;
    assert_eq!(cache.state(large), Hydrated);
    assert_eq!(cache.finish_eviction(large), Err(InvalidTransition));
    assert_eq!(cache.finish_eviction(small), Err(InvalidTransition));
    assert_eq!(cache.used_bytes(), 4);
    assert_eq!(
        cache.hydrate(incoming, b"new", digest(b"new")),
        Err(QuotaExceeded)
    );
    assert_eq!(cache.state(incoming), CloudOnly);

    // Reuse exactly the two released bytes before retrying the larger removal.
    cache.hydrate(small, b"ab", digest(b"ab"))?;
    cache.set_pinned(small, true)?;
    assert_eq!(cache.used_bytes(), 6);
    cache.begin_eviction(large)?;
    cache.finish_eviction(large)?;
    assert_eq!(cache.state(large), CloudOnly);
    assert_eq!(cache.state(small), PinnedLocal);
    assert_eq!(cache.used_bytes(), 2);
    cache.hydrate(incoming, b"new", digest(b"new"))?;
    assert_eq!(cache.state(incoming), Hydrated);
    assert_eq!(cache.used_bytes(), 5);
    Ok(())
}
