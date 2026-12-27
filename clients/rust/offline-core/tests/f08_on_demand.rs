use offline_core::on_demand::{
    CacheError, CloudFile, Download, FileRecord, FileSession, ObjectId, Scope, State,
};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_718_409_600_000; // 2024-06-15 UTC
const EXPIRY: u64 = NOW + 60_000;
const OLD: &[u8] = b"first edition";
const NEW: &[u8] = b"second edition";

fn scope() -> Scope {
    Scope {
        account_id: "alice".into(),
        space_id: "team".into(),
    }
}

fn cloud(version: u64, bytes: &[u8]) -> CloudFile {
    CloudFile {
        scope: scope(),
        object_id: ObjectId("report-42".into()),
        filename: "report.txt".into(),
        version,
        size: bytes.len() as u64,
        sha256: Sha256::digest(bytes).into(),
    }
}

fn placeholder() -> Result<FileRecord, CacheError> {
    FileRecord::placeholder(&scope(), cloud(1, OLD), EXPIRY)
}

fn stage(file: &mut FileSession<'_>, bytes: &[u8]) -> Result<Download, CacheError> {
    let id = file.begin(NOW)?;
    file.append(NOW, &id, bytes, bytes.len() as u64)?;
    Ok(id)
}

fn hydrate(file: &mut FileSession<'_>, bytes: &[u8]) -> Result<(), CacheError> {
    let id = stage(file, bytes)?;
    file.finish(NOW, &id)
}

fn assert_read(file: &mut FileSession<'_>, expected: &[u8]) -> Result<(), CacheError> {
    let handle = file.open(NOW)?;
    assert_eq!(file.read(NOW, &handle)?, expected);
    Ok(())
}

#[test]
fn listing_precedes_download_and_only_verified_content_opens() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    let entry = file.listing(NOW)?;
    assert_eq!(entry.cloud, &cloud(1, OLD));
    assert_eq!(entry.state, State::CloudOnly);
    assert_eq!(entry.local_version, None);
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    assert_eq!(file.set_pinned(NOW, true), Err(CacheError::CloudOnly));

    let id = stage(&mut file, b"first")?;
    assert_eq!(file.listing(NOW)?.state, State::Hydrating { received: 5 });
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    assert_eq!(file.begin(NOW).unwrap_err(), CacheError::Busy);
    assert_eq!(file.dehydrate(NOW), Err(CacheError::Busy));
    file.append(NOW, &id, b" edition", 8)?;
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    file.finish(NOW, &id)?;
    assert_eq!(file.listing(NOW)?.state, State::Hydrated);
    assert_read(&mut file, OLD)
}

#[test]
fn rejects_short_long_and_same_length_corrupt_downloads() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    for bad in [b"first".as_slice(), b"First edition", b"first edition!"] {
        assert_eq!(hydrate(&mut file, bad), Err(CacheError::Integrity));
        assert_eq!(file.listing(NOW)?.state, State::CloudOnly);
        assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    }
    // Size is independently binding even if the digest matches the prefix.
    let mut inconsistent = cloud(2, OLD);
    inconsistent.size += 1;
    file.update_cloud(NOW, inconsistent)?;
    assert_eq!(hydrate(&mut file, OLD), Err(CacheError::Integrity));
    file.update_cloud(NOW, cloud(3, OLD))?;
    let id = stage(&mut file, OLD)?;
    assert_eq!(file.append(NOW, &id, b"!", 1), Err(CacheError::Integrity));
    assert_eq!(file.finish(NOW, &id), Err(CacheError::Stale));
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    Ok(())
}

#[test]
fn zero_length_file_still_requires_the_empty_digest() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    let mut bad = cloud(2, b"");
    bad.sha256 = [0; 32];
    file.update_cloud(NOW, bad)?;
    let id = file.begin(NOW)?;
    assert_eq!(file.finish(NOW, &id), Err(CacheError::Integrity));
    file.update_cloud(NOW, cloud(3, b""))?;
    let id = file.begin(NOW)?;
    file.finish(NOW, &id)?;
    assert_read(&mut file, b"")
}

#[test]
fn pin_survives_offline_restart_until_expiry_even_with_an_open_handle() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    {
        let mut file = record.session(&scope())?;
        hydrate(&mut file, OLD)?;
        file.set_pinned(NOW, true)?;
    }
    {
        let mut offline = record.session(&scope())?;
        assert_eq!(offline.listing(EXPIRY - 1)?.state, State::Pinned);
        let handle = offline.open(EXPIRY - 1)?;
        assert_eq!(offline.read(EXPIRY - 1, &handle)?, OLD);
        assert_eq!(offline.read(EXPIRY, &handle), Err(CacheError::AccessDenied));
        assert_eq!(offline.open(EXPIRY).unwrap_err(), CacheError::AccessDenied);
    }
    // A clock rollback cannot revive a grant after observed expiry.
    let mut offline = record.session(&scope())?;
    assert_eq!(offline.open(NOW).unwrap_err(), CacheError::AccessDenied);
    Ok(())
}

#[test]
fn interrupted_first_download_never_becomes_a_local_copy() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let abandoned = {
        let mut file = record.session(&scope())?;
        let id = stage(&mut file, b"first")?;
        file.cancel(NOW, &id)?;
        assert_eq!(file.listing(NOW)?.state, State::CloudOnly);
        let id = stage(&mut file, b"first")?;
        assert_eq!(
            file.append(NOW, &id, b" edition", 7),
            Err(CacheError::DiskFull)
        );
        assert_eq!(file.finish(NOW, &id), Err(CacheError::Stale));
        assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
        stage(&mut file, OLD)? // crash after last byte, before promotion
    };
    let mut file = record.session(&scope())?;
    assert_eq!(file.listing(NOW)?.state, State::CloudOnly);
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    let retry = stage(&mut file, OLD)?;
    assert_eq!(file.finish(NOW, &abandoned), Err(CacheError::Stale));
    file.finish(NOW, &retry)?;
    assert_read(&mut file, OLD)
}

#[test]
fn failed_refresh_preserves_verified_pin_until_atomic_replacement() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    {
        let mut file = record.session(&scope())?;
        hydrate(&mut file, OLD)?;
        file.set_pinned(NOW, true)?;
        file.update_cloud(NOW, cloud(2, NEW))?;
        let cancelled = stage(&mut file, b"second")?;
        assert_read(&mut file, OLD)?;
        file.cancel(NOW, &cancelled)?;
        assert_read(&mut file, OLD)?;

        let id = stage(&mut file, b"second")?;
        assert_eq!(file.cancel(NOW, &cancelled), Err(CacheError::Stale));
        assert_eq!(
            file.append(NOW, &cancelled, b"x", 1),
            Err(CacheError::Stale)
        );
        assert_eq!(file.finish(NOW, &cancelled), Err(CacheError::Stale));
        assert_eq!(
            file.append(NOW, &id, b" edition", 0),
            Err(CacheError::DiskFull)
        );
        assert_read(&mut file, OLD)?;
        assert_eq!(
            hydrate(&mut file, b"Second edition"),
            Err(CacheError::Integrity)
        );
        assert_read(&mut file, OLD)?;
        stage(&mut file, b"second")?;
    }
    let mut file = record.session(&scope())?;
    let entry = file.listing(NOW)?;
    assert_eq!(entry.state, State::Pinned);
    assert_eq!(entry.cloud, &cloud(2, NEW));
    assert_eq!(entry.local_version, Some(1));
    assert_read(&mut file, OLD)?;
    hydrate(&mut file, NEW)?;
    assert_eq!(file.listing(NOW)?.state, State::Pinned);
    assert_eq!(file.listing(NOW)?.local_version, Some(2));
    assert_read(&mut file, NEW)
}

#[test]
fn readers_and_edits_arriving_mid_transfer_block_replacement() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    hydrate(&mut file, OLD)?;
    file.update_cloud(NOW, cloud(2, NEW))?;
    let id = stage(&mut file, NEW)?;
    let first = file.open(NOW)?;
    let second = file.open(NOW)?;
    assert_eq!(file.finish(NOW, &id), Err(CacheError::Busy));
    assert_eq!(file.read(NOW, &first)?, OLD);
    drop(first);
    assert_eq!(file.dehydrate(NOW), Err(CacheError::Busy));
    assert_eq!(file.begin(NOW).unwrap_err(), CacheError::Busy);
    assert_eq!(file.read(NOW, &second)?, OLD);
    drop(second);

    let id = stage(&mut file, NEW)?;
    file.set_dirty(NOW, true)?;
    assert_eq!(file.finish(NOW, &id), Err(CacheError::Dirty));
    assert_eq!(file.begin(NOW).unwrap_err(), CacheError::Dirty);
    assert_read(&mut file, OLD)?;
    file.set_dirty(NOW, false)?;
    hydrate(&mut file, NEW)?;
    assert_read(&mut file, NEW)
}

#[test]
fn free_space_requires_clean_unpinned_copy_and_preserves_cloud_version() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    {
        let mut file = record.session(&scope())?;
        hydrate(&mut file, OLD)?;
        file.set_pinned(NOW, true)?;
        assert_eq!(file.dehydrate(NOW), Err(CacheError::Pinned));
        file.set_pinned(NOW, false)?;
        file.set_dirty(NOW, true)?;
    }
    let mut file = record.session(&scope())?;
    assert!(file.listing(NOW)?.dirty);
    assert_eq!(file.dehydrate(NOW), Err(CacheError::Dirty));
    assert_read(&mut file, OLD)?;
    file.set_dirty(NOW, false)?;
    file.dehydrate(NOW)?;
    file.dehydrate(NOW)?;
    let entry = file.listing(NOW)?;
    assert_eq!(entry.cloud, &cloud(1, OLD));
    assert_eq!(entry.state, State::CloudOnly);
    assert_eq!(entry.local_version, None);
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::CloudOnly);
    hydrate(&mut file, OLD)?;
    assert_read(&mut file, OLD)
}

#[test]
fn revocation_blocks_existing_handles_new_reads_and_late_callbacks() -> Result<(), CacheError> {
    for pinned in [false, true] {
        let mut record = placeholder()?;
        {
            let mut file = record.session(&scope())?;
            hydrate(&mut file, OLD)?;
            file.set_pinned(NOW, pinned)?;
            file.update_cloud(NOW, cloud(2, NEW))?;
            let id = stage(&mut file, b"second")?;
            let handle = file.open(NOW)?;
            file.revoke();
            assert_eq!(file.read(NOW, &handle), Err(CacheError::AccessDenied));
            assert_eq!(file.open(NOW).unwrap_err(), CacheError::AccessDenied);
            assert_eq!(file.listing(NOW), Err(CacheError::AccessDenied));
            assert_eq!(file.set_pinned(NOW, true), Err(CacheError::AccessDenied));
            assert_eq!(
                file.append(NOW, &id, b" edition", 8),
                Err(CacheError::AccessDenied)
            );
            assert_eq!(file.finish(NOW, &id), Err(CacheError::AccessDenied));
        }
        let mut file = record.session(&scope())?;
        assert_eq!(file.open(NOW).unwrap_err(), CacheError::AccessDenied);
        assert_eq!(file.begin(NOW).unwrap_err(), CacheError::AccessDenied);
        assert_eq!(
            file.update_cloud(NOW, cloud(3, NEW)),
            Err(CacheError::AccessDenied)
        );
    }
    Ok(())
}

#[test]
fn expiry_before_promotion_aborts_the_transfer() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    let id = stage(&mut file, OLD)?;
    assert_eq!(file.finish(EXPIRY, &id), Err(CacheError::AccessDenied));
    assert_eq!(file.open(NOW).unwrap_err(), CacheError::AccessDenied);
    Ok(())
}

#[test]
fn cloud_head_advance_discards_only_the_obsolete_transfer() -> Result<(), CacheError> {
    let mut record = placeholder()?;
    let mut file = record.session(&scope())?;
    let first = stage(&mut file, OLD)?;
    let mut other = cloud(2, NEW);
    other.object_id = ObjectId("different-file".into());
    assert_eq!(
        file.update_cloud(NOW, other),
        Err(CacheError::InvalidMetadata)
    );
    assert_eq!(
        file.update_cloud(NOW, cloud(1, NEW)),
        Err(CacheError::InvalidMetadata)
    );
    assert_eq!(
        file.listing(NOW)?.state,
        State::Hydrating {
            received: OLD.len() as u64
        }
    );
    file.update_cloud(NOW, cloud(2, NEW))?;
    assert_eq!(file.finish(NOW, &first), Err(CacheError::Stale));
    assert_eq!(file.listing(NOW)?.state, State::CloudOnly);
    hydrate(&mut file, NEW)?;
    assert_read(&mut file, NEW)
}

#[test]
fn matching_names_and_ids_cannot_cross_accounts_or_spaces() -> Result<(), CacheError> {
    for other in [
        Scope {
            account_id: "bob".into(),
            ..scope()
        },
        Scope {
            space_id: "private".into(),
            ..scope()
        },
    ] {
        let mut alice = placeholder()?;
        assert!(matches!(alice.session(&other), Err(CacheError::WrongScope)));
        let mut remote = cloud(1, NEW);
        remote.scope = other.clone();
        assert!(matches!(
            FileRecord::placeholder(&scope(), remote.clone(), EXPIRY),
            Err(CacheError::WrongScope)
        ));
        let mut foreign = FileRecord::placeholder(&other, remote.clone(), EXPIRY)?;
        let mut a = alice.session(&scope())?;
        let mut b = foreign.session(&other)?;
        let a_id = stage(&mut a, OLD)?;
        let b_id = stage(&mut b, NEW)?;
        remote.version += 1;
        assert_eq!(a.update_cloud(NOW, remote), Err(CacheError::WrongScope));
        assert_eq!(b.finish(NOW, &a_id), Err(CacheError::Stale));
        assert_eq!(a.cancel(NOW, &b_id), Err(CacheError::Stale));
        a.finish(NOW, &a_id)?;
        b.finish(NOW, &b_id)?;
        let a_handle = a.open(NOW)?;
        let b_handle = b.open(NOW)?;
        assert_eq!(a.read(NOW, &b_handle), Err(CacheError::Stale));
        assert_eq!(b.read(NOW, &a_handle), Err(CacheError::Stale));
        assert_eq!(a.read(NOW, &a_handle)?, OLD);
        a.revoke();
        assert_eq!(b.read(NOW, &b_handle)?, NEW);
    }
    Ok(())
}
