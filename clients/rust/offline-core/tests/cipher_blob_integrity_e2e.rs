//! Standalone SM4-GCM authentication and managed SQLCipher attachment integrity.

use guard_core::GuardCore;
use offline_core::blob::MAX_BLOB_CHUNK;
use offline_core::cipher::{sm4_open, sm4_seal};
use offline_core::{OfflineCore, OfflineError};
use sha2::{Digest, Sha256};

const TAG_LEN: usize = 16;

#[test]
fn sm4_gcm_rejects_changed_ciphertext_tag_key_nonce_and_aad() -> Result<(), String> {
    let key: [u8; 16] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let aad = b"attachment/part/1";
    let plaintext = b"binary\0attachment with a partial final block\xff";
    let sealed = sm4_seal(&key, &nonce, plaintext, aad)?;
    assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
    assert_eq!(sm4_open(&key, &nonce, &sealed, aad)?, plaintext);

    // Cover each ciphertext and tag byte without changing the wire length.
    for index in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert!(
            sm4_open(&key, &nonce, &changed, aad).is_err(),
            "accepted a change at byte {index}"
        );
    }

    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 1;
    assert!(sm4_open(&wrong_key, &nonce, &sealed, aad).is_err());
    assert!(sm4_open(&key, &wrong_nonce, &sealed, aad).is_err());
    assert!(sm4_open(&key, &nonce, &sealed, b"attachment/part/2").is_err());
    assert!(sm4_open(&key, &nonce, &sealed, b"").is_err());
    Ok(())
}

#[test]
fn sm4_gcm_rejects_every_truncated_prefix_including_partial_tags() -> Result<(), String> {
    let key: [u8; 16] = rand::random();
    let aad = b"attachment";
    for plaintext in [b"".as_slice(), b"more than one block"] {
        let nonce: [u8; 12] = rand::random();
        let sealed = sm4_seal(&key, &nonce, plaintext, aad)?;
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
        assert_eq!(sm4_open(&key, &nonce, &sealed, aad)?, plaintext);
        for len in 0..sealed.len() {
            assert!(
                sm4_open(&key, &nonce, &sealed[..len], aad).is_err(),
                "accepted {len} of {} bytes",
                sealed.len()
            );
        }
    }
    Ok(())
}

#[test]
fn corrupt_blob_resets_and_retry_survives_reopen() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mail.db");
    let path = path.to_str().ok_or("invalid fixture path")?;
    let key: [u8; 32] = rand::random();
    let open = |vault_key| {
        let guard = GuardCore::new_with_key(":memory:".into(), vault_key).expect("fixture vault");
        let core = OfflineCore::for_shell(guard);
        core.open_store("mail".into(), path.into(), "standard".into())
            .map(|()| core)
    };

    let mut bytes = vec![0x5a; MAX_BLOB_CHUNK];
    bytes.extend_from_slice(b"\0tail\xff");
    let sha = hex::encode(Sha256::digest(&bytes));
    let size = bytes.len() as u64;
    let (first, last) = bytes.split_at(MAX_BLOB_CHUNK);
    let offset = first.len() as u64;
    let mut corrupt = first.to_vec();
    corrupt[0] ^= 1;

    // Final verification must also hash the bytes staged before a restart.
    let core = open(key)?;
    assert_eq!(core.attachment_offset("mail", &sha, size)?, Some(0));
    assert_eq!(
        core.append_attachment("mail", &sha, size, 0, &corrupt)?,
        offset
    );
    drop(core);
    let core = open(key)?;
    assert_eq!(core.attachment_offset("mail", &sha, size)?, Some(offset));
    assert!(matches!(
        core.append_attachment("mail", &sha, size, offset, last),
        Err(OfflineError::Integrity(_))
    ));
    assert_eq!(core.attachment_offset("mail", &sha, size)?, Some(0));

    assert_eq!(
        core.append_attachment("mail", &sha, size, 0, first)?,
        offset
    );
    assert_eq!(
        core.append_attachment("mail", &sha, size, offset, last)?,
        size
    );
    assert_eq!(core.attachment_offset("mail", &sha, size)?, None);
    drop(core);

    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    assert!(matches!(open(wrong_key), Err(OfflineError::Crypto(_))));
    let core = open(key)?;
    assert_eq!(core.attachment_offset("mail", &sha, size)?, None);
    // Exact replays compare both published chunks through the host API.
    assert_eq!(core.append_attachment("mail", &sha, size, 0, first)?, size);
    assert_eq!(
        core.append_attachment("mail", &sha, size, offset, last)?,
        size
    );
    assert!(matches!(
        core.append_attachment("mail", &sha, size, 0, &corrupt),
        Err(OfflineError::Integrity(_))
    ));
    assert_eq!(core.attachment_offset("mail", &sha, size)?, None);
    Ok(())
}
