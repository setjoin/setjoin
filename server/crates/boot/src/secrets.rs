//! Frozen Go's idempotent, no-follow config.env bootstrap.
use ring::rand::{SecureRandom, SystemRandom};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    path::Path,
};
use zeroize::Zeroizing;

pub(crate) fn bootstrap(path: &Path) -> Result<Option<Zeroizing<String>>, String> {
    match fs::symlink_metadata(path) {
        Ok(info) => {
            safe(&info)?;
            if info.len() > 0 {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|e| e.to_string())?;
                file.try_lock_shared().map_err(|e| e.to_string())?;
                let info = file.metadata().map_err(|e| e.to_string())?;
                safe(&info)?;
                if info.len() == 0 {
                    return Err("secret file emptied during bootstrap; refusing".into());
                }
                if info.permissions().mode() & 0o077 != 0 {
                    file.set_permissions(Permissions::from_mode(0o600))
                        .map_err(|e| e.to_string())?;
                }
                return Ok(None);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let file = open(path)?;
    let jwt = Zeroizing::new(hex(32)?);
    // Issue #297: preserve the active DB_ENCRYPTION_KEY (or generate one and
    // return it to upgrade::run) so config.env and EK01 envelopes stay aligned
    // across boots instead of refusing the next boot. Reject CR/LF to prevent
    // corrupting config.env line framing.
    let active_db = std::env::var("DB_ENCRYPTION_KEY")
        .ok()
        .filter(|s| !s.is_empty());
    let db = Zeroizing::new(resolve_db_key(active_db)?);
    let api = Zeroizing::new(hex(32)?);
    let vapid = Zeroizing::new(vapid()?);
    let access = Zeroizing::new(hex(20)?);
    let secret = Zeroizing::new(hex(40)?);
    let contents = Zeroizing::new(format!("# Auto-generated on first boot.\n# Change these in the Admin Portal under Settings > System.\n\nJWT_SECRET={}\nDB_ENCRYPTION_KEY={}\nINTERNAL_API_KEY={}\nVAPID_PRIVATE_KEY={}\nMINIO_ACCESS_KEY={}\nMINIO_SECRET_KEY={}\n",*jwt,*db,*api,*vapid,*access,*secret));
    populate_empty(file, |file| file.write_all(contents.as_bytes()))?;
    Ok(Some(db))
}

fn populate_empty(
    mut file: File,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<(), String> {
    if let Err(error) = write(&mut file) {
        // Restore the empty file before releasing the exclusive bootstrap lock.
        file.set_len(0).map_err(|e| e.to_string())?;
        return Err(error.to_string());
    }
    Ok(())
}

fn safe(info: &fs::Metadata) -> Result<(), String> {
    if !info.is_file() || (info.len() == 0 && info.permissions().mode() & 0o077 != 0) {
        return Err("refusing unsafe secret file; remove it so an owner-only regular file (0600) can be generated, then restart".into());
    }
    Ok(())
}
fn open(path: &Path) -> Result<File, String> {
    for _ in 0..4 {
        match fs::symlink_metadata(path) {
            Ok(info) => {
                safe(&info)?;
                let file = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|e| e.to_string())?;
                return lock_empty(file);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o600)
                    .open(path)
                {
                    Ok(file) => return lock_empty(file),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e.to_string()),
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("secret file changed state repeatedly during open; refusing".into())
}

// Another boot can populate the file between the path check and open.
// Keep the lock through key generation and write_all, including on first create.
fn lock_empty(file: File) -> Result<File, String> {
    file.try_lock().map_err(|e| e.to_string())?;
    let info = file.metadata().map_err(|e| e.to_string())?;
    safe(&info)?;
    if info.len() != 0 {
        return Err("secret file populated during bootstrap; refusing".into());
    }
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    Ok(file)
}

fn resolve_db_key(active_db: Option<String>) -> Result<String, String> {
    match active_db {
        Some(existing) => {
            if existing.contains(['\r', '\n']) {
                return Err("DB_ENCRYPTION_KEY must not contain CR or LF".into());
            }
            Ok(existing)
        }
        None => hex(32),
    }
}

fn hex(n: usize) -> Result<String, String> {
    let mut bytes = Zeroizing::new(vec![0u8; n]);
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "crypto/rand failed".to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn vapid() -> Result<String, String> {
    use base64::Engine;
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *bytes)
            .map_err(|_| "ECDSA key generation failed".to_string())?;
        if let Ok(key) = p256::SecretKey::from_slice(&*bytes) {
            let der = key.to_sec1_der().map_err(|e| e.to_string())?;
            return Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&*der));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_db_key;
    use std::io::Write;

    #[test]
    fn partial_config_is_never_accepted_during_or_after_a_failed_write() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let writer = super::open(&path).unwrap();
        let mut busy = false;
        let result = super::populate_empty(writer, |file| {
            file.write_all(b"# partial\n")?;
            busy = super::bootstrap(&path).is_err();
            Err(std::io::Error::other("interrupted bootstrap"))
        });
        let retry = super::open(&path);
        std::fs::remove_file(path).unwrap();
        assert!(busy);
        assert_eq!(result.unwrap_err(), "interrupted bootstrap");
        assert!(retry.is_ok());
    }

    #[test]
    fn concurrent_boot_cannot_replace_config_contents() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let mut writer = super::open(&path).unwrap();
        let busy = super::open(&path).is_err();
        writer.write_all(b"preserved\n").unwrap();
        drop(writer);
        let complete = super::bootstrap(&path);
        // A delayed writer that initially observed an empty file arrives now.
        let stale = super::open(&path).is_err();
        let content = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(busy);
        assert!(matches!(complete, Ok(None)));
        assert!(stale);
        assert_eq!(content, b"preserved\n");
    }

    #[test]
    fn resolve_db_key_rejects_cr_lf_and_preserves_valid_active_key_297() {
        assert_eq!(
            resolve_db_key(Some("0123456789abcdef0123456789abcdef".into())).unwrap(),
            "0123456789abcdef0123456789abcdef"
        );
        assert!(resolve_db_key(Some("abc\nJWT_SECRET=forged".into())).is_err());
        assert!(resolve_db_key(Some("abc\rdef".into())).is_err());
        let generated = resolve_db_key(None).unwrap();
        assert_eq!(generated.len(), 64);
        assert!(generated.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
