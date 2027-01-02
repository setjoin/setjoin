//! Frozen Go's idempotent, no-follow config.env bootstrap.
use ring::rand::{SecureRandom, SystemRandom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
                tighten_permissions(path, &info).map_err(|e| e.to_string())?;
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
    populate(path, file, |file| file.write_all(contents.as_bytes())).map_err(|e| e.to_string())?;
    Ok(Some(db))
}

fn tighten_permissions(path: &Path, original: &fs::Metadata) -> std::io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    // Even a private, nonempty file can be a prefix that populate will roll back.
    file.try_lock_shared()?;
    let current = file.metadata()?;
    if !current.is_file()
        || current.len() == 0
        || current.dev() != original.dev()
        || current.ino() != original.ino()
    {
        return Err(std::io::Error::other("secret file changed before chmod"));
    }
    if current.permissions().mode() & 0o077 != 0 {
        file.set_permissions(Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn populate(
    path: &Path,
    mut file: File,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if let Err(error) = write(&mut file).and_then(|()| file.sync_all()) {
        // Roll back on the locked inode before a retry can mistake a prefix for a config.
        file.set_len(0)?;
        return Err(error);
    }
    let written = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if current.dev() != written.dev() || current.ino() != written.ino() {
        return Err(std::io::Error::other(
            "secret file replaced during bootstrap",
        ));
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
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn permission_repair_refuses_a_replaced_config() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let mut file = super::open(&path).unwrap();
        file.write_all(b"preserved\n").unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .unwrap();
        let original = file.metadata().unwrap();
        fs::remove_file(&path).unwrap();
        let mut replacement = fs::File::create_new(&path).unwrap();
        replacement.write_all(b"other\n").unwrap();
        let swapped = super::tighten_permissions(&path, &original);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let before = fs::metadata(&path).unwrap().permissions().mode();
        let result = super::tighten_permissions(&path, &original);
        let after = fs::metadata(&path).unwrap().permissions().mode();
        fs::remove_dir(path).unwrap();
        assert!(swapped.is_err());
        assert!(result.is_err());
        assert_eq!(after, before);
    }

    #[test]
    fn bootstrap_refuses_a_config_replaced_during_write() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let result = super::populate(&path, super::open(&path).unwrap(), |file| {
            file.write_all(b"generated\n")?;
            fs::remove_file(&path)?;
            fs::File::create_new(&path)?.write_all(b"replacement\n")
        });
        let content = fs::read(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(
            result.unwrap_err().to_string(),
            "secret file replaced during bootstrap"
        );
        assert_eq!(content, b"replacement\n");
    }

    #[test]
    fn bootstrap_refuses_a_partial_config_until_the_writer_finishes() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let mut writer = super::open(&path).unwrap();
        writer.write_all(b"partial").unwrap();
        let busy = super::bootstrap(&path);
        writer.write_all(b" line\n").unwrap();
        writer
            .set_permissions(fs::Permissions::from_mode(0o400))
            .unwrap();
        drop(writer);
        let finished = super::bootstrap(&path);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        fs::remove_file(path).unwrap();
        assert!(busy.is_err());
        assert!(matches!(finished, Ok(None)));
        assert_eq!(mode & 0o777, 0o400);
    }

    #[test]
    fn failed_partial_write_leaves_config_empty_for_retry() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let result = super::populate(&path, super::open(&path).unwrap(), |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("write failed"))
        });
        let retry = super::open(&path);
        std::fs::remove_file(path).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "write failed");
        assert_eq!(retry.unwrap().metadata().unwrap().len(), 0);
    }

    #[test]
    fn concurrent_boot_cannot_replace_config_contents() {
        let path = std::env::temp_dir().join(format!("boot-{}", super::hex(16).unwrap()));
        let mut writer = super::open(&path).unwrap();
        let busy = super::open(&path).is_err();
        writer.write_all(b"preserved\n").unwrap();
        drop(writer);
        // A delayed writer that initially observed an empty file arrives now.
        let stale = super::open(&path).is_err();
        let content = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(busy);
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
