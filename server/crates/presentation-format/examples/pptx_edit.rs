//! Local copy editor for approved synthetic presentations.
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use setjoin_presentation_format::{terminal, MAX_ARCHIVE_BYTES};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [source, destination] = args.as_slice() else {
        return Err("Usage: pptx_edit INPUT.pptx NEW-COPY.pptx".into());
    };
    let mut bytes = Vec::new();
    File::open(source)?
        .take(MAX_ARCHIVE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err("Read-only. Input exceeds 32 MiB. Original file unchanged.".into());
    }
    if let Some(copy) =
        terminal::edit_with_save(bytes, io::stdin().lock(), io::stdout().lock(), |copy| {
            save_copy(destination, copy)
        })?
    {
        println!("Saved {} bytes to {destination:?}", copy.len());
    }
    Ok(())
}

fn save_copy(destination: &Path, copy: &[u8]) -> io::Result<()> {
    let mut output =
        tempfile::NamedTempFile::new_in(destination.parent().unwrap_or(Path::new(".")))?;
    output.write_all(copy)?;
    output.as_file().sync_all()?;
    // Never replace another name for the input, even if created during save.
    output.persist_noclobber(destination).map_err(|e| e.error)?;
    Ok(())
}

#[test]
fn failed_publication_preserves_destination_and_cleans_up_for_retry() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("copy.pptx");
    std::fs::write(&path, b"original")?;
    assert_eq!(
        save_copy(&path, b"replacement").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&path)?, b"original");
    assert_eq!(dir.path().read_dir()?.count(), 1);
    std::fs::remove_file(&path)?;
    save_copy(&path, b"replacement")?;
    assert_eq!(std::fs::read(&path)?, b"replacement");
    assert_eq!(dir.path().read_dir()?.count(), 1);
    Ok(())
}
