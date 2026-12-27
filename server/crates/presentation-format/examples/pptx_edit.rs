//! Local copy editor for approved synthetic presentations.
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;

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
    if let Some(copy) = terminal::edit(bytes, io::stdin().lock(), io::stdout().lock())? {
        // Never truncate an existing file, even through another name for the input.
        let mut output = File::create_new(destination)?;
        output.write_all(&copy)?;
        output.sync_all()?;
        println!("Saved {} bytes to {destination:?}", copy.len());
    }
    Ok(())
}
