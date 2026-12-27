//! Local, line-oriented editor for the PPTX slice. The caller owns both files.
use std::io::{self, BufRead, Read, Write};

use crate::{open, EditError, ObjectId, OpenOutcome, PresentationDocument, SlideId};

pub(crate) const MAX_LINE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RUNS: usize = 1024;

const HELP: &str = "add | copy ID | move ID POSITION | hide ID | show ID
text ID OBJECT PARAGRAPH TEXT | runs ID OBJECT PARAGRAPH TAB-SEPARATED-TEXTS
undo | redo | list | save | quit
Positions and paragraphs start at 1. Use slide IDs even after moving a slide.
Save ends the session with a new copy. Quit discards edits.";

fn list(deck: &PresentationDocument, out: &mut impl Write) -> io::Result<()> {
    let snapshot = deck.snapshot();
    for section in snapshot.sections {
        writeln!(out, "Section {:?} {:?}", section.name, section.slide_ids)?;
    }
    for (index, slide) in snapshot.slides.iter().enumerate() {
        let visibility = if slide.hidden { "hidden" } else { "visible" };
        writeln!(out, "{}. ID {} ({visibility})", index + 1, slide.id)?;
        for shape in &slide.shapes {
            writeln!(out, "  Object {} {:?}", shape.id, shape.name)?;
            for (index, paragraph) in shape.paragraphs.iter().enumerate() {
                let number = index + 1;
                if paragraph.editable {
                    writeln!(out, "    {number} text {:?}", paragraph.text)?;
                } else if paragraph.run_editable {
                    writeln!(out, "    {number} runs {:?}", paragraph.run_texts)?;
                } else {
                    writeln!(out, "    {number} read-only {:?}", paragraph.text)?;
                }
            }
        }
    }
    Ok(())
}

fn invalid() -> EditError {
    EditError::InvalidEdit("Check command, IDs and one-based positions. Type help.".into())
}

fn number(value: &str) -> Result<u32, EditError> {
    value.parse().map_err(|_| invalid())
}

fn index(value: &str) -> Result<usize, EditError> {
    number(value)?
        .checked_sub(1)
        .map(|i| i as usize)
        .ok_or_else(invalid)
}

fn change(deck: &mut PresentationDocument, line: &str) -> Result<(), EditError> {
    // Preserve every character after the fourth separator, including spaces.
    let fields = line.splitn(5, ' ').collect::<Vec<_>>();
    match fields.as_slice() {
        ["add"] => {
            deck.add_slide()?;
        }
        ["copy", id] => {
            deck.duplicate_slide(SlideId(number(id)?))?;
        }
        ["move", id, position] => {
            let id = SlideId(number(id)?);
            let from = deck
                .snapshot()
                .slides
                .iter()
                .position(|s| s.id == id)
                .ok_or(EditError::UnknownSlide(id))?;
            deck.move_slide(from, index(position)?)?;
        }
        ["hide" | "show", id] => {
            deck.set_slide_hidden(SlideId(number(id)?), fields[0] == "hide")?
        }
        ["text" | "runs", slide, object, paragraph, value] => {
            let slide = SlideId(number(slide)?);
            let object = ObjectId(number(object)?);
            let paragraph = index(paragraph)?;
            if fields[0] == "text" {
                deck.set_paragraph_text(slide, object, paragraph, value)?;
            } else {
                let runs = value.split('\t');
                if runs.clone().nth(MAX_RUNS).is_some() {
                    return Err(EditError::InvalidEdit(format!("At most {MAX_RUNS} runs")));
                }
                let runs = runs.collect::<Vec<_>>();
                deck.set_paragraph_runs(slide, object, paragraph, &runs)?;
            }
        }
        ["undo"] if deck.undo() => {}
        ["redo"] if deck.redo() => {}
        ["undo" | "redo"] => return Err(EditError::InvalidEdit("No further history".into())),
        _ => return Err(invalid()),
    }
    Ok(())
}

/// Return bytes only after an explicit save. Unsupported originals never enter
/// the command loop. Retain the source file for recovery in every outcome.
pub fn edit(bytes: Vec<u8>, input: impl BufRead, out: impl Write) -> io::Result<Option<Vec<u8>>> {
    edit_with_save(bytes, input, out, |_| Ok(()))
}

/// Keep the deck and history live until the caller persists a complete copy.
/// EOF returns the last save error unless the user explicitly discards it.
pub fn edit_with_save(
    bytes: Vec<u8>,
    mut input: impl BufRead,
    mut out: impl Write,
    mut persist: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<Option<Vec<u8>>> {
    let mut deck = match open(bytes) {
        OpenOutcome::ReadOnly(original) => {
            writeln!(
                out,
                "Read-only. Recover from the unchanged input file (SHA-256 {}).",
                original.original_sha256()
            )?;
            for reason in original.reasons() {
                writeln!(out, "{}: {:?}", reason.code, reason.detail)?;
            }
            return Ok(None);
        }
        OpenOutcome::Editable(deck) => deck,
    };
    writeln!(out, "Source SHA-256 {}", deck.original_sha256())?;
    writeln!(out, "{HELP}")?;
    list(&deck, &mut out)?;
    let mut pending_error = None;
    let mut line = Vec::new();
    loop {
        write!(out, "Revision {} > ", deck.revision())?;
        out.flush()?;
        line.clear();
        // Allow CRLF at the limit. Check bytes before decoding so a split
        // multibyte character in an oversized command cannot abort recovery.
        let mut reader = input.by_ref().take(MAX_LINE_BYTES as u64 + 2);
        if reader.read_until(b'\n', &mut line)? == 0 {
            return pending_error.map_or(Ok(None), Err);
        }
        let terminated = line.ends_with(b"\n");
        if terminated {
            line.pop();
            if line.ends_with(b"\r") {
                line.pop();
            }
        }
        if line.len() > MAX_LINE_BYTES {
            if !terminated {
                input.skip_until(b'\n')?;
            }
            writeln!(out, "Unchanged. Command exceeds {MAX_LINE_BYTES} bytes.")?;
            continue;
        }
        let command = std::str::from_utf8(&line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        match command {
            "quit" => return Ok(None),
            "help" => writeln!(out, "{HELP}")?,
            "save" => match deck.to_bytes().map_err(io::Error::other).and_then(|bytes| {
                persist(&bytes)?;
                Ok(bytes)
            }) {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(error) => {
                    writeln!(
                        out,
                        "Cannot save. Retry, undo or quit. {:?}",
                        error.to_string()
                    )?;
                    pending_error = Some(error);
                }
            },
            "list" => list(&deck, &mut out)?,
            _ => match change(&mut deck, command) {
                Ok(()) => list(&deck, &mut out)?,
                Err(error) => writeln!(out, "Unchanged. {:?}", error.to_string())?,
            },
        }
    }
}
