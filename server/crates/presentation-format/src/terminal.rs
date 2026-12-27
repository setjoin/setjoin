//! Local, line-oriented editor for the PPTX slice. The caller owns both files.
use std::io::{self, BufRead, Write};

use crate::{open, EditError, ObjectId, OpenOutcome, PresentationDocument, SlideId};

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
                let runs = value.split('\t').collect::<Vec<_>>();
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
pub fn edit(
    bytes: Vec<u8>,
    input: impl BufRead,
    mut out: impl Write,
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
    let mut lines = input.lines();
    loop {
        write!(out, "Revision {} > ", deck.revision())?;
        out.flush()?;
        let Some(line) = lines.next().transpose()? else {
            return Ok(None);
        };
        match line.as_str() {
            "quit" => return Ok(None),
            "help" => writeln!(out, "{HELP}")?,
            "save" => match deck.to_bytes() {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(error) => writeln!(out, "Cannot save. Undo or quit. {:?}", error.to_string())?,
            },
            "list" => list(&deck, &mut out)?,
            _ => match change(&mut deck, &line) {
                Ok(()) => list(&deck, &mut out)?,
                Err(error) => writeln!(out, "Unchanged. {:?}", error.to_string())?,
            },
        }
    }
}
