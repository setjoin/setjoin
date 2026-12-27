use super::{editable, fixture::Fixture, sha256, stable};
use crate::{terminal, ObjectId, SlideId};

fn session(original: Vec<u8>, commands: &str) -> (Option<Vec<u8>>, String) {
    let mut transcript = Vec::new();
    let result = terminal::edit(original, commands.as_bytes(), &mut transcript).expect("session");
    (result, String::from_utf8(transcript).expect("UTF-8"))
}

#[test]
fn three_slide_session_saves_and_continues_editing_by_identity() {
    let original = Fixture::placeholders().bytes();
    let before = editable(original.clone()).snapshot();
    let commands = "add\ntext 259 2 1 New title\ncopy 256\nruns 260 3 2 Revised \tplan\n\
                    move 260 4\nhide 258\nundo\nundo\nredo\nredo\nsave\n";
    let (saved, transcript) = session(original.clone(), commands);
    assert!(transcript.contains(&sha256(&original)));
    assert!(transcript.contains("ID 257 (hidden)"));
    assert!(!transcript.contains("Unchanged"), "{transcript}");
    let saved = saved.expect("explicit save");
    let mut deck = editable(saved.clone());
    let after = deck.snapshot();
    assert_eq!(after.theme_sha256, before.theme_sha256);
    assert_eq!(after.slides[0], before.slides[0]);
    assert_eq!(after.slides[1], before.slides[1]);
    let mut hidden = before.slides[2].clone();
    hidden.hidden = true;
    assert_eq!(after.slides[2], hidden);
    let mut sections = before.sections;
    sections[1].slide_ids.extend([SlideId(260), SlideId(259)]);
    assert_eq!(after.sections, sections);
    let copy = &after.slides[3];
    assert_eq!(copy.id, SlideId(260));
    assert_eq!(copy.shapes[0], before.slides[0].shapes[0]);
    assert_eq!(copy.shapes[1].id, ObjectId(3));
    assert_eq!(copy.shapes[1].paragraphs[1].run_texts, ["Revised ", "plan"]);
    assert_eq!(after.slides[4].id, SlideId(259));
    assert_eq!(after.slides[4].shapes[0].paragraphs[0].text, "New title");
    deck.set_paragraph_text(copy.id, ObjectId(2), 0, "Continued")
        .expect("continue");
    let reopened = editable(deck.to_bytes().expect("second save"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));

    if let Some(dir) = std::env::var_os("SETJOIN_PPTX_EVIDENCE_DIR") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).expect("evidence directory");
        std::fs::write(dir.join("d01-input.pptx"), original).expect("input");
        std::fs::write(dir.join("d01-copy.pptx"), &saved).expect("copy");
        std::fs::write(
            dir.join("d01-session.txt"),
            format!(
                "{commands}\n{transcript}\nCopy SHA-256 {}\n",
                sha256(&saved)
            ),
        )
        .expect("transcript");
    }
}

#[test]
fn unsupported_input_reports_recovery_before_reading_commands() {
    let mut fixture = Fixture::placeholders();
    fixture.set("ppt/media/image1.png", vec![1, 2, 3]);
    let original = fixture.bytes();
    let mut commands = &b"add\nsave\n"[..];
    let mut out = Vec::new();
    assert!(terminal::edit(original.clone(), &mut commands, &mut out)
        .expect("read-only")
        .is_none());
    assert_eq!(commands, b"add\nsave\n");
    let message = String::from_utf8(out).expect("UTF-8");
    assert!(message.starts_with("Read-only"));
    assert!(message.contains(&sha256(&original)));
}

#[test]
fn refused_command_preserves_redo_and_quit_or_eof_does_not_save() {
    let original = Fixture::placeholders().bytes();
    for commands in ["add\nquit\nsave\n", "add\n"] {
        assert!(session(original.clone(), commands).0.is_none());
    }
    let (bytes, transcript) = session(original, "show 257\nundo\nmove 257 0\nredo\nsave\n");
    assert!(transcript.contains("Unchanged"));
    assert!(!editable(bytes.expect("copy")).snapshot().slides[1].hidden);
}

#[test]
fn repetitive_text_round_trips_without_weakening_zip_admission() {
    let mut deck = editable(Fixture::placeholders().bytes());
    let text = "A".repeat(256 * 1024);
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, &text)
        .expect("edit");
    let saved = deck.to_bytes().expect("serialize");
    assert_eq!(saved, deck.to_bytes().expect("deterministic save"));
    assert_eq!(stable(editable(saved).snapshot()), stable(deck.snapshot()));
}
