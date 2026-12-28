//! E08 (#1148) from pen samples to authorized search, with synthetic recognition results.

use setjoin_notes::canonical::SEARCH_TEXT_BYTES_MAX;
use setjoin_notes::ink::{
    search, Drawing, EraseTarget, InkError, InkItem, Original, Point, RecognitionFailure,
    RecognitionStatus, SearchTarget, Stroke, Tool,
};
use sha2::{Digest, Sha256};

const PRIVATE: SearchTarget = SearchTarget::PrivateOriginal([3; 16]);
const COPY: SearchTarget = SearchTarget::SharedCopy([3; 16]);
const MAIL: SearchTarget = SearchTarget::EmailReference([3; 16]);

fn letter_t() -> [Stroke; 2] {
    let point = |x, y, pressure| Point { x, y, pressure };
    [
        Stroke {
            id: 42,
            sequence: 4,
            tool: Tool::Pencil,
            points: vec![point(-2.0, 1.0, 0.25), point(2.0, 1.0, 0.75)],
        },
        Stroke {
            id: 5,
            sequence: 9,
            tool: Tool::Pen,
            points: vec![
                point(0.0, 1.0, 1.0),
                point(0.0, 3.0, 0.5),
                point(0.0, 5.0, -0.0),
            ],
        },
    ]
}

fn handwritten(target: SearchTarget) -> Result<InkItem, InkError> {
    let mut drawing = Drawing::default();
    for stroke in letter_t() {
        drawing.capture(stroke)?;
    }
    InkItem::from_drawing(target, drawing)
}

#[test]
fn recognition_freezes_only_surviving_strokes_in_capture_order() -> Result<(), InkError> {
    let [bar, stem] = letter_t();
    let mark = Stroke {
        id: 17,
        sequence: 6,
        tool: Tool::Highlighter,
        points: bar.points.clone(),
    };
    let mut drawing = Drawing::default();
    drawing.capture(bar.clone())?;
    drawing.capture(mark.clone())?;
    drawing.capture(stem.clone())?;
    let bounds = bar.bounds().ok_or(InkError::EmptySource)?;
    assert_eq!(
        drawing.erase(EraseTarget::ExactBounds(bounds)),
        Err(InkError::AmbiguousBounds)
    );
    assert_eq!(drawing.erase(EraseTarget::Id(mark.id)), Ok(mark));
    let surviving = [bar, stem];
    assert_eq!(drawing.replay(), surviving);

    let mut item = InkItem::from_drawing(PRIVATE, drawing)?;
    // Independent v1 digest of the two surviving strokes, including signed zero.
    let expected_digest = [
        0xf7, 0x6d, 0x7a, 0x04, 0x36, 0xf3, 0x94, 0x47, 0x91, 0x9a, 0x73, 0x42, 0x52, 0xeb, 0xdb,
        0x6f, 0x01, 0x66, 0xc8, 0xd6, 0x4d, 0xa0, 0x68, 0xe9, 0x56, 0x64, 0xd1, 0x3a, 0x9e, 0xbd,
        0x88, 0x73,
    ];
    assert_eq!(item.sha256(), expected_digest);
    assert_eq!(item.status(), &RecognitionStatus::Pending);
    assert_eq!(item.searchable_text(), None);
    item.recognize("7", 0.625, "pen-v1")?;
    assert_eq!(
        search(std::slice::from_ref(&item), "7", |_| true),
        Ok(vec![PRIVATE])
    );
    item.correct("T")?;
    assert_eq!(
        item.status(),
        &RecognitionStatus::Recognized {
            text: "7".into(),
            confidence: 0.625,
            provenance: "pen-v1".into(),
        }
    );
    assert_eq!(item.original(), &Original::Ink(surviving.to_vec()));
    assert!(matches!(
        item.original(),
        Original::Ink(strokes) if strokes[1].points[2].pressure.to_bits() == (-0.0_f32).to_bits()
    ));
    assert_eq!(item.sha256(), expected_digest);
    let items = [item];
    assert_eq!(search(&items, "7", |_| true), Ok(vec![]));
    assert_eq!(search(&items, "t", |_| true), Ok(vec![PRIVATE]));
    Ok(())
}

#[test]
fn invalid_updates_preserve_ocr_and_correction_at_utf8_limits() -> Result<(), InkError> {
    let mut item = handwritten(PRIVATE)?;
    let text = "é".repeat(SEARCH_TEXT_BYTES_MAX / 2);
    let provenance = "λ".repeat(128);
    item.recognize(&text, 1.0, &provenance)?;
    item.correct("Tea")?;

    let too_long = format!("{text}x");
    assert_eq!(item.correct(&too_long), Err(InkError::InvalidText));
    assert_eq!(
        item.recognize(&too_long, 0.5, "retry"),
        Err(InkError::InvalidText)
    );
    assert_eq!(
        item.recognize("Ten", 0.5, &format!("{provenance}x")),
        Err(InkError::InvalidProvenance)
    );
    assert_eq!(
        item.recognize("Ten", f32::NAN, "retry"),
        Err(InkError::InvalidConfidence)
    );
    assert_eq!(
        item.status(),
        &RecognitionStatus::Recognized {
            text,
            confidence: 1.0,
            provenance,
        }
    );
    assert_eq!(item.searchable_text(), Some("Tea"));
    assert_eq!(item.original(), &Original::Ink(letter_t().to_vec()));
    Ok(())
}

#[test]
fn retry_updates_machine_result_without_displacing_a_correction() -> Result<(), InkError> {
    let mut item = handwritten(PRIVATE)?;
    let digest = item.sha256();
    item.recognize("Ten", 0.25, "pen-v1")?;
    item.recognition_failed(RecognitionFailure::Timeout);
    assert_eq!(
        item.status(),
        &RecognitionStatus::RecognitionFailed(RecognitionFailure::Timeout)
    );
    assert_eq!(item.searchable_text(), None);
    assert_eq!(
        search(std::slice::from_ref(&item), "Ten", |_| true),
        Ok(vec![])
    );

    item.correct("Thé")?;
    item.recognition_failed(RecognitionFailure::EngineError);
    assert_eq!(
        item.status(),
        &RecognitionStatus::RecognitionFailed(RecognitionFailure::EngineError)
    );
    assert_eq!(item.searchable_text(), Some("Thé"));
    item.recognize("Tea", 0.875, "pen-v2")?;
    assert_eq!(
        item.status(),
        &RecognitionStatus::Recognized {
            text: "Tea".into(),
            confidence: 0.875,
            provenance: "pen-v2".into(),
        }
    );
    assert_eq!(item.original(), &Original::Ink(letter_t().to_vec()));
    assert_eq!(item.sha256(), digest);
    let items = [item];
    assert_eq!(search(&items, "Tea", |_| true), Ok(vec![]));
    assert_eq!(search(&items, " THE\u{301} ", |_| true), Ok(vec![PRIVATE]));
    Ok(())
}

#[test]
fn identical_ink_has_independent_corrections_and_live_search_grants() -> Result<(), InkError> {
    let mut original = handwritten(PRIVATE)?;
    let mut copy = handwritten(COPY)?;
    assert_eq!(original.sha256(), copy.sha256());
    for item in [&mut original, &mut copy] {
        item.recognize("Tea break", 0.75, "pen-v1")?;
    }
    original.correct("Tea ceremony")?;
    let scan = b"P5\n2 2\n255\n\x00\xff\x80\x01";
    let mut mail = InkItem::from_image(MAIL, scan.to_vec())?;
    mail.recognize("Tea menu", 0.5, "scan-v1")?;
    let digest: [u8; 32] = Sha256::digest(scan).into();
    assert_eq!(mail.sha256(), digest);
    assert_eq!(mail.original(), &Original::Image(scan.to_vec()));

    let items = [original, copy, mail];
    assert_eq!(search(&items, "break", |_| true), Ok(vec![COPY]));
    assert_eq!(search(&items, "ceremony", |t| t == COPY), Ok(vec![]));
    assert_eq!(
        search(&items, "ceremony", |t| t == PRIVATE),
        Ok(vec![PRIVATE])
    );
    for (notes, mailbox, expected) in [
        (true, true, vec![COPY, MAIL]),
        (true, false, vec![COPY]),
        (false, true, vec![]),
    ] {
        let mut checked = Vec::new();
        let hits = search(&items, "tea", |target| {
            checked.push(target);
            match target {
                SearchTarget::PrivateOriginal(_) => false,
                SearchTarget::SharedCopy(_) => notes,
                SearchTarget::EmailReference(_) => notes && mailbox,
            }
        });
        assert_eq!(hits, Ok(expected));
        assert_eq!(checked, [PRIVATE, COPY, MAIL]);
    }
    Ok(())
}
