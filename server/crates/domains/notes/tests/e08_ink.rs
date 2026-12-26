#![forbid(unsafe_code)]

use setjoin_notes::canonical::{NotesError, SEARCH_TEXT_BYTES_MAX};
use setjoin_notes::ink::{
    search, Bounds, Drawing, EraseTarget, InkError, InkItem, Original, Point, RecognitionFailure,
    RecognitionStatus, SearchTarget, Stroke, Tool, MAX_POINTS_PER_STROKE, MAX_STROKES,
    MAX_TOTAL_POINTS,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

// Identical UUID bytes must never confer rights across scopes.
const PRIVATE: SearchTarget = SearchTarget::PrivateOriginal([1; 16]);
const SHARED: SearchTarget = SearchTarget::SharedCopy([1; 16]);
const MAIL: SearchTarget = SearchTarget::EmailReference([1; 16]);

fn point(x: f32, y: f32, pressure: f32) -> Point {
    Point { x, y, pressure }
}

fn stroke(id: u64, sequence: u64, x: f32) -> Stroke {
    Stroke {
        id,
        sequence,
        tool: Tool::Pen,
        points: vec![
            point(x, 3.0, 0.0),
            point(x + 2.0, -1.0, 0.375),
            point(x + 1.0, 0.0, 1.0),
        ],
    }
}

fn ink(stroke: Stroke) -> Result<InkItem, InkError> {
    let mut drawing = Drawing::default();
    drawing.capture(stroke)?;
    InkItem::from_drawing(PRIVATE, drawing)
}

#[test]
fn replay_preserves_sample_order_pressure_bits_and_tools() -> Result<(), InkError> {
    let mut drawing = Drawing::default();
    let first = stroke(81, 0, -2.0);
    let mut second = stroke(3, 7, 1.0);
    second.tool = Tool::Highlighter;
    second.points.reverse();
    second.points.push(point(2.0, 2.0, -0.0));
    drawing.capture(first.clone())?;
    drawing.capture(second.clone())?;
    let expected = [first, second];
    assert_eq!(drawing.replay(), expected);
    let pressures: Vec<_> = drawing
        .replay()
        .iter()
        .flat_map(|s| s.points.iter().map(|p| p.pressure.to_bits()))
        .collect();
    assert_eq!(
        pressures,
        [0.0_f32, 0.375, 1.0, 1.0, 0.375, 0.0, -0.0].map(f32::to_bits)
    );
    assert_eq!(drawing.replay(), expected);
    Ok(())
}

#[test]
fn invalid_samples_do_not_consume_ids_or_sequences() -> Result<(), InkError> {
    let mut drawing = Drawing::default();
    for pressure in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.001, 1.0001] {
        let mut bad = stroke(1, 1, 0.0);
        bad.points[1].pressure = pressure;
        assert_eq!(drawing.capture(bad), Err(InkError::InvalidPressure));
    }
    for bad_point in [point(f32::INFINITY, 1.0, 0.5), point(0.0, f32::NAN, 0.5)] {
        let mut bad = stroke(1, 1, 0.0);
        bad.points.push(bad_point);
        assert_eq!(drawing.capture(bad), Err(InkError::InvalidCoordinate));
    }
    let mut empty = stroke(1, 1, 0.0);
    empty.points.clear();
    assert_eq!(drawing.capture(empty), Err(InkError::EmptySource));
    assert!(drawing.replay().is_empty());
    drawing.capture(stroke(1, 1, 0.0))
}

#[test]
fn undo_retires_only_the_requested_id_and_never_rewinds_sequence() -> Result<(), InkError> {
    let mut drawing = Drawing::default();
    let first = stroke(9, 10, 0.0);
    let last = stroke(3, 20, 0.0);
    drawing.capture(first.clone())?;
    drawing.capture(last.clone())?;
    assert_eq!(drawing.erase(EraseTarget::Id(3)), Ok(last));
    assert_eq!(drawing.erase(EraseTarget::Id(3)), Err(InkError::NoMatch));
    for sequence in [19, 20] {
        assert_eq!(
            drawing.capture(stroke(4, sequence, 1.0)),
            Err(InkError::OutOfOrder)
        );
    }
    for id in [3, 9] {
        assert_eq!(
            drawing.capture(stroke(id, 21, 1.0)),
            Err(InkError::DuplicateId)
        );
    }
    let next = stroke(4, 21, 1.0);
    drawing.capture(next.clone())?;
    assert_eq!(drawing.replay(), [first, next]);
    Ok(())
}

#[test]
fn erase_requires_unique_exact_bounds_even_with_overlapping_neighbors() -> Result<(), InkError> {
    let mut drawing = Drawing::default();
    let left = stroke(1, 1, 0.0);
    let middle = stroke(2, 2, 1.0);
    let right = stroke(3, 3, 2.0);
    let mut duplicate = stroke(4, 4, 1.0);
    duplicate.points.reverse();
    for s in [&left, &middle, &right, &duplicate] {
        drawing.capture(s.clone())?;
    }
    let bounds = Bounds {
        min_x: 1.0,
        max_x: 3.0,
        min_y: -1.0,
        max_y: 3.0,
    };
    let near = Bounds {
        max_x: 3.0001,
        ..bounds
    };
    assert_eq!(
        drawing.erase(EraseTarget::ExactBounds(near)),
        Err(InkError::NoMatch)
    );
    assert_eq!(
        drawing.erase(EraseTarget::ExactBounds(bounds)),
        Err(InkError::AmbiguousBounds)
    );
    assert_eq!(drawing.erase(EraseTarget::Id(4)), Ok(duplicate));
    assert_eq!(drawing.erase(EraseTarget::ExactBounds(bounds)), Ok(middle));
    assert_eq!(drawing.replay(), [left, right]);
    Ok(())
}

#[test]
fn stroke_history_and_per_stroke_and_total_point_limits_are_inclusive() -> Result<(), InkError> {
    let mut drawing = Drawing::default();
    for id in 0..MAX_STROKES as u64 {
        drawing.capture(stroke(id, id, 0.0))?;
    }
    assert_eq!(drawing.replay().len(), MAX_STROKES);
    let extra = stroke(u64::MAX, u64::MAX, 0.0);
    assert_eq!(drawing.capture(extra.clone()), Err(InkError::StrokeLimit));
    drawing.erase(EraseTarget::Id(1))?;
    assert_eq!(drawing.capture(extra), Err(InkError::StrokeLimit));

    let mut full = Drawing::default();
    let mut batch = stroke(0, 0, 0.0);
    batch.points = vec![point(0.0, 0.0, 0.5); MAX_POINTS_PER_STROKE + 1];
    assert_eq!(full.capture(batch.clone()), Err(InkError::PointLimit));
    batch.points.truncate(MAX_POINTS_PER_STROKE);
    let mut remaining = MAX_TOTAL_POINTS;
    while remaining > 0 {
        batch.points.truncate(remaining);
        full.capture(batch.clone())?;
        remaining -= batch.points.len();
        batch.id += 1;
        batch.sequence += 1;
    }
    batch.points.truncate(1);
    assert_eq!(full.capture(batch.clone()), Err(InkError::PointLimit));
    full.erase(EraseTarget::Id(0))?;
    full.capture(batch)
}

#[test]
fn correction_replaces_search_text_but_preserves_machine_result_and_ink() -> Result<(), InkError> {
    let source = stroke(7, 10, -1.0);
    let mut item = ink(source.clone())?;
    let digest = item.sha256();
    assert_eq!(item.status(), &RecognitionStatus::Pending);
    assert_eq!(digest, ink(source.clone())?.sha256());
    let mut different = source.clone();
    different.points[1].pressure = 0.5;
    assert_ne!(digest, ink(different)?.sha256());
    item.recognize("lnvoice", 0.8, "handwriting-v1")?;
    let items = std::slice::from_ref(&item);
    assert_eq!(search(items, "lnvoice", |_| true), Ok(vec![PRIVATE]));
    item.correct("Invoice 2024-06-15")?;
    let items = std::slice::from_ref(&item);
    assert_eq!(search(items, "lnvoice", |_| true), Ok(vec![]));
    assert_eq!(search(items, "  INVOICE ", |_| true), Ok(vec![PRIVATE]));
    assert_eq!(
        item.status(),
        &RecognitionStatus::Recognized {
            text: "lnvoice".into(),
            confidence: 0.8,
            provenance: "handwriting-v1".into(),
        }
    );
    assert_eq!(item.original(), &Original::Ink(vec![source]));
    assert_eq!(item.sha256(), digest);
    Ok(())
}

#[test]
fn image_correction_survives_retries_and_invalid_updates() -> Result<(), InkError> {
    let bytes = b"\x89PNG\r\n\x1a\n\x00\xff";
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut image = InkItem::from_image(SHARED, bytes.to_vec())?;
    image.recognize("cafe", 0.0, "ocr")?;
    image.correct("Café")?;
    for confidence in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.1, 1.1] {
        assert_eq!(
            image.recognize("invalid", confidence, "ocr"),
            Err(InkError::InvalidConfidence)
        );
    }
    assert_eq!(
        image.recognize("invalid", 1.0, " "),
        Err(InkError::InvalidProvenance)
    );
    for invalid in [
        "",
        "  ",
        "hidden\0text",
        &"x".repeat(SEARCH_TEXT_BYTES_MAX + 1),
    ] {
        assert_eq!(image.correct(invalid), Err(InkError::InvalidText));
        assert_eq!(
            image.recognize(invalid, 0.5, "ocr"),
            Err(InkError::InvalidText)
        );
    }
    assert!(matches!(image.status(), RecognitionStatus::Recognized { text, .. } if text == "cafe"));
    image.recognize("retry", 1.0, "ocr-v2")?;
    assert_eq!(image.searchable_text(), Some("Café"));
    image.recognition_failed(RecognitionFailure::Timeout);
    assert_eq!(image.sha256(), digest);
    assert_eq!(image.original(), &Original::Image(bytes.to_vec()));
    assert_eq!(search(&[image], "CAFE\u{301}", |_| true), Ok(vec![SHARED]));
    Ok(())
}

#[test]
fn recognition_failure_preserves_sources_and_clears_machine_hits() -> Result<(), InkError> {
    let source = stroke(5, 2, 0.0);
    let mut items = [
        ink(source.clone())?,
        InkItem::from_image(MAIL, vec![0, 255])?,
    ];
    for item in &mut items {
        let digest = item.sha256();
        item.recognition_failed(RecognitionFailure::Timeout);
        assert_eq!(
            item.status(),
            &RecognitionStatus::RecognitionFailed(RecognitionFailure::Timeout)
        );
        assert_eq!(item.sha256(), digest);
        for reason in [RecognitionFailure::EngineError, RecognitionFailure::Timeout] {
            item.recognize("obsolete", 0.2, "ocr")?;
            item.recognition_failed(reason);
            assert_eq!(item.status(), &RecognitionStatus::RecognitionFailed(reason));
            assert_eq!(item.sha256(), digest);
            assert_eq!(item.searchable_text(), None);
        }
    }
    assert_eq!(items[0].original(), &Original::Ink(vec![source]));
    assert_eq!(items[1].original(), &Original::Image(vec![0, 255]));
    assert_eq!(search(&items, "obsolete", |_| true), Ok(vec![]));
    Ok(())
}

#[test]
fn every_search_rechecks_the_caller_and_exact_target_before_matching() -> Result<(), InkError> {
    let targets = [PRIVATE, SHARED, MAIL, SearchTarget::SharedCopy([2; 16])];
    let mut items = Vec::new();
    for (target, label) in targets
        .into_iter()
        .zip(["private", "shared", "mail", "other"])
    {
        let mut item = InkItem::from_image(target, vec![42])?;
        item.recognize("draft", 0.75, "ocr")?;
        item.correct(&format!("meeting {label}"))?;
        items.push(item);
    }
    let mut grants = HashSet::from(targets);
    assert_eq!(
        search(&items, "meeting", |t| grants.contains(&t)),
        Ok(targets.to_vec())
    );
    for target in targets {
        grants.remove(&target);
        let expected: Vec<_> = targets.into_iter().filter(|&t| t != target).collect();
        assert_eq!(
            search(&items, "meeting", |t| grants.contains(&t)),
            Ok(expected.clone())
        );
        // A second caller's independent grant cannot restore the first caller's hit.
        assert_eq!(search(&items, "meeting", |t| t == target), Ok(vec![target]));
        assert_eq!(
            search(&items, "meeting", |t| grants.contains(&t)),
            Ok(expected)
        );
        grants.insert(target);
    }
    for query in ["private", "shared", "mail", "other", "absent"] {
        let mut checked = Vec::new();
        let hits = search(&items, query, |target| {
            checked.push(target);
            false
        });
        assert_eq!(hits, Ok(vec![]));
        assert_eq!(checked, targets);
    }
    assert_eq!(
        search(&items, "  ", |_| true),
        Err(NotesError::InvalidQuery)
    );
    Ok(())
}
