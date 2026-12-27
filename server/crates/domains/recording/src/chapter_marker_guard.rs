//! Validate a complete replacement of one recording's chapter markers.
//! Resolve access and recording facts under the writer's fence and keep them
//! current through the write. This check performs no reads or mutations.
#![forbid(unsafe_code)]

use crate::chapter_marker_index::{MAX_CHAPTER_MARKERS, MAX_TITLE_BYTES};
use setjoin_contracts::ids::{ActorId, RecordingId};

/// Bind the requested recording to the authenticated tenant and editor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EditScope {
    pub tenant_id: i64,
    pub recording_id: RecordingId,
    pub actor: ActorId,
}

/// Trusted facts for this exact scope. Deny missing or unresolved grants.
#[derive(Clone, Copy)]
pub struct EditAccess {
    pub scope: EditScope,
    pub may_edit: bool,
    pub duration_ms: i64,
    /// Positive minimum between consecutive offsets, supplied by policy.
    pub min_spacing_ms: i64,
}

#[derive(Clone, Copy)]
pub struct ChapterMarker<'a> {
    pub offset_ms: i64,
    pub title: &'a str,
}

/// Diagnostics contain only the refusal reason and, if applicable, input index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerError {
    Unauthorized,
    InvalidDuration,
    InvalidSpacing,
    TooManyMarkers,
    OutsideRecording { index: usize },
    NonIncreasingOffset { index: usize },
    TooClose { index: usize },
    InvalidTitle { index: usize },
}

/// Validate in input order. An empty replacement clears all markers.
/// The recording end is a valid edit position, though it cannot start a
/// nonempty chapter in the half-open navigation index.
pub fn validate_chapter_markers(
    scope: EditScope,
    access: EditAccess,
    markers: &[ChapterMarker<'_>],
) -> Result<(), MarkerError> {
    if scope.tenant_id <= 0 || access.scope != scope || !access.may_edit {
        return Err(MarkerError::Unauthorized);
    }
    if access.duration_ms <= 0 {
        return Err(MarkerError::InvalidDuration);
    }
    if access.min_spacing_ms <= 0 {
        return Err(MarkerError::InvalidSpacing);
    }
    if markers.len() > MAX_CHAPTER_MARKERS {
        return Err(MarkerError::TooManyMarkers);
    }

    let mut previous = None;
    for (index, marker) in markers.iter().enumerate() {
        let offset = marker.offset_ms;
        if !(0..=access.duration_ms).contains(&offset) {
            return Err(MarkerError::OutsideRecording { index });
        }
        if let Some(last) = previous {
            let gap = offset
                .checked_sub(last)
                .filter(|gap| *gap > 0)
                .ok_or(MarkerError::NonIncreasingOffset { index })?;
            if gap < access.min_spacing_ms {
                return Err(MarkerError::TooClose { index });
            }
        }
        if !valid_title(marker.title) {
            return Err(MarkerError::InvalidTitle { index });
        }
        previous = Some(offset);
    }
    Ok(())
}

// Apply the chapter index's plain-text restrictions to the original bytes.
// Trimming first would hide forbidden leading or trailing line breaks.
fn valid_title(raw: &str) -> bool {
    raw.len() <= MAX_TITLE_BYTES
        && !raw.trim().is_empty()
        && !raw.chars().any(|c| {
            c.is_control()
                || matches!(c, '<' | '>' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access() -> EditAccess {
        EditAccess {
            scope: EditScope {
                tenant_id: 1,
                recording_id: RecordingId::new(2).unwrap(),
                actor: ActorId::new(3).unwrap(),
            },
            may_edit: true,
            duration_ms: 3_000,
            min_spacing_ms: 1_000,
        }
    }

    fn marker(offset_ms: i64) -> ChapterMarker<'static> {
        ChapterMarker {
            offset_ms,
            title: "简介",
        }
    }

    #[test]
    fn requires_the_exact_edit_grant_even_to_clear_markers() {
        let grant = access();
        let scope = grant.scope;
        let denied = Err(MarkerError::Unauthorized);
        assert_eq!(validate_chapter_markers(scope, grant, &[]), Ok(()));
        for other in [
            EditScope {
                tenant_id: 2,
                ..scope
            },
            EditScope {
                recording_id: RecordingId::new(9).unwrap(),
                ..scope
            },
            EditScope {
                actor: ActorId::new(9).unwrap(),
                ..scope
            },
        ] {
            assert_eq!(validate_chapter_markers(other, grant, &[]), denied);
        }
        for tenant_id in [i64::MIN, -1, 0] {
            let scope = EditScope { tenant_id, ..scope };
            assert_eq!(
                validate_chapter_markers(scope, EditAccess { scope, ..grant }, &[]),
                denied
            );
        }
        let revoked = EditAccess {
            may_edit: false,
            ..grant
        };
        assert_eq!(validate_chapter_markers(scope, revoked, &[]), denied);
        assert_eq!(
            validate_chapter_markers(scope, revoked, &[marker(-1)]),
            denied
        );
    }

    #[test]
    fn checks_duration_and_policy_before_accepting_empty_input() {
        let grant = access();
        for bad in [i64::MIN, -1, 0] {
            let duration = EditAccess {
                duration_ms: bad,
                ..grant
            };
            let spacing = EditAccess {
                min_spacing_ms: bad,
                ..grant
            };
            assert_eq!(
                validate_chapter_markers(grant.scope, duration, &[]),
                Err(MarkerError::InvalidDuration)
            );
            assert_eq!(
                validate_chapter_markers(grant.scope, spacing, &[]),
                Err(MarkerError::InvalidSpacing)
            );
        }
    }

    #[test]
    fn checks_each_adjacent_pair_without_reordering_or_extending_the_clock() {
        let grant = access();
        let check =
            |markers: &[ChapterMarker<'_>]| validate_chapter_markers(grant.scope, grant, markers);
        assert_eq!(check(&[marker(0), marker(1_000), marker(3_000)]), Ok(()));
        assert_eq!(check(&[marker(1)]), Ok(()));
        for offset in [i64::MIN, -1, 3_001, i64::MAX] {
            assert_eq!(
                check(&[marker(offset)]),
                Err(MarkerError::OutsideRecording { index: 0 })
            );
        }
        for offset in [999, 1_000] {
            assert_eq!(
                check(&[marker(0), marker(1_000), marker(offset)]),
                Err(MarkerError::NonIncreasingOffset { index: 2 })
            );
        }
        assert_eq!(
            check(&[marker(0), marker(1_000), marker(1_999)]),
            Err(MarkerError::TooClose { index: 2 })
        );
    }

    #[test]
    fn handles_extreme_spacing_without_adding_to_the_last_offset() {
        let grant = EditAccess {
            duration_ms: i64::MAX,
            min_spacing_ms: i64::MAX,
            ..access()
        };
        let check = |first| {
            validate_chapter_markers(grant.scope, grant, &[marker(first), marker(i64::MAX)])
        };
        assert_eq!(check(0), Ok(()));
        assert_eq!(check(1), Err(MarkerError::TooClose { index: 1 }));
    }

    #[test]
    fn caps_the_complete_list_before_inspecting_entries() {
        let grant = EditAccess {
            duration_ms: i64::MAX,
            min_spacing_ms: 1,
            ..access()
        };
        let mut markers: Vec<_> = (0..MAX_CHAPTER_MARKERS)
            .map(|i| marker(i64::try_from(i).unwrap()))
            .collect();
        assert_eq!(
            validate_chapter_markers(grant.scope, grant, &markers),
            Ok(())
        );
        markers.push(marker(-1));
        assert_eq!(
            validate_chapter_markers(grant.scope, grant, &markers),
            Err(MarkerError::TooManyMarkers)
        );
    }

    #[test]
    fn bounds_raw_utf8_and_refuses_unsafe_titles_without_echoing_them() {
        let grant = access();
        let check = |title: &str| {
            let last = ChapterMarker {
                title,
                ..marker(1_000)
            };
            validate_chapter_markers(grant.scope, grant, &[marker(0), last])
        };
        let full = "é".repeat(MAX_TITLE_BYTES / 2);
        assert_eq!(check(&full), Ok(()));
        assert_eq!(check("مرحبا بالعالم"), Ok(()));
        let invalid = Err(MarkerError::InvalidTitle { index: 1 });
        assert_eq!(check(&format!("{full} ")), invalid);
        for title in ["", " \u{3000}", "<b>", "\ttext", "text\r", "\ntext"] {
            assert_eq!(check(title), invalid);
        }
        for c in [
            '\0', '\u{7f}', '\u{85}', '\u{061c}', '\u{200b}', '\u{200e}', '\u{200f}', '\u{2028}',
            '\u{2029}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}',
            '\u{2067}', '\u{2068}', '\u{2069}', '\u{feff}',
        ] {
            let result = check(&format!("private{c}title"));
            assert_eq!(result, invalid);
            assert!(!format!("{result:?}").contains("private"));
        }
    }
}
