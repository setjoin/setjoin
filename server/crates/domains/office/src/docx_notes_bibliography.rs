//! B07 Stage A checks a decoded inventory and plans edits in memory.
//! The package reader handles XML and separator records. Supply all ordinary
//! definitions, including orphans, and one key per citation occurrence.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use setjoin_office_docx::toc_footnote_plan::{NoteAssignment, NoteKind, MAX_NOTE_REFERENCES};

// Match the DOCX references editor's tag and source budgets.
pub const MAX_CITATIONS: usize = 8_192;
pub const MAX_SOURCES: usize = 8_192;
pub const MAX_KEY_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NoteId {
    pub kind: NoteKind,
    pub id: i32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Inventory<'a> {
    /// Body order, including both kinds. Definitions may be in any order.
    pub references: &'a [NoteId],
    pub definitions: &'a [NoteId],
    pub citations: &'a [&'a str],
    /// Complete source store, including uncited sources.
    pub sources: &'a [&'a str],
    /// Keys in the resolved bibliography, independent of display order.
    pub bibliography: &'a [&'a str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CitationProblem {
    InvalidKey,
    MissingSource,
    MissingBibliographyEntry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityError {
    NoteLimit,
    CitationLimit,
    SourceLimit,
    InvalidNoteId(NoteId),
    DuplicateReference(NoteId),
    DuplicateDefinition(NoteId),
    MissingDefinition(NoteId),
    OrphanDefinition(NoteId),
    InvalidKey,
    DuplicateSource,
    DuplicateBibliographyEntry,
    OrphanBibliographyEntry,
    /// Zero-based occurrence in the supplied citation list.
    BrokenCitation {
        index: usize,
        problem: CitationProblem,
    },
    InvalidPosition,
    UnknownNote(NoteId),
    ReferencedNote(NoteId),
    UnknownSource,
    ReferencedSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion<'a> {
    Definition(NoteId),
    ReferenceAndDefinition(NoteId),
    Source(&'a str),
}

/// Once verified, one ordered ID represents both ends of a note link.
/// Keys remain borrowed and private so edits cannot introduce dangling links.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedReferences<'a> {
    notes: Vec<NoteId>,
    sources: BTreeSet<&'a str>,
    bibliography: BTreeSet<&'a str>,
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_BYTES
        && !key.contains(['\\', '"', '\u{fffe}', '\u{ffff}'])
        && !key.contains(|c: char| c.is_control() || c.is_whitespace())
}

fn unique_keys<'a>(
    keys: &[&'a str],
    duplicate: IntegrityError,
) -> Result<BTreeSet<&'a str>, IntegrityError> {
    let mut seen = BTreeSet::new();
    for &key in keys {
        if !valid_key(key) {
            return Err(IntegrityError::InvalidKey);
        }
        if !seen.insert(key) {
            return Err(duplicate);
        }
    }
    Ok(seen)
}

fn unique_notes(
    notes: &[NoteId],
    duplicate: fn(NoteId) -> IntegrityError,
) -> Result<BTreeSet<NoteId>, IntegrityError> {
    let mut seen = BTreeSet::new();
    for &note in notes {
        if note.id <= 0 {
            return Err(IntegrityError::InvalidNoteId(note));
        }
        if !seen.insert(note) {
            return Err(duplicate(note));
        }
    }
    Ok(seen)
}

impl<'a> Inventory<'a> {
    /// Check both sides before planning any renumbering. Citation keys are
    /// case-sensitive and may repeat, unlike source and bibliography keys.
    pub fn verify(self) -> Result<VerifiedReferences<'a>, IntegrityError> {
        use IntegrityError::*;
        if self.references.len() > MAX_NOTE_REFERENCES
            || self.definitions.len() > MAX_NOTE_REFERENCES
        {
            return Err(NoteLimit);
        }
        if self.citations.len() > MAX_CITATIONS {
            return Err(CitationLimit);
        }
        if self.sources.len() > MAX_SOURCES || self.bibliography.len() > MAX_SOURCES {
            return Err(SourceLimit);
        }

        let references = unique_notes(self.references, DuplicateReference)?;
        let definitions = unique_notes(self.definitions, DuplicateDefinition)?;
        if let Some(&note) = references.difference(&definitions).next() {
            return Err(MissingDefinition(note));
        }
        if let Some(&note) = definitions.difference(&references).next() {
            return Err(OrphanDefinition(note));
        }

        let sources = unique_keys(self.sources, DuplicateSource)?;
        let bibliography = unique_keys(self.bibliography, DuplicateBibliographyEntry)?;
        for (index, &key) in self.citations.iter().enumerate() {
            let problem = if !valid_key(key) {
                CitationProblem::InvalidKey
            } else if !sources.contains(key) {
                CitationProblem::MissingSource
            } else if !bibliography.contains(key) {
                CitationProblem::MissingBibliographyEntry
            } else {
                continue;
            };
            return Err(BrokenCitation { index, problem });
        }
        if !bibliography.is_subset(&sources) {
            return Err(OrphanBibliographyEntry);
        }
        Ok(VerifiedReferences {
            notes: self.references.to_vec(),
            sources,
            bibliography,
        })
    }
}

impl VerifiedReferences<'_> {
    /// Insert a fresh positive ID with its definition at a zero-based body
    /// position. The position immediately after the last note is valid.
    pub fn insert_pair(&mut self, at: usize, note: NoteId) -> Result<(), IntegrityError> {
        if self.notes.len() >= MAX_NOTE_REFERENCES {
            return Err(IntegrityError::NoteLimit);
        }
        if at > self.notes.len() {
            return Err(IntegrityError::InvalidPosition);
        }
        if note.id <= 0 {
            return Err(IntegrityError::InvalidNoteId(note));
        }
        if self.notes.contains(&note) {
            return Err(IntegrityError::DuplicateReference(note));
        }
        self.notes.insert(at, note);
        Ok(())
    }

    fn position(&self, note: NoteId) -> Result<usize, IntegrityError> {
        self.notes
            .iter()
            .position(|&n| n == note)
            .ok_or(IntegrityError::UnknownNote(note))
    }

    /// Move by original ID to the final zero-based position across both kinds.
    pub fn move_note(&mut self, note: NoteId, to: usize) -> Result<(), IntegrityError> {
        let from = self.position(note)?;
        if to >= self.notes.len() {
            return Err(IntegrityError::InvalidPosition);
        }
        self.notes.remove(from);
        self.notes.insert(to, note);
        Ok(())
    }

    /// A definition can only be removed with its anchor. Every citation
    /// resolves through the bibliography, which also protects uncited entries.
    pub fn delete(&mut self, target: Deletion<'_>) -> Result<(), IntegrityError> {
        use IntegrityError::*;
        match target {
            Deletion::Definition(note) => {
                self.position(note)?;
                return Err(ReferencedNote(note));
            }
            Deletion::ReferenceAndDefinition(note) => {
                let index = self.position(note)?;
                self.notes.remove(index);
            }
            Deletion::Source(key) => {
                if !valid_key(key) {
                    return Err(InvalidKey);
                }
                if self.bibliography.contains(key) {
                    return Err(ReferencedSource);
                }
                if !self.sources.remove(key) {
                    return Err(UnknownSource);
                }
            }
        }
        Ok(())
    }

    /// Apply each old-to-new mapping simultaneously to the anchor and its
    /// definition. Derive numbers on demand so intermediate edits never
    /// overwrite the identity of another note.
    pub fn assignments(&self) -> Vec<NoteAssignment> {
        let (mut foot, mut end) = (0, 0);
        self.notes
            .iter()
            .map(|note| {
                let number = match note.kind {
                    NoteKind::Footnote => &mut foot,
                    NoteKind::Endnote => &mut end,
                };
                // Each counter is bounded by the shared 8,192-note cap.
                *number += 1;
                NoteAssignment {
                    kind: note.kind,
                    old_id: note.id,
                    new_id: *number,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use IntegrityError::*;
    use NoteKind::{Endnote, Footnote};

    const F: NoteId = NoteId {
        kind: Footnote,
        id: 7,
    };
    const E: NoteId = NoteId {
        kind: Endnote,
        id: 7,
    };
    const OTHER: NoteId = NoteId {
        kind: Footnote,
        id: 1,
    };

    fn notes<'a>(references: &'a [NoteId], definitions: &'a [NoteId]) -> Inventory<'a> {
        Inventory {
            references,
            definitions,
            ..Inventory::default()
        }
    }

    #[test]
    fn rejects_non_bijective_and_reserved_ids_before_renumbering() {
        assert_eq!(notes(&[F, F], &[F, E]).verify(), Err(DuplicateReference(F)));
        assert_eq!(
            notes(&[F, E], &[F, F]).verify(),
            Err(DuplicateDefinition(F))
        );
        assert_eq!(notes(&[F], &[E]).verify(), Err(MissingDefinition(F)));
        assert_eq!(notes(&[F], &[F, E]).verify(), Err(OrphanDefinition(E)));
        for id in [-2, -1, 0] {
            let bad = NoteId { id, ..E };
            assert_eq!(notes(&[bad], &[]).verify(), Err(InvalidNoteId(bad)));
            assert_eq!(notes(&[], &[bad]).verify(), Err(InvalidNoteId(bad)));
        }
    }

    fn numbered(note: NoteId, new_id: i32) -> NoteAssignment {
        NoteAssignment {
            kind: note.kind,
            old_id: note.id,
            new_id,
        }
    }

    #[test]
    fn sparse_ids_follow_body_order_across_edits() -> Result<(), IntegrityError> {
        let last = NoteId { id: i32::MAX, ..E };
        let mut plan = notes(&[F, E, OTHER], &[OTHER, F, E]).verify()?;
        assert_eq!(
            plan.assignments(),
            [numbered(F, 1), numbered(E, 1), numbered(OTHER, 2)]
        );
        plan.insert_pair(1, last)?;
        assert_eq!(
            plan.assignments(),
            [
                numbered(F, 1),
                numbered(last, 1),
                numbered(E, 2),
                numbered(OTHER, 2)
            ]
        );
        plan.move_note(OTHER, 0)?;
        plan.move_note(last, 3)?;
        assert_eq!(
            plan.assignments(),
            [
                numbered(OTHER, 1),
                numbered(F, 2),
                numbered(E, 1),
                numbered(last, 2)
            ]
        );
        plan.delete(Deletion::ReferenceAndDefinition(OTHER))?;
        plan.delete(Deletion::ReferenceAndDefinition(E))?;
        let expected = [numbered(F, 1), numbered(last, 1)];
        assert_eq!(plan.assignments(), expected);
        assert_eq!(
            plan.assignments(),
            notes(&[F, last], &[last, F]).verify()?.assignments()
        );
        Ok(())
    }

    #[test]
    fn failed_edits_leave_the_original_pairs_intact() -> Result<(), IntegrityError> {
        let mut plan = notes(&[F, E], &[F, E]).verify()?;
        assert_eq!(plan.delete(Deletion::Definition(E)), Err(ReferencedNote(E)));
        assert_eq!(plan.insert_pair(0, F), Err(DuplicateReference(F)));
        assert_eq!(plan.insert_pair(usize::MAX, OTHER), Err(InvalidPosition));
        let invalid = NoteId { id: 0, ..F };
        assert_eq!(plan.insert_pair(0, invalid), Err(InvalidNoteId(invalid)));
        assert_eq!(plan.move_note(F, 2), Err(InvalidPosition));
        assert_eq!(plan.move_note(OTHER, 0), Err(UnknownNote(OTHER)));
        assert_eq!(
            plan.delete(Deletion::ReferenceAndDefinition(OTHER)),
            Err(UnknownNote(OTHER))
        );
        assert_eq!(plan.assignments(), [numbered(F, 1), numbered(E, 1)]);
        Ok(())
    }

    #[test]
    fn reports_first_broken_occurrence_even_when_bibliography_is_stale() {
        let input = Inventory {
            citations: &["a", "a", "A"],
            sources: &["a"],
            bibliography: &["a", "A"],
            ..Inventory::default()
        };
        assert_eq!(
            input.verify(),
            Err(BrokenCitation {
                index: 2,
                problem: CitationProblem::MissingSource
            })
        );
        let missing = Inventory {
            sources: &["a", "A"],
            bibliography: &["a"],
            ..input
        };
        assert_eq!(
            missing.verify(),
            Err(BrokenCitation {
                index: 2,
                problem: CitationProblem::MissingBibliographyEntry
            })
        );
        for key in ["", " ", "a b", "a\\b", "a\"", "a\0"] {
            let bad = Inventory {
                citations: &[key],
                ..input
            };
            assert_eq!(
                bad.verify(),
                Err(BrokenCitation {
                    index: 0,
                    problem: CitationProblem::InvalidKey
                })
            );
        }
    }

    #[test]
    fn rejects_ambiguous_keys_and_stale_uncited_entries() {
        let input = Inventory {
            sources: &["a"],
            ..Inventory::default()
        };
        assert_eq!(
            Inventory {
                sources: &["a", "a"],
                ..input
            }
            .verify(),
            Err(DuplicateSource)
        );
        assert_eq!(
            Inventory {
                bibliography: &["a", "a"],
                ..input
            }
            .verify(),
            Err(DuplicateBibliographyEntry)
        );
        assert_eq!(
            Inventory {
                bibliography: &["b"],
                ..input
            }
            .verify(),
            Err(OrphanBibliographyEntry)
        );
        let long = "é".repeat(MAX_KEY_BYTES / 2 + 1);
        assert_eq!(
            Inventory {
                sources: &[&long],
                ..input
            }
            .verify(),
            Err(InvalidKey)
        );
    }

    #[test]
    fn referenced_sources_survive_deletion_attempts() -> Result<(), IntegrityError> {
        let mut plan = Inventory {
            citations: &["a", "a"],
            sources: &["a", "b", "unused"],
            bibliography: &["b", "a"],
            ..Inventory::default()
        }
        .verify()?;
        for key in ["a", "b"] {
            assert_eq!(plan.delete(Deletion::Source(key)), Err(ReferencedSource));
        }
        plan.delete(Deletion::Source("unused"))?;
        assert_eq!(plan.delete(Deletion::Source("unused")), Err(UnknownSource));
        assert_eq!(plan.sources, BTreeSet::from(["a", "b"]));
        Ok(())
    }

    #[test]
    fn both_note_kinds_share_one_limit() -> Result<(), IntegrityError> {
        let mut ids: Vec<_> = (1..=MAX_NOTE_REFERENCES as i32)
            .map(|id| NoteId { id, ..F })
            .collect();
        let mut plan = notes(&ids, &ids).verify()?;
        assert_eq!(plan.insert_pair(0, E), Err(NoteLimit));
        assert_eq!(plan.assignments().len(), MAX_NOTE_REFERENCES);
        ids.push(E);
        assert_eq!(notes(&ids, &[]).verify(), Err(NoteLimit));
        assert_eq!(notes(&[], &ids).verify(), Err(NoteLimit));
        Ok(())
    }

    #[test]
    fn repeated_tags_count_and_limits_precede_lookup() -> Result<(), IntegrityError> {
        let key = "x".repeat(MAX_KEY_BYTES);
        let keys = [key.as_str()];
        let citations = vec![key.as_str(); MAX_CITATIONS];
        let input = Inventory {
            citations: &citations,
            sources: &keys,
            bibliography: &keys,
            ..Inventory::default()
        };
        input.verify()?;
        let too_many = vec![""; MAX_CITATIONS + 1];
        assert_eq!(
            Inventory {
                citations: &too_many,
                ..input
            }
            .verify(),
            Err(CitationLimit)
        );
        let too_many = vec![""; MAX_SOURCES + 1];
        assert_eq!(
            Inventory {
                sources: &too_many,
                ..input
            }
            .verify(),
            Err(SourceLimit)
        );
        assert_eq!(
            Inventory {
                bibliography: &too_many,
                ..input
            }
            .verify(),
            Err(SourceLimit)
        );
        Ok(())
    }
}
