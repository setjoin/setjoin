use std::collections::{BTreeMap, BTreeSet};

use super::{
    CaptionError, Courseware, ExportOptions, Narration, Rehearsal, TrackKind, MAX_COURSE_MS,
    MAX_MEDIA_BYTES, MAX_SLIDES, MAX_SLIDE_MS,
};
use crate::{archive::MAX_ARCHIVE_BYTES, model::sha256_hex, SlideId, SlideshowSlide};

pub const MAX_TRACKS_PER_SLIDE: usize = 8;
pub const MAX_TOTAL_CUES: usize = 8192;
pub const MAX_TEXT_BYTES: usize = 1024 * 1024;
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;
const MAX_LINES: usize = 8192;
const MAX_SCAN_BYTES: usize = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issue {
    RecordingInProgress,
    MissingMediaBudget,
    MediaOverBudget,
    InvalidSource,
    SlideCount,
    DuplicateSlide(SlideId),
    InvalidRehearsal(SlideId),
    MissingRehearsal(SlideId),
    DurationExceeded,
    Captions(SlideId, CaptionError),
    TextLimit,
    InvalidText(SlideId),
    ArtifactLimit,
    NotesCollision,
    ScanLimit,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Check {
    #[default]
    NotRun,
    Ready {
        items: usize,
    },
    Failed(Issue),
}

impl Check {
    fn record<T>(
        &mut self,
        outcome: Result<T, Issue>,
        count: impl FnOnce(&T) -> usize,
    ) -> Result<T, ()> {
        match outcome {
            Ok(value) => {
                *self = Self::Ready {
                    items: count(&value),
                };
                Ok(value)
            }
            Err(issue) => {
                *self = Self::Failed(issue);
                Err(())
            }
        }
    }
}

/// Counts refer to recordings, cues, rehearsals, scenes, handout sections and
/// PDF pages, respectively. No caller text or partial output enters diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportChecks {
    pub narration: Check,
    pub captions: Check,
    pub rehearsal: Check,
    pub video_manifest: Check,
    pub handouts: Check,
    pub pdf: Check,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scene {
    pub slide: SlideId,
    pub start_ms: u32,
    pub duration_ms: u32,
    pub narration: Option<Narration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportPlan {
    pub original_sha256: String,
    pub include_speaker_notes: bool,
    pub scenes: Vec<Scene>,
    pub duration_ms: u32,
    pub media_bytes: usize,
}

/// Render inputs, one UTF-8 page per visible slide. The manifest binds page
/// order, slide identity, byte lengths and SHA-256. No PDF renderer is invoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfBundle {
    pub manifest: String,
    pub pages: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportBundle {
    pub plan: ExportPlan,
    pub checks: ExportChecks,
    pub video_manifest: String,
    pub handouts: String,
    pub pdf: PdfBundle,
}

struct Entry<'a> {
    slide: &'a SlideshowSlide,
    rehearsal: &'a Rehearsal,
    start_ms: u32,
    narration: Option<&'a Narration>,
}

impl Courseware<'_> {
    /// All six checks must succeed before any artifact is released. Offline
    /// export of finished takes does not initiate another recording session.
    pub fn export(
        &self,
        rehearsals: &[Rehearsal],
        options: ExportOptions,
    ) -> Result<ExportBundle, Box<ExportChecks>> {
        let mut checks = ExportChecks::default();
        let result = self.prepare(rehearsals, options, &mut checks);
        match result {
            Ok((plan, video_manifest, handouts, pdf)) => Ok(ExportBundle {
                plan,
                checks,
                video_manifest,
                handouts,
                pdf,
            }),
            Err(()) => Err(Box::new(checks)),
        }
    }

    fn prepare(
        &self,
        rehearsals: &[Rehearsal],
        options: ExportOptions,
        checks: &mut ExportChecks,
    ) -> Result<(ExportPlan, String, String, PdfBundle), ()> {
        let media = checks
            .narration
            .record(self.media_bytes(options), |_| self.recordings.tracks.len());
        let entries = checks
            .rehearsal
            .record(self.timeline(rehearsals), Vec::len)?;
        let cues = checks.captions.record(check_captions(&entries), |&n| n);
        let media_bytes = media?;
        cues?;

        let mut privacy = Privacy::new(self, options);
        let plan = make_plan(self.original, &entries, options, media_bytes);
        let video = checks.video_manifest.record(
            privacy
                .verify(&plan.original_sha256)
                .and_then(|()| storyboard(&entries, options))
                .and_then(|text| privacy.checked(text)),
            |_| entries.len(),
        )?;
        let handouts = checks.handouts.record(
            handouts(&entries, options).and_then(|text| privacy.checked(text)),
            |_| entries.len(),
        )?;
        let pdf = checks
            .pdf
            .record(pdf_bundle(&entries, options, &mut privacy), |p| {
                p.pages.len()
            })?;
        Ok((plan, video, handouts, pdf))
    }

    fn media_bytes(&self, options: ExportOptions) -> Result<usize, Issue> {
        if self.recordings.active.is_some() {
            return Err(Issue::RecordingInProgress);
        }
        if self.recordings.tracks.is_empty() {
            return Ok(0);
        }
        let budget = options
            .media_budget_bytes
            .ok_or(Issue::MissingMediaBudget)?;
        let mut bytes = 0;
        for track in self.recordings.tracks.values() {
            bytes += track.bytes;
            if bytes > budget.min(MAX_MEDIA_BYTES) {
                return Err(Issue::MediaOverBudget);
            }
        }
        Ok(bytes)
    }

    fn timeline<'a>(&'a self, rehearsals: &'a [Rehearsal]) -> Result<Vec<Entry<'a>>, Issue> {
        if self.original.is_empty() || self.original.len() > MAX_ARCHIVE_BYTES {
            return Err(Issue::InvalidSource);
        }
        if self.deck.len() > MAX_SLIDES || rehearsals.len() > MAX_SLIDES {
            return Err(Issue::SlideCount);
        }
        let mut timings = BTreeMap::new();
        for timing in rehearsals {
            if !(1..=MAX_SLIDE_MS).contains(&timing.duration_ms)
                || timings.insert(timing.slide, timing).is_some()
            {
                return Err(Issue::InvalidRehearsal(timing.slide));
            }
        }
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        let mut elapsed = 0;
        let mut bytes = 0;
        let mut lines = 0;
        for slide in self.deck.slides() {
            if !seen.insert(slide.id) {
                return Err(Issue::DuplicateSlide(slide.id));
            }
            let notes = slide.notes.as_str();
            charge(&mut bytes, notes.len(), MAX_TEXT_BYTES)?;
            charge(&mut lines, count_lines(notes), MAX_LINES)?;
            if slide.hidden {
                continue;
            }
            charge(&mut lines, slide.lines.len(), MAX_LINES)?;
            for line in &slide.lines {
                charge(&mut bytes, line.len(), MAX_TEXT_BYTES)?;
                if line.contains(['\r', '\0']) {
                    return Err(Issue::InvalidText(slide.id));
                }
            }
            let rehearsal = timings
                .remove(&slide.id)
                .ok_or(Issue::MissingRehearsal(slide.id))?;
            let narration = self.recordings.track(slide.id);
            if narration.is_some_and(|track| track.duration_ms > rehearsal.duration_ms) {
                return Err(Issue::InvalidRehearsal(slide.id));
            }
            entries.push(Entry {
                slide,
                rehearsal,
                start_ms: elapsed,
                narration,
            });
            elapsed += rehearsal.duration_ms;
            if elapsed > MAX_COURSE_MS {
                return Err(Issue::DurationExceeded);
            }
        }
        if let Some((&id, _)) = timings.first_key_value() {
            return Err(Issue::InvalidRehearsal(id));
        }
        if entries.is_empty() {
            return Err(Issue::SlideCount);
        }
        Ok(entries)
    }
}

fn count_lines(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] != b'\r' && bytes[i] != b'\n' {
            i += 1;
        }
        if i > start || i < bytes.len() {
            count += 1;
        }
        if i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    count
}

fn charge(used: &mut usize, amount: usize, limit: usize) -> Result<(), Issue> {
    if amount > limit - *used {
        return Err(Issue::TextLimit);
    }
    *used += amount;
    Ok(())
}

fn check_captions(entries: &[Entry<'_>]) -> Result<usize, Issue> {
    let mut cues = 0;
    let mut bytes = 0;
    for entry in entries {
        let tracks = &entry.rehearsal.tracks;
        let error = |e| Issue::Captions(entry.slide.id, e);
        if tracks.len() > MAX_TRACKS_PER_SLIDE {
            return Err(error(CaptionError::TooLarge));
        }
        if entry.narration.is_some() && !tracks.iter().any(|t| t.kind == TrackKind::ClosedCaptions)
        {
            return Err(error(CaptionError::Missing));
        }
        let end = entry
            .narration
            .map_or(entry.rehearsal.duration_ms, |n| n.duration_ms);
        for track in tracks {
            charge(&mut cues, track.cues.len(), MAX_TOTAL_CUES)?;
            charge(&mut bytes, track.check(end).map_err(error)?, MAX_TEXT_BYTES)?;
        }
    }
    Ok(cues)
}

fn make_plan(
    original: &[u8],
    entries: &[Entry<'_>],
    options: ExportOptions,
    media_bytes: usize,
) -> ExportPlan {
    let scenes = entries
        .iter()
        .map(|e| Scene {
            slide: e.slide.id,
            start_ms: e.start_ms,
            duration_ms: e.rehearsal.duration_ms,
            narration: e.narration.cloned(),
        })
        .collect();
    ExportPlan {
        original_sha256: sha256_hex(original),
        include_speaker_notes: options.include_speaker_notes,
        scenes,
        duration_ms: entries.iter().map(|e| e.rehearsal.duration_ms).sum(),
        media_bytes,
    }
}

/// Scan literal UTF-8 after assembly, including fixed headers and generated
/// identifiers. Cap the product of excluded strings and emitted bytes.
struct Privacy<'a> {
    excluded: BTreeSet<&'a str>,
    remaining: usize,
}

impl<'a> Privacy<'a> {
    fn new(course: &'a Courseware<'_>, options: ExportOptions) -> Self {
        let excluded = course
            .deck
            .slides()
            .iter()
            .filter(|s| s.hidden || !options.include_speaker_notes)
            .flat_map(|s| s.notes.as_str().split(['\r', '\n']))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            excluded,
            remaining: MAX_SCAN_BYTES,
        }
    }

    fn verify(&mut self, text: &str) -> Result<(), Issue> {
        let work = text.len().saturating_mul(self.excluded.len());
        self.remaining = self.remaining.checked_sub(work).ok_or(Issue::ScanLimit)?;
        if self.excluded.iter().any(|note| text.contains(note)) {
            return Err(Issue::NotesCollision);
        }
        Ok(())
    }

    fn checked(&mut self, text: String) -> Result<String, Issue> {
        if text.len() > MAX_ARTIFACT_BYTES {
            return Err(Issue::ArtifactLimit);
        }
        self.verify(&text)?;
        Ok(text)
    }
}

/// Every free-text field is length-prefixed in bytes, so even multi-line
/// caption text cannot inject another storyboard record.
fn storyboard(entries: &[Entry<'_>], options: ExportOptions) -> Result<String, Issue> {
    let mut out = String::from("STORYBOARD 1 ms\n");
    for e in entries {
        out.push_str(&format!(
            "scene {} {} {}\n",
            e.slide.id.0, e.start_ms, e.rehearsal.duration_ms
        ));
        if let Some(n) = e.narration {
            out.push_str(&format!(
                "audio {} {} {}\n",
                n.sha256, n.bytes, n.duration_ms
            ));
        }
        let page = page_text(e, options)?;
        out.push_str(&format!("page {}\n{page}\n", page.len()));
        for track in &e.rehearsal.tracks {
            out.push_str(&format!(
                "track {} {}\n",
                track.kind.label(),
                track.language
            ));
            for cue in &track.cues {
                out.push_str(&format!(
                    "cue {} {} {}\n{}\n",
                    cue.start_ms,
                    cue.end_ms,
                    cue.text.len(),
                    cue.text
                ));
            }
        }
    }
    Ok(out)
}

fn page_text(e: &Entry<'_>, options: ExportOptions) -> Result<String, Issue> {
    let mut out = format!("Slide {}\n", e.slide.id.0);
    for line in &e.slide.lines {
        out.push_str(line);
        out.push('\n');
    }
    if options.include_speaker_notes && !e.slide.notes.is_empty() {
        let notes = e.slide.notes.as_str().replace("\r\n", "\n");
        if notes.contains(['\r', '\0']) {
            return Err(Issue::InvalidText(e.slide.id));
        }
        out.push_str("Speaker notes\n");
        out.push_str(&notes);
        out.push('\n');
    }
    Ok(out)
}

fn transcript(e: &Entry<'_>, options: ExportOptions) -> Result<String, Issue> {
    let mut out = page_text(e, options)?;
    for track in &e.rehearsal.tracks {
        out.push_str(&format!("\n{} ({})\n", track.kind.label(), track.language));
        for cue in &track.cues {
            out.push_str(&cue.text);
            out.push('\n');
        }
    }
    Ok(out)
}

fn handouts(entries: &[Entry<'_>], options: ExportOptions) -> Result<String, Issue> {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!("Rehearsal {} ms\n", e.rehearsal.duration_ms));
        out.push_str(&transcript(e, options)?);
        out.push('\n');
    }
    Ok(out)
}

fn pdf_bundle(
    entries: &[Entry<'_>],
    options: ExportOptions,
    privacy: &mut Privacy<'_>,
) -> Result<PdfBundle, Issue> {
    let mut manifest = String::from("PDF-PAGES 1 UTF-8\n");
    let mut pages = Vec::new();
    let mut bytes = 0;
    for e in entries {
        let page = privacy.checked(transcript(e, options)?)?;
        bytes += page.len();
        manifest.push_str(&format!(
            "page {} {} {} {}\n",
            pages.len() + 1,
            e.slide.id.0,
            page.len(),
            sha256_hex(page.as_bytes())
        ));
        if bytes + manifest.len() > MAX_ARTIFACT_BYTES {
            return Err(Issue::ArtifactLimit);
        }
        pages.push(page);
    }
    privacy.verify(&manifest)?;
    Ok(PdfBundle { manifest, pages })
}
