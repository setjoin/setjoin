use std::collections::BTreeMap;

use super::{MediaClip, MediaId, Start};
use crate::{ObjectId, SlideId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybackError {
    Closed,
    UnknownSlide,
    Inactive,
    OutsideTrim,
}

/// All tracks share one virtual clock. One position drives both streams of
/// an MP4, and all shapes bound to one event start in the same tick.
pub struct MediaController<'a> {
    slides: &'a [SlideId],
    clips: &'a BTreeMap<MediaId, MediaClip>,
    current: Option<usize>,
    positions: BTreeMap<MediaId, u64>,
    // A loop can wrap between two milliseconds. Retain the fractional
    // part in the clip's own units across advance calls and slide changes.
    remainders: BTreeMap<MediaId, u32>,
    paused: bool,
    closed: bool,
}

impl<'a> MediaController<'a> {
    pub(super) fn new(slides: &'a [SlideId], clips: &'a BTreeMap<MediaId, MediaClip>) -> Self {
        Self {
            slides,
            clips,
            current: None,
            positions: BTreeMap::new(),
            remainders: BTreeMap::new(),
            paused: false,
            closed: false,
        }
    }

    /// Active positions in completed source milliseconds, including paused clips.
    pub fn positions(&self) -> &BTreeMap<MediaId, u64> {
        &self.positions
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn current_slide(&self) -> Option<SlideId> {
        self.slides.get(self.current?).copied()
    }

    /// Use directly for a slide change. Only contiguous forward steps can
    /// carry a clip across slides. Re-entry and jumps start a fresh visit.
    pub fn enter_slide(&mut self, slide: SlideId) -> Result<(), PlaybackError> {
        if self.closed {
            return Err(PlaybackError::Closed);
        }
        let Some(next) = self.slides.iter().position(|s| *s == slide) else {
            self.exit_slide();
            return Err(PlaybackError::UnknownSlide);
        };
        if self.current.is_some_and(|i| next == i + 1) {
            self.positions.retain(|id, _| {
                self.slides
                    .iter()
                    .position(|s| *s == id.slide)
                    .is_some_and(|origin| next < origin + self.clips[id].slide_span as usize)
            });
            self.remainders
                .retain(|id, _| self.positions.contains_key(id));
            self.paused &= !self.positions.is_empty();
        } else {
            self.stop_all();
        }
        self.current = Some(next);
        self.trigger(Start::OnEnter);
        Ok(())
    }

    /// A slide click uses None. A shape click names a slide-local object.
    pub fn click(&mut self, target: Option<ObjectId>) {
        self.trigger(Start::OnClick(target));
    }

    fn trigger(&mut self, event: Start) {
        let Some(slide) = self.current_slide() else {
            return;
        };
        for (&id, clip) in self.clips {
            if id.slide == slide && clip.start == event {
                self.positions.insert(id, clip.start_ms);
                self.remainders.remove(&id);
            }
        }
    }

    pub fn advance(&mut self, elapsed_ms: u64) {
        if self.paused {
            return;
        }
        self.positions.retain(|id, position| {
            let clip = &self.clips[id];
            let duration = clip.duration;
            let start = duration.ms_units(clip.start_ms);
            let end = duration.ms_units(clip.end_ms).min(duration.units());
            let fraction = self.remainders.get(id).copied().unwrap_or(0);
            let mut next =
                duration.ms_units(*position) + u128::from(fraction) + duration.ms_units(elapsed_ms);
            if next >= end {
                if !clip.looping {
                    return false;
                }
                next = start + (next - start) % (end - start);
                self.remainders
                    .insert(*id, (next % u128::from(duration.timescale)) as u32);
            }
            *position = (next / u128::from(duration.timescale)) as u64;
            true
        });
    }

    pub fn seek(&mut self, id: MediaId, source_ms: u64) -> Result<(), PlaybackError> {
        let position = self.positions.get_mut(&id).ok_or(PlaybackError::Inactive)?;
        let clip = &self.clips[&id];
        if !(clip.start_ms..clip.end_ms).contains(&source_ms) {
            return Err(PlaybackError::OutsideTrim);
        }
        *position = source_ms;
        self.remainders.remove(&id);
        Ok(())
    }

    pub fn pause(&mut self) {
        self.paused = !self.positions.is_empty();
    }

    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn stop(&mut self, id: MediaId) {
        self.positions.remove(&id);
        self.remainders.remove(&id);
        if self.positions.is_empty() {
            self.paused = false;
        }
    }

    pub fn stop_all(&mut self) {
        self.positions.clear();
        self.remainders.clear();
        self.paused = false;
    }

    pub fn exit_slide(&mut self) {
        self.stop_all();
        self.current = None;
    }

    pub fn close(&mut self) {
        self.exit_slide();
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::{Codec, SourceDuration};

    #[test]
    fn jumping_over_a_visible_slide_resets_audio_even_within_its_span() {
        let slides = [SlideId(300), SlideId(256), SlideId(257)];
        let audio = MediaId {
            slide: slides[0],
            object: ObjectId(2),
        };
        let clip = MediaClip {
            relationship_id: "sound".into(),
            part: "ppt/media/a.wav".into(),
            mime: "audio/wav".into(),
            codec: Codec::PcmWav,
            duration: SourceDuration::new(1, 1).unwrap(),
            duration_ms: 1000,
            start_ms: 100,
            end_ms: 900,
            looping: true,
            slide_span: 3,
            volume: 100_000,
            muted: false,
            start: Start::OnEnter,
        };
        let clips = BTreeMap::from([(audio, clip)]);
        let mut player = MediaController::new(&slides, &clips);
        player.enter_slide(slides[0]).unwrap();
        player.advance(250);
        player.enter_slide(slides[1]).unwrap();
        player.enter_slide(slides[2]).unwrap();
        assert_eq!(player.positions().get(&audio), Some(&350));

        player.enter_slide(slides[0]).unwrap();
        player.advance(250);
        player.enter_slide(slides[2]).unwrap();
        assert!(player.positions().is_empty());
    }
}
