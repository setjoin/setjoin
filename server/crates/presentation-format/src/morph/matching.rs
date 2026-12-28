use std::collections::BTreeMap;

use crate::{clamp_progress, ObjectId, SlideId, MAX_GROUP_DEPTH};

use super::text::{match_runs, token_count};
use super::{
    check_count, check_name, consume_characters, lerp, FrameBounds, MorphError, MorphMode,
    MorphObject, MorphSlide, MorphSnapshot, ObjectFrame, ObjectKind, RunMatch, MAX_CHARACTERS,
    MAX_TOKENS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FadeReason {
    MissingGeometry,
    UnmatchedBangName,
    IncompatibleKind,
    NoAvailablePartner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchReason {
    BangName,
    StableId,
    SameName,
    FadeOut(FadeReason),
    FadeIn(FadeReason),
}

#[derive(Debug, PartialEq)]
pub struct MorphMatch {
    pub source: Option<MorphObject>,
    pub target: Option<MorphObject>,
    pub reason: MatchReason,
    /// The name occurred more than once on at least one endpoint's slide.
    pub duplicate_name: bool,
    /// At least one ancestor changed after accounting for paired groups.
    pub regrouped: bool,
    pub runs: Vec<RunMatch>,
}

#[derive(Debug, PartialEq)]
pub struct MorphPlan {
    pub source_slide: SlideId,
    pub target_slide: SlideId,
    pub mode: MorphMode,
    tracks: Vec<MorphMatch>,
    // Indices into the matched prefix of tracks, back to front on each slide.
    source_order: Vec<usize>,
    target_order: Vec<usize>,
}

struct Index<'a> {
    by_id: BTreeMap<ObjectId, &'a MorphObject>,
    names: BTreeMap<&'a str, usize>,
}

impl<'a> Index<'a> {
    fn build(slide: &'a MorphSlide, mode: MorphMode) -> Result<Self, MorphError> {
        check_count(slide.objects.len())?;
        let mut by_id = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut remaining = MAX_CHARACTERS;
        let mut tokens = MAX_TOKENS;
        for object in &slide.objects {
            let id = object.id;
            if id.0 == 0
                || by_id.insert(id, object).is_some()
                || !(0.0..=1.0).contains(&object.opacity)
                || !(-360.0..=360.0).contains(&object.rotation_deg)
                || object.bounds.is_some_and(|b| {
                    b.w < 0 || b.h < 0 || b.right().is_err() || b.bottom().is_err()
                })
            {
                return Err(MorphError::InvalidObject(id));
            }
            check_name(id, &object.name)?;
            consume_characters(&object.text, &mut remaining)?;
            tokens = tokens
                .checked_sub(token_count(mode, &object.text))
                .ok_or(MorphError::TooManyTokens)?;
            if !object.name.trim().is_empty() {
                *names.entry(object.name.as_str()).or_default() += 1;
            }
        }
        for object in &slide.objects {
            let mut parent = object.parent;
            let depth = usize::from(object.kind == ObjectKind::Group);
            for _ in depth..MAX_GROUP_DEPTH {
                let Some(id) = parent else { break };
                let group = by_id
                    .get(&id)
                    .filter(|p| p.kind == ObjectKind::Group)
                    .ok_or(MorphError::InvalidObject(object.id))?;
                parent = group.parent;
            }
            if parent.is_some() {
                return Err(MorphError::InvalidObject(object.id));
            }
        }
        Ok(Self { by_id, names })
    }

    fn duplicate(&self, object: &MorphObject) -> bool {
        self.names.get(object.name.as_str()).is_some_and(|n| *n > 1)
    }

    fn why_unpaired(&self, object: &MorphObject) -> FadeReason {
        if object.bounds.is_none() {
            FadeReason::MissingGeometry
        } else if bang(object) {
            FadeReason::UnmatchedBangName
        } else if self
            .by_id
            .get(&object.id)
            .is_some_and(|other| other.kind != object.kind)
        {
            FadeReason::IncompatibleKind
        } else {
            FadeReason::NoAvailablePartner
        }
    }
}

fn bang(object: &MorphObject) -> bool {
    object
        .name
        .strip_prefix("!!")
        .is_some_and(|name| !name.trim().is_empty())
}

#[derive(Clone, Copy)]
enum Pass {
    BangId,
    Bang,
    Id,
    Name,
}

impl Pass {
    fn key(self, object: &MorphObject) -> Option<(ObjectKind, &str, Option<ObjectId>)> {
        object.bounds?;
        let explicit = bang(object);
        let (name, id) = match self {
            Self::BangId if explicit => (object.name.as_str(), Some(object.id)),
            Self::Bang if explicit => (object.name.as_str(), None),
            Self::Id if !explicit => ("", Some(object.id)),
            Self::Name if !explicit && !object.name.trim().is_empty() => {
                (object.name.as_str(), None)
            }
            _ => return None,
        };
        Some((object.kind, name, id))
    }

    fn reason(self) -> MatchReason {
        match self {
            Self::BangId | Self::Bang => MatchReason::BangName,
            Self::Id => MatchReason::StableId,
            Self::Name => MatchReason::SameName,
        }
    }
}

impl MorphPlan {
    /// Reserve equal IDs within equal explicit names first. Remaining
    /// explicit names are exclusive, so an incidental slide-local ID cannot
    /// override a conflicting author hint. Ordinary objects use ID then name.
    /// Each pass breaks ties in slide paint order, consuming each target once.
    pub fn new(
        source: &MorphSlide,
        target: &MorphSlide,
        mode: MorphMode,
    ) -> Result<Self, MorphError> {
        let left = Index::build(source, mode)?;
        let right = Index::build(target, mode)?;
        let mut paired = BTreeMap::new();
        let mut source_order = vec![None; source.objects.len()];
        let mut target_order = vec![None; target.objects.len()];
        let mut tracks = Vec::new();
        for pass in [Pass::BangId, Pass::Bang, Pass::Id, Pass::Name] {
            let mut available = BTreeMap::<_, Vec<_>>::new();
            for (j, b) in target.objects.iter().enumerate().rev() {
                if target_order[j].is_none() {
                    if let Some(key) = pass.key(b) {
                        available.entry(key).or_default().push((j, b));
                    }
                }
            }
            for (i, a) in source.objects.iter().enumerate() {
                if source_order[i].is_some() {
                    continue;
                }
                let Some((j, b)) = pass
                    .key(a)
                    .and_then(|key| available.get_mut(&key))
                    .and_then(Vec::pop)
                else {
                    continue;
                };
                paired.insert(a.id, b.id);
                source_order[i] = Some(tracks.len());
                target_order[j] = Some(tracks.len());
                tracks.push(MorphMatch {
                    source: Some(a.clone()),
                    target: Some(b.clone()),
                    reason: pass.reason(),
                    duplicate_name: left.duplicate(a) || right.duplicate(b),
                    regrouped: false,
                    runs: match_runs(mode, &a.text, &b.text),
                });
            }
        }

        // A group can match later than its children. Compare the complete
        // paths only once all group IDs have their final correspondence.
        for track in &mut tracks {
            let mut a = track.source.as_ref().and_then(|o| o.parent);
            let mut b = track.target.as_ref().and_then(|o| o.parent);
            while let (Some(x), Some(y)) = (a, b) {
                if paired.get(&x) != Some(&y) {
                    break;
                }
                a = left.by_id[&x].parent;
                b = right.by_id[&y].parent;
            }
            track.regrouped = a.is_some() || b.is_some();
        }
        for (a, index) in source.objects.iter().zip(&source_order) {
            if index.is_none() {
                tracks.push(MorphMatch {
                    source: Some(a.clone()),
                    target: None,
                    reason: MatchReason::FadeOut(right.why_unpaired(a)),
                    duplicate_name: left.duplicate(a),
                    regrouped: false,
                    runs: Vec::new(),
                });
            }
        }
        for (b, index) in target.objects.iter().zip(&target_order) {
            if index.is_none() {
                tracks.push(MorphMatch {
                    source: None,
                    target: Some(b.clone()),
                    reason: MatchReason::FadeIn(left.why_unpaired(b)),
                    duplicate_name: right.duplicate(b),
                    regrouped: false,
                    runs: Vec::new(),
                });
            }
        }
        Ok(Self {
            source_slide: source.id,
            target_slide: target.id,
            mode,
            tracks,
            source_order: source_order.into_iter().flatten().collect(),
            target_order: target_order.into_iter().flatten().collect(),
        })
    }

    /// Matching passes in priority order, followed by outgoing then incoming
    /// fades in each slide's paint order.
    pub fn matches(&self) -> &[MorphMatch] {
        &self.tracks
    }

    /// D06 progress semantics, including NaN → 0. Matched objects paint back
    /// to front in source order until halfway, then in target order. Outgoing
    /// and incoming fades retain their positions after the matched objects.
    pub fn snapshot(&self, progress: f64) -> MorphSnapshot<'_> {
        let progress = clamp_progress(progress);
        let order = if progress < 0.5 {
            &self.source_order
        } else {
            &self.target_order
        };
        let objects = order
            .iter()
            .map(|&index| &self.tracks[index])
            .chain(&self.tracks[order.len()..])
            .filter_map(|track| track.sample(progress))
            .collect();
        MorphSnapshot { progress, objects }
    }
}

impl MorphMatch {
    fn sample(&self, t: f64) -> Option<ObjectFrame<'_>> {
        let source = self.source.as_ref();
        let target = self.target.as_ref();
        let a = source.or(target)?;
        let b = target.or(source)?;
        let opacity = lerp(
            source.map_or(0.0, |o| o.opacity),
            target.map_or(0.0, |o| o.opacity),
            t,
        );
        let bounds = a.bounds.zip(b.bounds).map(|(a, b)| FrameBounds {
            x: lerp(a.x as f64, b.x as f64, t),
            y: lerp(a.y as f64, b.y as f64, t),
            width: lerp(a.w as f64, b.w as f64, t),
            height: lerp(a.h as f64, b.h as f64, t),
        });
        Some(ObjectFrame {
            track: self,
            bounds,
            rotation_deg: lerp(a.rotation_deg, b.rotation_deg, t),
            opacity,
            runs: self.runs.iter().map(|run| run.sample(t, opacity)).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bounds;

    fn shape(id: u32, name: &str) -> MorphObject {
        MorphObject {
            id: ObjectId(id),
            name: name.into(),
            kind: ObjectKind::Shape,
            parent: None,
            bounds: Some(Bounds::new(0, 0, 80, 40).unwrap()),
            rotation_deg: 0.0,
            opacity: 1.0,
            text: String::new(),
        }
    }

    #[test]
    fn explicit_foreground_matches_first_but_paints_last() {
        let source = MorphSlide {
            id: SlideId(256),
            objects: vec![shape(9, "rectangle"), shape(2, "!!foreground")],
        };
        let target = MorphSlide {
            id: SlideId(257),
            objects: source.objects.clone(),
        };
        let plan = MorphPlan::new(&source, &target, MorphMode::Objects).unwrap();
        assert_eq!(plan.matches()[0].reason, MatchReason::BangName);
        for t in [0.0, 0.5, 1.0] {
            let frame = plan.snapshot(t);
            assert_eq!(frame.objects.len(), 2);
            assert_eq!(frame.objects[0].track.reason, MatchReason::StableId);
            assert_eq!(frame.objects[1].track.reason, MatchReason::BangName);
        }
    }

    #[test]
    fn reordered_matches_follow_each_slide_when_scrubbing() {
        let source = MorphSlide {
            id: SlideId(256),
            objects: vec![shape(2, "box"), shape(3, "!!pin"), shape(4, "old")],
        };
        let target = MorphSlide {
            id: SlideId(257),
            objects: vec![shape(8, "!!pin"), shape(7, "box"), shape(4, "!!new")],
        };
        let plan = MorphPlan::new(&source, &target, MorphMode::Objects).unwrap();
        let reasons = |t| {
            plan.snapshot(t)
                .objects
                .iter()
                .map(|frame| frame.track.reason)
                .collect::<Vec<_>>()
        };
        let mut expected = [
            MatchReason::SameName,
            MatchReason::BangName,
            MatchReason::FadeOut(FadeReason::NoAvailablePartner),
            MatchReason::FadeIn(FadeReason::UnmatchedBangName),
        ];
        assert_eq!(reasons(0.0), expected);
        expected.swap(0, 1);
        assert_eq!(reasons(1.0), expected);
        assert_eq!(reasons(0.5), expected);
        assert_eq!(reasons(f64::NAN), reasons(0.0));
    }
}
