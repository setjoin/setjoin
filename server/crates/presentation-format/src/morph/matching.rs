use std::collections::{BTreeMap, BTreeSet};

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
        let mut taken = BTreeSet::new();
        let mut tracks = Vec::new();
        for pass in [Pass::BangId, Pass::Bang, Pass::Id, Pass::Name] {
            let mut available = BTreeMap::<_, Vec<_>>::new();
            for b in target.objects.iter().rev() {
                if !taken.contains(&b.id) {
                    if let Some(key) = pass.key(b) {
                        available.entry(key).or_default().push(b);
                    }
                }
            }
            for a in &source.objects {
                if paired.contains_key(&a.id) {
                    continue;
                }
                let Some(b) = pass
                    .key(a)
                    .and_then(|key| available.get_mut(&key))
                    .and_then(Vec::pop)
                else {
                    continue;
                };
                paired.insert(a.id, b.id);
                taken.insert(b.id);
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
        for a in &source.objects {
            if !paired.contains_key(&a.id) {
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
        for b in &target.objects {
            if !taken.contains(&b.id) {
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
        })
    }

    /// Matching passes in priority order, followed by outgoing then incoming
    /// fades in each slide's paint order.
    pub fn matches(&self) -> &[MorphMatch] {
        &self.tracks
    }

    /// D06 progress semantics, including NaN → 0. No matching or tokenization
    /// is repeated while scrubbing.
    pub fn snapshot(&self, progress: f64) -> MorphSnapshot<'_> {
        let progress = clamp_progress(progress);
        let objects = self
            .tracks
            .iter()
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
