//! Object continuity for two consecutive slides (D10 Stage A, #1145).
//! Match once in paint order, then sample the tracks without repeating lookups.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Per slide, including objects that only fade.
pub const MAX_OBJECTS: usize = 4096;
pub const MAX_NAME_BYTES: usize = 512;

/// Both slides use the same coordinate system. Rotation is in signed degrees.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Transform {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub rotation_deg: f64,
    pub opacity: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MorphObject<'a> {
    pub shape_id: u32,
    pub name: &'a str,
    pub transform: Transform,
}

impl MorphObject<'_> {
    fn key(&self) -> Option<&str> {
        self.name
            .strip_prefix("!!")
            .filter(|s| !s.trim().is_empty())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MorphError {
    TooManyObjects,
    InvalidShapeId(u32),
    NameTooLong(u32),
    InvalidTransform(u32),
    InvalidProgress,
}

/// Shape IDs identify the objects to draw on each slide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continuity {
    MorphKey { source: u32, target: u32 },
    ShapeId(u32),
    FadeOut(u32),
    FadeIn(u32),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MorphTrack {
    pub continuity: Continuity,
    from: Transform,
    to: Transform,
}

fn index<'a>(
    objects: &'a [MorphObject<'a>],
) -> Result<BTreeMap<u32, &'a MorphObject<'a>>, MorphError> {
    let mut by_id = BTreeMap::new();
    for object in objects {
        let id = object.shape_id;
        if id == 0 || by_id.insert(id, object).is_some() {
            return Err(MorphError::InvalidShapeId(id));
        }
        if object.name.len() > MAX_NAME_BYTES {
            return Err(MorphError::NameTooLong(id));
        }
        let t = object.transform;
        if ![t.x, t.y, t.width, t.height, t.rotation_deg]
            .into_iter()
            .all(f64::is_finite)
            || t.width < 0.0
            || t.height < 0.0
            || !(0.0..=1.0).contains(&t.opacity)
        {
            return Err(MorphError::InvalidTransform(id));
        }
    }
    Ok(by_id)
}

/// Explicit, case-sensitive `!!name` keys are exclusive. Within a repeated
/// key, reserve equal IDs first and pair remaining copies in paint order.
/// Only unkeyed objects may match by ID alone. Emit source order followed by
/// unmatched targets in target order.
pub fn match_objects(
    source: &[MorphObject<'_>],
    target: &[MorphObject<'_>],
) -> Result<Vec<MorphTrack>, MorphError> {
    if source.len() > MAX_OBJECTS || target.len() > MAX_OBJECTS {
        return Err(MorphError::TooManyObjects);
    }
    index(source)?;
    let mut available = index(target)?;
    let mut reserved = vec![None; source.len()];
    for (a, slot) in source.iter().zip(&mut reserved) {
        if available
            .get(&a.shape_id)
            .is_some_and(|b| a.key() == b.key())
        {
            *slot = available.remove(&a.shape_id);
        }
    }

    // Reverse insertion makes pop() consume the earliest remaining copy.
    let mut by_key = BTreeMap::<_, Vec<_>>::new();
    for b in target.iter().rev() {
        if let Some(key) = b.key() {
            if available.contains_key(&b.shape_id) {
                by_key.entry(key).or_default().push(b.shape_id);
            }
        }
    }

    let mut tracks = Vec::with_capacity(source.len() + target.len());
    for (a, partner) in source.iter().zip(reserved) {
        let partner = partner.or_else(|| {
            let id = by_key.get_mut(a.key()?)?.pop()?;
            available.remove(&id)
        });
        let from = a.transform;
        let (continuity, to) = match partner {
            Some(b) => {
                let continuity = if a.key().is_some() {
                    Continuity::MorphKey {
                        source: a.shape_id,
                        target: b.shape_id,
                    }
                } else {
                    Continuity::ShapeId(a.shape_id)
                };
                (continuity, b.transform)
            }
            None => (
                Continuity::FadeOut(a.shape_id),
                Transform {
                    opacity: 0.0,
                    ..from
                },
            ),
        };
        tracks.push(MorphTrack {
            continuity,
            from,
            to,
        });
    }
    for b in target {
        if available.contains_key(&b.shape_id) {
            let to = b.transform;
            tracks.push(MorphTrack {
                continuity: Continuity::FadeIn(b.shape_id),
                from: Transform { opacity: 0.0, ..to },
                to,
            });
        }
    }
    Ok(tracks)
}

impl MorphTrack {
    /// Linear interpolation, including authored rotation. Fades change only
    /// opacity. Reject progress outside the closed unit interval.
    pub fn interpolate(&self, t: f64) -> Result<Transform, MorphError> {
        if !(0.0..=1.0).contains(&t) {
            return Err(MorphError::InvalidProgress);
        }
        let (a, b) = (self.from, self.to);
        if t == 0.0 {
            return Ok(a);
        }
        if t == 1.0 {
            return Ok(b);
        }
        Ok(Transform {
            x: lerp(a.x, b.x, t),
            y: lerp(a.y, b.y, t),
            width: lerp(a.width, b.width, t),
            height: lerp(a.height, b.height, t),
            rotation_deg: lerp(a.rotation_deg, b.rotation_deg, t),
            opacity: lerp(a.opacity, b.opacity, t),
        })
    }
}

fn lerp(a: f64, b: f64, t: f64) -> f64 {
    // Opposite extremes can overflow b - a. Otherwise work from the
    // nearer endpoint to avoid cancellation as progress approaches one.
    if a.is_sign_negative() != b.is_sign_negative() {
        a * (1.0 - t) + b * t
    } else if t < 0.5 {
        a + (b - a) * t
    } else {
        b + (a - b) * (1.0 - t)
    }
}

#[cfg(test)]
mod tests {
    use super::Continuity::*;
    use super::*;

    fn shape(shape_id: u32, name: &str) -> MorphObject<'_> {
        MorphObject {
            shape_id,
            name,
            transform: Transform {
                x: -10.5,
                y: 2.0,
                width: 20.0,
                height: 40.0,
                rotation_deg: -30.0,
                opacity: 0.75,
            },
        }
    }

    #[test]
    fn explicit_keys_override_ids_and_never_match_ordinary_names() {
        let source = [
            shape(1, "!!Logo"),
            shape(2, "!!Badge"),
            shape(3, "!!Title"),
            shape(4, "!!  "),
            shape(5, "Caption"),
        ];
        let target = [
            shape(1, "!!Badge"),
            shape(2, "!!Logo"),
            shape(6, "Caption"),
            shape(4, "renamed"),
            shape(3, "!!title"),
        ];
        let tracks = match_objects(&source, &target).unwrap();
        assert_eq!(
            tracks.iter().map(|t| t.continuity).collect::<Vec<_>>(),
            [
                MorphKey {
                    source: 1,
                    target: 2
                },
                MorphKey {
                    source: 2,
                    target: 1
                },
                FadeOut(3),
                ShapeId(4),
                FadeOut(5),
                FadeIn(6),
                FadeIn(3),
            ]
        );
    }

    #[test]
    fn duplicate_keys_reserve_ids_then_consume_each_copy_once_in_paint_order() {
        let source = [1, 2, 3, 4].map(|id| shape(id, "!!copy"));
        let target = [3, 9, 8].map(|id| shape(id, "!!copy"));
        let tracks = match_objects(&source, &target).unwrap();
        assert_eq!(tracks, match_objects(&source, &target).unwrap());
        assert_eq!(
            tracks.iter().map(|t| t.continuity).collect::<Vec<_>>(),
            [
                MorphKey {
                    source: 1,
                    target: 9
                },
                MorphKey {
                    source: 2,
                    target: 8
                },
                MorphKey {
                    source: 3,
                    target: 3
                },
                FadeOut(4),
            ]
        );
    }

    #[test]
    fn interpolates_all_components_and_preserves_exact_endpoints() {
        let a = shape(1, "!!logo");
        let mut b = shape(2, "!!logo");
        b.transform = Transform {
            x: 9.5,
            y: -6.0,
            width: 60.0,
            height: 0.0,
            rotation_deg: 90.0,
            opacity: 0.25,
        };
        let track = match_objects(&[a], &[b]).unwrap()[0];
        assert_eq!(track.interpolate(0.0), Ok(a.transform));
        assert_eq!(track.interpolate(1.0), Ok(b.transform));
        assert_eq!(
            track.interpolate(0.25),
            Ok(Transform {
                x: -5.5,
                y: 0.0,
                width: 30.0,
                height: 30.0,
                rotation_deg: 0.0,
                opacity: 0.625,
            })
        );
        for t in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
            assert_eq!(track.interpolate(t), Err(MorphError::InvalidProgress));
        }
    }

    #[test]
    fn unmatched_objects_fade_in_place_from_their_own_opacities() {
        let a = shape(1, "");
        let mut b = shape(2, "");
        b.transform.x = 100.0;
        b.transform.opacity = 0.5;
        let tracks = match_objects(&[a], &[b]).unwrap();
        for t in [0.0, 0.25, 0.5, 1.0] {
            assert_eq!(
                tracks[0].interpolate(t),
                Ok(Transform {
                    opacity: 0.75 * (1.0 - t),
                    ..a.transform
                })
            );
            assert_eq!(
                tracks[1].interpolate(t),
                Ok(Transform {
                    opacity: 0.5 * t,
                    ..b.transform
                })
            );
        }
    }

    #[test]
    fn opposite_finite_extremes_do_not_overflow() {
        let mut a = shape(1, "");
        a.transform.x = -f64::MAX;
        let mut b = a;
        b.transform.x = f64::MAX;
        let track = match_objects(&[a], &[b]).unwrap()[0];
        assert_eq!(track.interpolate(0.5).unwrap().x, 0.0);
        let x = track.interpolate(0.75).unwrap().x;
        assert!((x / f64::MAX - 0.5).abs() <= f64::EPSILON);
    }

    #[test]
    fn invalid_transforms_are_rejected_even_on_unmatched_objects() {
        let object = shape(1, "");
        let t = object.transform;
        let reject = |transform| {
            let slide = [MorphObject {
                transform,
                ..object
            }];
            let error = MorphError::InvalidTransform(1);
            assert_eq!(match_objects(&slide, &[]), Err(error));
            assert_eq!(match_objects(&[], &slide), Err(error));
        };
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            reject(Transform { x: bad, ..t });
            reject(Transform { y: bad, ..t });
            reject(Transform { width: bad, ..t });
            reject(Transform { height: bad, ..t });
            reject(Transform {
                rotation_deg: bad,
                ..t
            });
            reject(Transform { opacity: bad, ..t });
        }
        reject(Transform { width: -1.0, ..t });
        reject(Transform { height: -1.0, ..t });
        reject(Transform { opacity: -0.1, ..t });
        reject(Transform { opacity: 1.1, ..t });
    }

    #[test]
    fn validates_ids_names_and_per_slide_budget_before_matching() {
        assert_eq!(match_objects(&[], &[]), Ok(vec![]));
        assert_eq!(
            match_objects(&[shape(0, "")], &[]),
            Err(MorphError::InvalidShapeId(0))
        );
        assert_eq!(
            match_objects(&[], &[shape(7, "a"), shape(7, "b")]),
            Err(MorphError::InvalidShapeId(7))
        );
        let long_name = "a".repeat(MAX_NAME_BYTES + 1);
        assert_eq!(
            match_objects(&[shape(1, &long_name)], &[]),
            Err(MorphError::NameTooLong(1))
        );
        let mut slide: Vec<_> = (1..=MAX_OBJECTS as u32).map(|id| shape(id, "")).collect();
        assert_eq!(match_objects(&slide, &slide).unwrap().len(), MAX_OBJECTS);
        slide.push(shape(1, ""));
        assert_eq!(match_objects(&slide, &[]), Err(MorphError::TooManyObjects));
        assert_eq!(match_objects(&[], &slide), Err(MorphError::TooManyObjects));
    }
}
