use std::collections::BTreeMap;

use super::{lerp, MorphMode};

/// Positions are Unicode scalar offsets in the original string, including
/// whitespace. A missing endpoint means this occurrence fades in or out.
#[derive(Debug, PartialEq)]
pub struct RunMatch {
    pub text: String,
    pub source: Option<usize>,
    pub target: Option<usize>,
}

#[derive(Debug, PartialEq)]
pub struct RunFrame<'a> {
    pub run: &'a RunMatch,
    pub offset: f64,
    /// Absolute opacity, including the owning object's opacity.
    pub opacity: f64,
}

impl RunMatch {
    pub(super) fn sample(&self, t: f64, opacity: f64) -> RunFrame<'_> {
        let (offset, weight) = match (self.source, self.target) {
            (Some(a), Some(b)) => (lerp(a as f64, b as f64, t), 1.0),
            (Some(a), None) => (a as f64, 1.0 - t),
            (None, Some(b)) => (b as f64, t),
            (None, None) => (0.0, 0.0),
        };
        RunFrame {
            run: self,
            offset,
            opacity: opacity * weight,
        }
    }
}

pub(super) fn token_count(mode: MorphMode, text: &str) -> usize {
    match mode {
        MorphMode::Objects => 0,
        MorphMode::Words => text.split_whitespace().count(),
        MorphMode::Characters => text.chars().count(),
    }
}

fn tokens(mode: MorphMode, text: &str) -> Vec<(usize, &str)> {
    let mut result = Vec::new();
    let mut word = None;
    for (offset, (byte, c)) in text.char_indices().enumerate() {
        if mode == MorphMode::Characters {
            result.push((offset, &text[byte..byte + c.len_utf8()]));
        } else if c.is_whitespace() {
            if let Some((start, first_byte)) = word.take() {
                result.push((start, &text[first_byte..byte]));
            }
        } else {
            word.get_or_insert((offset, byte));
        }
    }
    if let Some((start, first_byte)) = word {
        result.push((start, &text[first_byte..]));
    }
    result
}

/// Pair equal occurrences FIFO, even when words move past each other.
/// Unpaired objects fade as a whole and don't need separate run tracks.
pub(super) fn match_runs(mode: MorphMode, source: &str, target: &str) -> Vec<RunMatch> {
    if mode == MorphMode::Objects {
        return Vec::new();
    }
    let target = tokens(mode, target);
    let mut available = BTreeMap::<_, Vec<_>>::new();
    for (index, &(_, token)) in target.iter().enumerate().rev() {
        available.entry(token).or_default().push(index);
    }
    let mut used = vec![false; target.len()];
    let mut runs = Vec::new();
    for (offset, token) in tokens(mode, source) {
        let paired = available.get_mut(token).and_then(Vec::pop).map(|index| {
            used[index] = true;
            target[index].0
        });
        runs.push(RunMatch {
            text: token.to_owned(),
            source: Some(offset),
            target: paired,
        });
    }
    for ((offset, token), paired) in target.into_iter().zip(used) {
        if !paired {
            runs.push(RunMatch {
                text: token.to_owned(),
                source: None,
                target: Some(offset),
            });
        }
    }
    runs
}
