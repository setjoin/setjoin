//! Offline P01 qualification. Compare captures of the same fixture, page,
//! tile region, zoom and DPI. The harness counts unequal RGBA8 pixels.
use super::Tile;

#[derive(Clone, Copy, Debug)]
pub struct Comparison {
    pub phase_a: Tile,
    pub phase_b: Tile,
    pub differing_pixels: u32,
}

pub struct Corpus<'a> {
    pub cjk: &'a [Comparison],
    pub rotated_pages: &'a [Comparison],
    pub annotations: &'a [Comparison],
    pub vector_paths: &'a [Comparison],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
}

const MAX_TOLERANCE_PPM: u32 = 1000;
const MAX_TILES_PER_GROUP: usize = 4096;

impl Comparison {
    fn passes(&self, tolerance_ppm: u32) -> bool {
        let a = self.phase_a;
        let b = self.phase_b;
        let Some(pixels) = a.pixels() else {
            return false;
        };
        if (a.width, a.height) != (b.width, b.height)
            || self.differing_pixels > pixels
            || (a.sha256 == b.sha256) != (self.differing_pixels == 0)
        {
            return false;
        }
        let actual = u64::from(self.differing_pixels).checked_mul(1_000_000);
        let allowed = u64::from(pixels).checked_mul(u64::from(tolerance_ppm));
        matches!((actual, allowed), (Some(diff), Some(limit)) if diff <= limit)
    }
}

/// Zero requires exact parity. Apply the limit to every tile individually.
#[must_use]
pub fn evaluate(corpus: &Corpus<'_>, tolerance_ppm: u32) -> Verdict {
    let groups = [
        corpus.cjk,
        corpus.rotated_pages,
        corpus.annotations,
        corpus.vector_paths,
    ];
    if tolerance_ppm <= MAX_TOLERANCE_PPM
        && groups.iter().all(|group| {
            (1..=MAX_TILES_PER_GROUP).contains(&group.len())
                && group.iter().all(|tile| tile.passes(tolerance_ppm))
        })
    {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}
