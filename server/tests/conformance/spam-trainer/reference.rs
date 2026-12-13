//! Independent sparse SPM1/FTR2 builder for test messages with known features.
//! Each scenario supplies tokens by hand. No production tokenizer, hash,
//! model constructor, serializer, or training routine is used.

pub const WIDTH: usize = 1 << 20;

struct Coordinate {
    index: usize,
    weight: f64,
    z: f64,
    n: f64,
}

pub struct SparseModel {
    key: [u8; 4],
    entries: Vec<Coordinate>,
}

impl SparseModel {
    pub fn new<'a>(
        user: i64,
        tokens: impl IntoIterator<Item = &'a [u8]>,
        sender_weight: f64,
    ) -> Self {
        // The low 32 bits of FNV-1a-64 depend on the low word of the
        // offset basis and prime. FTR2 then uses FNV-1a-32 for slots.
        let key = user
            .to_le_bytes()
            .into_iter()
            .fold(0x84222325_u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(0x1b3)
            })
            .to_le_bytes();
        let mut entries = vec![];
        let mut used = std::collections::BTreeSet::new();
        for token in tokens {
            let hash = key.iter().chain(token).fold(0x811c9dc5_u32, |h, b| {
                (h ^ u32::from(*b)).wrapping_mul(0x1000193)
            });
            let index = hash as usize & (WIDTH - 1);
            assert!(used.insert(index), "duplicate feature slot {index}");
            let weight = if token.starts_with(b"from:") {
                sender_weight
            } else {
                0.0
            };
            entries.push(Coordinate {
                index,
                weight,
                z: 0.0,
                n: 0.0,
            });
        }
        Self { key, entries }
    }

    pub fn score(&self) -> f64 {
        if self.entries.is_empty() {
            return 0.0;
        }
        let log_odds = self.entries.iter().map(|v| v.weight).sum::<f64>();
        1.0 / (1.0 + sealed_exp(-log_odds))
    }

    pub fn learn(&mut self, spam: bool) {
        let gradient = self.score() - f64::from(spam);
        for v in &mut self.entries {
            let prior = v.n.sqrt();
            v.n += gradient * gradient;
            v.z += gradient - ((v.n.sqrt() - prior) / 0.1) * v.weight;
            // FTRL-Proximal with alpha=.1, beta=1, L1=L2=.01.
            let scale = (1.0 + v.n.sqrt()) / 0.1 + 0.01;
            v.weight = if v.z.abs() <= 0.01 {
                0.0
            } else {
                -v.z.signum() * (v.z.abs() - 0.01) / scale
            };
        }
    }

    pub fn seal(&self) -> Vec<u8> {
        let mut bytes = vec![0; 16 + 24 * WIDTH];
        bytes[..4].copy_from_slice(b"SPM1");
        bytes[4..8].copy_from_slice(&self.key);
        bytes[8..12].copy_from_slice(b"FTR2");
        bytes[12..16].copy_from_slice(&(WIDTH as u32).to_le_bytes());
        for v in &self.entries {
            for (table, number) in [v.weight, v.z, v.n].into_iter().enumerate() {
                let offset = 16 + 8 * (table * WIDTH + v.index);
                bytes[offset..offset + 8].copy_from_slice(&number.to_le_bytes());
            }
        }
        bytes
    }
}

// Training persists the rounded result. Reconstruct the specified eighth
// degree polynomial from factorials at one sixteenth of the reduced
// argument. Four doublings of expm1 avoid cancellation at small inputs.
// All score fixtures stay in the normal finite range of binary64.
fn sealed_exp(x: f64) -> f64 {
    use std::f64::consts::LN_2;
    assert!(x.abs() <= 700.0);
    let power = (x / LN_2).round_ties_even();
    let high = f64::from_bits(LN_2.to_bits() & !0xfff);
    // LN_2 rounds down. Account for the discarded tail before reduction.
    let low = (LN_2 - high) + 2.3190468138462996e-17;
    let reduced = (-power).mul_add(low, (-power).mul_add(high, x)) / 16.0;
    let factorials: [f64; 8] = [1.0, 2.0, 6.0, 24.0, 120.0, 720.0, 5040.0, 40320.0];
    let series = factorials
        .into_iter()
        .rev()
        .fold(0.0_f64, |p, n| p.mul_add(reduced, n.recip()));
    let mut delta = reduced * series;
    for _ in 0..3 {
        delta *= 2.0 + delta;
    }
    2.0_f64.powi(power as i32) * delta.mul_add(2.0 + delta, 1.0)
}
