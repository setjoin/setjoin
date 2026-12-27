//! Preflight the original MIME header section before unfolding or lookup.
//! Require a nonempty CRLF-framed block and a blank separator. The body is
//! opaque. Field names use the RFC 7230 token subset of RFC 5322 ftext.
//! Disable folding for consumers that prohibit obs-fold.
//!
//! The caller owns authorization and supplies one guard per policy lifetime.
//! No header text, identity or per-message state survives an inspection.
#![forbid(unsafe_code)]

use crate::header_dup_critical_guard as headers;
use crate::header_folding_abuse_guard::{self as wire, HeaderError};

/// Allowed characters throughout the leading whitespace of a continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Indent {
    Space,
    Tab,
    Either,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Physical octets including name or indentation, excluding CRLF.
    pub max_line_bytes: usize,
    /// Logical fields, including repeated trace fields.
    pub max_headers: usize,
    /// All field and continuation octets including CRLF, excluding the separator.
    pub max_header_bytes: usize,
    pub allow_folding: bool,
    pub indent: Indent,
}

impl Policy {
    pub const MAX: Self = Self {
        max_line_bytes: wire::MAX_LINE_BYTES,
        max_headers: wire::MAX_FIELDS,
        max_header_bytes: wire::MAX_HEADER_BYTES,
        allow_folding: true,
        indent: Indent::Either,
    };

    fn validate(self) -> Result<(), Denial> {
        // Even an empty value requires a name, colon and terminating CRLF.
        if !(2..=Self::MAX.max_line_bytes).contains(&self.max_line_bytes)
            || !(1..=Self::MAX.max_headers).contains(&self.max_headers)
            || !(4..=Self::MAX.max_header_bytes).contains(&self.max_header_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        let indent = match (self.indent, live.indent) {
            (Indent::Either, i) | (i, Indent::Either) => i,
            (a, b) if a == b => a,
            _ => return Err(Denial::InvalidPolicy),
        };
        Ok(Self {
            max_line_bytes: self.max_line_bytes.min(live.max_line_bytes),
            max_headers: self.max_headers.min(live.max_headers),
            max_header_bytes: self.max_header_bytes.min(live.max_header_bytes),
            allow_folding: self.allow_folding && live.allow_folding,
            indent,
        })
    }

    fn permits_fold(self, line: &[u8]) -> bool {
        self.allow_folding
            && line
                .iter()
                .take_while(|&&b| matches!(b, b' ' | b'\t'))
                .all(|&b| match self.indent {
                    Indent::Space => b == b' ',
                    Indent::Tab => b == b'\t',
                    Indent::Either => true,
                })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::MAX
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub headers: usize,
    pub header_bytes: usize,
    pub folds: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidClock,
    Headers(headers::Error),
}

impl From<HeaderError> for Denial {
    fn from(error: HeaderError) -> Self {
        Self::Headers(headers::Error::Headers(error))
    }
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME header framing rejected ({self:?})")
    }
}

impl std::error::Error for Denial {}

pub struct Guard {
    held_floor: Policy,
    last_now: i64,
}

impl Guard {
    pub fn new(approved: Policy) -> Result<Self, Denial> {
        approved.validate()?;
        Ok(Self {
            held_floor: approved,
            last_now: 0,
        })
    }

    /// Observe trusted policy even without a message. Commit both floors
    /// together only after the intersection and clock have been validated.
    pub fn observe(&mut self, live: Policy, now: i64) -> Result<(), Denial> {
        let effective = self.held_floor.tighten(live)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = effective;
        self.last_now = now;
        Ok(())
    }

    /// A malformed message cannot undo a valid tightening.
    pub fn inspect(&mut self, raw: &[u8], live: Policy, now: i64) -> Result<Report, Denial> {
        self.observe(live, now)?;
        scan(raw, self.held_floor)
    }
}

/// One inspection under a fixed policy. Keep a [Guard] across live updates.
pub fn inspect(raw: &[u8], policy: Policy, now: i64) -> Result<Report, Denial> {
    Guard::new(policy)?.inspect(raw, policy, now)
}

fn scan(raw: &[u8], policy: Policy) -> Result<Report, Denial> {
    use HeaderError::*;

    // Bound even a delimiter-free input. Borrow the wire throughout, with
    // no unfolding buffer or dynamically allocated field inventory.
    let limit = policy
        .max_header_bytes
        .checked_add(2)
        .ok_or(HeadersTooLarge)?;
    let window = raw.get(..limit).unwrap_or(raw);
    let mut header_bytes = 0usize;
    let mut folds = 0usize;
    for frame in window.split_inclusive(|&b| b == b'\n') {
        if frame == b"\r\n" {
            // The shared guard checks CRLF, UTF-8, controls, invisibles,
            // ambiguous continuations, per-field bytes and all singletons.
            let headers = headers::inspect(
                window,
                headers::Policy {
                    max_headers: policy.max_headers,
                    ..headers::Policy::MAX
                },
            )
            .map_err(Denial::Headers)?;
            return Ok(Report {
                headers,
                header_bytes,
                folds,
            });
        }
        header_bytes = header_bytes
            .checked_add(frame.len())
            .filter(|&n| n <= policy.max_header_bytes)
            .ok_or(HeadersTooLarge)?;
        let line = frame.strip_suffix(b"\r\n").ok_or(InvalidFraming)?;
        if line.len() > policy.max_line_bytes {
            return Err(LineTooLong.into());
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !policy.permits_fold(line) {
                return Err(InvalidFold.into());
            }
            folds = folds.checked_add(1).ok_or(HeadersTooLarge)?;
        } else if !line
            .iter()
            .take_while(|&&b| b != b':')
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(InvalidName.into());
        }
    }
    Err(InvalidFraming.into())
}

#[cfg(test)]
mod tests {
    use super::{HeaderError::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

    fn check(raw: &[u8]) -> Result<Report, Denial> {
        inspect(raw, Policy::default(), 0)
    }

    #[test]
    fn physical_limit_counts_octets_including_name_and_indentation() {
        for (prefix, padding) in [("X:", 994), ("Subject:\r\n\t", 995)] {
            let exact = format!("{prefix}{}é", "x".repeat(padding));
            assert!(check(format!("{exact}\r\n\r\n").as_bytes()).is_ok());
            assert_eq!(
                check(format!("{exact}x\r\n\r\n").as_bytes()),
                Err(LineTooLong.into())
            );
        }
    }

    #[test]
    fn folds_count_towards_bytes_but_not_fields_and_body_is_opaque() {
        let fields = "Received: one\r\nreceived: two\r\nSubject:\r\n café\r\n\t more\r\n";
        let raw = format!("{fields}\r\nSubject: body\n\0").into_bytes();
        let exact = Policy {
            max_header_bytes: fields.len(),
            max_headers: 3,
            ..Policy::MAX
        };
        assert_eq!(
            inspect(&raw, exact, 1),
            Ok(Report {
                headers: 3,
                header_bytes: fields.len(),
                folds: 2,
            })
        );
        let smaller = Policy {
            max_header_bytes: fields.len() - 1,
            ..exact
        };
        assert_eq!(inspect(&raw, smaller, 1), Err(HeadersTooLarge.into()));
        let fewer = Policy {
            max_headers: 2,
            ..exact
        };
        assert_eq!(inspect(&raw, fewer, 1), Err(TooManyFields.into()));
        assert_eq!(
            check(&vec![b'x'; wire::MAX_HEADER_BYTES + 3]),
            Err(HeadersTooLarge.into())
        );
    }

    #[test]
    fn rejects_missing_or_ambiguous_framing_and_folds() {
        for raw in [
            b"".as_slice(),
            b"\r\nX: body\r\n\r\n",
            b"X: no separator\r\n",
            b"X: a\n\n",
            b"X: a\rFrom: b\r\n\r\n",
            b"X: a\nFrom: b\r\n\r\n",
            b"X: a\r\r\n\r\n",
            b"From : x\r\n\r\n",
            b"F(rom): x\r\n\r\n",
            b": x\r\n\r\n",
            b"From:: x\r\n\r\n",
            b" orphan\r\n\r\n",
            b"\torphan\r\n\r\n",
            b"X: a\r\n \t \r\n\r\n",
            b"X: a\r\nno-indent\r\n\r\n",
            b"X: a\r\n\t:hidden\r\n\r\n",
            b"X: a\r\n From: b\r\n\r\n",
            b"X: a\r\n\tmore\r\n \tX-Other \t: b\r\n\r\n",
            b"X: a\r\n \xff\r\n\r\n",
        ] {
            assert!(check(raw).is_err());
        }
    }

    #[test]
    fn rejects_controls_and_invisible_text_in_values_and_continuations() {
        let controls = ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}');
        for c in controls.chain([
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            for prefix in ["X: ", "X: a\r\n\t"] {
                assert!(check(format!("{prefix}a{c}b\r\n\r\n").as_bytes()).is_err());
            }
        }
    }

    #[test]
    fn singleton_check_is_case_insensitive_and_diagnostics_are_redacted() {
        let fields = concat!(
            "From: private@example.invalid\r\nSender: private-sender\r\nTo: private-to\r\n",
            "Date: private-date\r\nMessage-ID: private-id\r\nSubject: private-text\r\n more\r\n"
        );
        let report = check(format!("{fields}\r\n").as_bytes()).unwrap();
        for name in ["fROM", "sENDER", "TO", "dATE", "message-Id", "SUBJECT"] {
            let raw = format!("{fields}{name}: private-value\r\n\r\n");
            let denial = check(raw.as_bytes()).unwrap_err();
            assert_eq!(denial, Denial::from(DuplicateSingleton));
            let diagnostics = format!("{report:?} {denial:?} {denial}");
            assert!(!diagnostics.contains("private"));
            assert!(!diagnostics.contains('@'));
        }
    }

    #[test]
    fn stale_policy_cannot_relax_any_limit_even_after_a_rejection() {
        let mut guard = Guard::new(Policy::MAX).unwrap();
        let tight = Policy {
            max_line_bytes: 5,
            max_headers: 2,
            max_header_bytes: 10,
            allow_folding: false,
            indent: Indent::Space,
        };
        assert_eq!(
            guard.inspect(b"X:long\r\n\r\n", tight, 7),
            Err(LineTooLong.into())
        );
        for (raw, error) in [
            (b"X:long\r\n\r\n".as_slice(), LineTooLong),
            (b"X:abc\r\nY:\r\n\r\n", HeadersTooLarge),
            (b"X:\r\n a\r\n\r\n", InvalidFold),
        ] {
            assert_eq!(guard.inspect(raw, Policy::MAX, 8), Err(error.into()));
        }
        assert_eq!(guard.held_floor, tight);
        assert!(guard.inspect(b"X:a\r\nY:b\r\n\r\n", Policy::MAX, 8).is_ok());
    }

    #[test]
    fn disjoint_indent_invalid_policy_and_bad_time_are_atomic() {
        let mut guard = Guard::new(Policy::MAX).unwrap();
        let held = Policy {
            indent: Indent::Tab,
            max_headers: 1,
            ..Policy::MAX
        };
        guard.observe(held, 5).unwrap();
        let strict = Policy {
            max_line_bytes: 2,
            ..Policy::MAX
        };
        let disjoint = Policy {
            indent: Indent::Space,
            ..strict
        };
        assert!(Guard::new(disjoint).is_ok());
        for bad in [
            disjoint,
            Policy {
                max_line_bytes: 999,
                ..strict
            },
            Policy {
                max_line_bytes: 1,
                ..strict
            },
            Policy {
                max_headers: 0,
                ..strict
            },
            Policy {
                max_headers: usize::MAX,
                ..strict
            },
            Policy {
                max_header_bytes: 3,
                ..strict
            },
            Policy {
                max_header_bytes: usize::MAX,
                ..strict
            },
        ] {
            assert_eq!(guard.inspect(b"", bad, 100), Err(Denial::InvalidPolicy));
            assert_eq!((guard.held_floor, guard.last_now), (held, 5));
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(guard.inspect(b"", strict, now), Err(Denial::InvalidClock));
            assert_eq!((guard.held_floor, guard.last_now), (held, 5));
        }
        assert!(guard
            .inspect(b"X: a\r\n\tb\r\n\r\n", Policy::MAX, 6)
            .is_ok());
        assert_eq!(
            guard.inspect(b"X: a\r\n\t b\r\n\r\n", Policy::MAX, 6),
            Err(InvalidFold.into())
        );
        assert_eq!(
            guard.inspect(b"X:\r\nY:\r\n\r\n", Policy::MAX, 6),
            Err(TooManyFields.into())
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5322_7230_0095_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_bodies_cannot_change_fold_or_byte_accounting(
            folds in 0usize..32,
            body in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = check(&body);
            let mut raw = format!("X: a\r\n{}\r\n", "\tb\r\n".repeat(folds)).into_bytes();
            raw.extend_from_slice(&body);
            let header_bytes = 6 + 4 * folds;
            let exact = Policy { max_header_bytes: header_bytes, ..Policy::MAX };
            let smaller = Policy { max_header_bytes: header_bytes - 1, ..exact };
            let expected = Report { headers: 1, header_bytes, folds };
            prop_assert_eq!(check(&raw), Ok(expected));
            prop_assert_eq!(inspect(&raw, exact, 0), Ok(expected));
            prop_assert_eq!(inspect(&raw, smaller, 0), Err(HeadersTooLarge.into()));
        }
    }
}
