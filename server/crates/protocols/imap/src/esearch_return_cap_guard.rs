//! RFC 4731 SEARCH and UID SEARCH results for one authenticated selection.
//! Keep the guard across commands. Serialize observation, admission and
//! dispatch with selection changes. Supply only complete committed results
//! from the same snapshot. Discard the whole reply on failure.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
pub use crate::expunge_vanished_plan::MAX_RANGES;
use crate::search_ast_planner::NumberSpace;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::fmt::{self, Write};

pub const MAX_BYTES: usize = MAX_LINE;
const MAX_CLAUSE_BYTES: usize = "RETURN (MIN MAX ALL COUNT)".len();

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Charge each original span, even for scalar-only requests.
    pub max_ranges: usize,
    /// Complete untagged line, including the correlator and CRLF.
    pub max_bytes: usize,
}

/// Trusted session evidence and effective rights after negative ACLs.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub grant: Grant<'a>,
    pub policy: Policy,
}

/// An empty result is explicit. A missing or truncated set is never empty.
#[derive(Clone, Copy)]
pub enum Matches<'a> {
    Empty,
    Set(&'a str),
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub tag: &'a str,
    /// The original RETURN (...) clause, before token folding or deduplication.
    pub return_clause: &'a str,
    pub space: NumberSpace,
    pub matches: Matches<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidTag,
    InvalidOptions,
    InvalidSet,
    RangeLimit,
    ByteLimit,
    AllocationFailed,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
}

impl Binding {
    fn validate(self) -> Result<(), Error> {
        if self.tenant_id <= 0
            || self.mailbox_id <= 0
            || self.user_id <= 0
            || self.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }

    fn require_direct_user(
        self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<(), Error> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != self.user_id
            || user.generation() != self.generation
            || mailbox.actor() != user.user()
            || mailbox.mailbox().get() != self.mailbox_id
            || mailbox.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
            || !mailbox.authority().can_read()
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

impl Guard {
    pub fn bind(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
    ) -> Result<Self, Error> {
        binding.validate()?;
        binding.require_direct_user(user, mailbox)?;
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Report terminal evidence even when authorization or time is unavailable.
    /// Only matching observations can install or inspect the first reason.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    pub fn respond(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Response, Error> {
        self.admit(live, request, now, || {
            live.binding.require_direct_user(user, mailbox)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Response, Error> {
        self.observe(live)?;
        authorize()?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        let Grant::Active(rights) = live.grant else {
            return Err(Error::Revoked);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        let policy = live.policy;
        if !(1..=MAX_RANGES).contains(&policy.max_ranges)
            || !(1..=MAX_BYTES).contains(&policy.max_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let response = request.render(policy)?;
        self.last_now = now;
        Ok(response)
    }
}

#[derive(Default)]
struct Options {
    min: bool,
    max: bool,
    all: bool,
    count: bool,
}

impl Options {
    fn parse(clause: &str) -> Result<Self, Error> {
        if clause.len() > MAX_CLAUSE_BYTES {
            return Err(Error::InvalidOptions);
        }
        let (keyword, list) = clause.split_once(" (").ok_or(Error::InvalidOptions)?;
        if !keyword.eq_ignore_ascii_case("RETURN") {
            return Err(Error::InvalidOptions);
        }
        let list = list.strip_suffix(')').ok_or(Error::InvalidOptions)?;
        let mut options = Self::default();
        if list.is_empty() {
            // RFC 4731 defines RETURN () as RETURN (ALL).
            options.all = true;
            return Ok(options);
        }
        for atom in list.split(' ') {
            let flag = if atom.eq_ignore_ascii_case("MIN") {
                &mut options.min
            } else if atom.eq_ignore_ascii_case("MAX") {
                &mut options.max
            } else if atom.eq_ignore_ascii_case("ALL") {
                &mut options.all
            } else if atom.eq_ignore_ascii_case("COUNT") {
                &mut options.count
            } else {
                return Err(Error::InvalidOptions);
            };
            if *flag {
                return Err(Error::InvalidOptions);
            }
            *flag = true;
        }
        Ok(options)
    }
}

fn number(raw: &str) -> Result<u32, Error> {
    if raw.len() > 10 || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidSet);
    }
    raw.parse().map_err(|_| Error::InvalidSet)
}

#[derive(Default)]
struct Summary {
    min: u32,
    max: u32,
    count: u32,
}

impl Matches<'_> {
    fn summarize(self, max_ranges: usize) -> Result<Summary, Error> {
        let mut result = Summary::default();
        let Self::Set(raw) = self else {
            return Ok(result);
        };
        if raw.len() > MAX_LINE {
            return Err(Error::ByteLimit);
        }
        // Never expand ranges, including 1:4294967295.
        for (index, span) in raw.split(',').enumerate() {
            if index >= max_ranges {
                return Err(Error::RangeLimit);
            }
            let (first, last) = match span.split_once(':') {
                Some((lo, hi)) => (number(lo)?, number(hi)?),
                None => {
                    let n = number(span)?;
                    (n, n)
                }
            };
            if first <= result.max {
                return Err(Error::InvalidSet);
            }
            if index == 0 {
                result.min = first;
            }
            result.count = last
                .checked_sub(first)
                .and_then(|n| n.checked_add(1))
                .and_then(|width| result.count.checked_add(width))
                .ok_or(Error::InvalidSet)?;
            result.max = last;
        }
        Ok(result)
    }
}

/// Sensitive wire data. Only expose it for dispatch to the bound session.
pub struct Response(String);

impl Response {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Response([redacted])")
    }
}

// Measure with the wire formatter before allocating. A small COUNT reply
// shouldn't reserve the whole line budget.
#[derive(Default)]
struct LineSize(usize);

impl Write for LineSize {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 = self.0.checked_add(s.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

impl Request<'_> {
    fn render(self, policy: Policy) -> Result<Response, Error> {
        // Same ASCII tag grammar as session::valid_tag. No escaping needed.
        if self.tag.is_empty()
            || self.tag.len() > MAX_LINE
            || !self
                .tag
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\+".contains(&b))
        {
            return Err(Error::InvalidTag);
        }
        let opts = Options::parse(self.return_clause)?;
        let summary = self.matches.summarize(policy.max_ranges)?;
        let mut size = LineSize::default();
        self.write_response(&mut size, &opts, &summary)
            .map_err(|_| Error::ByteLimit)?;
        if size.0 > policy.max_bytes {
            return Err(Error::ByteLimit);
        }
        let mut line = String::new();
        line.try_reserve_exact(size.0)
            .map_err(|_| Error::AllocationFailed)?;
        self.write_response(&mut line, &opts, &summary)
            .map_err(|_| Error::ByteLimit)?;
        Ok(Response(line))
    }

    fn write_response(
        self,
        line: &mut impl Write,
        opts: &Options,
        summary: &Summary,
    ) -> fmt::Result {
        write!(line, "* ESEARCH (TAG \"{}\")", self.tag)?;
        if self.space == NumberSpace::Uid {
            line.write_str(" UID")?;
        }
        if let Matches::Set(raw) = self.matches {
            if opts.min {
                write!(line, " MIN {}", summary.min)?;
            }
            if opts.max {
                write!(line, " MAX {}", summary.max)?;
            }
            if opts.all {
                write!(line, " ALL {raw}")?;
            }
        }
        if opts.count {
            write!(line, " COUNT {}", summary.count)?;
        }
        line.write_str("\r\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Error::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_ranges: 3,
        max_bytes: 128,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        revoked: false,
        aborted: false,
        eligible: true,
        grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
        policy: POLICY,
    };
    const REQUEST: Request<'static> = Request {
        tag: "a1",
        return_clause: "rEtUrN (count MAX All min)",
        space: NumberSpace::Uid,
        matches: Matches::Set("2:4,8,10:11"),
    };

    fn guard() -> Guard {
        Guard {
            binding: BINDING,
            terminal: None,
            last_now: 0,
        }
    }

    fn reply(request: Request<'_>, policy: Policy) -> Result<Response, Error> {
        guard().admit(Snapshot { policy, ..LIVE }, request, 0, || Ok(()))
    }

    #[test]
    fn complete_line_includes_framing_and_counts_members_not_spans() {
        let expected = "* ESEARCH (TAG \"a1\") UID MIN 2 MAX 11 ALL 2:4,8,10:11 COUNT 6\r\n";
        let exact = Policy {
            max_bytes: expected.len(),
            ..POLICY
        };
        let result = reply(REQUEST, exact).unwrap();
        assert_eq!(result.as_str(), expected);
        assert_eq!(format!("{result:?}"), "Response([redacted])");
        for max_bytes in 1..expected.len() {
            assert_eq!(
                reply(
                    REQUEST,
                    Policy {
                        max_bytes,
                        ..POLICY
                    }
                )
                .unwrap_err(),
                ByteLimit
            );
        }
        let empty = Request {
            matches: Matches::Empty,
            ..REQUEST
        };
        assert_eq!(
            reply(empty, POLICY).unwrap().as_str(),
            "* ESEARCH (TAG \"a1\") UID COUNT 0\r\n"
        );
        let default = Request {
            return_clause: "RETURN ()",
            space: NumberSpace::Sequence,
            ..REQUEST
        };
        assert_eq!(
            reply(default, POLICY).unwrap().as_str(),
            "* ESEARCH (TAG \"a1\") ALL 2:4,8,10:11\r\n"
        );
        let empty = Request {
            matches: Matches::Empty,
            ..default
        };
        assert_eq!(
            reply(empty, POLICY).unwrap().as_str(),
            "* ESEARCH (TAG \"a1\")\r\n"
        );
    }

    #[test]
    fn every_option_subset_emits_only_requested_fields() {
        let fields = [
            ("MIN", "2"),
            ("MAX", "11"),
            ("ALL", "2:4,8,10:11"),
            ("COUNT", "6"),
        ];
        for mask in 1..16 {
            let mut options = Vec::new();
            let mut expected = String::from("* ESEARCH (TAG \"a1\") UID");
            for (index, (name, value)) in fields.iter().enumerate() {
                if mask & (1 << index) != 0 {
                    options.push(*name);
                    write!(expected, " {name} {value}").unwrap();
                }
            }
            expected.push_str("\r\n");
            let clause = format!("RETURN ({})", options.join(" "));
            let req = Request {
                return_clause: &clause,
                ..REQUEST
            };
            assert_eq!(reply(req, POLICY).unwrap().as_str(), expected);
        }
    }

    #[test]
    fn only_original_unquoted_distinct_atoms_are_valid() {
        for return_clause in [
            "",
            "ALL",
            "RETURN",
            "RETURN(ALL)",
            "RETURN ( )",
            "RETURN ( MIN)",
            "RETURN (ALL )",
            "RETURN (MIN  MAX)",
            "RETURN (ALL,MIN)",
            "RETURN (\"COUNT\")",
            "RETURN (MAX",
            "RETURN (ALL) ALL",
            "RETURN (ALL SAVE)",
            "RETURN (MODSEQ)",
            "RETURN (MIN min)",
            "RETURN (max MAX)",
            "RETURN (ALL Min aLL)",
            "RETURN (COUNT Count)",
            "RETURN (PARTIAL 1:3)",
            "RETURN (private)",
        ] {
            let req = Request {
                return_clause,
                ..REQUEST
            };
            assert_eq!(format!("{:?}", reply(req, POLICY)), "Err(InvalidOptions)");
        }
        for tag in ["", "a b", "a+", "a\"", "a\\", "(tag)", "*", "%", "{"] {
            assert_eq!(
                reply(Request { tag, ..REQUEST }, POLICY).unwrap_err(),
                InvalidTag
            );
        }
    }

    #[test]
    fn no_whitespace_folding_or_invisible_characters_in_any_field() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let tag = format!("a{c}");
            let clause = format!("RETURN (MIN{c}MAX)");
            let set = format!("1,2{c}");
            let bad_tag = Request {
                tag: &tag,
                ..REQUEST
            };
            let bad_clause = Request {
                return_clause: &clause,
                ..REQUEST
            };
            let bad_set = Request {
                matches: Matches::Set(&set),
                ..REQUEST
            };
            assert_eq!(reply(bad_tag, POLICY).unwrap_err(), InvalidTag);
            assert_eq!(reply(bad_clause, POLICY).unwrap_err(), InvalidOptions);
            assert_eq!(reply(bad_set, POLICY).unwrap_err(), InvalidSet);
        }
    }

    #[test]
    fn even_count_requires_the_complete_strict_set() {
        let count = Request {
            return_clause: "RETURN (COUNT)",
            ..REQUEST
        };
        for set in [
            "",
            "0",
            "00",
            "01",
            "+1",
            "-1",
            "*",
            "1:*",
            "1:",
            ":3",
            "1:2:3",
            "1:02",
            "4294967296",
            "1:4294967296",
            "1,,2",
            ",1",
            "1,",
            "1, 2",
            "2:1",
            "3,1",
            "1,1",
            "2:3,3:4",
            "1:9,3",
            "1,3:5,4:6",
            "private",
        ] {
            let req = Request {
                matches: Matches::Set(set),
                ..count
            };
            assert_eq!(format!("{:?}", reply(req, POLICY)), "Err(InvalidSet)");
        }
        let full = Request {
            matches: Matches::Set("1:4294967295"),
            ..count
        };
        assert_eq!(
            reply(full, POLICY).unwrap().as_str(),
            "* ESEARCH (TAG \"a1\") UID COUNT 4294967295\r\n"
        );
        let split = Request {
            matches: Matches::Set("1,2:4294967294,4294967295"),
            ..count
        };
        assert_eq!(
            reply(split, POLICY).unwrap().as_str(),
            reply(full, POLICY).unwrap().as_str()
        );
        assert_eq!(
            reply(
                split,
                Policy {
                    max_ranges: 2,
                    ..POLICY
                }
            )
            .unwrap_err(),
            RangeLimit
        );
    }

    #[test]
    fn hard_ceilings_are_inclusive_and_never_truncate() {
        let policy = Policy {
            max_ranges: MAX_RANGES,
            max_bytes: MAX_BYTES,
        };
        let set = (1..=MAX_RANGES)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let req = Request {
            matches: Matches::Set(&set),
            ..REQUEST
        };
        let used = reply(req, policy).unwrap().as_str().len();
        let mut tag = "a".repeat(MAX_BYTES - used + req.tag.len());
        let exact = Request { tag: &tag, ..req };
        assert_eq!(reply(exact, policy).unwrap().as_str().len(), MAX_BYTES);
        tag.push('a');
        let over = Request { tag: &tag, ..req };
        assert_eq!(reply(over, policy).unwrap_err(), ByteLimit);
        let extra = format!("{set},{}", MAX_RANGES + 1);
        let req = Request {
            matches: Matches::Set(&extra),
            ..REQUEST
        };
        assert_eq!(reply(req, policy).unwrap_err(), RangeLimit);
        let huge = "1".repeat(MAX_LINE + 1);
        let req = Request {
            matches: Matches::Set(&huge),
            ..REQUEST
        };
        assert_eq!(reply(req, policy).unwrap_err(), ByteLimit);
        let req = Request {
            tag: &huge,
            ..REQUEST
        };
        assert_eq!(reply(req, policy).unwrap_err(), InvalidTag);
    }

    #[test]
    fn invalid_policy_time_and_failed_admission_do_not_advance_clock() {
        let mut g = guard();
        g.admit(LIVE, REQUEST, 5, || Ok(())).unwrap();
        for policy in [
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_ranges: 0,
                ..POLICY
            },
            Policy {
                max_ranges: MAX_RANGES + 1,
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                g.admit(live, REQUEST, 99, || Ok(())).unwrap_err(),
                InvalidPolicy
            );
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                g.admit(LIVE, REQUEST, now, || Ok(())).unwrap_err(),
                InvalidTime
            );
        }
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Lookup]),
                ..LIVE
            },
        ] {
            assert_eq!(
                g.admit(live, REQUEST, 99, || Ok(())).unwrap_err(),
                AccessDenied
            );
        }
        assert_eq!(
            g.admit(LIVE, REQUEST, 99, || Err(AccessDenied))
                .unwrap_err(),
            AccessDenied
        );
        let bad = Request {
            matches: Matches::Set("8,7"),
            ..REQUEST
        };
        assert_eq!(g.admit(LIVE, bad, 99, || Ok(())).unwrap_err(), InvalidSet);
        assert_eq!(g.last_now, 5);
        assert!(g.admit(LIVE, REQUEST, 5, || Ok(())).is_ok());
    }

    #[test]
    fn foreign_evidence_cannot_read_or_write_the_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(binding.validate(), Err(AccessDenied));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                mailbox_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Err(Aborted));
        }
    }

    #[test]
    fn first_terminal_observation_precedes_authority_clock_and_policy() {
        let bad = Snapshot {
            eligible: false,
            policy: Policy {
                max_ranges: 0,
                ..POLICY
            },
            ..LIVE
        };
        for (live, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..bad
                },
                Revoked,
            ),
            (
                Snapshot {
                    aborted: true,
                    ..bad
                },
                Aborted,
            ),
            (
                Snapshot {
                    aborted: true,
                    revoked: true,
                    ..bad
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..bad
                },
                Revoked,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                g.admit(live, REQUEST, -1, || unreachable!()).unwrap_err(),
                reason
            );
            assert_eq!(g.admit(LIVE, REQUEST, 0, || Ok(())).unwrap_err(), reason);
            assert_eq!(
                g.observe(Snapshot {
                    revoked: true,
                    aborted: true,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(
                g.admit(bad, REQUEST, i64::MAX, || unreachable!())
                    .unwrap_err(),
                reason
            );
            assert_eq!(g.last_now, 0);
        }
    }
}
