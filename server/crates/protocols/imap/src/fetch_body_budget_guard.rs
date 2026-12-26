//! Preflight one complete FETCH or UID FETCH before rendering or setting
//! `\Seen`. Keep one guard per authenticated connection across selections.
//! Supply fresh rights and section sizes from the same authorized snapshot.
//! A successful reservation stays charged even if delivery is interrupted.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::conn::MAX_LINE;
use crate::connection_budget::MAX_LITERAL_BYTES;
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;

pub const MAX_SECTIONS: usize = 256;
pub const MAX_MIME_DEPTH: usize = 32;
pub const MAX_WINDOW_SECONDS: i64 = 60;
pub const MAX_WINDOW_BYTES: u64 = 4 * MAX_LITERAL_BYTES;

/// Positive limits. The section cap applies both to the item list and to
/// the total number of literals across all matched messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_sections: usize,
    pub max_mime_depth: usize,
    pub max_partial_bytes: u64,
    pub max_window_bytes: u64,
    pub window_seconds: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_sections: MAX_SECTIONS,
            max_mime_depth: MAX_MIME_DEPTH,
            max_partial_bytes: MAX_LITERAL_BYTES,
            max_window_bytes: MAX_WINDOW_BYTES,
            window_seconds: MAX_WINDOW_SECONDS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    ReadWrite,
    ReadOnly,
    SharedPeek,
}

#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    /// One complete wire item, e.g. `BODY.PEEK[1.2.MIME]<0.512>`.
    pub item: &'a str,
    /// Full section lengths before partial clipping, in matched message order.
    pub lengths: &'a [u64],
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Every `BODY[...]`, `BODY.PEEK[...]` or RFC822 literal item, including duplicates.
    pub sections: &'a [Section<'a>],
    pub matched_messages: usize,
    /// Trusted upper bound for the rest of the reply, including FETCH wrappers,
    /// separators, other attributes, implicit flag updates and tagged completion.
    pub other_response_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub response_bytes: u64,
    pub window_bytes: u64,
    /// Only matched unread messages may need the reducer.
    pub set_seen: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidScope,
    AccessDenied,
    SeenDenied,
    InvalidTime,
    ClockRegressed,
    InvalidSnapshot,
    SectionLimit,
    InvalidSection,
    DepthLimit,
    InvalidPartial,
    PartialLimit,
    WindowLimit,
    Overflow,
}

fn number(text: &str, nonzero: bool) -> Option<u32> {
    if text.is_empty()
        || text.len() > 10
        || (nonzero && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn valid_field(field: &str) -> bool {
    let name = field
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(field);
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"(){}[]%*\":\\".contains(&b))
}

fn validate_section(mut section: &str, max_depth: usize) -> Result<(), Error> {
    if section.is_empty() {
        return Ok(());
    }
    let mut depth = 0usize;
    while section.starts_with(|c: char| c.is_ascii_digit()) {
        let mut parts = section.splitn(2, '.');
        let part = parts.next().ok_or(Error::InvalidSection)?;
        number(part, true).ok_or(Error::InvalidSection)?;
        depth = depth.checked_add(1).ok_or(Error::Overflow)?;
        if depth > max_depth {
            return Err(Error::DepthLimit);
        }
        let Some(rest) = parts.next() else {
            return Ok(());
        };
        section = rest;
    }
    if section.eq_ignore_ascii_case("HEADER")
        || section.eq_ignore_ascii_case("TEXT")
        || (depth > 0 && section.eq_ignore_ascii_case("MIME"))
    {
        return Ok(());
    }
    let (kind, list) = section.split_once(' ').ok_or(Error::InvalidSection)?;
    if !kind.eq_ignore_ascii_case("HEADER.FIELDS")
        && !kind.eq_ignore_ascii_case("HEADER.FIELDS.NOT")
    {
        return Err(Error::InvalidSection);
    }
    let fields = list
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::InvalidSection)?;
    if !fields.split(' ').all(valid_field) {
        return Err(Error::InvalidSection);
    }
    Ok(())
}

struct Partial {
    offset: u32,
    end: u32,
}

fn partial(suffix: &str, limit: u64) -> Result<Partial, Error> {
    let (offset, count) = suffix
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .and_then(|s| s.split_once('.'))
        .ok_or(Error::InvalidPartial)?;
    let offset = number(offset, false).ok_or(Error::InvalidPartial)?;
    let count = number(count, true).ok_or(Error::InvalidPartial)?;
    let end = offset.checked_add(count).ok_or(Error::Overflow)?;
    if u64::from(count) > limit {
        return Err(Error::PartialLimit);
    }
    Ok(Partial { offset, end })
}

fn digits(value: u64) -> u64 {
    // The decimal width of a u64 is always in 1..=20.
    u64::from(value.checked_ilog10().unwrap_or(0)) + 1
}

struct Item {
    set_seen: bool,
    label_bytes: u64,
    partial: Option<Partial>,
}

impl Item {
    fn parse(item: &str, policy: Policy) -> Result<Self, Error> {
        if item.eq_ignore_ascii_case("RFC822")
            || item.eq_ignore_ascii_case("RFC822.TEXT")
            || item.eq_ignore_ascii_case("RFC822.HEADER")
        {
            return Ok(Self {
                set_seen: !item.eq_ignore_ascii_case("RFC822.HEADER"),
                label_bytes: u64::try_from(item.len()).map_err(|_| Error::Overflow)?,
                partial: None,
            });
        }
        let (head, rest) = item.split_once('[').ok_or(Error::InvalidSection)?;
        let set_seen = head.eq_ignore_ascii_case("BODY");
        if !set_seen && !head.eq_ignore_ascii_case("BODY.PEEK") {
            return Err(Error::InvalidSection);
        }
        let (section, suffix) = rest.split_once(']').ok_or(Error::InvalidSection)?;
        validate_section(section, policy.max_mime_depth)?;
        // The response always says BODY[section], optionally followed by <origin>.
        let mut label_bytes = u64::try_from(section.len())
            .ok()
            .and_then(|n| n.checked_add(6))
            .ok_or(Error::Overflow)?;
        let partial = if suffix.is_empty() {
            None
        } else {
            let range = partial(suffix, policy.max_partial_bytes)?;
            label_bytes = label_bytes
                .checked_add(2 + digits(u64::from(range.offset)))
                .ok_or(Error::Overflow)?;
            Some(range)
        };
        Ok(Self {
            set_seen,
            label_bytes,
            partial,
        })
    }

    fn response_bytes(&self, length: u64) -> Result<u64, Error> {
        let bytes = match &self.partial {
            Some(range) => length
                .min(u64::from(range.end))
                .checked_sub(length.min(u64::from(range.offset)))
                .ok_or(Error::Overflow)?,
            None => length,
        };
        // Include the space, literal braces and CRLF even past EOF.
        self.label_bytes
            .checked_add(5 + digits(bytes))
            .and_then(|n| n.checked_add(bytes))
            .ok_or(Error::Overflow)
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    expires_at: i64,
    bytes: u64,
}

/// One slot per UTC second, independent of the number of FETCH commands.
pub struct Guard {
    tenant_id: i64,
    user_id: i64,
    policy: Policy,
    last_now: i64,
    buckets: [Bucket; MAX_WINDOW_SECONDS as usize],
}

impl Guard {
    pub fn new(tenant_id: i64, user_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 || user_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !(1..=MAX_SECTIONS).contains(&policy.max_sections)
            || !(1..=MAX_MIME_DEPTH).contains(&policy.max_mime_depth)
            || !(1..=MAX_LITERAL_BYTES).contains(&policy.max_partial_bytes)
            || !(1..=MAX_WINDOW_BYTES).contains(&policy.max_window_bytes)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            user_id,
            policy,
            last_now: 0,
            buckets: [Bucket::default(); MAX_WINDOW_SECONDS as usize],
        })
    }

    /// Reserve the entire response at once. Pass nondecreasing Unix seconds.
    /// Rejections leave the clock and every bucket unchanged.
    pub fn admit(
        &mut self,
        selected: Folder,
        snapshot: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Error> {
        if selected.tenant_id != self.tenant_id
            || selected.key.user_id != self.user_id
            || selected.key.mailbox_id <= 0
            || selected.key.tag_id <= 0
            || snapshot.folder != selected
        {
            return Err(Error::InvalidScope);
        }
        if !snapshot.rights.allows(Permission::Lookup) || !snapshot.rights.allows(Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if now < self.last_now {
            return Err(Error::ClockRegressed);
        }
        let expires_at = now
            .checked_add(self.policy.window_seconds)
            .ok_or(Error::Overflow)?;
        let (response_bytes, set_seen) = request.measure(self.policy, snapshot)?;
        let window_bytes = self
            .buckets
            .iter()
            .filter(|bucket| bucket.expires_at > now)
            .try_fold(response_bytes, |sum, bucket| {
                sum.checked_add(bucket.bytes).ok_or(Error::Overflow)
            })?;
        if window_bytes > self.policy.max_window_bytes {
            return Err(Error::WindowLimit);
        }
        // Seconds mapping to the same slot are at least one full window
        // apart. Only requests in the same second share a live bucket.
        let index = now
            .checked_rem(self.policy.window_seconds)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::Overflow)?;
        let slot = self.buckets.get_mut(index).ok_or(Error::Overflow)?;
        let bytes = if slot.expires_at == expires_at {
            slot.bytes
                .checked_add(response_bytes)
                .ok_or(Error::Overflow)?
        } else {
            response_bytes
        };
        *slot = Bucket { expires_at, bytes };
        self.last_now = now;
        Ok(Admission {
            response_bytes,
            window_bytes,
            set_seen,
        })
    }
}

impl Request<'_> {
    fn measure(self, policy: Policy, snapshot: Snapshot<'_>) -> Result<(u64, bool), Error> {
        let count = self.sections.len();
        if count == 0
            || count > policy.max_sections
            || count
                .checked_mul(self.matched_messages)
                .ok_or(Error::Overflow)?
                > policy.max_sections
        {
            return Err(Error::SectionLimit);
        }
        if self.other_response_bytes == 0 {
            return Err(Error::InvalidSnapshot);
        }
        let mut response_bytes = self.other_response_bytes;
        let mut set_seen = false;
        let mut remaining = MAX_LINE;
        for section in self.sections {
            remaining = remaining
                .checked_sub(section.item.len())
                .ok_or(Error::SectionLimit)?;
            if section.lengths.len() != self.matched_messages {
                return Err(Error::InvalidSnapshot);
            }
            let item = Item::parse(section.item, policy)?;
            if item.set_seen
                && (snapshot.mode != Mode::ReadWrite
                    || !snapshot.rights.allows(Permission::SetSeen))
            {
                return Err(Error::SeenDenied);
            }
            set_seen |= item.set_seen;
            for &length in section.lengths {
                response_bytes = response_bytes
                    .checked_add(item.response_bytes(length)?)
                    .ok_or(Error::Overflow)?;
            }
        }
        Ok((response_bytes, set_seen && self.matched_messages != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const PEEK: Section<'_> = Section {
        item: "BODY.PEEK[]",
        lengths: &[8],
    };
    const REQUEST: Request<'_> = Request {
        sections: &[PEEK],
        matched_messages: 1,
        other_response_bytes: 40,
    };

    fn guard(policy: Policy) -> Guard {
        Guard::new(1, 2, policy).unwrap()
    }

    fn admit(guard: &mut Guard, request: Request<'_>, now: i64) -> Result<Admission, Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = Snapshot {
            folder: FOLDER,
            rights: &rights,
            mode: Mode::ReadWrite,
        };
        guard.admit(FOLDER, snapshot, request, now)
    }

    fn fetch(guard: &mut Guard, item: &str) -> Result<Admission, Error> {
        admit(
            guard,
            Request {
                sections: &[Section { item, ..PEEK }],
                ..REQUEST
            },
            0,
        )
    }

    #[test]
    fn invalid_scope_and_policy_fail_at_construction() {
        let p = Policy::default();
        for (tenant, user) in [(0, 1), (1, -1)] {
            assert!(matches!(
                Guard::new(tenant, user, p),
                Err(Error::InvalidScope)
            ));
        }
        for policy in [
            Policy {
                max_sections: 0,
                ..p
            },
            Policy {
                max_sections: MAX_SECTIONS + 1,
                ..p
            },
            Policy {
                max_mime_depth: 0,
                ..p
            },
            Policy {
                max_mime_depth: MAX_MIME_DEPTH + 1,
                ..p
            },
            Policy {
                max_partial_bytes: 0,
                ..p
            },
            Policy {
                max_partial_bytes: MAX_LITERAL_BYTES + 1,
                ..p
            },
            Policy {
                max_window_bytes: 0,
                ..p
            },
            Policy {
                max_window_bytes: MAX_WINDOW_BYTES + 1,
                ..p
            },
            Policy {
                window_seconds: 0,
                ..p
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..p
            },
        ] {
            assert!(matches!(
                Guard::new(1, 2, policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn scope_and_rights_are_rechecked_even_for_no_matches() {
        let mut g = guard(Policy::default());
        let empty = Request {
            sections: &[Section {
                lengths: &[],
                ..PEEK
            }],
            matched_messages: 0,
            ..REQUEST
        };
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let snapshot = Snapshot {
            folder: FOLDER,
            rights: &rights,
            mode: Mode::ReadOnly,
        };
        let mut other = FOLDER;
        other.key.tag_id = 5;
        assert_eq!(g.admit(other, snapshot, empty, 0), Err(Error::InvalidScope));
        let mut foreign_user = FOLDER;
        foreign_user.key.user_id = 7;
        let mut invalid_tag = FOLDER;
        invalid_tag.key.tag_id = 0;
        for folder in [
            foreign_user,
            invalid_tag,
            Folder {
                tenant_id: 8,
                ..FOLDER
            },
        ] {
            let foreign = Snapshot { folder, ..snapshot };
            assert_eq!(g.admit(folder, foreign, empty, 0), Err(Error::InvalidScope));
        }
        for removal in ["-l", "-r", "-lr"] {
            let rights = evaluate(DelegateRole::Reviewer.grant(), removal);
            let denied = Snapshot {
                rights: &rights,
                ..snapshot
            };
            assert_eq!(g.admit(FOLDER, denied, empty, 0), Err(Error::AccessDenied));
        }
        let accepted = g.admit(FOLDER, snapshot, empty, 0).unwrap();
        assert_eq!(accepted.window_bytes, empty.other_response_bytes);
        assert!(!accepted.set_seen);
    }

    #[test]
    fn any_implicit_seen_requires_writable_selection_and_set_seen_right() {
        let mut g = guard(Policy::default());
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let reader = evaluate(DelegateRole::Editor.grant(), "-s");
        for (mode, rights) in [
            (Mode::ReadOnly, &owner),
            (Mode::SharedPeek, &owner),
            (Mode::ReadWrite, &reader),
        ] {
            let snapshot = Snapshot {
                folder: FOLDER,
                rights,
                mode,
            };
            for item in ["body[]", "BODY[HEADER]<99.1>", "RFC822", "rfc822.text"] {
                let request = Request {
                    sections: &[PEEK, Section { item, ..PEEK }],
                    ..REQUEST
                };
                assert_eq!(
                    g.admit(FOLDER, snapshot, request, 0),
                    Err(Error::SeenDenied)
                );
                assert!(admit(&mut g, request, 0).unwrap().set_seen);
            }
            let request = Request {
                sections: &[
                    PEEK,
                    Section {
                        item: "RFC822.HEADER",
                        ..PEEK
                    },
                ],
                ..REQUEST
            };
            assert!(!g.admit(FOLDER, snapshot, request, 0).unwrap().set_seen);
        }
    }

    #[test]
    fn depth_counts_only_nonzero_numeric_parts() {
        let mut g = guard(Policy {
            max_mime_depth: 2,
            ..Policy::default()
        });
        for item in [
            "BODY.PEEK[]",
            "BODY.PEEK[TEXT]",
            "BODY.PEEK[HEADER]",
            "body.peek[1]",
            "BODY.PEEK[1.2]",
            "BODY.PEEK[1.2.mime]",
            "BODY.PEEK[1.2.HEADER]",
            "BODY.PEEK[HEADER.FIELDS (From \"X-Test\")]",
            "BODY.PEEK[1.2.header.fields.not (X.A To)]",
        ] {
            assert!(!fetch(&mut g, item).unwrap().set_seen);
        }
        assert_eq!(fetch(&mut g, "BODY[1.2.3.TEXT]"), Err(Error::DepthLimit));
        for section in [
            "0",
            "01",
            ".1",
            "1.",
            "1..2",
            "1.0",
            "+1",
            "4294967296",
            "MIME",
            "1.BAD",
            "HEADER.FIELDS ()",
            "HEADER.FIELDS (From:)",
            "HEADER.FIELDS (X\tY)",
            "HEADER.FIELDS (X\r\nTo)",
            "HEADER.FIELDS (A\u{202e}B)",
            "1\u{2028}",
            "2\u{2029}",
            "HEADER.FIELDS (\"incomplete)",
            "HEADER.FIELDS (X)(Y)",
        ] {
            let item = format!("BODY.PEEK[{section}]");
            assert_eq!(fetch(&mut g, &item), Err(Error::InvalidSection), "{item:?}");
        }
        for item in [
            "",
            "BODY",
            "BODY.PEEK[",
            "BODY.PEEKX[]",
            "RFC822.SIZE",
            "BODY[] BODY[]",
        ] {
            assert!(fetch(&mut g, item).is_err());
        }
        assert_eq!(
            fetch(&mut g, &"x".repeat(MAX_LINE + 1)),
            Err(Error::SectionLimit)
        );
    }

    #[test]
    fn partial_syntax_and_limits_are_checked_before_clipping() {
        let mut g = guard(Policy {
            max_partial_bytes: 4,
            ..Policy::default()
        });
        assert!(fetch(&mut g, "BODY.PEEK[]<0.4>").is_ok());
        assert!(fetch(&mut g, "BODY.PEEK[]<4294967294.1>").is_ok());
        assert_eq!(fetch(&mut g, "BODY[]<99.5>"), Err(Error::PartialLimit));
        assert_eq!(fetch(&mut g, "BODY[]<4294967295.1>"), Err(Error::Overflow));
        for suffix in [
            "<0.0>",
            "<0.01>",
            "<-1.1>",
            "<1.+1>",
            "<.2>",
            "<1.>",
            "<1>",
            "<1.1.1>",
            "<1.1",
            "<1.1> ",
            "<1.1><2.2>",
            "<4294967296.1>",
            "<1.18446744073709551616>",
            "<1.1>\n",
        ] {
            assert_eq!(
                fetch(&mut g, &format!("BODY[]{suffix}")),
                Err(Error::InvalidPartial)
            );
        }
    }

    #[test]
    fn duplicate_partials_charge_each_literal_including_eof_and_framing() {
        let mut g = guard(Policy {
            max_sections: 6,
            ..Policy::default()
        });
        let section = Section {
            item: "body.peek[1.2]<10.12>",
            lengths: &[9, 13, 99],
        };
        let request = Request {
            sections: &[section; 2],
            matched_messages: 3,
            ..REQUEST
        };
        let result = admit(&mut g, request, 0).unwrap();
        let replies = [
            "BODY[1.2]<10> {0}\r\n",
            "BODY[1.2]<10> {3}\r\nabc",
            "BODY[1.2]<10> {12}\r\nabcdefghijkl",
        ];
        let bytes = replies.concat().len() as u64;
        assert_eq!(result.response_bytes, 40 + 2 * bytes);
        assert_eq!(result.window_bytes, result.response_bytes);
        assert!(!result.set_seen);
        for invalid in [
            Request {
                sections: &[],
                ..request
            },
            Request {
                sections: &[section; 7],
                matched_messages: 0,
                ..request
            },
            Request {
                sections: &[section; 3],
                ..request
            },
        ] {
            assert_eq!(admit(&mut g, invalid, 0), Err(Error::SectionLimit));
        }
        let overflow = Request {
            matched_messages: usize::MAX,
            ..request
        };
        assert_eq!(admit(&mut g, overflow, 0), Err(Error::Overflow));
    }

    #[test]
    fn partial_charges_match_rendered_bytes_at_decimal_and_eof_boundaries() {
        let mut g = guard(Policy::default());
        let body = "\u{e9}\r\n\t".repeat(21);
        for offset in [0, 1, 9, 10, 99, 100, 104, 105, 106] {
            for count in [1, 9, 10, 99, 100, 200] {
                let item = format!("BODY.PEEK[TEXT]<{offset}.{count}>");
                let section = Section {
                    item: &item,
                    lengths: &[body.len() as u64],
                };
                let request = Request {
                    sections: &[section],
                    ..REQUEST
                };
                let data: Vec<_> = body.bytes().skip(offset).take(count).collect();
                let mut reply = format!("BODY[TEXT]<{offset}> {{{}}}\r\n", data.len()).into_bytes();
                reply.extend(data);
                let accepted = admit(&mut g, request, 0).unwrap();
                assert_eq!(
                    accepted.response_bytes,
                    request.other_response_bytes + reply.len() as u64,
                    "{item}"
                );
            }
        }
    }

    #[test]
    fn rolling_window_combines_same_second_and_expires_only_old_charges() {
        // Each request reserves 40 framing bytes, 12 item header bytes and 8 literal bytes.
        let policy = Policy {
            window_seconds: 10,
            max_window_bytes: 180,
            ..Policy::default()
        };
        let mut g = guard(policy);
        assert_eq!(admit(&mut g, REQUEST, 4).unwrap().window_bytes, 60);
        assert_eq!(admit(&mut g, REQUEST, 4).unwrap().window_bytes, 120);
        assert_eq!(admit(&mut g, REQUEST, 9).unwrap().window_bytes, 180);
        assert_eq!(admit(&mut g, REQUEST, 13), Err(Error::WindowLimit));
        assert_eq!(admit(&mut g, REQUEST, 14).unwrap().window_bytes, 120);
        let mut folder = FOLDER;
        folder.key.mailbox_id = 5;
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let snapshot = Snapshot {
            folder,
            rights: &rights,
            mode: Mode::SharedPeek,
        };
        assert_eq!(
            g.admit(folder, snapshot, REQUEST, 18).unwrap().window_bytes,
            180
        );
        assert_eq!(admit(&mut g, REQUEST, 18), Err(Error::WindowLimit));
        assert_eq!(admit(&mut g, REQUEST, 19).unwrap().window_bytes, 180);
        assert_eq!(admit(&mut g, REQUEST, 100).unwrap().window_bytes, 60);
        assert_eq!(
            admit(&mut guard(policy), REQUEST, 18).unwrap().window_bytes,
            60
        );
    }

    #[test]
    fn errors_cannot_sweep_or_partially_charge_the_session() {
        let mut g = guard(Policy {
            max_window_bytes: 120,
            ..Policy::default()
        });
        admit(&mut g, REQUEST, 7).unwrap();
        assert_eq!(admit(&mut g, REQUEST, -1), Err(Error::InvalidTime));
        assert_eq!(admit(&mut g, REQUEST, 6), Err(Error::ClockRegressed));
        assert_eq!(admit(&mut g, REQUEST, i64::MAX), Err(Error::Overflow));
        let missing = Section {
            lengths: &[],
            ..PEEK
        };
        let huge = Section {
            lengths: &[u64::MAX],
            ..PEEK
        };
        let malformed = Section {
            item: "BODY[0]",
            ..PEEK
        };
        for (request, error) in [
            (
                Request {
                    sections: &[PEEK, missing],
                    ..REQUEST
                },
                Error::InvalidSnapshot,
            ),
            (
                Request {
                    sections: &[PEEK, malformed],
                    ..REQUEST
                },
                Error::InvalidSection,
            ),
            (
                Request {
                    sections: &[PEEK, huge],
                    ..REQUEST
                },
                Error::Overflow,
            ),
            (
                Request {
                    other_response_bytes: 0,
                    ..REQUEST
                },
                Error::InvalidSnapshot,
            ),
            (
                Request {
                    other_response_bytes: u64::MAX,
                    ..REQUEST
                },
                Error::Overflow,
            ),
            (
                Request {
                    other_response_bytes: 101,
                    ..REQUEST
                },
                Error::WindowLimit,
            ),
        ] {
            assert_eq!(admit(&mut g, request, 100), Err(error));
        }
        assert_eq!(admit(&mut g, REQUEST, 7).unwrap().window_bytes, 120);
        assert_eq!(admit(&mut g, REQUEST, 7), Err(Error::WindowLimit));
    }
}
