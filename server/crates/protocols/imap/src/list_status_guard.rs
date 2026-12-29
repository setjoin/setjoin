//! RFC 5819 LIST-STATUS for one authenticated mailbox snapshot. Supply decoded,
//! reference-resolved patterns and one current effective grant per exact key.
//! The host owns subscription filtering, CONDSTORE negotiation and tagged replies.
//! Fold the complete inventory through [Guard::consider] before calling [Guard::finish].
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::idle_notify::FolderKey;
use crate::shared_namespace::Permission;
use crate::special_use_mapper::{NameEncoding, MAX_NAME_BYTES};

pub const MAX_PATTERNS: usize = 8;
/// Aggregate limits across the entire pattern list.
pub const MAX_PATTERN_BYTES: usize = 1024;
pub const MAX_WILDCARDS: usize = 16;
/// Includes the first component, even when a single star spans the path.
pub const MAX_DEPTH: usize = 32;
pub const MAX_VISIBLE_FOLDERS: usize = 4096;
pub const MAX_RETURNED_FOLDERS: usize = 256;
pub const MAX_RESPONSE_BYTES: usize = 65_536;
const MAX_MATCH_STEPS: usize = 16 * 1024 * 1024;

pub struct Request<'a> {
    pub delimiter: char,
    pub encoding: NameEncoding,
    pub patterns: &'a [&'a str],
    /// Already tokenized STATUS atoms in request order.
    pub items: &'a [&'a str],
}

pub struct Folder<'a> {
    pub key: FolderKey,
    pub name: &'a str,
    pub rights: &'a EffectiveRights,
    pub selectable: bool,
}

pub struct Status {
    pub key: FolderKey,
    pub messages: u32,
    pub unseen: u32,
    pub uid_next: u32,
    pub uid_validity: u32,
    pub highest_modseq: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidDelimiter,
    InvalidPattern,
    InvalidItems,
    InvalidSnapshot,
    DepthLimit,
    WorkLimit,
    FolderLimit,
    ResponseLimit,
}

const ITEMS: [&str; 5] = [
    "MESSAGES",
    "UNSEEN",
    "UIDNEXT",
    "UIDVALIDITY",
    "HIGHESTMODSEQ",
];
pub const MAX_STATUS_ITEMS: usize = ITEMS.len();

pub(crate) fn canonical_status_item(item: &str) -> Option<&'static str> {
    ITEMS
        .into_iter()
        .find(|atom| atom.eq_ignore_ascii_case(item))
}

fn status_items(items: &[&str]) -> Result<Vec<&'static str>, Error> {
    if !(1..=MAX_STATUS_ITEMS).contains(&items.len()) {
        return Err(Error::InvalidItems);
    }
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        let canonical = canonical_status_item(item).ok_or(Error::InvalidItems)?;
        if result.contains(&canonical) {
            return Err(Error::InvalidItems);
        }
        result.push(canonical);
    }
    Ok(result)
}

fn check_depth(path: &str, delimiter: char) -> Result<(), Error> {
    if path.split(delimiter).count() > MAX_DEPTH {
        return Err(Error::DepthLimit);
    }
    Ok(())
}

fn validate_patterns(patterns: &[&str], delimiter: char) -> Result<(), Error> {
    if !(1..=MAX_PATTERNS).contains(&patterns.len()) {
        return Err(Error::InvalidPattern);
    }
    let mut bytes = MAX_PATTERN_BYTES;
    let mut wildcards = MAX_WILDCARDS;
    for pattern in patterns {
        bytes = bytes
            .checked_sub(pattern.len())
            .ok_or(Error::InvalidPattern)?;
        check_depth(pattern, delimiter)?;
        wildcards = wildcards
            .checked_sub(pattern.matches(['*', '%']).count())
            .ok_or(Error::InvalidPattern)?;
        // Apply the same control, bidi and empty-name checks as concrete paths.
        NameEncoding::Utf8
            .encode(&pattern.replace(['*', '%'], "x"))
            .map_err(|_| Error::InvalidPattern)?;
    }
    Ok(())
}

/// One dynamic-programming row, without recursion or wildcard backtracking.
/// Each cell records a match through that byte of the name. UTF-8 literals
/// cannot start in a continuation byte and the delimiter is ASCII.
fn matches(pattern: &str, name: &str, delimiter: char, work: &mut usize) -> Result<bool, Error> {
    *work = pattern
        .len()
        .checked_mul(name.len())
        .and_then(|steps| work.checked_sub(steps))
        .ok_or(Error::WorkLimit)?;
    let inbox = name.eq_ignore_ascii_case("INBOX");
    let mut row = vec![false; name.len()];
    let mut empty = true;
    for token in pattern.bytes() {
        let mut diagonal = empty;
        empty &= matches!(token, b'*' | b'%');
        let mut left = empty;
        for (cell, byte) in row.iter_mut().zip(name.bytes()) {
            let previous = *cell;
            *cell = match token {
                b'*' => previous || left,
                b'%' => previous || (left && char::from(byte) != delimiter),
                _ => diagonal && (token == byte || (inbox && token.eq_ignore_ascii_case(&byte))),
            };
            diagonal = previous;
            left = *cell;
        }
    }
    Ok(row.last().copied().unwrap_or(empty))
}

struct Selected {
    key: FolderKey,
    quoted: String,
    selectable: bool,
    readable: bool,
}

pub struct Guard<'a> {
    user_id: i64,
    mailbox_id: i64,
    delimiter: char,
    encoding: NameEncoding,
    patterns: &'a [&'a str],
    items: Vec<&'static str>,
    remaining_visible: usize,
    remaining_name_bytes: usize,
    work: usize,
    selected: Vec<Selected>,
}

impl<'a> Guard<'a> {
    pub fn new(user_id: i64, mailbox_id: i64, request: Request<'a>) -> Result<Self, Error> {
        if user_id <= 0 || mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        let Request {
            delimiter,
            encoding,
            patterns,
            items,
        } = request;
        if !delimiter.is_ascii_graphic() || matches!(delimiter, '*' | '%') {
            return Err(Error::InvalidDelimiter);
        }
        validate_patterns(patterns, delimiter)?;
        Ok(Self {
            user_id,
            mailbox_id,
            delimiter,
            encoding,
            patterns,
            items: status_items(items)?,
            remaining_visible: MAX_VISIBLE_FOLDERS,
            remaining_name_bytes: MAX_RESPONSE_BYTES,
            work: MAX_MATCH_STEPS,
            selected: Vec::new(),
        })
    }

    /// Consume the guard so an error cannot leave a prefix available to finish.
    /// Foreign or unlistable rows cost no name checks, work or output slots.
    pub fn consider(mut self, folder: Folder<'_>) -> Result<Self, Error> {
        let Folder {
            key,
            name,
            rights,
            selectable,
        } = folder;
        if key.user_id != self.user_id
            || key.mailbox_id != self.mailbox_id
            || key.tag_id <= 0
            || !rights.allows(Permission::Lookup)
        {
            return Ok(self);
        }
        self.remaining_visible = self
            .remaining_visible
            .checked_sub(1)
            .ok_or(Error::WorkLimit)?;
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            return Err(Error::InvalidSnapshot);
        }
        for pattern in self.patterns {
            if !matches(pattern, name, self.delimiter, &mut self.work)? {
                continue;
            }
            check_depth(name, self.delimiter)?;
            if self.selected.len() >= MAX_RETURNED_FOLDERS {
                return Err(Error::FolderLimit);
            }
            let encoded = self
                .encoding
                .encode(name)
                .map_err(|_| Error::InvalidSnapshot)?;
            let quoted = quote(&encoded);
            // Every retained name must appear at least once. Bound the queue
            // before reading STATUS, then charge exact wire bytes in finish.
            self.remaining_name_bytes = self
                .remaining_name_bytes
                .checked_sub(quoted.len())
                .ok_or(Error::ResponseLimit)?;
            let inbox = name.eq_ignore_ascii_case("INBOX");
            if self.selected.iter().any(|row| {
                row.key == key
                    || row.quoted == quoted
                    || (inbox && row.quoted.eq_ignore_ascii_case(&quoted))
            }) {
                return Err(Error::InvalidSnapshot);
            }
            self.selected.push(Selected {
                key,
                quoted,
                selectable,
                readable: rights.allows(Permission::Read),
            });
            break;
        }
        Ok(self)
    }

    /// Return complete untagged lines or no output on error. A missing STATUS
    /// snapshot leaves the LIST line alone. Never probe lookup-only folders.
    pub fn finish(
        self,
        mut status_for: impl FnMut(FolderKey) -> Option<Status>,
    ) -> Result<String, Error> {
        let delimiter = quote(&self.delimiter.to_string());
        let mut response = String::new();
        for row in self.selected {
            let name = row.quoted;
            let flags = if row.selectable { "" } else { "\\Noselect" };
            append(
                &mut response,
                &format!("* LIST ({flags}) {delimiter} {name}\r\n"),
            )?;
            if !row.selectable || !row.readable {
                continue;
            }
            if let Some(status) = status_for(row.key) {
                if status.key != row.key
                    || status.unseen > status.messages
                    || status.uid_next <= status.messages
                    || status.uid_validity == 0
                    || status.highest_modseq == 0
                {
                    return Err(Error::InvalidSnapshot);
                }
                let mut fields = Vec::with_capacity(self.items.len());
                for &item in &self.items {
                    let value = match item {
                        "MESSAGES" => u64::from(status.messages),
                        "UNSEEN" => u64::from(status.unseen),
                        "UIDNEXT" => u64::from(status.uid_next),
                        "UIDVALIDITY" => u64::from(status.uid_validity),
                        "HIGHESTMODSEQ" => status.highest_modseq,
                        _ => return Err(Error::InvalidItems),
                    };
                    fields.push(format!("{item} {value}"));
                }
                append(
                    &mut response,
                    &format!("* STATUS {name} ({})\r\n", fields.join(" ")),
                )?;
            }
        }
        Ok(response)
    }
}

fn quote(text: &str) -> String {
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn append(response: &mut String, line: &str) -> Result<(), Error> {
    response
        .len()
        .checked_add(line.len())
        .filter(|&len| len <= MAX_RESPONSE_BYTES)
        .ok_or(Error::ResponseLimit)?;
    response.push_str(line);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::shared_namespace::Grant;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const KEY: FolderKey = FolderKey {
        user_id: 7,
        mailbox_id: 11,
        tag_id: 1,
    };

    fn request<'a>(patterns: &'a [&'a str]) -> Request<'a> {
        Request {
            delimiter: '/',
            encoding: NameEncoding::Utf8,
            patterns,
            items: &["messages"],
        }
    }

    fn reviewer(removed: &str) -> EffectiveRights {
        evaluate(DelegateRole::Reviewer.grant(), removed)
    }

    fn folder<'a>(tag_id: i64, name: &'a str, rights: &'a EffectiveRights) -> Folder<'a> {
        Folder {
            key: FolderKey { tag_id, ..KEY },
            name,
            rights,
            selectable: true,
        }
    }

    fn status(key: FolderKey) -> Status {
        Status {
            key,
            messages: 9,
            unseen: 3,
            uid_next: 42,
            uid_validity: 7,
            highest_modseq: 5_000_000_000,
        }
    }

    #[test]
    fn only_readable_selectable_matches_reach_status() -> Result<(), Error> {
        let read = reviewer("");
        let guard = Guard::new(7, 11, request(&["Team/%", "Team/A", "Team/A*"]))?
            .consider(folder(1, "Team/A", &read))?
            .consider(folder(2, "Team/A/child", &reviewer("-r")))?
            .consider(folder(3, "Team/B/child", &read))?
            .consider(Folder {
                selectable: false,
                ..folder(4, "Team/C", &read)
            })?
            .consider(folder(5, "Team/D", &read))?;
        let mut calls = Vec::new();
        let response = guard.finish(|key| {
            calls.push(key.tag_id);
            (key == KEY).then(|| status(key))
        })?;
        assert_eq!(calls, [1, 5]);
        assert_eq!(
            response,
            concat!(
                "* LIST () \"/\" \"Team/A\"\r\n",
                "* STATUS \"Team/A\" (MESSAGES 9)\r\n",
                "* LIST () \"/\" \"Team/A/child\"\r\n",
                "* LIST (\\Noselect) \"/\" \"Team/C\"\r\n",
                "* LIST () \"/\" \"Team/D\"\r\n",
            )
        );
        Ok(())
    }

    #[test]
    fn denied_and_foreign_rows_are_indistinguishable_from_absence() -> Result<(), Error> {
        let read = reviewer("");
        let mut guard = Guard::new(7, 11, request(&["*"]))?;
        for rights in [
            EffectiveRights::default(),
            evaluate(Grant::Revoked, ""),
            reviewer("-l"),
            reviewer("-?"),
            evaluate(DelegateRole::Owner.grant(), "-l"),
        ] {
            for name in ["Private", "bad\r\n", &"x".repeat(MAX_NAME_BYTES + 1)] {
                guard = guard.consider(folder(1, name, &rights))?;
            }
        }
        for key in [
            FolderKey { user_id: 8, ..KEY },
            FolderKey {
                mailbox_id: 12,
                ..KEY
            },
            FolderKey { tag_id: 0, ..KEY },
        ] {
            guard = guard.consider(Folder {
                key,
                ..folder(1, "\0", &read)
            })?;
        }
        assert_eq!(guard.finish(|_| unreachable!())?, "");
        Ok(())
    }

    #[test]
    fn encoded_name_and_item_order_are_identical_on_the_wire() -> Result<(), Error> {
        let mut req = request(&["Team.%"]);
        req.delimiter = '.';
        req.encoding = NameEncoding::ModifiedUtf7;
        req.items = &[
            "unSeen",
            "UIDNext",
            "highestmodseq",
            "messages",
            "UidValidity",
        ];
        let response = Guard::new(7, 11, req)?
            .consider(folder(1, "Team.\"A\"\\&已发送", &reviewer("")))?
            .finish(|key| Some(status(key)))?;
        let name = "\"Team.\\\"A\\\"\\\\&-&XfJT0ZAB-\"";
        assert_eq!(response, format!(
            "* LIST () \".\" {name}\r\n* STATUS {name} (UNSEEN 3 UIDNEXT 42 HIGHESTMODSEQ 5000000000 MESSAGES 9 UIDVALIDITY 7)\r\n"
        ));
        Ok(())
    }

    #[test]
    fn reject_invalid_scope_delimiters_patterns_and_items_up_front() {
        for (user, mailbox) in [(0, 1), (1, -1)] {
            assert_eq!(
                Guard::new(user, mailbox, request(&["*"])).err(),
                Some(Error::InvalidScope)
            );
        }
        for delimiter in ['*', '%', '\n', ' ', '中'] {
            let req = Request {
                delimiter,
                ..request(&["*"])
            };
            assert_eq!(Guard::new(7, 11, req).err(), Some(Error::InvalidDelimiter));
        }
        let maximum = "é".repeat(MAX_PATTERN_BYTES / 2);
        let stars = "*".repeat(MAX_WILDCARDS);
        assert!(Guard::new(7, 11, request(&[&maximum])).is_ok());
        assert!(Guard::new(7, 11, request(&[&stars])).is_ok());
        for patterns in [
            &[][..],
            &[""],
            &["*\r\n"],
            &["\0"],
            &["%\u{202e}"],
            &["a"; MAX_PATTERNS + 1],
            &[&maximum, "a"],
            &[&stars, "%"],
        ] {
            assert_eq!(
                Guard::new(7, 11, request(patterns)).err(),
                Some(Error::InvalidPattern)
            );
        }
        for items in [
            &[][..],
            &[""],
            &["UNSEEN", "unseen"],
            &["MESSAGES", "UNKNOWN"],
            &["MESSAGES\r"],
            &[" UIDNEXT"],
            &["MESSAGES"; MAX_STATUS_ITEMS + 1],
        ] {
            let req = Request {
                items,
                ..request(&["*"])
            };
            assert_eq!(Guard::new(7, 11, req).err(), Some(Error::InvalidItems));
        }
    }

    #[test]
    fn wildcards_match_whole_names_and_respect_hierarchy() {
        for (pattern, name, expected) in [
            ("inBoX", "Inbox", true),
            ("team", "Team", false),
            ("a%b", "ab", true),
            ("a%b", "a.b", false),
            ("a*b", "a.中.b", true),
            ("a.%", "a.中.b", false),
            ("a.%", "a.中", true),
            ("*a%b", "a.a中b", true),
            ("a*ab", "aabab", true),
            ("%.%", "a.b.c", false),
            ("%.%", "a/b.c", true),
            ("中", "a中", false),
        ] {
            let mut work = MAX_MATCH_STEPS;
            assert_eq!(
                matches(pattern, name, '.', &mut work),
                Ok(expected),
                "{pattern} {name}"
            );
        }
    }

    #[test]
    fn one_star_cannot_bypass_depth_or_work_limits() -> Result<(), Error> {
        let path = vec!["x"; MAX_DEPTH].join("/");
        let deep = format!("{path}/x");
        let read = reviewer("");
        assert!(Guard::new(7, 11, request(&[&path])).is_ok());
        assert_eq!(
            Guard::new(7, 11, request(&[&deep])).err(),
            Some(Error::DepthLimit)
        );
        let guard = Guard::new(7, 11, request(&["*"]))?.consider(folder(1, &path, &read))?;
        assert_eq!(
            guard.consider(folder(2, &deep, &read)).err(),
            Some(Error::DepthLimit)
        );
        let mut guard = Guard::new(7, 11, request(&["a*", "b*"]))?;
        guard.work = 4;
        let guard = guard.consider(folder(1, "x", &read))?;
        assert_eq!(
            guard.consider(folder(2, "y", &read)).err(),
            Some(Error::WorkLimit)
        );
        Ok(())
    }

    #[test]
    fn visible_nonmatches_are_still_bounded() -> Result<(), Error> {
        let read = reviewer("");
        let mut guard = Guard::new(7, 11, request(&["Z*"]))?;
        for id in 1..=MAX_VISIBLE_FOLDERS {
            guard = guard.consider(folder(i64::try_from(id).unwrap(), &format!("A{id}"), &read))?;
        }
        assert_eq!(
            guard.consider(folder(5000, "Other", &read)).err(),
            Some(Error::WorkLimit)
        );
        Ok(())
    }

    #[test]
    fn only_visible_matches_consume_return_slots() -> Result<(), Error> {
        let read = reviewer("");
        let denied = reviewer("-l");
        let mut guard = Guard::new(7, 11, request(&["A*"]))?;
        for _ in 0..=MAX_VISIBLE_FOLDERS {
            guard = guard.consider(folder(1, "Absent", &denied))?;
        }
        for id in 1..=MAX_RETURNED_FOLDERS {
            guard = guard.consider(folder(i64::try_from(id).unwrap(), &format!("A{id}"), &read))?;
        }
        let guard = guard.consider(folder(999, "Other", &read))?;
        assert_eq!(
            guard.consider(folder(1000, "Another", &read)).err(),
            Some(Error::FolderLimit)
        );
        Ok(())
    }

    #[test]
    fn queued_quoted_names_cannot_exceed_the_wire_budget() -> Result<(), Error> {
        let read = reviewer("");
        let mut guard = Guard::new(7, 11, request(&["*"]))?;
        // One digit, escaped quotes and a trailing letter plus enclosing quotes.
        let suffix = "\"".repeat(MAX_NAME_BYTES - 2);
        for id in 1..=8 {
            let name = format!("{id}{suffix}x");
            guard = guard.consider(folder(id, &name, &read))?;
        }
        assert_eq!(
            guard.consider(folder(9, "more", &read)).err(),
            Some(Error::ResponseLimit)
        );
        Ok(())
    }

    #[test]
    fn byte_limit_includes_escaping_crlf_and_status() -> Result<(), Error> {
        let read = reviewer("");
        // Eight equal-length LIST/STATUS pairs. Each quote doubles on the wire.
        let overhead = "* LIST () \"/\" \"\"\r\n* STATUS \"\" (MESSAGES 9)\r\n".len();
        let name_bytes = (MAX_RESPONSE_BYTES / 8 - overhead) / 2;
        let render = |last_count| {
            let mut guard = Guard::new(7, 11, request(&["*"]))?;
            for id in 1..=8 {
                let name = format!("{id}\"{}", "x".repeat(name_bytes - 3));
                guard = guard.consider(folder(id, &name, &read))?;
            }
            guard.finish(|key| {
                let mut row = status(key);
                if key.tag_id == 8 {
                    row.messages = last_count;
                }
                Some(row)
            })
        };
        assert_eq!(render(9)?.len(), MAX_RESPONSE_BYTES);
        assert_eq!(render(10), Err(Error::ResponseLimit));
        Ok(())
    }

    #[test]
    fn uid_next_must_exceed_message_count_even_when_unrequested() -> Result<(), Error> {
        let read = reviewer("");
        for (messages, uid_next, expected) in [
            (0, 1, Ok(())),
            (9, 8, Err(Error::InvalidSnapshot)),
            (9, 9, Err(Error::InvalidSnapshot)),
            (9, 10, Ok(())),
            (u32::MAX, u32::MAX, Err(Error::InvalidSnapshot)),
        ] {
            let guard = Guard::new(7, 11, request(&["*"]))?.consider(folder(1, "Inbox", &read))?;
            let result = guard.finish(|key| {
                Some(Status {
                    messages,
                    unseen: 0,
                    uid_next,
                    ..status(key)
                })
            });
            assert_eq!(result.map(|_| ()), expected);
        }
        Ok(())
    }

    #[test]
    fn ambiguous_folders_and_corrupt_status_fail_the_whole_batch() -> Result<(), Error> {
        let read = reviewer("");
        for (id, name) in [
            (1, "Other"),
            (2, "Inbox"),
            (2, "INBOX"),
            (2, "bad\n"),
            (2, "bad%"),
        ] {
            let guard = Guard::new(7, 11, request(&["*"]))?.consider(folder(1, "Inbox", &read))?;
            assert_eq!(
                guard.consider(folder(id, name, &read)).err(),
                Some(Error::InvalidSnapshot)
            );
        }
        for invalid in [
            Status {
                key: FolderKey {
                    mailbox_id: 12,
                    ..KEY
                },
                ..status(KEY)
            },
            Status {
                unseen: 10,
                ..status(KEY)
            },
            Status {
                uid_next: 0,
                ..status(KEY)
            },
            Status {
                uid_validity: 0,
                ..status(KEY)
            },
            Status {
                highest_modseq: 0,
                ..status(KEY)
            },
        ] {
            let guard = Guard::new(7, 11, request(&["*"]))?
                .consider(folder(2, "Valid", &read))?
                .consider(folder(1, "Other", &read))?;
            let mut bad = Some(invalid);
            assert_eq!(
                guard.finish(|key| if key == KEY {
                    bad.take()
                } else {
                    Some(status(key))
                }),
                Err(Error::InvalidSnapshot)
            );
        }
        Ok(())
    }

    // Independent exhaustive interpretation for short generated inputs only.
    fn reference(pattern: &[u8], name: &[u8]) -> bool {
        let Some((&token, tail)) = pattern.split_first() else {
            return name.is_empty();
        };
        let wildcard = matches!(token, b'*' | b'%');
        if wildcard && reference(tail, name) {
            return true;
        }
        let Some((&byte, rest)) = name.split_first() else {
            return false;
        };
        if wildcard {
            (token == b'*' || byte != b'/') && reference(pattern, rest)
        } else {
            token == byte && reference(tail, rest)
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5819_4314),
            ..ProptestConfig::default()
        })]
        #[test]
        fn matcher_agrees_with_short_exhaustive_search(
            pattern in "[ab/*%]{1,8}", name in "[ab/]{1,8}"
        ) {
            let mut work = MAX_MATCH_STEPS;
            prop_assert_eq!(matches(&pattern, &name, '/', &mut work),
                Ok(reference(pattern.as_bytes(), name.as_bytes())));
        }
    }
}
