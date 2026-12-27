//! RFC 9208 quota data and RFC 6851 MOVE planning for a single mailbox snapshot.
//! Names are decoded strings. Encoders return untagged CRLF-terminated responses.
//! The caller owns authorization, atomic commit and the final tagged reply.

#![forbid(unsafe_code)]

use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidName,
    UnknownResource,
    DuplicateResource,
    InvalidQuota,
    InvalidSequenceSet,
    InvalidSource,
    InvalidDestination,
    Overflow,
    OverQuota(QuotaResource),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaResource {
    Storage,
    Message,
    Mailbox,
    AnnotationStorage,
}

impl QuotaResource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Storage => "STORAGE",
            Self::Message => "MESSAGE",
            Self::Mailbox => "MAILBOX",
            Self::AnnotationStorage => "ANNOTATION-STORAGE",
        }
    }
}

impl FromStr for QuotaResource {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        [
            Self::Storage,
            Self::Message,
            Self::Mailbox,
            Self::AnnotationStorage,
        ]
        .into_iter()
        .find(|resource| name.eq_ignore_ascii_case(resource.as_str()))
        .ok_or(Error::UnknownResource)
    }
}

/// Usage may already exceed the limit. Report it faithfully in QUOTA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    pub resource: QuotaResource,
    pub usage: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaRoot<'a> {
    pub name: &'a str,
    pub resources: &'a [Quota],
}

impl QuotaRoot<'_> {
    fn validate(self) -> Result<(), Error> {
        validate_name(self.name, true)?;
        let mut remaining = self.resources;
        while let Some((quota, rest)) = remaining.split_first() {
            check_unique(rest, quota.resource)?;
            remaining = rest;
        }
        Ok(())
    }
}

fn quota_number(field: Option<&str>) -> Result<u64, Error> {
    let digits = field.ok_or(Error::InvalidQuota)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidQuota);
    }
    digits.parse().map_err(|_| Error::Overflow)
}

fn check_unique(others: &[Quota], resource: QuotaResource) -> Result<(), Error> {
    if others.iter().any(|q| q.resource == resource) {
        return Err(Error::DuplicateResource);
    }
    Ok(())
}

/// Parse the parenthesized resource/usage/limit triples of a QUOTA response.
pub fn parse_quota_resources(list: &str) -> Result<Vec<Quota>, Error> {
    let body = list
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::InvalidQuota)?;
    let mut quotas = Vec::new();
    if !body.is_empty() {
        let mut fields = body.split(' ');
        while let Some(name) = fields.next() {
            let resource = name.parse()?;
            check_unique(&quotas, resource)?;
            quotas.push(Quota {
                resource,
                usage: quota_number(fields.next())?,
                limit: quota_number(fields.next())?,
            });
        }
    }
    Ok(quotas)
}

fn validate_name(name: &str, allow_empty: bool) -> Result<(), Error> {
    if (!allow_empty && name.is_empty()) || name.chars().any(char::is_control) {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn quote(name: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in name.chars() {
        if matches!(ch, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    quoted
}

pub fn encode_quota(root: QuotaRoot<'_>) -> Result<String, Error> {
    root.validate()?;
    let mut out = String::new();
    append_quota(&mut out, &quote(root.name), root.resources);
    Ok(out)
}

fn append_quota(out: &mut String, quoted_name: &str, resources: &[Quota]) {
    out.push_str("* QUOTA ");
    out.push_str(quoted_name);
    out.push_str(" (");
    for (index, quota) in resources.iter().enumerate() {
        if index != 0 {
            out.push(' ');
        }
        out.push_str(&format!(
            "{} {} {}",
            quota.resource.as_str(),
            quota.usage,
            quota.limit
        ));
    }
    out.push_str(")\r\n");
}

/// GETQUOTAROOT returns one QUOTAROOT followed by QUOTA for each listed root.
/// An empty root name and a mailbox with no roots have distinct encodings.
pub fn encode_getquotaroot(mailbox: &str, roots: &[QuotaRoot<'_>]) -> Result<String, Error> {
    validate_name(mailbox, false)?;
    let mut out = format!("* QUOTAROOT {}", quote(mailbox));
    let mut quotas = String::new();
    for root in roots {
        root.validate()?;
        let name = quote(root.name);
        out.push(' ');
        out.push_str(&name);
        append_quota(&mut quotas, &name, root.resources);
    }
    out.push_str("\r\n");
    out.push_str(&quotas);
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveKind {
    Move,
    UidMove,
}

/// One unexpunged message, in sequence order. Charges use the same units as
/// the corresponding quota counters (in particular, STORAGE uses 1024 octets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceMessage {
    pub uid: u32,
    pub deleted: bool,
    pub storage: u64,
    pub annotation_storage: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationUids<'a> {
    /// Reserve consecutive UIDs starting at this UIDNEXT.
    Consecutive(u32),
    /// Actual allocations in copy order, one per selected message.
    Assigned(&'a [u32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination<'a> {
    pub mailbox: &'a str,
    pub uid_validity: u32,
    pub uids: DestinationUids<'a>,
    /// All roots newly charged by this transfer. Shared roots with zero net
    /// change are excluded. An empty slice explicitly means no new limits.
    pub quota_roots: &'a [QuotaRoot<'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveEntry {
    pub source_seq: u32,
    pub source_uid: u32,
    pub destination_uid: u32,
    /// Sequence number after all preceding removals in this plan.
    pub expunge_seq: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovePlan {
    mailbox: String,
    uid_validity: u32,
    entries: Vec<MoveEntry>,
}

fn endpoint(token: &str, last: u32, kind: MoveKind) -> Result<u32, Error> {
    if token == "*" {
        if kind == MoveKind::Move && last == 0 {
            return Err(Error::InvalidSequenceSet);
        }
        return Ok(last);
    }
    if token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidSequenceSet);
    }
    let n = token
        .parse::<u32>()
        .map_err(|_| Error::InvalidSequenceSet)?;
    if kind == MoveKind::Move && n > last {
        return Err(Error::InvalidSequenceSet);
    }
    Ok(n)
}

/// Sort intervals instead of expanding ranges, even for 1:4294967295.
fn intervals(set: &str, last: u32, kind: MoveKind) -> Result<Vec<(u32, u32)>, Error> {
    let mut ranges = Vec::new();
    for item in set.split(',') {
        let (lo, hi) = item.split_once(':').unwrap_or((item, item));
        let a = endpoint(lo, last, kind)?;
        let b = endpoint(hi, last, kind)?;
        ranges.push((a.min(b), a.max(b)));
    }
    ranges.sort_unstable();
    Ok(ranges)
}

#[derive(Default)]
struct Charge {
    storage: u64,
    messages: u64,
    annotations: u64,
}

impl Charge {
    fn add(&mut self, message: &SourceMessage) -> Result<(), Error> {
        self.storage = self
            .storage
            .checked_add(message.storage)
            .ok_or(Error::Overflow)?;
        self.messages = self.messages.checked_add(1).ok_or(Error::Overflow)?;
        self.annotations = self
            .annotations
            .checked_add(message.annotation_storage)
            .ok_or(Error::Overflow)?;
        Ok(())
    }

    fn check(&self, root: QuotaRoot<'_>) -> Result<(), Error> {
        root.validate()?;
        for quota in root.resources {
            let delta = match quota.resource {
                QuotaResource::Storage => self.storage,
                QuotaResource::Message => self.messages,
                QuotaResource::Mailbox => 0, // MOVE requires an existing destination.
                QuotaResource::AnnotationStorage => self.annotations,
            };
            if self.messages != 0
                && quota.usage.checked_add(delta).ok_or(Error::Overflow)? > quota.limit
            {
                return Err(Error::OverQuota(quota.resource));
            }
        }
        Ok(())
    }
}

/// Resolve MOVE or UID MOVE against a complete, strictly UID-ordered snapshot.
/// Deleted rows retain their positions but aren't transfer targets. Missing
/// UIDs are ignored. No caller state changes on failure or success.
///
/// Commit all entries together against this same snapshot, including the
/// destination UID reservation and quota checks, before sending responses.
pub fn plan_move(
    kind: MoveKind,
    set: &str,
    source: &[SourceMessage],
    destination: Destination<'_>,
) -> Result<MovePlan, Error> {
    validate_name(destination.mailbox, false)?;
    if destination.uid_validity == 0 || destination.uids == DestinationUids::Consecutive(0) {
        return Err(Error::InvalidDestination);
    }
    let last = match kind {
        MoveKind::Move => u32::try_from(source.len()).map_err(|_| Error::Overflow)?,
        MoveKind::UidMove => source.last().map_or(0, |m| m.uid),
    };
    let mut ranges = intervals(set, last, kind)?.into_iter().peekable();
    let mut entries = Vec::new();
    let mut charge = Charge::default();
    let mut previous_uid = 0;
    for (index, message) in source.iter().enumerate() {
        if message.uid <= previous_uid {
            return Err(Error::InvalidSource);
        }
        previous_uid = message.uid;
        let seq = u32::try_from(index)
            .ok()
            .and_then(|i| i.checked_add(1))
            .ok_or(Error::Overflow)?;
        let key = match kind {
            MoveKind::Move => seq,
            MoveKind::UidMove => message.uid,
        };
        // Each source row is visited once, even for overlapping selections.
        while ranges.peek().is_some_and(|&(_, hi)| hi < key) {
            ranges.next();
        }
        if message.deleted || ranges.peek().is_none_or(|&(lo, _)| lo > key) {
            continue;
        }
        charge.add(message)?;
        let prior = u32::try_from(entries.len()).map_err(|_| Error::Overflow)?;
        let destination_uid = match destination.uids {
            DestinationUids::Consecutive(first) => {
                first.checked_add(prior).ok_or(Error::Overflow)?
            }
            DestinationUids::Assigned(uids) => {
                *uids.get(entries.len()).ok_or(Error::InvalidDestination)?
            }
        };
        entries.push(MoveEntry {
            source_seq: seq,
            source_uid: message.uid,
            destination_uid,
            expunge_seq: seq.checked_sub(prior).ok_or(Error::Overflow)?,
        });
    }
    if let DestinationUids::Assigned(uids) = destination.uids {
        if uids.len() != entries.len()
            || uids.first() == Some(&0)
            || !uids.is_sorted_by(|a, b| a < b)
        {
            return Err(Error::InvalidDestination);
        }
    }
    for root in destination.quota_roots {
        charge.check(*root)?;
    }
    Ok(MovePlan {
        mailbox: destination.mailbox.to_owned(),
        uid_validity: destination.uid_validity,
        entries,
    })
}

/// Compact consecutive runs without independently sorting either COPYUID set.
fn uid_set(uids: impl Iterator<Item = u32>) -> String {
    let mut out = String::new();
    let mut uids = uids.peekable();
    while let Some(start) = uids.next() {
        let mut end = start;
        while let Some(uid) = uids.next_if(|&uid| end.checked_add(1) == Some(uid)) {
            end = uid;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&start.to_string());
        if start != end {
            out.push(':');
            out.push_str(&end.to_string());
        }
    }
    out
}

impl MovePlan {
    pub fn mailbox(&self) -> &str {
        &self.mailbox
    }

    /// The exact source expunge set and its one-to-one COPYUID mapping.
    pub fn entries(&self) -> &[MoveEntry] {
        &self.entries
    }

    /// RFC 6851 sends the untagged COPYUID before any sequence numbers change.
    /// A UID MOVE with no matching UIDs has no untagged output.
    pub fn encode_responses(&self) -> String {
        if self.entries.is_empty() {
            return String::new();
        }
        let sources = uid_set(self.entries.iter().map(|m| m.source_uid));
        let destinations = uid_set(self.entries.iter().map(|m| m.destination_uid));
        let mut out = format!(
            "* OK [COPYUID {} {sources} {destinations}] MOVE completed\r\n",
            self.uid_validity
        );
        for entry in &self.entries {
            out.push_str(&format!("* {} EXPUNGE\r\n", entry.expunge_seq));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root<'a>(name: &'a str, resources: &'a [Quota]) -> QuotaRoot<'a> {
        QuotaRoot { name, resources }
    }

    fn destination<'a>(quota_roots: &'a [QuotaRoot<'a>]) -> Destination<'a> {
        Destination {
            mailbox: "Archive",
            uid_validity: 17,
            uids: DestinationUids::Consecutive(80),
            quota_roots,
        }
    }

    fn message(uid: u32) -> SourceMessage {
        SourceMessage {
            uid,
            deleted: false,
            storage: 3,
            annotation_storage: 1,
        }
    }

    #[test]
    fn getquotaroot_quotes_names_and_preserves_root_and_resource_order() {
        let quotas = parse_quota_resources(
            "(storage 18446744073709551615 9 Message 0 12 MAILBOX 2 2 annotation-storage 1 3)",
        )
        .unwrap();
        let roots = [
            QuotaRoot {
                name: "",
                resources: &quotas,
            },
            root(r#"A\"B"#, &[]),
        ];
        assert_eq!(
            encode_getquotaroot(r#"Team "X"\Mail"#, &roots).unwrap(),
            concat!(
                "* QUOTAROOT \"Team \\\"X\\\"\\\\Mail\" \"\" \"A\\\\\\\"B\"\r\n",
                "* QUOTA \"\" (STORAGE 18446744073709551615 9 MESSAGE 0 12 MAILBOX 2 2 ANNOTATION-STORAGE 1 3)\r\n",
                "* QUOTA \"A\\\\\\\"B\" ()\r\n",
            )
        );
        assert!(parse_quota_resources("()").unwrap().is_empty());
        assert_eq!(
            encode_getquotaroot("Inbox", &[]).unwrap(),
            "* QUOTAROOT \"Inbox\"\r\n"
        );
    }

    #[test]
    fn malformed_or_ambiguous_resources_fail_as_a_unit() {
        for list in [
            "",
            "STORAGE 1 2",
            "(STORAGE 1)",
            "(STORAGE +1 2)",
            "(MESSAGE -1 0)",
            "(MESSAGE 1 2 3)",
            "(MESSAGE 1 2 )",
            "(MESSAGE 1\t2)",
            "(MESSAGE 1 2)\r\n",
            "(STORAGE 0 1 OTHER 1 2)",
            "(STORAGE 0 1 storage 2 3)",
        ] {
            assert!(parse_quota_resources(list).is_err(), "{list:?}");
        }
        for list in [
            "(MESSAGE 18446744073709551616 0)",
            "(STORAGE 0 18446744073709551616)",
        ] {
            assert_eq!(parse_quota_resources(list), Err(Error::Overflow));
        }
        let q = Quota {
            resource: QuotaResource::Storage,
            usage: 0,
            limit: 8,
        };
        let quotas = [q, q];
        let duplicate = QuotaRoot {
            name: "",
            resources: &quotas,
        };
        assert_eq!(encode_quota(duplicate), Err(Error::DuplicateResource));
        assert_eq!(
            plan_move(
                MoveKind::Move,
                "1",
                &[message(2)],
                destination(&[duplicate])
            ),
            Err(Error::DuplicateResource)
        );
    }

    #[test]
    fn names_cannot_inject_protocol_text() {
        assert_eq!(encode_getquotaroot("", &[]), Err(Error::InvalidName));
        for name in [
            "a\r\n* BYE",
            "a\n",
            "\rb",
            "a\0b",
            "a\t",
            "\u{1f}",
            "\u{7f}",
            "\u{85}",
        ] {
            let bad = root(name, &[]);
            assert_eq!(encode_quota(bad), Err(Error::InvalidName));
            assert_eq!(
                encode_getquotaroot("Inbox", &[root("", &[]), bad]),
                Err(Error::InvalidName)
            );
            assert_eq!(encode_getquotaroot(name, &[]), Err(Error::InvalidName));
            let dest = Destination {
                mailbox: name,
                ..destination(&[])
            };
            assert_eq!(
                plan_move(MoveKind::UidMove, "1", &[message(1)], dest),
                Err(Error::InvalidName)
            );
        }
    }

    #[test]
    fn both_modes_preserve_uid_pairs_and_only_expunge_the_selected_source_rows() {
        let source = [
            message(5),
            SourceMessage {
                deleted: true,
                ..message(6)
            },
            message(10),
            message(11),
            message(15),
            message(22),
        ];
        let before = source;
        let plan = plan_move(MoveKind::Move, "4:1,3,*,4", &source, destination(&[])).unwrap();
        let by_uid = plan_move(
            MoveKind::UidMove,
            "*,11:5,7,10:11",
            &source,
            destination(&[]),
        )
        .unwrap();
        assert_eq!(source, before);
        assert_eq!(plan, by_uid);
        assert_eq!(plan.mailbox(), "Archive");
        assert_eq!(
            plan.entries()
                .iter()
                .map(|e| (e.source_seq, e.source_uid, e.destination_uid, e.expunge_seq))
                .collect::<Vec<_>>(),
            [
                (1, 5, 80, 1),
                (3, 10, 81, 2),
                (4, 11, 82, 2),
                (6, 22, 83, 3)
            ]
        );
        assert_eq!(
            plan.encode_responses(),
            concat!(
                "* OK [COPYUID 17 5,10:11,22 80:83] MOVE completed\r\n",
                "* 1 EXPUNGE\r\n* 2 EXPUNGE\r\n* 2 EXPUNGE\r\n* 3 EXPUNGE\r\n"
            )
        );
    }

    #[test]
    fn sparse_allocations_must_match_the_selection_in_copy_order() {
        let source = [message(1), message(2), message(5)];
        let plan = |uids: &[u32]| {
            let dest = Destination {
                uids: DestinationUids::Assigned(uids),
                ..destination(&[])
            };
            plan_move(MoveKind::UidMove, "5:1,2", &source, dest)
        };
        assert_eq!(
            plan(&[40, 44, 45]).unwrap().encode_responses(),
            concat!(
                "* OK [COPYUID 17 1:2,5 40,44:45] MOVE completed\r\n",
                "* 1 EXPUNGE\r\n* 1 EXPUNGE\r\n* 1 EXPUNGE\r\n"
            )
        );
        for invalid in [
            &[40, 44][..],
            &[40, 44, 45, 46],
            &[0, 44, 45],
            &[40, 40, 45],
            &[44, 40, 45],
        ] {
            assert_eq!(plan(invalid), Err(Error::InvalidDestination));
        }
    }

    #[test]
    fn sparse_uid_ranges_resolve_star_without_expansion_or_phantom_copies() {
        let source = [message(2), message(99), message(u32::MAX)];
        let plan = plan_move(
            MoveKind::UidMove,
            "*:1,2:4294967295",
            &source,
            destination(&[]),
        )
        .unwrap();
        assert_eq!(plan.entries().len(), 3);
        let none = plan_move(MoveKind::UidMove, "1,3:98", &source, destination(&[])).unwrap();
        assert!(none.entries().is_empty());
        assert_eq!(none.encode_responses(), "");
        let empty = plan_move(MoveKind::UidMove, "1:*", &[], destination(&[])).unwrap();
        assert_eq!(none, empty);
    }

    #[test]
    fn empty_mailbox_has_no_last_sequence_number_but_uid_move_can_match_nothing() {
        for set in ["*", "*:*"] {
            assert_eq!(
                plan_move(MoveKind::Move, set, &[], destination(&[])),
                Err(Error::InvalidSequenceSet)
            );
            let plan = plan_move(MoveKind::UidMove, set, &[], destination(&[])).unwrap();
            assert!(plan.entries().is_empty());
        }
    }

    #[test]
    fn invalid_selection_or_identity_never_returns_a_partial_plan() {
        let src = [message(4), message(8)];
        let dest = destination(&[]);
        for bad in [
            "",
            "0",
            "01",
            "1,2:",
            "1::2",
            "1,,2",
            "1,2,0",
            "+1",
            "1, 2",
            "4294967296",
            "1\r\n",
        ] {
            assert_eq!(
                plan_move(MoveKind::UidMove, bad, &src, dest),
                Err(Error::InvalidSequenceSet),
                "{bad:?}"
            );
        }
        assert_eq!(
            plan_move(MoveKind::Move, "1,3", &src, dest),
            Err(Error::InvalidSequenceSet)
        );
        for invalid in [
            [message(0), message(1)],
            [message(3), message(3)],
            [message(3), message(2)],
        ] {
            assert_eq!(
                plan_move(MoveKind::Move, "1", &invalid, dest),
                Err(Error::InvalidSource)
            );
        }
        for invalid in [
            Destination {
                uid_validity: 0,
                ..dest
            },
            Destination {
                uids: DestinationUids::Consecutive(0),
                ..dest
            },
        ] {
            assert_eq!(
                plan_move(MoveKind::Move, "1", &src, invalid),
                Err(Error::InvalidDestination)
            );
        }
        let max = Destination {
            uids: DestinationUids::Consecutive(u32::MAX),
            ..dest
        };
        assert_eq!(
            plan_move(MoveKind::Move, "1:*", &src, max),
            Err(Error::Overflow)
        );
        let last = plan_move(MoveKind::Move, "*", &src, max).unwrap();
        assert_eq!(
            last.encode_responses(),
            "* OK [COPYUID 17 8 4294967295] MOVE completed\r\n* 2 EXPUNGE\r\n"
        );
    }

    #[test]
    fn exact_fit_is_allowed_but_any_root_can_veto_the_whole_batch() {
        let src = [message(4), message(8)];
        let fit =
            parse_quota_resources("(MESSAGE 1 3 STORAGE 1 7 MAILBOX 1 1 ANNOTATION-STORAGE 2 4)")
                .unwrap();
        let primary = QuotaRoot {
            name: "",
            resources: &fit,
        };
        let plan = plan_move(MoveKind::Move, "2:1,1", &src, destination(&[primary])).unwrap();
        assert_eq!(plan.entries().len(), 2);
        for (list, resource) in [
            ("(STORAGE 1 6)", QuotaResource::Storage),
            ("(MESSAGE 1 2)", QuotaResource::Message),
            ("(ANNOTATION-STORAGE 2 3)", QuotaResource::AnnotationStorage),
            ("(MAILBOX 2 1)", QuotaResource::Mailbox),
        ] {
            let limits = parse_quota_resources(list).unwrap();
            let roots = [
                primary,
                QuotaRoot {
                    name: "team",
                    resources: &limits,
                },
            ];
            assert_eq!(
                plan_move(MoveKind::UidMove, "4:8", &src, destination(&roots)),
                Err(Error::OverQuota(resource))
            );
            assert_eq!(src, [message(4), message(8)]);
        }
    }

    #[test]
    fn overflow_fails_closed_during_aggregation_and_projection() {
        let huge = SourceMessage {
            storage: u64::MAX,
            ..message(1)
        };
        assert_eq!(
            plan_move(MoveKind::Move, "1:*", &[huge, message(2)], destination(&[])),
            Err(Error::Overflow)
        );
        let limits = parse_quota_resources("(STORAGE 1 18446744073709551615)").unwrap();
        let roots = [QuotaRoot {
            name: "",
            resources: &limits,
        }];
        assert_eq!(
            plan_move(MoveKind::Move, "1", &[huge], destination(&roots)),
            Err(Error::Overflow)
        );
    }
}
