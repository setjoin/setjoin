//! Preflight a complete FETCH or UID FETCH before rendering or marking seen.
//! Keep one guard per authenticated connection across selections. Supply fresh
//! ACLs, matches and section lengths from one authorized mailbox snapshot.
//! The caller owns the command line framing and the final write transaction.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
use crate::fetch_body_budget_guard as body;
use crate::search_ast_planner::{MAX_RANGES, MAX_SET_BYTES};
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::Permission;

pub const MAX_SEQUENCES: u32 = 4096;
pub const MAX_HEADER_FIELDS: usize = 128;
pub const MAX_HEADER_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Bounds literals, depth and partial counts. The window byte cap covers
    /// the entire framed response and all other live reservations.
    pub body: body::Policy,
    /// Distinct requested numbers before dropping missing UIDs.
    pub max_sequences: u32,
    /// Count duplicate field names and repeated sections across the command.
    pub max_header_fields: usize,
    /// Wire bytes inside all field lists, including quotes and spaces.
    pub max_header_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            body: body::Policy::default(),
            max_sequences: MAX_SEQUENCES,
            max_header_fields: MAX_HEADER_FIELDS,
            max_header_bytes: MAX_HEADER_BYTES,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub access: body::Snapshot<'a>,
    pub uid_validity: u32,
    /// Last sequence number for FETCH or highest live UID for UID FETCH.
    /// Zero denotes an empty number space.
    pub highest: u32,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub sequence_set: &'a str,
    /// All matches in strictly increasing order in the same number space.
    /// Missing UIDs and CHANGEDSINCE filtering can leave gaps.
    pub matched: &'a [u32],
    /// Include every literal, even repeated items, in wire order. Each
    /// section supplies one full, untrimmed length per matched message.
    pub sections: &'a [body::Section<'a>],
    /// Trusted upper bound for wrappers, separators, other attributes,
    /// implicit flag updates and tagged completion.
    pub other_response_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidPolicy,
    InvalidSequenceSet,
    SequenceLimit,
    InvalidMatches,
    HeaderFieldLimit,
    HeaderByteLimit,
    Capacity,
    Body(body::Error),
}

pub struct Guard {
    tenant_id: i64,
    user_id: i64,
    policy: Policy,
    budget: body::Guard,
}

impl Guard {
    pub fn new(tenant_id: i64, user_id: i64, policy: Policy) -> Result<Self, Error> {
        if !(1..=MAX_SEQUENCES).contains(&policy.max_sequences)
            || !(1..=MAX_HEADER_FIELDS).contains(&policy.max_header_fields)
            || !(1..=MAX_HEADER_BYTES).contains(&policy.max_header_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        let budget = body::Guard::new(tenant_id, user_id, policy.body).map_err(Error::Body)?;
        Ok(Self {
            tenant_id,
            user_id,
            policy,
            budget,
        })
    }

    /// Reserve once, after validating the entire command. Denials never
    /// advance the clock or consume capacity. Pass nondecreasing Unix seconds.
    pub fn admit(
        &mut self,
        selected: &Selection,
        snapshot: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<body::Admission, Error> {
        let folder = selected.folder();
        let mut access = snapshot.access;
        if folder.tenant_id != self.tenant_id
            || folder.key.user_id != self.user_id
            || access.folder != folder
            || !access.rights.allows(Permission::Lookup)
            || !access.rights.allows(Permission::Read)
            || snapshot.uid_validity != selected.checkpoint().uid_validity
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 {
            return Err(Error::Body(body::Error::InvalidTime));
        }
        now.checked_add(self.policy.body.window_seconds)
            .ok_or(Error::Body(body::Error::Overflow))?;
        if selected.is_read_only() {
            access.mode = body::Mode::ReadOnly;
        }

        let count = request.sections.len();
        if count == 0
            || count > self.policy.body.max_sections
            || request.matched.len() > self.policy.body.max_sections
        {
            return Err(Error::Body(body::Error::SectionLimit));
        }
        check_set(
            request.sequence_set,
            snapshot.highest,
            request.matched,
            self.policy.max_sequences,
        )?;
        check_headers(request, self.policy)?;

        // Keep the existing BODY grammar, checked partial ranges, SetSeen
        // permission and exact literal framing in one place. This is the
        // only operation that can change the connection's byte budget.
        self.budget
            .admit(
                folder,
                access,
                body::Request {
                    sections: request.sections,
                    matched_messages: request.matched.len(),
                    other_response_bytes: request.other_response_bytes,
                },
                now,
            )
            .map_err(Error::Body)
    }
}

fn endpoint(text: &str, highest: u32) -> Result<u32, Error> {
    if text == "*" {
        return Ok(highest);
    }
    if text.is_empty()
        || text.len() > 10
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidSequenceSet);
    }
    text.parse().map_err(|_| Error::InvalidSequenceSet)
}

fn check_set(raw: &str, highest: u32, matched: &[u32], limit: u32) -> Result<(), Error> {
    if raw.len() > MAX_SET_BYTES {
        return Err(Error::SequenceLimit);
    }
    let mut spans = Vec::new();
    for (index, member) in raw.split(',').enumerate() {
        if index >= MAX_RANGES {
            return Err(Error::SequenceLimit);
        }
        let (a, b) = member.split_once(':').unwrap_or((member, member));
        let a = endpoint(a, highest)?;
        let b = endpoint(b, highest)?;
        // A wildcard has no target in an empty folder. Explicit numeric
        // ranges still cost their full width, including absent UIDs.
        if a != 0 && b != 0 {
            spans.try_reserve(1).map_err(|_| Error::Capacity)?;
            spans.push((a.min(b), a.max(b)));
        }
    }

    // Charge the union without expanding spans. A separate raw member cap
    // bounds work even for thousands of copies of the same interval.
    spans.sort_unstable();
    let mut through = 0;
    let mut remaining = limit;
    for &(lo, hi) in &spans {
        let before = lo.checked_sub(1).ok_or(Error::InvalidSequenceSet)?;
        if hi > through {
            let width = hi
                .checked_sub(through.max(before))
                .ok_or(Error::SequenceLimit)?;
            remaining = remaining.checked_sub(width).ok_or(Error::SequenceLimit)?;
            through = hi;
        }
    }

    let mut intervals = spans.into_iter().peekable();
    let mut previous = 0;
    for &number in matched {
        while intervals.peek().is_some_and(|&(_, hi)| hi < number) {
            intervals.next();
        }
        if number <= previous
            || number > highest
            || intervals.peek().is_none_or(|&(lo, _)| lo > number)
        {
            return Err(Error::InvalidMatches);
        }
        previous = number;
    }
    Ok(())
}

fn check_headers(request: Request<'_>, policy: Policy) -> Result<(), Error> {
    let mut bytes = policy.max_header_bytes;
    let mut fields = policy.max_header_fields;
    let mut line = MAX_LINE
        .checked_sub(request.sequence_set.len())
        .ok_or(Error::Body(body::Error::SectionLimit))?;
    for section in request.sections {
        line = line
            .checked_sub(section.item.len())
            .ok_or(Error::Body(body::Error::SectionLimit))?;
        // The BODY parser below admits parentheses only for HEADER.FIELDS
        // and HEADER.FIELDS.NOT, including their nested MIME forms. Charge
        // every list here and leave all syntax validation to that parser.
        if let Some((_, rest)) = section.item.split_once('(') {
            let (list, _) = rest
                .split_once(')')
                .ok_or(Error::Body(body::Error::InvalidSection))?;
            bytes = bytes
                .checked_sub(list.len())
                .ok_or(Error::HeaderByteLimit)?;
            fields = fields
                .checked_sub(list.split(' ').count())
                .ok_or(Error::HeaderFieldLimit)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole, EffectiveRights};
    use crate::idle_notify::FolderKey;
    use crate::namespace_acl_guard::{Guard as NamespaceGuard, Mailbox, Namespace, Prefixes};
    use crate::notify_event_guard::{Acl, Folder};
    use crate::qresync_plan::Checkpoint;
    use crate::select_mailbox_acl_guard::{self as select, Command, Target, TenantBudget};

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const PEEK: body::Section<'_> = body::Section {
        item: "BODY.PEEK[]",
        lengths: &[8],
    };
    const REQUEST: Request<'_> = Request {
        sequence_set: "1",
        matched: &[1],
        sections: &[PEEK],
        other_response_bytes: 40,
    };

    fn selection(command: Command) -> Selection {
        let session = NamespaceGuard::new(1, 2, '/', Prefixes::default()).unwrap();
        let budget = TenantBudget::new(
            1,
            select::Policy {
                max_per_user: 1,
                max_per_tenant: 1,
            },
        )
        .unwrap();
        let target = Target {
            folder: FOLDER,
            namespace: Namespace::Personal,
        };
        let snapshot = select::Snapshot {
            mailbox: Mailbox {
                folder: FOLDER,
                owner_user_id: Some(2),
                path: "INBOX",
                acl: Some(Acl {
                    folder: FOLDER,
                    grant: DelegateRole::Owner.grant(),
                    negative_rights: "",
                }),
            },
            selectable: true,
            read_only: false,
            checkpoint: Checkpoint {
                uid_validity: 5,
                highest_modseq: 1,
            },
        };
        budget.open(&session, command, target, &snapshot).unwrap()
    }

    fn snapshot(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            access: body::Snapshot {
                folder: FOLDER,
                rights,
                mode: body::Mode::ReadWrite,
            },
            uid_validity: 5,
            highest: 10,
        }
    }

    fn guard(policy: Policy) -> Guard {
        Guard::new(1, 2, policy).unwrap()
    }

    #[test]
    fn invalid_limits_never_become_defaults() {
        let p = Policy::default();
        for policy in [
            Policy {
                max_sequences: 0,
                ..p
            },
            Policy {
                max_sequences: MAX_SEQUENCES + 1,
                ..p
            },
            Policy {
                max_header_fields: 0,
                ..p
            },
            Policy {
                max_header_fields: MAX_HEADER_FIELDS + 1,
                ..p
            },
            Policy {
                max_header_bytes: 0,
                ..p
            },
            Policy {
                max_header_bytes: MAX_HEADER_BYTES + 1,
                ..p
            },
        ] {
            assert!(matches!(
                Guard::new(1, 2, policy),
                Err(Error::InvalidPolicy)
            ));
        }
        let mut bad = p;
        bad.body.max_window_bytes = u64::MAX;
        assert!(matches!(
            Guard::new(1, 2, bad),
            Err(Error::Body(body::Error::InvalidPolicy))
        ));
        assert!(Guard::new(0, 2, p).is_err());
        assert!(Guard::new(1, -1, p).is_err());
    }

    #[test]
    fn access_precedes_request_and_snapshot_details() {
        let selected = selection(Command::Select);
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let current = snapshot(&rights);
        let bad = Request {
            sequence_set: "personal",
            ..REQUEST
        };
        let mut g = guard(Policy::default());
        for removal in ["-r", "-l", "-lr"] {
            let masked = evaluate(DelegateRole::Owner.grant(), removal);
            assert_eq!(
                g.admit(&selected, snapshot(&masked), bad, -1),
                Err(Error::AccessDenied)
            );
        }
        for (tenant, user) in [(9, 2), (1, 9)] {
            let mut foreign = Guard::new(tenant, user, Policy::default()).unwrap();
            assert_eq!(
                foreign.admit(&selected, current, bad, 0),
                Err(Error::AccessDenied)
            );
        }
        let mut mailbox = current;
        mailbox.access.folder.key.mailbox_id = 9;
        let mut tag = current;
        tag.access.folder.key.tag_id = 9;
        let mut tenant = current;
        tenant.access.folder.tenant_id = 9;
        for wrong in [
            mailbox,
            tag,
            tenant,
            Snapshot {
                uid_validity: 6,
                ..current
            },
        ] {
            assert_eq!(g.admit(&selected, wrong, bad, 0), Err(Error::AccessDenied));
        }
        let denial = g.admit(&selected, current, bad, 0).unwrap_err();
        assert_eq!(format!("{denial:?}"), "InvalidSequenceSet");
    }

    #[test]
    fn examine_cannot_be_upgraded_by_current_rights_or_a_leading_peek() {
        let examine = selection(Command::Examine);
        let writable = selection(Command::Select);
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let reader = evaluate(DelegateRole::Owner.grant(), "-s");
        let mut g = guard(Policy::default());
        assert!(
            !g.admit(&examine, snapshot(&reader), REQUEST, 0)
                .unwrap()
                .set_seen
        );
        for item in ["BODY[]", "body[1.TEXT]<0.1>", "RFC822"] {
            let request = Request {
                sections: &[PEEK, body::Section { item, ..PEEK }],
                ..REQUEST
            };
            let denied = Err(Error::Body(body::Error::SeenDenied));
            assert_eq!(g.admit(&examine, snapshot(&owner), request, 0), denied);
            assert_eq!(g.admit(&writable, snapshot(&reader), request, 0), denied);
            assert!(
                g.admit(&writable, snapshot(&owner), request, 0)
                    .unwrap()
                    .set_seen
            );
        }
    }

    #[test]
    fn sequence_union_counts_missing_numbers_without_expansion() {
        let raw = "9:7,2,8:*,7";
        assert_eq!(check_set(raw, 10, &[2, 8, 10], 5), Ok(()));
        assert_eq!(check_set(raw, 10, &[], 4), Err(Error::SequenceLimit));
        assert_eq!(check_set("4294967295:*", u32::MAX, &[u32::MAX], 1), Ok(()));
        assert_eq!(
            check_set("1:4294967295", 0, &[], MAX_SEQUENCES),
            Err(Error::SequenceLimit)
        );
        assert_eq!(check_set("1:*", 0, &[], 1), Ok(()));
        for matches in [&[0][..], &[3], &[8, 8], &[10, 2], &[11]] {
            assert_eq!(check_set(raw, 10, matches, 5), Err(Error::InvalidMatches));
        }
        assert_eq!(check_set("9:*", 8, &[9], 2), Err(Error::InvalidMatches));
        for set in [
            "",
            "1,",
            "1,,2",
            ":1",
            "0",
            "01",
            "+1",
            "1:2:3",
            "**",
            "4294967296",
            "1\t",
            "1\r\n",
        ] {
            assert_eq!(check_set(set, 10, &[], 10), Err(Error::InvalidSequenceSet));
        }
        let many = "1,".repeat(MAX_RANGES) + "1";
        assert_eq!(check_set(&many, 1, &[1], 1), Err(Error::SequenceLimit));
        assert_eq!(
            check_set(&"1".repeat(MAX_SET_BYTES + 1), 1, &[], 1),
            Err(Error::SequenceLimit)
        );
    }

    #[test]
    fn overlapping_and_reversed_ranges_match_a_small_enumerated_set() {
        for a in 1..=5u32 {
            for b in 1..=5u32 {
                for c in 1..=5u32 {
                    for d in 1..=5u32 {
                        let raw = format!("{a}:{b},{c}:{d}");
                        let expected: Vec<_> = (1..=5)
                            .filter(|n| {
                                (a.min(b)..=a.max(b)).contains(n)
                                    || (c.min(d)..=c.max(d)).contains(n)
                            })
                            .collect();
                        let size = u32::try_from(expected.len()).unwrap();
                        assert_eq!(check_set(&raw, 5, &expected, size), Ok(()));
                        assert_eq!(check_set(&raw, 5, &[], size - 1), Err(Error::SequenceLimit));
                    }
                }
            }
        }
    }

    #[test]
    fn fields_and_wire_bytes_accumulate_across_lists() {
        let selected = selection(Command::Examine);
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let current = snapshot(&rights);
        let policy = Policy {
            max_header_fields: 3,
            max_header_bytes: 9,
            ..Policy::default()
        };
        let mut g = guard(policy);
        let first = body::Section {
            item: "BODY.PEEK[HEADER.FIELDS (To To)]",
            ..PEEK
        };
        for (item, error) in [
            ("body.peek[1.2.header.fields.not (\"To\")]", None),
            (
                "BODY.PEEK[1.HEADER.FIELDS.NOT (A B)]",
                Some(Error::HeaderFieldLimit),
            ),
            (
                "BODY.PEEK[HEADER.FIELDS (X-ABC)]",
                Some(Error::HeaderByteLimit),
            ),
            (
                "BODY.PEEK[HEADER.FIELDS (A\tB)]",
                Some(Error::Body(body::Error::InvalidSection)),
            ),
            (
                "BODY.PEEK[HEADER.FIELDS (\u{ad})]",
                Some(Error::Body(body::Error::InvalidSection)),
            ),
        ] {
            let request = Request {
                sections: &[first, body::Section { item, ..PEEK }],
                ..REQUEST
            };
            assert_eq!(g.admit(&selected, current, request, 0).err(), error);
        }
    }

    #[test]
    fn partial_and_depth_checks_apply_before_eof_clipping() {
        let selected = selection(Command::Examine);
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let mut policy = Policy::default();
        policy.body.max_mime_depth = 2;
        policy.body.max_partial_bytes = 4;
        let mut g = guard(policy);
        for (item, error) in [
            ("BODY.PEEK[1.2.3.MIME]", body::Error::DepthLimit),
            ("BODY.PEEK[1.0]", body::Error::InvalidSection),
            ("BODY.PEEK[]<9.0>", body::Error::InvalidPartial),
            ("BODY.PEEK[]<9.5>", body::Error::PartialLimit),
            ("BODY.PEEK[]<4294967295.1>", body::Error::Overflow),
        ] {
            let request = Request {
                sections: &[body::Section { item, ..PEEK }],
                ..REQUEST
            };
            assert_eq!(
                g.admit(&selected, snapshot(&rights), request, 0),
                Err(Error::Body(error))
            );
        }
        let section = body::Section {
            item: "BODY.PEEK[1.2.MIME]<6.4>",
            lengths: &[8, 5],
        };
        let request = Request {
            sequence_set: "1:2",
            matched: &[1, 2],
            sections: &[section; 2],
            ..REQUEST
        };
        let reply = "BODY[1.2.MIME]<6> {2}\r\nabBODY[1.2.MIME]<6> {0}\r\n";
        let result = g.admit(&selected, snapshot(&rights), request, 0).unwrap();
        assert_eq!(result.response_bytes, 40 + 2 * reply.len() as u64);
    }

    #[test]
    fn failed_commands_do_not_charge_or_expire_prior_reservations() {
        let selected = selection(Command::Examine);
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let current = snapshot(&rights);
        let mut policy = Policy {
            max_sequences: 1,
            max_header_fields: 1,
            ..Policy::default()
        };
        policy.body.max_window_bytes = 120;
        let mut g = guard(policy);
        assert_eq!(
            g.admit(&selected, current, REQUEST, 1)
                .unwrap()
                .window_bytes,
            60
        );
        for (now, error) in [
            (-1, body::Error::InvalidTime),
            (i64::MAX, body::Error::Overflow),
            (0, body::Error::ClockRegressed),
        ] {
            assert_eq!(
                g.admit(&selected, current, REQUEST, now),
                Err(Error::Body(error))
            );
        }
        for (request, error) in [
            (
                Request {
                    sequence_set: "1:2",
                    ..REQUEST
                },
                Error::SequenceLimit,
            ),
            (
                Request {
                    matched: &[2],
                    ..REQUEST
                },
                Error::InvalidMatches,
            ),
            (
                Request {
                    sections: &[body::Section {
                        item: "BODY.PEEK[HEADER.FIELDS (A B)]",
                        ..PEEK
                    }],
                    ..REQUEST
                },
                Error::HeaderFieldLimit,
            ),
            (
                Request {
                    sections: &[body::Section {
                        lengths: &[],
                        ..PEEK
                    }],
                    ..REQUEST
                },
                Error::Body(body::Error::InvalidSnapshot),
            ),
            (
                Request {
                    other_response_bytes: u64::MAX,
                    ..REQUEST
                },
                Error::Body(body::Error::Overflow),
            ),
            (
                Request {
                    sections: &[PEEK; 5],
                    ..REQUEST
                },
                Error::Body(body::Error::WindowLimit),
            ),
        ] {
            assert_eq!(g.admit(&selected, current, request, 100), Err(error));
        }
        assert_eq!(
            g.admit(&selected, current, REQUEST, 1)
                .unwrap()
                .window_bytes,
            120
        );
        assert_eq!(
            g.admit(&selected, current, REQUEST, 1),
            Err(Error::Body(body::Error::WindowLimit))
        );
        assert_eq!(
            g.admit(&selected, current, REQUEST, 61)
                .unwrap()
                .window_bytes,
            60
        );
    }
}
