//! In-memory Exchange list membership for an already authorized list.
//! Supply the viewer's scope from authentication and policy assignments, and
//! one row per recipient from the directory. No filter can change that scope.
#![forbid(unsafe_code)]

use std::collections::BinaryHeap;
use std::str::FromStr;

pub const MAX_DEPTH: usize = 8;
pub const MAX_CLAUSES: usize = 64;
pub const MAX_PAGE_SIZE: usize = 1_000;
pub const MAX_LITERAL_BYTES: usize = 1_024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListKind {
    AddressList,
    GlobalAddressList,
    RoomList,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RecipientType {
    UserMailbox,
    SharedMailbox,
    RoomMailbox,
    EquipmentMailbox,
    MailContact,
    DistributionGroup,
}

impl FromStr for RecipientType {
    type Err = EvalError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "UserMailbox" => Ok(Self::UserMailbox),
            "SharedMailbox" => Ok(Self::SharedMailbox),
            "RoomMailbox" => Ok(Self::RoomMailbox),
            "EquipmentMailbox" => Ok(Self::EquipmentMailbox),
            "MailContact" => Ok(Self::MailContact),
            "DistributionGroup" => Ok(Self::DistributionGroup),
            _ => Err(EvalError::UnknownRecipientType),
        }
    }
}

/// Segment IDs are opaque and case-sensitive. An absent segment grants nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub abp_segment: Option<&'a str>,
}

impl Scope<'_> {
    fn validate(self) -> Result<(), EvalError> {
        if self.tenant_id <= 0 {
            return Err(EvalError::InvalidTenant);
        }
        let segment = self.abp_segment.ok_or(EvalError::InvalidSegment)?;
        if segment.is_empty() || segment.trim() != segment || segment.contains(['\0', '*']) {
            return Err(EvalError::InvalidSegment);
        }
        Ok(())
    }
}

/// Field order defines the page order. Compare display name and SMTP address
/// bytewise, then break ties with the stable directory ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Recipient<'a> {
    pub display_name: &'a str,
    pub primary_smtp_address: &'a str,
    pub id: i64,
    pub scope: Scope<'a>,
    pub hidden: bool,
    pub recipient_type: RecipientType,
    pub department: Option<&'a str>,
    pub office: Option<&'a str>,
}

/// Department and office use ASCII case-insensitive equality. Borrowed children
/// avoid recursive drops even when a deeply nested input fails validation.
#[derive(Clone, Copy, Debug)]
pub enum RecipientFilter<'a> {
    All,
    RecipientType(RecipientType),
    Department(&'a str),
    Office(&'a str),
    And(&'a [Self]),
    Or(&'a [Self]),
    Not(&'a Self),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvalError {
    InvalidTenant,
    InvalidSegment,
    UnknownRecipientType,
    TooDeep,
    TooManyClauses,
    EmptyGroup,
    InvalidLiteral,
}

impl RecipientFilter<'_> {
    // Count every node including the root and boolean operators. Visit even
    // branches that would short-circuit for every recipient.
    fn validate(&self, depth_left: usize, clauses_left: &mut usize) -> Result<(), EvalError> {
        let next_depth = depth_left.checked_sub(1).ok_or(EvalError::TooDeep)?;
        *clauses_left = clauses_left
            .checked_sub(1)
            .ok_or(EvalError::TooManyClauses)?;
        match self {
            Self::And(children) | Self::Or(children) => {
                if children.is_empty() {
                    return Err(EvalError::EmptyGroup);
                }
                for child in *children {
                    child.validate(next_depth, clauses_left)?;
                }
            }
            Self::Not(child) => child.validate(next_depth, clauses_left)?,
            Self::Department(value) | Self::Office(value) => {
                if value.len() > MAX_LITERAL_BYTES
                    || value.trim().is_empty()
                    || value.contains(['\0', '*'])
                {
                    return Err(EvalError::InvalidLiteral);
                }
            }
            Self::All | Self::RecipientType(_) => {}
        }
        Ok(())
    }

    // Missing attributes stay unknown through NOT. A definite false decides
    // AND and a definite true decides OR even in the presence of unknowns.
    fn matches(&self, row: &Recipient<'_>) -> Option<bool> {
        match self {
            Self::All => Some(true),
            Self::RecipientType(kind) => Some(row.recipient_type == *kind),
            Self::Department(value) => Some(row.department?.eq_ignore_ascii_case(value)),
            Self::Office(value) => Some(row.office?.eq_ignore_ascii_case(value)),
            Self::Not(child) => child.matches(row).map(|matched| !matched),
            Self::And(children) | Self::Or(children) => {
                let decisive = matches!(self, Self::Or(_));
                let mut result = Some(!decisive);
                for child in *children {
                    match child.matches(row) {
                        Some(value) if value == decisive => return Some(value),
                        None => result = None,
                        _ => {}
                    }
                }
                result
            }
        }
    }
}

/// Return the first sorted page, capped at [`MAX_PAGE_SIZE`]. A zero limit
/// returns no rows. Validate the entire filter once before scanning rows.
pub fn evaluate<'a>(
    viewer: Scope<'_>,
    kind: ListKind,
    filter: &RecipientFilter<'_>,
    recipients: &[Recipient<'a>],
    limit: usize,
) -> Result<Vec<Recipient<'a>>, EvalError> {
    viewer.validate()?;
    let mut clauses_left = MAX_CLAUSES;
    filter.validate(MAX_DEPTH, &mut clauses_left)?;
    let limit = limit.min(MAX_PAGE_SIZE);
    if limit == 0 {
        return Ok(Vec::new());
    }

    // Keep the smallest visible matches, independent of directory input order.
    let mut page = BinaryHeap::new();
    for row in recipients {
        if row.scope != viewer || row.hidden {
            continue;
        }
        if kind == ListKind::RoomList && row.recipient_type != RecipientType::RoomMailbox {
            continue;
        }
        if filter.matches(row) != Some(true) {
            continue;
        }
        if page.len() < limit {
            page.push(*row);
        } else if let Some(mut last) = page.peek_mut() {
            if *row < *last {
                *last = *row;
            }
        }
    }
    Ok(page.into_sorted_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ListKind::{AddressList, GlobalAddressList, RoomList};
    use RecipientFilter::{All, And, Department, Not, Office, Or};
    use RecipientType::*;

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 1,
        abp_segment: Some("north"),
    };
    const ROOM: Recipient<'static> = Recipient {
        display_name: "West",
        primary_smtp_address: "west@example.test",
        id: 1,
        scope: VIEWER,
        hidden: false,
        recipient_type: RoomMailbox,
        department: Some("Sales"),
        office: None,
    };

    #[test]
    fn invalid_scope_precedes_filter_validation() {
        for tenant_id in [0, -1] {
            let viewer = Scope {
                tenant_id,
                ..VIEWER
            };
            assert_eq!(
                evaluate(viewer, GlobalAddressList, &Or(&[]), &[], 0),
                Err(EvalError::InvalidTenant)
            );
        }
        for abp_segment in [
            None,
            Some(""),
            Some(" "),
            Some("north "),
            Some("*"),
            Some("a\0b"),
        ] {
            let viewer = Scope {
                abp_segment,
                ..VIEWER
            };
            assert_eq!(
                evaluate(
                    viewer,
                    AddressList,
                    &All,
                    &[Recipient {
                        scope: viewer,
                        ..ROOM
                    }],
                    1
                ),
                Err(EvalError::InvalidSegment)
            );
        }
    }

    #[test]
    fn visibility_is_mandatory_before_matching_and_paging_for_every_list() {
        let earlier = Recipient {
            display_name: "East",
            id: 2,
            ..ROOM
        };
        let mut rows = vec![
            Recipient {
                hidden: true,
                ..earlier
            },
            Recipient {
                scope: Scope {
                    tenant_id: 2,
                    ..VIEWER
                },
                ..earlier
            },
        ];
        for abp_segment in [
            None,
            Some(""),
            Some("North"),
            Some("north/east"),
            Some("south"),
        ] {
            rows.push(Recipient {
                scope: Scope {
                    abp_segment,
                    ..VIEWER
                },
                ..earlier
            });
        }
        rows.push(ROOM);
        let filter = Or(&[Not(&Department("Support")), All]);
        for kind in [AddressList, GlobalAddressList, RoomList] {
            for limit in [1, usize::MAX] {
                assert_eq!(
                    evaluate(VIEWER, kind, &filter, &rows, limit),
                    Ok(vec![ROOM])
                );
            }
        }
    }

    #[test]
    fn recipient_types_are_closed_and_match_only_themselves() {
        let types = [
            ("UserMailbox", UserMailbox),
            ("SharedMailbox", SharedMailbox),
            ("RoomMailbox", RoomMailbox),
            ("EquipmentMailbox", EquipmentMailbox),
            ("MailContact", MailContact),
            ("DistributionGroup", DistributionGroup),
        ];
        let rows = types.map(|(_, recipient_type)| Recipient {
            recipient_type,
            ..ROOM
        });
        for ((name, kind), expected) in types.into_iter().zip(rows) {
            assert_eq!(name.parse(), Ok(kind));
            let filter = RecipientFilter::RecipientType(kind);
            assert_eq!(
                evaluate(VIEWER, AddressList, &filter, &rows, 10),
                Ok(vec![expected])
            );
        }
        for invalid in [
            "",
            "Mailbox",
            "RoomMailbox ",
            "roommailbox",
            "*Mailbox",
            "RoomMailboxPlan",
        ] {
            assert_eq!(
                invalid.parse::<RecipientType>(),
                Err(EvalError::UnknownRecipientType)
            );
        }
        assert_eq!(evaluate(VIEWER, RoomList, &All, &rows, 10), Ok(vec![ROOM]));
        let other = Not(&RecipientFilter::RecipientType(RoomMailbox));
        assert_eq!(evaluate(VIEWER, RoomList, &other, &rows, 10), Ok(vec![]));
    }

    #[test]
    fn boolean_terms_must_match_the_same_recipient() {
        let paris = Recipient {
            id: 2,
            office: Some("Paris"),
            ..ROOM
        };
        let support = Recipient {
            id: 3,
            department: Some("Support"),
            ..paris
        };
        let departments = Or(&[Department("Sales"), Department("Marketing")]);
        let filter = And(&[departments, Office("PARIS")]);
        assert_eq!(
            evaluate(VIEWER, AddressList, &filter, &[ROOM, support, paris], 10),
            Ok(vec![paris])
        );
    }

    #[test]
    fn missing_attributes_remain_unknown_under_negation() {
        let unknown = Office("Paris");
        let yes = Department("SALES");
        let no = Department("Sale");
        for filter in [
            Not(&unknown),
            And(&[unknown, yes]),
            Not(&Or(&[unknown, no])),
        ] {
            assert_eq!(
                evaluate(VIEWER, AddressList, &filter, &[ROOM], 1),
                Ok(vec![])
            );
        }
        for filter in [Or(&[unknown, yes]), Not(&And(&[unknown, no]))] {
            assert_eq!(
                evaluate(VIEWER, AddressList, &filter, &[ROOM], 1),
                Ok(vec![ROOM])
            );
        }
    }

    #[test]
    fn rejects_invalid_branches_even_after_a_match() {
        for group in [And(&[]), Or(&[])] {
            let filter = Or(&[All, group]);
            assert_eq!(
                evaluate(VIEWER, AddressList, &filter, &[ROOM], 1),
                Err(EvalError::EmptyGroup)
            );
        }
        let long = "a".repeat(MAX_LITERAL_BYTES.saturating_add(1));
        for value in [" ", "*", "a\0b", &long] {
            let filter = Or(&[All, Department(value)]);
            assert_eq!(
                evaluate(VIEWER, AddressList, &filter, &[ROOM], 1),
                Err(EvalError::InvalidLiteral)
            );
        }
    }

    #[test]
    fn depth_counts_the_root_and_every_negation() {
        let mut nodes = [All; MAX_DEPTH];
        let mut child = &All;
        for node in &mut nodes {
            assert_eq!(evaluate(VIEWER, AddressList, child, &[], 1), Ok(vec![]));
            *node = Not(child);
            child = node;
        }
        assert_eq!(
            evaluate(VIEWER, AddressList, child, &[], 1),
            Err(EvalError::TooDeep)
        );
    }

    #[test]
    fn clause_budget_is_shared_by_all_branches() {
        let leaves = [All; MAX_CLAUSES.saturating_sub(3)];
        let full = Or(&[All, And(&leaves)]);
        assert_eq!(evaluate(VIEWER, AddressList, &full, &[], 1), Ok(vec![]));
        assert_eq!(
            evaluate(VIEWER, AddressList, &Not(&full), &[], 1),
            Err(EvalError::TooManyClauses)
        );
    }

    #[test]
    fn page_is_sorted_by_name_then_address_then_id_before_truncation() {
        let east = Recipient {
            display_name: "East",
            id: 4,
            ..ROOM
        };
        let first = Recipient {
            primary_smtp_address: "a@example.test",
            id: 2,
            ..ROOM
        };
        let second = Recipient { id: 3, ..first };
        let mut rows = [ROOM, second, east, first];
        for _ in 0..2 {
            assert_eq!(
                evaluate(VIEWER, GlobalAddressList, &All, &rows, 3),
                Ok(vec![east, first, second])
            );
            rows.reverse();
        }
        assert_eq!(
            evaluate(VIEWER, GlobalAddressList, &All, &rows, 0),
            Ok(vec![])
        );
    }

    #[test]
    fn large_requests_keep_only_the_first_thousand_matches() -> Result<(), EvalError> {
        let rows: Vec<_> = (1..=1_100)
            .rev()
            .map(|id| Recipient { id, ..ROOM })
            .collect();
        let result = evaluate(VIEWER, GlobalAddressList, &All, &rows, usize::MAX)?;
        assert_eq!(result.len(), MAX_PAGE_SIZE);
        assert!(result.iter().map(|row| row.id).eq(1..=1_000));
        Ok(())
    }
}
