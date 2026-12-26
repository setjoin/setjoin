//! In-memory VLV windows over a complete, authorized GAL search result.
//! Supply the viewer from the bound identity and policy assignment. Apply the
//! search filter before planning and project attributes only after planning.
//! This profile uses absolute offsets and RFC 2891 sort keys. RFC 2696 paging
//! cookies are separate and cannot establish a viewer's scope.
#![forbid(unsafe_code)]

pub use crate::address_list_eval::Scope;
use crate::address_list_eval::{MAX_LITERAL_BYTES, MAX_PAGE_SIZE};
use std::cmp::Ordering;

pub const MAX_CANDIDATES: usize = 10_000;
pub const MAX_WINDOW: usize = MAX_PAGE_SIZE;
pub const MAX_SORT_KEYS: usize = 3;
pub const MAX_DN_BYTES: usize = 4_096;

/// Directory metadata and single-valued sort fields. Use a canonical DN and
/// represent an absent attribute with `None`.
#[derive(Clone, Copy, Debug)]
pub struct GalRow<'a> {
    pub scope: Scope<'a>,
    pub hidden: bool,
    pub dn: &'a str,
    pub display_name: Option<&'a str>,
    pub cn: Option<&'a str>,
    pub mail: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidTenant,
    InvalidSegment,
    UnsupportedAttribute,
    InvalidSortKeys,
    InvalidOffset,
    InvalidAssertion,
    WindowTooLarge,
    TooManyCandidates,
    InvalidRow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attribute {
    DisplayName,
    Cn,
    Mail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SortKey {
    attribute: Attribute,
    reverse: bool,
}

impl SortKey {
    /// Only the default text ordering is supported. Reject explicit matching
    /// rules at the decoder boundary before constructing a key.
    pub fn new(name: &str, reverse: bool) -> Result<Self, PlanError> {
        let attribute = if name.eq_ignore_ascii_case("displayName") {
            Attribute::DisplayName
        } else if name.eq_ignore_ascii_case("cn") {
            Attribute::Cn
        } else if name.eq_ignore_ascii_case("mail") {
            Attribute::Mail
        } else {
            return Err(PlanError::UnsupportedAttribute);
        };
        Ok(Self { attribute, reverse })
    }

    fn value<'a>(self, row: &GalRow<'a>) -> Option<&'a str> {
        match self.attribute {
            Attribute::DisplayName => row.display_name,
            Attribute::Cn => row.cn,
            Attribute::Mail => row.mail,
        }
    }

    fn compare(self, left: Option<&str>, right: Option<&str>) -> Ordering {
        // RFC 2891 places absent values after all present values in forward order.
        let order = match (left, right) {
            (Some(a), Some(b)) => compare_text(a, b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if self.reverse {
            order.reverse()
        } else {
            order
        }
    }
}

fn compare_text(a: &str, b: &str) -> Ordering {
    a.chars()
        .flat_map(char::to_lowercase)
        .cmp(b.chars().flat_map(char::to_lowercase))
}

#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    /// Absolute, one-based offset (client content estimate zero).
    Offset(usize),
    /// First primary key at or beyond this literal in the requested direction.
    Assertion(&'a str),
}

#[derive(Clone, Copy, Debug)]
pub struct VlvRequest<'a> {
    pub sort_keys: &'a [SortKey],
    pub before_count: usize,
    pub after_count: usize,
    pub target: Target<'a>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct VlvPlan<'a> {
    pub content_count: usize,
    /// One-based target position, zero for an empty list. An assertion past
    /// the last key reports content_count + 1 and can return preceding DNs.
    pub list_offset: usize,
    pub dns: Vec<&'a str>,
}

fn valid_text(text: &str, limit: usize) -> bool {
    text.len() <= limit && !text.trim().is_empty() && !text.contains(char::is_control)
}

fn validate(viewer: Scope<'_>, request: VlvRequest<'_>) -> Result<SortKey, PlanError> {
    if viewer.tenant_id <= 0 {
        return Err(PlanError::InvalidTenant);
    }
    let segment = viewer.abp_segment.ok_or(PlanError::InvalidSegment)?;
    if !valid_text(segment, MAX_LITERAL_BYTES) || segment.trim() != segment || segment.contains('*')
    {
        return Err(PlanError::InvalidSegment);
    }
    let keys = request.sort_keys;
    if keys.len() > MAX_SORT_KEYS {
        return Err(PlanError::InvalidSortKeys);
    }
    let primary = *keys.first().ok_or(PlanError::InvalidSortKeys)?;
    for (index, key) in keys.iter().enumerate() {
        if keys
            .iter()
            .take(index)
            .any(|k| k.attribute == key.attribute)
        {
            return Err(PlanError::InvalidSortKeys);
        }
    }
    // Both sides and the target must fit even if the directory is empty.
    let window = request
        .before_count
        .checked_add(request.after_count)
        .and_then(|n| n.checked_add(1))
        .ok_or(PlanError::WindowTooLarge)?;
    if window > MAX_WINDOW {
        return Err(PlanError::WindowTooLarge);
    }
    match request.target {
        Target::Offset(n) if !(1..=MAX_CANDIDATES).contains(&n) => Err(PlanError::InvalidOffset),
        Target::Assertion(text) if !valid_text(text, MAX_LITERAL_BYTES) || text.contains('*') => {
            Err(PlanError::InvalidAssertion)
        }
        _ => Ok(primary),
    }
}

/// Never truncate the input to meet a budget. A partial snapshot would give
/// incorrect positions. Invalid visible rows fail the whole plan.
pub fn plan<'a>(
    viewer: Scope<'_>,
    request: VlvRequest<'_>,
    candidates: &[GalRow<'a>],
) -> Result<VlvPlan<'a>, PlanError> {
    let primary = validate(viewer, request)?;
    if candidates.len() > MAX_CANDIDATES {
        return Err(PlanError::TooManyCandidates);
    }
    let mut visible = Vec::new();
    for row in candidates {
        if row.hidden || row.scope != viewer {
            continue;
        }
        if !valid_text(row.dn, MAX_DN_BYTES)
            || request.sort_keys.iter().any(|key| {
                key.value(row)
                    .is_some_and(|value| !valid_text(value, MAX_LITERAL_BYTES))
            })
        {
            return Err(PlanError::InvalidRow);
        }
        visible.push(row);
    }
    let content_count = visible.len();
    if content_count == 0 {
        return Ok(VlvPlan {
            content_count,
            list_offset: 0,
            dns: Vec::new(),
        });
    }

    visible.sort_unstable_by_key(|row| row.dn);
    if visible.array_windows().any(|[a, b]| a.dn == b.dn) {
        return Err(PlanError::InvalidRow);
    }
    visible.sort_unstable_by(|a, b| {
        for key in request.sort_keys {
            let order = key.compare(key.value(a), key.value(b));
            if !order.is_eq() {
                return order;
            }
        }
        // Keep DN ties ascending even for reverse keys. Raw bytes settle case ties.
        compare_text(a.dn, b.dn).then_with(|| a.dn.cmp(b.dn))
    });

    let index = match request.target {
        Target::Offset(n) if n > content_count => return Err(PlanError::InvalidOffset),
        Target::Offset(n) => n.checked_sub(1).ok_or(PlanError::InvalidOffset)?,
        Target::Assertion(text) => {
            visible.partition_point(|row| primary.compare(primary.value(row), Some(text)).is_lt())
        }
    };
    let list_offset = index.checked_add(1).ok_or(PlanError::InvalidOffset)?;
    let start = index.saturating_sub(request.before_count);
    let end = list_offset
        .checked_add(request.after_count)
        .ok_or(PlanError::WindowTooLarge)?
        .min(content_count);
    let window = visible.get(start..end).ok_or(PlanError::InvalidOffset)?;
    Ok(VlvPlan {
        content_count,
        list_offset,
        dns: window.iter().map(|row| row.dn).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use PlanError::*;
    use Target::{Assertion, Offset};

    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("north"),
    };
    const ADA: GalRow<'static> = GalRow {
        scope: VIEWER,
        hidden: false,
        dn: "cn=ada",
        display_name: Some("Ada"),
        cn: Some("A"),
        mail: Some("z@example.test"),
    };
    const BOB: GalRow<'static> = GalRow {
        dn: "cn=bob",
        display_name: Some("Bob"),
        cn: Some("B"),
        mail: Some("a@example.test"),
        ..ADA
    };
    const ZOE: GalRow<'static> = GalRow {
        dn: "cn=zoe",
        display_name: Some("Zoe"),
        cn: Some("Z"),
        mail: None,
        ..ADA
    };
    const REQUEST: VlvRequest<'static> = VlvRequest {
        sort_keys: &[SortKey {
            attribute: Attribute::DisplayName,
            reverse: false,
        }],
        before_count: 0,
        after_count: 0,
        target: Offset(1),
    };

    #[test]
    fn scope_is_required_even_for_an_empty_search() {
        for tenant_id in [0, -1] {
            let viewer = Scope {
                tenant_id,
                ..VIEWER
            };
            assert_eq!(plan(viewer, REQUEST, &[]), Err(InvalidTenant));
        }
        let long = "x".repeat(MAX_LITERAL_BYTES + 1);
        for abp_segment in [
            None,
            Some(""),
            Some("north "),
            Some("a*b"),
            Some("a\nb"),
            Some(&long),
        ] {
            let viewer = Scope {
                abp_segment,
                ..VIEWER
            };
            assert_eq!(plan(viewer, REQUEST, &[]), Err(InvalidSegment));
        }
    }

    #[test]
    fn invisible_rows_cannot_move_either_target_or_invalidate_the_plan() {
        let mut rows = vec![GalRow {
            hidden: true,
            dn: "",
            ..ADA
        }];
        for scope in [
            Scope {
                tenant_id: 8,
                ..VIEWER
            },
            Scope {
                abp_segment: None,
                ..VIEWER
            },
            Scope {
                abp_segment: Some("North"),
                ..VIEWER
            },
            Scope {
                abp_segment: Some("south"),
                ..VIEWER
            },
        ] {
            rows.push(GalRow { scope, ..ADA });
        }
        let denied = rows.clone();
        rows.extend([ZOE, BOB]);
        for target in [Offset(2), Assertion("c")] {
            let request = VlvRequest {
                target,
                before_count: 1,
                ..REQUEST
            };
            assert_eq!(
                plan(VIEWER, request, &denied),
                Ok(VlvPlan {
                    content_count: 0,
                    list_offset: 0,
                    dns: vec![],
                })
            );
            assert_eq!(
                plan(VIEWER, request, &rows),
                Ok(VlvPlan {
                    content_count: 2,
                    list_offset: 2,
                    dns: vec![BOB.dn, ZOE.dn],
                })
            );
        }
    }

    #[test]
    fn sort_keys_are_required_distinct_and_allowlisted() -> Result<(), PlanError> {
        for name in ["", "*", "mail ", "mail;binary", "memberOf", "hidden", "dn"] {
            assert_eq!(SortKey::new(name, false), Err(UnsupportedAttribute));
        }
        let same = [SortKey::new("CN", true)?, SortKey::new("cn", false)?];
        let many = [same[0]; MAX_SORT_KEYS + 1];
        for sort_keys in [&[][..], &same[..], &many[..]] {
            assert_eq!(
                plan(
                    VIEWER,
                    VlvRequest {
                        sort_keys,
                        ..REQUEST
                    },
                    &[]
                ),
                Err(InvalidSortKeys)
            );
        }
        Ok(())
    }

    #[test]
    fn primary_assertion_finds_first_tie_in_multi_key_order() -> Result<(), PlanError> {
        let keys = [
            SortKey::new("dISPLAYnAME", false)?,
            SortKey::new("Cn", true)?,
            SortKey::new("MAIL", false)?,
        ];
        let request = VlvRequest {
            sort_keys: &keys,
            target: Assertion("éVA"),
            after_count: 3,
            ..REQUEST
        };
        let first = GalRow {
            display_name: Some("Éva"),
            ..BOB
        };
        let last = GalRow {
            display_name: Some("éVA"),
            dn: "cn=Z",
            ..ADA
        };
        let middle = GalRow { dn: "cn=a", ..last };
        let mut rows = [last, ADA, first, middle];
        for _ in 0..2 {
            assert_eq!(
                plan(VIEWER, request, &rows)?,
                VlvPlan {
                    content_count: 4,
                    list_offset: 2,
                    dns: vec![first.dn, middle.dn, last.dn],
                }
            );
            rows.reverse();
        }
        Ok(())
    }

    #[test]
    fn reverse_assertion_and_absent_values_follow_the_same_order() -> Result<(), PlanError> {
        let rows = [ADA, BOB, ZOE];
        for (reverse, expected) in [
            (false, [BOB.dn, ADA.dn, ZOE.dn]),
            (true, [ZOE.dn, ADA.dn, BOB.dn]),
        ] {
            let keys = [SortKey::new("mail", reverse)?];
            let request = VlvRequest {
                sort_keys: &keys,
                after_count: 2,
                ..REQUEST
            };
            assert_eq!(plan(VIEWER, request, &rows)?.dns, expected);
            let request = VlvRequest {
                target: Assertion("M"),
                after_count: 0,
                ..request
            };
            let result = plan(VIEWER, request, &rows)?;
            assert_eq!(result.list_offset, if reverse { 3 } else { 2 });
            assert_eq!(result.dns, [if reverse { BOB.dn } else { ADA.dn }]);
        }
        Ok(())
    }

    #[test]
    fn windows_clip_at_both_edges_without_shifting_the_target() -> Result<(), PlanError> {
        for (target, list_offset, dns) in [
            (Offset(1), 1, vec![ADA.dn, BOB.dn]),
            (Assertion("a"), 1, vec![ADA.dn, BOB.dn]),
            (Offset(2), 2, vec![ADA.dn, BOB.dn, ZOE.dn]),
            (Offset(3), 3, vec![BOB.dn, ZOE.dn]),
            (Assertion("zz"), 4, vec![ZOE.dn]),
        ] {
            let request = VlvRequest {
                target,
                before_count: 1,
                after_count: 1,
                ..REQUEST
            };
            assert_eq!(
                plan(VIEWER, request, &[ZOE, ADA, BOB])?,
                VlvPlan {
                    content_count: 3,
                    list_offset,
                    dns,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_targets_and_overflow_before_slicing() {
        for target in [Offset(0), Offset(2), Offset(usize::MAX)] {
            assert_eq!(
                plan(VIEWER, VlvRequest { target, ..REQUEST }, &[ADA]),
                Err(InvalidOffset)
            );
        }
        let long = "é".repeat(MAX_LITERAL_BYTES / 2 + 1);
        for text in ["", " ", "a\0b", "a*b", &long] {
            let request = VlvRequest {
                target: Assertion(text),
                ..REQUEST
            };
            assert_eq!(plan(VIEWER, request, &[]), Err(InvalidAssertion));
        }
        for (before_count, after_count) in [
            (MAX_WINDOW, 0),
            (1, MAX_WINDOW - 1),
            (usize::MAX, 1),
            (0, usize::MAX),
        ] {
            let request = VlvRequest {
                before_count,
                after_count,
                ..REQUEST
            };
            assert_eq!(plan(VIEWER, request, &[]), Err(WindowTooLarge));
        }
    }

    #[test]
    fn last_full_window_preserves_the_complete_visible_count() -> Result<(), PlanError> {
        let dns: Vec<_> = (0..MAX_CANDIDATES).map(|i| format!("cn={i:05}")).collect();
        let rows: Vec<_> = dns.iter().rev().map(|dn| GalRow { dn, ..ADA }).collect();
        let request = VlvRequest {
            target: Offset(MAX_CANDIDATES),
            before_count: MAX_WINDOW - 1,
            ..REQUEST
        };
        let result = plan(VIEWER, request, &rows)?;
        assert_eq!(result.content_count, MAX_CANDIDATES);
        assert_eq!(result.list_offset, MAX_CANDIDATES);
        assert_eq!(result.dns, dns[MAX_CANDIDATES - MAX_WINDOW..]);
        Ok(())
    }

    #[test]
    fn rejects_incomplete_or_ambiguous_snapshots() {
        let long = "d".repeat(MAX_DN_BYTES + 1);
        for row in [
            GalRow { dn: &long, ..BOB },
            GalRow {
                dn: "cn=\nb",
                ..BOB
            },
            GalRow {
                display_name: Some(&long),
                ..BOB
            },
            GalRow { dn: ADA.dn, ..BOB },
        ] {
            assert_eq!(plan(VIEWER, REQUEST, &[ADA, row]), Err(InvalidRow));
        }
        let rows = vec![ADA; MAX_CANDIDATES + 1];
        assert_eq!(plan(VIEWER, REQUEST, &rows), Err(TooManyCandidates));
    }
}
