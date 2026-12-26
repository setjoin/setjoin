//! Admission for one resolved, strictly decoded `Email/query` argument object.
//! Run before either HTTP classifier can replace an invalid limit. Execution
//! still requires the same live read capability and a supported query shape.
#![forbid(unsafe_code)]

use serde_json::Value;

pub const MAX_FILTER_DEPTH: usize = 8;
pub const MAX_CLAUSES: usize = 64;
pub const MAX_SORT_KEYS: usize = 4;
pub const MAX_TERM_BYTES: usize = 1024;
pub const MAX_LIMIT: i32 = 256;
pub const MAX_READABLE_MAILBOXES: usize = 4096;

/// Supply only from current server-side authorization for this actor.
/// The account is the physical mailbox covered by the read capability.
/// JMAP mailbox IDs are tags readable within that account. Pass None if
/// account-wide reads are unavailable, even if some tags are visible.
pub struct ReadableAccount<'a> {
    pub tenant_id: i64,
    pub account_id: i64,
    pub readable_mailbox_ids: &'a [i64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    pub position: i32,
    pub limit: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryError {
    Unavailable,
    UnresolvedReference,
    InvalidLimit,
    InvalidPosition,
    InvalidFilter,
    FilterTooDeep,
    TooManyClauses,
    InvalidText,
    InvalidSort,
    TooManySortKeys,
}

/// Compare the request's account selector with the authenticated tenant and
/// independently resolved grant before returning any query diagnostics.
pub fn validate(
    tenant_id: i64,
    access: Option<ReadableAccount<'_>>,
    args: &Value,
) -> Result<Page, QueryError> {
    let access = access.ok_or(QueryError::Unavailable)?;
    let ids = access.readable_mailbox_ids;
    if tenant_id <= 0
        || tenant_id != access.tenant_id
        || args.get("#accountId").is_some()
        || args.get("accountId").and_then(id) != Some(access.account_id)
        || ids.is_empty()
        || ids.len() > MAX_READABLE_MAILBOXES
        || ids.iter().any(|&n| n <= 0)
    {
        return Err(QueryError::Unavailable);
    }

    // Check arithmetic up front. Withhold diagnostics until the bounded
    // walk has checked every mailbox, including those on later branches.
    let page = check_page(args);
    let mut budget = FilterBudget {
        remaining: MAX_CLAUSES,
        predicate_error: None,
    };
    if let Some(filter) = args.get("filter").filter(|v| !v.is_null()) {
        budget.visit(filter, ids, MAX_FILTER_DEPTH)?;
    }
    if ["#filter", "#sort", "#position", "#limit"]
        .iter()
        .any(|key| args.get(*key).is_some())
    {
        return Err(QueryError::UnresolvedReference);
    }
    let page = page?;
    if let Some(error) = budget.predicate_error {
        return Err(error);
    }
    if let Some(sort) = args.get("sort").filter(|v| !v.is_null()) {
        check_sort(sort)?;
    }
    Ok(page)
}

fn check_page(args: &Value) -> Result<Page, QueryError> {
    let limit = match args.get("limit") {
        None => 50,
        Some(n) => integer(n)
            .filter(|n| (1..=MAX_LIMIT).contains(n))
            .ok_or(QueryError::InvalidLimit)?,
    };
    let position = match args.get("position") {
        None => 0,
        Some(n) => integer(n)
            .filter(|&n| n >= 0)
            .ok_or(QueryError::InvalidPosition)?,
    };
    position
        .checked_add(limit)
        .ok_or(QueryError::InvalidPosition)?;
    Ok(Page { position, limit })
}

fn integer(value: &Value) -> Option<i32> {
    i32::try_from(value.as_i64()?).ok()
}

fn id(value: &Value) -> Option<i64> {
    let s = value.as_str()?;
    if s.len() > 19 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn check_mailbox(value: &Value, ids: &[i64]) -> Result<(), QueryError> {
    if id(value).is_some_and(|n| ids.contains(&n)) {
        Ok(())
    } else {
        Err(QueryError::Unavailable)
    }
}

struct FilterBudget {
    remaining: usize,
    predicate_error: Option<QueryError>,
}

impl FilterBudget {
    fn charge(&mut self, count: usize) -> Result<(), QueryError> {
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or(QueryError::TooManyClauses)?;
        Ok(())
    }

    // The root occupies one level. Charge every operator and predicate across
    // all branches, including each exclusion in a mailbox list. The fixed depth
    // bounds the call stack even for a preconstructed adversarial Value.
    fn visit(&mut self, filter: &Value, ids: &[i64], depth: usize) -> Result<(), QueryError> {
        let next = depth.checked_sub(1).ok_or(QueryError::FilterTooDeep)?;
        let fields = filter.as_object().ok_or(QueryError::InvalidFilter)?;
        if let Some(operator) = fields.get("operator") {
            self.charge(1)?;
            let children = fields
                .get("conditions")
                .and_then(Value::as_array)
                .ok_or(QueryError::InvalidFilter)?;
            if fields.len() != 2
                || children.is_empty()
                || !matches!(operator.as_str(), Some("AND" | "OR" | "NOT"))
            {
                return Err(QueryError::InvalidFilter);
            }
            if children.len() > self.remaining {
                return Err(QueryError::TooManyClauses);
            }
            for child in children {
                self.visit(child, ids, next)?;
            }
            return Ok(());
        }

        // An empty condition matches everything, but still consumes a clause.
        self.charge(fields.len().max(1))?;
        for (key, value) in fields {
            match key.as_str() {
                "inMailbox" => check_mailbox(value, ids)?,
                "inMailboxOtherThan" => {
                    let excluded = value
                        .as_array()
                        .filter(|a| !a.is_empty())
                        .ok_or(QueryError::InvalidFilter)?;
                    self.charge(excluded.len())?;
                    for mailbox in excluded {
                        check_mailbox(mailbox, ids)?;
                    }
                }
                name if self.predicate_error.is_none() => {
                    self.predicate_error = check_predicate(name, value).err();
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn check_predicate(name: &str, value: &Value) -> Result<(), QueryError> {
    match name {
        "text"
        | "from"
        | "to"
        | "cc"
        | "bcc"
        | "subject"
        | "body"
        | "before"
        | "after"
        | "hasKeyword"
        | "notKeyword"
        | "allInThreadHaveKeyword"
        | "someInThreadHaveKeyword"
        | "noneInThreadHaveKeyword" => check_text(value)?,
        "inAllMail" | "inArchive" | "hasAttachment" if value.is_boolean() => {}
        "focus" if matches!(value.as_str(), Some("focused" | "other")) => {}
        "minSize" | "maxSize" if value.as_i64().is_some_and(|n| n >= 0) => {}
        _ => return Err(QueryError::InvalidFilter),
    }
    Ok(())
}

fn check_text(value: &Value) -> Result<(), QueryError> {
    let text = value.as_str().ok_or(QueryError::InvalidText)?;
    if text.len() > MAX_TERM_BYTES || text.trim().is_empty() || text.chars().any(forbidden) {
        return Err(QueryError::InvalidText);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn check_sort(sort: &Value) -> Result<(), QueryError> {
    let keys = sort.as_array().ok_or(QueryError::InvalidSort)?;
    if keys.len() > MAX_SORT_KEYS {
        return Err(QueryError::TooManySortKeys);
    }
    for key in keys {
        let fields = key.as_object().ok_or(QueryError::InvalidSort)?;
        if !matches!(
            fields.get("property").and_then(Value::as_str),
            Some("receivedAt" | "sentAt" | "size" | "subject" | "from")
        ) || fields.len() > 2
            || (fields.len() == 2 && !fields.get("isAscending").is_some_and(Value::is_boolean))
        {
            return Err(QueryError::InvalidSort);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn access(ids: &[i64]) -> ReadableAccount<'_> {
        ReadableAccount {
            tenant_id: 7,
            account_id: 12,
            readable_mailbox_ids: ids,
        }
    }

    fn check(args: Value) -> Result<Page, QueryError> {
        validate(7, Some(access(&[77, 83])), &args)
    }

    fn filter(value: Value) -> Result<Page, QueryError> {
        check(json!({"accountId":"12", "filter":value}))
    }

    #[test]
    fn scope_and_read_binding_precede_diagnostics() {
        let args = json!({"accountId":"12", "limit":0, "sort":false, "filter":42});
        let denied = Err(QueryError::Unavailable);
        assert_eq!(validate(7, None, &args), denied);
        assert_eq!(validate(8, Some(access(&[77])), &args), denied);
        for tenant_id in [0, -1] {
            let grant = ReadableAccount {
                tenant_id,
                ..access(&[77])
            };
            assert_eq!(validate(tenant_id, Some(grant), &args), denied);
        }
        for ids in [&[][..], &[0], &[77, -1], &[77; MAX_READABLE_MAILBOXES + 1]] {
            assert_eq!(validate(7, Some(access(ids)), &args), denied);
        }
        for account in [
            json!("13"),
            json!(12),
            json!("+12"),
            json!("012"),
            Value::Null,
        ] {
            assert_eq!(check(json!({"accountId":account, "limit":0})), denied);
        }
        assert_eq!(check(json!({})), denied);
    }

    #[test]
    fn every_branch_and_excluded_mailbox_requires_read_access() {
        let nested = |id: Value| {
            json!({"operator":"OR", "conditions":[
                {"inMailbox":"77", "hasKeyword":"$seen"},
                {"operator":"NOT", "conditions":[{"inMailboxOtherThan":["77", id]}]}
            ]})
        };
        assert!(filter(nested(json!("83"))).is_ok());
        for id in [
            json!("12"),
            json!("84"),
            json!("083"),
            json!("0"),
            json!(83),
            json!("9223372036854775808"),
            json!("83\u{200b}"),
        ] {
            assert_eq!(filter(nested(id.clone())), Err(QueryError::Unavailable));
            assert_eq!(
                filter(json!({"inMailbox":id})),
                Err(QueryError::Unavailable)
            );
        }
    }

    #[test]
    fn later_mailbox_denial_precedes_other_diagnostics() {
        let args = json!({"accountId":"12", "filter":{"operator":"AND","conditions":[
            {"text":"bad\nterm"}, {"inMailbox":"84"}
        ]}});
        assert_eq!(check(args.clone()), Err(QueryError::Unavailable));
        let mut invalid_page = args;
        invalid_page["position"] = json!(i64::MAX);
        assert_eq!(check(invalid_page), Err(QueryError::Unavailable));
    }

    #[test]
    fn unresolved_references_cannot_bypass_checked_arguments() {
        for key in ["#filter", "#limit", "#position", "#sort"] {
            let args = json!({"accountId":"12", (key):{"resultOf":"previous"}});
            assert_eq!(check(args), Err(QueryError::UnresolvedReference));
        }
        assert_eq!(
            check(json!({"accountId":"12","#accountId":{}})),
            Err(QueryError::Unavailable)
        );
    }

    #[test]
    fn limit_and_exclusive_page_end_are_checked_without_clamping() {
        assert_eq!(
            check(json!({"accountId":"12"})),
            Ok(Page {
                position: 0,
                limit: 50
            })
        );
        let last = i32::MAX - MAX_LIMIT;
        assert_eq!(
            check(json!({"accountId":"12","position":last,"limit":MAX_LIMIT})),
            Ok(Page {
                position: last,
                limit: MAX_LIMIT
            })
        );
        for limit in [
            json!(0),
            json!(-1),
            json!(MAX_LIMIT + 1),
            json!(u64::MAX),
            json!(1.5),
            json!("1"),
            Value::Null,
        ] {
            assert_eq!(
                check(json!({"accountId":"12","limit":limit})),
                Err(QueryError::InvalidLimit)
            );
        }
        for position in [
            json!(-1),
            json!(last + 1),
            json!(i32::MAX),
            json!(i64::MAX),
            json!(u64::MAX),
            json!("0"),
            Value::Null,
        ] {
            assert_eq!(
                check(json!({"accountId":"12","limit":MAX_LIMIT,"position":position})),
                Err(QueryError::InvalidPosition)
            );
        }
    }

    #[test]
    fn nesting_counts_the_root_and_leaf() {
        let mut node = json!({"subject":"résumé"});
        for _ in 1..MAX_FILTER_DEPTH {
            node = json!({"operator":"NOT", "conditions":[node]});
        }
        assert!(filter(node.clone()).is_ok());
        assert_eq!(
            filter(json!({"operator":"AND","conditions":[node]})),
            Err(QueryError::FilterTooDeep)
        );
    }

    #[test]
    fn clauses_are_shared_by_operators_siblings_fields_and_lists() {
        let branch = json!({"operator":"OR", "conditions":
            vec![json!({"text":"ok"}); MAX_CLAUSES - 4]});
        let tree = |tail: Value| json!({"operator":"AND","conditions":[branch, tail]});
        assert!(filter(tree(json!({"inMailbox":"77","inAllMail":true}))).is_ok());
        assert_eq!(
            filter(tree(
                json!({"inMailbox":"77","inAllMail":true,"focus":"other"})
            )),
            Err(QueryError::TooManyClauses)
        );
        assert_eq!(
            filter(json!({"inMailboxOtherThan":vec!["77"; MAX_CLAUSES]})),
            Err(QueryError::TooManyClauses)
        );
        assert_eq!(
            filter(json!({"operator":"OR","conditions":vec![json!({}); MAX_CLAUSES]})),
            Err(QueryError::TooManyClauses)
        );
    }

    #[test]
    fn malformed_or_ambiguous_filters_fail_closed() {
        for node in [
            json!([]),
            json!({"operator":"AND"}),
            json!({"conditions":[{}]}),
            json!({"operator":"OR","conditions":[]}),
            json!({"operator":"XOR","conditions":[{}]}),
            json!({"operator":"AND","conditions":[{}],"inMailbox":"84"}),
            json!({"inAllMail":"true"}),
            json!({"inMailboxOtherThan":[]}),
            json!({"unknown":{"inMailbox":"84"}}),
        ] {
            assert_eq!(filter(node), Err(QueryError::InvalidFilter));
        }
    }

    #[test]
    fn sort_count_is_checked_before_comparators() {
        let key = json!({"property":"receivedAt","isAscending":false});
        let sort = |keys: Value| check(json!({"accountId":"12","sort":keys}));
        assert!(sort(json!([])).is_ok());
        assert!(sort(json!(vec![key; MAX_SORT_KEYS])).is_ok());
        assert_eq!(
            sort(json!(vec![Value::Null; MAX_SORT_KEYS + 1])),
            Err(QueryError::TooManySortKeys)
        );
        for keys in [
            json!({}),
            json!([{}]),
            json!([{"property":"from\u{202e}"}]),
            json!([{"property":"size","isAscending":"true"}]),
            json!([{"property":"subject","extra":true}]),
        ] {
            assert_eq!(sort(keys), Err(QueryError::InvalidSort));
        }
    }

    #[test]
    fn text_is_bounded_in_bytes_and_diagnostics_omit_input() {
        let term = "é".repeat(MAX_TERM_BYTES / 2);
        assert!(filter(json!({"text":term})).is_ok());
        assert_eq!(
            filter(json!({"text":format!("{term}a")})),
            Err(QueryError::InvalidText)
        );
        for bad in "\0\t\n\r\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{180e}\u{200b}\u{200c}\u{200d}\
                    \u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2060}\u{2066}\u{2069}\u{feff}\
                    \u{e0001}\u{e007f}\u{e0100}"
            .chars()
        {
            let result = filter(json!({"operator":"NOT","conditions":[
                {"body":format!("private{bad}term")}
            ]}));
            assert_eq!(result, Err(QueryError::InvalidText));
            assert_eq!(format!("{result:?}"), "Err(InvalidText)");
        }
        for term in [json!(""), json!("  "), json!({"text":"nested"})] {
            assert_eq!(filter(json!({"from":term})), Err(QueryError::InvalidText));
        }
    }
}
