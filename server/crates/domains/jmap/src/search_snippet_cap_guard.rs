//! Owner-only preflight and whole-result validation for `SearchSnippet/get`.
//! Prepare before looking up any messages. Execute the same resolved arguments
//! under the current mailbox read capability. Withhold the entire response
//! until the complete scoped read and result validation both succeed.
#![forbid(unsafe_code)]

use crate::email_query_budget_guard as query;
use serde_json::Value;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId};
use std::collections::HashSet;

/// Core maxObjectsInGet. Count the original array before any filtering.
pub const MAX_EMAIL_IDS: usize = 256;
pub const MAX_QUERY_TERMS: usize = 64;
pub const MAX_SNIPPET_BYTES: usize = 4096;
pub const MAX_HIGHLIGHTS: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub owner_id: ActorId,
}

/// Inclusive per-call limits. Bytes and marks are shared by the subject
/// and preview of one email, including the bytes of the markup itself.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_email_ids: usize,
    pub max_query_terms: usize,
    pub max_snippet_bytes: usize,
    pub max_highlights: usize,
}

/// Current server-side policy and readable JMAP tags for this enabled account.
pub struct Account<'a> {
    pub scope: Scope,
    pub limits: Limits,
    pub readable_mailbox_ids: &'a [i64],
}

/// Project scope from the stored message's owning mailbox. Never fill it
/// from the requested account. The text is untrusted even after ts_headline.
pub struct Snippet<'a> {
    pub scope: Scope,
    pub email_id: MessageId,
    pub subject: Option<&'a str>,
    pub preview: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidArguments,
    InvalidEmailIds,
    QueryTooComplex,
    InvalidSnippet,
    TooManyHighlights,
    TooManyBytes,
    Capacity,
}

/// Single-use reconciliation state. No query or message text is retained.
#[must_use = "validate the complete scoped result before publishing any snippets"]
pub struct Batch {
    scope: Scope,
    limits: Limits,
    pending: HashSet<MessageId>,
}

struct Admission {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox: MailboxId,
    guest: bool,
    impersonated: bool,
    agent: bool,
    owner: bool,
}

impl Admission {
    fn require_direct_user(&self, scope: Scope, now: i64) -> Result<(), Denial> {
        if now < 0
            || scope.tenant_id <= 0
            || self.domain != Some(scope.tenant_id)
            || self.user.1 == Generation(0)
            || self.user != self.mailbox_actor
            || self.user.0 != scope.owner_id
            || self.mailbox != scope.account_id
            || self.guest
            || self.impersonated
            || self.agent
            || !self.owner
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Use fresh sealed principals from the same admission and a strictly
/// decoded, reference-resolved argument object. Pass None on uncertain ACLs.
pub fn prepare(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    account: Option<&Account<'_>>,
    args: &Value,
    now: i64,
) -> Result<Batch, Denial> {
    let admission = Admission {
        domain: user.domain_id(),
        user: (user.user(), user.generation()),
        mailbox_actor: (mailbox.actor(), mailbox.generation()),
        mailbox: mailbox.mailbox(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
        agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        owner: mailbox.authority().is_owner(),
    };
    check(&admission, account, args, now)
}

fn check(
    admission: &Admission,
    account: Option<&Account<'_>>,
    args: &Value,
    now: i64,
) -> Result<Batch, Denial> {
    use Denial::*;
    let account = account.ok_or(Forbidden)?;
    let scope = account.scope;
    admission.require_direct_user(scope, now)?;
    let limits = account.limits;
    if !(1..=MAX_EMAIL_IDS).contains(&limits.max_email_ids)
        || !(1..=MAX_QUERY_TERMS).contains(&limits.max_query_terms)
        || !(1..=MAX_SNIPPET_BYTES).contains(&limits.max_snippet_bytes)
        || !(1..=MAX_HIGHLIGHTS).contains(&limits.max_highlights)
    {
        return Err(InvalidPolicy);
    }

    // Share Email/query's account, filter depth, clause, term byte and
    // mailbox ACL checks. Only the three resolved snippet fields may pass.
    let access = query::ReadableAccount {
        tenant_id: scope.tenant_id,
        account_id: scope.account_id.get(),
        readable_mailbox_ids: account.readable_mailbox_ids,
    };
    query::validate(scope.tenant_id, Some(access), args).map_err(|err| match err {
        query::QueryError::Unavailable => Forbidden,
        query::QueryError::FilterTooDeep | query::QueryError::TooManyClauses => QueryTooComplex,
        _ => InvalidArguments,
    })?;
    let fields = args.as_object().ok_or(InvalidArguments)?;
    if fields.len() != 3 {
        return Err(InvalidArguments);
    }
    let ids = fields
        .get("emailIds")
        .and_then(Value::as_array)
        .filter(|ids| !ids.is_empty() && ids.len() <= limits.max_email_ids)
        .ok_or(InvalidEmailIds)?;
    let filter = fields.get("filter").ok_or(InvalidArguments)?;
    check_terms(filter, limits.max_query_terms)?;

    let mut pending = HashSet::new();
    pending.try_reserve(ids.len()).map_err(|_| Capacity)?;
    for value in ids {
        let raw = value.as_str().ok_or(InvalidEmailIds)?;
        if raw.len() > 19 || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidEmailIds);
        }
        let id = MessageId::new(raw.parse().map_err(|_| InvalidEmailIds)?)
            .map_err(|_| InvalidEmailIds)?;
        if !pending.insert(id) {
            return Err(InvalidEmailIds);
        }
    }
    Ok(Batch {
        scope,
        limits,
        pending,
    })
}

// The reducer uses only top-level text/subject/body. Charge all supplied
// terms, including runs separated by punctuation without whitespace.
fn check_terms(filter: &Value, limit: usize) -> Result<(), Denial> {
    let mut remaining = limit;
    for name in ["text", "subject", "body"] {
        if let Some(text) = filter.get(name).and_then(Value::as_str) {
            let count = text
                .split(|c: char| !c.is_alphanumeric())
                .filter(|term| !term.is_empty())
                .count();
            if count == 0 {
                return Err(Denial::InvalidArguments);
            }
            remaining = remaining
                .checked_sub(count)
                .ok_or(Denial::QueryTooComplex)?;
        }
    }
    if remaining == limit {
        return Err(Denial::InvalidArguments);
    }
    Ok(())
}

impl Batch {
    /// Missing, duplicate, unexpected and foreign rows give the same denial.
    /// Check every binding before inspecting any text. Only validated fields
    /// may be emitted, as HTML fragments without further entity decoding.
    pub fn validate_result(mut self, rows: &[Snippet<'_>]) -> Result<(), Denial> {
        if rows.len() != self.pending.len() {
            return Err(Denial::Forbidden);
        }
        for row in rows {
            if row.scope != self.scope || !self.pending.remove(&row.email_id) {
                return Err(Denial::Forbidden);
            }
        }
        for row in rows {
            let mut bytes = self.limits.max_snippet_bytes;
            let mut marks = self.limits.max_highlights;
            for text in [row.subject, row.preview].into_iter().flatten() {
                bytes = bytes.checked_sub(text.len()).ok_or(Denial::TooManyBytes)?;
                check_markup(text, &mut marks)?;
            }
        }
        Ok(())
    }
}

// Accept only plain text and balanced, non-nested literal reducer marks.
// Reject entity references too, so encoded tags cannot become markup.
fn check_markup(mut text: &str, marks: &mut usize) -> Result<(), Denial> {
    use Denial::*;
    if text.chars().any(forbidden) {
        return Err(InvalidSnippet);
    }
    while let Some((plain, after)) = text.split_once('<') {
        let (hit, rest) = after
            .strip_prefix("mark>")
            .and_then(|tail| tail.split_once("</mark>"))
            .ok_or(InvalidSnippet)?;
        if plain.contains('>') || hit.trim().is_empty() || hit.contains(['<', '>']) {
            return Err(InvalidSnippet);
        }
        *marks = marks.checked_sub(1).ok_or(TooManyHighlights)?;
        text = rest;
    }
    if text.contains('>') {
        return Err(InvalidSnippet);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '&' | '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Denial::*;

    fn scope() -> Scope {
        Scope {
            tenant_id: 7,
            account_id: MailboxId::new(11).unwrap(),
            owner_id: ActorId::new(3).unwrap(),
        }
    }

    fn admission() -> Admission {
        let user = (scope().owner_id, Generation(9));
        Admission {
            domain: Some(7),
            user,
            mailbox_actor: user,
            mailbox: scope().account_id,
            guest: false,
            impersonated: false,
            agent: false,
            owner: true,
        }
    }

    fn account() -> Account<'static> {
        Account {
            scope: scope(),
            readable_mailbox_ids: &[23, 29],
            limits: Limits {
                max_email_ids: MAX_EMAIL_IDS,
                max_query_terms: MAX_QUERY_TERMS,
                max_snippet_bytes: MAX_SNIPPET_BYTES,
                max_highlights: MAX_HIGHLIGHTS,
            },
        }
    }

    fn args() -> Value {
        json!({"accountId":"11", "emailIds":["5"], "filter":{"text":"one"}})
    }

    fn batch(args: &Value) -> Result<Batch, Denial> {
        check(&admission(), Some(&account()), args, 0)
    }

    fn row(id: i64) -> Snippet<'static> {
        Snippet {
            scope: scope(),
            email_id: MessageId::new(id).unwrap(),
            subject: Some("<mark>one</mark>"),
            preview: None,
        }
    }

    fn validate(subject: &str, preview: &str) -> Result<(), Denial> {
        batch(&args())?.validate_result(&[Snippet {
            subject: Some(subject),
            preview: Some(preview),
            ..row(5)
        }])
    }

    #[test]
    fn refuses_unbound_ineligible_and_zero_generation_before_arguments() {
        let zero = (scope().owner_id, Generation(0));
        let other = (ActorId::new(4).unwrap(), Generation(9));
        for actor in [
            Admission {
                domain: None,
                ..admission()
            },
            Admission {
                domain: Some(6),
                ..admission()
            },
            Admission {
                guest: true,
                ..admission()
            },
            Admission {
                agent: true,
                ..admission()
            },
            Admission {
                impersonated: true,
                ..admission()
            },
            Admission {
                owner: false,
                ..admission()
            },
            Admission {
                user: zero,
                mailbox_actor: zero,
                ..admission()
            },
            Admission {
                mailbox_actor: (scope().owner_id, Generation(8)),
                ..admission()
            },
            Admission {
                mailbox_actor: other,
                ..admission()
            },
            Admission {
                user: other,
                mailbox_actor: other,
                ..admission()
            },
            Admission {
                mailbox: MailboxId::new(12).unwrap(),
                ..admission()
            },
        ] {
            assert_eq!(
                check(&actor, Some(&account()), &Value::Null, 0).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(check(&admission(), None, &args(), 0).err(), Some(Forbidden));
        assert_eq!(
            check(&admission(), Some(&account()), &args(), -1).err(),
            Some(Forbidden)
        );
        let mut invalid = account();
        invalid.scope.tenant_id = 0;
        let actor = Admission {
            domain: Some(0),
            ..admission()
        };
        assert_eq!(
            check(&actor, Some(&invalid), &args(), 0).err(),
            Some(Forbidden)
        );
    }

    #[test]
    fn rejects_invalid_policy_instead_of_clamping() {
        let limits = account().limits;
        for bad in [0, usize::MAX] {
            for limits in [
                Limits {
                    max_email_ids: bad,
                    ..limits
                },
                Limits {
                    max_query_terms: bad,
                    ..limits
                },
                Limits {
                    max_snippet_bytes: bad,
                    ..limits
                },
                Limits {
                    max_highlights: bad,
                    ..limits
                },
            ] {
                let live = Account {
                    limits,
                    ..account()
                };
                assert_eq!(
                    check(&admission(), Some(&live), &args(), 0).err(),
                    Some(InvalidPolicy)
                );
            }
        }
    }

    #[test]
    fn validates_the_original_array_and_canonical_ids() {
        let mut request = args();
        let ids: Vec<_> = (1..=MAX_EMAIL_IDS).map(|i| i.to_string()).collect();
        request["emailIds"] = json!(ids);
        assert!(batch(&request).is_ok());
        let mut live = account();
        live.limits.max_email_ids = MAX_EMAIL_IDS - 1;
        assert_eq!(
            check(&admission(), Some(&live), &request, 0).err(),
            Some(InvalidEmailIds)
        );
        for invalid in [
            Value::Null,
            json!([]),
            json!([5]),
            json!(["5", "5"]),
            json!(["0"]),
            json!(["05"]),
            json!(["+5"]),
            json!(["-1"]),
            json!(["11:5"]),
            json!(["9223372036854775808"]),
            json!(["5\u{fe0f}"]),
            json!(vec!["5"; MAX_EMAIL_IDS + 1]),
        ] {
            request["emailIds"] = invalid;
            assert_eq!(batch(&request).err(), Some(InvalidEmailIds));
        }
        request["emailIds"] = json!(["9223372036854775807"]);
        assert!(batch(&request).is_ok());
        request["#emailIds"] = json!({});
        assert_eq!(batch(&request).err(), Some(InvalidArguments));
    }

    #[test]
    fn account_and_filter_mailbox_must_both_be_readable() {
        let mut request = args();
        request["filter"]["inMailbox"] = json!("23");
        assert!(batch(&request).is_ok());
        request["filter"]["inMailboxOtherThan"] = json!(["29", "30"]);
        assert_eq!(batch(&request).err(), Some(Forbidden));
        for invalid in [json!("12"), json!(11), json!("011"), json!("11\u{200b}")] {
            let mut request = args();
            request["accountId"] = invalid;
            assert_eq!(batch(&request).err(), Some(Forbidden));
        }
    }

    #[test]
    fn bounds_query_shape_term_bytes_and_total_terms() {
        let mut request = args();
        let terms = vec!["one"; MAX_QUERY_TERMS - 1].join(",");
        request["filter"] = json!({"subject":terms, "body":"two"});
        assert!(batch(&request).is_ok());
        request["filter"]["text"] = json!("three");
        assert_eq!(batch(&request).err(), Some(QueryTooComplex));
        request["filter"] =
            json!({"operator":"OR","conditions":vec![json!({}); query::MAX_CLAUSES]});
        assert_eq!(batch(&request).err(), Some(QueryTooComplex));
        let mut deep = json!({"text":"one"});
        for _ in 0..query::MAX_FILTER_DEPTH {
            deep = json!({"operator":"NOT","conditions":[deep]});
        }
        request["filter"] = deep;
        assert_eq!(batch(&request).err(), Some(QueryTooComplex));
        for invalid in [
            Value::Null,
            json!({}),
            json!({"text":"   "}),
            json!({"body":"---"}),
            json!({"text":"a".repeat(query::MAX_TERM_BYTES + 1)}),
            json!({"text":"ok","unknown":true}),
        ] {
            request["filter"] = invalid;
            assert_eq!(batch(&request).err(), Some(InvalidArguments));
        }
    }

    #[test]
    fn reconciles_every_row_before_reading_any_text() {
        let mut request = args();
        request["emailIds"] = json!(["5", "6"]);
        let read = |rows: &[Snippet<'_>]| batch(&request)?.validate_result(rows);
        assert_eq!(read(&[row(6), row(5)]), Ok(()));
        assert_eq!(read(&[row(5)]), Err(Forbidden));
        assert_eq!(read(&[row(5), row(5)]), Err(Forbidden));
        assert_eq!(read(&[row(5), row(7)]), Err(Forbidden));
        for foreign in [
            Scope {
                tenant_id: 8,
                ..scope()
            },
            Scope {
                account_id: MailboxId::new(12).unwrap(),
                ..scope()
            },
            Scope {
                owner_id: ActorId::new(4).unwrap(),
                ..scope()
            },
        ] {
            let bad = Snippet {
                subject: Some("<bad>"),
                ..row(5)
            };
            let other = Snippet {
                scope: foreign,
                ..row(6)
            };
            assert_eq!(read(&[bad, other]), Err(Forbidden));
        }
    }

    #[test]
    fn lower_policy_applies_to_terms_and_each_email_independently() {
        let mut live = account();
        live.limits.max_query_terms = 1;
        live.limits.max_highlights = 1;
        let mut request = args();
        request["emailIds"] = json!(["5", "6"]);
        let read = |rows: &[Snippet<'_>]| {
            check(&admission(), Some(&live), &request, 0)?.validate_result(rows)
        };
        assert_eq!(read(&[row(5), row(6)]), Ok(()));
        let extra = Snippet {
            preview: Some("a <mark>second</mark> hit"),
            ..row(6)
        };
        assert_eq!(read(&[row(5), extra]), Err(TooManyHighlights));
        request["filter"]["text"] = json!("one two");
        assert_eq!(
            check(&admission(), Some(&live), &request, 0).err(),
            Some(QueryTooComplex)
        );
    }

    #[test]
    fn charges_utf8_markup_and_both_fields_against_inclusive_limits() {
        let text = "\u{e9}".repeat(MAX_SNIPPET_BYTES / 2);
        assert_eq!(validate(&text, ""), Ok(()));
        assert_eq!(validate(&text, "x"), Err(TooManyBytes));
        let mark = "<mark>x</mark>";
        let hits = mark.repeat(MAX_HIGHLIGHTS - 1);
        assert_eq!(validate(&hits, mark), Ok(()));
        assert_eq!(validate(&hits, &mark.repeat(2)), Err(TooManyHighlights));
        let mut live = account();
        live.limits.max_highlights = 1;
        live.limits.max_snippet_bytes = mark.len();
        let read = |preview| {
            check(&admission(), Some(&live), &args(), 0)?.validate_result(&[Snippet {
                subject: Some(mark),
                preview,
                ..row(5)
            }])
        };
        assert_eq!(read(None), Ok(()));
        assert_eq!(read(Some("x")), Err(TooManyBytes));
    }

    #[test]
    fn permits_only_literal_balanced_highlights_and_redacts_failures() {
        assert_eq!(validate("a <mark>one</mark> b", "<mark>two</mark>"), Ok(()));
        for bad in [
            "<script>alert(1)</script>",
            "<mark><img src=x onerror=alert(1)></mark>",
            "<mark onclick=x>one</mark>",
            "<MARK>one</MARK>",
            "&lt;img&gt;",
            "<mark>one<mark>two</mark></mark>",
            "<mark>one",
            "</mark>",
            "<mark> </mark>",
            "<mark>one</mark><",
            "&#60;svg&#62;",
        ] {
            let result = validate("private subject", &format!("private body {bad}"));
            assert_eq!(result, Err(InvalidSnippet));
            assert_eq!(format!("{result:?}"), "Err(InvalidSnippet)");
        }
        assert_eq!(validate("<mark>one", "two</mark>"), Err(InvalidSnippet));
    }

    #[test]
    fn refuses_controls_bidi_fillers_and_selectors_in_both_directions() {
        for c in "\0\t\r\n\u{7f}\u{85}\u{34f}\u{61c}\u{115f}\u{1160}\u{200b}\u{2028}\
                  \u{202e}\u{2066}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e0fff}"
            .chars()
        {
            let text = format!("a{c}b");
            let mut request = args();
            request["filter"]["text"] = json!(text);
            assert_eq!(batch(&request).err(), Some(InvalidArguments));
            assert_eq!(validate(&text, ""), Err(InvalidSnippet));
            assert_eq!(validate("", &text), Err(InvalidSnippet));
        }
    }
}
