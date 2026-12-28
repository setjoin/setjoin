//! Direct-owner preflight for one complete, transport-validated JMAP batch.
//! Use fresh principals and independent live evidence for each request. Dispatch
//! still checks method entitlements, resolves references against successful
//! responses and rechecks authority and state under the writer's lock.
#![forbid(unsafe_code)]

pub use crate::email_query_budget_guard::MAX_FILTER_DEPTH;
use crate::http::ws_request::Call;
pub use crate::jmap_query_changes_cap_guard::Binding;
use serde_json::{Map, Value};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::{
    ids::{ActorId, Generation, MailboxId},
    json::{parse_json, Object},
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::HashMap, fmt};

/// Match the Core maxCallsInRequest advertised by both transports.
pub const MAX_CALLS_IN_REQUEST: usize = 32;
const MAX_STATE_BYTES: usize = 256;
const STATE_FIELDS: [&str; 4] = [
    "sinceState",
    "sinceQueryState",
    "ifInState",
    "ifFromInState",
];
type Arguments = Map<String, Value>;

/// Internal diagnostics only. Keep request data out of errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    TooManyCalls,
    InvalidCall,
    DuplicateCallId,
    InvalidReference,
    InvalidFilter,
    FilterTooDeep,
    InvalidState,
    StaleState,
}

/// Project sealed principals from the same admission. Delegated access
/// cannot establish direct ownership, even with write permission.
pub struct Proof {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
}

impl Proof {
    pub fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            tenant: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
        }
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || self.tenant != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// One unexpired, server-issued token for this method and call. Pin the exact
/// opaque token bytes and its revision from the scoped issuer record, never
/// from client arguments. For queryChanges also match the original query.
/// The journal bounds come from the current snapshot and are inclusive.
#[derive(Clone, Copy)]
pub struct StateFence<'a> {
    pub binding: Binding,
    pub call_id: &'a str,
    pub method: &'a str,
    pub token_sha256: [u8; 32],
    pub issued_revision: i64,
    pub oldest_revision: i64,
    pub current_revision: i64,
}

impl fmt::Debug for StateFence<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateFence([redacted])")
    }
}

/// Supply one fence per token-bearing call in request order. Omit the whole
/// live snapshot on revocation, disabled access or uncertain ownership.
pub struct Live<'a> {
    pub binding: Binding,
    pub states: &'a [StateFence<'a>],
}

/// Check every call before dispatch. An explicit empty call list is a no-op.
pub fn validate(proof: &Proof, live: Option<Live<'_>>, calls: &[Call]) -> Result<(), Denial> {
    let live = live.ok_or(Denial::Forbidden)?;
    proof.authorize(live.binding)?;
    if calls.len() > MAX_CALLS_IN_REQUEST {
        return Err(Denial::TooManyCalls);
    }
    let account = live.binding.account_id.decimal();
    let mut states = live.states.iter();
    let mut prior = HashMap::with_capacity(calls.len());
    for call in calls {
        if call.id.trim().is_empty() || call.name.trim().is_empty() {
            return Err(Denial::InvalidCall);
        }
        if prior.contains_key(call.id.as_str()) {
            return Err(Denial::DuplicateCallId);
        }
        let Object(args): Object<Arguments> =
            parse_json(call.args.get().as_bytes()).map_err(|_| Denial::InvalidCall)?;
        check_account(&call.name, &args, &account)?;
        check_references(&args, &prior)?;
        if let Some(filter) = args.get("filter").filter(|value| !value.is_null()) {
            check_filter(filter, MAX_FILTER_DEPTH)?;
        }
        if let Some((token, exact)) = state_argument(&call.name, &args)? {
            let fence = states.next().ok_or(Denial::InvalidState)?;
            fence.check(live.binding, call, token, exact)?;
        }
        // Every edge strictly decreases the call index. No cycle, self-edge
        // or forward edge can pass, even through multiple earlier results.
        prior.insert(call.id.as_str(), call.name.as_str());
    }
    if states.next().is_some() {
        return Err(Denial::InvalidState);
    }
    Ok(())
}

fn check_account(method: &str, args: &Arguments, account: &str) -> Result<(), Denial> {
    for key in ["accountId", "fromAccountId", "toAccountId"] {
        let required = match method {
            "Core/echo" => false,
            "Blob/copy" => key != "accountId",
            _ => key == "accountId",
        };
        if (required || args.contains_key(key))
            && args.get(key).and_then(Value::as_str) != Some(account)
        {
            return Err(Denial::Forbidden);
        }
    }
    Ok(())
}

fn check_references(args: &Arguments, prior: &HashMap<&str, &str>) -> Result<(), Denial> {
    for (key, reference) in args {
        let Some(target) = key.strip_prefix('#') else {
            continue;
        };
        // A later substitution must never introduce an unchecked selector,
        // filter tree or state precondition.
        if matches!(target, "accountId" | "fromAccountId" | "toAccountId") {
            return Err(Denial::Forbidden);
        }
        if matches!(target, "" | "filter")
            || STATE_FIELDS.contains(&target)
            || target.starts_with('#')
            || args.contains_key(target)
        {
            return Err(Denial::InvalidReference);
        }
        let field = |name: &str| {
            reference
                .get(name)
                .and_then(Value::as_str)
                .ok_or(Denial::InvalidReference)
        };
        let source = field("resultOf")?;
        let name = field("name")?;
        let path = field("path")?;
        if prior.get(source).copied() != Some(name)
            || (!path.is_empty() && !path.starts_with('/'))
            || path
                .split('~')
                .skip(1)
                .any(|part| !part.starts_with(['0', '1']))
        {
            return Err(Denial::InvalidReference);
        }
    }
    Ok(())
}

// The root consumes one level. Bound recursion before descending into any
// branch. Each method's own filter validator still checks leaf predicates.
fn check_filter(filter: &Value, remaining: usize) -> Result<(), Denial> {
    let next = remaining.checked_sub(1).ok_or(Denial::FilterTooDeep)?;
    let fields = filter.as_object().ok_or(Denial::InvalidFilter)?;
    if !fields.contains_key("operator") && !fields.contains_key("conditions") {
        return Ok(());
    }
    let children = fields
        .get("conditions")
        .and_then(Value::as_array)
        .ok_or(Denial::InvalidFilter)?;
    if fields.len() != 2
        || children.is_empty()
        || !matches!(filter["operator"].as_str(), Some("AND" | "OR" | "NOT"))
    {
        return Err(Denial::InvalidFilter);
    }
    for child in children {
        check_filter(child, next)?;
    }
    Ok(())
}

fn state_argument<'a>(
    method: &str,
    args: &'a Arguments,
) -> Result<Option<(&'a str, bool)>, Denial> {
    let (key, exact) = match method.rsplit_once('/') {
        Some((_, "changes")) => ("sinceState", false),
        Some((_, "queryChanges")) => ("sinceQueryState", false),
        _ => ("ifInState", true),
    };
    if STATE_FIELDS
        .iter()
        .any(|&other| other != key && args.contains_key(other))
    {
        return Err(Denial::InvalidState);
    }
    if exact && !args.contains_key(key) {
        return Ok(None);
    }
    let token = args
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Denial::InvalidState)?;
    if !(1..=MAX_STATE_BYTES).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Denial::InvalidState);
    }
    Ok(Some((token, exact)))
}

impl StateFence<'_> {
    fn check(&self, binding: Binding, call: &Call, token: &str, exact: bool) -> Result<(), Denial> {
        if self.binding != binding || self.method != call.name || self.call_id != call.id {
            return Err(Denial::Forbidden);
        }
        if self.oldest_revision < 0 || self.oldest_revision > self.current_revision {
            return Err(Denial::InvalidState);
        }
        let issued = CtOutput::<Sha256>::new(self.token_sha256.into());
        if issued != CtOutput::<Sha256>::new(Sha256::digest(token.as_bytes()))
            || !(self.oldest_revision..=self.current_revision).contains(&self.issued_revision)
            || (exact && self.issued_revision != self.current_revision)
        {
            return Err(Denial::StaleState);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, value::RawValue};

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: ActorId::new(23).unwrap(),
            account_id: MailboxId::new(41).unwrap(),
            generation: Generation(5),
        }
    }

    fn proof() -> Proof {
        let b = binding();
        Proof {
            tenant: Some(b.tenant_id),
            user: (b.user_id, b.generation),
            mailbox_actor: (b.user_id, b.generation),
            account: b.account_id,
            direct_owner: true,
        }
    }

    fn call(id: &str, name: &str, args: Value) -> Call {
        Call {
            id: id.into(),
            name: name.into(),
            args: RawValue::from_string(args.to_string()).unwrap(),
        }
    }

    fn check(calls: &[Call], states: &[StateFence<'_>]) -> Result<(), Denial> {
        let live = Live {
            binding: binding(),
            states,
        };
        validate(&proof(), Some(live), calls)
    }

    fn foreign_bindings() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(24).unwrap(),
                ..binding()
            },
            Binding {
                account_id: MailboxId::new(42).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(6),
                ..binding()
            },
        ]
    }

    #[test]
    fn only_fresh_direct_owner_evidence_can_admit_even_an_empty_batch() {
        assert_eq!(validate(&proof(), None, &[]), Err(Denial::Forbidden));
        for binding in foreign_bindings() {
            let live = Live {
                binding,
                states: &[],
            };
            assert_eq!(validate(&proof(), Some(live), &[]), Err(Denial::Forbidden));
        }
        for invalid in [
            Proof {
                direct_owner: false,
                ..proof()
            },
            Proof {
                tenant: None,
                ..proof()
            },
            Proof {
                mailbox_actor: (ActorId::new(24).unwrap(), Generation(5)),
                ..proof()
            },
            Proof {
                mailbox_actor: (binding().user_id, Generation(4)),
                ..proof()
            },
        ] {
            assert_eq!(invalid.authorize(binding()), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn matching_invalid_tenant_or_generation_is_still_denied() {
        for tenant_id in [-1, 0] {
            let owner = Proof {
                tenant: Some(tenant_id),
                ..proof()
            };
            let invalid = Binding {
                tenant_id,
                ..binding()
            };
            assert_eq!(owner.authorize(invalid), Err(Denial::Forbidden));
        }
        let user = (binding().user_id, Generation(0));
        let owner = Proof {
            user,
            mailbox_actor: user,
            ..proof()
        };
        let invalid = Binding {
            generation: Generation(0),
            ..binding()
        };
        assert_eq!(owner.authorize(invalid), Err(Denial::Forbidden));
    }

    #[test]
    fn cap_includes_every_method_and_precedes_argument_decoding() {
        assert_eq!(check(&[], &[]), Ok(()));
        let mut calls: Vec<_> = (0..32)
            .map(|i| call(&i.to_string(), "Core/echo", json!({})))
            .collect();
        assert_eq!(check(&calls, &[]), Ok(()));
        calls.push(call("extra", "Email/get", Value::Null));
        assert_eq!(check(&calls, &[]), Err(Denial::TooManyCalls));
    }

    #[test]
    fn rejects_ambiguous_ids_and_malformed_calls() {
        let first = call("a", "Email/get", json!({"accountId":"41"}));
        let second = call("a", "Mailbox/get", json!({"accountId":"41"}));
        assert_eq!(check(&[first, second], &[]), Err(Denial::DuplicateCallId));
        let mut duplicate = call("a", "Email/get", json!({}));
        duplicate.args =
            RawValue::from_string(r#"{"accountId":"42","accountId":"41"}"#.into()).unwrap();
        for invalid in [
            duplicate,
            call(" ", "Core/echo", json!({})),
            call("a", "", json!({})),
            call("a", "Core/echo", json!([])),
            call("a", "Core/echo", Value::Null),
        ] {
            assert_eq!(check(&[invalid], &[]), Err(Denial::InvalidCall));
        }
    }

    #[test]
    fn every_account_selector_must_be_canonical_and_local() {
        for args in [
            json!({}),
            json!({"accountId":null}),
            json!({"accountId":41}),
            json!({"accountId":"0"}),
            json!({"accountId":"-41"}),
            json!({"accountId":"+41"}),
            json!({"accountId":"041"}),
            json!({"accountId":"41 "}),
            json!({"accountId":"42"}),
            json!({"accountId":"41","#accountId":{}}),
            json!({"accountId":"41","fromAccountId":"42"}),
            json!({"accountId":"41","#toAccountId":{}}),
        ] {
            let first = call("a", "Email/query", json!({"accountId":"41"}));
            assert_eq!(
                check(&[first, call("b", "Email/get", args)], &[]),
                Err(Denial::Forbidden)
            );
        }
        let copy = |from: &str, to: &str| {
            call(
                "c",
                "Blob/copy",
                json!({"fromAccountId":from,"toAccountId":to}),
            )
        };
        assert_eq!(check(&[copy("41", "41")], &[]), Ok(()));
        assert_eq!(check(&[copy("42", "41")], &[]), Err(Denial::Forbidden));
        assert_eq!(check(&[copy("41", "42")], &[]), Err(Denial::Forbidden));
    }

    fn nested_filter(depth: usize) -> Value {
        let mut filter = json!({"subject":"match"});
        for _ in 1..depth {
            filter = json!({"operator":"NOT","conditions":[filter]});
        }
        filter
    }

    #[test]
    fn depth_counts_the_root_and_checks_late_branches() {
        let query = |filter: Value| {
            call(
                "q",
                "Email/query",
                json!({"accountId":"41","filter":filter}),
            )
        };
        for filter in [Value::Null, json!({}), nested_filter(MAX_FILTER_DEPTH)] {
            assert_eq!(check(&[query(filter)], &[]), Ok(()));
        }
        let deep = json!({"operator":"OR","conditions":[{},nested_filter(MAX_FILTER_DEPTH)]});
        assert_eq!(check(&[query(deep)], &[]), Err(Denial::FilterTooDeep));
        let args = json!({"accountId":"41","filter":nested_filter(MAX_FILTER_DEPTH + 1)});
        let call = call("q", "Mailbox/queryChanges", args);
        assert_eq!(check(&[call], &[]), Err(Denial::FilterTooDeep));
    }

    #[test]
    fn malformed_operators_cannot_hide_children() {
        for filter in [
            json!([]),
            json!({"conditions":[{}]}),
            json!({"operator":"NOT"}),
            json!({"operator":"OR","conditions":[]}),
            json!({"operator":"AND","conditions":{}}),
            json!({"operator":"XOR","conditions":[{}]}),
            json!({"operator":"AND","conditions":[{},null]}),
            json!({"operator":"NOT","conditions":[{}],"subject":"match"}),
        ] {
            let args = json!({"accountId":"41","filter":filter});
            assert_eq!(
                check(&[call("q", "Email/query", args)], &[]),
                Err(Denial::InvalidFilter)
            );
        }
    }

    fn referenced(id: &str, source: &str) -> Call {
        let reference = json!({"resultOf":source,"name":"Email/get","path":"/list/*/id"});
        call(id, "Email/get", json!({"accountId":"41","#ids":reference}))
    }

    #[test]
    fn references_only_see_this_requests_strict_prefix() {
        let first = call("a", "Email/get", json!({"accountId":"41"}));
        let chain = [first.clone(), referenced("b", "a"), referenced("c", "b")];
        assert_eq!(check(&chain, &[]), Ok(()));
        for calls in [
            vec![referenced("b", "a")],
            vec![referenced("a", "a")],
            vec![referenced("b", "a"), first],
            vec![referenced("a", "b"), referenced("b", "a")],
            vec![
                referenced("a", "c"),
                referenced("b", "a"),
                referenced("c", "b"),
            ],
        ] {
            assert_eq!(check(&calls, &[]), Err(Denial::InvalidReference));
        }
    }

    #[test]
    fn references_require_matching_method_pointer_and_unambiguous_target() {
        let first = call("q", "Email/query", json!({"accountId":"41"}));
        let pair = |args| check(&[first.clone(), call("g", "Email/get", args)], &[]);
        let valid = json!({"resultOf":"q","name":"Email/query","path":"/ids"});
        assert_eq!(pair(json!({"accountId":"41","#ids":valid})), Ok(()));
        for reference in [
            Value::Null,
            json!({"resultOf":1,"name":"Email/query","path":"/ids"}),
            json!({"resultOf":"q","name":"Email/get","path":"/ids"}),
            json!({"resultOf":"q","name":"Email/query"}),
            json!({"resultOf":"q","name":"Email/query","path":"ids"}),
            json!({"resultOf":"q","name":"Email/query","path":"/~2"}),
        ] {
            assert_eq!(
                pair(json!({"accountId":"41","#ids":reference})),
                Err(Denial::InvalidReference)
            );
        }
        for key in [
            "#",
            "##ids",
            "#filter",
            "#sinceState",
            "#sinceQueryState",
            "#ifInState",
        ] {
            assert_eq!(
                pair(json!({"accountId":"41",(key):valid})),
                Err(Denial::InvalidReference)
            );
        }
        assert_eq!(
            pair(json!({"accountId":"41","ids":[],"#ids":valid})),
            Err(Denial::InvalidReference)
        );
    }

    fn fence() -> StateFence<'static> {
        StateFence {
            binding: binding(),
            call_id: "sync",
            method: "Email/changes",
            token_sha256: Sha256::digest(b"12").into(),
            issued_revision: 12,
            oldest_revision: 12,
            current_revision: 19,
        }
    }

    fn changes() -> Call {
        call(
            "sync",
            "Email/changes",
            json!({"accountId":"41","sinceState":"12"}),
        )
    }

    #[test]
    fn changes_requires_retained_issued_state_and_consistent_bounds() {
        for (oldest, current, expected) in [
            (12, 19, Ok(())),
            (0, 12, Ok(())),
            (12, 12, Ok(())),
            (13, 19, Err(Denial::StaleState)),
            (0, 11, Err(Denial::StaleState)),
            (-1, 12, Err(Denial::InvalidState)),
            (13, 12, Err(Denial::InvalidState)),
        ] {
            let state = StateFence {
                oldest_revision: oldest,
                current_revision: current,
                ..fence()
            };
            assert_eq!(check(&[changes()], &[state]), expected);
        }
        let wrong_token = StateFence {
            token_sha256: Sha256::digest(b"13").into(),
            ..fence()
        };
        assert_eq!(check(&[changes()], &[wrong_token]), Err(Denial::StaleState));
    }

    #[test]
    fn write_precondition_requires_exact_head_even_if_history_is_retained() {
        let set = call(
            "sync",
            "Email/set",
            json!({"accountId":"41","ifInState":"12"}),
        );
        let mut state = StateFence {
            method: "Email/set",
            ..fence()
        };
        assert_eq!(
            check(std::slice::from_ref(&set), &[state]),
            Err(Denial::StaleState)
        );
        state.current_revision = 12;
        assert_eq!(check(&[set], &[state]), Ok(()));
    }

    #[test]
    fn opaque_query_state_is_pinned_byte_for_byte_and_bounded() {
        let query = |token: &str| {
            call(
                "q",
                "Email/queryChanges",
                json!({"accountId":"41","sinceQueryState":token}),
            )
        };
        let token = "Q".repeat(MAX_STATE_BYTES);
        let state = StateFence {
            method: "Email/queryChanges",
            call_id: "q",
            token_sha256: Sha256::digest(token.as_bytes()).into(),
            ..fence()
        };
        assert_eq!(check(&[query(&token)], &[state]), Ok(()));
        assert_eq!(
            check(&[query(&token.to_lowercase())], &[state]),
            Err(Denial::StaleState)
        );
        for bad in ["", " ", "s\n", "s\0", &format!("{token}Q")] {
            assert_eq!(check(&[query(bad)], &[state]), Err(Denial::InvalidState));
        }
    }

    #[test]
    fn state_fields_and_fences_are_never_defaulted_or_reused() {
        for args in [
            json!({"accountId":"41"}),
            json!({"accountId":"41","sinceState":null}),
            json!({"accountId":"41","sinceState":12}),
            json!({"accountId":"41","sinceQueryState":"12"}),
            json!({"accountId":"41","sinceState":"12","ifInState":"12"}),
        ] {
            let request = call("sync", "Email/changes", args);
            assert_eq!(check(&[request], &[fence()]), Err(Denial::InvalidState));
        }
        assert_eq!(check(&[changes()], &[]), Err(Denial::InvalidState));
        assert_eq!(
            check(&[changes()], &[fence(), fence()]),
            Err(Denial::InvalidState)
        );
        let calls = [
            changes(),
            call("echo", "Core/echo", json!({})),
            Call {
                id: "next".into(),
                ..changes()
            },
        ];
        let second = StateFence {
            call_id: "next",
            ..fence()
        };
        assert_eq!(check(&calls, &[fence(), second]), Ok(()));
        assert_eq!(check(&calls, &[fence()]), Err(Denial::InvalidState));
        assert_eq!(check(&calls, &[second, fence()]), Err(Denial::Forbidden));
    }

    #[test]
    fn foreign_state_is_rejected_before_freshness_and_debug_is_redacted() {
        for binding in foreign_bindings() {
            let foreign = StateFence {
                binding,
                current_revision: 0,
                ..fence()
            };
            assert_eq!(check(&[changes()], &[foreign]), Err(Denial::Forbidden));
        }
        let wrong = StateFence {
            method: "Thread/changes",
            ..fence()
        };
        assert_eq!(check(&[changes()], &[wrong]), Err(Denial::Forbidden));
        assert_eq!(format!("{wrong:?}"), "StateFence([redacted])");
    }
}
