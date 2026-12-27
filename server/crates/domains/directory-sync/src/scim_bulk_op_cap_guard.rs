//! Administrative preflight for a complete RFC 7644 section 3.7 BulkRequest.
//! Keep one guard per trusted connector generation and restore terminal evidence
//! before use. The caller bounds the body while reading, rechecks source and
//! resource authority at execution, validates each resource/patch and stops at
//! the admitted error threshold. No resource data or execution plan escapes.
//!
//! This profile requires failOnErrors and limits paths to /Users and /Groups.
//! Only POST declares a bulkId. Identifiers use unescaped URI unreserved
//! characters and compare byte-for-byte. Data references occupy whole strings.
#![forbid(unsafe_code)]

use serde_json::Value;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::{
    ids::{ActorId, Generation},
    json::parse_json,
};
use std::collections::{BTreeSet, HashMap};

pub const MAX_OPERATIONS: usize = 1_000;
/// Match the SCIM adapter's body limit, including whitespace and escapes.
pub const MAX_PAYLOAD_BYTES: usize = 1 << 20;
pub const MAX_BULK_ID_BYTES: usize = 256;
pub const MAX_REFERENCES: usize = 16_384;
const MAX_PATH_BYTES: usize = "/Groups/bulkId:".len() + MAX_BULK_ID_BYTES;
// Charge every object/array (including empty ones) and each additional entry.
const MAX_JSON_ENTRIES: usize = 65_536;
const MAX_JSON_DEPTH: usize = 32;
const SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub connector_id: i64,
    /// Independent of the writer's session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_operations: usize,
    pub max_payload_bytes: usize,
    /// Require an explicit, reachable failOnErrors in this profile.
    pub min_fail_on_errors: usize,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    Suspended,
    Revoked,
    InvalidClock,
    InvalidPolicy,
    Forbidden,
    PayloadTooLarge,
    InvalidRequest,
    TooManyOperations,
    InvalidFailOnErrors,
    InvalidMethod,
    InvalidPath,
    InvalidBulkId,
    DuplicateBulkId,
    InvalidReference,
    TooManyReferences,
    Cycle,
    Capacity,
}

use Denial::*;

/// Private projection of sealed principals from the same direct session.
struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        permitted: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // admin-identity::roles::PERM_CLASSES assigns identity.write to security.
        let [permission] = crate::IDENTITY_WRITE;
        let expected = "security";
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self
                .classes
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !permitted(permission)
        {
            return Err(Forbidden);
        }
        // Another role's unrestricted read cannot lift an OU-only write.
        if (self.roles > 1 || self.admin_scope.is_none()) && !global_any(&crate::IDENTITY_WRITE) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct BulkGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl BulkGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.connector_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record trusted terminal evidence even without a request or a clock.
    /// Only a fresh generation can resume after either terminal state.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if self.binding != live.binding {
            return Err(InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Active => return Ok(()),
            State::Suspended => Suspended,
            State::Revoked => Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply fresh principals, trusted connector evidence and Unix seconds.
    pub fn validate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        body: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.validate_with(live, body, now, |tenant| {
            Writer {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(
                tenant,
                |permission| admin.require_permission(permission).is_ok(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn validate_with(
        &mut self,
        live: Live,
        body: &[u8],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=253_402_300_799).contains(&now) {
            return Err(InvalidClock);
        }
        let policy = live.policy;
        if !(1..=MAX_OPERATIONS).contains(&policy.max_operations)
            || !(1..=MAX_PAYLOAD_BYTES).contains(&policy.max_payload_bytes)
            || !(1..=policy.max_operations).contains(&policy.min_fail_on_errors)
        {
            return Err(InvalidPolicy);
        }
        authorize(self.binding.tenant_id)?;
        check_body(body, policy)?;
        self.last_now = now;
        Ok(())
    }
}

fn check_body(body: &[u8], policy: Policy) -> Result<(), Denial> {
    if body.len() > policy.max_payload_bytes {
        return Err(PayloadTooLarge);
    }
    bound_document(body)?;
    let request: Value = parse_json(body).map_err(|_| InvalidRequest)?;
    let fields = request.as_object().ok_or(InvalidRequest)?;
    let schemas = fields
        .get("schemas")
        .and_then(Value::as_array)
        .ok_or(InvalidRequest)?;
    if !matches!(schemas.as_slice(), [schema] if schema.as_str() == Some(SCHEMA))
        || fields
            .keys()
            .any(|k| !matches!(k.as_str(), "schemas" | "Operations" | "failOnErrors"))
    {
        return Err(InvalidRequest);
    }
    let ops = fields
        .get("Operations")
        .and_then(Value::as_array)
        .ok_or(InvalidRequest)?;
    if ops.is_empty() {
        return Err(InvalidRequest);
    }
    if ops.len() > policy.max_operations {
        return Err(TooManyOperations);
    }
    let threshold = fields
        .get("failOnErrors")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(InvalidFailOnErrors)?;
    if !(policy.min_fail_on_errors..=ops.len()).contains(&threshold) {
        return Err(InvalidFailOnErrors);
    }
    check_graph(ops)
}

// Bound the allocation and stack cost of decoding dense JSON before building
// a Value. Leave syntax, UTF-8 and duplicate-key checks to the strict decoder.
fn bound_document(body: &[u8]) -> Result<(), Denial> {
    let mut entries = MAX_JSON_ENTRIES;
    let mut depth = 0usize;
    let mut bytes = body.iter().copied().enumerate().peekable();
    while let Some((start, byte)) = bytes.next() {
        match byte {
            b'"' => loop {
                let (end, ch) = bytes.next().ok_or(InvalidRequest)?;
                match ch {
                    b'\\' => {
                        bytes.next().ok_or(InvalidRequest)?;
                    }
                    b'"' => {
                        while bytes.next_if(|(_, b)| b.is_ascii_whitespace()).is_some() {}
                        if matches!(bytes.peek(), Some((_, b':'))) {
                            let key = body.get(start..=end).ok_or(InvalidRequest)?;
                            check_key(key)?;
                        }
                        break;
                    }
                    _ => {}
                }
            },
            b'{' | b'[' => {
                depth = depth.checked_add(1).ok_or(InvalidRequest)?;
                if depth > MAX_JSON_DEPTH {
                    return Err(InvalidRequest);
                }
                entries = entries.checked_sub(1).ok_or(Capacity)?;
            }
            b'}' | b']' => depth = depth.checked_sub(1).ok_or(InvalidRequest)?,
            b',' => entries = entries.checked_sub(1).ok_or(Capacity)?,
            _ => {}
        }
    }
    Ok(())
}

fn check_key(raw: &[u8]) -> Result<(), Denial> {
    // RawValue-enabled serde_json can reinterpret a reserved object key as a
    // second document. SCIM permits $ref, never private decoder directives.
    if raw.contains(&b'$') || raw.contains(&b'\\') {
        let key: String = serde_json::from_slice(raw).map_err(|_| InvalidRequest)?;
        if key.starts_with("$serde_json::") {
            return Err(InvalidRequest);
        }
    }
    Ok(())
}

// A single unescaped URI segment. The same spelling must work as a declaration,
// a data reference and a path target without normalization or a second decode.
fn valid_id(id: &str) -> bool {
    (1..=MAX_BULK_ID_BYTES).contains(&id.len())
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn collection(path: &str) -> Result<&str, Denial> {
    match path {
        "/Users" | "/Groups" => Ok(path),
        _ => Err(InvalidPath),
    }
}

#[derive(Default)]
struct Node<'a> {
    collection: &'a str,
    edges: Vec<&'a str>,
    incoming: usize,
}

type Graph<'a> = HashMap<&'a str, Node<'a>>;

fn index_creates(ops: &[Value]) -> Result<Graph<'_>, Denial> {
    // Index all creates first so forward references and backward references
    // have identical resolution rules. Only creates introduce graph vertices.
    let mut graph = Graph::new();
    graph.try_reserve(ops.len()).map_err(|_| Capacity)?;
    for op in ops {
        let fields = op.as_object().ok_or(InvalidRequest)?;
        if fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "method" | "path" | "bulkId" | "version" | "data"
            )
        }) {
            return Err(InvalidRequest);
        }
        let method = fields
            .get("method")
            .and_then(Value::as_str)
            .ok_or(InvalidMethod)?;
        let path = fields
            .get("path")
            .and_then(Value::as_str)
            .ok_or(InvalidPath)?;
        if path.len() > MAX_PATH_BYTES {
            return Err(InvalidPath);
        }
        if method == "POST" {
            let id = fields
                .get("bulkId")
                .and_then(Value::as_str)
                .filter(|id| valid_id(id))
                .ok_or(InvalidBulkId)?;
            let node = Node {
                collection: collection(path)?,
                ..Node::default()
            };
            if graph.insert(id, node).is_some() {
                return Err(DuplicateBulkId);
            }
        } else if !matches!(method, "PUT" | "PATCH" | "DELETE") {
            return Err(InvalidMethod);
        } else if fields.contains_key("bulkId") {
            return Err(InvalidBulkId);
        }
        if let Some(version) = fields.get("version") {
            let text = version.as_str().ok_or(InvalidRequest)?;
            if method == "POST"
                || text.is_empty()
                || text.len() > 256
                || !text.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(InvalidRequest);
            }
        }
        match (method, fields.get("data")) {
            ("DELETE", None) => {}
            ("DELETE", _) => return Err(InvalidRequest),
            (_, Some(Value::Object(_))) => {}
            _ => return Err(InvalidRequest),
        }
    }

    Ok(graph)
}

fn check_graph(ops: &[Value]) -> Result<(), Denial> {
    let mut graph = index_creates(ops)?;
    let mut remaining = MAX_REFERENCES;
    for op in ops {
        let source = op.get("bulkId").and_then(Value::as_str);
        if source.is_none() {
            let (base, target) = op
                .get("path")
                .and_then(Value::as_str)
                .and_then(|path| path.rsplit_once('/'))
                .ok_or(InvalidPath)?;
            let resource = collection(base)?;
            if let Some(id) = target.strip_prefix("bulkId:") {
                remaining = remaining.checked_sub(1).ok_or(TooManyReferences)?;
                if !valid_id(id) || graph.get(id).ok_or(InvalidReference)?.collection != resource {
                    return Err(InvalidReference);
                }
            } else if !valid_id(target) {
                return Err(InvalidPath);
            }
        }
        if let Some(data) = op.get("data") {
            visit_data(data, &mut |id| {
                remaining = remaining.checked_sub(1).ok_or(TooManyReferences)?;
                let target = graph.get_mut(id).ok_or(InvalidReference)?;
                if let Some(from) = source {
                    target.incoming = target.incoming.checked_add(1).ok_or(Capacity)?;
                    let edges = &mut graph.get_mut(from).ok_or(InvalidReference)?.edges;
                    edges.try_reserve(1).map_err(|_| Capacity)?;
                    edges.push(id);
                }
                Ok(())
            })?;
        }
    }
    reject_cycles(graph)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Recursion is bounded by bound_document. Only whole values can be references.
fn visit_data<'a>(
    value: &'a Value,
    reference: &mut impl FnMut(&'a str) -> Result<(), Denial>,
) -> Result<(), Denial> {
    match value {
        Value::Object(fields) => {
            for (key, child) in fields {
                if key.is_empty() || key.chars().any(forbidden) {
                    return Err(InvalidRequest);
                }
                visit_data(child, reference)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                visit_data(child, reference)?;
            }
        }
        Value::String(text) => {
            if let Some(id) = text.strip_prefix("bulkId:") {
                if !valid_id(id) {
                    return Err(InvalidReference);
                }
                reference(id)?;
            } else if text.contains("bulkId:") {
                return Err(InvalidReference);
            } else if text.chars().any(forbidden) {
                return Err(InvalidRequest);
            }
        }
        Value::Number(n) if n.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative()) => {
            return Err(InvalidRequest);
        }
        _ => {}
    }
    Ok(())
}

// Kahn's algorithm avoids recursion proportional to the number of operations.
// Count repeated references on both insertion and removal.
fn reject_cycles(mut graph: Graph<'_>) -> Result<(), Denial> {
    let mut ready = Vec::new();
    ready.try_reserve(graph.len()).map_err(|_| Capacity)?;
    for (&id, node) in &graph {
        if node.incoming == 0 {
            ready.push(id);
        }
    }
    while let Some(id) = ready.pop() {
        let node = graph.remove(id).ok_or(InvalidReference)?;
        for target in node.edges {
            let node = graph.get_mut(target).ok_or(InvalidReference)?;
            node.incoming = node.incoming.checked_sub(1).ok_or(InvalidReference)?;
            if node.incoming == 0 {
                ready.push(target);
            }
        }
    }
    if graph.is_empty() {
        Ok(())
    } else {
        Err(Cycle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                connector_id: 31,
                generation: Generation(4),
            },
            state: State::Active,
            policy: Policy {
                max_operations: MAX_OPERATIONS,
                max_payload_bytes: MAX_PAYLOAD_BYTES,
                min_fail_on_errors: 1,
            },
        }
    }

    fn guard() -> BulkGuard {
        BulkGuard::new(live().binding).unwrap()
    }

    fn post(id: &str) -> Value {
        json!({"method":"POST","path":"/Users","bulkId":id,"data":{"userName":"sample"}})
    }

    fn batch(ops: Value) -> Value {
        json!({"schemas":[SCHEMA],"failOnErrors":1,"Operations":ops})
    }

    fn check(request: Value) -> Result<(), Denial> {
        check_body(&serde_json::to_vec(&request).unwrap(), live().policy)
    }

    fn admit(guard: &mut BulkGuard, live: Live, now: i64) -> Result<(), Denial> {
        let body = batch(json!([post("a")])).to_string();
        guard.validate_with(live, body.as_bytes(), now, |tenant| {
            assert_eq!(tenant, 7);
            Ok(())
        })
    }

    #[test]
    fn binding_precedes_new_and_existing_fences() {
        let binding = live().binding;
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding
            },
            Binding {
                connector_id: -1,
                ..binding
            },
            Binding {
                generation: Generation(0),
                ..binding
            },
        ] {
            assert!(matches!(BulkGuard::new(invalid), Err(InvalidBinding)));
        }
        for other in [
            Binding {
                tenant_id: 8,
                ..binding
            },
            Binding {
                connector_id: 32,
                ..binding
            },
            Binding {
                generation: Generation(5),
                ..binding
            },
        ] {
            let mut guard = guard();
            let foreign = Live {
                binding: other,
                state: State::Revoked,
                ..live()
            };
            assert_eq!(guard.observe(foreign), Err(InvalidBinding));
            assert_eq!(admit(&mut guard, live(), 0), Ok(()));
            assert_eq!(
                guard.observe(Live {
                    state: State::Suspended,
                    ..live()
                }),
                Err(Suspended)
            );
            assert_eq!(guard.observe(foreign), Err(InvalidBinding));
            assert_eq!(admit(&mut guard, live(), 1), Err(Suspended));
        }
    }

    #[test]
    fn terminal_observations_survive_invalid_clock_policy_and_missing_permission() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Suspended, Suspended)] {
            let mut guard = guard();
            let mut evidence = Live { state, ..live() };
            evidence.policy.max_operations = 0;
            assert_eq!(
                guard.validate_with(evidence, b"", -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.validate_with(live(), b"", i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(admit(&mut guard, live(), 10), Err(reason));
        }
    }

    #[test]
    fn only_admitted_batches_advance_monotonic_time() {
        let mut guard = guard();
        for now in [-1, 253_402_300_800, i64::MAX] {
            assert_eq!(
                guard.validate_with(live(), b"", now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(admit(&mut guard, live(), 0), Ok(()));
        assert_eq!(admit(&mut guard, live(), 10), Ok(()));
        let p = live().policy;
        for policy in [
            Policy {
                max_operations: 0,
                ..p
            },
            Policy {
                max_operations: MAX_OPERATIONS + 1,
                ..p
            },
            Policy {
                max_payload_bytes: 0,
                ..p
            },
            Policy {
                max_payload_bytes: MAX_PAYLOAD_BYTES + 1,
                ..p
            },
            Policy {
                min_fail_on_errors: 0,
                ..p
            },
            Policy {
                max_operations: 1,
                min_fail_on_errors: 2,
                ..p
            },
            Policy {
                min_fail_on_errors: usize::MAX,
                ..p
            },
        ] {
            let invalid = Live { policy, ..live() };
            assert_eq!(
                guard.validate_with(invalid, b"", 100, |_| unreachable!()),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            guard.validate_with(live(), b"", 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            guard.validate_with(live(), b"", 100, |_| Ok(())),
            Err(InvalidRequest)
        );
        assert_eq!(admit(&mut guard, live(), 10), Ok(()));
        assert_eq!(admit(&mut guard, live(), 9), Err(InvalidClock));
    }

    #[test]
    fn direct_session_tenant_sod_and_exact_write_grant_are_required() {
        let actor = ActorId::new(1).unwrap();
        let session = (actor, Generation(9));
        let security = BTreeSet::from(["security".to_owned()]);
        let base = Writer {
            user: session,
            admin: session,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
        };
        let exact = |p: &str| p == "identity.write";
        for invalid in [
            Writer {
                domain: None,
                ..base
            },
            Writer {
                domain: Some(9),
                ..base
            },
            Writer {
                admin: (actor, Generation(8)),
                ..base
            },
            Writer {
                admin: (ActorId::new(2).unwrap(), session.1),
                ..base
            },
            Writer {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..base
            },
            Writer {
                guest: true,
                ..base
            },
            Writer {
                impersonated: true,
                ..base
            },
            Writer {
                agent: true,
                ..base
            },
            Writer {
                admin_scope: Some(8),
                ..base
            },
            Writer { roles: 0, ..base },
            Writer {
                unconfined: false,
                ..base
            },
            Writer {
                classes: None,
                ..base
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_| unreachable!(), |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            let writer = Writer {
                classes: Some(&classes),
                ..base
            };
            assert_eq!(
                writer.require_direct_user(7, exact, |_| true),
                Err(Forbidden)
            );
        }
        assert_eq!(base.require_direct_user(7, exact, |_| false), Ok(()));
        for grant in ["users.impersonate", "identity.write.extra", "identity"] {
            assert_eq!(
                base.require_direct_user(7, |p| p == grant, |_| true),
                Err(Forbidden)
            );
        }
        for writer in [
            Writer { roles: 2, ..base },
            Writer {
                admin_scope: None,
                ..base
            },
        ] {
            assert_eq!(
                writer.require_direct_user(7, exact, |_| false),
                Err(Forbidden)
            );
            assert_eq!(
                writer.require_direct_user(7, exact, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn inclusive_limits_charge_whitespace_and_all_operations() {
        let mut body = batch(json!([post("a"), post("b")])).to_string();
        body.push_str(" \n");
        let mut p = Policy {
            max_operations: 2,
            max_payload_bytes: body.len(),
            ..live().policy
        };
        assert_eq!(check_body(body.as_bytes(), p), Ok(()));
        p.max_payload_bytes -= 1;
        assert_eq!(check_body(body.as_bytes(), p), Err(PayloadTooLarge));
        p.max_payload_bytes = MAX_PAYLOAD_BYTES;
        p.max_operations = 1;
        assert_eq!(check_body(body.as_bytes(), p), Err(TooManyOperations));
        assert_eq!(
            check_body(&vec![0; MAX_PAYLOAD_BYTES + 1], live().policy),
            Err(PayloadTooLarge)
        );
    }

    #[test]
    fn error_threshold_is_an_explicit_reachable_integer() {
        let mut request = batch(json!([post("a"), post("b")]));
        let policy = Policy {
            min_fail_on_errors: 2,
            ..live().policy
        };
        for threshold in [
            json!(null),
            json!(false),
            json!("2"),
            json!(-1),
            json!(-0.0),
            json!(0),
            json!(1),
            json!(2.0),
            json!(3),
            json!(u64::MAX),
        ] {
            request["failOnErrors"] = threshold;
            assert_eq!(
                check_body(request.to_string().as_bytes(), policy),
                Err(InvalidFailOnErrors)
            );
        }
        request["failOnErrors"] = json!(2);
        assert_eq!(check_body(request.to_string().as_bytes(), policy), Ok(()));
        request.as_object_mut().unwrap().remove("failOnErrors");
        assert_eq!(check(request), Err(InvalidFailOnErrors));
    }

    #[test]
    fn one_strict_document_and_closed_envelopes() {
        let valid = batch(json!([post("a")])).to_string();
        for bad in [
            format!("{valid}null"),
            valid.replace(
                "\"failOnErrors\":1",
                r#""failOnErrors":0,"fail\u004fnErrors":1"#,
            ),
            valid.replace("\"POST\"", r#""DELETE","method":"POST""#),
            valid.replace(SCHEMA, "unknown"),
        ] {
            assert_eq!(
                check_body(bad.as_bytes(), live().policy),
                Err(InvalidRequest)
            );
        }
        assert_eq!(check_body(&[0xff], live().policy), Err(InvalidRequest));
        for ops in [
            json!([]),
            json!(null),
            json!([null]),
            json!([{"method":"PUT","path":"/Users/1"}]),
            json!([{"method":"DELETE","path":"/Users/1","data":{}}]),
            json!([{"method":"PATCH","path":"/Users/1","data":null}]),
            json!([{"method":"POST","path":"/Users","bulkId":"a","data":{},"other":1}]),
        ] {
            assert_eq!(check(batch(ops)), Err(InvalidRequest));
        }
    }

    #[test]
    fn bound_json_before_materializing_arrays_and_ignore_quoted_delimiters() {
        let mut op = post("a");
        op["data"]["displayName"] = json!(r#""\,[]{},:"#.repeat(12_000));
        op["data"]["$ref"] = json!("/Users/a");
        assert_eq!(check(batch(json!([op]))), Ok(()));
        let dense = format!("[{}0]", "0,".repeat(MAX_JSON_ENTRIES));
        assert_eq!(check_body(dense.as_bytes(), live().policy), Err(Capacity));
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(
            check_body(deep.as_bytes(), live().policy),
            Err(InvalidRequest)
        );
        for raw in [
            br#"{"$serde_json::private::RawValue":"{}"}"#.as_slice(),
            br#"{"\u0024serde_json::private::RawValue":"{}"}"#,
        ] {
            assert_eq!(bound_document(raw), Err(InvalidRequest));
        }
    }

    #[test]
    fn reject_hidden_data_and_ambiguous_references_after_json_decoding() {
        for scalar in [
            json!(-0.0),
            json!("x\u{c}y"),
            json!("x\u{1160}"),
            json!("x\u{e0100}"),
        ] {
            let mut op = post("a");
            op["data"]["userName"] = scalar;
            assert_eq!(check(batch(json!([op]))), Err(InvalidRequest));
        }
        let mut op = post("a");
        op["data"]["value"] = json!("prefix/bulkId:a");
        assert_eq!(check(batch(json!([op]))), Err(InvalidReference));
        let encoded = batch(json!([group("a", &["a"])]))
            .to_string()
            .replace("bulkId:a", r#"bulk\u0049d\u003aa"#);
        assert_eq!(check_body(encoded.as_bytes(), live().policy), Err(Cycle));
    }

    #[test]
    fn methods_and_paths_are_exact_and_resource_specific() {
        assert_eq!(
            check(batch(json!([
                post("one"),
                {"method":"PUT","path":"/Users/bulkId:one","data":{}},
                {"method":"PATCH","path":"/Groups/abc-123","data":{"Operations":[]}},
                {"method":"DELETE","path":"/Users/existing","version":"W/\"7\""}
            ]))),
            Ok(())
        );
        for method in [
            "", "GET", "HEAD", "OPTIONS", "TRACE", "CONNECT", "post", "DELETE ",
        ] {
            assert_eq!(
                check(batch(json!([{"method":method,"path":"/Users/1"}]))),
                Err(InvalidMethod)
            );
        }
        for path in [
            "",
            "/",
            "/Users",
            "/Users/",
            "//Users/a",
            "/Users/.",
            "/Groups/..",
            "/Users/a/../b",
            "/Users/%2E%2e",
            "/Users/%252e%252e",
            "/Users/a%2Fb",
            "/Users/a\\b",
            "/Users/a?x",
            "/Groups/a#b",
            "/Users/a;b",
            "/Users/a\u{200b}",
            "/Users/a\n",
            "/Bulk",
            "/Other/x",
            "https://example.invalid/Users/a",
        ] {
            assert_eq!(
                check(batch(json!([{"method":"DELETE","path":path}]))),
                Err(InvalidPath)
            );
        }
        let mut wrong = post("a");
        wrong["path"] = json!("/Users/a");
        assert_eq!(check(batch(json!([wrong]))), Err(InvalidPath));
        for path in [
            "/Groups/bulkId:one",
            "/Users/bulkId:",
            "/Users/bulkId:missing",
        ] {
            assert_eq!(
                check(batch(json!([post("one"), {"method":"DELETE","path":path}]))),
                Err(InvalidReference)
            );
        }
    }

    #[test]
    fn declarations_are_unique_bounded_and_unambiguous() {
        assert_eq!(
            check(batch(json!([post("same"), post("same")]))),
            Err(DuplicateBulkId)
        );
        assert_eq!(
            check(batch(json!([{"method":"POST","path":"/Groups","data":{}}]))),
            Err(InvalidBulkId)
        );
        assert_eq!(
            check(batch(
                json!([{"method":"DELETE","path":"/Users/1","bulkId":"a"}])
            )),
            Err(InvalidBulkId)
        );
        assert_eq!(
            check(batch(json!([post(&"a".repeat(MAX_BULK_ID_BYTES))]))),
            Ok(())
        );
        for id in [
            "",
            " ",
            ".",
            "..",
            "bulkId:a",
            "a/b",
            &"x".repeat(MAX_BULK_ID_BYTES + 1),
        ] {
            assert_eq!(check(batch(json!([post(id)]))), Err(InvalidBulkId));
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let id = format!("a{c}b");
            assert_eq!(check(batch(json!([post(&id)]))), Err(InvalidBulkId));
            let mut op = post("a");
            op["data"]["manager"] = json!(format!("bulkId:{id}"));
            assert_eq!(check(batch(json!([op]))), Err(InvalidReference));
        }
    }

    fn group(id: &str, targets: &[&str]) -> Value {
        let members: Vec<_> = targets
            .iter()
            .map(|t| json!({"value":format!("bulkId:{t}")}))
            .collect();
        json!({"method":"POST","path":"/Groups","bulkId":id,"data":{"members":members}})
    }

    #[test]
    fn forward_diamond_repeated_edges_and_disconnected_cycles() {
        let mut request = batch(json!([
            group("a", &["b", "c", "c"]),
            group("b", &["d"]),
            group("c", &["d"]),
            post("d")
        ]));
        assert_eq!(check(request.clone()), Ok(()));
        request["Operations"][3]["data"]["manager"] = json!({"value":"bulkId:a"});
        assert_eq!(check(request), Err(Cycle));
        assert_eq!(
            check(batch(json!([post("a"), group("b", &["b"])]))),
            Err(Cycle)
        );
        assert_eq!(
            check(batch(json!([group("b", &["c"]), group("c", &["b"])]))),
            Err(Cycle)
        );
        assert_eq!(
            check(batch(json!([group("b", &["missing"])]))),
            Err(InvalidReference)
        );
        let patch = json!({"method":"PATCH","path":"/Groups/1","data":{"Operations":[
            {"op":"add","path":"members","value":[{"value":"bulkId:missing"}]}
        ]}});
        assert_eq!(check(batch(json!([patch]))), Err(InvalidReference));
    }

    #[test]
    fn long_chains_and_fan_out_are_bounded_independently() {
        let mut ops: Vec<_> = (1..MAX_OPERATIONS)
            .map(|i| group(&i.to_string(), &[&(i + 1).to_string()]))
            .collect();
        ops.push(post(&MAX_OPERATIONS.to_string()));
        assert_eq!(check(batch(json!(ops))), Ok(()));
        ops.push(post("extra"));
        assert_eq!(check(batch(json!(ops))), Err(TooManyOperations));
        let mut parent = post("p");
        parent["data"]["values"] = json!(vec!["bulkId:c"; MAX_REFERENCES]);
        assert_eq!(check(batch(json!([parent, post("c")]))), Ok(()));
        parent["data"]["values"] = json!(vec!["bulkId:c"; MAX_REFERENCES + 1]);
        assert_eq!(
            check(batch(json!([parent, post("c")]))),
            Err(TooManyReferences)
        );
    }

    #[test]
    fn denials_contain_no_request_values() {
        let op = json!({"method":"POST","path":"/Groups","bulkId":"private-group",
            "data":{"displayName":"CN=Private,OU=Example","members":[{"value":"bulkId:private-user"}]}});
        assert_eq!(
            format!("{:?}", check(batch(json!([op])))),
            "Err(InvalidReference)"
        );
        assert_eq!(
            format!(
                "{:?}",
                check(batch(json!([post("private"), post("private")])))
            ),
            "Err(DuplicateBulkId)"
        );
    }
}
