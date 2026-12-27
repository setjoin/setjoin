//! In-memory preflight for one supervised run. Serialize trusted observations
//! and admissions and retire the run on state loss. Keep the principal, run,
//! policy, clock and single-use attempt metadata under server control.
//!
//! Only a small read grammar is recognized. Never execute the submitted text.
//! Any executor must independently select a fixed SQL contract, bind ownership
//! from sealed authority, enforce RLS and cap returned data. No DB or Agent
//! endpoint lives here. Keep denial codes internal and return a uniform refusal.
#![forbid(unsafe_code)]

pub use crate::agent_egress_header_strip_guard::{
    Binding, Evidence, Stop, ATTEMPT_SECONDS, MAX_ATTEMPTS,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_TABLES: usize = 32;
pub const MAX_ROWS: u32 = 1_000;
pub const MAX_BYTES: usize = crate::framing::MAX_ITEM_CONTENT_BYTES;
const MAX_COLUMNS: usize = 64;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Unique, lowercase, unqualified names of trusted relations.
    pub allowed_tables: &'a [&'a str],
    pub max_rows: u32,
    /// Complete original query in bytes, including whitespace.
    pub max_bytes: usize,
    /// When false, also permit PostgreSQL's TABLE shorthand with a limit.
    pub strict_select_only: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    /// Includes current grant, tool and run eligibility.
    pub eligible: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub sql: &'a str,
    /// Server-issued nonce digest and immutable issuance time in Unix seconds.
    pub attempt_sha256: [u8; 32],
    pub issued_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Terminal(Stop),
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    Replay,
    Capacity,
    TooLarge,
    InvalidQuery,
    RowLimit,
}

// Use issuance positions throughout, even if a live list is reordered.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    tables: u32,
    max_rows: u32,
    max_bytes: usize,
    strict_select_only: bool,
}

impl Policy<'_> {
    fn bit(self, name: &str) -> Option<u32> {
        let index = self
            .allowed_tables
            .iter()
            .position(|t| t.eq_ignore_ascii_case(name))?;
        1u32.checked_shl(u32::try_from(index).ok()?)
    }

    fn validate(self, ceiling: Self) -> Result<Floor, Denial> {
        if !(1..=MAX_TABLES).contains(&self.allowed_tables.len())
            || self.allowed_tables.len() > ceiling.allowed_tables.len()
            || !(1..=ceiling.max_rows).contains(&self.max_rows)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
            || (ceiling.strict_select_only && !self.strict_select_only)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut tables = 0;
        for &name in self.allowed_tables {
            if !identifier(name) || name.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(Denial::InvalidPolicy);
            }
            let bit = ceiling.bit(name).ok_or(Denial::InvalidPolicy)?;
            if tables & bit != 0 {
                return Err(Denial::InvalidPolicy);
            }
            tables |= bit;
        }
        Ok(Floor {
            tables,
            max_rows: self.max_rows,
            max_bytes: self.max_bytes,
            strict_select_only: self.strict_select_only,
        })
    }
}

impl Floor {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let tables = self.tables & live.tables;
        if tables == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tables,
            max_rows: self.max_rows.min(live.max_rows),
            max_bytes: self.max_bytes.min(live.max_bytes),
            strict_select_only: self.strict_select_only || live.strict_select_only,
        })
    }
}

// Reject truncation aliases, catalog names, special value expressions and
// statement keywords even in identifier positions. All names are ASCII.
fn identifier(name: &str) -> bool {
    if !(1..=63).contains(&name.len())
        || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    const RESERVED: &[&str] = &[
        "information_schema",
        "session_user",
        "user",
        "system_user",
        "localtime",
        "localtimestamp",
        "ctid",
        "tableoid",
        "xmin",
        "xmax",
        "cmin",
        "cmax",
        "null",
        "true",
        "false",
        "all",
        "distinct",
        "select",
        "table",
        "from",
        "only",
        "into",
        "where",
        "limit",
        "offset",
        "fetch",
        "for",
        "with",
        "union",
        "join",
        "values",
        "insert",
        "update",
        "delete",
        "merge",
        "create",
        "alter",
        "drop",
        "truncate",
        "copy",
        "set",
        "role",
        "reset",
        "show",
        "grant",
        "revoke",
        "execute",
        "call",
        "do",
        "explain",
        "lock",
    ];
    !["pg_", "current_"].iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    }) && !RESERVED.iter().any(|word| word.eq_ignore_ascii_case(name))
}

// The lexer admits no comment delimiters, terminators, quoting, qualification,
// calls, casts, operators, parameters or non-ASCII whitespace.
struct Tokens<'a>(&'a str);

impl<'a> Tokens<'a> {
    fn word(&mut self) -> Result<&'a str, Denial> {
        let rest = self.0.trim_ascii_start();
        let end = rest
            .find([',', ' ', '\t', '\r', '\n'])
            .unwrap_or(rest.len());
        let (word, tail) = rest.split_at_checked(end).ok_or(Denial::InvalidQuery)?;
        if word.is_empty() {
            return Err(Denial::InvalidQuery);
        }
        self.0 = tail;
        Ok(word)
    }

    fn projection(&mut self) -> Result<(), Denial> {
        for index in 0..MAX_COLUMNS {
            let name = self.word()?;
            if index == 0 && name == "*" {
                return Ok(());
            }
            if !identifier(name) {
                return Err(Denial::InvalidQuery);
            }
            let Some(rest) = self.0.trim_ascii_start().strip_prefix(',') else {
                return Ok(());
            };
            self.0 = rest;
        }
        Err(Denial::InvalidQuery)
    }
}

// Retain only the policy-relevant nodes after validating every projection.
enum Read<'a> {
    Select(&'a str),
    Table(&'a str),
}

struct Query<'a> {
    read: Read<'a>,
    limit: u32,
}

impl<'a> Query<'a> {
    fn parse(sql: &'a str) -> Result<Self, Denial> {
        if !sql
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_*, \t\r\n".contains(&b))
        {
            return Err(Denial::InvalidQuery);
        }
        let mut tokens = Tokens(sql);
        let verb = tokens.word()?;
        let select = verb.eq_ignore_ascii_case("select");
        if select {
            tokens.projection()?;
            if !tokens.word()?.eq_ignore_ascii_case("from") {
                return Err(Denial::InvalidQuery);
            }
        } else if !verb.eq_ignore_ascii_case("table") {
            return Err(Denial::InvalidQuery);
        }
        let table = tokens.word()?;
        if !identifier(table) || !tokens.word()?.eq_ignore_ascii_case("limit") {
            return Err(Denial::InvalidQuery);
        }
        let digits = tokens.word()?;
        if !tokens.0.trim_ascii().is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidQuery);
        }
        let limit = digits.parse::<u32>().map_err(|_| Denial::RowLimit)?;
        let read = if select {
            Read::Select(table)
        } else {
            Read::Table(table)
        };
        Ok(Self { read, limit })
    }

    fn check(self, ceiling: Policy<'_>, floor: Floor) -> Result<(), Denial> {
        let table = match self.read {
            Read::Select(name) => name,
            Read::Table(name) if !floor.strict_select_only => name,
            Read::Table(_) => return Err(Denial::InvalidQuery),
        };
        if !(1..=floor.max_rows).contains(&self.limit) {
            return Err(Denial::RowLimit);
        }
        if ceiling.bit(table).is_none_or(|bit| floor.tables & bit == 0) {
            return Err(Denial::InvalidQuery);
        }
        Ok(())
    }
}

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test checks this projection without a crate dependency.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy)]
struct Caller<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Caller<'_> {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        // The run has its own generation. The two sealed principals must
        // describe the same nonzero administrative session of the run owner.
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user.0 != binding.user_id
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, live: Live<'_>) -> Result<(), Denial> {
        self.require_direct_user(live.binding)?;
        if !live.eligible
            || self.admin_scope != Some(live.binding.tenant_id)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("access.policy_write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Key = CtOutput<Sha256>;

struct Spent {
    key: Key,
    expires_at: i64,
}

pub struct AgentSqlReadonlyFenceGuard<'a> {
    binding: Binding,
    ceiling: Policy<'a>,
    held_floor: Floor,
    terminal: Option<Stop>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a> AgentSqlReadonlyFenceGuard<'a> {
    pub fn new(binding: Binding, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.run_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::WrongBinding);
        }
        let held_floor = ceiling.validate(Policy {
            max_rows: MAX_ROWS,
            max_bytes: MAX_BYTES,
            strict_select_only: false,
            ..ceiling
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless trusted notifications only strengthen the terminal stop.
    /// Quarantine is reversible and is evaluated only for authorized callers.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let e = live.evidence;
        let stop = [
            (e.legal_hold, Stop::LegalHold),
            (e.immutable, Stop::Immutable),
            (e.locked, Stop::Locked),
            (e.compromised, Stop::Compromised),
            (e.revoked, Stop::Revoked),
            (e.disabled, Stop::Disabled),
        ]
        .into_iter()
        .find_map(|(active, reason)| active.then_some(reason));
        self.terminal = self.terminal.max(stop);
        self.terminal
            .map_or(Ok(()), |stop| Err(Denial::Terminal(stop)))
    }

    /// Reacquire sealed principals on every attempt. Only success consumes
    /// the server-issued nonce. The query is never retained or returned.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || Caller {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        })
    }

    fn check<'c>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        caller: impl FnOnce() -> Caller<'c>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live)?;
        caller().authorize(live)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }
        let next = self
            .held_floor
            .intersect(live.policy.validate(self.ceiling)?)?;
        if !(0..=253_402_300_799).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires_at = request
            .issued_at
            .checked_add(ATTEMPT_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if request.issued_at < 0 || request.issued_at > now || now >= expires_at {
            return Err(Denial::InvalidTime);
        }

        // Valid restrictions survive a rejected statement or replay. No bad
        // policy or clock may advance time or evict an unexpired attempt.
        self.held_floor = next;
        self.last_now = now;
        self.spent.retain(|s| now < s.expires_at);
        let key = Key::new(request.attempt_sha256.into());
        if key == Key::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.spent.iter().any(|s| s.key == key) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_ATTEMPTS {
            return Err(Denial::Capacity);
        }
        if request.sql.len() > next.max_bytes {
            return Err(Denial::TooLarge);
        }
        Query::parse(request.sql)?.check(self.ceiling, next)?;
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent { key, expires_at });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    type Guard = AgentSqlReadonlyFenceGuard<'static>;
    const SQL: &str = "SELECT id FROM samples LIMIT 2";
    const POLICY: Policy<'static> = Policy {
        allowed_tables: &["samples", "totals", "metrics"],
        max_rows: 20,
        max_bytes: 512,
        strict_select_only: false,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            run_id: 11,
            user_id: ActorId::new(17).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            eligible: true,
            evidence: Evidence::default(),
            policy: POLICY,
        }
    }

    fn request(sql: &str) -> Request<'_> {
        Request {
            binding: binding(),
            sql,
            attempt_sha256: [1; 32],
            issued_at: 0,
        }
    }

    fn caller<'a>(permissions: &'a BTreeSet<String>, classes: &'a BTreeSet<String>) -> Caller<'a> {
        let b = binding();
        let session = (b.user_id, Generation(8));
        Caller {
            user: session,
            domain: Some(b.tenant_id),
            direct: true,
            admin: session,
            admin_scope: Some(b.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn run(
        g: &mut AgentSqlReadonlyFenceGuard<'_>,
        state: Live<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let classes = BTreeSet::from(["security".into()]);
        g.check(state, req, now, || caller(&permissions, &classes))
    }

    fn query(sql: &str) -> Result<(), Denial> {
        run(&mut guard(), live(), request(sql), 0)
    }

    #[test]
    fn only_complete_single_relation_reads_with_positive_bounded_limits() {
        for sql in [
            SQL,
            " select * FrOm SAMPLES LiMit 20 ",
            "\tSELECT first_col,second_2 , id\nFROM metrics\r\nLIMIT 1",
            "TABLE totals LIMIT 1",
        ] {
            assert_eq!(query(sql), Ok(()));
        }
        for sql in [
            "",
            "SELECT",
            "SELECT FROM samples LIMIT 2",
            "SELECT id, FROM samples LIMIT 1",
            "SELECT *,id FROM samples LIMIT 1",
            "SELECT id,,name FROM samples LIMIT 1",
            "SELECT id AS label FROM samples LIMIT 1",
            "SELECT id FROM sample LIMIT 1",
            "SELECT * FROM samples_extra LIMIT 2",
            "SELECT id FROM samples",
            "TABLE samples",
            "SELECT id FROM samples LIMIT",
            "SELECT id FROM samples LIMIT ALL",
            "SELECT id FROM samples LIMIT NULL",
            "SELECT id FROM samples LIMIT $1",
            "SELECT id FROM samples LIMIT 1 + 10",
            "SELECT id FROM samples LIMIT -0.0",
            "SELECT id FROM samples LIMIT -1",
            "SELECT id FROM samples LIMIT +1",
            "SELECT id FROM samples LIMIT 1.0",
            "SELECT id FROM samples LIMIT 1e2",
            "SELECT id FROM samples LIMIT 1_000",
            "SELECT id FROM samples LIMIT 1 LIMIT 2",
            "SELECT id FROM samples LIMIT 2 OFFSET 0",
            "SELECT id FROM samples LIMIT 2 FOR UPDATE",
            "SELECT id FROM samples LIMIT 2,1",
            "TABLE samples LIMIT 2 junk",
        ] {
            assert_eq!(query(sql), Err(InvalidQuery));
        }
        for n in ["0", "21", "4294967296", "9999999999999999999999999999"] {
            assert_eq!(
                query(&format!("SELECT id FROM samples LIMIT {n}")),
                Err(RowLimit)
            );
        }
    }

    #[test]
    fn no_write_escape_catalog_expression_or_second_statement() {
        for sql in [
            "SELECT * FROM samples LIMIT 1;",
            "SELECT * FROM samples LIMIT 1; DELETE FROM samples",
            "SELECT id FROM samples -- comment\nLIMIT 1",
            "SELECT/**/id FROM samples LIMIT 1",
            "SELECT id FROM samples LIMIT 1/*",
            "SET ROLE reader",
            "COPY samples TO STDOUT",
            "DrOp TABLE samples",
            "ALTER TABLE samples",
            "CREATE TABLE x AS SELECT * FROM samples",
            "TRUNCATE samples",
            "INSERT INTO samples VALUES (1)",
            "UPDATE samples SET id = 1",
            "DELETE FROM samples",
            "MERGE INTO samples",
            "SELECT * INTO x FROM samples LIMIT 1",
            "WITH x AS (DELETE FROM samples RETURNING *) SELECT * FROM x LIMIT 1",
            "SELECT * FROM samples FOR SHARE LIMIT 1",
            "SELECT * FROM samples, totals LIMIT 1",
            "SELECT * FROM samples JOIN totals LIMIT 1",
            "SELECT * FROM (TABLE totals) x LIMIT 1",
            "SELECT * FROM totals UNION SELECT * FROM samples LIMIT 1",
            "SELECT pg_read_file('x') FROM samples LIMIT 1",
            "SELECT nextval('x') FROM samples LIMIT 1",
            "SELECT pg_sleep(1) FROM samples LIMIT 1",
            "SELECT pg_read_file FROM samples LIMIT 1",
            "SELECT * FROM pg_catalog.pg_class LIMIT 1",
            "SELECT * FROM information_schema.tables LIMIT 1",
            "TABLE pg_authid LIMIT 1",
            "SELECT * FROM \"samples\" LIMIT 1",
            "SELECT current_user FROM samples LIMIT 1",
            "SELECT session_user FROM samples LIMIT 1",
            "SELECT tableoid FROM samples LIMIT 1",
            "SELECT id::text FROM samples LIMIT 1",
            "SELECT $$x$$ FROM samples LIMIT 1",
            "SELECT 'x' FROM samples LIMIT 1",
        ] {
            assert_eq!(query(sql), Err(InvalidQuery));
        }
    }

    #[test]
    fn foreign_request_or_evidence_can_neither_install_nor_observe_a_stop() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { run_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, POLICY).err(), Some(WrongBinding));
        }
        let mut stopped = live();
        stopped.evidence.revoked = true;
        stopped.evidence.quarantined = true;
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { run_id: 9, ..b },
            Binding {
                user_id: ActorId::new(4).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let req = Request {
                binding: foreign,
                ..request(SQL)
            };
            let other = Live {
                binding: foreign,
                ..stopped
            };
            assert_eq!(run(&mut g, stopped, req, 0), Err(WrongBinding));
            assert_eq!(run(&mut g, other, request(SQL), 0), Err(WrongBinding));
            assert_eq!(g.observe(live()), Ok(()));
            let mut quarantined = live();
            quarantined.evidence.quarantined = true;
            assert_eq!(run(&mut g, quarantined, req, 0), Err(WrongBinding));
            assert_eq!(g.observe(stopped), Err(Terminal(Stop::Revoked)));
            assert_eq!(run(&mut g, live(), req, 0), Err(WrongBinding));
            assert_eq!(g.observe(other), Err(WrongBinding));
        }
    }

    #[test]
    fn clockless_stops_upgrade_even_when_admission_would_be_forbidden() {
        let mut g = guard();
        let mut state = live();
        state.eligible = false;
        state.policy.max_rows = 0;
        state.evidence.disabled = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Disabled)));
        state.evidence.revoked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Revoked)));
        state.evidence.compromised = true;
        assert_eq!(
            run(&mut g, state, request(""), -1),
            Err(Terminal(Stop::Compromised))
        );
        assert_eq!(g.observe(live()), Err(Terminal(Stop::Compromised)));
        state.evidence.locked = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Locked)));
        state.evidence.immutable = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::Immutable)));
        state.evidence.legal_hold = true;
        assert_eq!(g.observe(state), Err(Terminal(Stop::LegalHold)));
        assert_eq!(
            run(&mut g, live(), request(SQL), 0),
            Err(Terminal(Stop::LegalHold))
        );
    }

    #[test]
    fn security_permissions_match_the_complete_sod_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (rows, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = rows
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(expected.len(), SECURITY_PERMISSIONS.len());
        let classes = BTreeSet::from(["security".into()]);
        assert_eq!(caller(&expected, &classes).authorize(live()), Ok(()));
    }

    #[test]
    fn require_single_scoped_direct_session_before_quarantine_policy_clock_and_size() {
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        let classes = BTreeSet::from(["security".into()]);
        let c = caller(&permissions, &classes);
        let other = ActorId::new(2).unwrap();
        let zero = (binding().user_id, Generation(0));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let mut g = guard();
        let mut state = live();
        state.evidence.quarantined = true;
        state.policy.max_bytes = 0;
        let mut req = request(SQL);
        req.attempt_sha256 = [0; 32];
        for bad in [
            Caller { direct: false, ..c },
            Caller { domain: None, ..c },
            Caller {
                domain: Some(4),
                ..c
            },
            Caller {
                user: zero,
                admin: zero,
                ..c
            },
            Caller {
                admin: (other, c.user.1),
                ..c
            },
            Caller {
                user: (other, c.user.1),
                admin: (other, c.user.1),
                ..c
            },
            Caller {
                admin: (c.user.0, Generation(9)),
                ..c
            },
            Caller {
                admin_scope: None,
                ..c
            },
            Caller {
                admin_scope: Some(8),
                ..c
            },
            Caller { roles: 0, ..c },
            Caller { roles: 2, ..c },
            Caller {
                unconfined: false,
                ..c
            },
            Caller { global: true, ..c },
            Caller { classes: None, ..c },
            Caller {
                classes: Some(&mixed),
                ..c
            },
        ] {
            assert_eq!(g.check(state, req, -1, || bad), Err(Forbidden));
            assert_eq!(g.check(live(), request(SQL), 0, || bad), Err(Forbidden));
        }
        for invalid in [
            BTreeSet::from(["access.policy_read".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "system.config".into()]),
            BTreeSet::from(["access.policy_write".into(), "unknown".into()]),
        ] {
            assert_eq!(caller(&invalid, &classes).authorize(live()), Err(Forbidden));
        }
        assert_eq!(
            run(
                &mut g,
                Live {
                    eligible: false,
                    ..state
                },
                req,
                -1
            ),
            Err(Forbidden)
        );
        assert_eq!(g.observe(state), Ok(()));
        assert_eq!(run(&mut g, state, req, -1), Err(Quarantined));
        state.evidence.quarantined = false;
        assert_eq!(run(&mut g, state, req, -1), Err(InvalidPolicy));
        assert_ne!(c.user.1, binding().generation);
        assert_eq!(run(&mut g, live(), request(SQL), 0), Ok(()));
    }

    #[test]
    fn unauthorized_tightening_cannot_change_time_or_policy() {
        let mut g = guard();
        let before = g.held_floor;
        let mut state = live();
        state.eligible = false;
        state.policy.max_rows = 1;
        state.policy.strict_select_only = true;
        state.policy.allowed_tables = &["metrics"];
        assert_eq!(run(&mut g, state, request(SQL), 20), Err(Forbidden));
        assert!(g.held_floor == before);
        assert_eq!(g.last_now, 0);
        assert_eq!(
            run(&mut g, live(), request("TABLE samples LIMIT 2"), 0),
            Ok(())
        );
    }

    #[test]
    fn last_table_slot_survives_reordering_without_identifier_truncation() {
        let mut names: [String; MAX_TABLES] = std::array::from_fn(|i| format!("relation_{i}"));
        let last = "a".repeat(63);
        names[MAX_TABLES - 1] = last.clone();
        let tables = names.each_ref().map(String::as_str);
        let ceiling = Policy {
            allowed_tables: &tables,
            ..POLICY
        };
        let mut g = AgentSqlReadonlyFenceGuard::new(binding(), ceiling).unwrap();
        let mut state = live();
        let narrowed = [last.as_str(), "relation_1"];
        state.policy.allowed_tables = &narrowed;
        assert_eq!(
            run(&mut g, state, request("TABLE relation_0 LIMIT 1"), 0),
            Err(InvalidQuery)
        );
        let alias = format!("TABLE {last}b LIMIT 1");
        assert_eq!(run(&mut g, state, request(&alias), 0), Err(InvalidQuery));
        let exact = format!("SELECT id FROM {last} LIMIT 1");
        assert_eq!(run(&mut g, state, request(&exact), 0), Ok(()));
    }

    #[test]
    fn stale_looser_snapshot_cannot_restore_any_cap_table_or_mode() {
        let mut g = guard();
        let mut state = live();
        state.policy.allowed_tables = &["metrics", "samples"];
        state.policy.max_rows = 2;
        state.policy.strict_select_only = true;
        // Even a rejected query installs the valid floor.
        assert_eq!(
            run(&mut g, state, request("TABLE samples LIMIT 1"), 1),
            Err(InvalidQuery)
        );
        let mut other = live();
        other.policy.allowed_tables = &["totals", "samples"];
        other.policy.max_bytes = SQL.len();
        assert_eq!(run(&mut g, other, request(SQL), 2), Ok(()));
        let mut req = request(SQL);
        req.attempt_sha256 = [2; 32];
        for (sql, denial) in [
            ("SELECT id FROM samples LIMIT 3", RowLimit),
            ("SELECT id FROM samples LIMIT 2 ", TooLarge),
            ("TABLE samples LIMIT 1", InvalidQuery),
            ("SELECT id FROM totals LIMIT 1", InvalidQuery),
            ("SELECT id FROM metrics LIMIT 1", InvalidQuery),
        ] {
            assert_eq!(run(&mut g, live(), Request { sql, ..req }, 3), Err(denial));
        }
        assert_eq!(run(&mut g, live(), req, 3), Ok(()));
    }

    #[test]
    fn disjoint_intersection_cannot_tighten_advance_time_or_evict_a_key() {
        let mut g = guard();
        let mut first = live();
        first.policy.allowed_tables = &["samples"];
        assert_eq!(run(&mut g, first, request(SQL), 4), Ok(()));
        let before = g.held_floor;
        let mut disjoint = live();
        disjoint.policy = Policy {
            allowed_tables: &["totals"],
            max_rows: 1,
            max_bytes: 1,
            strict_select_only: true,
        };
        let later = Request {
            issued_at: ATTEMPT_SECONDS,
            ..request(SQL)
        };
        assert_eq!(
            run(&mut g, disjoint, later, ATTEMPT_SECONDS),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == before);
        assert_eq!(g.last_now, 4);
        assert_eq!(run(&mut g, live(), request(SQL), 4), Err(Replay));
        let fresh = Request {
            attempt_sha256: [2; 32],
            ..request("TABLE samples LIMIT 2")
        };
        assert_eq!(run(&mut g, live(), fresh, 4), Ok(()));
    }

    #[test]
    fn malformed_limits_catalogs_duplicates_and_widening_fail_closed() {
        for name in [
            "",
            "*",
            "Samples",
            "pg_catalog",
            "pg_class",
            "information_schema",
            "pg_read_file",
            "select",
            "public.samples",
            "samples ",
            "a,b",
            &"a".repeat(64),
        ] {
            let invalid = Policy {
                allowed_tables: &[name],
                ..POLICY
            };
            assert_eq!(
                AgentSqlReadonlyFenceGuard::new(binding(), invalid).err(),
                Some(InvalidPolicy)
            );
        }
        for invalid in [
            Policy {
                allowed_tables: &[],
                ..POLICY
            },
            Policy {
                allowed_tables: &["samples", "samples"],
                ..POLICY
            },
            Policy {
                allowed_tables: &["samples"; MAX_TABLES + 1],
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_rows: 0,
                ..POLICY
            },
            Policy {
                max_rows: MAX_ROWS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(Guard::new(binding(), invalid).err(), Some(InvalidPolicy));
        }
        let mut g = guard();
        let before = g.held_floor;
        for policy in [
            Policy {
                allowed_tables: &["outside"],
                ..POLICY
            },
            Policy {
                max_rows: 21,
                max_bytes: 1,
                ..POLICY
            },
            Policy {
                max_bytes: 513,
                max_rows: 1,
                ..POLICY
            },
            Policy {
                allowed_tables: &["samples", "samples"],
                ..POLICY
            },
        ] {
            assert_eq!(
                run(&mut g, Live { policy, ..live() }, request(SQL), 99),
                Err(InvalidPolicy)
            );
        }
        assert!(g.held_floor == before);
        assert_eq!(g.last_now, 0);
        let strict = Policy {
            strict_select_only: true,
            ..POLICY
        };
        let mut g = Guard::new(binding(), strict).unwrap();
        assert_eq!(run(&mut g, live(), request(SQL), 0), Err(InvalidPolicy));
    }

    #[test]
    fn bad_clock_or_timestamp_cannot_poison_state() {
        let mut g = guard();
        assert_eq!(run(&mut g, live(), request(SQL), 5), Ok(()));
        let before = g.held_floor;
        let mut tight = live();
        tight.policy.max_rows = 1;
        for (issued_at, now) in [
            (0, -1),
            (0, 4),
            (-1, 6),
            (7, 6),
            (0, ATTEMPT_SECONDS),
            (i64::MAX, 7),
            (i64::MAX, i64::MAX),
            (0, i64::MAX),
        ] {
            let req = Request {
                issued_at,
                ..request(SQL)
            };
            assert_eq!(run(&mut g, tight, req, now), Err(InvalidTime));
        }
        assert_eq!(g.last_now, 5);
        assert!(g.held_floor == before);
        assert_eq!(run(&mut g, live(), request(SQL), 5), Err(Replay));
        assert_eq!(run(&mut g, tight, request(SQL), 6), Err(Replay));
        let req = Request {
            attempt_sha256: [2; 32],
            ..request(SQL)
        };
        assert_eq!(run(&mut g, live(), req, 6), Err(RowLimit));
    }

    #[test]
    fn only_success_spends_a_nonzero_key_and_expiry_is_per_key() {
        let mut g = guard();
        let mut req = request(SQL);
        req.attempt_sha256 = [0; 32];
        assert_eq!(run(&mut g, live(), req, 0), Err(InvalidDigest));
        assert_eq!(run(&mut g, live(), request(""), 0), Err(InvalidQuery));
        assert!(g.spent.is_empty());
        assert_eq!(run(&mut g, live(), request(SQL), 0), Ok(()));
        req.issued_at = 1;
        for i in 1..MAX_ATTEMPTS {
            req.attempt_sha256 = [u8::try_from(i).unwrap(); 32];
            req.attempt_sha256[0] = 0;
            assert_eq!(run(&mut g, live(), req, 1), Ok(()));
        }
        let mut fresh = Request {
            attempt_sha256: [2; 32],
            ..req
        };
        assert_eq!(run(&mut g, live(), fresh, 1), Err(Capacity));
        assert_eq!(run(&mut g, live(), req, 1), Err(Replay));
        fresh.issued_at = ATTEMPT_SECONDS;
        assert_eq!(run(&mut g, live(), fresh, ATTEMPT_SECONDS), Ok(()));
        assert_eq!(g.spent.len(), MAX_ATTEMPTS);
        assert_eq!(run(&mut g, live(), req, ATTEMPT_SECONDS), Err(Replay));
        assert_eq!(
            run(&mut g, live(), request(SQL), ATTEMPT_SECONDS),
            Err(InvalidTime)
        );
        assert_eq!(run(&mut g, live(), fresh, ATTEMPT_SECONDS + 1), Err(Replay));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn bounded_projection_and_input_size() {
        let columns = vec!["id"; MAX_COLUMNS].join(",");
        assert_eq!(
            query(&format!("SELECT {columns} FROM samples LIMIT 1")),
            Ok(())
        );
        assert_eq!(
            query(&format!("SELECT {columns},id FROM samples LIMIT 1")),
            Err(InvalidQuery)
        );
        assert_eq!(query(&" ".repeat(MAX_BYTES + 1)), Err(TooLarge));
    }

    #[test]
    fn invisible_characters_never_become_whitespace_or_identifiers() {
        for ch in [
            '\0',
            '\u{b}',
            '\u{c}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{2028}',
            '\u{202f}',
            '\u{3000}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                query(&format!("SELECT{ch}id FROM samples LIMIT 1")),
                Err(InvalidQuery)
            );
            assert_eq!(query(&format!("{SQL}{ch}")), Err(InvalidQuery));
            assert!(!identifier(&format!("samples{ch}")));
        }
    }
}
