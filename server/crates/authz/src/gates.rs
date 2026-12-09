//! The database reads Go makes before the pilot methods run, issued on the same
//! credential Go's request pool uses (`DB_DSN`, `setjoin_app`), so their
//! answers are the ones Go sees.

use setjoin_pg::{AppPool, Type};

use super::token::Session;

/// `true` only when `flag`'s row is enabled. Runtime security gates are
/// installed by the gateway before adapter admission (#405). An absent row
/// is OFF, exactly as `toggle.FeatureFlags.Resolve` resolves it; any read
/// error or a missing/invalid registry state row is OFF too.
pub async fn route_enabled(pool: &AppPool, flag: &str) -> bool {
    admission_allowed(pool, Some(flag)).await
}

/// Shared security gates for a route that has no Go feature toggle.
pub(crate) async fn admission_allowed(pool: &AppPool, flag: Option<&str>) -> bool {
    let keys: Vec<String> = flag.into_iter().map(str::to_owned).collect();
    let Ok(rows) = pool
        .run_public_read_pipelined(
            "SELECT s.mode::text, ft.key, ft.enabled \
               FROM feature_toggle_registry_state s \
               LEFT JOIN feature_toggles ft ON ft.key = ANY($1::text[]) \
              WHERE s.singleton",
            &[(&keys, Type::TEXT_ARRAY)],
        )
        .await
    else {
        return false;
    };
    let Some(first) = rows.first() else {
        return false;
    };
    if !matches!(
        first.get::<_, Option<String>>(0).as_deref(),
        Some("observe" | "enforce")
    ) {
        return false;
    }
    let on = |key: &str| {
        rows.iter().any(|r| {
            r.get::<_, Option<String>>(1).as_deref() == Some(key)
                && r.get::<_, Option<bool>>(2) == Some(true)
        })
    };
    flag.is_none_or(on)
}

/// Go's `sessionState` components (`sessionStateComponents` in
/// `mailserver/internal/jmap/statecodec.go`), in wire order. `identity` is
/// `users.updated_at` as unix seconds; the rest are the mailbox counters and
/// the satellite `MAX(jmap_state)` cursors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionState {
    pub email: i64,
    pub mailbox: i64,
    pub thread: i64,
    pub tag: i64,
    pub calendar: i64,
    pub contact: i64,
    pub task: i64,
    pub identity: i64,
}

impl SessionState {
    /// Go's `encodeSessionState`: the eight components dash-joined, base 10.
    pub fn encode(&self) -> String {
        format!(
            "{}-{}-{}-{}-{}-{}-{}-{}",
            self.email,
            self.mailbox,
            self.thread,
            self.tag,
            self.calendar,
            self.contact,
            self.task,
            self.identity
        )
    }
}

/// What the verified caller may do here, by Go's own rules.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// Not a guest, not revoked. `mailbox == 0` means no primary mailbox;
    /// `mailbox_blocked` is true when `mailbox_lifecycle_access_allowed` is false or NULL.
    Member {
        mailbox: i64,
        mailbox_blocked: bool,
        state: SessionState,
    },
    /// Live guest satellite row (`chain.go:265-290`).
    Guest,
    /// Durable revocation matched (`runtime_access.go:135-145`).
    Revoked,
    /// Read error, empty result or NULL state component (no Go equivalent).
    Unavailable,
}

const CALLER_FIRST_SQL: &str = "SELECT \
    (SELECT count(*) FROM guest_account_status($1))::int8, \
    EXISTS (SELECT 1 FROM session_revocations r \
             WHERE r.user_id = $1 AND r.expires_at > now() \
               AND ((r.scope = 'all' AND r.not_before >= to_timestamp($2::float8)) \
                 OR (r.scope = 'jti' AND $3 <> '' AND r.jti = $3) \
                 OR (r.scope = 'family' AND $4 <> '' AND r.family_id = $4))), \
    p.id, p.allowed, \
    st.email, st.mailbox, st.thread, st.tag, st.identity \
  FROM (SELECT 1) one \
  LEFT JOIN LATERAL ( \
    SELECT id, mailbox_lifecycle_access_allowed(id) AS allowed FROM mailboxes \
     WHERE user_id = $1 AND is_primary = TRUE LIMIT 1) p ON TRUE \
  LEFT JOIN LATERAL ( \
    SELECT m.jmap_email_state::int8 AS email, m.jmap_mailbox_state::int8 AS mailbox, \
           m.jmap_thread_state::int8 AS thread, m.jmap_tag_state::int8 AS tag, \
           floor(extract(epoch FROM u.updated_at))::int8 AS identity \
      FROM mailboxes m JOIN users u ON u.id = m.user_id \
     WHERE m.user_id = $1 AND m.is_primary = TRUE LIMIT 1) st ON TRUE";

const CALLER_MAILBOX_STATES_SQL: &str = "SELECT \
    COALESCE((SELECT MAX(jmap_state) FROM calendars WHERE mailbox_id = $1), 0)::int8, \
    COALESCE((SELECT MAX(jmap_state) FROM addressbooks WHERE mailbox_id = $1), 0)::int8, \
    COALESCE((SELECT MAX(jmap_state) FROM tasks WHERE mailbox_id = $1), 0)::int8";

enum CallerFirstStep {
    Done(Caller),
    NeedMailboxStates {
        actor_id: setjoin_contracts::ids::ActorId,
        mb_id: setjoin_contracts::ids::MailboxId,
        mailbox: i64,
        mailbox_blocked: bool,
        email: i64,
        mailbox_state: i64,
        thread: i64,
        tag: i64,
        identity: i64,
    },
}

fn parse_caller_first_rows(s: &Session, rows: &[setjoin_pg::Row]) -> CallerFirstStep {
    let Some(r) = rows.first() else {
        return CallerFirstStep::Done(Caller::Unavailable);
    };
    let guest_rows: i64 = r.get(0);
    let revoked: bool = r.get(1);
    let mailbox: Option<i64> = r.get(2);
    let allowed: Option<bool> = r.get(3);
    if guest_rows != 0 {
        return CallerFirstStep::Done(Caller::Guest);
    }
    if revoked {
        return CallerFirstStep::Done(Caller::Revoked);
    }
    let Some(mailbox) = mailbox else {
        return CallerFirstStep::Done(Caller::Member {
            mailbox: 0,
            mailbox_blocked: false,
            state: SessionState {
                email: 0,
                mailbox: 0,
                thread: 0,
                tag: 0,
                calendar: 0,
                contact: 0,
                task: 0,
                identity: 0,
            },
        });
    };
    let mailbox_blocked = allowed != Some(true);
    let c = |i: usize| r.get::<_, Option<i64>>(i);
    let (Some(email), Some(mailbox_state), Some(thread), Some(tag), Some(identity)) =
        (c(4), c(5), c(6), c(7), c(8))
    else {
        return CallerFirstStep::Done(Caller::Unavailable);
    };
    let (Ok(actor_id), Ok(mb_id)) = (
        setjoin_contracts::ids::ActorId::new(s.user_id),
        setjoin_contracts::ids::MailboxId::new(mailbox),
    ) else {
        return CallerFirstStep::Done(Caller::Unavailable);
    };
    CallerFirstStep::NeedMailboxStates {
        actor_id,
        mb_id,
        mailbox,
        mailbox_blocked,
        email,
        mailbox_state,
        thread,
        tag,
        identity,
    }
}

fn finish_caller(step: CallerFirstStep, st_rows: &[setjoin_pg::Row]) -> Caller {
    let CallerFirstStep::NeedMailboxStates {
        mailbox,
        mailbox_blocked,
        email,
        mailbox_state,
        thread,
        tag,
        identity,
        ..
    } = step
    else {
        return Caller::Unavailable;
    };
    let Some(sr) = st_rows.first() else {
        return Caller::Unavailable;
    };
    let (Some(calendar), Some(contact), Some(task)) = (
        sr.get::<_, Option<i64>>(0),
        sr.get::<_, Option<i64>>(1),
        sr.get::<_, Option<i64>>(2),
    ) else {
        return Caller::Unavailable;
    };
    Caller::Member {
        mailbox,
        mailbox_blocked,
        state: SessionState {
            email,
            mailbox: mailbox_state,
            thread,
            tag,
            calendar,
            contact,
            task,
            identity,
        },
    }
}

/// One round trip: the guest satellite belt (`guest_account_status`), the
/// session denylist (`session_revocations`, the predicate of
/// `threat.SessionDenylist.IsRevoked`: `all` revokes `iat <= not_before`,
/// `jti`/`family` revoke a match, only rows with `expires_at > now()`), the
/// primary mailbox (`identity.ResolvePrimaryMailbox`), its lifecycle gate
/// (`mailbox_lifecycle_access_allowed`) and the pre-dispatch
/// `sessionState`. The mailbox comes from the verified `uid`, never from the
/// request.
pub(crate) async fn caller(pool: &AppPool, s: &Session) -> Caller {
    let iat = s.issued_at as f64;
    let Ok(actor) = setjoin_contracts::ids::ActorId::new(s.user_id) else {
        return Caller::Unavailable;
    };
    let user = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        setjoin_contracts::ids::Generation(1),
    );
    let Ok(rows) = pool
        .run_user_read_pipelined(
            &user,
            CALLER_FIRST_SQL,
            &[
                (&s.user_id, Type::INT8),
                (&iat, Type::FLOAT8),
                (&s.jti, Type::TEXT),
                (&s.family, Type::TEXT),
            ],
        )
        .await
    else {
        return Caller::Unavailable;
    };
    let step = parse_caller_first_rows(s, &rows);
    let (mailbox, verified_mb) = match step {
        CallerFirstStep::Done(c) => return c,
        CallerFirstStep::NeedMailboxStates {
            actor_id,
            mb_id,
            mailbox,
            ..
        } => (
            mailbox,
            setjoin_pg::mint::mailbox(
                setjoin_pg_mint::AUTHORITY,
                actor_id,
                mb_id,
                setjoin_contracts::ids::Generation(1),
            ),
        ),
    };
    let Ok(st_rows) = pool
        .run_mailbox_read_pipelined(
            &verified_mb,
            CALLER_MAILBOX_STATES_SQL,
            &[(&mailbox, Type::INT8)],
        )
        .await
    else {
        return Caller::Unavailable;
    };
    finish_caller(step, &st_rows)
}

/// Load `SessionState` for a member already admitted by [`crate::policy_gate::PolicyGate`],
/// reusing user-scoped and mailbox-scoped read contracts without re-running revocation checks.
pub(crate) async fn load_session_state(
    pool: &AppPool,
    actor: setjoin_contracts::ids::ActorId,
    primary_mailbox: Option<setjoin_contracts::ids::MailboxId>,
) -> Option<SessionState> {
    let user = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        setjoin_contracts::ids::Generation(1),
    );
    let user_id = actor.get();
    let rows = pool
        .run_user_read_pipelined(
            &user,
            "SELECT m.jmap_email_state::int8, m.jmap_mailbox_state::int8, \
                    m.jmap_thread_state::int8, m.jmap_tag_state::int8, \
                    floor(extract(epoch FROM u.updated_at))::int8 \
               FROM mailboxes m JOIN users u ON u.id = m.user_id \
              WHERE m.user_id = $1 AND m.is_primary = TRUE LIMIT 1",
            &[(&user_id, Type::INT8)],
        )
        .await
        .ok()?;
    let Some(r) = rows.first() else {
        return Some(SessionState::default());
    };
    let (Some(email), Some(mailbox), Some(thread), Some(tag), Some(identity)) = (
        r.get::<_, Option<i64>>(0),
        r.get::<_, Option<i64>>(1),
        r.get::<_, Option<i64>>(2),
        r.get::<_, Option<i64>>(3),
        r.get::<_, Option<i64>>(4),
    ) else {
        return None;
    };
    let Some(mb_id) = primary_mailbox else {
        return Some(SessionState {
            email,
            mailbox,
            thread,
            tag,
            calendar: 0,
            contact: 0,
            task: 0,
            identity,
        });
    };
    let verified_mb = setjoin_pg::mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        actor,
        mb_id,
        setjoin_contracts::ids::Generation(1),
    );
    let mb_raw = mb_id.get();
    let st_rows = pool
        .run_mailbox_read_pipelined(
            &verified_mb,
            CALLER_MAILBOX_STATES_SQL,
            &[(&mb_raw, Type::INT8)],
        )
        .await
        .ok()?;
    let sr = st_rows.first()?;
    Some(SessionState {
        email,
        mailbox,
        thread,
        tag,
        calendar: sr.get::<_, Option<i64>>(0)?,
        contact: sr.get::<_, Option<i64>>(1)?,
        task: sr.get::<_, Option<i64>>(2)?,
        identity,
    })
}

/// Active actor roles, using `shared/permissions.ResolveAuthority`'s live
/// assignment predicate. Never resolve a role from a token or request field.
/// Read errors defer the request rather than manufacturing empty authority.
pub(crate) async fn roles(pool: &setjoin_pg::AppPool, user: i64) -> Option<Vec<i64>> {
    let actor = setjoin_contracts::ids::ActorId::new(user).ok()?;
    let principal = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        setjoin_contracts::ids::Generation(1),
    );
    let rows = pool
        .run_user_read_pipelined(
            &principal,
            "SELECT ra.role_group_id FROM admin_role_assignments ra \
             JOIN admin_role_groups rg ON rg.id = ra.role_group_id \
             WHERE ra.user_id = $1 \
               AND (ra.expires_at IS NULL OR ra.expires_at > now()) \
               AND admin_assignment_active(ra.eligible, ra.activated_until) \
             ORDER BY ra.role_group_id",
            &[(&user, Type::INT8)],
        )
        .await
        .ok()?;
    Some(rows.iter().map(|r| r.get(0)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_state_encodes_in_go_wire_order() {
        let s = SessionState {
            email: 1,
            mailbox: 2,
            thread: 3,
            tag: 4,
            calendar: 5,
            contact: 6,
            task: 7,
            identity: 1_761_700_000,
        };
        assert_eq!(s.encode(), "1-2-3-4-5-6-7-1761700000");
    }

    #[tokio::test]
    async fn route_enabled_and_load_session_state_fail_closed_without_db() {
        let pool = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(!route_enabled(&pool, "feature.agent_access").await);
        assert!(load_session_state(&pool, setjoin_contracts::ids::ActorId::new(1).unwrap(), None)
            .await
            .is_none());
        let bad_sess = Session {
            user_id: 0,
            email: String::new(),
            issued_at: 0,
            jti: String::new(),
            family: String::new(),
            domain_scope: None,
            admin: false,
            permissions: Vec::new(),
            auth_time: None,
            acr: String::new(),
            amr: Vec::new(),
            device_id: String::new(),
            actor_id: None,
        };
        assert!(matches!(caller(&pool, &bad_sess).await, Caller::Unavailable));
        let mut active_sess = bad_sess;
        active_sess.user_id = 1;
        assert!(matches!(caller(&pool, &active_sess).await, Caller::Unavailable));
        assert!(load_session_state(
            &pool,
            setjoin_contracts::ids::ActorId::new(1).unwrap(),
            Some(setjoin_contracts::ids::MailboxId::new(1).unwrap()),
        )
        .await
        .is_none());
    }
}
