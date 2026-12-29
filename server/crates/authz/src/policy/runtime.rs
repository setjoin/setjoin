//! Live policy metadata and scope caches. Revocation-sensitive runtime decisions
//! are never cached; only the raw, unfiltered policy set is shared across users.
use super::{
    eval::{evaluate, text, Context, Result, Snapshot},
    store,
};
use crate::groups::GroupResolver;
use setjoin_pg::AppPool;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Default)]
struct State {
    initialized: bool,
    open: bool,
    break_glass: Vec<i64>,
    loaded: bool,
    cache: Option<(Instant, Arc<Snapshot>)>,
    role_epoch: u64,
    roles: HashMap<i64, (Instant, Vec<i64>)>,
}
impl State {
    fn invalidate_roles(&mut self, user_id: i64) {
        self.role_epoch = self.role_epoch.wrapping_add(1);
        self.roles.remove(&user_id);
    }

    fn cache_roles_if_current(&mut self, epoch: u64, user_id: i64, roles: &[i64]) {
        if self.role_epoch == epoch {
            self.roles.insert(user_id, (Instant::now(), roles.to_vec()));
        }
    }
}
pub struct Engine {
    pool: AppPool,
    groups: Arc<GroupResolver>,
    state: Mutex<State>,
}
impl Engine {
    pub fn new(pool: AppPool) -> Self {
        let groups = Arc::new(GroupResolver::new(pool.clone()));
        Self::with_group_resolver(pool, groups)
    }

    pub fn with_group_resolver(pool: AppPool, groups: Arc<GroupResolver>) -> Self {
        Self {
            pool,
            groups,
            state: Mutex::new(State::default()),
        }
    }

    pub fn group_resolver(&self) -> &Arc<GroupResolver> {
        &self.groups
    }
    async fn initialize_state(&self, s: &mut State) {
        if s.initialized {
            return;
        }
        // The deprecated CONDITIONAL_ACCESS_FAIL_CLOSED constructor argument
        // maps to closed; ca_fail_mode is Go's sole effective startup posture.
        s.open = self
            .pool
            .run_public_read_pipelined(
                "SELECT value::text FROM system_config WHERE key='ca_fail_mode'",
                &[],
            )
            .await
            .ok()
            .and_then(|rows| rows.first().map(|r| r.get::<_, String>(0)))
            .is_some_and(|v| v.trim().trim_matches('"') == "open");
        if let Ok(ids) = store::break_glass(&self.pool).await {
            s.break_glass = ids;
        }
        s.initialized = true;
    }
    pub async fn initialize(&self) {
        let mut s = self.state.lock().await;
        self.initialize_state(&mut s).await;
    }
    /// NOTIFY invalidates policy/location/strength metadata but deliberately
    /// retains the independent 60 s membership cache and last break-glass on error.
    pub async fn invalidate(&self) {
        let mut s = self.state.lock().await;
        self.initialize_state(&mut s).await;
        s.cache = None;
        // Owner-approved security fix 2026-11-05 (#499): an invalidation also
        // clears `loaded`, so a failed reload fails closed ("cache never loaded")
        // instead of judging by the stale classification.
        {
            s.loaded = false;
        }
        if let Ok(ids) = store::break_glass(&self.pool).await {
            s.break_glass = ids;
        }
    }
    /// Authserver's reconnect contract clears stale exclusions on read errors.
    /// Gateway's `invalidate` deliberately retains its historical posture.
    pub async fn invalidate_auth(&self) -> std::result::Result<(), setjoin_pg::StatementFailure> {
        let mut s = self.state.lock().await;
        self.initialize_state(&mut s).await;
        s.cache = None;
        {
            s.loaded = false;
        }
        match store::break_glass(&self.pool).await {
            Ok(ids) => {
                s.break_glass = ids;
                Ok(())
            }
            Err(error) => {
                s.break_glass.clear();
                Err(error)
            }
        }
    }
    /// Clear one user's cached group/role membership (e.g. after SSO group settlement).
    pub async fn invalidate_user_scope(&self, user_id: i64) {
        self.groups.invalidate_user(user_id);
        self.state.lock().await.invalidate_roles(user_id);
    }
    pub async fn evaluate(&self, mut c: Context) -> Result {
        // Hold `self.state` only to read/refresh the shared policy snapshot and
        // check break-glass; release it before per-user DB I/O (groups, roles,
        // trust, geo) so concurrent CA evaluations never serialize on DB queries.
        let (snapshot, cached_roles, role_epoch) = {
            let mut s = self.state.lock().await;
            self.initialize_state(&mut s).await;
            // This must precede every policy/scope/error branch.
            if s.break_glass.contains(&c.user_id) {
                return Result {
                    reason: "break-glass exempt".into(),
                    ..Default::default()
                };
            }
            if s.cache
                .as_ref()
                .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(30))
            {
                let policies = match store::policies(&self.pool).await {
                    Ok(p) => p,
                    Err(_) => return failure(&s),
                };
                let locations = store::locations(&self.pool)
                    .await
                    .ok()
                    .or_else(|| s.cache.as_ref().and_then(|(_, v)| v.locations.clone()));
                let strengths = store::strengths(&self.pool).await.unwrap_or_else(|_| {
                    s.cache
                        .as_ref()
                        .map_or_else(Vec::new, |(_, v)| v.strengths.clone())
                });
                let snapshot = Arc::new(Snapshot {
                    policies,
                    locations,
                    strengths,
                    break_glass: s.break_glass.clone(),
                });
                s.cache = Some((Instant::now(), snapshot));
                s.loaded = true;
            }
            let snapshot = Arc::clone(&s.cache.as_ref().expect("loaded policy snapshot").1);
            let cached_roles = if c.user_id > 0 {
                s.roles
                    .get(&c.user_id)
                    .filter(|(at, _)| at.elapsed() < Duration::from_secs(60))
                    .map(|(_, r)| r.clone())
            } else {
                None
            };
            (snapshot, cached_roles, s.role_epoch)
        };

        if c.user_id > 0 {
            let membership = match self.groups.resolve(c.user_id).await {
                Ok(m) => m,
                Err(_) => return failure(&*self.state.lock().await),
            };
            let roles = match cached_roles {
                Some(roles) => roles,
                None => match store::resolve_active_roles(&self.pool, c.user_id).await {
                    Ok(roles) => {
                        self.state
                            .lock()
                            .await
                            .cache_roles_if_current(role_epoch, c.user_id, &roles);
                        roles
                    }
                    Err(_) => return failure(&*self.state.lock().await),
                },
            };
            c.group_ids = membership.ca_group_ids();
            c.role_group_ids = roles;
        }
        if snapshot.locations.is_none()
            && snapshot.policies.iter().any(|p| {
                ["location_in", "location_trusted"].iter().any(|k| {
                    // Go tests key presence before matching or scope filtering.
                    p.0["conditions"].get(*k).is_some()
                })
            })
        {
            return failure(&*self.state.lock().await);
        }
        if c.trust_tier.is_empty() {
            c.trust_tier = store::resolve_trust(&self.pool, &c).await;
        }
        // Owner-approved security fix 2026-11-05 (#499): a geo lookup error takes
        // the checked failure path; Go turned it into a low-risk result.
        c.geo_tier = match store::resolve_geo(&self.pool, &c.country).await {
            Ok(tier) => tier,

            Err(_) => return failure(&*self.state.lock().await),
        };
        c.score_band = risk_score(&c.geo_tier, c.feed_hits, c.vpn_score).1.into();
        let mut result = evaluate(&snapshot, &c);
        stamp_correlation(&mut result);
        result
    }
}
fn stamp_correlation(result: &mut Result) {
    if matches!(result.decision.as_str(), "block" | "step_up") {
        result.correlation_id = Some(super::eval::new_correlation_id());
    }
}
fn enforcing(actions: &serde_json::Value) -> bool {
    // Owner-approved security fix 2026-11-05 (#499): legacy `step_up` enforces.

    let is = |kind: &str| {
        (kind == "step_up")
            || matches!(
                kind,
                "block"
                    | "limited_web"
                    | "require_acr"
                    | "require_strength"
                    | "require_terms"
                    | "require_risk_remediation"
            )
    };
    if actions["require_compliant_device"] == true
        || is(text(actions, "action"))
        || is(text(actions, "type"))
    {
        return true;
    }
    if let Some(value) = actions.get("grants") {
        let Some(array) = value.as_array() else {
            return true;
        };
        if array.is_empty() {
            return true;
        }
        for value in array {
            let Some(map) = value.as_object() else {
                return true;
            };
            let (t, invalid) = super::grant_discriminator(map);
            if invalid
                || t.is_empty()
                || !super::allowed_action_names().contains(&t.as_str())
                || is(&t)
            {
                return true;
            }
        }
    } else {
        return !matches!(text(actions, "action"), "allow" | "notify");
    }
    false
}
fn failure(s: &State) -> Result {
    let (decision, reason) = if s.open {
        ("allow", "eval error (fail open)")
    } else if !s.loaded {
        ("block", "eval error (fail closed — cache never loaded)")
    } else if s.cache.as_ref().is_some_and(|(_, v)| {
        v.policies.iter().any(|p| {
            !matches!(text(&p.0, "state"), "off" | "report_only") && enforcing(&p.0["actions"])
        })
    }) {
        ("block", "eval error (fail closed)")
    } else {
        ("allow", "eval error (fail open — no enforcing policy)")
    };
    Result {
        decision: decision.into(),
        reason: reason.into(),
        ..Default::default()
    }
}
/// Immutable request-scoped Go IPRiskScorer inputs; HTTP runtime supplies no
/// feed/VPN inputs in frozen Go. Other callers may supply their collected signals.
pub fn risk_score(tier: &str, feed_hits: i32, vpn: i32) -> (i32, &'static str) {
    let feed = if feed_hits >= 2 {
        40
    } else if feed_hits == 1 {
        20
    } else {
        0
    };
    let geo = match tier {
        "low" => 0,
        "medium" => 15,
        "high" => 30,
        "critical" => 40,
        _ => 10,
    };
    let score = (feed + geo + vpn.clamp(0, 20)).clamp(0, 100);
    (
        score,
        if score <= 20 {
            "low"
        } else if score <= 50 {
            "medium"
        } else if score <= 80 {
            "high"
        } else {
            "critical"
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::eval::Policy;
    use serde_json::json;

    #[test]
    fn invalidation_prevents_an_in_flight_role_lookup_from_refilling_the_cache() {
        let mut state = State::default();
        let before = state.role_epoch;
        state.invalidate_roles(7);
        state.cache_roles_if_current(before, 7, &[]);
        assert!(!state.roles.contains_key(&7));

        state.cache_roles_if_current(state.role_epoch, 7, &[42]);
        state.cache_roles_if_current(before, 7, &[]);
        assert_eq!(state.roles[&7].1, [42]);
    }

    #[test]
    fn evaluation_failure_preserves_empty_grant_denials() {
        for (actions, decision, fallback) in [
            (json!({}), "block", "block"),
            (json!({"operator": "all"}), "block", "block"),
            (json!({"action": "unknown"}), "block", "block"),
            (json!({"action": "allow"}), "allow", "allow"),
            (json!({"action": "notify"}), "notify", "allow"),
            (json!({"grants": [{"type": "allow"}]}), "allow", "allow"),
        ] {
            let snapshot = Snapshot {
                policies: vec![Policy::from_document(json!({
                    "id": 1, "state": "on", "scope_type": "global", "actions": actions
                }))],
                ..Default::default()
            };
            let result = evaluate(&snapshot, &Context::default());
            assert_eq!(result.decision, decision, "{actions}");
            let cached = State {
                loaded: true,
                cache: Some((Instant::now(), Arc::new(snapshot))),
                ..Default::default()
            };
            assert_eq!(failure(&cached).decision, fallback, "{actions}");
        }
    }

    #[test]
    fn evaluation_failure_respects_enforced_limited_web() {
        for actions in [
            json!({"action": "limited_web"}),
            json!({"type": "limited_web"}),
            json!({"grants": [{"type": "limited_web"}]}),
        ] {
            for (state, open, expected) in [
                ("on", false, "block"),
                ("report_only", false, "allow"),
                ("on", true, "allow"),
            ] {
                let snapshot = Snapshot {
                    policies: vec![Policy::from_document(json!({
                        "state": state, "actions": actions
                    }))],
                    ..Default::default()
                };
                let cached = State {
                    loaded: true,
                    open,
                    cache: Some((Instant::now(), Arc::new(snapshot))),
                    ..Default::default()
                };
                assert_eq!(
                    failure(&cached).decision,
                    expected,
                    "{actions} {state} {open}"
                );
            }
        }
    }

    #[test]
    fn stamp_correlation_mints_per_event_id_only_for_enforcing_block_or_step_up() {
        let mut block = Result {
            decision: "block".into(),
            ..Default::default()
        };
        let mut block_again = block.clone();
        stamp_correlation(&mut block);
        stamp_correlation(&mut block_again);
        assert!(block
            .correlation_id
            .as_deref()
            .is_some_and(|s| s.starts_with("CA-")));
        assert!(block_again
            .correlation_id
            .as_deref()
            .is_some_and(|s| s.starts_with("CA-")));
        assert_ne!(block.correlation_id, block_again.correlation_id);

        let mut step_up = Result {
            decision: "step_up".into(),
            ..Default::default()
        };
        stamp_correlation(&mut step_up);
        assert!(step_up
            .correlation_id
            .as_deref()
            .is_some_and(|s| s.starts_with("CA-")));

        for decision in ["allow", "notify"] {
            let mut r = Result {
                decision: decision.into(),
                ..Default::default()
            };
            stamp_correlation(&mut r);
            assert_eq!(r.correlation_id, None);
        }
    }
}
