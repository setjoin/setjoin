//! Process-local Web collaboration pilot gate (#1152, G04 Stage A).
//!
//! Only the trusted host may change policy. For admission and every dispatch,
//! derive the current key from verified tenant membership, the sealed user's
//! ActorId and the server-selected feature. Existing ACLs and entitlements
//! still apply. Serialize dispatch with policy changes and fail closed while
//! restoring policy. The host owns transport teardown and cross-host shutdown.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::ActorId;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidInput {
    Tenant,
    FeatureFlag,
}

/// Exact key shared by policy rules and live checks. No wildcard or aliasing.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct Enrollment {
    tenant_id: i64,
    user_id: ActorId,
    feature_flag: String,
}

impl Enrollment {
    /// Flags are case-sensitive, up to 128 bytes, with nonempty dot-separated
    /// segments containing ASCII letters, digits, underscores or hyphens.
    pub fn new(tenant_id: i64, user_id: ActorId, feature_flag: &str) -> Result<Self, InvalidInput> {
        if tenant_id <= 0 {
            return Err(InvalidInput::Tenant);
        }
        if feature_flag.len() > 128
            || feature_flag.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        {
            return Err(InvalidInput::FeatureFlag);
        }
        Ok(Self {
            tenant_id,
            user_id,
            feature_flag: feature_flag.to_owned(),
        })
    }
}

enum Rule {
    Allow(Arc<()>),
    Deny,
}

/// Opaque handle. Each enablement and grant has a unique allocation. Holding
/// the old allocations prevents identity reuse even across policy replacement.
pub struct PilotSession {
    enablement: Arc<()>,
    grant: Arc<()>,
}

/// Starts with all tenants off and no enrollments. Keep one live policy per host.
#[derive(Default)]
pub struct WebCollabPilot {
    enabled_tenants: BTreeMap<i64, Arc<()>>,
    rules: BTreeMap<Enrollment, Rule>,
}

impl WebCollabPilot {
    /// Re-enabling retains rules for fresh admissions only.
    pub fn enable_tenant(&mut self, tenant_id: i64) -> Result<(), InvalidInput> {
        if tenant_id <= 0 {
            return Err(InvalidInput::Tenant);
        }
        self.enabled_tenants
            .entry(tenant_id)
            .or_insert_with(|| Arc::new(()));
        Ok(())
    }

    pub fn disable_tenant(&mut self, tenant_id: i64) {
        self.enabled_tenants.remove(&tenant_id);
    }

    /// Immediately invalidate every session and stop admission in every tenant.
    /// No session scan or expiry delay. Already dispatched work is host-owned.
    pub fn kill_switch(&mut self) {
        self.enabled_tenants.clear();
    }

    /// Idempotent. An explicit deny always wins, regardless of insertion order.
    pub fn enroll(&mut self, key: Enrollment) {
        self.rules
            .entry(key)
            .or_insert_with(|| Rule::Allow(Arc::new(())));
    }

    pub fn deny(&mut self, key: Enrollment) {
        self.rules.insert(key, Rule::Deny);
    }

    /// Clearing either rule leaves the tuple unenrolled.
    pub fn clear_rule(&mut self, key: &Enrollment) {
        self.rules.remove(key);
    }

    fn lookup(&self, key: &Enrollment) -> Option<(&Arc<()>, &Arc<()>)> {
        let enablement = self.enabled_tenants.get(&key.tenant_id)?;
        match self.rules.get(key)? {
            Rule::Allow(grant) => Some((enablement, grant)),
            Rule::Deny => None,
        }
    }

    pub fn admit(&self, key: &Enrollment) -> Option<PilotSession> {
        let (enablement, grant) = self.lookup(key)?;
        Some(PilotSession {
            enablement: Arc::clone(enablement),
            grant: Arc::clone(grant),
        })
    }

    /// Check the current authenticated tuple before each protected operation.
    #[must_use]
    pub fn is_active(&self, session: &PilotSession, current: &Enrollment) -> bool {
        self.lookup(current).is_some_and(|(enablement, grant)| {
            Arc::ptr_eq(enablement, &session.enablement) && Arc::ptr_eq(grant, &session.grant)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(tenant: i64, user: i64, flag: &str) -> Enrollment {
        Enrollment::new(tenant, ActorId::new(user).unwrap(), flag).unwrap()
    }

    #[test]
    fn rejects_invalid_tenants_and_ambiguous_flags() {
        let mut pilot = WebCollabPilot::default();
        let user = ActorId::new(7).unwrap();
        for tenant in [-1, 0] {
            assert_eq!(pilot.enable_tenant(tenant), Err(InvalidInput::Tenant));
            assert!(Enrollment::new(tenant, user, "feature.chat").is_err());
        }
        for flag in ["", "*", "feature.*", " chat", "chat\n", "a..b", "a.", ".b"] {
            assert!(Enrollment::new(1, user, flag).is_err());
        }
        assert!(Enrollment::new(1, user, &"a".repeat(128)).is_ok());
        assert!(Enrollment::new(1, user, &"a".repeat(129)).is_err());
    }

    #[test]
    fn requires_both_enablement_and_exact_enrollment() {
        let mut pilot = WebCollabPilot::default();
        let alice = key(1, 7, "feature.chat");
        assert!(pilot.admit(&alice).is_none());
        pilot.enroll(alice.clone());
        assert!(pilot.admit(&alice).is_none());
        pilot.enable_tenant(1).unwrap();
        pilot.enable_tenant(2).unwrap();
        let session = pilot.admit(&alice).unwrap();
        for other in [
            key(2, 7, "feature.chat"),
            key(1, 8, "feature.chat"),
            key(1, 7, "feature.chat_extra"),
            key(1, 7, "feature.Chat"),
        ] {
            assert!(pilot.admit(&other).is_none());
            pilot.enroll(other.clone());
            assert!(pilot.admit(&other).is_some());
            assert!(!pilot.is_active(&session, &other));
            pilot.deny(other);
            assert!(pilot.is_active(&session, &alice));
        }
        pilot.enable_tenant(1).unwrap();
        pilot.enroll(alice.clone());
        assert!(pilot.is_active(&session, &alice));
    }

    #[test]
    fn deny_wins_in_either_order_and_regrant_requires_fresh_admission() {
        let mut pilot = WebCollabPilot::default();
        let alice = key(1, 7, "feature.chat");
        pilot.deny(alice.clone());
        pilot.enroll(alice.clone());
        pilot.enable_tenant(1).unwrap();
        assert!(pilot.admit(&alice).is_none());
        pilot.clear_rule(&alice);
        pilot.enroll(alice.clone());
        let session = pilot.admit(&alice).unwrap();
        pilot.deny(alice.clone());
        assert!(!pilot.is_active(&session, &alice));
        assert!(pilot.admit(&alice).is_none());
        pilot.enroll(alice.clone());
        assert!(pilot.admit(&alice).is_none());
        pilot.clear_rule(&alice);
        assert!(pilot.admit(&alice).is_none());
        pilot.enroll(alice.clone());
        assert!(!pilot.is_active(&session, &alice));
        let fresh = pilot.admit(&alice).unwrap();
        pilot.clear_rule(&alice);
        assert!(!pilot.is_active(&fresh, &alice));
        pilot.enroll(alice.clone());
        assert!(!pilot.is_active(&fresh, &alice));
    }

    #[test]
    fn tenant_shutdown_is_scoped_and_global_kill_invalidates_every_session() {
        let mut pilot = WebCollabPilot::default();
        let first = key(1, 7, "feature.chat");
        let second = key(2, 7, "feature.chat");
        for tenant in [1, 2] {
            pilot.enable_tenant(tenant).unwrap();
        }
        pilot.enroll(first.clone());
        pilot.enroll(second.clone());
        let old = pilot.admit(&first).unwrap();
        let other = pilot.admit(&second).unwrap();
        pilot.disable_tenant(1);
        assert!(!pilot.is_active(&old, &first));
        assert!(pilot.admit(&first).is_none());
        assert!(pilot.is_active(&other, &second));
        pilot.enable_tenant(1).unwrap();
        assert!(!pilot.is_active(&old, &first));
        let phone = pilot.admit(&first).unwrap();
        let desktop = pilot.admit(&first).unwrap();

        pilot.kill_switch();
        assert!(!pilot.is_active(&phone, &first));
        assert!(!pilot.is_active(&desktop, &first));
        assert!(!pilot.is_active(&other, &second));
        assert!(pilot.admit(&first).is_none());
        assert!(pilot.admit(&second).is_none());
        pilot.kill_switch();
        pilot.enable_tenant(1).unwrap();
        assert!(!pilot.is_active(&phone, &first));
        assert!(pilot.admit(&first).is_some());
        assert!(pilot.admit(&second).is_none());
    }

    #[test]
    fn replacement_policy_rejects_sessions_even_with_identical_rules() {
        let alice = key(1, 7, "feature.chat");
        let configured = || {
            let mut pilot = WebCollabPilot::default();
            pilot.enable_tenant(1).unwrap();
            pilot.enroll(alice.clone());
            pilot
        };
        let session = configured().admit(&alice).unwrap();
        let replacement = configured();
        assert!(!replacement.is_active(&session, &alice));
        assert!(replacement.admit(&alice).is_some());
    }
}
