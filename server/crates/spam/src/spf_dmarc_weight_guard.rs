//! In-memory preflight for tenant spam policy edits and verdict previews.
//! Supply live principal evidence and resolved policy IDs from the trusted
//! caller, never from an edit payload. An error must stop the operation.
//! This guard neither grants write authority nor replaces delivery checks.
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub const MAX_OVERRIDES_PER_TENANT: usize = 256;
pub const MAX_WEIGHT: f64 = 10.0;
// Delivery's default spam threshold and SMTP's DMARC quarantine minimum.
pub const AUTH_FAIL_FLOOR: f64 = 5.0;
pub const DMARC_ENFORCEMENT_FLOOR: f64 = 10.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicyId,
    InvalidWeight,
    MissingPolicy,
    UnknownVerdict,
    Capacity,
}

#[derive(Clone, Copy)]
pub enum Sod<'a> {
    Disabled,
    Enforced(&'a [&'a str]),
}

/// Project one live RBAC assignment, keeping permission and reach together.
/// Only a tenant-wide assignment supplies Some(tenant_id). Global, OU-only
/// and ambiguous reach cannot authorize a tenant policy edit.
#[derive(Clone, Copy)]
pub struct AdminGrant<'a> {
    pub actor_id: i64,
    pub generation: u64,
    pub tenant_scope: Option<i64>,
    pub permission: &'a str,
    pub sod: Sod<'a>,
    /// Exclusive end of the verified authorization window in Unix seconds.
    pub valid_until: i64,
}

/// Authenticated session and its current admin proof for this request.
/// Supply None for a missing or revoked grant. Never cache this projection.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub actor_id: i64,
    pub generation: u64,
    pub tenant_id: Option<i64>,
    pub guest: bool,
    pub impersonated: bool,
    pub agent: bool,
    pub grant: Option<AdminGrant<'a>>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.actor_id <= 0
            || self.generation == 0
            || tenant_id <= 0
            || self.tenant_id != Some(tenant_id)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant_id: i64, now: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant_id)?;
        let grant = self.grant.ok_or(Denial::Forbidden)?;
        if now < 0
            || now >= grant.valid_until
            || grant.actor_id != self.actor_id
            || grant.generation != self.generation
            || grant.tenant_scope != Some(tenant_id)
            || grant.permission != "security.write"
            || !matches!(grant.sod, Sod::Disabled | Sod::Enforced(["security"]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Additive penalty points. Passing and absent mechanisms earn no credit.
#[derive(Clone, Copy)]
pub struct Weights {
    pub spf_fail: f64,
    pub spf_softfail: f64,
    pub dkim_fail: f64,
    pub dmarc_fail: f64,
}

impl Weights {
    fn validate(self) -> Result<(), Denial> {
        for weight in [
            self.spf_fail,
            self.spf_softfail,
            self.dkim_fail,
            self.dmarc_fail,
        ] {
            if !weight.is_finite() || !(0.0..=MAX_WEIGHT).contains(&weight) {
                return Err(Denial::InvalidWeight);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Spf {
    None,
    Neutral,
    Pass,
    SoftFail,
    Fail,
    Unknown,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Dkim {
    None,
    Pass,
    Fail,
    Unknown,
}

/// Quarantine and Reject are evaluated failures on this message. A published
/// policy alone does not imply either outcome.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Dmarc {
    None,
    Pass,
    Fail,
    Quarantine,
    Reject,
    Unknown,
}

/// Trusted match for this recipient and message, resolved upstream.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Allowlist {
    None,
    User,
    Domain,
}

/// Use verifier results, never inbound headers. Map errors or incomplete
/// evidence to Unknown. None means an explicit result of no record/signature.
#[derive(Clone, Copy)]
pub struct Verdicts {
    pub spf: Spf,
    pub dkim: Dkim,
    pub dmarc: Dmarc,
    pub allowlist: Allowlist,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Scored,
    Allowlisted,
    Spam,
    Quarantine,
    Reject,
}

/// Minimum action and authentication contribution only. Preserve stronger
/// findings from other filters even when this contribution is allowlisted.
#[must_use = "enforce the minimum action independently of the numeric score"]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Decision {
    pub action: Action,
    pub score: f64,
}

impl Verdicts {
    fn score(self, weights: Weights) -> Decision {
        // At most three validated terms in [0, 10] can contribute. Floors
        // depend on the verdicts themselves, even if every weight is zero.
        let mut score = match self.spf {
            Spf::Fail => weights.spf_fail,
            Spf::SoftFail => weights.spf_softfail,
            _ => 0.0,
        };
        if self.dkim == Dkim::Fail {
            score += weights.dkim_fail;
        }
        let dmarc_failed = matches!(self.dmarc, Dmarc::Fail | Dmarc::Quarantine | Dmarc::Reject);
        if dmarc_failed {
            score += weights.dmarc_fail;
        }
        let (action, score) = match self.dmarc {
            Dmarc::Reject => (Action::Reject, score.max(DMARC_ENFORCEMENT_FLOOR)),
            Dmarc::Quarantine => (Action::Quarantine, score.max(DMARC_ENFORCEMENT_FLOOR)),
            _ if dmarc_failed || self.spf == Spf::Fail || self.dkim == Dkim::Fail => {
                (Action::Spam, score.max(AUTH_FAIL_FLOOR))
            }
            _ if self.allowlist != Allowlist::None => (Action::Allowlisted, 0.0),
            _ => (Action::Scored, score),
        };
        Decision { action, score }
    }
}

/// Keep one bucket per routed tenant across admins. Policy IDs are local
/// to that tenant. Missing overrides never select another policy implicitly.
pub struct TenantOverrides {
    tenant_id: i64,
    policies: HashMap<i64, Weights>,
}

impl TenantOverrides {
    pub fn new(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            policies: HashMap::new(),
        }
    }

    fn check(&self, access: Access<'_>, now: i64, policy_id: i64) -> Result<(), Denial> {
        access.authorize(self.tenant_id, now)?;
        if policy_id <= 0 {
            return Err(Denial::InvalidPolicyId);
        }
        Ok(())
    }

    pub fn set(
        &mut self,
        access: Access<'_>,
        now: i64,
        policy_id: i64,
        weights: Weights,
    ) -> Result<(), Denial> {
        self.check(access, now, policy_id)?;
        weights.validate()?;
        if let Some(current) = self.policies.get_mut(&policy_id) {
            *current = weights;
            return Ok(());
        }
        if self.policies.len() >= MAX_OVERRIDES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        self.policies.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.policies.insert(policy_id, weights);
        Ok(())
    }

    pub fn remove(&mut self, access: Access<'_>, now: i64, policy_id: i64) -> Result<(), Denial> {
        self.check(access, now, policy_id)?;
        self.policies
            .remove(&policy_id)
            .ok_or(Denial::MissingPolicy)?;
        Ok(())
    }

    pub fn evaluate(
        &self,
        access: Access<'_>,
        now: i64,
        policy_id: i64,
        verdicts: Verdicts,
    ) -> Result<Decision, Denial> {
        self.check(access, now, policy_id)?;
        if verdicts.spf == Spf::Unknown
            || verdicts.dkim == Dkim::Unknown
            || verdicts.dmarc == Dmarc::Unknown
        {
            return Err(Denial::UnknownVerdict);
        }
        let weights = self.policies.get(&policy_id).ok_or(Denial::MissingPolicy)?;
        Ok(verdicts.score(*weights))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRANT: AdminGrant<'static> = AdminGrant {
        actor_id: 42,
        generation: 3,
        tenant_scope: Some(7),
        permission: "security.write",
        sod: Sod::Enforced(&["security"]),
        valid_until: 100,
    };
    const ADMIN: Access<'static> = Access {
        actor_id: 42,
        generation: 3,
        tenant_id: Some(7),
        guest: false,
        impersonated: false,
        agent: false,
        grant: Some(GRANT),
    };
    const WEIGHTS: Weights = Weights {
        spf_fail: 6.0,
        spf_softfail: 1.5,
        dkim_fail: 7.0,
        dmarc_fail: 8.0,
    };
    const ZERO: Weights = Weights {
        spf_fail: 0.0,
        spf_softfail: 0.0,
        dkim_fail: 0.0,
        dmarc_fail: 0.0,
    };
    const CLEAR: Verdicts = Verdicts {
        spf: Spf::Pass,
        dkim: Dkim::Pass,
        dmarc: Dmarc::Pass,
        allowlist: Allowlist::None,
    };
    const SOFT: Verdicts = Verdicts {
        spf: Spf::SoftFail,
        ..CLEAR
    };

    fn configured(weights: Weights) -> TenantOverrides {
        let mut bucket = TenantOverrides::new(7);
        bucket.set(ADMIN, 0, 1, weights).unwrap();
        bucket
    }

    fn assert_forbidden(access: Access<'_>, now: i64) {
        let mut bucket = configured(WEIGHTS);
        let bad = Weights {
            spf_fail: f64::NAN,
            ..WEIGHTS
        };
        let unknown = Verdicts {
            spf: Spf::Unknown,
            ..CLEAR
        };
        assert_eq!(bucket.set(access, now, 0, bad), Err(Denial::Forbidden));
        assert_eq!(bucket.set(access, now, 1, ZERO), Err(Denial::Forbidden));
        assert_eq!(
            bucket.evaluate(access, now, 2, unknown),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            bucket.evaluate(access, now, 1, CLEAR),
            Err(Denial::Forbidden)
        );
        assert_eq!(bucket.remove(access, now, 1), Err(Denial::Forbidden));
        assert_eq!(bucket.evaluate(ADMIN, 99, 1, SOFT).unwrap().score, 1.5);
    }

    #[test]
    fn checks_direct_session_and_binding_before_validation_or_lookup() {
        for user in [
            Access {
                guest: true,
                ..ADMIN
            },
            Access {
                impersonated: true,
                ..ADMIN
            },
            Access {
                agent: true,
                ..ADMIN
            },
            Access {
                tenant_id: None,
                ..ADMIN
            },
            Access {
                tenant_id: Some(8),
                ..ADMIN
            },
            Access {
                grant: None,
                ..ADMIN
            },
            Access {
                actor_id: 0,
                grant: Some(AdminGrant {
                    actor_id: 0,
                    ..GRANT
                }),
                ..ADMIN
            },
            Access {
                generation: 0,
                grant: Some(AdminGrant {
                    generation: 0,
                    ..GRANT
                }),
                ..ADMIN
            },
        ] {
            assert_forbidden(user, 1);
        }
        assert_forbidden(ADMIN, -1);
        assert_forbidden(ADMIN, 100);
        assert_forbidden(ADMIN, i64::MAX);
    }

    #[test]
    fn requires_one_exact_live_tenant_permission_and_security_class() {
        for grant in [
            AdminGrant {
                actor_id: 43,
                ..GRANT
            },
            AdminGrant {
                generation: 4,
                ..GRANT
            },
            AdminGrant {
                tenant_scope: None,
                ..GRANT
            },
            AdminGrant {
                tenant_scope: Some(8),
                ..GRANT
            },
            AdminGrant {
                permission: "mail.security",
                ..GRANT
            },
            AdminGrant {
                permission: "security.write.extra",
                ..GRANT
            },
            AdminGrant {
                permission: "*",
                ..GRANT
            },
            AdminGrant {
                sod: Sod::Enforced(&[]),
                ..GRANT
            },
            AdminGrant {
                sod: Sod::Enforced(&["system"]),
                ..GRANT
            },
            AdminGrant {
                sod: Sod::Enforced(&["security", "audit"]),
                ..GRANT
            },
        ] {
            assert_forbidden(
                Access {
                    grant: Some(grant),
                    ..ADMIN
                },
                1,
            );
        }
        let grant = AdminGrant {
            sod: Sod::Disabled,
            ..GRANT
        };
        let access = Access {
            grant: Some(grant),
            ..ADMIN
        };
        assert!(configured(WEIGHTS).evaluate(access, 99, 1, CLEAR).is_ok());
    }

    #[test]
    fn every_weight_is_checked_before_insertion_or_replacement() {
        let mut bucket = configured(WEIGHTS);
        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -f64::MIN_POSITIVE,
            MAX_WEIGHT.next_up(),
            f64::MAX,
        ] {
            for weights in [
                Weights {
                    spf_fail: bad,
                    ..ZERO
                },
                Weights {
                    spf_softfail: bad,
                    ..ZERO
                },
                Weights {
                    dkim_fail: bad,
                    ..ZERO
                },
                Weights {
                    dmarc_fail: bad,
                    ..ZERO
                },
            ] {
                for id in [1, 2] {
                    assert_eq!(
                        bucket.set(ADMIN, 1, id, weights),
                        Err(Denial::InvalidWeight)
                    );
                }
            }
        }
        assert_eq!(bucket.evaluate(ADMIN, 1, 1, SOFT).unwrap().score, 1.5);
        assert_eq!(
            bucket.evaluate(ADMIN, 1, 2, SOFT),
            Err(Denial::MissingPolicy)
        );
    }

    #[test]
    fn failure_floors_survive_zero_weights_and_both_allowlists() {
        let bucket = configured(ZERO);
        for allowlist in [Allowlist::None, Allowlist::User, Allowlist::Domain] {
            for spf in [Spf::Pass, Spf::Fail] {
                for dkim in [Dkim::Pass, Dkim::Fail] {
                    for (dmarc, action, score) in [
                        (Dmarc::Pass, Action::Spam, 5.0),
                        (Dmarc::Fail, Action::Spam, 5.0),
                        (Dmarc::Quarantine, Action::Quarantine, 10.0),
                        (Dmarc::Reject, Action::Reject, 10.0),
                    ] {
                        if spf == Spf::Pass && dkim == Dkim::Pass && dmarc == Dmarc::Pass {
                            continue;
                        }
                        let verdicts = Verdicts {
                            spf,
                            dkim,
                            dmarc,
                            allowlist,
                        };
                        assert_eq!(
                            bucket.evaluate(ADMIN, 1, 1, verdicts),
                            Ok(Decision { action, score })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn scores_each_signal_and_preserves_penalties_above_the_floor() {
        let bucket = configured(WEIGHTS);
        for (spf, dkim, dmarc, score) in [
            (Spf::Fail, Dkim::Pass, Dmarc::Pass, 6.0),
            (Spf::Pass, Dkim::Fail, Dmarc::Pass, 7.0),
            (Spf::None, Dkim::None, Dmarc::Fail, 8.0),
            (Spf::SoftFail, Dkim::Fail, Dmarc::Fail, 16.5),
        ] {
            let verdicts = Verdicts {
                spf,
                dkim,
                dmarc,
                allowlist: Allowlist::User,
            };
            assert_eq!(
                bucket.evaluate(ADMIN, 1, 1, verdicts),
                Ok(Decision {
                    action: Action::Spam,
                    score
                })
            );
        }
        let max = configured(Weights {
            spf_fail: MAX_WEIGHT,
            spf_softfail: MAX_WEIGHT,
            dkim_fail: MAX_WEIGHT,
            dmarc_fail: MAX_WEIGHT,
        });
        let rejected = Verdicts {
            spf: Spf::Fail,
            dkim: Dkim::Fail,
            dmarc: Dmarc::Reject,
            allowlist: Allowlist::Domain,
        };
        assert_eq!(
            max.evaluate(ADMIN, 1, 1, rejected),
            Ok(Decision {
                action: Action::Reject,
                score: 30.0
            })
        );
    }

    #[test]
    fn allowlists_can_waive_soft_penalties_but_never_unknown_evidence() {
        let bucket = configured(WEIGHTS);
        assert_eq!(
            bucket.evaluate(ADMIN, 1, 1, CLEAR),
            Ok(Decision {
                action: Action::Scored,
                score: 0.0
            })
        );
        assert_eq!(
            bucket.evaluate(ADMIN, 1, 1, SOFT),
            Ok(Decision {
                action: Action::Scored,
                score: 1.5
            })
        );
        for allowlist in [Allowlist::User, Allowlist::Domain] {
            let listed = Verdicts { allowlist, ..SOFT };
            assert_eq!(
                bucket.evaluate(ADMIN, 1, 1, listed),
                Ok(Decision {
                    action: Action::Allowlisted,
                    score: 0.0
                })
            );
            for verdicts in [
                Verdicts {
                    spf: Spf::Unknown,
                    ..listed
                },
                Verdicts {
                    dkim: Dkim::Unknown,
                    ..listed
                },
                Verdicts {
                    dmarc: Dmarc::Unknown,
                    ..listed
                },
            ] {
                assert_eq!(
                    bucket.evaluate(ADMIN, 1, 2, verdicts),
                    Err(Denial::UnknownVerdict)
                );
            }
        }
    }

    #[test]
    fn capacity_is_per_tenant_and_replacements_need_no_extra_slot() {
        let mut full = TenantOverrides::new(7);
        let mut other = TenantOverrides::new(8);
        let other_admin = Access {
            tenant_id: Some(8),
            grant: Some(AdminGrant {
                tenant_scope: Some(8),
                ..GRANT
            }),
            ..ADMIN
        };
        for id in 1..=i64::try_from(MAX_OVERRIDES_PER_TENANT).unwrap() {
            full.set(ADMIN, 1, id, ZERO).unwrap();
        }
        assert_eq!(full.set(ADMIN, 1, i64::MAX, ZERO), Err(Denial::Capacity));
        assert_eq!(full.set(ADMIN, 1, 1, WEIGHTS), Ok(()));
        assert_eq!(other.set(other_admin, 1, 1, ZERO), Ok(()));
        assert_eq!(other.evaluate(ADMIN, 1, 1, SOFT), Err(Denial::Forbidden));
        assert_eq!(full.evaluate(ADMIN, 1, 1, SOFT).unwrap().score, 1.5);
        assert_eq!(other.evaluate(other_admin, 1, 1, SOFT).unwrap().score, 0.0);
        assert_eq!(full.remove(ADMIN, 1, 1), Ok(()));
        assert_eq!(full.remove(ADMIN, 1, 1), Err(Denial::MissingPolicy));
        assert_eq!(full.set(ADMIN, 1, i64::MAX, ZERO), Ok(()));
    }

    #[test]
    fn invalid_identifiers_and_denials_disclose_no_input() {
        for id in [0, -1, i64::MIN] {
            let mut bucket = TenantOverrides::new(id);
            let access = Access {
                tenant_id: Some(id),
                grant: Some(AdminGrant {
                    tenant_scope: Some(id),
                    ..GRANT
                }),
                ..ADMIN
            };
            assert_eq!(bucket.set(access, 1, 1, ZERO), Err(Denial::Forbidden));
            assert_eq!(
                configured(ZERO).remove(ADMIN, 1, id),
                Err(Denial::InvalidPolicyId)
            );
        }
        let grant = AdminGrant {
            permission: "private@example.test",
            ..GRANT
        };
        let access = Access {
            grant: Some(grant),
            ..ADMIN
        };
        let denial = configured(ZERO).evaluate(access, 1, 1, SOFT).unwrap_err();
        assert_eq!(format!("{denial:?}"), "Forbidden");
    }
}
