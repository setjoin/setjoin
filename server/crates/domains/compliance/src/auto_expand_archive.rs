//! In-memory planner for one tenant's primary and auxiliary archives.
//! The tenant budget covers the full capacity of every provisioned shard.
//! Serialize changes per tenant and use (tenant_id, shard_id) as the durable
//! provisioning key if a plan is handed to an external worker.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShardQuota {
    pub warning_bytes: u64,
    pub auto_expand_bytes: u64,
    pub prohibit_bytes: u64,
}

impl ShardQuota {
    fn valid(self) -> bool {
        0 < self.warning_bytes
            && self.warning_bytes < self.auto_expand_bytes
            && self.auto_expand_bytes < self.prohibit_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchivePolicy {
    pub primary: ShardQuota,
    pub auxiliary: ShardQuota,
    /// Includes the primary.
    pub max_shards: usize,
    pub max_tenant_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaState {
    Normal,
    Warning,
    AutoExpand,
    Prohibited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShardKind {
    Primary,
    Auxiliary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shard {
    pub id: u64,
    pub kind: ShardKind,
    pub quota: ShardQuota,
    pub used_bytes: u64,
}

impl Shard {
    /// Thresholds are inclusive. A prohibited shard still needs a successor.
    pub fn state(&self) -> QuotaState {
        if self.used_bytes >= self.quota.prohibit_bytes {
            QuotaState::Prohibited
        } else if self.used_bytes >= self.quota.auto_expand_bytes {
            QuotaState::AutoExpand
        } else if self.used_bytes >= self.quota.warning_bytes {
            QuotaState::Warning
        } else {
            QuotaState::Normal
        }
    }
}

/// Repeated planning for the same expansion always produces the same key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvisionRequest {
    pub tenant_id: i64,
    pub shard_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionOutcome {
    Provisioned,
    AlreadyProvisioned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTenant,
    InvalidPolicy,
    Suspended,
    Revoked,
    InvalidRequest,
    ShardLimit,
    TenantLimit,
    Prohibited,
    Overflow,
    AllocationFailed,
}

#[derive(Debug)]
pub struct ArchivePlanner {
    tenant_id: i64,
    policy: ArchivePolicy,
    access: Access,
    shards: Vec<Shard>,
    used_bytes: u64,
    reserved_bytes: u64,
}

impl ArchivePlanner {
    /// Start with an existing empty primary whose shard ID is 1.
    pub fn new(tenant_id: i64, policy: ArchivePolicy, access: Access) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidTenant);
        }
        if policy.max_shards == 0 || !policy.primary.valid() || !policy.auxiliary.valid() {
            return Err(Error::InvalidPolicy);
        }
        if policy.primary.prohibit_bytes > policy.max_tenant_bytes {
            return Err(Error::TenantLimit);
        }
        Ok(Self {
            tenant_id,
            policy,
            access,
            shards: vec![Shard {
                id: 1,
                kind: ShardKind::Primary,
                quota: policy.primary,
                used_bytes: 0,
            }],
            used_bytes: 0,
            reserved_bytes: policy.primary.prohibit_bytes,
        })
    }

    pub(crate) fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    pub fn shards(&self) -> &[Shard] {
        &self.shards
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Suspension is reversible. Revocation is terminal.
    pub fn set_access(&mut self, access: Access) -> Result<(), Error> {
        if self.access == Access::Revoked && access != Access::Revoked {
            return Err(Error::Revoked);
        }
        self.access = access;
        Ok(())
    }

    fn require_active(&self) -> Result<(), Error> {
        match self.access {
            Access::Active => Ok(()),
            Access::Suspended => Err(Error::Suspended),
            Access::Revoked => Err(Error::Revoked),
        }
    }

    /// Charge one whole item to the oldest shard with room. A write may
    /// reach the prohibit threshold exactly. A rejected write changes nothing.
    pub fn append(&mut self, bytes: u64) -> Result<Shard, Error> {
        self.require_active()?;
        let total = self.used_bytes.checked_add(bytes).ok_or(Error::Overflow)?;
        for shard in &mut self.shards {
            if shard.state() == QuotaState::Prohibited {
                continue;
            }
            let used = shard.used_bytes.checked_add(bytes).ok_or(Error::Overflow)?;
            if used <= shard.quota.prohibit_bytes {
                shard.used_bytes = used;
                self.used_bytes = total;
                return Ok(*shard);
            }
        }
        Err(Error::Prohibited)
    }

    fn expansion(&self, last: &Shard) -> Result<Option<(ProvisionRequest, u64)>, Error> {
        if matches!(last.state(), QuotaState::Normal | QuotaState::Warning) {
            return Ok(None);
        }
        if self.shards.len() >= self.policy.max_shards {
            return Err(Error::ShardLimit);
        }
        let capacity = self
            .reserved_bytes
            .checked_add(self.policy.auxiliary.prohibit_bytes)
            .ok_or(Error::Overflow)?;
        if capacity > self.policy.max_tenant_bytes {
            return Err(Error::TenantLimit);
        }
        let request = ProvisionRequest {
            tenant_id: self.tenant_id,
            shard_id: last.id.checked_add(1).ok_or(Error::Overflow)?,
        };
        Ok(Some((request, capacity)))
    }

    /// Only the newest shard can trigger expansion. Earlier shards may stay
    /// above their thresholds for the lifetime of the archive.
    pub fn plan_provision(&self) -> Result<Option<ProvisionRequest>, Error> {
        self.require_active()?;
        let last = self.shards.last().ok_or(Error::InvalidRequest)?;
        Ok(self.expansion(last)?.map(|(request, _)| request))
    }

    /// Recheck access even on replay. IDs are contiguous and never retired,
    /// so the shard list itself records every successful request.
    pub fn provision(&mut self, request: ProvisionRequest) -> Result<ProvisionOutcome, Error> {
        self.require_active()?;
        if request.tenant_id != self.tenant_id || request.shard_id <= 1 {
            return Err(Error::InvalidRequest);
        }
        let last = self.shards.last().ok_or(Error::InvalidRequest)?;
        if request.shard_id <= last.id {
            return Ok(ProvisionOutcome::AlreadyProvisioned);
        }
        let (expected, capacity) = self.expansion(last)?.ok_or(Error::InvalidRequest)?;
        if request != expected {
            return Err(Error::InvalidRequest);
        }
        self.shards
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        self.shards.push(Shard {
            id: request.shard_id,
            kind: ShardKind::Auxiliary,
            quota: self.policy.auxiliary,
            used_bytes: 0,
        });
        self.reserved_bytes = capacity;
        Ok(ProvisionOutcome::Provisioned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: ArchivePolicy = ArchivePolicy {
        primary: ShardQuota {
            warning_bytes: 70,
            auto_expand_bytes: 90,
            prohibit_bytes: 100,
        },
        auxiliary: ShardQuota {
            warning_bytes: 30,
            auto_expand_bytes: 40,
            prohibit_bytes: 50,
        },
        max_shards: 3,
        max_tenant_bytes: 200,
    };

    const SECOND: ProvisionRequest = ProvisionRequest {
        tenant_id: 7,
        shard_id: 2,
    };

    #[test]
    fn invalid_policies_cannot_start_an_archive() {
        for policy in [
            ArchivePolicy {
                max_shards: 0,
                ..POLICY
            },
            ArchivePolicy {
                primary: ShardQuota {
                    warning_bytes: 0,
                    ..POLICY.primary
                },
                ..POLICY
            },
            ArchivePolicy {
                primary: ShardQuota {
                    warning_bytes: 90,
                    ..POLICY.primary
                },
                ..POLICY
            },
            ArchivePolicy {
                auxiliary: ShardQuota {
                    auto_expand_bytes: 50,
                    ..POLICY.auxiliary
                },
                ..POLICY
            },
        ] {
            assert!(matches!(
                ArchivePlanner::new(7, policy, Access::Active),
                Err(Error::InvalidPolicy)
            ));
        }
        let small = ArchivePolicy {
            max_tenant_bytes: 99,
            ..POLICY
        };
        assert!(matches!(
            ArchivePlanner::new(7, small, Access::Active),
            Err(Error::TenantLimit)
        ));
        assert!(matches!(
            ArchivePlanner::new(0, POLICY, Access::Active),
            Err(Error::InvalidTenant)
        ));
    }

    #[test]
    fn thresholds_and_placement_use_each_shards_quota() -> Result<(), Error> {
        let mut archive = ArchivePlanner::new(7, POLICY, Access::Active)?;
        let primary = archive.append(69)?;
        assert_eq!((primary.kind, primary.id), (ShardKind::Primary, 1));
        assert_eq!(primary.state(), QuotaState::Normal);
        assert_eq!(archive.append(1)?.state(), QuotaState::Warning);
        assert_eq!(archive.append(19)?.state(), QuotaState::Warning);
        assert_eq!(archive.plan_provision()?, None);
        assert_eq!(archive.append(1)?.state(), QuotaState::AutoExpand);
        assert_eq!(archive.plan_provision()?, Some(SECOND));
        assert_eq!(archive.plan_provision()?, Some(SECOND));
        assert_eq!(archive.reserved_bytes(), 100);
        assert_eq!(archive.provision(SECOND)?, ProvisionOutcome::Provisioned);
        assert_eq!(archive.plan_provision()?, None);
        let auxiliary = archive.append(30)?;
        assert_eq!((auxiliary.kind, auxiliary.id), (ShardKind::Auxiliary, 2));
        assert_eq!(auxiliary.state(), QuotaState::Warning);
        assert_eq!(archive.append(10)?.state(), QuotaState::Prohibited);
        assert_eq!(archive.plan_provision()?, None);
        assert_eq!(archive.append(10)?.state(), QuotaState::AutoExpand);
        assert_eq!(archive.used_bytes(), 140);
        assert_eq!(archive.reserved_bytes(), 150);
        Ok(())
    }

    #[test]
    fn delayed_retries_cannot_provision_the_next_shard() -> Result<(), Error> {
        let mut archive = ArchivePlanner::new(7, POLICY, Access::Active)?;
        archive.append(100)?;
        assert_eq!(archive.append(1), Err(Error::Prohibited));
        let second = archive.plan_provision()?.ok_or(Error::InvalidRequest)?;
        assert_eq!(second, SECOND);
        archive.provision(second)?;
        archive.append(50)?;
        let third = archive.plan_provision()?.ok_or(Error::InvalidRequest)?;
        assert_eq!(third.shard_id, 3);
        assert_eq!(
            archive.provision(second)?,
            ProvisionOutcome::AlreadyProvisioned
        );
        assert_eq!(archive.plan_provision()?, Some(third));
        assert_eq!(archive.provision(third)?, ProvisionOutcome::Provisioned);
        archive.append(50)?;
        assert_eq!(archive.plan_provision(), Err(Error::ShardLimit));
        for request in [second, third] {
            assert_eq!(
                archive.provision(request)?,
                ProvisionOutcome::AlreadyProvisioned
            );
        }
        assert_eq!(archive.shards().len(), 3);
        assert_eq!(archive.append(1), Err(Error::Prohibited));
        assert_eq!(archive.used_bytes(), 200);
        assert_eq!(archive.reserved_bytes(), 200);
        Ok(())
    }

    #[test]
    fn reject_premature_foreign_and_out_of_order_requests() -> Result<(), Error> {
        let mut archive = ArchivePlanner::new(7, POLICY, Access::Active)?;
        assert_eq!(archive.provision(SECOND), Err(Error::InvalidRequest));
        archive.append(90)?;
        for request in [
            ProvisionRequest {
                tenant_id: 8,
                ..SECOND
            },
            ProvisionRequest {
                shard_id: 1,
                ..SECOND
            },
            ProvisionRequest {
                shard_id: 3,
                ..SECOND
            },
        ] {
            assert_eq!(archive.provision(request), Err(Error::InvalidRequest));
        }
        assert_eq!(archive.plan_provision()?, Some(SECOND));
        assert_eq!(archive.shards().len(), 1);
        Ok(())
    }

    #[test]
    fn tenant_limit_blocks_overcommit_even_with_unused_space() -> Result<(), Error> {
        let policy = ArchivePolicy {
            max_tenant_bytes: 149,
            ..POLICY
        };
        let mut archive = ArchivePlanner::new(7, policy, Access::Active)?;
        archive.append(90)?;
        assert_eq!(archive.plan_provision(), Err(Error::TenantLimit));
        assert_eq!(archive.provision(SECOND), Err(Error::TenantLimit));
        assert_eq!(archive.shards().len(), 1);
        assert_eq!(archive.reserved_bytes(), 100);
        assert_eq!(archive.append(10)?.used_bytes, 100);
        Ok(())
    }

    #[test]
    fn overflow_cannot_change_usage_or_capacity() -> Result<(), Error> {
        let policy = ArchivePolicy {
            primary: ShardQuota {
                prohibit_bytes: u64::MAX,
                ..POLICY.primary
            },
            max_tenant_bytes: u64::MAX,
            ..POLICY
        };
        let mut archive = ArchivePlanner::new(7, policy, Access::Active)?;
        archive.append(1)?;
        assert_eq!(archive.append(u64::MAX), Err(Error::Overflow));
        assert_eq!(archive.used_bytes(), 1);
        archive.append(u64::MAX - 1)?;
        assert_eq!(archive.plan_provision(), Err(Error::Overflow));
        assert_eq!(archive.provision(SECOND), Err(Error::Overflow));
        assert_eq!(archive.append(1), Err(Error::Overflow));
        assert_eq!(archive.used_bytes(), u64::MAX);
        assert_eq!(archive.reserved_bytes(), u64::MAX);
        assert_eq!(archive.shards().len(), 1);
        Ok(())
    }

    #[test]
    fn access_is_checked_on_pending_requests_and_replays() -> Result<(), Error> {
        let mut archive = ArchivePlanner::new(7, POLICY, Access::Active)?;
        archive.append(90)?;
        let request = archive.plan_provision()?.ok_or(Error::InvalidRequest)?;
        archive.set_access(Access::Suspended)?;
        assert_eq!(archive.append(1), Err(Error::Suspended));
        assert_eq!(archive.plan_provision(), Err(Error::Suspended));
        assert_eq!(archive.provision(request), Err(Error::Suspended));
        archive.set_access(Access::Active)?;
        assert_eq!(archive.provision(request)?, ProvisionOutcome::Provisioned);
        archive.set_access(Access::Revoked)?;
        assert_eq!(archive.set_access(Access::Active), Err(Error::Revoked));
        assert_eq!(archive.append(1), Err(Error::Revoked));
        assert_eq!(archive.plan_provision(), Err(Error::Revoked));
        assert_eq!(archive.provision(request), Err(Error::Revoked));
        assert_eq!(archive.used_bytes(), 90);
        assert_eq!(archive.shards().len(), 2);
        Ok(())
    }
}
