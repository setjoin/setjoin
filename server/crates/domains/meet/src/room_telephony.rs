//! G23 synthetic site capability checks. A declaration describes external
//! responsibility only. No number, address, route or connection state enters
//! this model. The original system remains responsible on every path.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const MAX_ROOM_DEVICES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SiteRef {
    pub tenant_id: i64,
    pub site_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderRef {
    pub site: SiteRef,
    pub provider_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRef {
    pub provider: ProviderRef,
    pub device_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Responsibilities {
    pub telephony: bool,
    pub emergency_services: bool,
    pub room_devices: bool,
}

#[derive(Clone, Copy)]
pub struct Declaration<'a> {
    pub provider: ProviderRef,
    pub scope: Responsibilities,
    pub devices: &'a [DeviceRef],
}

/// The admin projection omits the inventory and makes no readiness claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteStatus {
    Unavailable,
    Declared {
        provider: ProviderRef,
        scope: Responsibilities,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidDeclaration,
    Unconfigured,
    InvalidRequest,
    OutsideScope,
    MissingReceipt,
    ReceiptMismatch,
}

pub struct SiteCapabilities<'a>(Option<Declaration<'a>>);

/// Supply the current site admin grant independently of the query (None for
/// no grant) and the complete virtual declaration for the requested site.
pub fn query_site(
    admin_site: Option<SiteRef>,
    site: SiteRef,
    declaration: Option<Declaration<'_>>,
) -> Result<SiteCapabilities<'_>, Denial> {
    if site.tenant_id <= 0 || site.site_id <= 0 || admin_site != Some(site) {
        return Err(Denial::Forbidden);
    }
    let Some(config) = declaration else {
        return Ok(SiteCapabilities(None));
    };
    if config.provider.site != site {
        return Err(Denial::Forbidden);
    }
    let scope = config.scope;
    if config.provider.provider_id <= 0
        || !(scope.telephony || scope.emergency_services || scope.room_devices)
        || (!scope.room_devices && !config.devices.is_empty())
        || config.devices.len() > MAX_ROOM_DEVICES
    {
        return Err(Denial::InvalidDeclaration);
    }
    let mut seen = BTreeSet::new();
    for device in config.devices {
        if device.provider != config.provider
            || device.device_id <= 0
            || !seen.insert(device.device_id)
        {
            return Err(Denial::InvalidDeclaration);
        }
    }
    Ok(SiteCapabilities(declaration))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Telephony,
    EmergencyServices,
    RoomDevice(DeviceRef),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffRequest {
    /// A fresh synthetic correlation ID for this attempt.
    pub request_id: i64,
    pub provider: ProviderRef,
    pub target: Target,
}

/// Only a validated request can be paired with a virtual adapter receipt.
#[derive(Debug, Eq, PartialEq)]
pub struct HandoffPlan(HandoffRequest);

impl SiteCapabilities<'_> {
    pub fn status(&self) -> SiteStatus {
        match self.0 {
            None => SiteStatus::Unavailable,
            Some(config) => SiteStatus::Declared {
                provider: config.provider,
                scope: config.scope,
            },
        }
    }

    pub fn plan(&self, request: HandoffRequest) -> Result<HandoffPlan, Denial> {
        let config = self.0.ok_or(Denial::Unconfigured)?;
        if request.request_id <= 0 {
            return Err(Denial::InvalidRequest);
        }
        if request.provider != config.provider {
            return Err(Denial::OutsideScope);
        }
        let declared = match request.target {
            Target::Telephony => config.scope.telephony,
            Target::EmergencyServices => config.scope.emergency_services,
            Target::RoomDevice(device) => {
                config.scope.room_devices && config.devices.contains(&device)
            }
        };
        if !declared {
            return Err(Denial::OutsideScope);
        }
        Ok(HandoffPlan(request))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterFailure {
    Rejected,
    Unavailable,
    TimedOut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FailureReceipt {
    pub request: HandoffRequest,
    pub failure: AdapterFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeepOriginalSystem(pub AdapterFailure);

impl HandoffPlan {
    pub fn request(&self) -> HandoffRequest {
        self.0
    }

    /// Consume the plan once. Even a matching receipt can only report failure.
    pub fn verify(self, receipt: Option<FailureReceipt>) -> Result<KeepOriginalSystem, Denial> {
        let receipt = receipt.ok_or(Denial::MissingReceipt)?;
        if receipt.request != self.0 {
            return Err(Denial::ReceiptMismatch);
        }
        Ok(KeepOriginalSystem(receipt.failure))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: SiteRef = SiteRef {
        tenant_id: 1,
        site_id: 2,
    };
    const OTHER_TENANT: SiteRef = SiteRef {
        tenant_id: 3,
        ..SITE
    };
    const OTHER_SITE: SiteRef = SiteRef { site_id: 4, ..SITE };
    const PROVIDER: ProviderRef = ProviderRef {
        site: SITE,
        provider_id: 5,
    };
    const FOREIGN_PROVIDERS: [ProviderRef; 3] = [
        ProviderRef {
            site: OTHER_TENANT,
            ..PROVIDER
        },
        ProviderRef {
            site: OTHER_SITE,
            ..PROVIDER
        },
        ProviderRef {
            provider_id: 8,
            ..PROVIDER
        },
    ];
    const DEVICE: DeviceRef = DeviceRef {
        provider: PROVIDER,
        device_id: 6,
    };
    const CONFIG: Declaration<'static> = Declaration {
        provider: PROVIDER,
        scope: Responsibilities {
            telephony: true,
            emergency_services: false,
            room_devices: true,
        },
        devices: &[DEVICE],
    };

    fn request(target: Target) -> HandoffRequest {
        HandoffRequest {
            request_id: 7,
            provider: PROVIDER,
            target,
        }
    }

    fn virtual_adapter(plan: &HandoffPlan, failure: AdapterFailure) -> FailureReceipt {
        FailureReceipt {
            request: plan.request(),
            failure,
        }
    }

    #[test]
    fn no_configuration_disables_every_target() -> Result<(), Denial> {
        let site = query_site(Some(SITE), SITE, None)?;
        assert_eq!(site.status(), SiteStatus::Unavailable);
        for target in [
            Target::Telephony,
            Target::EmergencyServices,
            Target::RoomDevice(DEVICE),
        ] {
            assert_eq!(site.plan(request(target)), Err(Denial::Unconfigured));
        }
        Ok(())
    }

    #[test]
    fn query_requires_a_matching_site_grant_and_declaration() {
        for grant in [None, Some(OTHER_SITE), Some(OTHER_TENANT)] {
            for config in [None, Some(CONFIG)] {
                assert_eq!(
                    query_site(grant, SITE, config).err(),
                    Some(Denial::Forbidden)
                );
            }
        }
        for site in [OTHER_SITE, OTHER_TENANT] {
            assert_eq!(
                query_site(Some(site), site, Some(CONFIG)).err(),
                Some(Denial::Forbidden)
            );
        }
        for site in [
            SiteRef { site_id: 0, ..SITE },
            SiteRef {
                tenant_id: -1,
                ..SITE
            },
        ] {
            assert_eq!(
                query_site(Some(site), site, None).err(),
                Some(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn declaration_is_validated_as_a_whole() {
        fn invalid(config: Declaration<'_>) {
            assert_eq!(
                query_site(Some(SITE), SITE, Some(config)).err(),
                Some(Denial::InvalidDeclaration)
            );
        }
        let mut config = CONFIG;
        config.provider.provider_id = 0;
        config.devices = &[];
        invalid(config);
        config = CONFIG;
        config.scope.room_devices = false;
        invalid(config);
        config.devices = &[];
        config.scope.telephony = false;
        invalid(config);

        for provider in FOREIGN_PROVIDERS {
            let devices = [
                DEVICE,
                DeviceRef {
                    provider,
                    device_id: 9,
                },
            ];
            invalid(Declaration {
                devices: &devices,
                ..CONFIG
            });
        }
        invalid(Declaration {
            devices: &[DEVICE, DEVICE],
            ..CONFIG
        });
        invalid(Declaration {
            devices: &[DeviceRef {
                device_id: 0,
                ..DEVICE
            }],
            ..CONFIG
        });
    }

    #[test]
    fn inventory_limit_is_inclusive_and_overflow_is_never_truncated() -> Result<(), Denial> {
        let mut devices: Vec<_> = (1..=64)
            .map(|device_id| DeviceRef {
                device_id,
                ..DEVICE
            })
            .collect();
        assert_eq!(devices.len(), MAX_ROOM_DEVICES);
        let config = Declaration {
            devices: &devices,
            ..CONFIG
        };
        let site = query_site(Some(SITE), SITE, Some(config))?;
        let last = DeviceRef {
            device_id: 64,
            ..DEVICE
        };
        let plan = site.plan(request(Target::RoomDevice(last)))?;
        let receipt = virtual_adapter(&plan, AdapterFailure::TimedOut);
        assert_eq!(
            plan.verify(Some(receipt)),
            Ok(KeepOriginalSystem(AdapterFailure::TimedOut))
        );
        devices.push(DeviceRef {
            device_id: 65,
            ..DEVICE
        });
        let oversized = Declaration {
            devices: &devices,
            ..CONFIG
        };
        assert_eq!(
            query_site(Some(SITE), SITE, Some(oversized)).err(),
            Some(Denial::InvalidDeclaration)
        );
        Ok(())
    }

    #[test]
    fn declared_responsibilities_are_independent() -> Result<(), Denial> {
        let site = query_site(Some(SITE), SITE, Some(CONFIG))?;
        assert_eq!(
            site.status(),
            SiteStatus::Declared {
                provider: PROVIDER,
                scope: CONFIG.scope,
            }
        );
        assert_eq!(
            site.plan(request(Target::EmergencyServices)),
            Err(Denial::OutsideScope)
        );

        let emergency_only = Declaration {
            scope: Responsibilities {
                telephony: false,
                emergency_services: true,
                room_devices: false,
            },
            devices: &[],
            ..CONFIG
        };
        let emergency = query_site(Some(SITE), SITE, Some(emergency_only))?;
        for target in [Target::Telephony, Target::RoomDevice(DEVICE)] {
            assert_eq!(emergency.plan(request(target)), Err(Denial::OutsideScope));
        }
        let plan = emergency.plan(request(Target::EmergencyServices))?;
        let receipt = virtual_adapter(&plan, AdapterFailure::Unavailable);
        assert_eq!(
            plan.verify(Some(receipt)),
            Ok(KeepOriginalSystem(AdapterFailure::Unavailable))
        );
        Ok(())
    }

    #[test]
    fn handoff_requires_the_exact_provider_and_listed_device() -> Result<(), Denial> {
        let site = query_site(Some(SITE), SITE, Some(CONFIG))?;
        let mut invalid = request(Target::Telephony);
        invalid.request_id = 0;
        assert_eq!(site.plan(invalid), Err(Denial::InvalidRequest));
        for provider in FOREIGN_PROVIDERS {
            let foreign = HandoffRequest {
                provider,
                ..request(Target::Telephony)
            };
            assert_eq!(site.plan(foreign), Err(Denial::OutsideScope));
            let device = DeviceRef { provider, ..DEVICE };
            assert_eq!(
                site.plan(request(Target::RoomDevice(device))),
                Err(Denial::OutsideScope)
            );
        }
        let unknown = DeviceRef {
            device_id: 9,
            ..DEVICE
        };
        assert_eq!(
            site.plan(request(Target::RoomDevice(unknown))),
            Err(Denial::OutsideScope)
        );
        Ok(())
    }

    #[test]
    fn virtual_failures_keep_the_original_system() -> Result<(), Denial> {
        let site = query_site(Some(SITE), SITE, Some(CONFIG))?;
        for failure in [
            AdapterFailure::Rejected,
            AdapterFailure::Unavailable,
            AdapterFailure::TimedOut,
        ] {
            let original = request(Target::Telephony);
            let plan = site.plan(original)?;
            let receipt = virtual_adapter(&plan, failure);
            assert_eq!(receipt.request, original);
            assert_eq!(plan.verify(Some(receipt)), Ok(KeepOriginalSystem(failure)));
        }
        Ok(())
    }

    #[test]
    fn missing_or_substituted_receipts_are_never_attributed() -> Result<(), Denial> {
        let site = query_site(Some(SITE), SITE, Some(CONFIG))?;
        let original = request(Target::RoomDevice(DEVICE));
        assert_eq!(
            site.plan(original)?.verify(None),
            Err(Denial::MissingReceipt)
        );
        let other_device = DeviceRef {
            device_id: 9,
            ..DEVICE
        };
        let wrong_providers = FOREIGN_PROVIDERS.map(|provider| HandoffRequest {
            provider,
            ..original
        });
        let wrong_targets = [
            HandoffRequest {
                request_id: 8,
                ..original
            },
            request(Target::Telephony),
            request(Target::RoomDevice(other_device)),
        ];
        for wrong in wrong_providers.into_iter().chain(wrong_targets) {
            let receipt = FailureReceipt {
                request: wrong,
                failure: AdapterFailure::Rejected,
            };
            assert_eq!(
                site.plan(original)?.verify(Some(receipt)),
                Err(Denial::ReceiptMismatch)
            );
        }
        Ok(())
    }
}
