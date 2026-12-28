//! Stage 0 (#1044). The existing external systems retain all numbers, E911
//! addresses, routing and room control. This contract performs no I/O. A valid
//! request can only report unavailability or advise using the existing system.

use setjoin_contracts::ids::{ActorId, MeetingId, OperationId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Telephony,
    EmergencyServices,
    MeetingRoom,
}

/// A provider ID selects a directory entry. It conveys no configuration or grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityQuery {
    pub tenant_id: i64,
    pub provider_id: i64,
    pub capability: Capability,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Unavailable,
}

impl CapabilityQuery {
    /// Stage 0 has no configured providers, including for known references.
    pub const fn availability(&self) -> Availability {
        Availability::Unavailable
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SiteRef {
    pub tenant_id: i64,
    pub site_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceRef {
    pub site: SiteRef,
    pub device_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffBinding {
    pub operation: OperationId,
    pub meeting: MeetingId,
    pub query: CapabilityQuery,
    pub site: SiteRef,
    pub device: DeviceRef,
}

/// Derive both fields from the verified session, independently of the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor: ActorId,
}

/// Current operator decision from trusted server facts for this actor and
/// exact binding. Never construct from a client-supplied approval string.
pub struct OperatorApproval<'a> {
    pub reference: &'a str,
    pub actor: ActorId,
    pub binding: HandoffBinding,
}

pub struct HandoffRequest<'a> {
    pub binding: Option<HandoffBinding>,
    /// The only accepted value is `synthetic:probe`. Never echo rejected input.
    pub target: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unbound,
    ForeignTenant,
    ApprovalRequired,
    ApprovalMismatch,
    NonSyntheticTarget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffOutcome {
    Unavailable,
    /// Lookup failed. Advisory only, with no automatic retry or forwarding.
    FallbackToExistingSystem,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandoffReceipt {
    pub operation: OperationId,
    pub capability: Capability,
    pub outcome: HandoffOutcome,
}

struct LookupFailed;

impl HandoffRequest<'_> {
    /// An `Ok` receipt records a completed policy check only.
    pub fn evaluate(
        &self,
        scope: Scope,
        approval: Option<&OperatorApproval<'_>>,
    ) -> Result<HandoffReceipt, Denial> {
        self.evaluate_with(scope, approval, |query| Ok(query.availability()))
    }

    // The private test seam can only see a capability query. No dial operation,
    // destination, approval, site details or device controls cross this boundary.
    fn evaluate_with(
        &self,
        scope: Scope,
        approval: Option<&OperatorApproval<'_>>,
        lookup: impl FnOnce(CapabilityQuery) -> Result<Availability, LookupFailed>,
    ) -> Result<HandoffReceipt, Denial> {
        let binding = self.binding.ok_or(Denial::Unbound)?;
        if scope.tenant_id <= 0
            || binding.query.tenant_id != scope.tenant_id
            || binding.site.tenant_id != scope.tenant_id
            || binding.device.site.tenant_id != scope.tenant_id
        {
            return Err(Denial::ForeignTenant);
        }
        if binding.operation.0 == [0; 16]
            || binding.query.provider_id <= 0
            || binding.site.site_id <= 0
            || binding.device.device_id <= 0
            || binding.device.site != binding.site
        {
            return Err(Denial::Unbound);
        }
        let approval = approval
            .filter(|grant| !grant.reference.trim().is_empty())
            .ok_or(Denial::ApprovalRequired)?;
        if approval.actor != scope.actor || approval.binding != binding {
            return Err(Denial::ApprovalMismatch);
        }
        // An exact allowlist excludes every national short code, URI, formatted
        // number and address without interpreting any jurisdiction's dial plan.
        if self.target != "synthetic:probe" {
            return Err(Denial::NonSyntheticTarget);
        }
        let outcome = match lookup(binding.query) {
            Ok(Availability::Unavailable) => HandoffOutcome::Unavailable,
            Err(LookupFailed) => HandoffOutcome::FallbackToExistingSystem,
        };
        Ok(HandoffReceipt {
            operation: binding.operation,
            capability: binding.query.capability,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPABILITIES: [Capability; 3] = [
        Capability::Telephony,
        Capability::EmergencyServices,
        Capability::MeetingRoom,
    ];

    fn fixture(capability: Capability) -> (Scope, OperatorApproval<'static>) {
        let scope = Scope {
            tenant_id: 1,
            actor: ActorId::new(2).unwrap(),
        };
        let site = SiteRef {
            tenant_id: scope.tenant_id,
            site_id: 3,
        };
        let approval = OperatorApproval {
            reference: "synthetic-approval",
            actor: scope.actor,
            binding: HandoffBinding {
                operation: OperationId([7; 16]),
                meeting: MeetingId::new(4).unwrap(),
                query: CapabilityQuery {
                    tenant_id: scope.tenant_id,
                    provider_id: 5,
                    capability,
                },
                site,
                device: DeviceRef { site, device_id: 6 },
            },
        };
        (scope, approval)
    }

    fn probe(binding: HandoffBinding) -> HandoffRequest<'static> {
        HandoffRequest {
            binding: Some(binding),
            target: "synthetic:probe",
        }
    }

    fn assert_denied(
        request: &HandoffRequest<'_>,
        scope: Scope,
        approval: Option<&OperatorApproval<'_>>,
        expected: Denial,
    ) {
        let mut lookups = 0;
        let result = request.evaluate_with(scope, approval, |_| {
            lookups += 1;
            Err(LookupFailed)
        });
        assert_eq!(result, Err(expected));
        assert_eq!(lookups, 0);
    }

    #[test]
    fn approved_probes_still_report_unavailable_for_every_capability() {
        for capability in CAPABILITIES {
            let (scope, approval) = fixture(capability);
            let binding = approval.binding;
            assert_eq!(binding.query.availability(), Availability::Unavailable);
            assert_eq!(
                probe(binding).evaluate(scope, Some(&approval)),
                Ok(HandoffReceipt {
                    operation: binding.operation,
                    capability,
                    outcome: HandoffOutcome::Unavailable,
                })
            );
        }
    }

    #[test]
    fn failing_mock_only_observes_one_query_and_returns_advisory_fallback() {
        for capability in CAPABILITIES {
            let (scope, approval) = fixture(capability);
            let binding = approval.binding;
            let mut observed = Vec::new();
            let mock_adapter = |query| {
                observed.push(query);
                Err(LookupFailed)
            };
            let result = probe(binding).evaluate_with(scope, Some(&approval), mock_adapter);
            assert_eq!(observed, [binding.query]);
            assert_eq!(
                result,
                Ok(HandoffReceipt {
                    operation: binding.operation,
                    capability,
                    outcome: HandoffOutcome::FallbackToExistingSystem,
                })
            );
        }
    }

    #[test]
    fn rejects_dial_strings_and_near_misses_even_with_approval() {
        for capability in CAPABILITIES {
            let (scope, approval) = fixture(capability);
            for target in [
                "",
                "911",
                "112",
                "999",
                "110",
                "119",
                "120",
                "000",
                " 9-1-1 ",
                "+911",
                "９１１",
                "tel:112",
                "sip:911@example.invalid",
                "+12025550123",
                "synthetic:911",
                "synthetic:probe\n",
                "synthetic:probe\0tel:911",
            ] {
                let request = HandoffRequest {
                    target,
                    ..probe(approval.binding)
                };
                assert_denied(&request, scope, Some(&approval), Denial::NonSyntheticTarget);
            }
        }
    }

    #[test]
    fn approval_is_required_and_bound_to_the_verified_actor() {
        let (mut scope, mut approval) = fixture(Capability::Telephony);
        let request = probe(approval.binding);
        assert_denied(&request, scope, None, Denial::ApprovalRequired);
        for reference in ["", " \t\n", "\u{3000}"] {
            approval.reference = reference;
            assert_denied(&request, scope, Some(&approval), Denial::ApprovalRequired);
        }
        approval.reference = "synthetic-approval";
        scope.actor = ActorId::new(8).unwrap();
        assert_denied(&request, scope, Some(&approval), Denial::ApprovalMismatch);
    }

    #[test]
    fn rejects_foreign_references_even_when_the_approval_matches() {
        let (mut scope, mut approval) = fixture(Capability::MeetingRoom);
        let original = approval.binding;
        let changes: [fn(&mut HandoffBinding); 4] = [
            |b| b.query.tenant_id = 9,
            |b| b.site.tenant_id = 9,
            |b| b.device.site.tenant_id = 9,
            |b| {
                b.site.tenant_id = 9;
                b.device.site = b.site;
            },
        ];
        for change in changes {
            approval.binding = original;
            change(&mut approval.binding);
            assert_denied(
                &probe(approval.binding),
                scope,
                Some(&approval),
                Denial::ForeignTenant,
            );
        }
        for tenant in [0, -1] {
            scope.tenant_id = tenant;
            approval.binding.query.tenant_id = tenant;
            approval.binding.site.tenant_id = tenant;
            approval.binding.device.site.tenant_id = tenant;
            let request = probe(approval.binding);
            assert_denied(&request, scope, Some(&approval), Denial::ForeignTenant);
        }
    }

    #[test]
    fn missing_binding_nil_operation_and_invalid_references_stop_before_lookup() {
        let (scope, mut approval) = fixture(Capability::EmergencyServices);
        let original = approval.binding;
        let missing = HandoffRequest {
            binding: None,
            ..probe(original)
        };
        assert_denied(&missing, scope, Some(&approval), Denial::Unbound);
        let changes: [fn(&mut HandoffBinding); 5] = [
            |b| b.operation = OperationId([0; 16]),
            |b| b.query.provider_id = 0,
            |b| {
                b.site.site_id = 0;
                b.device.site = b.site;
            },
            |b| b.device.device_id = -1,
            |b| b.device.site.site_id = 9,
        ];
        for change in changes {
            approval.binding = original;
            change(&mut approval.binding);
            let request = probe(approval.binding);
            assert_denied(&request, scope, Some(&approval), Denial::Unbound);
        }
    }

    #[test]
    fn approval_cannot_be_reused_for_another_binding() {
        let (scope, approval) = fixture(Capability::MeetingRoom);
        let changes: [fn(&mut HandoffBinding); 6] = [
            |b| b.operation = OperationId([8; 16]),
            |b| b.meeting = MeetingId::new(9).unwrap(),
            |b| b.query.provider_id = 9,
            |b| b.query.capability = Capability::EmergencyServices,
            |b| {
                b.site.site_id = 9;
                b.device.site = b.site;
            },
            |b| b.device.device_id = 9,
        ];
        for change in changes {
            let mut binding = approval.binding;
            change(&mut binding);
            let request = probe(binding);
            assert_denied(&request, scope, Some(&approval), Denial::ApprovalMismatch);
        }
    }
}
