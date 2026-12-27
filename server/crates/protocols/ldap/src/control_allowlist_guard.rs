//! RFC 4511 §4.1.11 admission for a complete request, before any codec drops
//! unknown controls or criticality bits. Keep one guard per authenticated bind
//! and serialize admission with revocation. Only forward the returned controls.
//! The operation still owns value decoding, combinations and directory ACLs.
#![forbid(unsafe_code)]

use crate::control_allowlist::{
    RequestControl, MAX_CONTROLS, MAX_OID_BYTES, MAX_TOTAL_VALUE_BYTES, MAX_VALUE_BYTES,
};
use crate::schema_attr_validator::validate_oid;
use ldap3_proto::proto::LdapResultCode::{
    self, AdminLimitExceeded, InsufficentAccessRights, OperationsError, ProtocolError, Unavailable,
    UnavailableCriticalExtension, UnwillingToPerform,
};
use setjoin_authz::principals::UserPrincipal;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum Floor {
    #[default]
    Strict,
    IgnoreUnknownNonCritical,
}

/// Server-owned intersection of supported and permitted request OIDs for
/// this tenant and operation. An empty allowlist enables no extensions.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// At most MAX_CONTROLS distinct canonical numeric OIDs.
    pub allowed_oids: &'a [&'a str],
    pub floor: Floor,
    /// Inclusive PDU limits also charge ignored optional controls.
    pub max_controls: usize,
    pub max_value_bytes: usize,
    /// Must accommodate at least one maximum-sized value.
    pub max_total_value_bytes: usize,
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self {
            allowed_oids: &[],
            floor: Floor::Strict,
            max_controls: MAX_CONTROLS,
            max_value_bytes: MAX_VALUE_BYTES,
            max_total_value_bytes: MAX_TOTAL_VALUE_BYTES,
        }
    }
}

/// Authoritative status of the supplied principal's bind generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BindStatus {
    Active,
    Revoked,
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

/// Independently resolved LDAP bind identity for out-of-band revocation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: setjoin_authz::Generation,
}

pub struct ControlAllowlistGuard {
    tenant_id: i64,
    user_id: i64,
    generation: u64,
    revoked: bool,
}

impl ControlAllowlistGuard {
    /// Use the independently routed tenant and the sealed Bind principal.
    pub fn new(tenant_id: i64, user: &UserPrincipal) -> Result<Self, LdapResultCode> {
        Self::bind(tenant_id, user.into())
    }

    fn bind(tenant_id: i64, actor: Actor) -> Result<Self, LdapResultCode> {
        if tenant_id <= 0
            || actor.domain_id != Some(tenant_id)
            || actor.user_id <= 0
            || actor.generation == 0
            || !actor.direct
        {
            return Err(InsufficentAccessRights);
        }
        Ok(Self {
            tenant_id,
            user_id: actor.user_id,
            generation: actor.generation,
            revoked: false,
        })
    }

    /// Record an out-of-band revocation event without a live principal.
    /// Binding is verified before reading or writing the terminal latch.
    pub fn observe(&mut self, binding: Binding, status: BindStatus) -> Result<(), LdapResultCode> {
        if binding.tenant_id != self.tenant_id
            || binding.user_id != self.user_id
            || binding.generation.0 != self.generation
        {
            return Err(InsufficentAccessRights);
        }
        if status == BindStatus::Revoked {
            self.revoked = true;
        }
        if self.revoked {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }

    /// Pass every control in wire order. An empty slice means the field was
    /// absent. Reject an explicitly empty Controls sequence at BER decoding.
    pub fn admit<'a>(
        &mut self,
        user: &UserPrincipal,
        status: BindStatus,
        policy: Policy<'_>,
        controls: &[RequestControl<'a>],
    ) -> Result<Vec<RequestControl<'a>>, LdapResultCode> {
        self.require_direct_user(user.into(), status)?;
        policy.filter(controls)
    }

    fn require_direct_user(
        &mut self,
        actor: Actor,
        status: BindStatus,
    ) -> Result<(), LdapResultCode> {
        if actor.domain_id != Some(self.tenant_id)
            || actor.user_id != self.user_id
            || actor.generation != self.generation
        {
            return Err(InsufficentAccessRights);
        }
        // Only a matching binding may observe or change the terminal bit.
        // Revocation survives ineligibility, bad policy and malformed PDUs.
        if status == BindStatus::Revoked {
            self.revoked = true;
        }
        if self.revoked || !actor.direct {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }
}

// The schema validator checks bounded canonical decimal arcs, but also
// permits descriptors. Require numeric roots as in the GAL sort guard.
fn valid_control_oid(oid: &str) -> bool {
    if validate_oid(oid).is_err() {
        return false;
    }
    let mut arcs = oid.split('.');
    match (arcs.next(), arcs.next()) {
        (Some("0" | "1"), Some(second)) => second.parse::<u8>().is_ok_and(|n| n <= 39),
        (Some("2"), Some(_)) => true,
        _ => false,
    }
}

impl Policy<'_> {
    fn validate(&self) -> Result<(), LdapResultCode> {
        if !(1..=MAX_CONTROLS).contains(&self.max_controls)
            || !(1..=MAX_VALUE_BYTES).contains(&self.max_value_bytes)
            || !(self.max_value_bytes..=MAX_TOTAL_VALUE_BYTES).contains(&self.max_total_value_bytes)
            || self.allowed_oids.len() > MAX_CONTROLS
        {
            return Err(OperationsError);
        }
        for (index, oid) in self.allowed_oids.iter().enumerate() {
            if !valid_control_oid(oid)
                || self.allowed_oids.iter().take(index).any(|prev| prev == oid)
            {
                return Err(OperationsError);
            }
        }
        Ok(())
    }

    fn filter<'a>(
        &self,
        controls: &[RequestControl<'a>],
    ) -> Result<Vec<RequestControl<'a>>, LdapResultCode> {
        self.validate()?;
        if controls.len() > self.max_controls {
            return Err(AdminLimitExceeded);
        }
        // A later critical extension must not be masked by an optional
        // occurrence of that OID, even under the strict floor.
        for control in controls {
            if control.oid.len() > MAX_OID_BYTES {
                return Err(AdminLimitExceeded);
            }
            if !valid_control_oid(control.oid) {
                return Err(ProtocolError);
            }
            if control.criticality && !self.allowed_oids.contains(&control.oid) {
                return Err(UnavailableCriticalExtension);
            }
        }

        let mut admitted = Vec::new();
        admitted
            .try_reserve_exact(controls.len())
            .map_err(|_| Unavailable)?;
        let mut remaining = self.max_total_value_bytes;
        for (index, control) in controls.iter().enumerate() {
            // Charge even ignored controls. Values are opaque OCTET STRINGs.
            let bytes = control.value.map_or(0, <[u8]>::len);
            if bytes > self.max_value_bytes {
                return Err(AdminLimitExceeded);
            }
            remaining = remaining.checked_sub(bytes).ok_or(AdminLimitExceeded)?;
            if controls
                .iter()
                .take(index)
                .any(|prev| prev.oid == control.oid)
            {
                return Err(ProtocolError);
            }
            if self.allowed_oids.contains(&control.oid) {
                admitted.push(*control);
            } else if self.floor == Floor::Strict {
                return Err(UnwillingToPerform);
            }
        }
        Ok(admitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_allowlist::{PAGED_RESULTS_OID, SERVER_SIDE_SORT_OID};
    use BindStatus::{Active, Revoked};

    const MEMBER: Actor = Actor {
        domain_id: Some(7),
        user_id: 11,
        generation: 3,
        direct: true,
    };

    fn request<'a>(oid: &'a str, value: Option<&'a [u8]>) -> RequestControl<'a> {
        RequestControl {
            oid,
            criticality: false,
            value,
        }
    }

    fn policy() -> Policy<'static> {
        Policy {
            allowed_oids: &[PAGED_RESULTS_OID, SERVER_SIDE_SORT_OID],
            ..Policy::default()
        }
    }

    #[test]
    fn binding_precedes_revocation_and_requires_a_live_direct_member() {
        let mut guard = ControlAllowlistGuard::bind(7, MEMBER).unwrap();
        for foreign in [
            Actor {
                domain_id: None,
                ..MEMBER
            },
            Actor {
                domain_id: Some(8),
                ..MEMBER
            },
            Actor {
                user_id: 12,
                ..MEMBER
            },
            Actor {
                generation: 0,
                ..MEMBER
            },
            Actor {
                generation: 4,
                ..MEMBER
            },
        ] {
            assert_eq!(
                guard.require_direct_user(foreign, Revoked),
                Err(InsufficentAccessRights)
            );
            assert_eq!(guard.require_direct_user(MEMBER, Active), Ok(()));
        }
        let indirect = Actor {
            direct: false,
            ..MEMBER
        };
        assert_eq!(
            guard.require_direct_user(indirect, Active),
            Err(InsufficentAccessRights)
        );
        assert_eq!(guard.require_direct_user(MEMBER, Active), Ok(()));
        assert_eq!(
            guard.require_direct_user(indirect, Revoked),
            Err(InsufficentAccessRights)
        );
        assert_eq!(
            guard.require_direct_user(MEMBER, Active),
            Err(InsufficentAccessRights)
        );
    }

    #[test]
    fn invalid_bindings_cannot_create_a_guard() {
        for actor in [
            Actor {
                domain_id: None,
                ..MEMBER
            },
            Actor {
                domain_id: Some(8),
                ..MEMBER
            },
            Actor {
                user_id: 0,
                ..MEMBER
            },
            Actor {
                generation: 0,
                ..MEMBER
            },
            Actor {
                direct: false,
                ..MEMBER
            },
        ] {
            assert!(matches!(
                ControlAllowlistGuard::bind(7, actor),
                Err(InsufficentAccessRights)
            ));
        }
        let zero = Actor {
            domain_id: Some(0),
            ..MEMBER
        };
        assert!(matches!(
            ControlAllowlistGuard::bind(0, zero),
            Err(InsufficentAccessRights)
        ));
    }

    #[test]
    fn unknown_critical_rejects_the_whole_pdu_under_either_floor() {
        let optional = request("1.2.840.113556.1.4.3190", None);
        let critical = RequestControl {
            criticality: true,
            ..optional
        };
        let known = request(PAGED_RESULTS_OID, None);
        for floor in [Floor::Strict, Floor::IgnoreUnknownNonCritical] {
            let policy = Policy { floor, ..policy() };
            for controls in [
                [known, critical],
                [optional, critical],
                [critical, optional],
            ] {
                assert_eq!(
                    policy.filter(&controls).err(),
                    Some(UnavailableCriticalExtension)
                );
            }
        }
        assert_eq!(policy().filter(&[optional]).err(), Some(UnwillingToPerform));
        assert_eq!(
            Policy::default().filter(&[known]).err(),
            Some(UnwillingToPerform)
        );
        assert!(Policy::default().filter(&[]).unwrap().is_empty());
    }

    #[test]
    fn compatible_floor_preserves_only_exact_matches_in_wire_order() {
        let policy = Policy {
            floor: Floor::IgnoreUnknownNonCritical,
            ..policy()
        };
        let binary = b"\x00\xff\x1b";
        let controls = [
            request(SERVER_SIDE_SORT_OID, None),
            request("1.2.840.113556.1.4.474", Some(b"ignored")),
            RequestControl {
                criticality: true,
                ..request(PAGED_RESULTS_OID, Some(binary))
            },
        ];
        let admitted = policy.filter(&controls).unwrap();
        let [first, second] = admitted.as_slice() else {
            panic!("wrong admitted count")
        };
        assert_eq!(first.oid, SERVER_SIDE_SORT_OID);
        assert!(!first.criticality);
        assert!(first.value.is_none());
        assert_eq!(second.oid, PAGED_RESULTS_OID);
        assert!(second.criticality);
        assert_eq!(second.value, Some(binary.as_slice()));
    }

    #[test]
    fn duplicates_include_ignored_oids_and_changed_criticality_or_value() {
        let policy = Policy {
            floor: Floor::IgnoreUnknownNonCritical,
            ..policy()
        };
        let known = request(PAGED_RESULTS_OID, None);
        let ignored = request("1.2.3", Some(b"x"));
        let changed = RequestControl {
            criticality: true,
            value: Some(b""),
            ..known
        };
        for controls in [[known, ignored, changed], [ignored, known, ignored]] {
            assert_eq!(policy.filter(&controls).err(), Some(ProtocolError));
        }
    }

    #[test]
    fn both_policy_and_wire_require_canonical_numeric_oids() {
        let compatible = Policy {
            floor: Floor::IgnoreUnknownNonCritical,
            ..policy()
        };
        for oid in [
            "", "cn", "1", ".1", "1.", "1..2", "1.2.", "01.2", "1.02", "2.3.00", "3.1", "0.40",
            "1.40", "1.+2", "1.-1", " 1.2", "1. 2", "1.2 ", "1.２",
        ] {
            assert_eq!(
                compatible.filter(&[request(oid, None)]).err(),
                Some(ProtocolError)
            );
            assert_eq!(
                Policy {
                    allowed_oids: &[oid],
                    ..policy()
                }
                .validate(),
                Err(OperationsError)
            );
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let oid = format!("1.2{ch}3");
            assert_eq!(
                compatible.filter(&[request(&oid, None)]).err(),
                Some(ProtocolError)
            );
            assert_eq!(
                Policy {
                    allowed_oids: &[&oid],
                    ..policy()
                }
                .validate(),
                Err(OperationsError)
            );
        }
        let long = format!("2.{}", "9".repeat(MAX_OID_BYTES - 2));
        let allowed = ["0.0", "1.39.0", &long];
        let exact = Policy {
            allowed_oids: &allowed,
            ..policy()
        };
        assert_eq!(
            exact
                .filter(&allowed.map(|oid| request(oid, None)))
                .unwrap()
                .len(),
            3
        );
        let over = format!("{long}1");
        assert_eq!(
            exact.filter(&[request(&over, None)]).err(),
            Some(AdminLimitExceeded)
        );
        assert_eq!(
            Policy {
                allowed_oids: &[&over],
                ..policy()
            }
            .validate(),
            Err(OperationsError)
        );
    }

    #[test]
    fn invalid_configuration_is_never_clamped_even_for_absent_controls() {
        for invalid in [
            Policy {
                max_controls: 0,
                ..policy()
            },
            Policy {
                max_controls: MAX_CONTROLS + 1,
                ..policy()
            },
            Policy {
                max_value_bytes: 0,
                ..policy()
            },
            Policy {
                max_value_bytes: MAX_VALUE_BYTES + 1,
                ..policy()
            },
            Policy {
                max_total_value_bytes: 0,
                ..policy()
            },
            Policy {
                max_total_value_bytes: MAX_VALUE_BYTES - 1,
                ..policy()
            },
            Policy {
                max_total_value_bytes: MAX_TOTAL_VALUE_BYTES + 1,
                ..policy()
            },
            Policy {
                allowed_oids: &["1.2", "1.2"],
                ..policy()
            },
        ] {
            assert_eq!(invalid.filter(&[]).err(), Some(OperationsError));
        }
    }

    #[test]
    fn hard_count_limits_apply_independently_to_policy_and_pdu() {
        let names: Vec<_> = (0..=MAX_CONTROLS).map(|i| format!("2.{i}")).collect();
        let mut oids: Vec<_> = names.iter().map(String::as_str).collect();
        let mut controls: Vec<_> = oids.iter().map(|&oid| request(oid, None)).collect();
        let over = Policy {
            allowed_oids: &oids,
            ..Policy::default()
        };
        assert_eq!(over.validate(), Err(OperationsError));
        oids.pop();
        let exact = Policy {
            allowed_oids: &oids,
            floor: Floor::IgnoreUnknownNonCritical,
            ..Policy::default()
        };
        assert_eq!(exact.filter(&controls).err(), Some(AdminLimitExceeded));
        controls.pop();
        assert_eq!(exact.filter(&controls).unwrap().len(), MAX_CONTROLS);
    }

    #[test]
    fn inclusive_count_and_value_caps_charge_ignored_controls() {
        let policy = Policy {
            floor: Floor::IgnoreUnknownNonCritical,
            max_controls: 2,
            max_value_bytes: 3,
            max_total_value_bytes: 5,
            ..policy()
        };
        let known = request(PAGED_RESULTS_OID, Some(b"123"));
        let ignored = request("1.2", Some(b"12"));
        assert_eq!(policy.filter(&[known, ignored]).unwrap().len(), 1);
        for oid in [PAGED_RESULTS_OID, "1.2"] {
            assert_eq!(
                policy.filter(&[request(oid, Some(b"1234"))]).err(),
                Some(AdminLimitExceeded)
            );
        }
        assert_eq!(
            policy.filter(&[known, request("1.2", Some(b"123"))]).err(),
            Some(AdminLimitExceeded)
        );
        assert_eq!(
            policy.filter(&[known, ignored, request("1.3", None)]).err(),
            Some(AdminLimitExceeded)
        );
    }
}
