//! Additional mobile download checks for GetAttachment and ItemOperations.
//! Evaluate the server's inspected FetchPlan before each read, including ranges.
//! Resolve policy, device and classification for the same authenticated binding
//! and immutable attachment. Serialize evaluation and delivery with policy
//! changes, revocation and wipes. Never cache an approval across requests.
#![forbid(unsafe_code)]

use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_attachment_fetch::{
    FetchPlan, MAX_ATTACHMENT_BYTES, MAX_TRANSFER_BYTES,
};

/// Only concrete types identified by the wire inspector are eligible. Exclude
/// archives and opaque binaries as well as executable and macro-enabled types,
/// even when explicitly listed by a tenant.
const MOBILE_TYPES: [&str; 5] = [
    "application/pdf",
    "text/plain",
    "image/png",
    "image/jpeg",
    "image/gif",
];

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Inclusive cap on the complete object. Zero disables downloads.
    pub max_attachment_bytes: u64,
    pub require_device_encryption: bool,
    /// Up to five bare media types, matched ignoring ASCII case. Only PDF,
    /// plain text, PNG, JPEG and GIF are eligible. An empty list or any
    /// unsupported entry disables downloads.
    pub allowed_mime_types: &'a [&'a str],
}

/// Committed state for this enrollment, including outstanding wipes. Use
/// None for missing or stale evidence, never a client-supplied assertion.
#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    pub state: Option<State>,
    pub encryption_enabled: Option<bool>,
}

/// Effective DLP decision across the message and attachment sensitivity labels.
/// Only a completed evaluation can establish that mobile download is allowed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Classification {
    Unknown,
    MobileRestricted,
    MobileAllowed,
}

/// Fixed audit codes omit the attachment, label and device identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Revoked,
    WipeFenced,
    DeviceNotAllowed,
    EncryptionRequired,
    ClassificationUnknown,
    MobileRestricted,
    InvalidSize,
    TooLarge,
    MimeBlocked,
}

impl Policy<'_> {
    /// The authenticated target must match the tenant, owner, device and
    /// enrollment generation before reporting any device-specific denial.
    pub fn evaluate(
        &self,
        target: Binding,
        device: Device,
        classification: Classification,
        plan: &FetchPlan,
    ) -> Result<(), Denial> {
        if self.tenant_id <= 0 || target.tenant_id != self.tenant_id || target != device.binding {
            return Err(Denial::BindingMismatch);
        }
        match device.state {
            Some(State::Revoked) => return Err(Denial::Revoked),
            Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => {
                return Err(Denial::WipeFenced);
            }
            Some(State::Blocked | State::Quarantined) | None => {
                return Err(Denial::DeviceNotAllowed);
            }
            Some(State::Allowed) => {}
        }
        if self.require_device_encryption && device.encryption_enabled != Some(true) {
            return Err(Denial::EncryptionRequired);
        }
        match classification {
            Classification::Unknown => return Err(Denial::ClassificationUnknown),
            Classification::MobileRestricted => return Err(Denial::MobileRestricted),
            Classification::MobileAllowed => {}
        }
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&plan.total)
            || !(1..=MAX_TRANSFER_BYTES).contains(&plan.length)
            || (!plan.ranged && (plan.offset != 0 || plan.length != plan.total))
            || plan
                .offset
                .checked_add(plan.length)
                .is_none_or(|end| end > plan.total)
        {
            return Err(Denial::InvalidSize);
        }
        if plan.total > self.max_attachment_bytes {
            return Err(Denial::TooLarge);
        }
        if plan.content_disposition != "attachment"
            || plan.x_content_type_options != "nosniff"
            || !self.allows_mime(plan.content_type)
        {
            return Err(Denial::MimeBlocked);
        }
        Ok(())
    }

    fn allows_mime(&self, mime: &str) -> bool {
        let types = self.allowed_mime_types;
        if types.len() > MOBILE_TYPES.len() || mime.len() > 127 {
            return false;
        }
        types.iter().all(|entry| {
            entry.len() <= 127
                && MOBILE_TYPES
                    .iter()
                    .any(|safe| safe.eq_ignore_ascii_case(entry))
        }) && types.iter().any(|entry| entry.eq_ignore_ascii_case(mime))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;
    use Classification::MobileAllowed;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 3,
        max_attachment_bytes: 100,
        require_device_encryption: true,
        allowed_mime_types: &["application/pdf", "IMAGE/PNG"],
    };
    const PLAN: FetchPlan = FetchPlan {
        offset: 0,
        length: 100,
        total: 100,
        ranged: false,
        content_type: "application/pdf",
        content_disposition: "attachment",
        x_content_type_options: "nosniff",
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn active() -> Device {
        Device {
            binding: binding(3, 7, 11, 1),
            state: Some(State::Allowed),
            encryption_enabled: Some(true),
        }
    }

    fn check(policy: Policy<'_>, plan: &FetchPlan) -> Result<(), Denial> {
        let device = active();
        policy.evaluate(device.binding, device, MobileAllowed, plan)
    }

    #[test]
    fn admission_is_scoped_to_the_tenant_and_exact_enrollment() {
        for target in [
            binding(4, 7, 11, 1),
            binding(3, 8, 11, 1),
            binding(3, 7, 12, 1),
            binding(3, 7, 11, 2),
        ] {
            assert_eq!(
                POLICY.evaluate(target, active(), MobileAllowed, &PLAN),
                Err(Denial::BindingMismatch)
            );
        }
        for tenant_id in [0, -1, 4] {
            let policy = Policy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(check(policy, &PLAN), Err(Denial::BindingMismatch));
        }
    }

    #[test]
    fn revocation_and_every_wipe_stage_preempt_all_content_checks() {
        let invalid = FetchPlan {
            total: 0,
            content_type: "application/x-msdownload",
            ..PLAN
        };
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::WipeRequested(None), Denial::WipeFenced),
            (
                State::WipeRequested(Some(WipeLevel::Account)),
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Device),
                Denial::WipeFenced,
            ),
            (State::WipeExecuted(WipeLevel::Account), Denial::WipeFenced),
        ] {
            let mut device = active();
            device.state = Some(state);
            assert_eq!(
                POLICY.evaluate(device.binding, device, MobileAllowed, &PLAN),
                Err(reason)
            );
            device.encryption_enabled = None;
            assert_eq!(
                POLICY.evaluate(
                    device.binding,
                    device,
                    Classification::MobileRestricted,
                    &invalid
                ),
                Err(reason)
            );
        }
    }

    #[test]
    fn only_a_live_allowed_device_with_required_encryption_passes() {
        let mut device = active();
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            device.state = state;
            assert_eq!(
                POLICY.evaluate(device.binding, device, MobileAllowed, &PLAN),
                Err(Denial::DeviceNotAllowed)
            );
        }
        device.state = Some(State::Allowed);
        let optional = Policy {
            require_device_encryption: false,
            ..POLICY
        };
        for encrypted in [None, Some(false)] {
            device.encryption_enabled = encrypted;
            assert_eq!(
                POLICY.evaluate(device.binding, device, MobileAllowed, &PLAN),
                Err(Denial::EncryptionRequired)
            );
            assert_eq!(
                optional.evaluate(device.binding, device, MobileAllowed, &PLAN),
                Ok(())
            );
        }
    }

    #[test]
    fn encryption_cannot_override_restricted_or_unresolved_labels() {
        let device = active();
        for (label, denial) in [
            (Classification::MobileRestricted, Denial::MobileRestricted),
            (Classification::Unknown, Denial::ClassificationUnknown),
        ] {
            assert_eq!(
                POLICY.evaluate(device.binding, device, label, &PLAN),
                Err(denial)
            );
        }
    }

    #[test]
    fn cap_is_inclusive_and_even_a_one_byte_range_checks_the_full_object() {
        assert_eq!(check(POLICY, &PLAN), Ok(()));
        let range = FetchPlan {
            offset: 99,
            length: 1,
            ranged: true,
            ..PLAN
        };
        assert_eq!(check(POLICY, &range), Ok(()));
        for max_attachment_bytes in [0, 99] {
            let policy = Policy {
                max_attachment_bytes,
                ..POLICY
            };
            assert_eq!(check(policy, &PLAN), Err(Denial::TooLarge));
            assert_eq!(check(policy, &range), Err(Denial::TooLarge));
        }
        let large = Policy {
            max_attachment_bytes: u64::MAX,
            ..POLICY
        };
        for (offset, length, total) in [
            (0, 1, 0),
            (0, 0, 100),
            (99, 2, 100),
            (u64::MAX, 1, 100),
            (0, 1, u64::MAX),
        ] {
            let bad = FetchPlan {
                offset,
                length,
                total,
                ..range
            };
            assert_eq!(check(large, &bad), Err(Denial::InvalidSize));
        }
    }

    #[test]
    fn transfer_cap_and_range_flag_must_match_wire_plans() {
        let policy = Policy {
            max_attachment_bytes: MAX_ATTACHMENT_BYTES,
            ..POLICY
        };
        let range = FetchPlan {
            length: MAX_TRANSFER_BYTES,
            total: MAX_TRANSFER_BYTES + 1,
            ranged: true,
            ..PLAN
        };
        assert_eq!(check(policy, &range), Ok(()));
        // An explicit range may cover the entire object.
        let full_range = FetchPlan {
            ranged: true,
            ..PLAN
        };
        assert_eq!(check(policy, &full_range), Ok(()));
        for invalid in [
            FetchPlan {
                length: range.total,
                ..range
            },
            FetchPlan {
                ranged: false,
                ..range
            },
            FetchPlan {
                offset: 1,
                length: 99,
                ..PLAN
            },
        ] {
            assert_eq!(check(policy, &invalid), Err(Denial::InvalidSize));
        }
    }

    #[test]
    fn safe_mime_still_requires_attachment_and_nosniff() {
        for invalid in [
            FetchPlan {
                content_disposition: "inline",
                ..PLAN
            },
            FetchPlan {
                x_content_type_options: "",
                ..PLAN
            },
        ] {
            assert_eq!(check(POLICY, &invalid), Err(Denial::MimeBlocked));
        }
    }

    #[test]
    fn mime_requires_both_a_safe_type_and_an_exact_tenant_match() {
        for content_type in ["Application/PDF", "image/png"] {
            let plan = FetchPlan {
                content_type,
                ..PLAN
            };
            assert_eq!(check(POLICY, &plan), Ok(()));
        }
        for content_type in ["text/plain", "image/jpeg", "image/gif"] {
            let plan = FetchPlan {
                content_type,
                ..PLAN
            };
            assert_eq!(check(POLICY, &plan), Err(Denial::MimeBlocked));
            let policy = Policy {
                allowed_mime_types: &[content_type],
                ..POLICY
            };
            assert_eq!(check(policy, &plan), Ok(()));
        }
    }

    #[test]
    fn tenant_cannot_enable_executables_macros_or_ambiguous_types() {
        for content_type in [
            "application/x-msdownload",
            "application/x-executable",
            "application/vnd.microsoft.portable-executable",
            "application/vnd.ms-word.document.macroEnabled.12",
            "APPLICATION/VND.MS-EXCEL.SHEET.MACROENABLED.12",
            "application/vnd.ms-powerpoint.presentation.macroenabled.12",
            "application/octet-stream",
            "application/zip",
            "application/pdf; charset=utf-8",
            "application/pdf\r\n",
            "image/*",
            "",
        ] {
            let plan = FetchPlan {
                content_type,
                ..PLAN
            };
            let policy = Policy {
                allowed_mime_types: &[content_type],
                ..POLICY
            };
            assert_eq!(check(policy, &plan), Err(Denial::MimeBlocked));
        }
    }

    #[test]
    fn empty_oversized_or_partially_invalid_allowlists_fail_closed() {
        let long = "x".repeat(128);
        for allowed_mime_types in [
            &[][..],
            &["application/pdf"; 6],
            &["application/pdf", long.as_str()],
            &["application/pdf", "*/*"],
        ] {
            let policy = Policy {
                allowed_mime_types,
                ..POLICY
            };
            assert_eq!(check(policy, &PLAN), Err(Denial::MimeBlocked));
        }
    }
}
