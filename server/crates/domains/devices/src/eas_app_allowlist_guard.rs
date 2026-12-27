//! Additional ActiveSync mailbox admission check. Refresh the tenant policy
//! and committed device evidence for each authenticated request. User-Agent
//! is a client claim and cannot establish identity or device compliance.
//! Wipe delivery and acknowledgement remain on the provisioning path.
#![forbid(unsafe_code)]

use crate::client_version_policy::Action;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::RemoteWipe;
use setjoin_http_wire::eas_wbxml_vectors::{request_version, Error, ProtocolVersion};

const MAX_RULES: usize = 256;
const MAX_FAMILY_BYTES: usize = 128;
const MAX_AGENT_BYTES: usize = 1024;

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    /// Exact User-Agent product name, ignoring ASCII case. Up to 128 ASCII
    /// letters, digits, dots, hyphens, underscores or plus signs, starting
    /// with a letter or digit. No wildcards.
    pub family: &'a str,
    pub action: Action,
}

pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Inclusive floor. Use the higher of the tenant minimum and any
    /// previously negotiated version for this partnership.
    pub min_protocol_version: ProtocolVersion,
    /// Up to 256 rules. Block outranks quarantine, then allow.
    /// Unlisted families are blocked.
    pub rules: &'a [Rule<'a>],
}

#[derive(Clone, Copy)]
pub struct Device {
    pub binding: Binding,
    /// Supply None for incomplete or stale device evidence.
    pub state: Option<State>,
    pub remote_wipe: RemoteWipe,
}

/// Only fixed codes cross the audit boundary. Quarantine denies data access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidUserAgent,
    InvalidProtocolVersion,
    BelowProtocolFloor,
    UnlistedFamily,
    Blocked,
    Quarantined,
}

impl Policy<'_> {
    /// Pass all occurrences of each header separately, without trimming or
    /// joining them. Accept one User-Agent of up to 1024 printable ASCII
    /// bytes with one product, optional /version and optional flat comment.
    /// Only Ok admits the request through this check.
    pub fn evaluate(
        &self,
        target: Binding,
        device: Device,
        user_agents: &[&str],
        protocol_versions: &[&str],
    ) -> Result<ProtocolVersion, Denial> {
        if self.tenant_id <= 0 || target.tenant_id != self.tenant_id || target != device.binding {
            return Err(Denial::BindingMismatch);
        }
        if device.remote_wipe != RemoteWipe::None {
            return Err(Denial::WipeFenced);
        }
        let baseline = match device.state {
            Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => {
                return Err(Denial::WipeFenced);
            }
            Some(State::Revoked) => return Err(Denial::Revoked),
            Some(State::Blocked) | None => return Err(Denial::DeviceNotAllowed),
            Some(State::Quarantined) => Action::Quarantine,
            Some(State::Allowed) => Action::Allow,
        };

        let family = app_family(user_agents).ok_or(Denial::InvalidUserAgent)?;
        let version = match request_version(protocol_versions, self.min_protocol_version) {
            Ok(version) => version,
            Err(Error::Downgrade) => return Err(Denial::BelowProtocolFloor),
            Err(_) => return Err(Denial::InvalidProtocolVersion),
        };
        match baseline.max(self.family_action(family)?) {
            Action::Block => Err(Denial::Blocked),
            Action::Quarantine => Err(Denial::Quarantined),
            Action::Allow => Ok(version),
        }
    }

    fn family_action(&self, family: &str) -> Result<Action, Denial> {
        if self.rules.len() > MAX_RULES {
            return Err(Denial::InvalidPolicy);
        }
        let mut matched = None;
        for rule in self.rules {
            // A malformed restriction must invalidate even an earlier allow.
            if !valid_family(rule.family) {
                return Err(Denial::InvalidPolicy);
            }
            if rule.family.eq_ignore_ascii_case(family) {
                matched = matched.max(Some(rule.action));
            }
        }
        matched.ok_or(Denial::UnlistedFamily)
    }
}

fn valid_family(value: &str) -> bool {
    value.len() <= MAX_FAMILY_BYTES && product_token(value)
}

fn product_token(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Accept one product with an optional /version and one optional flat
/// platform comment. Reject ambiguous products and folded or joined fields.
fn app_family<'a>(headers: &[&'a str]) -> Option<&'a str> {
    let &[agent] = headers else {
        return None;
    };
    if agent.len() > MAX_AGENT_BYTES || !agent.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return None;
    }
    let product = match agent.split_once(' ') {
        Some((product, suffix)) => {
            let comment = suffix.strip_prefix('(')?.strip_suffix(')')?;
            if comment.contains(['(', ')', '\\']) {
                return None;
            }
            product
        }
        None => agent,
    };
    let family = match product.split_once('/') {
        Some((family, version)) if product_token(version) => family,
        Some(_) => return None,
        None => product,
    };
    valid_family(family).then_some(family)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;
    use ProtocolVersion::{V14_0, V14_1, V16_0, V16_1};

    const ALLOW: Rule<'static> = Rule {
        family: "Outlook-iOS",
        action: Action::Allow,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 3,
        min_protocol_version: V14_1,
        rules: &[ALLOW],
    };
    const AGENT: &[&str] = &["Outlook-iOS/4.2 (iPhone; iOS 17.1)"];

    fn binding(tenant_id: i64, owner: i64, device_id: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device_id, generation)
                .unwrap(),
        }
    }

    fn active() -> Device {
        Device {
            binding: binding(3, 7, 11, 1),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn check(
        policy: &Policy<'_>,
        agents: &[&str],
        versions: &[&str],
    ) -> Result<ProtocolVersion, Denial> {
        let device = active();
        policy.evaluate(device.binding, device, agents, versions)
    }

    #[test]
    fn requires_an_exact_listed_product() {
        for agent in ["outlook-ios", "OUTLOOK-IOS/1"] {
            assert_eq!(check(&POLICY, &[agent], &["16.1"]), Ok(V16_1));
        }
        for agent in [
            "Outlook-iOS-Beta/1",
            "OtherOutlook-iOS/1",
            "Other/Outlook-iOS",
            "Other/1 (Outlook-iOS/4.2)",
        ] {
            assert_eq!(
                check(&POLICY, &[agent], &["16.1"]),
                Err(Denial::UnlistedFamily)
            );
        }
        let empty = Policy {
            rules: &[],
            ..POLICY
        };
        assert_eq!(check(&empty, AGENT, &["16.1"]), Err(Denial::UnlistedFamily));
    }

    #[test]
    fn strongest_matching_rule_wins_in_either_order() {
        let quarantine = Rule {
            family: "outlook-ios",
            action: Action::Quarantine,
        };
        let block = Rule {
            action: Action::Block,
            ..ALLOW
        };
        let other = Rule {
            family: "Other",
            ..block
        };
        for (mut rules, expected) in [
            ([other, ALLOW, quarantine], Denial::Quarantined),
            ([ALLOW, quarantine, block], Denial::Blocked),
        ] {
            for _ in 0..2 {
                let policy = Policy {
                    rules: &rules,
                    ..POLICY
                };
                assert_eq!(check(&policy, AGENT, &["16.1"]), Err(expected));
                rules.reverse();
            }
        }
    }

    #[test]
    fn only_one_canonical_version_at_or_above_the_floor_passes() {
        let versions = [V14_0, V14_1, V16_0, V16_1];
        for (floor, min_protocol_version) in versions.into_iter().enumerate() {
            let policy = Policy {
                min_protocol_version,
                ..POLICY
            };
            for (index, version) in versions.into_iter().enumerate() {
                let expected = if index < floor {
                    Err(Denial::BelowProtocolFloor)
                } else {
                    Ok(version)
                };
                assert_eq!(check(&policy, AGENT, &[version.as_str()]), expected);
            }
        }
        for values in [
            &[][..],
            &["16.1", "16.1"],
            &["14.0", "16.1"],
            &["16.1,14.0"],
            &[""],
            &["16"],
            &["16.01"],
            &["16.10"],
            &["16.1 "],
            &["16.1\r\n"],
            &["99.0"],
        ] {
            assert_eq!(
                check(&POLICY, AGENT, values),
                Err(Denial::InvalidProtocolVersion)
            );
        }
    }

    #[test]
    fn invalid_or_ambiguous_user_agents_never_match() {
        for agents in [
            &[][..],
            &["Outlook-iOS", "Outlook-iOS"],
            &["Outlook-iOS", "Other/1"],
            &[""],
            &[" "],
            &[" Outlook-iOS/1"],
            &["Outlook-iOS/"],
            &["Outlook-iOS/1/2"],
            &["Outlook-iOS/1, Other/2"],
            &["Outlook-iOS/1 Other/2"],
            &["Outlook-iOS/1 (unclosed"],
            &["Outlook-iOS/1 (a) (b)"],
            &["Outlook-iOS/1\r\nX-Injected: yes"],
            &["Outlook-iOS/1 (\u{202e}hidden)"],
            &["Outlook-iOS/1 (\u{2028}folded)"],
        ] {
            assert_eq!(
                check(&POLICY, agents, &["16.1"]),
                Err(Denial::InvalidUserAgent)
            );
        }
        for byte in (0u8..=31).chain([127]) {
            let agent = format!("Outlook-iOS/1 (a{}b)", char::from(byte));
            assert_eq!(
                check(&POLICY, &[&agent], &["16.1"]),
                Err(Denial::InvalidUserAgent)
            );
        }
    }

    #[test]
    fn bounds_apply_before_scanning_and_no_rule_is_truncated() {
        let mut agent = "Outlook-iOS/".to_owned();
        agent.push_str(&"1".repeat(MAX_AGENT_BYTES - agent.len()));
        assert_eq!(check(&POLICY, &[&agent], &["16.1"]), Ok(V16_1));
        agent.push('1');
        assert_eq!(
            check(&POLICY, &[&agent], &["16.1"]),
            Err(Denial::InvalidUserAgent)
        );

        let family = "a".repeat(MAX_FAMILY_BYTES);
        let rules = [Rule {
            family: &family,
            ..ALLOW
        }; MAX_RULES];
        let policy = Policy {
            rules: &rules,
            ..POLICY
        };
        assert_eq!(check(&policy, &[&family], &["16.1"]), Ok(V16_1));
        let too_many = [ALLOW; MAX_RULES + 1];
        let policy = Policy {
            rules: &too_many,
            ..POLICY
        };
        assert_eq!(check(&policy, AGENT, &["16.1"]), Err(Denial::InvalidPolicy));
        let oversized = "a".repeat(MAX_FAMILY_BYTES + 1);
        assert_eq!(
            check(&POLICY, &[&oversized], &["16.1"]),
            Err(Denial::InvalidUserAgent)
        );
        for family in ["", " *", "*", "Other/1", "Other\r\n", &oversized] {
            let rules = [
                ALLOW,
                Rule {
                    family,
                    action: Action::Block,
                },
            ];
            let policy = Policy {
                rules: &rules,
                ..POLICY
            };
            assert_eq!(check(&policy, AGENT, &["16.1"]), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn binding_mismatch_preempts_device_disclosure() {
        let device = Device {
            state: Some(State::Revoked),
            ..active()
        };
        for target in [
            binding(4, 7, 11, 1),
            binding(3, 8, 11, 1),
            binding(3, 7, 12, 1),
            binding(3, 7, 11, 2),
        ] {
            assert_eq!(
                POLICY.evaluate(target, device, AGENT, &["16.1"]),
                Err(Denial::BindingMismatch)
            );
        }
        for tenant_id in [0, -1] {
            let policy = Policy {
                tenant_id,
                ..POLICY
            };
            let device = Device {
                binding: binding(tenant_id, 7, 11, 1),
                ..active()
            };
            assert_eq!(
                policy.evaluate(device.binding, device, AGENT, &["16.1"]),
                Err(Denial::BindingMismatch)
            );
        }
        let other_tenant = Policy {
            tenant_id: 4,
            ..POLICY
        };
        assert_eq!(
            check(&other_tenant, AGENT, &["16.1"]),
            Err(Denial::BindingMismatch)
        );
    }

    #[test]
    fn wipe_and_revocation_preempt_header_validation_and_allows() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::WipeRequested(None), Denial::WipeFenced),
            (
                State::WipeRequested(Some(WipeLevel::Device)),
                Denial::WipeFenced,
            ),
            (
                State::WipeAcknowledged(WipeLevel::Account),
                Denial::WipeFenced,
            ),
            (State::WipeExecuted(WipeLevel::Device), Denial::WipeFenced),
        ] {
            let device = Device {
                state: Some(state),
                ..active()
            };
            assert_eq!(
                POLICY.evaluate(device.binding, device, &[], &[]),
                Err(reason)
            );
            assert_eq!(
                POLICY.evaluate(device.binding, device, AGENT, &["16.1"]),
                Err(reason)
            );
        }
        for remote_wipe in [RemoteWipe::Pending, RemoteWipe::Acked, RemoteWipe::Wiped] {
            let device = Device {
                remote_wipe,
                ..active()
            };
            assert_eq!(
                POLICY.evaluate(device.binding, device, AGENT, &["16.1"]),
                Err(Denial::WipeFenced)
            );
        }
    }

    #[test]
    fn an_allow_never_upgrades_device_state() {
        for (state, reason) in [
            (None, Denial::DeviceNotAllowed),
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (Some(State::Quarantined), Denial::Quarantined),
        ] {
            let device = Device { state, ..active() };
            assert_eq!(
                POLICY.evaluate(device.binding, device, AGENT, &["16.1"]),
                Err(reason)
            );
        }
    }
}
