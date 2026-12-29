//! Pure EAS/MDM app-version decisions. The caller supplies the effective
//! policy and trusted clock. Client reports never establish authority.

use std::ops::Bound::{Excluded, Included, Unbounded};
use std::ops::{Bound, RangeBounds};

/// One to four decimal u32 components, up to ten digits each. Leading zeros
/// are decimal padding and absent trailing components compare as zero.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version([u32; 4]);

impl Version {
    pub fn parse(input: &str) -> Option<Self> {
        if input.len() > 43 {
            return None;
        }
        let mut parts = [0; 4];
        for (index, segment) in input.split('.').enumerate() {
            if !(1..=10).contains(&segment.len()) || !segment.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *parts.get_mut(index)? = segment.parse().ok()?;
        }
        Some(Self(parts))
    }

    fn successor(mut self) -> Option<Self> {
        for part in self.0.iter_mut().rev() {
            let (next, carry) = part.overflowing_add(1);
            *part = next;
            if !carry {
                return Some(self);
            }
        }
        None
    }
}

/// Declaration order is increasing enforcement priority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Allow,
    Quarantine,
    Block,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidVersion,
    InvalidClient,
    InvalidPolicy,
    MissingPlatformFloor,
    BelowMinAppVersion,
    MeetsMinAppVersion,
    Override,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidVersion => "invalid_version",
            Self::InvalidClient => "invalid_client",
            Self::InvalidPolicy => "invalid_policy",
            Self::MissingPlatformFloor => "missing_platform_floor",
            Self::BelowMinAppVersion => "below_min_app_version",
            Self::MeetsMinAppVersion => "meets_min_app_version",
            Self::Override => "override",
        }
    }
}

/// Only policy identifiers and fixed codes are exposed to audit consumers.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub action: Action,
    pub reason: Reason,
    pub matched_rule_id: Option<i64>,
}

impl Decision {
    fn block(reason: Reason) -> Self {
        Self {
            action: Action::Block,
            reason,
            matched_rule_id: None,
        }
    }

    pub fn to_json(self) -> serde_json::Value {
        let action = match self.action {
            Action::Allow => "allow",
            Action::Quarantine => "quarantine",
            Action::Block => "block",
        };
        serde_json::json!({
            "action": action,
            "reason": self.reason.as_str(),
            "matched_rule_id": self.matched_rule_id,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub platform: &'a str,
    pub client_family: &'a str,
    pub app_version: &'a str,
    pub user_agent: &'a str,
}

pub struct PlatformFloor<'a> {
    pub platform: &'a str,
    pub min_app_version: &'a str,
}

#[derive(Clone, Copy)]
pub struct OverrideRule<'a> {
    pub id: i64,
    pub action: Action,
    pub client_family: &'a str,
    /// Literal, case-sensitive prefix without leading or trailing ASCII spaces.
    pub user_agent_prefix: Option<&'a str>,
    pub min_version: Bound<&'a str>,
    pub max_version: Bound<&'a str>,
    /// Exclusive Unix timestamp in seconds.
    pub expires_at: Option<i64>,
}

pub struct ClientVersionPolicy<'a> {
    pub floors: &'a [PlatformFloor<'a>],
    pub overrides: &'a [OverrideRule<'a>],
}

fn label(value: &str) -> Option<&str> {
    let value = value.trim_matches(' ');
    (!value.is_empty() && value.is_ascii() && !value.bytes().any(|b| b.is_ascii_control()))
        .then_some(value)
}

fn parse_bound(bound: Bound<&str>) -> Option<Bound<Version>> {
    match bound {
        Included(s) => Version::parse(s).map(Included),
        Excluded(s) => Version::parse(s).map(Excluded),
        Unbounded => Some(Unbounded),
    }
}

impl OverrideRule<'_> {
    fn matches(&self, family: &str, agent: &str, version: Version) -> Result<bool, Reason> {
        let rule_family = label(self.client_family).ok_or(Reason::InvalidPolicy)?;
        if !rule_family.eq_ignore_ascii_case(family) {
            return Ok(false);
        }
        if let Some(prefix) = self.user_agent_prefix {
            if prefix.trim_matches(' ') != prefix
                || prefix.trim().is_empty()
                || prefix.chars().any(char::is_control)
            {
                return Err(Reason::InvalidPolicy);
            }
            if !agent.starts_with(prefix) {
                return Ok(false);
            }
        }
        let min = parse_bound(self.min_version).ok_or(Reason::InvalidPolicy)?;
        let max = parse_bound(self.max_version).ok_or(Reason::InvalidPolicy)?;
        let first = match min {
            Unbounded => Version([0; 4]),
            Included(lo) => lo,
            Excluded(lo) => lo.successor().ok_or(Reason::InvalidPolicy)?,
        };
        if !(min, max).contains(&first) {
            return Err(Reason::InvalidPolicy);
        }
        Ok((min, max).contains(&version))
    }
}

impl ClientVersionPolicy<'_> {
    /// Evaluate at Unix second `now`. The strongest matching action wins,
    /// with the first listed rule breaking ties. Floors apply only on fallback.
    pub fn evaluate(&self, client: Client<'_>, now: i64) -> Decision {
        let Some(version) = Version::parse(client.app_version) else {
            return Decision::block(Reason::InvalidVersion);
        };
        let (Some(family), Some(platform)) = (label(client.client_family), label(client.platform))
        else {
            return Decision::block(Reason::InvalidClient);
        };
        if client.user_agent.chars().any(char::is_control) {
            return Decision::block(Reason::InvalidClient);
        }
        let agent = client.user_agent.trim_matches(' ');
        let mut winner: Option<&OverrideRule<'_>> = None;
        for rule in self.overrides {
            if rule.expires_at.is_some_and(|expiry| now >= expiry) {
                continue;
            }
            match rule.matches(family, agent, version) {
                Err(reason) => return Decision::block(reason),
                Ok(true) if winner.is_none_or(|best| rule.action > best.action) => {
                    winner = Some(rule);
                }
                Ok(_) => {}
            }
        }
        if let Some(rule) = winner {
            return Decision {
                action: rule.action,
                reason: Reason::Override,
                matched_rule_id: Some(rule.id),
            };
        }

        self.evaluate_floor(platform, version)
    }

    fn evaluate_floor(&self, platform: &str, version: Version) -> Decision {
        let mut floors = self.floors.iter().filter(|floor| {
            label(floor.platform).is_some_and(|name| name.eq_ignore_ascii_case(platform))
        });
        let Some(floor) = floors.next() else {
            return Decision::block(Reason::MissingPlatformFloor);
        };
        let Some(min) = Version::parse(floor.min_app_version) else {
            return Decision::block(Reason::InvalidPolicy);
        };
        if floors.next().is_some() {
            return Decision::block(Reason::InvalidPolicy);
        }
        if version < min {
            return Decision::block(Reason::BelowMinAppVersion);
        }
        Decision {
            action: Action::Allow,
            reason: Reason::MeetsMinAppVersion,
            matched_rule_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: Client<'static> = Client {
        platform: "ios",
        client_family: " EAS ",
        app_version: "1.9",
        user_agent: "Sync/9 private-device-info",
    };
    const FLOOR: PlatformFloor<'static> = PlatformFloor {
        platform: "ios",
        min_app_version: "1.10",
    };
    const ALLOW: OverrideRule<'static> = OverrideRule {
        id: 1,
        action: Action::Allow,
        client_family: "eas",
        user_agent_prefix: None,
        min_version: Unbounded,
        max_version: Unbounded,
        expires_at: None,
    };

    fn evaluate(client: Client<'_>, overrides: &[OverrideRule<'_>]) -> Decision {
        ClientVersionPolicy {
            floors: &[FLOOR],
            overrides,
        }
        .evaluate(client, 100)
    }

    #[test]
    fn numeric_order_and_zero_padding_include_the_build() {
        let parse = |s: &str| Version::parse(s).expect("valid test version");
        assert!(parse("1.10") > parse("1.9"));
        assert!(parse("2") > parse("1.99.99.99"));
        assert_eq!(parse("01.009"), parse("1.9.0.0"));
        assert_eq!(parse("0"), parse("0.0.0"));
        assert!(parse("1.9.0.10") > parse("1.9.0.9"));
        assert!(parse("1.9.0.1") > parse("1.9"));
        assert_eq!(parse("4294967295.0.0.1"), Version([u32::MAX, 0, 0, 1]));
    }

    #[test]
    fn malformed_versions_block_even_with_unconditional_allow() {
        for app_version in [
            "",
            ".",
            "1.",
            ".1",
            "1..2",
            "1.2.3.4.5",
            "1.2a",
            "v1",
            "-1",
            "+1",
            "1.+2",
            "1.0-rc.1",
            "2.0+build",
            "1e9",
            " 1",
            "1 ",
            "1\n",
            "1\t.2",
            "1\0",
            "１.２",
            "1.2.3.4294967296",
            "00000000000",
        ] {
            let decision = evaluate(
                Client {
                    app_version,
                    ..CLIENT
                },
                &[ALLOW],
            );
            assert_eq!(decision.action, Action::Block);
            assert_eq!(decision.reason, Reason::InvalidVersion, "{app_version:?}");
            assert_eq!(decision.matched_rule_id, None);
        }
    }

    #[test]
    fn platform_specific_floors_allow_equality_and_higher_builds() {
        let floors = [
            FLOOR,
            PlatformFloor {
                platform: "android",
                min_app_version: "1.9.0.0",
            },
            PlatformFloor {
                platform: "desktop",
                min_app_version: "1.8.99",
            },
            PlatformFloor {
                platform: "mobile_web",
                min_app_version: "1.9.0.1",
            },
        ];
        let policy = ClientVersionPolicy {
            floors: &floors,
            overrides: &[],
        };
        for (platform, action, reason) in [
            ("iOS", Action::Block, Reason::BelowMinAppVersion),
            ("ANDROID", Action::Allow, Reason::MeetsMinAppVersion),
            ("desktop", Action::Allow, Reason::MeetsMinAppVersion),
            ("mobile_web", Action::Block, Reason::BelowMinAppVersion),
            ("other", Action::Block, Reason::MissingPlatformFloor),
        ] {
            let decision = policy.evaluate(Client { platform, ..CLIENT }, 100);
            assert_eq!(
                decision,
                Decision {
                    action,
                    reason,
                    matched_rule_id: None
                }
            );
        }
    }

    #[test]
    fn malformed_and_ambiguous_floors_fail_closed() {
        let malformed = PlatformFloor {
            min_app_version: "1.0-beta",
            ..FLOOR
        };
        let duplicate = PlatformFloor {
            platform: " IOS ",
            min_app_version: "1",
        };
        for floors in [&[malformed][..], &[duplicate, FLOOR][..]] {
            let policy = ClientVersionPolicy {
                floors,
                overrides: &[],
            };
            assert_eq!(
                policy.evaluate(CLIENT, 100),
                Decision::block(Reason::InvalidPolicy)
            );
        }
    }

    #[test]
    fn severity_beats_order_and_first_rule_breaks_ties() {
        let quarantine = OverrideRule {
            id: 2,
            action: Action::Quarantine,
            ..ALLOW
        };
        let block = OverrideRule {
            id: 3,
            action: Action::Block,
            ..ALLOW
        };
        let another = OverrideRule { id: 4, ..block };
        for (rules, action, id) in [
            (&[ALLOW][..], Action::Allow, 1),
            (&[ALLOW, quarantine], Action::Quarantine, 2),
            (&[quarantine, ALLOW], Action::Quarantine, 2),
            (&[ALLOW, quarantine, block], Action::Block, 3),
            (&[block, quarantine, ALLOW], Action::Block, 3),
            (&[another, block], Action::Block, 4),
        ] {
            assert_eq!(
                evaluate(CLIENT, rules),
                Decision {
                    action,
                    reason: Reason::Override,
                    matched_rule_id: Some(id)
                }
            );
        }
    }

    #[test]
    fn restrictive_overrides_apply_even_above_the_floor() {
        let client = Client {
            app_version: "1.10.0.5",
            ..CLIENT
        };
        for action in [Action::Quarantine, Action::Block] {
            let rule = OverrideRule {
                action,
                min_version: Included("1.10.0.5"),
                max_version: Excluded("1.10.0.6"),
                expires_at: Some(101),
                ..ALLOW
            };
            assert_eq!(evaluate(client, &[rule]).action, action);
            let expired = OverrideRule {
                expires_at: Some(100),
                ..rule
            };
            assert_eq!(evaluate(client, &[expired]).action, Action::Allow);
        }
    }

    #[test]
    fn expiry_is_exclusive_and_checked_before_parsing_the_rule() {
        let mut rule = OverrideRule {
            id: 2,
            action: Action::Block,
            expires_at: Some(101),
            ..ALLOW
        };
        assert_eq!(evaluate(CLIENT, &[ALLOW, rule]).matched_rule_id, Some(2));
        rule.expires_at = Some(100);
        assert_eq!(evaluate(CLIENT, &[ALLOW, rule]).matched_rule_id, Some(1));
        rule.expires_at = Some(99);
        rule.min_version = Included("bad");
        assert_eq!(evaluate(CLIENT, &[rule]).reason, Reason::BelowMinAppVersion);
    }

    #[test]
    fn family_is_normalized_and_prefix_is_literal_and_anchored() {
        let rule = OverrideRule {
            client_family: " EaS ",
            user_agent_prefix: Some("Sync/"),
            ..ALLOW
        };
        assert_eq!(evaluate(CLIENT, &[rule]).action, Action::Allow);
        for client in [
            Client {
                client_family: "EAS2",
                ..CLIENT
            },
            Client {
                user_agent: "Other Sync/9",
                ..CLIENT
            },
            Client {
                user_agent: "sync/9",
                ..CLIENT
            },
            Client {
                user_agent: "",
                ..CLIENT
            },
        ] {
            assert_eq!(evaluate(client, &[rule]).reason, Reason::BelowMinAppVersion);
        }
    }

    #[test]
    fn block_prefix_with_leading_or_trailing_spaces_fails_closed() {
        for prefix in [" Sync/", "Sync/ "] {
            let block = OverrideRule {
                id: 2,
                action: Action::Block,
                user_agent_prefix: Some(prefix),
                ..ALLOW
            };
            assert_eq!(
                evaluate(CLIENT, &[ALLOW, block]),
                Decision::block(Reason::InvalidPolicy),
                "{prefix:?}"
            );
        }
    }

    #[test]
    fn both_endpoints_support_open_closed_and_unbounded_ranges() {
        for (min_version, max_version, matches) in [
            (Included("1.9"), Included("1.9.0"), true),
            (Excluded("1.9"), Unbounded, false),
            (Unbounded, Excluded("1.09"), false),
            (Excluded("1.8"), Excluded("1.10"), true),
            (Excluded("1.8.4294967295.4294967295"), Included("1.9"), true),
            (Included("1.9.0.1"), Unbounded, false),
            (Unbounded, Included("1.8.99"), false),
        ] {
            let rule = OverrideRule {
                min_version,
                max_version,
                ..ALLOW
            };
            assert_eq!(evaluate(CLIENT, &[rule]).matched_rule_id.is_some(), matches);
        }
    }

    #[test]
    fn invalid_restrictions_cannot_silently_fall_through_to_allow() {
        let block = OverrideRule {
            id: 2,
            action: Action::Block,
            ..ALLOW
        };
        for rule in [
            OverrideRule {
                min_version: Included("1-rc"),
                ..block
            },
            OverrideRule {
                max_version: Excluded(""),
                ..block
            },
            OverrideRule {
                min_version: Included("2"),
                max_version: Included("1"),
                ..block
            },
            OverrideRule {
                min_version: Included("2"),
                max_version: Excluded("2.0"),
                ..block
            },
            OverrideRule {
                min_version: Excluded("1.9"),
                max_version: Excluded("1.9.0.1"),
                ..block
            },
            OverrideRule {
                max_version: Excluded("0"),
                ..block
            },
            OverrideRule {
                min_version: Excluded("4294967295.4294967295.4294967295.4294967295"),
                ..block
            },
            OverrideRule {
                user_agent_prefix: Some(""),
                ..block
            },
            OverrideRule {
                user_agent_prefix: Some("Sync/\n"),
                ..block
            },
            OverrideRule {
                client_family: " ",
                ..block
            },
        ] {
            assert_eq!(
                evaluate(CLIENT, &[ALLOW, rule]),
                Decision::block(Reason::InvalidPolicy)
            );
        }
    }

    #[test]
    fn invalid_client_metadata_blocks_without_echoing_inputs() {
        for client in [
            Client {
                platform: "",
                ..CLIENT
            },
            Client {
                client_family: "\tEAS",
                ..CLIENT
            },
            Client {
                user_agent: "Sync/9\r\nprivate",
                ..CLIENT
            },
        ] {
            let decision = evaluate(client, &[ALLOW]);
            assert_eq!(decision, Decision::block(Reason::InvalidClient));
            assert_eq!(
                decision.to_json(),
                serde_json::json!({
                    "action": "block", "reason": "invalid_client", "matched_rule_id": null
                })
            );
        }
    }

    #[test]
    fn serialized_decisions_contain_only_codes_and_policy_id() {
        let rule = OverrideRule {
            action: Action::Quarantine,
            ..ALLOW
        };
        assert_eq!(
            evaluate(CLIENT, &[rule]).to_json(),
            serde_json::json!({
                "action": "quarantine", "reason": "override", "matched_rule_id": 1
            })
        );
        assert_eq!(
            evaluate(CLIENT, &[]).to_json()["reason"],
            "below_min_app_version"
        );
        assert_eq!(Reason::InvalidVersion.as_str(), "invalid_version");
    }
}
