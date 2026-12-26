//! Preflight one expanded outbound invitation. Resolve the tenant, organizer,
//! aliases and bounce history on the server. Queue only the returned recipients.
//! Daily budgets and revision replay checks belong to the invite flood guard.
#![forbid(unsafe_code)]

use crate::invite_flood_guard::{MAX_INTERNAL_DOMAINS, MAX_RAW_ATTENDEES, MAX_RECIPIENTS};
use std::{collections::HashSet, fmt};

const MAX_ADDRESS_BYTES: usize = 320;

/// Trusted tenant policy and current delivery suppressions for this roster.
/// Do not attempt admission if either lookup is incomplete.
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Exact DNS names. Subdomains require their own entries.
    pub internal_domains: &'a [&'a str],
    pub max_total: usize,
    /// Zero forbids external invitations even with acknowledgement.
    pub max_external: usize,
    pub bounced: &'a [&'a str],
}

pub struct Invite<'a> {
    pub tenant_id: i64,
    pub verified_organizer: &'a str,
    /// Bare mailboxes after group expansion, before deduplication.
    pub attendees: &'a [&'a str],
    /// Explicit acknowledgement for this roster under the current policy.
    pub external_acknowledged: bool,
}

/// Address-free reasons. Never include input values or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidOrganizer,
    TooManyInputs,
    NoRecipients,
    InvalidAttendee,
    DeliveryLoop,
    TotalLimit,
    ExternalLimit,
    ExternalAcknowledgementRequired,
    AllocationFailed,
}

#[must_use]
pub struct Admission<'a> {
    recipients: Vec<&'a str>,
    external: usize,
}

impl Admission<'_> {
    /// First spelling of each admitted mailbox, in original order.
    pub fn recipients(&self) -> &[&str] {
        &self.recipients
    }

    pub fn external_count(&self) -> usize {
        self.external
    }
}

impl fmt::Debug for Admission<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("total", &self.recipients.len())
            .field("external", &self.external)
            .finish_non_exhaustive()
    }
}

// Check ASCII DNS labels before URL parsing can decode or normalize input.
// Host also catches shortened, octal and hexadecimal IPv4 spellings.
fn domain(name: &str) -> Option<String> {
    setjoin_http_wire::input::domain(name).ok()?;
    match url::Host::parse(name).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(name) => Some(host),
        _ => None,
    }
}

// Use one case-insensitive key for suppression, self-delivery and deduplication.
fn mailbox(address: &str) -> Option<(String, String)> {
    if address.len() > MAX_ADDRESS_BYTES {
        return None;
    }
    let (local, name) = address.split_once('@')?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return None;
    }
    Some((local.to_ascii_lowercase(), domain(name)?))
}

fn bounce_address(local: &str) -> bool {
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    ["mailer-daemon", "postmaster", "bounce", "bounces"]
        .iter()
        .any(|name| base.eq_ignore_ascii_case(name))
}

/// Reject the whole invitation on any refusal. The raw bound applies even to
/// repeated entries. Both policy caps apply to distinct recipients.
pub fn admit<'a>(invite: &Invite<'a>, policy: &Policy<'_>) -> Result<Admission<'a>, Denial> {
    use Denial::*;
    if invite.tenant_id <= 0 || policy.tenant_id != invite.tenant_id {
        return Err(InvalidScope);
    }
    if !(1..=MAX_RECIPIENTS).contains(&policy.max_total)
        || policy.max_external > policy.max_total
        || !(1..=MAX_INTERNAL_DOMAINS).contains(&policy.internal_domains.len())
        || policy.bounced.len() > MAX_RAW_ATTENDEES
    {
        return Err(InvalidPolicy);
    }
    let mut internal = HashSet::new();
    internal
        .try_reserve(policy.internal_domains.len())
        .map_err(|_| AllocationFailed)?;
    for name in policy.internal_domains {
        internal.insert(domain(name).ok_or(InvalidPolicy)?);
    }
    let mut bounced = HashSet::new();
    bounced
        .try_reserve(policy.bounced.len())
        .map_err(|_| AllocationFailed)?;
    for address in policy.bounced {
        bounced.insert(mailbox(address).ok_or(InvalidPolicy)?);
    }
    let owner = mailbox(invite.verified_organizer).ok_or(InvalidOrganizer)?;
    if !internal.contains(&owner.1) || bounce_address(&owner.0) || bounced.contains(&owner) {
        return Err(InvalidOrganizer);
    }
    if invite.attendees.len() > MAX_RAW_ATTENDEES {
        return Err(TooManyInputs);
    }
    if invite.attendees.is_empty() {
        return Err(NoRecipients);
    }

    let capacity = invite.attendees.len().min(policy.max_total);
    let mut seen = HashSet::new();
    seen.try_reserve(capacity).map_err(|_| AllocationFailed)?;
    let mut recipients = Vec::new();
    recipients
        .try_reserve(capacity)
        .map_err(|_| AllocationFailed)?;
    let mut external = 0usize;
    for &address in invite.attendees {
        let key = mailbox(address).ok_or(InvalidAttendee)?;
        if key == owner || bounce_address(&key.0) || bounced.contains(&key) {
            return Err(DeliveryLoop);
        }
        if seen.contains(&key) {
            continue;
        }
        if recipients.len() >= policy.max_total {
            return Err(TotalLimit);
        }
        if !internal.contains(&key.1) {
            external = external.checked_add(1).ok_or(ExternalLimit)?;
            if external > policy.max_external {
                return Err(ExternalLimit);
            }
        }
        seen.insert(key);
        recipients.push(address);
    }
    if external != 0 && !invite.external_acknowledged {
        return Err(ExternalAcknowledgementRequired);
    }
    Ok(Admission {
        recipients,
        external,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const LOCAL: &str = "member@team.test";
    const GUEST: &str = "Guest+tag@Outside.test";

    fn policy() -> Policy<'static> {
        Policy {
            tenant_id: 7,
            internal_domains: &["TEAM.test", "second.test"],
            max_total: 2,
            max_external: 1,
            bounced: &["failed@outside.test"],
        }
    }

    fn invite<'a>(attendees: &'a [&'a str]) -> Invite<'a> {
        Invite {
            tenant_id: 7,
            verified_organizer: "owner@team.test",
            attendees,
            external_acknowledged: false,
        }
    }

    #[test]
    fn counts_distinct_mailboxes_and_preserves_order_and_first_spelling() {
        let request = Invite {
            external_acknowledged: true,
            ..invite(&[GUEST, LOCAL, "guest+tag@OUTSIDE.test", "Member@TEAM.test"])
        };
        let result = admit(&request, &policy()).unwrap();
        assert_eq!(result.recipients(), &[GUEST, LOCAL]);
        assert_eq!(result.external_count(), 1);
    }

    #[test]
    fn local_case_variants_share_one_external_delivery() {
        let request = Invite {
            external_acknowledged: true,
            ..invite(&["victim@outside.test", "Victim@outside.test"])
        };
        let result = admit(&request, &policy()).unwrap();
        assert_eq!(result.recipients(), &["victim@outside.test"]);
        assert_eq!(result.external_count(), 1);
    }

    #[test]
    fn acknowledgement_is_required_only_outside_exact_domains() {
        let request = invite(&[LOCAL, "a@SECOND.TEST"]);
        assert_eq!(admit(&request, &policy()).unwrap().external_count(), 0);
        for guest in [
            GUEST,
            "a@sub.team.test",
            "a@otherteam.test",
            "a@team.test.evil",
        ] {
            let attendees = [LOCAL, guest];
            assert_eq!(
                admit(&invite(&attendees), &policy()).unwrap_err(),
                ExternalAcknowledgementRequired
            );
        }
    }

    #[test]
    fn acknowledgement_cannot_override_either_cap() {
        let mut request = Invite {
            external_acknowledged: true,
            ..invite(&[LOCAL, "a@team.test", GUEST])
        };
        assert_eq!(admit(&request, &policy()).unwrap_err(), TotalLimit);
        request.attendees = &[GUEST, "guest+other@OUTSIDE.test"];
        assert_eq!(admit(&request, &policy()).unwrap_err(), ExternalLimit);
        request.attendees = &[GUEST];
        let internal_only = Policy {
            max_external: 0,
            ..policy()
        };
        assert_eq!(admit(&request, &internal_only).unwrap_err(), ExternalLimit);
        assert!(admit(&invite(&[LOCAL]), &internal_only).is_ok());
    }

    #[test]
    fn validates_scope_and_entire_policy_before_empty_roster() {
        let empty = invite(&[]);
        assert_eq!(admit(&empty, &policy()).unwrap_err(), NoRecipients);
        for (tenant_id, policy_id) in [(0, 0), (-1, -1), (7, 8)] {
            let request = Invite {
                tenant_id,
                ..invite(&[])
            };
            let tenant = Policy {
                tenant_id: policy_id,
                ..policy()
            };
            assert_eq!(admit(&request, &tenant).unwrap_err(), InvalidScope);
        }
        let domains = ["team.test"; MAX_INTERNAL_DOMAINS + 1];
        let bounces = [GUEST; MAX_RAW_ATTENDEES + 1];
        for invalid in [
            Policy {
                max_total: 0,
                max_external: 0,
                ..policy()
            },
            Policy {
                max_total: MAX_RECIPIENTS + 1,
                ..policy()
            },
            Policy {
                max_external: usize::MAX,
                ..policy()
            },
            Policy {
                internal_domains: &[],
                ..policy()
            },
            Policy {
                internal_domains: &domains,
                ..policy()
            },
            Policy {
                bounced: &bounces,
                ..policy()
            },
            Policy {
                bounced: &[GUEST, "bad@127.1"],
                ..policy()
            },
        ] {
            assert_eq!(admit(&empty, &invalid).unwrap_err(), InvalidPolicy);
        }
        for verified_organizer in ["", GUEST, "a@127.1", "postmaster@team.test"] {
            let request = Invite {
                verified_organizer,
                ..invite(&[])
            };
            assert_eq!(admit(&request, &policy()).unwrap_err(), InvalidOrganizer);
        }
    }

    #[test]
    fn blocks_self_delivery_bounce_roles_and_recorded_failures() {
        for target in [
            "OWNER@TEAM.TEST",
            "Mailer-Daemon@team.test",
            "Postmaster+tag@team.test",
            "BOUNCE@outside.test",
            "bounces+receipt@outside.test",
            "failed@OUTSIDE.test",
            "Failed@outside.test",
        ] {
            let attendees = [LOCAL, target];
            let request = Invite {
                external_acknowledged: true,
                ..invite(&attendees)
            };
            assert_eq!(admit(&request, &policy()).unwrap_err(), DeliveryLoop);
        }
        assert!(admit(&invite(&["bouncehouse@team.test"]), &policy()).is_ok());
    }

    #[test]
    fn mixed_case_bounce_record_blocks_the_organizer() {
        let tenant = Policy {
            bounced: &["Owner@TEAM.test"],
            ..policy()
        };
        assert_eq!(
            admit(&invite(&[LOCAL]), &tenant).unwrap_err(),
            InvalidOrganizer
        );
    }

    #[test]
    fn rejects_invalid_dns_and_ip_forms_in_both_policy_and_roster() {
        let long_label = format!("{}.test", "x".repeat(64));
        let label = "x".repeat(63);
        let long_name = [label.as_str(); 4].join(".");
        for bad in [
            "",
            "localhost",
            "team..test",
            ".team.test",
            "team.test.",
            "-team.test",
            "team-.test",
            "bad_name.test",
            "*.test",
            "team%2etest",
            "team.test:25",
            "192.0.2.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f.0x1",
            "999.999.999.999",
            "[::1]",
            "team.\u{2066}test",
            "team.test\n",
            &long_label,
            &long_name,
        ] {
            let domains = ["team.test", bad];
            let tenant = Policy {
                internal_domains: &domains,
                ..policy()
            };
            assert_eq!(
                admit(&invite(&[LOCAL]), &tenant).unwrap_err(),
                InvalidPolicy
            );
            let address = format!("a@{bad}");
            assert_eq!(
                admit(&invite(&[LOCAL, &address]), &policy()).unwrap_err(),
                InvalidAttendee
            );
        }
    }

    #[test]
    fn rejects_non_dot_atoms_controls_and_oversize_inputs_without_trimming() {
        let long_local = format!("{}@team.test", "a".repeat(65));
        let oversize = "x".repeat(MAX_ADDRESS_BYTES + 1);
        for bad in [
            "",
            "<>",
            "@team.test",
            "a@@team.test",
            "a..b@team.test",
            ".a@team.test",
            "a.@team.test",
            " a@team.test",
            "a@team.test ",
            "mailto:a@team.test",
            "a <a@team.test>",
            "a@team.test,b@team.test",
            "a@team.test\r\n",
            "a\tb@team.test",
            "a\0@team.test",
            "a\u{202e}@team.test",
            "a@team.test\u{2028}",
            "a\u{2029}@team.test",
            &long_local,
            &oversize,
        ] {
            assert_eq!(
                admit(&invite(&[LOCAL, bad]), &policy()).unwrap_err(),
                InvalidAttendee
            );
        }
        let boundary = format!("{}@team.test", "a".repeat(64));
        assert!(admit(&invite(&[&boundary]), &policy()).is_ok());
    }

    #[test]
    fn raw_budget_precedes_deduplication_and_hard_cap_is_inclusive() {
        let repeated = [LOCAL; MAX_RAW_ATTENDEES];
        assert_eq!(
            admit(&invite(&repeated), &policy()).unwrap().recipients(),
            &[LOCAL]
        );
        let excessive = [LOCAL; MAX_RAW_ATTENDEES + 1];
        assert_eq!(
            admit(&invite(&excessive), &policy()).unwrap_err(),
            TooManyInputs
        );
        let tenant = Policy {
            max_total: MAX_RECIPIENTS,
            ..policy()
        };
        let addresses: Vec<_> = (0..MAX_RECIPIENTS)
            .map(|i| format!("a{i}@team.test"))
            .collect();
        let mut roster: Vec<_> = addresses.iter().map(String::as_str).collect();
        assert_eq!(
            admit(&invite(&roster), &tenant).unwrap().recipients(),
            roster
        );
        roster.push(LOCAL);
        assert_eq!(admit(&invite(&roster), &tenant).unwrap_err(), TotalLimit);
    }

    #[test]
    fn diagnostics_never_contain_addresses_or_fragments() {
        let accepted = admit(&invite(&[LOCAL]), &policy());
        let denied = admit(&invite(&[GUEST]), &policy());
        let invalid = admit(&invite(&["sensitive@127.1"]), &policy());
        for text in [
            format!("{accepted:#?}"),
            format!("{denied:?}"),
            format!("{invalid:?}"),
        ] {
            for private in [
                "@",
                "member",
                "Guest",
                "owner",
                "team.test",
                "Outside",
                "sensitive",
                "127.1",
            ] {
                assert!(!text.contains(private));
            }
        }
    }
}
