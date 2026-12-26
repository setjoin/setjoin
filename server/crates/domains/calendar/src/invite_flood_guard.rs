//! Preflight one outbound invitation after expanding groups. Resolve the owner
//! (including delegated sends), event revision and tenant policy on the server.
//! Serialize the check and reservation per organizer, committing the returned
//! charge with the enqueue. This module has no durable state or mail side effects.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

pub const WINDOW_SECONDS: i64 = 86_400;
pub const MAX_RAW_ATTENDEES: usize = 2_048;
pub const MAX_INTERNAL_DOMAINS: usize = 256;
/// Match the iMIP envelope ceiling even with a tenant override.
pub const MAX_RECIPIENTS: usize = 500;
/// Every admitted event costs at least one recipient.
pub const MAX_RECIPIENTS_PER_DAY: usize = 10_000;
const MAX_ADDRESS_BYTES: usize = 320;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub per_event: usize,
    pub external_per_event: usize,
    pub per_day: usize,
    pub external_per_day: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_event: 256,
            external_per_event: 50,
            per_day: 1_000,
            external_per_day: 100,
        }
    }
}

pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    /// Verified exact DNS names. Include subdomains individually.
    pub internal_domains: &'a [&'a str],
    /// Apply verified overrides over `Limits::default()`. Zero blocks the category.
    pub limits: Limits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Organizer {
    pub tenant_id: i64,
    pub organizer_id: i64,
}

/// Server identifiers, independent of the wire UID and delegate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub organizer: Organizer,
    pub event_id: i64,
    pub sequence: u64,
}

pub struct Invite<'a> {
    pub revision: Revision,
    pub verified_organizer: &'a str,
    /// All decoded ORGANIZER properties, as bare mailboxes.
    pub organizers: &'a [&'a str],
    pub attendees: &'a [&'a str],
}

/// One committed or reserved envelope. Never retain recipient identities here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Charge {
    pub revision: Revision,
    pub at: i64,
    pub total: usize,
    pub external: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidOrganizer,
    DuplicateOrganizer,
    TooManyInputs,
    InvalidAttendee,
    NoRecipients,
    EventLimit,
    ExternalEventLimit,
    InvalidHistory,
    DuplicateRevision,
    DailyLimit,
    ExternalDailyLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub organizer: Organizer,
    pub at: i64,
    pub reason: Denial,
}

#[must_use]
pub struct Admission<'a> {
    pub charge: Charge,
    recipients: Vec<&'a str>,
}

impl Admission<'_> {
    /// Queue only these addresses. Preserve the first spelling and input order.
    pub fn recipients(&self) -> &[&str] {
        &self.recipients
    }
}

impl fmt::Debug for Admission<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("charge", &self.charge)
            .finish_non_exhaustive()
    }
}

fn valid_domain(name: &str) -> bool {
    setjoin_http_wire::input::domain(name).is_ok()
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(_)))
}

// Use the iMIP ASCII dot-atom subset. Bound before trimming and never strip controls.
fn mailbox(raw: &str) -> Option<(&str, &str)> {
    if raw.len() > MAX_ADDRESS_BYTES {
        return None;
    }
    let address = raw.trim_matches(' ');
    let (local, domain) = address.split_once('@')?;
    let valid = local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && valid_domain(domain);
    valid.then_some((address, domain))
}

impl TenantPolicy<'_> {
    fn domains(&self, organizer: Organizer) -> Result<BTreeSet<String>, Denial> {
        let limits = self.limits;
        if self.tenant_id != organizer.tenant_id
            || !(1..=MAX_INTERNAL_DOMAINS).contains(&self.internal_domains.len())
            || limits.per_event > MAX_RECIPIENTS
            || limits.per_day > MAX_RECIPIENTS_PER_DAY
            || limits.external_per_event > limits.per_event
            || limits.external_per_day > limits.per_day
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut domains = BTreeSet::new();
        for domain in self.internal_domains {
            if !valid_domain(domain) {
                return Err(Denial::InvalidPolicy);
            }
            domains.insert(domain.to_ascii_lowercase());
        }
        Ok(domains)
    }
}

/// Evaluate at a trusted Unix second. Supply the organizer's complete history
/// covering (now - 24h, now], including concurrent reservations. A known empty
/// history is `Some(&[])`. Use `None` for any missing or incomplete lookup.
pub fn evaluate<'a>(
    invite: &Invite<'a>,
    policy: Option<&TenantPolicy<'_>>,
    history: Option<&[Charge]>,
    now: i64,
) -> Result<Admission<'a>, Refusal> {
    let organizer = invite.revision.organizer;
    let refuse = |reason| Refusal {
        organizer,
        at: now,
        reason,
    };
    if organizer.tenant_id <= 0
        || organizer.organizer_id <= 0
        || invite.revision.event_id <= 0
        || !(0..=253_402_300_799).contains(&now)
    {
        return Err(refuse(Denial::InvalidScope));
    }
    let policy = policy.ok_or_else(|| refuse(Denial::InvalidPolicy))?;
    let admission = envelope(invite, policy, now).map_err(refuse)?;
    let history = history.ok_or_else(|| refuse(Denial::InvalidHistory))?;
    check_budget(admission.charge, history, policy.limits).map_err(refuse)?;
    Ok(admission)
}

fn envelope<'a>(
    invite: &Invite<'a>,
    policy: &TenantPolicy<'_>,
    now: i64,
) -> Result<Admission<'a>, Denial> {
    use Denial::*;
    let domains = policy.domains(invite.revision.organizer)?;
    let claimed = match invite.organizers {
        [] => return Err(InvalidOrganizer),
        [only] => mailbox(only).ok_or(InvalidOrganizer)?.0,
        _ => return Err(DuplicateOrganizer),
    };
    let (owner, domain) = mailbox(invite.verified_organizer).ok_or(InvalidOrganizer)?;
    if !claimed.eq_ignore_ascii_case(owner) || !domains.contains(&domain.to_ascii_lowercase()) {
        return Err(InvalidOrganizer);
    }
    if invite.attendees.len() > MAX_RAW_ATTENDEES {
        return Err(TooManyInputs);
    }
    let mut seen = BTreeSet::new();
    let mut recipients = Vec::new();
    let mut external = 0usize;
    for raw in invite.attendees {
        let (address, domain) = mailbox(raw).ok_or(InvalidAttendee)?;
        if address.eq_ignore_ascii_case(owner) || !seen.insert(address.to_ascii_lowercase()) {
            continue;
        }
        if seen.len() > policy.limits.per_event {
            return Err(EventLimit);
        }
        if !domains.contains(&domain.to_ascii_lowercase()) {
            external = external.checked_add(1).ok_or(ExternalEventLimit)?;
            if external > policy.limits.external_per_event {
                return Err(ExternalEventLimit);
            }
        }
        recipients.push(address);
    }
    if recipients.is_empty() {
        return Err(NoRecipients);
    }
    Ok(Admission {
        charge: Charge {
            revision: invite.revision,
            at: now,
            total: recipients.len(),
            external,
        },
        recipients,
    })
}

fn check_budget(next: Charge, history: &[Charge], limits: Limits) -> Result<(), Denial> {
    use Denial::*;
    if history.len() > MAX_RECIPIENTS_PER_DAY {
        return Err(InvalidHistory);
    }
    let mut total = next.total;
    let mut external = next.external;
    for prior in history {
        if prior.revision.organizer != next.revision.organizer
            || prior.revision.event_id <= 0
            || !(0..=next.at).contains(&prior.at)
            || !(1..=MAX_RECIPIENTS).contains(&prior.total)
            || prior.external > prior.total
        {
            return Err(InvalidHistory);
        }
        if next.at.checked_sub(prior.at).ok_or(InvalidHistory)? >= WINDOW_SECONDS {
            continue;
        }
        if prior.revision.event_id == next.revision.event_id
            && prior.revision.sequence >= next.revision.sequence
        {
            return Err(DuplicateRevision);
        }
        total = total.checked_add(prior.total).ok_or(InvalidHistory)?;
        external = external.checked_add(prior.external).ok_or(InvalidHistory)?;
    }
    if total > limits.per_day {
        return Err(DailyLimit);
    }
    if external > limits.external_per_day {
        return Err(ExternalDailyLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const NOW: i64 = 1_700_000_000;
    const OWNER: Organizer = Organizer {
        tenant_id: 7,
        organizer_id: 11,
    };
    const LOCAL: &str = "member@team.test";
    const GUEST: &str = "Private+tag@outside.test";

    fn invite<'a>(attendees: &'a [&'a str]) -> Invite<'a> {
        Invite {
            revision: Revision {
                organizer: OWNER,
                event_id: 42,
                sequence: 1,
            },
            verified_organizer: "owner@team.test",
            organizers: &["Owner@TEAM.test"],
            attendees,
        }
    }

    fn policy() -> TenantPolicy<'static> {
        TenantPolicy {
            tenant_id: OWNER.tenant_id,
            internal_domains: &["Team.test", "second.test"],
            limits: Limits {
                per_event: 2,
                external_per_event: 1,
                per_day: 4,
                external_per_day: 2,
            },
        }
    }

    fn check<'a>(attendees: &'a [&'a str], history: &[Charge]) -> Result<Admission<'a>, Denial> {
        evaluate(&invite(attendees), Some(&policy()), Some(history), NOW).map_err(|r| r.reason)
    }

    fn prior() -> Charge {
        Charge {
            revision: Revision {
                organizer: OWNER,
                event_id: 41,
                sequence: 1,
            },
            at: NOW - 1,
            total: 2,
            external: 1,
        }
    }

    #[test]
    fn deduplicates_before_both_caps_and_returns_only_the_charged_envelope() {
        let accepted = check(
            &[
                " OWNER@team.test ",
                " Private+tag@outside.test ",
                "private+Tag@OUTSIDE.TEST",
                LOCAL,
                "Member@TEAM.TEST",
            ],
            &[prior()],
        )
        .unwrap();
        assert_eq!(accepted.recipients(), &[GUEST, LOCAL]);
        assert_eq!(accepted.charge.total, 2);
        assert_eq!(accepted.charge.external, 1);
        assert_eq!(accepted.charge.at, NOW);
        assert_eq!(accepted.charge.revision, invite(&[]).revision);
        assert_eq!(
            check(&[GUEST, "private@outside.test"], &[]).unwrap_err(),
            ExternalEventLimit
        );
        assert_eq!(check(&[], &[]).unwrap_err(), NoRecipients);
        assert_eq!(check(&["owner@TEAM.test"], &[]).unwrap_err(), NoRecipients);
    }

    #[test]
    fn only_exact_tenant_domains_are_internal() {
        let accepted = check(&[LOCAL, "a@SECOND.test"], &[]).unwrap();
        assert_eq!(accepted.charge.external, 0);
        for address in ["a@sub.team.test", "a@team.test.other", "a@otherteam.test"] {
            assert_eq!(
                check(&[address, GUEST], &[]).unwrap_err(),
                ExternalEventLimit
            );
        }
        assert_eq!(
            check(&[LOCAL, "a@team.test", GUEST], &[]).unwrap_err(),
            EventLimit
        );
    }

    #[test]
    fn tenant_overrides_are_bounded_and_can_disable_external_delivery() {
        let request = invite(&[GUEST]);
        let mut tenant = policy();
        tenant.limits = Limits::default();
        assert!(evaluate(&request, Some(&tenant), Some(&[]), NOW).is_ok());
        tenant.limits.external_per_event = 0;
        assert_eq!(
            evaluate(&request, Some(&tenant), Some(&[]), NOW)
                .unwrap_err()
                .reason,
            ExternalEventLimit
        );
        assert!(evaluate(&invite(&[LOCAL]), Some(&tenant), Some(&[]), NOW).is_ok());
        for limits in [
            Limits {
                per_event: MAX_RECIPIENTS + 1,
                ..tenant.limits
            },
            Limits {
                per_day: usize::MAX,
                ..tenant.limits
            },
            Limits {
                external_per_day: 1_001,
                ..tenant.limits
            },
            Limits {
                external_per_event: 257,
                ..tenant.limits
            },
        ] {
            tenant.limits = limits;
            assert_eq!(
                evaluate(&request, Some(&tenant), Some(&[]), NOW)
                    .unwrap_err()
                    .reason,
                InvalidPolicy
            );
        }
    }

    #[test]
    fn rejects_unknown_or_mismatched_authority_and_invalid_domain_lists() {
        let request = invite(&[LOCAL]);
        let check_policy = |p: Option<&TenantPolicy<'_>>| {
            evaluate(&request, p, Some(&[]), NOW).unwrap_err().reason
        };
        assert_eq!(check_policy(None), InvalidPolicy);
        let mut tenant = policy();
        tenant.tenant_id = 8;
        assert_eq!(check_policy(Some(&tenant)), InvalidPolicy);
        let excessive = ["team.test"; MAX_INTERNAL_DOMAINS + 1];
        for internal_domains in [
            &[][..],
            &["team.test", "*.test"],
            &["team.test", "192.0.2.1"],
            &excessive,
        ] {
            let invalid = TenantPolicy {
                internal_domains,
                ..policy()
            };
            assert_eq!(check_policy(Some(&invalid)), InvalidPolicy);
        }
        let mut request = request;
        request.revision.organizer.organizer_id = 0;
        assert_eq!(
            evaluate(&request, Some(&policy()), Some(&[]), NOW)
                .unwrap_err()
                .reason,
            InvalidScope
        );
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                evaluate(&invite(&[LOCAL]), Some(&policy()), Some(&[]), now)
                    .unwrap_err()
                    .reason,
                InvalidScope
            );
        }
    }

    #[test]
    fn requires_one_verified_organizer_even_when_duplicates_agree() {
        for (organizers, reason) in [
            (&[][..], InvalidOrganizer),
            (&["other@team.test"], InvalidOrganizer),
            (&["owner@team.test", "OWNER@TEAM.TEST"], DuplicateOrganizer),
            (&["owner@team.test", GUEST], DuplicateOrganizer),
        ] {
            let request = Invite {
                organizers,
                ..invite(&[LOCAL])
            };
            assert_eq!(
                evaluate(&request, Some(&policy()), Some(&[]), NOW)
                    .unwrap_err()
                    .reason,
                reason
            );
        }
        let foreign = Invite {
            organizers: &[GUEST],
            verified_organizer: GUEST,
            ..invite(&[LOCAL])
        };
        assert_eq!(
            evaluate(&foreign, Some(&policy()), Some(&[]), NOW)
                .unwrap_err()
                .reason,
            InvalidOrganizer
        );
    }

    #[test]
    fn refuses_the_whole_envelope_without_disclosing_recipient_data() {
        let long = " ".repeat(MAX_ADDRESS_BYTES) + LOCAL;
        for bad in [
            "",
            "@team.test",
            "a@@team.test",
            "a..b@team.test",
            "a@team..test",
            "a@-team.test",
            "a@team.test\r\n",
            "a\tb@team.test",
            "a@team.test\u{202e}",
            "a@team.test,b@team.test",
            "a@192.0.2.1",
            "a@127.1",
            "a@0177.0.0.1",
            "a@0x7f.0x1",
            &long,
        ] {
            let refusal =
                evaluate(&invite(&[GUEST, bad]), Some(&policy()), Some(&[]), NOW).unwrap_err();
            assert_eq!(
                refusal,
                Refusal {
                    organizer: OWNER,
                    at: NOW,
                    reason: InvalidAttendee
                }
            );
            assert!(!format!("{refusal:#?}").contains('@'));
        }
        let denied = evaluate(
            &invite(&[GUEST, "other@outside.test"]),
            Some(&policy()),
            Some(&[]),
            NOW,
        );
        let allowed = check(&[GUEST], &[]);
        for text in [format!("{denied:?}"), format!("{allowed:#?}")] {
            for field in ["@", "Private", "outside.test", "other", "team.test"] {
                assert!(!text.contains(field));
            }
        }
    }

    #[test]
    fn raw_duplicate_and_history_floods_are_bounded_before_processing() {
        assert_eq!(
            check(&[LOCAL; MAX_RAW_ATTENDEES], &[])
                .unwrap()
                .charge
                .total,
            1
        );
        assert_eq!(
            check(&[LOCAL; MAX_RAW_ATTENDEES + 1], &[]).unwrap_err(),
            TooManyInputs
        );
        let history = vec![prior(); MAX_RECIPIENTS_PER_DAY + 1];
        assert_eq!(check(&[LOCAL], &history).unwrap_err(), InvalidHistory);
    }

    #[test]
    fn rolling_budgets_charge_each_send_and_expire_at_exactly_24_hours() {
        let old = Charge {
            at: NOW - WINDOW_SECONDS,
            ..prior()
        };
        let recent = Charge {
            at: old.at + 1,
            ..old
        };
        let current = Charge {
            at: NOW,
            revision: Revision {
                event_id: 40,
                ..prior().revision
            },
            ..prior()
        };
        assert!(check(&[LOCAL, GUEST], &[current, old]).is_ok());
        assert_eq!(check(&[LOCAL], &[current, recent]).unwrap_err(), DailyLimit);
        let external = Charge {
            external: 2,
            ..recent
        };
        assert_eq!(
            check(&[GUEST], &[external]).unwrap_err(),
            ExternalDailyLimit
        );
        assert!(check(&[LOCAL], &[external]).is_ok());
    }

    #[test]
    fn replays_cannot_change_the_recipient_list_to_avoid_the_guard() {
        let sent = check(&[GUEST, LOCAL], &[]).unwrap().charge;
        assert_eq!(check(&[LOCAL], &[sent]).unwrap_err(), DuplicateRevision);
        let mut update = invite(&[LOCAL, GUEST]);
        update.revision.sequence = 0;
        assert_eq!(
            evaluate(&update, Some(&policy()), Some(&[sent]), NOW)
                .unwrap_err()
                .reason,
            DuplicateRevision
        );
        update.revision.sequence = 2;
        let second = evaluate(&update, Some(&policy()), Some(&[sent]), NOW)
            .unwrap()
            .charge;
        update.revision.sequence = 3;
        assert_eq!(
            evaluate(&update, Some(&policy()), Some(&[sent, second]), NOW)
                .unwrap_err()
                .reason,
            DailyLimit
        );
        assert!(check(
            &[LOCAL],
            &[Charge {
                at: NOW - WINDOW_SECONDS,
                ..sent
            }]
        )
        .is_ok());
    }

    #[test]
    fn incomplete_future_corrupt_or_foreign_history_never_grants_budget() {
        assert_eq!(
            evaluate(&invite(&[LOCAL]), Some(&policy()), None, NOW)
                .unwrap_err()
                .reason,
            InvalidHistory
        );
        let row = prior();
        for invalid in [
            Charge { at: NOW + 1, ..row },
            Charge {
                at: i64::MIN,
                ..row
            },
            Charge { total: 0, ..row },
            Charge {
                total: usize::MAX,
                ..row
            },
            Charge { external: 3, ..row },
        ] {
            assert_eq!(check(&[LOCAL], &[invalid]).unwrap_err(), InvalidHistory);
        }
        for organizer in [
            Organizer {
                tenant_id: 8,
                ..OWNER
            },
            Organizer {
                organizer_id: 12,
                ..OWNER
            },
        ] {
            let mut foreign = row;
            foreign.revision.organizer = organizer;
            assert_eq!(check(&[LOCAL], &[foreign]).unwrap_err(), InvalidHistory);
        }
    }
}
