//! Offline Exchange permission planning. No identity lookup, authorization or writes.
//! Map one resolved mailbox and trustee at a time, after evaluating inheritance,
//! group membership and denies. Never pass raw allow rows from an unresolved ACL.
//!
//! Keep production callers on [`plan_permissions`] ([`map_permissions`]) until the
//! V025 SQL cutover. `sql/reducers/mail_submit_identity.sql:60` still accepts
//! FullAccess for Send As. Switch to [`plan_permissions_decoupled`] only when
//! send rights also cease to confer attachment reads and draft edits.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// One effective right. Keep the source family and original spelling for review.
/// `GrantSendOnBehalfTo` represents membership in the mailbox property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "source", content = "value")]
pub enum ExchangePermission<'a> {
    MailboxPermission(&'a str),
    RecipientPermission(&'a str),
    GrantSendOnBehalfTo,
    CalendarFolderPermission {
        #[serde(rename = "calendarId")]
        calendar_id: i64,
        right: &'a str,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxGrant {
    Read,
    SendAs,
    SendOnBehalf,
}

/// Ordered by increasing access. Setjoin has one ACL level per calendar and user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CalendarGrant {
    FreeBusy,
    Read,
    Write,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Remediation<'a> {
    pub permission: ExchangePermission<'a>,
    pub action: &'static str,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use = "Review all remediations before using the proposed grants"]
pub struct PermissionReport<'a> {
    pub mailbox_id: i64,
    pub user_id: i64,
    pub mailbox_grants: BTreeSet<MailboxGrant>,
    /// Explicit send rights withheld on legacy targets without independent mailbox access.
    pub withheld_send_grants: BTreeSet<MailboxGrant>,
    pub calendar_grants: BTreeMap<i64, CalendarGrant>,
    pub remediations: Vec<Remediation<'a>>,
}

enum Target {
    Legacy,
    Decoupled,
}

/// Plan only the subset supported by the current reducers. IDs are mapped
/// Setjoin IDs. The caller must bind each calendar to the source folder.
/// Supply one entry per right, including unknown rights and sharing flags.
pub fn map_permissions<'a>(
    mailbox_id: i64,
    user_id: i64,
    permissions: &[ExchangePermission<'a>],
) -> PermissionReport<'a> {
    plan_for_target(mailbox_id, user_id, permissions, Target::Legacy)
}

pub use map_permissions as plan_permissions;

/// Plan each effective send right independently for a decoupled target.
/// FullAccess still maps to read pending review of calendar delegation.
pub fn plan_permissions_decoupled<'a>(
    mailbox_id: i64,
    user_id: i64,
    permissions: &[ExchangePermission<'a>],
) -> PermissionReport<'a> {
    plan_for_target(mailbox_id, user_id, permissions, Target::Decoupled)
}

fn plan_for_target<'a>(
    mailbox_id: i64,
    user_id: i64,
    permissions: &[ExchangePermission<'a>],
    target: Target,
) -> PermissionReport<'a> {
    use ExchangePermission::*;

    let mut report = PermissionReport {
        mailbox_id,
        user_id,
        mailbox_grants: BTreeSet::new(),
        withheld_send_grants: BTreeSet::new(),
        calendar_grants: BTreeMap::new(),
        remediations: Vec::new(),
    };
    // Only legacy targets need independent content access for a send grant.
    let is_full_access = |right: &str| right.trim().eq_ignore_ascii_case("FullAccess");
    let withhold_send = matches!(target, Target::Legacy)
        && !permissions
            .iter()
            .any(|p| matches!(p, MailboxPermission(right) if is_full_access(right)));
    for &permission in permissions {
        let mut review = |action| report.remediations.push(Remediation { permission, action });
        if mailbox_id <= 0 || user_id <= 0 {
            review("Resolve the mailbox and individual trustee to valid Setjoin IDs.");
            continue;
        }
        let mut send = |grant| {
            if withhold_send {
                report.withheld_send_grants.insert(grant);
                review(
                    "Verify independent mailbox access before enabling this send mode. \
                        Setjoin also permits attachment reads and draft edits.",
                );
            } else {
                report.mailbox_grants.insert(grant);
            }
        };
        match permission {
            MailboxPermission(right) if is_full_access(right) => {
                // Exchange FullAccess alone conveys neither sending nor delegate RSVP.
                report.mailbox_grants.insert(MailboxGrant::Read);
                review(match target {
                    Target::Legacy => {
                        "Review mailbox edits separately. Only read is mapped because \
                        full_access also permits Send As and calendar responses."
                    }
                    Target::Decoupled => {
                        "Review mailbox edits separately to avoid granting calendar responses."
                    }
                });
            }
            MailboxPermission(right) if right.trim().eq_ignore_ascii_case("ReadPermission") => {
                review("Review ACL inspection separately. ReadPermission covers only the ACL.");
            }
            RecipientPermission(right) if right.trim().eq_ignore_ascii_case("SendAs") => {
                send(MailboxGrant::SendAs);
            }
            GrantSendOnBehalfTo => send(MailboxGrant::SendOnBehalf),
            CalendarFolderPermission { calendar_id, right } => {
                if calendar_id <= 0 {
                    review("Resolve the exact calendar folder to a valid Setjoin calendar ID.");
                    continue;
                }
                let level = match right.trim().to_ascii_lowercase().as_str() {
                    "availabilityonly" => CalendarGrant::FreeBusy,
                    "limiteddetails" => {
                        review(
                            "Use freebusy until subject and location can be shared \
                                without exposing full event details.",
                        );
                        CalendarGrant::FreeBusy
                    }
                    "reviewer" => CalendarGrant::Read,
                    "editor" => CalendarGrant::Write,
                    "delegate" => {
                        review("Verify Editor separately and review meeting delivery and responses. \
                                A folder delegate flag cannot authorize mailbox-wide manage_calendar.");
                        continue;
                    }
                    _ => {
                        review("Review this unsupported calendar right or sharing flag manually.");
                        continue;
                    }
                };
                report
                    .calendar_grants
                    .entry(calendar_id)
                    .and_modify(|existing| *existing = (*existing).max(level))
                    .or_insert(level);
            }
            MailboxPermission(_) | RecipientPermission(_) => {
                review(
                    "Check the permission family and reconcile this unsupported right manually.",
                );
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::ExchangePermission::*;
    use super::*;

    fn folder(calendar_id: i64, right: &str) -> ExchangePermission<'_> {
        CalendarFolderPermission { calendar_id, right }
    }

    fn reviewed<'a>(report: &PermissionReport<'a>) -> Vec<ExchangePermission<'a>> {
        report
            .remediations
            .iter()
            .map(|r| {
                assert!(!r.action.is_empty());
                r.permission
            })
            .collect()
    }

    #[test]
    fn mailbox_rights_never_imply_send_or_calendar_access() {
        let acl = MailboxPermission("ReadPermission");
        let full = MailboxPermission("FullAccess");
        let report = map_permissions(90, 70, &[acl]);
        assert!(report.mailbox_grants.is_empty());
        assert_eq!(reviewed(&report), [acl]);

        for report in [
            plan_permissions(90, 70, &[full]),
            plan_permissions_decoupled(90, 70, &[full]),
        ] {
            assert_eq!(report.mailbox_grants, BTreeSet::from([MailboxGrant::Read]));
            assert!(report.calendar_grants.is_empty());
            assert!(report.withheld_send_grants.is_empty());
            assert_eq!(reviewed(&report), [full]);
        }
    }

    #[test]
    fn only_legacy_targets_require_content_access_for_send_rights() {
        for (permission, grant) in [
            (RecipientPermission("SendAs"), MailboxGrant::SendAs),
            (GrantSendOnBehalfTo, MailboxGrant::SendOnBehalf),
        ] {
            let acl = MailboxPermission("ReadPermission");
            let report = map_permissions(90, 70, &[permission, acl]);
            assert!(report.mailbox_grants.is_empty());
            assert_eq!(report.withheld_send_grants, BTreeSet::from([grant]));
            assert_eq!(reviewed(&report), [permission, acl]);

            let report = plan_permissions_decoupled(90, 70, &[permission, acl]);
            assert_eq!(report.mailbox_grants, BTreeSet::from([grant]));
            assert!(report.withheld_send_grants.is_empty());
            assert_eq!(reviewed(&report), [acl]);

            let full = MailboxPermission(" fullACCESS ");
            let rights = [permission, full, permission];
            for report in [
                map_permissions(90, 70, &rights),
                plan_permissions_decoupled(90, 70, &rights),
            ] {
                assert_eq!(
                    report.mailbox_grants,
                    BTreeSet::from([MailboxGrant::Read, grant])
                );
                assert!(report.withheld_send_grants.is_empty());
                assert_eq!(reviewed(&report), [full]);
            }
        }
    }

    #[test]
    fn decoupled_send_rights_need_no_mailbox_grant_or_remediation() {
        let send_as = RecipientPermission(" SendAs ");
        let report = plan_permissions_decoupled(90, 70, &[GrantSendOnBehalfTo, send_as, send_as]);
        assert_eq!(
            report.mailbox_grants,
            BTreeSet::from([MailboxGrant::SendAs, MailboxGrant::SendOnBehalf])
        );
        assert!(report.withheld_send_grants.is_empty());
        assert!(report.remediations.is_empty());
    }

    #[test]
    fn calendar_visibility_and_editing_are_folder_scoped() {
        let limited = folder(2, "LimitedDetails");
        let report = map_permissions(
            90,
            70,
            &[
                folder(1, "AvailabilityOnly"),
                limited,
                folder(3, "Reviewer"),
                folder(4, "Editor"),
            ],
        );
        assert_eq!(
            report.calendar_grants,
            BTreeMap::from([
                (1, CalendarGrant::FreeBusy),
                (2, CalendarGrant::FreeBusy),
                (3, CalendarGrant::Read),
                (4, CalendarGrant::Write),
            ])
        );
        assert!(report.mailbox_grants.is_empty());
        assert_eq!(reviewed(&report), [limited]);
    }

    #[test]
    fn delegate_and_private_item_flags_never_expand_editor() {
        let flags = [
            folder(1, "Delegate"),
            folder(1, "CanViewPrivateItems"),
            folder(2, "Delegate"),
        ];
        let report = map_permissions(90, 70, &[folder(1, "Editor"), flags[0], flags[1], flags[2]]);
        assert_eq!(
            report.calendar_grants,
            BTreeMap::from([(1, CalendarGrant::Write)])
        );
        assert!(report.mailbox_grants.is_empty());
        assert_eq!(reviewed(&report), flags);
    }

    #[test]
    fn unknown_misplaced_and_compound_rights_are_preserved_for_review() {
        let rights = [
            MailboxPermission("SendAs"),
            RecipientPermission("FullAccess"),
            MailboxPermission("FullAccess,ChangeOwner"),
            RecipientPermission(""),
            folder(1, "Owner"),
            folder(1, "Editor,Delegate"),
        ];
        let report = map_permissions(90, 70, &rights);
        assert_eq!(plan_permissions_decoupled(90, 70, &rights), report);
        assert!(report.mailbox_grants.is_empty());
        assert!(report.withheld_send_grants.is_empty());
        assert!(report.calendar_grants.is_empty());
        assert_eq!(reviewed(&report), rights);
    }

    #[test]
    fn invalid_targets_do_not_receive_grants() {
        let rights = [
            MailboxPermission("FullAccess"),
            GrantSendOnBehalfTo,
            folder(4, "Editor"),
        ];
        for (mailbox, user) in [(0, 70), (90, -1)] {
            let report = map_permissions(mailbox, user, &rights);
            assert_eq!(plan_permissions_decoupled(mailbox, user, &rights), report);
            assert!(report.mailbox_grants.is_empty());
            assert!(report.calendar_grants.is_empty());
            assert_eq!(reviewed(&report), rights);
        }
        let invalid = folder(0, "Reviewer");
        let report = map_permissions(90, 70, &[invalid]);
        assert!(report.calendar_grants.is_empty());
        assert_eq!(reviewed(&report), [invalid]);
    }

    #[test]
    fn report_uses_reducer_names_and_one_level_per_folder() {
        let rights = [
            MailboxPermission("FullAccess"),
            RecipientPermission("sendas"),
            GrantSendOnBehalfTo,
            folder(4, "Editor"),
            folder(4, "Reviewer"),
            folder(5, "AvailabilityOnly"),
        ];
        let report = map_permissions(90, 70, &rights);
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["mailboxId"], 90);
        assert_eq!(json["userId"], 70);
        assert_eq!(
            json["mailboxGrants"],
            serde_json::json!(["read", "send_as", "send_on_behalf"])
        );
        assert_eq!(
            json["calendarGrants"],
            serde_json::json!({"4":"write", "5":"freebusy"})
        );
    }
}
