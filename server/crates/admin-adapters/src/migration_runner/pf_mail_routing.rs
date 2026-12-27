//! Offline preflight for mail-enabled Exchange Public Folders. Supply one
//! authorized snapshot, including all existing claims across tenants. Only the
//! report is suitable for logging. Placement and reader ACLs still require
//! public_folder_planner. This module never registers routes or grants rights.
#![forbid(unsafe_code)]

use super::microsoft::MAX_FOLDERS;
use super::public_folder_planner::{MAX_ACL_ENTRIES, MAX_FOLDER_ACL_ENTRIES};
use setjoin_mailboxes::pf_pst_migrator::{LegacyPermission, MailIdentity, PublicFolder};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_PROXIES_PER_FOLDER: usize = 128;
pub const MAX_TOTAL_PROXIES: usize = 16_384;
pub const MAX_RESERVATIONS: usize = 50_000;
pub const MAX_DOMAINS: usize = 1024;
const MAX_DN_BYTES: usize = 1024;
const MAX_PROXY_BYTES: usize = MAX_DN_BYTES + "X500:".len();

/// Tenant and accepted domains come from verified destination configuration.
/// Reservations include occupied local and foreign names, even hidden ones.
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub accepted_domains: &'a [&'a str],
    pub reservations: &'a [Reservation<'a>],
}

#[derive(Clone, Copy)]
pub struct Reservation<'a> {
    pub tenant_id: i64,
    pub kind: Kind,
    /// Bare value without a protocol prefix. Use X500 for legacyExchangeDN.
    pub value: &'a str,
}

/// One source folder bound to its authorized destination tenant. Include the
/// recipient ACL separately when Exchange exports it outside folder permissions.
#[derive(Clone, Copy)]
pub struct MailFolder<'a> {
    pub tenant_id: i64,
    pub folder: &'a PublicFolder,
    pub legacy_exchange_dn: Option<&'a str>,
    pub send_as_acl: &'a [LegacyPermission],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind {
    Alias,
    Smtp,
    Sip,
    X500,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub struct RouteKey {
    pub kind: Kind,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidScope,
    InvalidReservation,
    InvalidInventory,
    LimitExceeded,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Reason {
    InvalidAlias,
    InvalidPrimary,
    ConflictingPrimary,
    InvalidProxy,
    InvalidLegacyDn,
    UnownedDomain,
    Collision(Kind),
    Reserved(Kind),
    CrossTenant(Kind),
    UnsupportedSendAs,
}

/// Private remediation evidence. A conflict includes every candidate, never
/// the existing owner's identity. Keep repeated ACL entries for review.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub enum Review<'a> {
    Invalid {
        folder_id: &'a str,
        reason: Reason,
        value: &'a str,
    },
    Conflict {
        key: RouteKey,
        folders: BTreeSet<&'a str>,
        reason: Reason,
    },
    SendAs {
        folder_id: &'a str,
        entry: &'a LegacyPermission,
    },
}

#[derive(Eq, PartialEq)]
pub enum Decision<'a> {
    Ready(BTreeMap<RouteKey, &'a str>),
    ManualReview(Vec<Review<'a>>),
}

/// Count each rejected value, conflicted key and quarantined ACL entry once.
#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub folders: usize,
    pub distinct_keys: usize,
    pub findings: BTreeMap<Reason, usize>,
}

#[must_use]
#[derive(Eq, PartialEq)]
pub struct RoutingPlan<'a> {
    pub decision: Decision<'a>,
    pub report: Report,
}

impl fmt::Debug for RoutingPlan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutingPlan")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

// Match the Exchange LDAP mapper's ASCII dot-atom and DNS label profile.
fn domain(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn atom(value: &str) -> bool {
    value.len() <= 64
        && !value.split('.').any(str::is_empty)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
}

fn legacy_dn(value: &str) -> bool {
    let Some(body) = value.strip_prefix('/') else {
        return false;
    };
    if value.len() > MAX_DN_BYTES || !value.is_ascii() || value.contains(char::is_control) {
        return false;
    }
    let mut parts = body.split('/');
    let component = |part: &str, expected: &str| {
        part.split_once('=').is_some_and(|(key, text)| {
            key.eq_ignore_ascii_case(expected)
                && !matches!(text, "" | "." | "..")
                && text.trim() == text
                && !text.contains(['=', '\\'])
        })
    };
    ["o", "ou", "cn"]
        .into_iter()
        .all(|key| parts.next().is_some_and(|part| component(part, key)))
        && parts.all(|part| component(part, "cn"))
}

fn route_key(kind: Kind, value: &str) -> Option<RouteKey> {
    let valid = match kind {
        Kind::Alias => atom(value),
        Kind::Smtp | Kind::Sip => {
            value.len() <= 254
                && value.split_once('@').is_some_and(|(local, host)| {
                    // An encapsulated Exchange DN needs a separate verified decoder.
                    atom(local)
                        && domain(host)
                        && !(kind == Kind::Smtp
                            && local
                                .get(.."IMCEAEX-".len())
                                .is_some_and(|s| s.eq_ignore_ascii_case("IMCEAEX-")))
                })
        }
        Kind::X500 => legacy_dn(value),
    };
    valid.then(|| RouteKey {
        kind,
        value: value.to_ascii_lowercase(),
    })
}

#[derive(Default)]
struct Claims<'a> {
    owners: BTreeMap<RouteKey, BTreeSet<&'a str>>,
    reviews: Vec<Review<'a>>,
    domains: BTreeSet<String>,
}

impl<'a> Claims<'a> {
    fn reject(&mut self, folder_id: &'a str, reason: Reason, value: &'a str) {
        self.reviews.push(Review::Invalid {
            folder_id,
            reason,
            value,
        });
    }

    fn claim(&mut self, id: &'a str, kind: Kind, value: &'a str, invalid: Reason) {
        let Some(key) = route_key(kind, value) else {
            self.reject(id, invalid, value);
            return;
        };
        if matches!(kind, Kind::Smtp | Kind::Sip)
            && !key
                .value
                .split_once('@')
                .is_some_and(|(_, host)| self.domains.contains(host))
        {
            self.reject(id, Reason::UnownedDomain, value);
        }
        // Even blocked folders participate, so a bad ACL or foreign domain
        // cannot hide a second claim on another folder's address.
        self.owners.entry(key).or_default().insert(id);
    }

    fn collect(&mut self, row: MailFolder<'a>, mail: &'a MailIdentity) {
        let id = row.folder.id.as_str();
        self.claim(id, Kind::Alias, &mail.alias, Reason::InvalidAlias);
        self.claim(id, Kind::Smtp, &mail.primary_smtp, Reason::InvalidPrimary);
        if let Some(dn) = row.legacy_exchange_dn {
            self.claim(id, Kind::X500, dn, Reason::InvalidLegacyDn);
        }
        let multiple_primaries = mail
            .proxy_addresses
            .iter()
            .filter(|raw| raw.starts_with("SMTP:"))
            .nth(1)
            .is_some();
        for raw in &mail.proxy_addresses {
            match raw.split_once(':') {
                Some((tag, value)) if tag.eq_ignore_ascii_case("smtp") => {
                    // Only exact uppercase SMTP declares an Exchange primary.
                    if tag == "SMTP"
                        && (multiple_primaries || !value.eq_ignore_ascii_case(&mail.primary_smtp))
                    {
                        self.reject(id, Reason::ConflictingPrimary, raw);
                    }
                    self.claim(id, Kind::Smtp, value, Reason::InvalidProxy);
                }
                Some((tag, value)) if tag.eq_ignore_ascii_case("sip") => {
                    self.claim(id, Kind::Sip, value, Reason::InvalidProxy);
                }
                Some((tag, value)) if tag.eq_ignore_ascii_case("x500") => {
                    self.claim(id, Kind::X500, value, Reason::InvalidLegacyDn);
                }
                _ => self.reject(id, Reason::InvalidProxy, raw),
            }
        }

        // Only known folder roles can be left to the placement planner.
        // Custom expressions may include Send As alongside ordinary rights.
        let suspect = row.folder.permissions.iter().filter(|entry| {
            ![
                "None",
                "Reviewer",
                "Contributor",
                "Author",
                "NonEditingAuthor",
                "PublishingAuthor",
                "Editor",
                "PublishingEditor",
                "Owner",
            ]
            .iter()
            .any(|role| entry.rights.eq_ignore_ascii_case(role))
        });
        for entry in suspect.chain(row.send_as_acl) {
            self.reviews.push(Review::SendAs {
                folder_id: id,
                entry,
            });
        }
    }
}

// Check resource limits before indexing any row. Mixed malformed and oversized
// inventories must give the same error regardless of their enumeration order.
fn check_limits(rows: &[MailFolder<'_>]) -> Result<(), PlanError> {
    let mut proxies_left = MAX_TOTAL_PROXIES;
    let mut entries_left = MAX_ACL_ENTRIES;
    for row in rows {
        let folder = row.folder;
        let entries = folder
            .permissions
            .len()
            .checked_add(row.send_as_acl.len())
            .ok_or(PlanError::LimitExceeded)?;
        entries_left = entries_left
            .checked_sub(entries)
            .ok_or(PlanError::LimitExceeded)?;
        if entries > MAX_FOLDER_ACL_ENTRIES
            || folder
                .permissions
                .iter()
                .chain(row.send_as_acl)
                .any(|entry| entry.principal.len() > 1024 || entry.rights.len() > 1024)
            || row
                .legacy_exchange_dn
                .is_some_and(|dn| dn.len() > MAX_DN_BYTES)
        {
            return Err(PlanError::LimitExceeded);
        }
        if let Some(mail) = &folder.mail {
            let proxies = &mail.proxy_addresses;
            proxies_left = proxies_left
                .checked_sub(proxies.len())
                .ok_or(PlanError::LimitExceeded)?;
            if proxies.len() > MAX_PROXIES_PER_FOLDER
                || mail.alias.len() > 64
                || mail.primary_smtp.len() > 254
                || proxies.iter().any(|raw| raw.len() > MAX_PROXY_BYTES)
            {
                return Err(PlanError::LimitExceeded);
            }
        }
    }
    Ok(())
}

fn reservations(scope: &Scope<'_>) -> Result<BTreeMap<RouteKey, i64>, PlanError> {
    let mut reserved = BTreeMap::new();
    for row in scope.reservations {
        let key = route_key(row.kind, row.value).ok_or(PlanError::InvalidReservation)?;
        if row.tenant_id <= 0
            || reserved
                .insert(key, row.tenant_id)
                .is_some_and(|owner| owner != row.tenant_id)
        {
            return Err(PlanError::InvalidReservation);
        }
    }
    Ok(reserved)
}

/// Resolve identical claims within a folder once. Existing owners always keep
/// their routes. No candidate wins a tie, and any finding holds the entire batch.
/// The report counts the strongest conflict for a key (foreign, local, batch).
pub fn plan_mail_routing<'a>(
    scope: &Scope<'_>,
    rows: &[MailFolder<'a>],
) -> Result<RoutingPlan<'a>, PlanError> {
    if rows.len() > MAX_FOLDERS
        || scope.reservations.len() > MAX_RESERVATIONS
        || scope.accepted_domains.len() > MAX_DOMAINS
    {
        return Err(PlanError::LimitExceeded);
    }
    if scope.tenant_id <= 0
        || scope.accepted_domains.is_empty()
        || rows.iter().any(|row| row.tenant_id != scope.tenant_id)
    {
        return Err(PlanError::InvalidScope);
    }
    if rows.is_empty() {
        return Err(PlanError::InvalidInventory);
    }
    let mut claims = Claims::default();
    for host in scope.accepted_domains {
        if !domain(host) {
            return Err(PlanError::InvalidScope);
        }
        claims.domains.insert(host.to_ascii_lowercase());
    }
    let reserved = reservations(scope)?;
    check_limits(rows)?;
    let mut ids = BTreeSet::new();
    for &row in rows {
        let folder = row.folder;
        let id = folder.id.as_str();
        if id.is_empty()
            || id.len() > 4096
            || id.trim() != id
            || matches!(id, "." | "..")
            || id.contains(char::is_control)
            || !ids.insert(id)
        {
            return Err(PlanError::InvalidInventory);
        }
        let mail = folder.mail.as_ref().ok_or(PlanError::InvalidInventory)?;
        claims.collect(row, mail);
    }

    let mut report = Report {
        folders: rows.len(),
        distinct_keys: claims.owners.len(),
        findings: BTreeMap::new(),
    };
    let mut routes = BTreeMap::new();
    let mut reviews = claims.reviews;
    for (key, folders) in claims.owners {
        let reason = match reserved.get(&key) {
            Some(&tenant) if tenant != scope.tenant_id => Reason::CrossTenant(key.kind),
            Some(_) => Reason::Reserved(key.kind),
            None if folders.len() > 1 => Reason::Collision(key.kind),
            None => {
                let owner = folders.first().ok_or(PlanError::InvalidInventory)?;
                routes.insert(key, *owner);
                continue;
            }
        };
        reviews.push(Review::Conflict {
            key,
            folders,
            reason,
        });
    }
    for review in &reviews {
        let reason = match review {
            Review::Invalid { reason, .. } | Review::Conflict { reason, .. } => *reason,
            Review::SendAs { .. } => Reason::UnsupportedSendAs,
        };
        let count = report.findings.entry(reason).or_default();
        *count = count.checked_add(1).ok_or(PlanError::LimitExceeded)?;
    }
    let decision = if reviews.is_empty() {
        Decision::Ready(routes)
    } else {
        reviews.sort_unstable();
        Decision::ManualReview(reviews)
    };
    Ok(RoutingPlan { decision, report })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 7,
        accepted_domains: &["Example.Org"],
        reservations: &[],
    };
    const DN: &str = "/o=Private Org/ou=Exchange Group/cn=Recipients/cn=Team";

    fn folder(alias: &str, proxies: &[&str]) -> PublicFolder {
        PublicFolder {
            id: format!("private-{alias}"),
            name: alias.into(),
            parent_id: None,
            bytes: 0,
            mail: Some(MailIdentity {
                alias: alias.into(),
                primary_smtp: format!("{alias}@example.org"),
                proxy_addresses: proxies.iter().map(|s| (*s).into()).collect(),
            }),
            permissions: vec![],
        }
    }

    fn row(folder: &PublicFolder) -> MailFolder<'_> {
        MailFolder {
            tenant_id: SCOPE.tenant_id,
            folder,
            legacy_exchange_dn: None,
            send_as_acl: &[],
        }
    }

    #[test]
    fn repeats_collapse_only_within_the_same_folder_and_namespace() -> Result<(), PlanError> {
        let f = folder(
            "Team",
            &[
                "SMTP:TEAM@example.org",
                "smtp:team@example.org",
                "sMtP:Other@EXAMPLE.org",
                "SIP:team@example.org",
                "sip:Team@Example.org",
                "X500:/O=private org/OU=exchange group/CN=recipients/CN=team",
            ],
        );
        let input = MailFolder {
            legacy_exchange_dn: Some(DN),
            ..row(&f)
        };
        let second = folder("Third", &["sip:other@example.org"]);
        let plan = plan_mail_routing(&SCOPE, &[input, row(&second)])?;
        assert_eq!(plan, plan_mail_routing(&SCOPE, &[row(&second), input])?);
        assert_eq!(plan.report.distinct_keys, 8);
        assert!(plan.report.findings.is_empty());
        assert!(!format!("{plan:?}").contains("private"));
        assert!(matches!(plan.decision, Decision::Ready(routes)
            if routes.len() == 8 && routes.get(&RouteKey {
                kind: Kind::Smtp, value: "other@example.org".into()
            }) == Some(&"private-Team")));
        Ok(())
    }

    #[test]
    fn all_claimants_held_for_alias_primary_sip_and_legacy_collisions() -> Result<(), PlanError> {
        let a = folder("Team", &["SIP:desk@example.org", "smtp:third@example.org"]);
        let b = folder(
            "team",
            &[
                "sIp:DESK@EXAMPLE.ORG",
                "x500:/O=PRIVATE ORG/ou=exchange group/cn=recipients/cn=TEAM",
            ],
        );
        let c = folder("third", &["smtp:team@example.org"]);
        let mut rows = [
            MailFolder {
                legacy_exchange_dn: Some(DN),
                ..row(&a)
            },
            row(&b),
            row(&c),
        ];
        let plan = plan_mail_routing(&SCOPE, &rows)?;
        rows.reverse();
        assert_eq!(plan, plan_mail_routing(&SCOPE, &rows)?);
        assert_eq!(
            plan.report.findings,
            BTreeMap::from([
                (Reason::Collision(Kind::Alias), 1),
                (Reason::Collision(Kind::Smtp), 2),
                (Reason::Collision(Kind::Sip), 1),
                (Reason::Collision(Kind::X500), 1),
            ])
        );
        assert!(matches!(plan.decision, Decision::ManualReview(items)
            if items.iter().any(|item| matches!(item, Review::Conflict {folders, ..}
                if folders.len() == 3))));
        Ok(())
    }

    #[test]
    fn tenant_ownership_is_exact_for_every_claim() -> Result<(), PlanError> {
        let f = folder(
            "Team",
            &[
                "sip:desk@example.org",
                "smtp:t@sub.example.org",
                "sip:t@example.org.invalid",
            ],
        );
        let input = MailFolder {
            legacy_exchange_dn: Some(DN),
            ..row(&f)
        };
        let mut reservations = [
            Reservation {
                tenant_id: 9,
                kind: Kind::Alias,
                value: "TEAM",
            },
            Reservation {
                tenant_id: 9,
                kind: Kind::Sip,
                value: "Desk@example.ORG",
            },
            Reservation {
                tenant_id: 7,
                kind: Kind::Smtp,
                value: "TEAM@example.org",
            },
            Reservation {
                tenant_id: 9,
                kind: Kind::X500,
                value: DN,
            },
        ];
        let plan = plan_mail_routing(
            &Scope {
                reservations: &reservations,
                ..SCOPE
            },
            &[input],
        )?;
        reservations.reverse();
        assert_eq!(
            plan,
            plan_mail_routing(
                &Scope {
                    reservations: &reservations,
                    ..SCOPE
                },
                &[input]
            )?
        );
        assert!(matches!(plan.decision, Decision::ManualReview(_)));
        assert_eq!(
            plan.report.findings,
            BTreeMap::from([
                (Reason::CrossTenant(Kind::Alias), 1),
                (Reason::Reserved(Kind::Smtp), 1),
                (Reason::CrossTenant(Kind::Sip), 1),
                (Reason::CrossTenant(Kind::X500), 1),
                (Reason::UnownedDomain, 2),
            ])
        );
        assert_eq!(
            plan_mail_routing(
                &SCOPE,
                &[MailFolder {
                    tenant_id: 9,
                    ..input
                }]
            ),
            Err(PlanError::InvalidScope)
        );
        Ok(())
    }

    #[test]
    fn legacy_dn_requires_ordered_nonempty_exchange_components() -> Result<(), PlanError> {
        for bad in [
            "",
            "cn=team,ou=group,o=org",
            "/o=A/cn=B",
            "/ou=A/o=B/cn=C",
            "/o=A/ou=B",
            "/o=A/ou=B/cn=",
            "/o=A/ou=B/cn= C",
            "/o=A/ou=B/cn=C/",
            "/o=A/ou=B/cn=C//cn=D",
            "/o=A/ou=B/cn=..",
            "/o=A/ou=B/cn=C=Z",
            "/o=A/ou=B/cn=C\\D",
            "/o=A/ou=B/cn=C\0",
            "/o=A/ou=B/cn=C\r\n",
            "/o=A/ou=B/cn=\u{00e9}",
            "X500:/o=A/ou=B/cn=C",
        ] {
            let f = folder("Team", &[&format!("X500:{bad}")]);
            let plan = plan_mail_routing(
                &SCOPE,
                &[MailFolder {
                    legacy_exchange_dn: Some(bad),
                    ..row(&f)
                }],
            )?;
            assert_eq!(
                plan.report.findings,
                BTreeMap::from([(Reason::InvalidLegacyDn, 2)])
            );
            assert!(matches!(plan.decision, Decision::ManualReview(_)));
        }
        Ok(())
    }

    #[test]
    fn malformed_proxies_and_ambiguous_primaries_never_promote_an_alias() -> Result<(), PlanError> {
        let f = folder(
            "Team",
            &[
                "SMTP:team@example.org",
                "SMTP:other@example.org",
                "smtp:bad..local@example.org",
                "sip:x@-host.org",
                "sip:@example.org",
                "smtp:a@@example.org",
                "smtp:a@example.org\n",
                "smtp:smtp:x@example.org",
                "x400:unknown",
                " smtp:a@example.org",
                "untyped",
                "smtp:IMCEAEX-_o=A_ou=B_cn=C@example.org",
            ],
        );
        let plan = plan_mail_routing(&SCOPE, &[row(&f)])?;
        assert_eq!(
            plan.report.findings,
            BTreeMap::from([(Reason::InvalidProxy, 10), (Reason::ConflictingPrimary, 2)])
        );
        let mut reversed = f.clone();
        if let Some(mail) = &mut reversed.mail {
            mail.proxy_addresses.reverse();
        }
        assert_eq!(plan, plan_mail_routing(&SCOPE, &[row(&reversed)])?);
        let f = folder("bad alias", &["SMTP:other@example.org"]);
        let report = plan_mail_routing(&SCOPE, &[row(&f)])?.report;
        assert_eq!(
            report.findings,
            BTreeMap::from([
                (Reason::InvalidAlias, 1),
                (Reason::InvalidPrimary, 1),
                (Reason::ConflictingPrimary, 1)
            ])
        );
        Ok(())
    }

    #[test]
    fn send_as_denies_inheritance_and_unknown_expressions_keep_private_evidence(
    ) -> Result<(), PlanError> {
        let entry = |rights: &str| LegacyPermission {
            principal: "private-trustee".into(),
            rights: rights.into(),
            deny: true,
            inherited: true,
        };
        let mut f = folder("secret", &["sip:private@example.org"]);
        f.permissions = vec![entry("Reviewer"), entry("Send-As"), entry("Read, sEnD aS")];
        let grant = LegacyPermission {
            deny: false,
            inherited: false,
            ..entry("SendAs")
        };
        let acl = [grant.clone(), grant];
        let clean = folder("second", &["smtp:secret@example.org"]);
        let plan = plan_mail_routing(
            &SCOPE,
            &[
                row(&clean),
                MailFolder {
                    send_as_acl: &acl,
                    ..row(&f)
                },
            ],
        )?;
        assert_eq!(
            plan.report.findings,
            BTreeMap::from([
                (Reason::UnsupportedSendAs, 4),
                (Reason::Collision(Kind::Smtp), 1)
            ])
        );
        assert!(matches!(&plan.decision, Decision::ManualReview(items)
            if items.iter().any(|r| matches!(r, Review::SendAs {entry, ..}
                if entry.inherited && entry.deny && entry.rights == "Send-As"))));
        assert_eq!(format!("{plan:?}"),
            "RoutingPlan { report: Report { folders: 2, distinct_keys: 5, findings: {Collision(Smtp): 1, UnsupportedSendAs: 4} }, .. }");
        Ok(())
    }

    #[test]
    fn missing_or_inconsistent_authority_fails_closed() {
        let f = folder("team", &[]);
        let input = row(&f);
        for domains in [&[][..], &["*.example.org"], &["example.org."]] {
            assert_eq!(
                plan_mail_routing(
                    &Scope {
                        accepted_domains: domains,
                        ..SCOPE
                    },
                    &[input]
                ),
                Err(PlanError::InvalidScope)
            );
        }
        let ticket = Reservation {
            tenant_id: 7,
            kind: Kind::Alias,
            value: "Team",
        };
        for bad in [
            Reservation {
                value: "invalid alias",
                ..ticket
            },
            Reservation {
                tenant_id: 9,
                value: "TEAM",
                ..ticket
            },
        ] {
            assert_eq!(
                plan_mail_routing(
                    &Scope {
                        reservations: &[ticket, bad],
                        ..SCOPE
                    },
                    &[input]
                ),
                Err(PlanError::InvalidReservation)
            );
        }
        assert_eq!(
            plan_mail_routing(&SCOPE, &[]),
            Err(PlanError::InvalidInventory)
        );
        assert_eq!(
            plan_mail_routing(&SCOPE, &[input, input]),
            Err(PlanError::InvalidInventory)
        );
        let no_mail = PublicFolder { mail: None, ..f };
        assert_eq!(
            plan_mail_routing(&SCOPE, &[row(&no_mail)]),
            Err(PlanError::InvalidInventory)
        );
    }

    #[test]
    fn budgets_are_charged_before_deduplication() -> Result<(), PlanError> {
        let proxies = ["smtp:same@example.org"; MAX_PROXIES_PER_FOLDER];
        let f = folder("same", &proxies);
        assert_eq!(
            plan_mail_routing(&SCOPE, &[row(&f)])?.report.distinct_keys,
            2
        );
        let large = folder(
            "same",
            &["smtp:same@example.org"; MAX_PROXIES_PER_FOLDER + 1],
        );
        let oversized = folder("same", &[&"x".repeat(MAX_PROXY_BYTES + 1)]);
        let missing = PublicFolder {
            mail: None,
            ..folder("absent", &[])
        };
        for invalid in [&large, &oversized] {
            let mut mixed = [row(&missing), row(invalid)];
            assert_eq!(
                plan_mail_routing(&SCOPE, &mixed),
                Err(PlanError::LimitExceeded)
            );
            mixed.reverse();
            assert_eq!(
                plan_mail_routing(&SCOPE, &mixed),
                Err(PlanError::LimitExceeded)
            );
            assert_eq!(
                plan_mail_routing(&SCOPE, &[row(invalid)]),
                Err(PlanError::LimitExceeded)
            );
        }
        let folders: Vec<_> = (0..=MAX_TOTAL_PROXIES / MAX_PROXIES_PER_FOLDER)
            .map(|i| folder(&format!("alias{i}"), &proxies))
            .collect();
        let rows: Vec<_> = folders.iter().map(row).collect();
        assert_eq!(
            plan_mail_routing(&SCOPE, &rows),
            Err(PlanError::LimitExceeded)
        );
        let acl = vec![
            LegacyPermission {
                principal: String::new(),
                rights: String::new(),
                deny: false,
                inherited: false
            };
            MAX_FOLDER_ACL_ENTRIES + 1
        ];
        assert_eq!(
            plan_mail_routing(
                &SCOPE,
                &[MailFolder {
                    send_as_acl: &acl,
                    ..row(&f)
                }]
            ),
            Err(PlanError::LimitExceeded)
        );
        Ok(())
    }
}
