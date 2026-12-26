//! All-or-nothing guest import preflight. Serialize batches against one budget
//! per tenant, initialized from committed usage. Use fresh server principals
//! and policy for each call. The plan grants no authority to issue invitations.
//! Recheck guests.manage, live reach, uniqueness and quota under the writer's lock.
#![forbid(unsafe_code)]

use crate::guest_invite_expiry_guard::{MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::{
    csv::{Reader, Record},
    ids::{ActorId, Generation},
};
use std::collections::{BTreeSet, HashSet};
use std::fmt;

pub const MAX_ROWS: usize = 1_000;
pub const MAX_BYTES: usize = 512 * 1024;
pub const MAX_NAME_BYTES: usize = 256;
const MAX_EMAIL_BYTES: usize = 254;
// Only the name can contain doubled quotes. Include two pairs of quotes and a comma.
const MAX_LINE_BYTES: usize = MAX_EMAIL_BYTES + 2 * MAX_NAME_BYTES + 5;

/// Trusted limits and exact ASCII DNS names for this tenant. Empty denies all.
#[derive(Clone, Copy)]
pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    pub max_rows: usize,
    pub max_bytes: usize,
    pub max_invites: usize,
    pub allowed_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Row<'a> {
    pub email: &'a str,
    pub name: &'a str,
}

pub enum Import<'a> {
    /// UTF-8 email,name records with an optional literal email,name header.
    /// Count every wire byte, including quotes, header and line terminators.
    Csv(&'a [u8]),
    /// Count the UTF-8 bytes of both fields on every row before deduplication.
    Batch(&'a [Row<'a>]),
}

/// All errors are opaque, including policy, address and allocation failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

struct Entry {
    email: String,
    name: String,
}

#[must_use]
pub struct Plan {
    entries: Vec<Entry>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("count", &self.entries.len())
            .finish()
    }
}

impl Plan {
    /// Only for the authorized invite writer. Preserve the first valid row
    /// for each canonical address, in input order.
    pub fn invitations(&self) -> impl ExactSizeIterator<Item = crate::Invitation<'_>> {
        self.entries.iter().map(|entry| crate::Invitation::Create {
            email: &entry.email,
            name: &entry.name,
            expires: None,
            profile: None,
        })
    }
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    tenant_id: i64,
    domain: Option<i64>,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denied> {
    if tenant_id <= 0
        || domain != Some(tenant_id)
        || user != admin
        || user.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denied);
    }
    Ok(())
}

fn require_import_role(
    tenant_id: i64,
    domain_scope: Option<i64>,
    role_count: usize,
    unconfined: bool,
    enforced_classes: Option<&BTreeSet<String>>,
    permitted: impl FnOnce(&str, bool) -> bool,
) -> Result<(), Denied> {
    // With multiple roles the unconfined assignment could belong to a
    // different permission. Require the import permission itself globally.
    if role_count == 0
        || !unconfined
        || domain_scope.is_some_and(|id| id != tenant_id)
        || enforced_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("system"))
        || !permitted("users.create", role_count > 1 || domain_scope.is_none())
    {
        return Err(Denied);
    }
    Ok(())
}

pub struct GuestBulkImportCapGuard {
    tenant_id: i64,
    used: usize,
}

impl GuestBulkImportCapGuard {
    pub fn new(tenant_id: i64, used: usize) -> Result<Self, Denied> {
        if tenant_id <= 0 || used > MAX_PENDING_PER_TENANT {
            return Err(Denied);
        }
        Ok(Self { tenant_id, used })
    }

    /// Reserve quota only after the entire input passes. Reconcile with
    /// committed usage under the same lock if the writer rolls back.
    pub fn prepare(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        policy: &TenantPolicy<'_>,
        input: Import<'_>,
    ) -> Result<Plan, Denied> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            self.tenant_id,
            user.domain_id(),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        if policy.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        require_import_role(
            self.tenant_id,
            admin.enforced_domain_scope(),
            admin.role_group_ids().len(),
            admin.is_unconfined(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |permission, global| {
                admin.require_permission(permission).is_ok()
                    && (!global || admin.global_any(&[permission]))
            },
        )?;
        self.reserve(policy, input)
    }

    fn reserve(&mut self, policy: &TenantPolicy<'_>, input: Import<'_>) -> Result<Plan, Denied> {
        if policy.tenant_id != self.tenant_id
            || !(1..=MAX_ROWS).contains(&policy.max_rows)
            || !(1..=MAX_BYTES).contains(&policy.max_bytes)
            || !(1..=MAX_PENDING_PER_TENANT).contains(&policy.max_invites)
            || self.used >= policy.max_invites
            || !(1..=MAX_DOMAINS_PER_LIST).contains(&policy.allowed_domains.len())
            || !policy
                .allowed_domains
                .iter()
                .all(|domain| valid_domain(domain))
        {
            return Err(Denied);
        }
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut used = self.used;
        input.visit(policy, |row| {
            // Validate even discarded duplicates, including the display name.
            let email = canonical(row, policy.allowed_domains)?;
            if seen.contains(&email) {
                return Ok(());
            }
            used = used
                .checked_add(1)
                .filter(|n| *n <= policy.max_invites)
                .ok_or(Denied)?;
            seen.try_reserve(1).map_err(|_| Denied)?;
            entries.try_reserve(1).map_err(|_| Denied)?;
            seen.insert(copy_text(&email)?);
            entries.push(Entry {
                email,
                name: copy_text(row.name)?,
            });
            Ok(())
        })?;
        if entries.is_empty() {
            return Err(Denied);
        }
        self.used = used;
        Ok(Plan { entries })
    }
}

impl Import<'_> {
    fn visit(
        self,
        policy: &TenantPolicy<'_>,
        mut accept: impl FnMut(Row<'_>) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        match self {
            Self::Batch(rows) => {
                if rows.len() > policy.max_rows {
                    return Err(Denied);
                }
                let mut bytes = 0usize;
                for row in rows {
                    bytes = bytes
                        .checked_add(row.email.len())
                        .and_then(|n| n.checked_add(row.name.len()))
                        .filter(|n| *n <= policy.max_bytes)
                        .ok_or(Denied)?;
                    accept(*row)?;
                }
            }
            Self::Csv(bytes) => {
                if bytes.len() > policy.max_bytes {
                    return Err(Denied);
                }
                let mut lines = std::str::from_utf8(bytes)
                    .map_err(|_| Denied)?
                    .lines()
                    .peekable();
                if lines.peek() == Some(&"email,name") {
                    lines.next();
                }
                // Bound the shared decoder before it allocates fields. Each
                // record must fit one physical line, even inside quotes.
                for (index, line) in lines.enumerate() {
                    if index >= policy.max_rows
                        || line.len() > MAX_LINE_BYTES
                        || line.contains('\r')
                    {
                        return Err(Denied);
                    }
                    let Record::Fields(fields) = Reader::new(line.as_bytes()).read() else {
                        return Err(Denied);
                    };
                    let [email, name] = fields.as_slice() else {
                        return Err(Denied);
                    };
                    accept(Row { email, name })?;
                }
            }
        }
        Ok(())
    }
}

fn copy_text(text: &str) -> Result<String, Denied> {
    let mut owned = String::new();
    owned.try_reserve_exact(text.len()).map_err(|_| Denied)?;
    owned.push_str(text);
    Ok(owned)
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn canonical(row: Row<'_>, domains: &[&str]) -> Result<String, Denied> {
    if row.email.len() > MAX_EMAIL_BYTES
        || row.name.len() > MAX_NAME_BYTES
        || !safe_cell(row.email)
        || !safe_cell(row.name)
    {
        return Err(Denied);
    }
    let (local, domain) = row.email.split_once('@').ok_or(Denied)?;
    // Exact membership inherits the full DNS and Host checks from the policy.
    if local.len() > 64
        || local.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b))
        })
        || !domains.iter().any(|d| d.eq_ignore_ascii_case(domain))
    {
        return Err(Denied);
    }
    let mut email = copy_text(row.email)?;
    email.make_ascii_lowercase();
    Ok(email)
}

fn safe_cell(value: &str) -> bool {
    !value.trim_start().starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
        && !value.chars().any(|c| c.is_control() || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy<'static> = TenantPolicy {
        tenant_id: 7,
        max_rows: MAX_ROWS,
        max_bytes: MAX_BYTES,
        max_invites: MAX_PENDING_PER_TENANT,
        allowed_domains: &["PARTNER.example", "xn--bcher-kva.example"],
    };
    const FIRST: Row<'static> = Row {
        email: "User+One@Partner.example",
        name: "One",
    };
    const SECOND: Row<'static> = Row {
        email: "user+two@partner.example",
        name: "Two",
    };

    fn guard() -> GuestBulkImportCapGuard {
        GuestBulkImportCapGuard::new(7, 0).unwrap()
    }

    #[test]
    fn requires_same_direct_actor_generation_and_sealed_domain() {
        let actor = ActorId::new(1).unwrap();
        let other = ActorId::new(2).unwrap();
        let user = (actor, Generation(1));
        let zero = (actor, Generation(0));
        assert_eq!(
            require_direct_user(user, user, 7, Some(7), false, None, None),
            Ok(())
        );
        for (member, admin, domain, guest, impersonator, grant) in [
            (zero, zero, Some(7), false, None, None),
            (user, (other, Generation(1)), Some(7), false, None, None),
            (user, (actor, Generation(2)), Some(7), false, None, None),
            (user, user, None, false, None, None),
            (user, user, Some(8), false, None, None),
            (user, user, Some(7), true, None, None),
            (user, user, Some(7), false, Some(other), None),
            (user, user, Some(7), false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(member, admin, 7, domain, guest, impersonator, grant),
                Err(Denied)
            );
        }
    }

    #[test]
    fn exact_permission_must_have_unconfined_reach_and_system_class() {
        let system = BTreeSet::from(["system".to_owned()]);
        let scoped = |p: &str, global: bool| p == "users.create" && !global;
        let global = |p: &str, _: bool| p == "users.create";
        assert!(require_import_role(7, Some(7), 1, true, Some(&system), scoped).is_ok());
        assert!(require_import_role(7, Some(7), 2, true, Some(&system), scoped).is_err());
        assert!(require_import_role(7, Some(7), 2, true, Some(&system), global).is_ok());
        assert!(require_import_role(7, None, 1, true, None, scoped).is_err());
        assert!(require_import_role(7, None, 2, true, None, global).is_ok());
        assert!(require_import_role(7, Some(8), 2, true, None, global).is_err());
        assert!(require_import_role(7, Some(7), 1, false, None, global).is_err());
        assert!(require_import_role(7, None, 0, true, None, global).is_err());
        for wrong in ["users.read", "users.create.extra", "guests.view", "*"] {
            assert!(require_import_role(7, Some(7), 1, true, None, |p, _| p == wrong).is_err());
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security".into()]),
            BTreeSet::from(["System".into()]),
            BTreeSet::from(["system".into(), "audit".into()]),
        ] {
            assert!(require_import_role(7, None, 1, true, Some(&classes), global).is_err());
        }
    }

    #[test]
    fn quoted_csv_and_batch_share_canonical_order_dedup_and_redaction() {
        let csv = "email,name\r\n\"User+One@Partner.example\",\"One, \"\"A\"\"\"\r\n\
                   user+ONE@partner.EXAMPLE,Other\r\nuser+two@partner.example,Two\r\n";
        let rows = [
            Row {
                name: "One, \"A\"",
                ..FIRST
            },
            Row {
                email: "user+ONE@partner.EXAMPLE",
                name: "Other",
            },
            SECOND,
        ];
        for input in [Import::Csv(csv.as_bytes()), Import::Batch(&rows)] {
            let mut guard = guard();
            let plan = guard
                .reserve(
                    &TenantPolicy {
                        max_invites: 2,
                        ..POLICY
                    },
                    input,
                )
                .unwrap();
            assert_eq!(guard.used, 2);
            assert_eq!(format!("{plan:?}"), "Plan { count: 2 }");
            let mut invites = plan.invitations();
            assert!(matches!(
                invites.next(),
                Some(crate::Invitation::Create {
                    email: "user+one@partner.example",
                    name: "One, \"A\"",
                    ..
                })
            ));
            assert!(matches!(
                invites.next(),
                Some(crate::Invitation::Create {
                    email: "user+two@partner.example",
                    name: "Two",
                    ..
                })
            ));
            assert!(invites.next().is_none());
        }
    }

    #[test]
    fn rejects_formulas_even_after_csv_unquoting_whitespace_or_duplication() {
        let mut guard = guard();
        for prefix in ["=", "+", "-", "@", "\t", "\r", "\n", "  =", "\u{a0}+", "＝"] {
            let email = format!("{prefix}{}", FIRST.email);
            let name = format!("{prefix}private");
            let csv = format!("{},One\n\"{}\",\"{name}\"", FIRST.email, FIRST.email);
            for input in [
                Import::Batch(&[Row {
                    email: &email,
                    ..FIRST
                }]),
                Import::Batch(&[
                    FIRST,
                    Row {
                        name: &name,
                        ..FIRST
                    },
                ]),
                Import::Csv(csv.as_bytes()),
            ] {
                let result = guard.reserve(&POLICY, input);
                assert_eq!(format!("{result:?}"), "Err(Denied)");
                assert_eq!(guard.used, 0);
            }
        }
    }

    #[test]
    fn controls_invisibles_and_variation_selectors_are_never_trimmed_away() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let name = format!("A{c}B");
            let email = format!("a{c}b@partner.example");
            for row in [
                Row {
                    name: &name,
                    ..FIRST
                },
                Row {
                    email: &email,
                    ..FIRST
                },
            ] {
                assert!(guard().reserve(&POLICY, Import::Batch(&[row])).is_err());
            }
        }
    }

    #[test]
    fn validates_entire_allowlist_and_requires_exact_dns_names_and_dot_atoms() {
        let valid = Row {
            email: "A@XN--BCHER-KVA.example",
            name: "李",
        };
        assert!(guard().reserve(&POLICY, Import::Batch(&[valid])).is_ok());
        for bad in [
            "",
            "*.example",
            "localhost",
            ".example",
            "a..example",
            "a.example.",
            "a-.example",
            "-a.example",
            "a_b.example",
            "a.example:443",
            "%61.example",
            "a\u{200b}.example",
            "bücher.example",
            "xn--a.example",
            "[::1]",
            "127.0.0.1",
            "0x7f.0x1",
            &format!("{}.example", "a".repeat(64)),
        ] {
            let policy = TenantPolicy {
                allowed_domains: &["partner.example", bad],
                ..POLICY
            };
            assert!(guard().reserve(&policy, Import::Batch(&[FIRST])).is_err());
        }
        for email in [
            "",
            "@partner.example",
            "a@@partner.example",
            "a@sub.partner.example",
            "a@partner.example.evil",
            "a@notpartner.example",
            "a@partner.example.",
            "a..b@partner.example",
            ".a@partner.example",
            "a.@partner.example",
            "é@partner.example",
            "a b@partner.example",
            "Name <a@partner.example>",
            &format!("{}@partner.example", "a".repeat(65)),
        ] {
            let row = Row { email, ..FIRST };
            assert!(guard().reserve(&POLICY, Import::Batch(&[row])).is_err());
        }
    }

    #[test]
    fn malformed_csv_or_missing_rows_never_reserve_partial_quota() {
        let mut guard = guard();
        assert!(guard.reserve(&POLICY, Import::Batch(&[])).is_err());
        for csv in [
            "",
            "email,name\n",
            "a@partner.example",
            "a@partner.example,Name,extra",
            "a@partner.example,\"unfinished",
            "a@partner.example,\"A\"B",
            "a@partner.example,A\r",
            "a@partner.example,\"A\nB\"",
            "a@partner.example,A\n\nb@partner.example,B",
            "a@partner.example,A\nbad",
            &",".repeat(MAX_LINE_BYTES + 1),
        ] {
            assert!(guard.reserve(&POLICY, Import::Csv(csv.as_bytes())).is_err());
        }
        assert!(guard
            .reserve(&POLICY, Import::Csv(b"a@partner.example,\xff"))
            .is_err());
        assert_eq!(guard.used, 0);
    }

    #[test]
    fn counts_all_wire_bytes_and_rows_before_deduplication() {
        let csv = b"email,name\r\n\"a@partner.example\",A\r\na@partner.example,B\r\n";
        let batch = [FIRST, FIRST];
        let bytes = 2 * (FIRST.email.len() + FIRST.name.len());
        for (max_bytes, max_rows, ok) in [
            (csv.len(), 2, true),
            (csv.len() - 1, 2, false),
            (csv.len(), 1, false),
        ] {
            let policy = TenantPolicy {
                max_bytes,
                max_rows,
                ..POLICY
            };
            assert_eq!(guard().reserve(&policy, Import::Csv(csv)).is_ok(), ok);
        }
        for (max_bytes, max_rows, ok) in
            [(bytes, 2, true), (bytes - 1, 2, false), (bytes, 1, false)]
        {
            let policy = TenantPolicy {
                max_bytes,
                max_rows,
                ..POLICY
            };
            assert_eq!(guard().reserve(&policy, Import::Batch(&batch)).is_ok(), ok);
        }
        let mut rows = vec![FIRST; MAX_ROWS];
        assert!(guard().reserve(&POLICY, Import::Batch(&rows)).is_ok());
        rows.push(FIRST);
        assert!(guard().reserve(&POLICY, Import::Batch(&rows)).is_err());
        let mut name = "李".repeat(MAX_NAME_BYTES / 3);
        name.push('a');
        assert_eq!(name.len(), MAX_NAME_BYTES);
        assert!(guard()
            .reserve(
                &POLICY,
                Import::Batch(&[Row {
                    name: &name,
                    ..FIRST
                }])
            )
            .is_ok());
        name.push('b');
        assert!(guard()
            .reserve(
                &POLICY,
                Import::Batch(&[Row {
                    name: &name,
                    ..FIRST
                }])
            )
            .is_err());
    }

    #[test]
    fn refuses_invalid_policies_without_clamping_or_spending() {
        let too_many = ["partner.example"; MAX_DOMAINS_PER_LIST + 1];
        let mut guard = guard();
        for policy in [
            TenantPolicy {
                tenant_id: 8,
                ..POLICY
            },
            TenantPolicy {
                max_rows: 0,
                ..POLICY
            },
            TenantPolicy {
                max_rows: MAX_ROWS + 1,
                ..POLICY
            },
            TenantPolicy {
                max_bytes: 0,
                ..POLICY
            },
            TenantPolicy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
            TenantPolicy {
                max_invites: 0,
                ..POLICY
            },
            TenantPolicy {
                max_invites: MAX_PENDING_PER_TENANT + 1,
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &[],
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &too_many,
                ..POLICY
            },
        ] {
            assert!(guard.reserve(&policy, Import::Batch(&[FIRST])).is_err());
        }
        assert_eq!(guard.used, 0);
    }

    #[test]
    fn tenant_budget_is_cumulative_and_failed_batches_are_atomic() {
        assert!(GuestBulkImportCapGuard::new(0, 0).is_err());
        assert!(GuestBulkImportCapGuard::new(7, usize::MAX).is_err());
        let mut guard = GuestBulkImportCapGuard::new(7, 1).unwrap();
        let policy = TenantPolicy {
            max_invites: 2,
            ..POLICY
        };
        assert!(guard
            .reserve(&policy, Import::Batch(&[FIRST, SECOND]))
            .is_err());
        assert_eq!(guard.used, 1);
        assert!(guard
            .reserve(&policy, Import::Batch(&[FIRST, FIRST]))
            .is_ok());
        assert_eq!(guard.used, 2);
        assert!(guard.reserve(&policy, Import::Batch(&[SECOND])).is_err());
        let mut other = GuestBulkImportCapGuard::new(8, 0).unwrap();
        let foreign = TenantPolicy {
            tenant_id: 8,
            ..policy
        };
        assert!(other
            .reserve(&foreign, Import::Batch(&[FIRST, SECOND]))
            .is_ok());
        assert_eq!(other.used, 2);
    }
}
