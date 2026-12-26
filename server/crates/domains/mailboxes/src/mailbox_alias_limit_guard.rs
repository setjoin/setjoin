//! All-or-nothing SMTP alias additions for one authorized mailbox. Supply live
//! directory data after checking target reach (including OU restrictions).
//! Recheck ownership, grants and uniqueness under the reducer's write lock.
//! Bare addresses and case-insensitive SMTP prefixes share one namespace.
//! Only the returned bare addresses may be added. No proxy can change primary.
#![forbid(unsafe_code)]

pub use crate::auto_forward_gate::MAX_DOMAINS;
pub use crate::send_recipient_quota::Mailbox;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use std::collections::HashSet;

/// Leave one slot for the primary in the OOF guard's 256-address inventory.
pub const MAX_ALIASES: usize = 255;
/// Per tenant, including primaries, disabled mailboxes and proposed additions.
pub const MAX_TENANT_ADDRESSES: usize = 50_000;

#[derive(Clone, Copy)]
pub struct Domain<'a> {
    pub tenant_id: i64,
    pub name: &'a str,
    pub verified: bool,
}

#[derive(Clone, Copy)]
pub struct Claim<'a> {
    pub mailbox: Mailbox,
    pub address: &'a str,
}

/// Complete trusted snapshot. Pass None to [evaluate] on any incomplete read.
/// The alias budget excludes the primary. Include every other mailbox's primary
/// and aliases in other_addresses, even when delivery is disabled.
pub struct Snapshot<'a> {
    pub mailbox: Mailbox,
    pub owner: Option<ActorId>,
    pub max_aliases: usize,
    pub verified_domains: &'a [Domain<'a>],
    pub primary: &'a str,
    pub aliases: &'a [&'a str],
    pub other_addresses: &'a [Claim<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidPolicy,
    InvalidAddress,
    UnverifiedDomain,
    ReservedLocalPart,
    DuplicateAddress,
    AliasLimit,
    TenantLimit,
    AllocationFailed,
}

#[must_use]
pub struct Plan {
    pub additions: Vec<String>,
    pub alias_count: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Access {
    Owner,
    DomainAdmin,
    GlobalAdmin,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant.is_some() {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Bind the target to the user's domain (tenant) and the live mailbox before
/// inspecting policy or address data. Omit admin only for an authorized owner.
/// A scoped admin may add addresses in the mailbox's primary domain only.
pub fn evaluate(
    user: &UserPrincipal,
    admin: Option<&AdminPrincipal>,
    mailbox: Mailbox,
    additions: &[&str],
    live: Option<&Snapshot<'_>>,
) -> Result<Plan, Denial> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    if user.generation().0 == 0 {
        return Err(Denial::Forbidden);
    }
    let access = match admin {
        None => Access::Owner,
        Some(admin) => {
            if admin.actor() != user.user() || admin.generation() != user.generation() {
                return Err(Denial::Forbidden);
            }
            let proof = admin
                .require_any_permission(&crate::USERS_CREATE)
                .map_err(|_| Denial::Forbidden)?;
            if proof.sod_enforced() && !admin.active_sod_classes().contains("system") {
                return Err(Denial::Forbidden);
            }
            match proof.enforced_domain_scope() {
                Some(id) if id == mailbox.tenant_id => Access::DomainAdmin,
                None if admin.global_any(&crate::USERS_CREATE) => Access::GlobalAdmin,
                _ => return Err(Denial::Forbidden),
            }
        }
    };
    check_access(user.domain_id(), user.user(), access, mailbox, live)?.check(access, additions)
}

fn check_access<'a, 'data>(
    tenant: Option<i64>,
    actor: ActorId,
    access: Access,
    target: Mailbox,
    live: Option<&'a Snapshot<'data>>,
) -> Result<&'a Snapshot<'data>, Denial> {
    // A direct user without an admin grant cannot distinguish a missing
    // mailbox from one owned by somebody else.
    if access == Access::Owner {
        return check_scope(tenant, target, live)
            .ok()
            .filter(|snapshot| snapshot.owner == Some(actor))
            .ok_or(Denial::Forbidden);
    }
    check_scope(tenant, target, live)
}

fn check_scope<'a, 'data>(
    tenant: Option<i64>,
    target: Mailbox,
    live: Option<&'a Snapshot<'data>>,
) -> Result<&'a Snapshot<'data>, Denial> {
    if target.tenant_id <= 0 || target.mailbox_id <= 0 || tenant != Some(target.tenant_id) {
        return Err(Denial::InvalidScope);
    }
    live.filter(|state| state.mailbox == target)
        .ok_or(Denial::InvalidScope)
}

impl Snapshot<'_> {
    fn check_bounds(&self, additions: &[&str]) -> Result<(usize, usize), Denial> {
        use Denial::*;

        if !(1..=MAX_ALIASES).contains(&self.max_aliases)
            || !(1..=MAX_DOMAINS).contains(&self.verified_domains.len())
        {
            return Err(InvalidPolicy);
        }
        if additions.is_empty() {
            return Err(InvalidAddress);
        }
        let alias_count = self
            .aliases
            .len()
            .checked_add(additions.len())
            .filter(|&count| count <= self.max_aliases)
            .ok_or(AliasLimit)?;
        let total = self
            .other_addresses
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(alias_count))
            .filter(|&count| count <= MAX_TENANT_ADDRESSES)
            .ok_or(TenantLimit)?;
        if self
            .verified_domains
            .iter()
            .any(|d| d.tenant_id != self.mailbox.tenant_id)
            || self.other_addresses.iter().any(|row| {
                row.mailbox.tenant_id != self.mailbox.tenant_id
                    || row.mailbox.mailbox_id <= 0
                    || row.mailbox == self.mailbox
            })
        {
            return Err(InvalidScope);
        }
        Ok((alias_count, total))
    }

    fn check(&self, access: Access, additions: &[&str]) -> Result<Plan, Denial> {
        use Denial::*;

        let (alias_count, total) = self.check_bounds(additions)?;
        let mut domains = HashSet::new();
        domains
            .try_reserve(self.verified_domains.len())
            .map_err(|_| AllocationFailed)?;
        for domain in self.verified_domains {
            if !domain.verified
                || !valid_domain(domain.name)
                || !domains.insert(domain.name.to_ascii_lowercase())
            {
                return Err(InvalidPolicy);
            }
        }
        let primary = canonical(self.primary, &domains)?;
        let (_, primary_domain) = primary.split_once('@').ok_or(InvalidAddress)?;
        let mut accepted = Vec::new();
        accepted
            .try_reserve_exact(additions.len())
            .map_err(|_| AllocationFailed)?;
        for raw in additions {
            let address = canonical(raw, &domains)?;
            let (local, domain) = address.split_once('@').ok_or(InvalidAddress)?;
            if access == Access::DomainAdmin && domain != primary_domain {
                return Err(Forbidden);
            }
            if access == Access::Owner && reserved(local) {
                return Err(ReservedLocalPart);
            }
            accepted.push(address);
        }

        // One namespace for all SMTP spellings. Do not reveal which mailbox
        // owns a conflicting primary, existing alias or proposed alias.
        let mut claimed = HashSet::new();
        claimed.try_reserve(total).map_err(|_| AllocationFailed)?;
        claimed.insert(primary);
        for raw in self
            .aliases
            .iter()
            .copied()
            .chain(self.other_addresses.iter().map(|r| r.address))
        {
            if !claimed.insert(canonical(raw, &domains)?) {
                return Err(DuplicateAddress);
            }
        }
        for address in &accepted {
            if !claimed.insert(address.clone()) {
                return Err(DuplicateAddress);
            }
        }
        Ok(Plan {
            additions: accepted,
            alias_count,
        })
    }
}

fn reserved(local: &str) -> bool {
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    matches!(
        base,
        "postmaster"
            | "abuse"
            | "noreply"
            | "no-reply"
            | "webmaster"
            | "hostmaster"
            | "mailer-daemon"
            | "nobody"
    )
}

fn valid_domain(name: &str) -> bool {
    if setjoin_http_wire::input::domain(name).is_err() {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // authz parses HTTPS with the same IDNA host parser as url::Host::parse.
    // Its public IP exception must never admit an IPv4 spelling here.
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    !last.bytes().all(|b| b.is_ascii_digit())
        && !hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        && setjoin_authz::ssrf::valid_url(&format!("https://{name}"))
}

// The verified set contains only validated ASCII DNS names. Exact membership
// applies the host checks to every address without reparsing each host.
fn canonical(raw: &str, domains: &HashSet<String>) -> Result<String, Denial> {
    use Denial::*;

    if raw.len() > 254 + "smtp:".len() {
        return Err(InvalidAddress);
    }
    let address = match raw.split_once(':') {
        Some((kind, value)) if kind.eq_ignore_ascii_case("smtp") => value,
        Some(_) => return Err(InvalidAddress),
        None => raw,
    };
    if address.len() > 254 || !address.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvalidAddress);
    }
    let address = address.to_ascii_lowercase();
    let (local, domain) = address.split_once('@').ok_or(InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(InvalidAddress);
    }
    if domain.is_empty() || domain.contains('@') {
        return Err(InvalidAddress);
    }
    if !domains.contains(domain) {
        return Err(UnverifiedDomain);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::Access::*;
    use super::Denial::*;
    use super::*;

    const TARGET: Mailbox = Mailbox {
        tenant_id: 7,
        mailbox_id: 1,
    };
    const OTHER: Mailbox = Mailbox {
        mailbox_id: 2,
        ..TARGET
    };
    const DOMAIN: Domain<'static> = Domain {
        tenant_id: 7,
        name: "EXAMPLE.test",
        verified: true,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        mailbox: TARGET,
        owner: None,
        max_aliases: 3,
        verified_domains: &[
            DOMAIN,
            Domain {
                name: "branch.test",
                ..DOMAIN
            },
        ],
        primary: "SMTP:Primary@example.test",
        aliases: &["smtp:Old@example.test"],
        other_addresses: &[
            Claim {
                mailbox: OTHER,
                address: "SMTP:Other@example.test",
            },
            Claim {
                mailbox: OTHER,
                address: "smtp:Taken@branch.test",
            },
        ],
    };

    #[test]
    fn scope_and_direct_session_precede_address_checks() {
        let live = Snapshot {
            max_aliases: 0,
            ..LIVE
        };
        for (tenant, mailbox) in [
            (None, TARGET),
            (Some(8), TARGET),
            (
                Some(8),
                Mailbox {
                    tenant_id: 8,
                    ..TARGET
                },
            ),
            (Some(7), OTHER),
            (
                Some(7),
                Mailbox {
                    mailbox_id: 0,
                    ..TARGET
                },
            ),
            (
                Some(0),
                Mailbox {
                    tenant_id: 0,
                    ..TARGET
                },
            ),
        ] {
            assert_eq!(
                check_scope(tenant, mailbox, Some(&live)).err(),
                Some(InvalidScope)
            );
        }
        assert_eq!(check_scope(Some(7), TARGET, None).err(), Some(InvalidScope));
        assert!(check_scope(Some(7), TARGET, Some(&live)).is_ok());
        let actor = ActorId::new(3).expect("positive id");
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn nonowners_cannot_probe_snapshot_presence() {
        let actor = ActorId::new(3).unwrap();
        let own = Snapshot {
            owner: Some(actor),
            ..LIVE
        };
        let other = Snapshot {
            owner: Some(ActorId::new(4).unwrap()),
            ..LIVE
        };
        for live in [None, Some(&LIVE), Some(&other)] {
            assert_eq!(
                check_access(Some(7), actor, Owner, TARGET, live).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            check_access(Some(7), actor, Owner, OTHER, Some(&own)).err(),
            Some(Forbidden)
        );
        assert!(check_access(Some(7), actor, Owner, TARGET, Some(&own)).is_ok());
        assert!(check_access(Some(7), actor, DomainAdmin, TARGET, Some(&other)).is_ok());
    }

    #[test]
    fn mixed_inventory_cannot_supply_authority_or_collisions() {
        let foreign = Mailbox {
            tenant_id: 8,
            ..OTHER
        };
        for mailbox in [
            foreign,
            TARGET,
            Mailbox {
                mailbox_id: -1,
                ..OTHER
            },
        ] {
            let live = Snapshot {
                other_addresses: &[Claim {
                    mailbox,
                    address: "bad",
                }],
                ..LIVE
            };
            assert_eq!(live.check(Owner, &["bad"]).err(), Some(InvalidScope));
        }
        let live = Snapshot {
            verified_domains: &[Domain {
                tenant_id: 8,
                ..DOMAIN
            }],
            ..LIVE
        };
        assert_eq!(live.check(GlobalAdmin, &["bad"]).err(), Some(InvalidScope));
    }

    #[test]
    fn exact_cap_preserves_dots_and_tags_and_counts_only_target_aliases() {
        let plan = LIVE
            .check(
                Owner,
                &["sMtP:First.Last+Tag@EXAMPLE.test", "OLD@branch.test"],
            )
            .expect("within cap");
        assert_eq!(plan.alias_count, 3);
        assert_eq!(
            plan.additions,
            ["first.last+tag@example.test", "old@branch.test"]
        );
        assert_eq!(
            LIVE.check(
                GlobalAdmin,
                &["a@example.test", "b@example.test", "c@example.test"]
            )
            .err(),
            Some(AliasLimit)
        );
        assert_eq!(LIVE.check(Owner, &[]).err(), Some(InvalidAddress));
        for max_aliases in [0, MAX_ALIASES + 1, usize::MAX] {
            let live = Snapshot {
                max_aliases,
                ..LIVE
            };
            assert_eq!(
                live.check(Owner, &["a@example.test"]).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn exact_address_octet_limit_excludes_the_proxy_prefix() {
        let domain = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(62));
        let live = Snapshot {
            verified_domains: &[
                DOMAIN,
                Domain {
                    name: &domain,
                    ..DOMAIN
                },
            ],
            other_addresses: &[],
            ..LIVE
        };
        let valid = format!("smtp:{}@{domain}", "x".repeat(63));
        let too_long = format!("smtp:{}@{domain}", "x".repeat(64));
        assert!(live.check(Owner, &[&valid]).is_ok());
        assert_eq!(live.check(Owner, &[&too_long]).err(), Some(InvalidAddress));
        assert!(!valid_domain(&format!("{}.test", "x".repeat(64))));
    }

    #[test]
    fn no_truncation_at_tenant_or_domain_bounds() {
        let rows = vec![
            Claim {
                mailbox: OTHER,
                address: "x@example.test"
            };
            MAX_TENANT_ADDRESSES
        ];
        let live = Snapshot {
            other_addresses: &rows,
            ..LIVE
        };
        assert_eq!(
            live.check(Owner, &["a@example.test"]).err(),
            Some(TenantLimit)
        );
        for verified_domains in [&[][..], &[DOMAIN; MAX_DOMAINS + 1][..]] {
            let live = Snapshot {
                verified_domains,
                ..LIVE
            };
            assert_eq!(
                live.check(Owner, &["a@example.test"]).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn all_collision_sources_have_the_same_address_free_denial() {
        for alias in [
            "PRIMARY@example.test",
            "SMTP:old@EXAMPLE.TEST",
            "Other@example.test",
            "sMtP:TAKEN@BRANCH.test",
            "smtp:FRESH@example.test",
        ] {
            let result = LIVE.check(GlobalAdmin, &["fresh@example.test", alias]);
            assert_eq!(result.err(), Some(DuplicateAddress));
        }
        let live = Snapshot {
            aliases: &["taken@branch.test"],
            ..LIVE
        };
        assert_eq!(
            live.check(Owner, &["fresh@example.test"]).err(),
            Some(DuplicateAddress)
        );
        let live = Snapshot {
            aliases: &["bad"],
            ..LIVE
        };
        assert_eq!(
            live.check(Owner, &["fresh@example.test"]).err(),
            Some(InvalidAddress)
        );
    }

    #[test]
    fn reserved_override_still_honors_domain_scope_and_uniqueness() {
        for local in [
            "PostMaster",
            "ABUSE",
            "noReply",
            "no-reply",
            "Mailer-Daemon",
            "abuse+tag",
        ] {
            let address = format!("smtp:{local}@EXAMPLE.test");
            assert_eq!(
                LIVE.check(Owner, &[&address]).err(),
                Some(ReservedLocalPart)
            );
            assert!(LIVE.check(DomainAdmin, &[&address]).is_ok());
        }
        assert!(LIVE.check(Owner, &["postmaster2@example.test"]).is_ok());
        let reserved = "postmaster@branch.test";
        assert_eq!(LIVE.check(DomainAdmin, &[reserved]).err(), Some(Forbidden));
        assert!(LIVE.check(GlobalAdmin, &[reserved]).is_ok());
        let live = Snapshot {
            aliases: &[reserved],
            ..LIVE
        };
        assert_eq!(
            live.check(GlobalAdmin, &[reserved]).err(),
            Some(DuplicateAddress)
        );
    }

    #[test]
    fn only_exact_verified_dns_names_are_admitted() {
        for address in [
            "x@sub.example.test",
            "x@example.test.evil",
            "x@elsewhere.test",
        ] {
            assert_eq!(
                LIVE.check(GlobalAdmin, &[address]).err(),
                Some(UnverifiedDomain)
            );
        }
        for extra in [
            Domain {
                name: "example.test",
                ..DOMAIN
            },
            Domain {
                name: "branch.test",
                verified: false,
                ..DOMAIN
            },
        ] {
            let live = Snapshot {
                verified_domains: &[DOMAIN, extra],
                other_addresses: &[],
                ..LIVE
            };
            assert_eq!(
                live.check(GlobalAdmin, &["x@example.test"]).err(),
                Some(InvalidPolicy)
            );
        }
        assert!(valid_domain("xn--bcher-kva.test"));
        for name in [
            "localhost",
            ".test",
            "example..test",
            "example.test.",
            "bad-.test",
            "8.8.8.8",
            "0x08080808",
            "0x8.0x80808",
            "8.0X",
            "010.010.010.010",
            "[::1]",
            "xn--a.test",
            "x.xn--a.test",
            "a.test:80",
            "a.test\t",
            "a%2etest",
        ] {
            assert!(!valid_domain(name), "{name}");
        }
    }

    #[test]
    fn reject_controls_hidden_characters_and_unsupported_proxies() {
        for raw in [
            " x@example.test",
            "x@example.test ",
            "x..y@example.test",
            "x.@example.test",
            "@example.test",
            "x@@example.test",
            "x@",
            "x",
            "x y@example.test",
            "X500:x@example.test",
            "smtp:smtp:x@example.test",
            "X <x@example.test>",
        ] {
            assert_eq!(LIVE.check(Owner, &[raw]).err(), Some(InvalidAddress));
        }
        for c in [
            '\t',
            '\r',
            '\n',
            '\0',
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            for address in [format!("x{c}@example.test"), format!("x@example{c}.test")] {
                assert_eq!(LIVE.check(Owner, &[&address]).err(), Some(InvalidAddress));
            }
        }
        let address = |n| format!("smtp:{}@example.test", "x".repeat(n));
        assert!(LIVE.check(Owner, &[&address(64)]).is_ok());
        assert_eq!(
            LIVE.check(Owner, &[&address(65)]).err(),
            Some(InvalidAddress)
        );
    }
}
