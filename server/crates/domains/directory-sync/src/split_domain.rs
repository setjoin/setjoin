//! In-memory routing and AD reconciliation for one shared SMTP domain.
//! Wave assignments come from the caller's directory snapshot. Neither routing
//! nor planning performs delivery, directory writes, or network lookups.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingMode {
    ExchangeOnly,
    SetjoinOnly,
    /// Move all assigned waves up to and including this one. Unassigned
    /// recipients stay on Exchange. Lowering the cutoff rolls waves back.
    DualRewrite {
        through_wave: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    ExchangeSeCu1,
    Setjoin,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    pub destination: Destination,
    /// SMTP envelope only. Single-system modes retain the shared address.
    pub envelope_recipient: String,
}

#[derive(Clone, Copy, Debug)]
pub struct DirectoryRecipient<'a> {
    pub address: &'a str,
    pub wave: Option<u32>,
    /// Current AD `targetAddress`. Absence means local Exchange delivery.
    pub target_address: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TargetAddressUpdate {
    /// Canonical, case-insensitive primary SMTP address.
    pub recipient: String,
    /// The writer must recheck this observation before applying the change.
    pub previous: Option<String>,
    /// `None` clears the managed forward on rollback to Exchange.
    pub target_address: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingError {
    InvalidDomain,
    InvalidAddress,
    OutsideSharedDomain,
    HopLimitExceeded,
    DomainCycle,
    DuplicateRecipient,
    UnmanagedTargetAddress,
}

pub struct SplitDomainRouter {
    mode: RoutingMode,
    shared_domain: String,
    exchange_domain: String,
    setjoin_domain: String,
    max_hops: usize,
}

impl SplitDomainRouter {
    /// Each system has a dedicated delivery domain distinct from the shared
    /// domain. Reject ambiguous configurations even before the first wave.
    pub fn new(
        mode: RoutingMode,
        shared_domain: &str,
        exchange_domain: &str,
        setjoin_domain: &str,
        max_hops: usize,
    ) -> Result<Self, RoutingError> {
        let shared_domain = domain(shared_domain)?;
        let exchange_domain = domain(exchange_domain)?;
        let setjoin_domain = domain(setjoin_domain)?;
        if shared_domain == exchange_domain
            || shared_domain == setjoin_domain
            || exchange_domain == setjoin_domain
        {
            return Err(RoutingError::DomainCycle);
        }
        if max_hops == 0 {
            return Err(RoutingError::HopLimitExceeded);
        }
        Ok(Self {
            mode,
            shared_domain,
            exchange_domain,
            setjoin_domain,
            max_hops,
        })
    }

    fn destination(&self, wave: Option<u32>) -> Destination {
        match self.mode {
            RoutingMode::ExchangeOnly => Destination::ExchangeSeCu1,
            RoutingMode::SetjoinOnly => Destination::Setjoin,
            RoutingMode::DualRewrite { through_wave } => {
                if wave.is_some_and(|n| n <= through_wave) {
                    Destination::Setjoin
                } else {
                    Destination::ExchangeSeCu1
                }
            }
        }
    }

    /// Route a known recipient. Supply one domain per completed hop, excluding
    /// the current shared domain. The proposed delivery consumes one more hop.
    pub fn route(
        &self,
        address: &str,
        wave: Option<u32>,
        previous_domains: &[&str],
    ) -> Result<Route, RoutingError> {
        if previous_domains.len() >= self.max_hops {
            return Err(RoutingError::HopLimitExceeded);
        }
        let local = self.local_part(address)?;
        let destination = self.destination(wave);
        let next = match destination {
            Destination::ExchangeSeCu1 => &self.exchange_domain,
            Destination::Setjoin => &self.setjoin_domain,
        };
        let mut visited = BTreeSet::new();
        for hop in previous_domains {
            let hop = domain(hop)?;
            if hop == self.shared_domain || hop == *next || !visited.insert(hop) {
                return Err(RoutingError::DomainCycle);
            }
        }
        let envelope_recipient = match self.mode {
            RoutingMode::DualRewrite { .. } => mailbox(local, next)?,
            RoutingMode::ExchangeOnly | RoutingMode::SetjoinOnly => address.to_owned(),
        };
        Ok(Route {
            destination,
            envelope_recipient,
        })
    }

    /// Return only changes, sorted by primary address. Exchange delivers
    /// locally for its own users and forwards migrated users to Setjoin, even
    /// after cutover while Exchange still receives mail. Abort the whole plan
    /// on duplicate identities or forwards outside this mapping.
    pub fn plan_target_address_updates(
        &self,
        recipients: &[DirectoryRecipient<'_>],
    ) -> Result<Vec<TargetAddressUpdate>, RoutingError> {
        let mut by_address = BTreeMap::new();
        for row in recipients {
            let local = self.local_part(row.address)?;
            let recipient = row.address.to_ascii_lowercase();
            if by_address.insert(recipient, (local, row)).is_some() {
                return Err(RoutingError::DuplicateRecipient);
            }
        }

        let mut updates = Vec::new();
        for (recipient, (local, row)) in by_address {
            let forward = self.destination(row.wave) == Destination::Setjoin;
            if !forward && row.target_address.is_none() {
                continue;
            }
            // Lowercase smtp avoids promoting the routing alias to primary.
            let target = format!(
                "smtp:{}",
                mailbox(local, &self.setjoin_domain)?.to_ascii_lowercase()
            );
            if let Some(current) = row.target_address {
                if !current.eq_ignore_ascii_case(&target) {
                    return Err(RoutingError::UnmanagedTargetAddress);
                }
                if forward {
                    continue;
                }
            }
            updates.push(TargetAddressUpdate {
                recipient,
                previous: row.target_address.map(str::to_owned),
                target_address: forward.then_some(target),
            });
        }
        Ok(updates)
    }

    /// Only ASCII dot-atom directory addresses are eligible for rewriting.
    fn local_part<'a>(&self, address: &'a str) -> Result<&'a str, RoutingError> {
        let (local, host) = address
            .split_once('@')
            .ok_or(RoutingError::InvalidAddress)?;
        if address.len() > 254
            || local.len() > 64
            || local.split('.').any(|part| part.is_empty())
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
        {
            return Err(RoutingError::InvalidAddress);
        }
        if domain(host)? != self.shared_domain {
            return Err(RoutingError::OutsideSharedDomain);
        }
        Ok(local)
    }
}

fn mailbox(local: &str, host: &str) -> Result<String, RoutingError> {
    if local.len() + 1 + host.len() > 254 {
        return Err(RoutingError::InvalidAddress);
    }
    Ok(format!("{local}@{host}"))
}

fn domain(host: &str) -> Result<String, RoutingError> {
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(RoutingError::InvalidDomain);
    }
    Ok(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Destination::{ExchangeSeCu1, Setjoin};
    use RoutingMode::{DualRewrite, ExchangeOnly, SetjoinOnly};

    const STAGED: RoutingMode = DualRewrite { through_wave: 2 };
    const ADDRESS: &str = "Ada.L+tag@Example.org";

    fn router(mode: RoutingMode) -> SplitDomainRouter {
        SplitDomainRouter::new(mode, "EXAMPLE.org", "ex.example.org", "SJ.example.org", 3).unwrap()
    }

    fn row<'a>(
        address: &'a str,
        wave: Option<u32>,
        target_address: Option<&'a str>,
    ) -> DirectoryRecipient<'a> {
        DirectoryRecipient {
            address,
            wave,
            target_address,
        }
    }

    #[test]
    fn single_system_modes_override_waves_and_keep_the_envelope() {
        for (mode, destination) in [(ExchangeOnly, ExchangeSeCu1), (SetjoinOnly, Setjoin)] {
            for wave in [None, Some(0), Some(u32::MAX)] {
                assert_eq!(
                    router(mode).route(ADDRESS, wave, &[]),
                    Ok(Route {
                        destination,
                        envelope_recipient: ADDRESS.into()
                    })
                );
            }
        }
    }

    #[test]
    fn dual_rewrite_moves_whole_waves_and_preserves_local_part() {
        let staged = router(STAGED);
        for (wave, destination, host) in [
            (Some(1), Setjoin, "sj.example.org"),
            (Some(2), Setjoin, "sj.example.org"),
            (Some(3), ExchangeSeCu1, "ex.example.org"),
            (None, ExchangeSeCu1, "ex.example.org"),
        ] {
            assert_eq!(
                staged.route(ADDRESS, wave, &[]),
                Ok(Route {
                    destination,
                    envelope_recipient: format!("Ada.L+tag@{host}"),
                })
            );
        }
    }

    #[test]
    fn the_next_hop_counts_towards_the_limit() {
        let staged = router(STAGED);
        assert!(staged.route(ADDRESS, None, &["one.org", "two.org"]).is_ok());
        assert_eq!(
            staged.route(ADDRESS, None, &["one.org", "two.org", "three.org"]),
            Err(RoutingError::HopLimitExceeded)
        );
        assert!(matches!(
            SplitDomainRouter::new(STAGED, "a.org", "b.org", "c.org", 0),
            Err(RoutingError::HopLimitExceeded)
        ));
    }

    #[test]
    fn detects_revisiting_the_shared_domain_next_hop_or_an_earlier_relay() {
        for (mode, wave, history) in [
            (STAGED, None, &["EX.example.org"][..]),
            (STAGED, Some(1), &["SJ.EXAMPLE.ORG", "other.org"]),
            (ExchangeOnly, None, &["example.ORG"]),
            (SetjoinOnly, None, &["relay.org", "RELAY.org"]),
        ] {
            assert_eq!(
                router(mode).route(ADDRESS, wave, history),
                Err(RoutingError::DomainCycle)
            );
        }
        assert!(router(STAGED)
            .route(ADDRESS, Some(1), &["ex.example.org"])
            .is_ok());
    }

    #[test]
    fn rejects_collisions_between_any_two_configured_domains() {
        for (shared, ex, sj) in [
            ("a.org", "A.org", "b.org"),
            ("a.org", "b.org", "A.org"),
            ("a.org", "b.org", "B.org"),
        ] {
            assert!(matches!(
                SplitDomainRouter::new(STAGED, shared, ex, sj, 3),
                Err(RoutingError::DomainCycle)
            ));
        }
    }

    #[test]
    fn invalid_domains_cannot_enter_configuration_or_history() {
        for host in [
            "",
            ".org",
            "a..org",
            "a.org.",
            "-a.org",
            "a-.org",
            "a b",
            "a\n",
            &"x".repeat(64),
        ] {
            assert!(matches!(
                SplitDomainRouter::new(STAGED, "a.org", "b.org", host, 3),
                Err(RoutingError::InvalidDomain)
            ));
            assert_eq!(
                router(STAGED).route(ADDRESS, None, &[host]),
                Err(RoutingError::InvalidDomain)
            );
        }
    }

    #[test]
    fn routing_and_planning_reject_bad_or_out_of_scope_addresses() {
        let staged = router(STAGED);
        for address in [
            "ada",
            "@example.org",
            "a@@example.org",
            "a..b@example.org",
            ".a@example.org",
            "a.@example.org",
            "a b@example.org",
            "a\r\nb@example.org",
            "a@example.org.evil",
            "a@sj.example.org",
            &format!("{}@example.org", "a".repeat(65)),
        ] {
            let error = staged.route(address, Some(1), &[]).unwrap_err();
            assert_eq!(
                staged.plan_target_address_updates(&[row(address, Some(1), None)]),
                Err(error)
            );
        }
        assert_eq!(
            staged.route("a@sub.example.org", None, &[]),
            Err(RoutingError::OutsideSharedDomain)
        );
    }

    #[test]
    fn a_rewrite_must_still_fit_an_smtp_mailbox() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.org");
        let staged = SplitDomainRouter::new(STAGED, "example.org", "ex.org", &long, 1).unwrap();
        let address = format!("{label}@example.org");
        assert_eq!(
            staged.route(&address, Some(1), &[]),
            Err(RoutingError::InvalidAddress)
        );
        assert_eq!(
            staged.plan_target_address_updates(&[row(&address, Some(1), None)]),
            Err(RoutingError::InvalidAddress)
        );
    }

    #[test]
    fn plan_is_sorted_order_independent_and_only_contains_deltas() {
        let mut rows = [
            row("Z@example.org", Some(3), Some("SMTP:Z@sj.example.org")),
            row("a@example.org", Some(1), None),
            row("local@example.org", None, None),
            row(
                "done@example.org",
                Some(1),
                Some("SMTP:DONE@SJ.EXAMPLE.ORG"),
            ),
            row(ADDRESS, Some(2), None),
        ];
        let expected = vec![
            TargetAddressUpdate {
                recipient: "a@example.org".into(),
                previous: None,
                target_address: Some("smtp:a@sj.example.org".into()),
            },
            TargetAddressUpdate {
                recipient: "ada.l+tag@example.org".into(),
                previous: None,
                target_address: Some("smtp:ada.l+tag@sj.example.org".into()),
            },
            TargetAddressUpdate {
                recipient: "z@example.org".into(),
                previous: Some("SMTP:Z@sj.example.org".into()),
                target_address: None,
            },
        ];
        let staged = router(STAGED);
        assert_eq!(staged.plan_target_address_updates(&rows).unwrap(), expected);
        rows.reverse();
        assert_eq!(staged.plan_target_address_updates(&rows).unwrap(), expected);
        assert_eq!(staged.plan_target_address_updates(&[]), Ok(vec![]));
    }

    #[test]
    fn cutover_and_rollback_converge_on_replay() {
        let before = row(ADDRESS, None, None);
        let cutover = router(SetjoinOnly);
        let updates = cutover.plan_target_address_updates(&[before]).unwrap();
        assert_eq!(updates.len(), 1);
        let after = row(ADDRESS, None, updates[0].target_address.as_deref());
        assert_eq!(after.target_address, Some("smtp:ada.l+tag@sj.example.org"));
        assert_eq!(cutover.plan_target_address_updates(&[after]), Ok(vec![]));
        let rollback = router(ExchangeOnly);
        let inverse = rollback.plan_target_address_updates(&[after]).unwrap();
        assert_eq!(inverse.len(), 1);
        assert_eq!(inverse[0].previous, updates[0].target_address);
        assert_eq!(inverse[0].target_address, None);
        assert_eq!(rollback.plan_target_address_updates(&[before]), Ok(vec![]));
    }

    #[test]
    fn ambiguous_identities_and_unrelated_forwards_abort_the_plan() {
        let first = row("a@example.org", Some(1), None);
        assert_eq!(
            router(STAGED).plan_target_address_updates(&[first, row("A@EXAMPLE.org", None, None)]),
            Err(RoutingError::DuplicateRecipient)
        );
        for wave in [None, Some(2)] {
            for other in [
                "smtp:b@outside.org",
                "smtp:someone@sj.example.org",
                "smtp:b@example.org",
            ] {
                assert_eq!(
                    router(STAGED).plan_target_address_updates(&[
                        first,
                        row("b@example.org", wave, Some(other))
                    ]),
                    Err(RoutingError::UnmanagedTargetAddress)
                );
            }
        }
    }
}
