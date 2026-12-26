//! Offline Exchange SE CU1 / Setjoin planning for one shared SMTP namespace.
//! The trusted caller supplies a complete inventory of opaque mailbox IDs,
//! expands group grants, resolves aliases and verifies direct connectors.
//! A wave is one atomic cutover batch. Preview only whole, ordered waves.
//! Authorization, parity checks, durable receipts, DNS and I/O stay with the caller.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_MAILBOXES: usize = 50_000;
pub const MAX_DELEGATIONS: usize = 200_000;
/// V022 ceiling. A successful simulation provides no live support evidence.
pub const CLAIM_MAXIMUM: &str = "experimental";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
    FullAccess,
    SendAs,
    SendOnBehalf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delegation {
    pub mailbox: u64,
    pub delegate: u64,
    pub permission: Permission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Site {
    Exchange,
    Setjoin,
}

/// Opaque ID of a direct smart host, scoped to this topology. The caller
/// verifies endpoint identity with TLS and disables MX fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmartHost {
    pub id: u64,
    pub verified_tls_peer: Option<Site>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SplitDelivery {
    /// Zero selects Setjoin from the start. Otherwise Exchange keeps the MX
    /// until this many whole waves have completed.
    pub mx_flip_after: usize,
    pub exchange_to_setjoin: SmartHost,
    pub setjoin_to_exchange: SmartHost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidInventory,
    InvalidWaveSize,
    TooManyDelegations,
    InvalidDelegation,
    AffinityGroupTooLarge,
    InvalidSmartHost,
    InvalidWaveBoundary,
    UnknownMailbox,
    RelayLoop,
    FreeBusyDenied,
    BridgeUnavailable,
    CounterOverflow,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Wave {
    /// One-based within this plan. The caller assigns durable batch IDs.
    pub number: usize,
    pub mailboxes: Vec<u64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct HybridCoexistencePlan {
    waves: Vec<Wave>,
    moves_in: BTreeMap<u64, usize>,
    routing: SplitDelivery,
}

/// Treat shared mailboxes and users identically. A missing grant endpoint
/// blocks the plan, even if the other endpoint has no additional grants.
fn affinity_graph(
    mailboxes: &[u64],
    delegations: &[Delegation],
) -> Result<BTreeMap<u64, Vec<u64>>, PlanError> {
    if mailboxes.is_empty() || mailboxes.len() > MAX_MAILBOXES {
        return Err(PlanError::InvalidInventory);
    }
    if delegations.len() > MAX_DELEGATIONS {
        return Err(PlanError::TooManyDelegations);
    }
    let mut neighbors = BTreeMap::new();
    for &id in mailboxes {
        if id == 0 || neighbors.insert(id, Vec::new()).is_some() {
            return Err(PlanError::InvalidInventory);
        }
    }
    for grant in delegations {
        let (mailbox, delegate) = (grant.mailbox, grant.delegate);
        if mailbox == delegate {
            return Err(PlanError::InvalidDelegation);
        }
        // Every supported right requires co-location in both directions.
        for (a, b) in [(mailbox, delegate), (delegate, mailbox)] {
            neighbors
                .get_mut(&a)
                .ok_or(PlanError::InvalidDelegation)?
                .push(b);
        }
    }
    Ok(neighbors)
}

/// Pack whole groups by lowest mailbox ID into the current wave, starting a
/// new wave when the next group does not fit. Input order and repeated grants
/// cannot change membership. Mailbox and smart host IDs must be nonzero.
pub fn plan(
    mailboxes: &[u64],
    delegations: &[Delegation],
    max_per_wave: usize,
    routing: SplitDelivery,
) -> Result<HybridCoexistencePlan, PlanError> {
    if !(1..=MAX_MAILBOXES).contains(&max_per_wave) {
        return Err(PlanError::InvalidWaveSize);
    }
    let to_setjoin = routing.exchange_to_setjoin;
    let to_exchange = routing.setjoin_to_exchange;
    if to_setjoin.id == 0
        || to_exchange.id == 0
        || to_setjoin.id == to_exchange.id
        || to_setjoin.verified_tls_peer != Some(Site::Setjoin)
        || to_exchange.verified_tls_peer != Some(Site::Exchange)
    {
        return Err(PlanError::InvalidSmartHost);
    }

    // Removing each adjacency list on first visit bounds the iterative
    // traversal even for cycles and parallel edges.
    let mut neighbors = affinity_graph(mailboxes, delegations)?;
    let mut waves = Vec::new();
    let mut wave = Wave {
        number: 1,
        mailboxes: Vec::new(),
    };
    let mut moves_in = BTreeMap::new();
    while let Some((first, mut pending)) = neighbors.pop_first() {
        let mut group = vec![first];
        while let Some(id) = pending.pop() {
            if let Some(edges) = neighbors.remove(&id) {
                if group.len() >= max_per_wave {
                    return Err(PlanError::AffinityGroupTooLarge);
                }
                group.push(id);
                pending.extend(edges);
            }
        }
        let needed = wave
            .mailboxes
            .len()
            .checked_add(group.len())
            .ok_or(PlanError::CounterOverflow)?;
        if needed > max_per_wave {
            let number = wave
                .number
                .checked_add(1)
                .ok_or(PlanError::CounterOverflow)?;
            waves.push(wave);
            wave = Wave {
                number,
                mailboxes: Vec::new(),
            };
        }
        for id in group {
            moves_in.insert(id, wave.number);
            wave.mailboxes.push(id);
        }
    }
    waves.push(wave);
    if routing.mx_flip_after > waves.len() {
        return Err(PlanError::InvalidWaveBoundary);
    }
    for wave in &mut waves {
        wave.mailboxes.sort_unstable();
    }
    Ok(HybridCoexistencePlan {
        waves,
        moves_in,
        routing,
    })
}

impl HybridCoexistencePlan {
    pub fn waves(&self) -> &[Wave] {
        &self.waves
    }

    /// Project the same placement for mail and availability. A projection
    /// neither records completion nor confirms an MX change.
    pub fn after_waves(&self, completed: usize) -> Result<Placement<'_>, PlanError> {
        if completed > self.waves.len() {
            return Err(PlanError::InvalidWaveBoundary);
        }
        Ok(Placement {
            plan: self,
            completed,
        })
    }

    /// Only aggregates and fixed labels are suitable for logs.
    pub fn summary(&self) -> String {
        format!(
            "EXSE-CU1-ONPREM offline plan mailboxes={} waves={} mxFlipAfter={} admission=unassessed claimMaximum={CLAIM_MAXIMUM}",
            self.moves_in.len(), self.waves.len(), self.routing.mx_flip_after
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingress {
    Mx,
    LocalSubmission(Site),
    /// A message that has already crossed the hybrid boundary.
    FromPeer {
        at: Site,
        host_id: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailRoute {
    Deliver(Site),
    SmartHost { from: Site, to: Site, host_id: u64 },
}

/// Fresh evidence for this requester and target in this placement. A verified
/// bridge requires authenticated, trusted availability-only lookup in that
/// direction. Missing or expired evidence must be supplied as false.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FreeBusyGate {
    pub availability_allowed: bool,
    pub exchange_to_setjoin_verified: bool,
    pub setjoin_to_exchange_verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeBusyRoute {
    Local(Site),
    ExchangeToSetjoin,
    SetjoinToExchange,
}

pub struct Placement<'a> {
    plan: &'a HybridCoexistencePlan,
    completed: usize,
}

impl Placement<'_> {
    pub fn mx(&self) -> Site {
        if self.completed >= self.plan.routing.mx_flip_after {
            Site::Setjoin
        } else {
            Site::Exchange
        }
    }

    pub fn home(&self, mailbox: u64) -> Result<Site, PlanError> {
        let wave = self
            .plan
            .moves_in
            .get(&mailbox)
            .ok_or(PlanError::UnknownMailbox)?;
        Ok(if *wave <= self.completed {
            Site::Setjoin
        } else {
            Site::Exchange
        })
    }

    fn host_to(&self, site: Site) -> u64 {
        match site {
            Site::Exchange => self.plan.routing.setjoin_to_exchange.id,
            Site::Setjoin => self.plan.routing.exchange_to_setjoin.id,
        }
    }

    /// A peer handoff must deliver locally or fail. If the recipient moved
    /// in transit, reject the stale handoff instead of relaying back.
    pub fn mail_route(&self, ingress: Ingress, recipient: u64) -> Result<MailRoute, PlanError> {
        let to = self.home(recipient)?;
        let from = match ingress {
            Ingress::Mx => self.mx(),
            Ingress::LocalSubmission(site) => site,
            Ingress::FromPeer { at, host_id } => {
                if host_id != self.host_to(at) {
                    return Err(PlanError::InvalidSmartHost);
                }
                if at != to {
                    return Err(PlanError::RelayLoop);
                }
                at
            }
        };
        if from == to {
            Ok(MailRoute::Deliver(to))
        } else {
            Ok(MailRoute::SmartHost {
                from,
                to,
                host_id: self.host_to(to),
            })
        }
    }

    /// Unavailable is never interpreted as free. No event details are requested.
    pub fn free_busy(
        &self,
        requester: u64,
        target: u64,
        gate: FreeBusyGate,
    ) -> Result<FreeBusyRoute, PlanError> {
        if !gate.availability_allowed {
            return Err(PlanError::FreeBusyDenied);
        }
        match (self.home(requester)?, self.home(target)?) {
            (Site::Exchange, Site::Setjoin) if gate.exchange_to_setjoin_verified => {
                Ok(FreeBusyRoute::ExchangeToSetjoin)
            }
            (Site::Setjoin, Site::Exchange) if gate.setjoin_to_exchange_verified => {
                Ok(FreeBusyRoute::SetjoinToExchange)
            }
            (from, to) if from == to => Ok(FreeBusyRoute::Local(to)),
            _ => Err(PlanError::BridgeUnavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::{FullAccess, SendAs, SendOnBehalf};
    use Site::{Exchange, Setjoin};

    const ROUTING: SplitDelivery = SplitDelivery {
        mx_flip_after: 1,
        exchange_to_setjoin: SmartHost {
            id: 11,
            verified_tls_peer: Some(Setjoin),
        },
        setjoin_to_exchange: SmartHost {
            id: 22,
            verified_tls_peer: Some(Exchange),
        },
    };

    fn grant(mailbox: u64, delegate: u64, permission: Permission) -> Delegation {
        Delegation {
            mailbox,
            delegate,
            permission,
        }
    }

    #[test]
    fn shared_mailboxes_join_transitively_and_ignore_input_order() -> Result<(), PlanError> {
        let mut ids = [50, 2, 20, 1, 40, 3, 30];
        let mut grants = [
            grant(50, 2, FullAccess),
            grant(50, 20, SendAs),
            grant(40, 20, FullAccess),
            grant(40, 20, SendAs),
            grant(30, 3, SendOnBehalf),
        ];
        let p = plan(&ids, &grants, 4, ROUTING)?;
        assert_eq!(
            p.waves(),
            &[
                Wave {
                    number: 1,
                    mailboxes: vec![1]
                },
                Wave {
                    number: 2,
                    mailboxes: vec![2, 20, 40, 50]
                },
                Wave {
                    number: 3,
                    mailboxes: vec![3, 30]
                },
            ]
        );
        ids.reverse();
        grants.reverse();
        assert_eq!(plan(&ids, &grants, 4, ROUTING)?, p);
        assert_eq!(
            plan(&ids, &grants, 3, ROUTING),
            Err(PlanError::AffinityGroupTooLarge)
        );
        Ok(())
    }

    #[test]
    fn cycles_and_repeated_grants_count_each_mailbox_once() -> Result<(), PlanError> {
        let grants = [
            grant(2, 1, SendAs),
            grant(2, 1, SendAs),
            grant(3, 2, FullAccess),
            grant(1, 3, SendAs),
        ];
        let p = plan(&[4, 1, 2, 3, 5], &grants, 4, ROUTING)?;
        assert_eq!(p.waves().len(), 2);
        assert_eq!(p.waves()[0].mailboxes, [1, 2, 3, 4]);
        assert_eq!(p.waves()[1].mailboxes, [5]);
        Ok(())
    }

    #[test]
    fn invalid_or_unbounded_inputs_fail_before_scheduling() {
        for ids in [&[][..], &[0], &[1, 1], &vec![1; MAX_MAILBOXES + 1]] {
            assert_eq!(plan(ids, &[], 1, ROUTING), Err(PlanError::InvalidInventory));
        }
        for size in [0, MAX_MAILBOXES + 1, usize::MAX] {
            assert_eq!(
                plan(&[1], &[], size, ROUTING),
                Err(PlanError::InvalidWaveSize)
            );
        }
        for edge in [
            grant(1, 1, SendAs),
            grant(1, 3, FullAccess),
            grant(3, 1, SendAs),
        ] {
            assert_eq!(
                plan(&[1, 2], &[edge], 2, ROUTING),
                Err(PlanError::InvalidDelegation)
            );
        }
        let grants = vec![grant(1, 2, FullAccess); MAX_DELEGATIONS + 1];
        assert_eq!(
            plan(&[1, 2], &grants, 2, ROUTING),
            Err(PlanError::TooManyDelegations)
        );
        let late = SplitDelivery {
            mx_flip_after: 2,
            ..ROUTING
        };
        assert_eq!(
            plan(&[1], &[], 1, late),
            Err(PlanError::InvalidWaveBoundary)
        );
    }

    #[test]
    fn long_chain_at_the_inventory_limit_is_one_atomic_wave() -> Result<(), PlanError> {
        let ids: Vec<_> = (1..=MAX_MAILBOXES as u64).collect();
        let grants: Vec<_> = ids
            .windows(2)
            .map(|pair| grant(pair[0], pair[1], SendAs))
            .collect();
        let p = plan(&ids, &grants, MAX_MAILBOXES, ROUTING)?;
        assert_eq!(p.waves().len(), 1);
        assert_eq!(p.waves()[0].mailboxes, ids);
        Ok(())
    }

    #[test]
    fn ambiguous_unverified_and_self_targeting_hosts_are_rejected() {
        for host in [
            SmartHost {
                id: 0,
                ..ROUTING.exchange_to_setjoin
            },
            SmartHost {
                id: 22,
                ..ROUTING.exchange_to_setjoin
            },
            SmartHost {
                verified_tls_peer: None,
                ..ROUTING.exchange_to_setjoin
            },
            SmartHost {
                verified_tls_peer: Some(Exchange),
                ..ROUTING.exchange_to_setjoin
            },
        ] {
            let bad = SplitDelivery {
                exchange_to_setjoin: host,
                ..ROUTING
            };
            assert_eq!(plan(&[1], &[], 1, bad), Err(PlanError::InvalidSmartHost));
        }
        for peer in [None, Some(Setjoin)] {
            let mut bad = ROUTING;
            bad.setjoin_to_exchange.verified_tls_peer = peer;
            assert_eq!(plan(&[1], &[], 1, bad), Err(PlanError::InvalidSmartHost));
        }
    }

    #[test]
    fn mx_and_both_submission_sites_reach_only_the_owner_in_at_most_one_hop(
    ) -> Result<(), PlanError> {
        for flip in 0..=2 {
            let routing = SplitDelivery {
                mx_flip_after: flip,
                ..ROUTING
            };
            let p = plan(&[1, 2], &[], 1, routing)?;
            assert!(matches!(
                p.after_waves(3),
                Err(PlanError::InvalidWaveBoundary)
            ));
            for (completed, owners) in [
                [Exchange, Exchange],
                [Setjoin, Exchange],
                [Setjoin, Setjoin],
            ]
            .into_iter()
            .enumerate()
            {
                let view = p.after_waves(completed)?;
                let mx = if completed < flip { Exchange } else { Setjoin };
                assert_eq!(view.mx(), mx);
                for (id, owner) in [1, 2].into_iter().zip(owners) {
                    for (ingress, from) in [
                        (Ingress::Mx, mx),
                        (Ingress::LocalSubmission(Exchange), Exchange),
                        (Ingress::LocalSubmission(Setjoin), Setjoin),
                    ] {
                        let route = view.mail_route(ingress, id)?;
                        if from == owner {
                            assert_eq!(route, MailRoute::Deliver(owner));
                        } else {
                            let host_id = if owner == Setjoin { 11 } else { 22 };
                            assert_eq!(
                                route,
                                MailRoute::SmartHost {
                                    from,
                                    to: owner,
                                    host_id
                                }
                            );
                            let hop = Ingress::FromPeer { at: owner, host_id };
                            assert_eq!(view.mail_route(hop, id)?, MailRoute::Deliver(owner));
                        }
                    }
                }
                assert_eq!(
                    view.mail_route(Ingress::Mx, 3),
                    Err(PlanError::UnknownMailbox)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn stale_delivery_cannot_bounce_back_across_the_bridge() -> Result<(), PlanError> {
        let p = plan(&[1, 2], &[], 1, ROUTING)?;
        let hop = Ingress::FromPeer {
            at: Exchange,
            host_id: 22,
        };
        assert_eq!(
            p.after_waves(1)?.mail_route(hop, 2)?,
            MailRoute::Deliver(Exchange)
        );
        assert_eq!(
            p.after_waves(2)?.mail_route(hop, 2),
            Err(PlanError::RelayLoop)
        );
        let wrong_host = Ingress::FromPeer {
            at: Exchange,
            host_id: 11,
        };
        assert_eq!(
            p.after_waves(1)?.mail_route(wrong_host, 2),
            Err(PlanError::InvalidSmartHost)
        );
        Ok(())
    }

    #[test]
    fn availability_requires_permission_and_the_exact_bridge_direction() -> Result<(), PlanError> {
        let p = plan(&[1, 2], &[], 1, ROUTING)?;
        let local = FreeBusyGate {
            availability_allowed: true,
            ..FreeBusyGate::default()
        };
        let forward = FreeBusyGate {
            exchange_to_setjoin_verified: true,
            ..local
        };
        let reverse = FreeBusyGate {
            setjoin_to_exchange_verified: true,
            ..local
        };
        let denied = FreeBusyGate {
            availability_allowed: false,
            ..forward
        };
        let split = p.after_waves(1)?;
        assert_eq!(
            p.after_waves(0)?.free_busy(2, 1, local)?,
            FreeBusyRoute::Local(Exchange)
        );
        assert_eq!(
            p.after_waves(0)?.free_busy(2, 1, denied),
            Err(PlanError::FreeBusyDenied)
        );
        assert_eq!(
            split.free_busy(2, 1, denied),
            Err(PlanError::FreeBusyDenied)
        );
        assert_eq!(
            split.free_busy(2, 1, forward)?,
            FreeBusyRoute::ExchangeToSetjoin
        );
        assert_eq!(
            split.free_busy(1, 2, reverse)?,
            FreeBusyRoute::SetjoinToExchange
        );
        assert_eq!(
            split.free_busy(2, 1, reverse),
            Err(PlanError::BridgeUnavailable)
        );
        assert_eq!(
            split.free_busy(1, 2, forward),
            Err(PlanError::BridgeUnavailable)
        );
        assert_eq!(
            split.free_busy(2, 1, local),
            Err(PlanError::BridgeUnavailable)
        );
        assert_eq!(
            split.free_busy(2, 3, forward),
            Err(PlanError::UnknownMailbox)
        );
        assert_eq!(
            split.free_busy(3, 1, forward),
            Err(PlanError::UnknownMailbox)
        );
        assert_eq!(
            p.after_waves(2)?.free_busy(2, 1, local)?,
            FreeBusyRoute::Local(Setjoin)
        );
        Ok(())
    }

    #[test]
    fn even_a_complete_plan_is_unassessed_and_logs_only_aggregates() -> Result<(), PlanError> {
        let p = plan(&[123456, 987654], &[], 2, ROUTING)?;
        assert_eq!(p.summary(), "EXSE-CU1-ONPREM offline plan mailboxes=2 waves=1 mxFlipAfter=1 admission=unassessed claimMaximum=experimental");
        Ok(())
    }
}
