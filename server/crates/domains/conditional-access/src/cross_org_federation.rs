//! G18 (#1189) offline model of one bilateral relationship. No transport,
//! account provisioning, deletion or runtime authorization.
//!
//! The host supplies verified admin policies, fresh consent and membership
//! independently of the proposal. Use stable organization-scoped IDs, never
//! display names. Each item ID names one immutable disclosure to one recipient.
//! Start a fresh generation after a stop or policy change.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_TRANSFERS: usize = 1024;

/// Directional view of a relationship. Both sides agree on the generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub org: i64,
    pub partner: i64,
    pub generation: u64,
}

impl Scope {
    fn reversed(self) -> Self {
        Self {
            org: self.partner,
            partner: self.org,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Permissions {
    pub external_identities: bool,
    pub messages: bool,
    pub files: bool,
    pub shared_channels: bool,
    pub native_federation: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartnerPolicy {
    pub scope: Scope,
    pub enabled: bool,
    pub permissions: Permissions,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Guest,
    ExternalIdentity,
    SharedChannel { owner: i64, channel: i64 },
    NativeFederation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Content {
    Identity,
    Message,
    File,
}

/// Sender belongs to scope.org, recipient to scope.partner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub scope: Scope,
    pub sender: i64,
    pub recipient: i64,
    pub route: Route,
    pub content: Content,
    pub item: i64,
    pub create_local_account: bool,
}

/// Current permission for this pair to see each other in the named channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelMembership {
    pub scope: Scope,
    pub owner: i64,
    pub channel: i64,
    pub sender: i64,
    pub recipient: i64,
}

/// Supplied by the trusted host at the time of each simulated disclosure.
pub struct Approval {
    pub consent: Transfer,
    pub membership: Option<ChannelMembership>,
}

/// Unique within a relationship generation, including reverse traffic.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CopyId {
    pub origin: i64,
    pub item: i64,
}

impl Transfer {
    pub fn copy_id(&self) -> CopyId {
        CopyId {
            origin: self.scope.org,
            item: self.item,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Retained,
    Deleted,
}

/// One organization's complete account of its own copies.
#[derive(Clone, Copy)]
pub struct Report<'a> {
    pub scope: Scope,
    pub copies: &'a [(CopyId, Disposition)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Comparison {
    pub transfer: Transfer,
    pub local: Disposition,
    pub partner: Disposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Disabled,
    InvalidId,
    GuestRequiresSeparateAdmission,
    LocalAccountCreation,
    PolicyDenied,
    MissingConsent,
    MembershipMismatch,
    DuplicateItem,
    Capacity,
    Stopped,
    StillActive,
    IncompleteOrConflictingReport,
}

pub struct Relationship {
    local: PartnerPolicy,
    partner: PartnerPolicy,
    stopped: bool,
    transfers: BTreeMap<CopyId, Transfer>,
}

impl Relationship {
    pub fn new(local: PartnerPolicy, partner: PartnerPolicy) -> Result<Self, Denial> {
        let scope = local.scope;
        if scope.org <= 0
            || scope.partner <= 0
            || scope.org == scope.partner
            || scope.generation == 0
            || partner.scope != scope.reversed()
        {
            return Err(Denial::InvalidScope);
        }
        if !local.enabled || !partner.enabled {
            return Err(Denial::Disabled);
        }
        Ok(Self {
            local,
            partner,
            stopped: false,
            transfers: BTreeMap::new(),
        })
    }

    /// Consent covers the exact authenticated sender, recipient, route and item.
    /// No approval or denied transfer is cached for subsequent attempts.
    pub fn record(
        &mut self,
        transfer: Transfer,
        approval: Option<&Approval>,
    ) -> Result<(), Denial> {
        if self.stopped {
            return Err(Denial::Stopped);
        }
        if transfer.scope != self.local.scope && transfer.scope != self.partner.scope {
            return Err(Denial::InvalidScope);
        }
        if transfer.sender <= 0 || transfer.recipient <= 0 || transfer.item <= 0 {
            return Err(Denial::InvalidId);
        }
        if transfer.create_local_account {
            return Err(Denial::LocalAccountCreation);
        }
        let required_membership = match transfer.route {
            Route::Guest => return Err(Denial::GuestRequiresSeparateAdmission),
            Route::SharedChannel { owner, channel } => {
                if owner != transfer.scope.org && owner != transfer.scope.partner {
                    return Err(Denial::InvalidScope);
                }
                if channel <= 0 {
                    return Err(Denial::InvalidId);
                }
                Some(ChannelMembership {
                    scope: transfer.scope,
                    owner,
                    channel,
                    sender: transfer.sender,
                    recipient: transfer.recipient,
                })
            }
            Route::ExternalIdentity | Route::NativeFederation => None,
        };
        for policy in [self.local, self.partner] {
            let permissions = policy.permissions;
            // Even a message or file discloses the participants' identities.
            let content_allowed = match transfer.content {
                Content::Identity => true,
                Content::Message => permissions.messages,
                Content::File => permissions.files,
            };
            let route_allowed = match transfer.route {
                Route::Guest => false,
                Route::ExternalIdentity => true,
                Route::SharedChannel { .. } => permissions.shared_channels,
                Route::NativeFederation => permissions.native_federation,
            };
            if !permissions.external_identities || !content_allowed || !route_allowed {
                return Err(Denial::PolicyDenied);
            }
        }
        let approval = approval.ok_or(Denial::MissingConsent)?;
        if approval.consent != transfer {
            return Err(Denial::MissingConsent);
        }
        if approval.membership != required_membership {
            return Err(Denial::MembershipMismatch);
        }
        let id = transfer.copy_id();
        if self.transfers.contains_key(&id) {
            return Err(Denial::DuplicateItem);
        }
        if self.transfers.len() >= MAX_TRANSFERS {
            return Err(Denial::Capacity);
        }
        self.transfers.insert(id, transfer);
        Ok(())
    }

    /// Terminal for both directions, including previously consented work.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Join both reports by origin and item. Independent outcomes may differ.
    /// Reject missing, extra or repeated copies before returning any rows.
    pub fn reconcile(
        &self,
        local: Report<'_>,
        partner: Report<'_>,
    ) -> Result<Vec<Comparison>, Denial> {
        if !self.stopped {
            return Err(Denial::StillActive);
        }
        if local.scope != self.local.scope || partner.scope != self.partner.scope {
            return Err(Denial::InvalidScope);
        }
        let count = self.transfers.len();
        if local.copies.len() != count || partner.copies.len() != count {
            return Err(Denial::IncompleteOrConflictingReport);
        }
        // Each input is now bounded by MAX_TRANSFERS. A repeated key leaves
        // at least one recorded item missing from that side's map.
        let local: BTreeMap<_, _> = local.copies.iter().copied().collect();
        let partner: BTreeMap<_, _> = partner.copies.iter().copied().collect();
        let mut comparisons = Vec::with_capacity(count);
        for (id, &transfer) in &self.transfers {
            let (Some(&local), Some(&partner)) = (local.get(id), partner.get(id)) else {
                return Err(Denial::IncompleteOrConflictingReport);
            };
            comparisons.push(Comparison {
                transfer,
                local,
                partner,
            });
        }
        Ok(comparisons)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::{Deleted, Retained};

    const LOCAL: PartnerPolicy = PartnerPolicy {
        scope: Scope {
            org: 1,
            partner: 2,
            generation: 3,
        },
        enabled: true,
        permissions: Permissions {
            external_identities: true,
            messages: true,
            files: true,
            shared_channels: true,
            native_federation: true,
        },
    };
    const PEER: PartnerPolicy = PartnerPolicy {
        scope: Scope {
            org: 2,
            partner: 1,
            generation: 3,
        },
        ..LOCAL
    };
    const CHAT: Transfer = Transfer {
        scope: LOCAL.scope,
        sender: 7,
        recipient: 7,
        route: Route::ExternalIdentity,
        content: Content::Message,
        item: 8,
        create_local_account: false,
    };
    const CHANNEL: Transfer = Transfer {
        route: Route::SharedChannel {
            owner: 1,
            channel: 9,
        },
        content: Content::File,
        ..CHAT
    };
    const NATIVE: Transfer = Transfer {
        route: Route::NativeFederation,
        ..CHAT
    };
    const REVERSE: Transfer = Transfer {
        scope: PEER.scope,
        ..CHAT
    };

    const MEMBERSHIP: ChannelMembership = ChannelMembership {
        scope: LOCAL.scope,
        owner: 1,
        channel: 9,
        sender: 7,
        recipient: 7,
    };

    fn approval(consent: Transfer) -> Approval {
        Approval {
            consent,
            membership: (consent.route == CHANNEL.route).then_some(MEMBERSHIP),
        }
    }

    fn record_approved(pair: &mut Relationship, transfer: Transfer) -> Result<(), Denial> {
        pair.record(transfer, Some(&approval(transfer)))
    }

    #[test]
    fn requires_two_enabled_policies_for_the_same_distinct_pair_and_generation() {
        for (org, partner, generation) in [(0, 2, 3), (1, -1, 3), (1, 1, 3), (1, 2, 0)] {
            let scope = Scope {
                org,
                partner,
                generation,
            };
            let local = PartnerPolicy { scope, ..LOCAL };
            let peer = PartnerPolicy {
                scope: scope.reversed(),
                ..PEER
            };
            assert!(matches!(
                Relationship::new(local, peer),
                Err(Denial::InvalidScope)
            ));
        }
        for scope in [
            LOCAL.scope,
            Scope {
                org: 4,
                ..PEER.scope
            },
            Scope {
                generation: 4,
                ..PEER.scope
            },
        ] {
            let peer = PartnerPolicy { scope, ..PEER };
            assert!(matches!(
                Relationship::new(LOCAL, peer),
                Err(Denial::InvalidScope)
            ));
        }
        let off = PartnerPolicy {
            enabled: false,
            ..LOCAL
        };
        assert!(matches!(
            Relationship::new(off, PEER),
            Err(Denial::Disabled)
        ));
        assert!(matches!(
            Relationship::new(PEER, off),
            Err(Denial::Disabled)
        ));
    }

    #[test]
    fn neither_guest_nor_account_provisioning_can_use_external_consent() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        let guest = Transfer {
            route: Route::Guest,
            ..CHAT
        };
        assert_eq!(
            record_approved(&mut relationship, guest),
            Err(Denial::GuestRequiresSeparateAdmission)
        );
        for transfer in [CHAT, CHANNEL, NATIVE, guest] {
            let create = Transfer {
                create_local_account: true,
                ..transfer
            };
            assert_eq!(
                record_approved(&mut relationship, create),
                Err(Denial::LocalAccountCreation)
            );
        }
        record_approved(&mut relationship, CHAT)
    }

    #[test]
    fn either_side_can_restrict_content_identities_and_routes() -> Result<(), Denial> {
        let all = LOCAL.permissions;
        let identity = Transfer {
            content: Content::Identity,
            ..CHAT
        };
        let channel_message = Transfer {
            content: Content::Message,
            ..CHANNEL
        };
        for (permissions, blocked, allowed) in [
            (
                Permissions {
                    messages: false,
                    ..all
                },
                CHAT,
                CHANNEL,
            ),
            (
                Permissions {
                    files: false,
                    ..all
                },
                CHANNEL,
                channel_message,
            ),
            (
                Permissions {
                    shared_channels: false,
                    ..all
                },
                channel_message,
                NATIVE,
            ),
            (
                Permissions {
                    native_federation: false,
                    ..all
                },
                NATIVE,
                CHAT,
            ),
            (
                Permissions {
                    messages: false,
                    files: false,
                    ..all
                },
                CHANNEL,
                identity,
            ),
        ] {
            let restricted = PartnerPolicy {
                permissions,
                ..LOCAL
            };
            for (a, b) in [(restricted, PEER), (PEER, restricted)] {
                let mut relationship = Relationship::new(a, b)?;
                assert_eq!(
                    record_approved(&mut relationship, blocked),
                    Err(Denial::PolicyDenied)
                );
                record_approved(&mut relationship, allowed)?;
            }
        }
        for permissions in [
            Permissions::default(),
            Permissions {
                external_identities: false,
                ..all
            },
        ] {
            let peer = PartnerPolicy {
                permissions,
                ..PEER
            };
            let mut relationship = Relationship::new(LOCAL, peer)?;
            for transfer in [identity, CHAT, CHANNEL, NATIVE, REVERSE] {
                assert_eq!(
                    record_approved(&mut relationship, transfer),
                    Err(Denial::PolicyDenied)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn consent_is_bound_to_the_exact_transfer() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        assert_eq!(
            relationship.record(CHANNEL, None),
            Err(Denial::MissingConsent)
        );
        for transfer in [
            Transfer {
                scope: PEER.scope,
                ..CHANNEL
            },
            Transfer {
                sender: 6,
                ..CHANNEL
            },
            Transfer {
                recipient: 6,
                ..CHANNEL
            },
            Transfer {
                route: Route::SharedChannel {
                    owner: 2,
                    channel: 9,
                },
                ..CHANNEL
            },
            Transfer {
                route: Route::SharedChannel {
                    owner: 1,
                    channel: 10,
                },
                ..CHANNEL
            },
            Transfer {
                route: Route::ExternalIdentity,
                ..CHANNEL
            },
            Transfer {
                route: Route::NativeFederation,
                ..CHANNEL
            },
            Transfer {
                content: Content::Message,
                ..CHANNEL
            },
            Transfer { item: 9, ..CHANNEL },
        ] {
            assert_eq!(
                relationship.record(transfer, Some(&approval(CHANNEL))),
                Err(Denial::MissingConsent)
            );
        }
        record_approved(&mut relationship, CHANNEL)?;
        assert_eq!(
            record_approved(&mut relationship, CHAT),
            Err(Denial::DuplicateItem)
        );
        Ok(())
    }

    #[test]
    fn same_subject_ids_cannot_reuse_another_relationships_consent() -> Result<(), Denial> {
        for (partner, generation) in [(4, 3), (2, 4)] {
            let scope = Scope {
                org: 1,
                partner,
                generation,
            };
            let local = PartnerPolicy { scope, ..LOCAL };
            let peer = PartnerPolicy {
                scope: scope.reversed(),
                ..PEER
            };
            let mut pair = Relationship::new(local, peer)?;
            let current = Transfer { scope, ..CHAT };
            assert_eq!(
                pair.record(current, Some(&approval(CHAT))),
                Err(Denial::MissingConsent)
            );
            record_approved(&mut pair, current)?;
        }
        Ok(())
    }

    #[test]
    fn channel_consent_does_not_replace_current_membership() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        for membership in [
            None,
            Some(ChannelMembership {
                scope: PEER.scope,
                ..MEMBERSHIP
            }),
            Some(ChannelMembership {
                owner: 2,
                ..MEMBERSHIP
            }),
            Some(ChannelMembership {
                channel: 10,
                ..MEMBERSHIP
            }),
            Some(ChannelMembership {
                sender: 4,
                ..MEMBERSHIP
            }),
            Some(ChannelMembership {
                recipient: 4,
                ..MEMBERSHIP
            }),
        ] {
            let evidence = Approval {
                consent: CHANNEL,
                membership,
            };
            assert_eq!(
                relationship.record(CHANNEL, Some(&evidence)),
                Err(Denial::MembershipMismatch)
            );
        }
        record_approved(&mut relationship, CHANNEL)
    }

    #[test]
    fn exact_consent_cannot_override_scope_or_invalid_ids() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        for transfer in [
            Transfer {
                scope: Scope {
                    partner: 4,
                    ..LOCAL.scope
                },
                ..CHAT
            },
            Transfer {
                scope: Scope {
                    generation: 2,
                    ..LOCAL.scope
                },
                ..CHAT
            },
            Transfer {
                route: Route::SharedChannel {
                    owner: 4,
                    channel: 9,
                },
                ..CHAT
            },
        ] {
            assert_eq!(
                record_approved(&mut relationship, transfer),
                Err(Denial::InvalidScope)
            );
        }
        for transfer in [
            Transfer { sender: 0, ..CHAT },
            Transfer {
                recipient: -1,
                ..CHAT
            },
            Transfer { item: 0, ..CHAT },
            Transfer {
                route: Route::SharedChannel {
                    owner: 1,
                    channel: 0,
                },
                ..CHAT
            },
        ] {
            assert_eq!(
                record_approved(&mut relationship, transfer),
                Err(Denial::InvalidId)
            );
        }
        Ok(())
    }

    #[test]
    fn stop_blocks_both_directions_and_preserves_independent_copy_outcomes() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        record_approved(&mut relationship, CHANNEL)?;
        record_approved(&mut relationship, REVERSE)?;
        let a = CHANNEL.copy_id();
        let b = REVERSE.copy_id();
        let left = [(a, Retained), (b, Deleted)];
        let right = [(b, Retained), (a, Deleted)];
        let local = Report {
            scope: LOCAL.scope,
            copies: &left,
        };
        let peer = Report {
            scope: PEER.scope,
            copies: &right,
        };
        assert_eq!(
            relationship.reconcile(local, peer),
            Err(Denial::StillActive)
        );
        relationship.stop();
        relationship.stop();
        for scope in [LOCAL.scope, PEER.scope] {
            let queued = Transfer {
                scope,
                item: 10,
                ..NATIVE
            };
            assert_eq!(
                record_approved(&mut relationship, queued),
                Err(Denial::Stopped)
            );
        }
        assert_eq!(
            relationship.reconcile(local, peer)?,
            vec![
                Comparison {
                    transfer: CHANNEL,
                    local: Retained,
                    partner: Deleted
                },
                Comparison {
                    transfer: REVERSE,
                    local: Deleted,
                    partner: Retained
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn reconciliation_requires_exact_coverage_from_each_side() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        record_approved(&mut relationship, CHAT)?;
        record_approved(&mut relationship, REVERSE)?;
        relationship.stop();
        let a = CHAT.copy_id();
        let b = REVERSE.copy_id();
        let foreign = CopyId { origin: 3, item: 8 };
        let complete = [(a, Retained), (b, Retained)];
        let local = Report {
            scope: LOCAL.scope,
            copies: &complete,
        };
        let peer = Report {
            scope: PEER.scope,
            copies: &complete,
        };
        assert_eq!(
            relationship.reconcile(peer, local),
            Err(Denial::InvalidScope)
        );
        let stale = Scope {
            generation: 1,
            ..PEER.scope
        };
        assert_eq!(
            relationship.reconcile(
                local,
                Report {
                    scope: stale,
                    ..peer
                }
            ),
            Err(Denial::InvalidScope)
        );
        let invalid: [&[(CopyId, Disposition)]; 4] = [
            &[(a, Retained)],
            &[(a, Retained), (a, Deleted)],
            &[(a, Retained), (foreign, Deleted)],
            &[(a, Retained), (b, Deleted), (foreign, Retained)],
        ];
        for copies in invalid {
            assert_eq!(
                relationship.reconcile(Report { copies, ..local }, peer),
                Err(Denial::IncompleteOrConflictingReport)
            );
            assert_eq!(
                relationship.reconcile(local, Report { copies, ..peer }),
                Err(Denial::IncompleteOrConflictingReport)
            );
        }
        Ok(())
    }

    #[test]
    fn capacity_is_exact_and_denials_do_not_use_slots() -> Result<(), Denial> {
        let mut relationship = Relationship::new(LOCAL, PEER)?;
        assert_eq!(relationship.record(CHAT, None), Err(Denial::MissingConsent));
        for item in 1..=i64::try_from(MAX_TRANSFERS).map_err(|_| Denial::Capacity)? {
            let transfer = Transfer { item, ..CHAT };
            record_approved(&mut relationship, transfer)?;
        }
        assert_eq!(
            record_approved(&mut relationship, REVERSE),
            Err(Denial::Capacity)
        );
        Ok(())
    }
}
