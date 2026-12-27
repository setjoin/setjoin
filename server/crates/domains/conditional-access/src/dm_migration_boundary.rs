//! Offline DM migration preflight (H12). Supply complete thread snapshots at
//! one checkpoint, with stable local IDs and organization-scoped user IDs.
//! The host supplies the local organization and trusted mappings independently
//! of the import. Success does not grant access or write messages.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadKind {
    OneToOneDm,
    GroupDm,
    Federated,
    PublicChannel,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Participant<'a> {
    pub org: &'a str,
    pub user: &'a str,
}

#[derive(Clone, Copy)]
pub struct Thread<'a> {
    pub id: &'a str,
    pub kind: ThreadKind,
    pub participants: &'a [Participant<'a>],
    pub message_count: u64,
}

#[derive(Clone, Copy)]
pub struct ThreadMigration<'a> {
    pub source: Thread<'a>,
    pub destination: Thread<'a>,
}

/// Exact source-to-destination bindings for this migration. Even unchanged
/// external IDs require independent verification. Both maps default to empty.
#[derive(Default)]
pub struct ExternalMappings<'a> {
    pub allowed_orgs: BTreeMap<&'a str, &'a str>,
    pub verified_identities: BTreeMap<Participant<'a>, Participant<'a>>,
}

impl ExternalMappings<'_> {
    fn validate(&self, local_org: &str) -> Result<(), Denial> {
        let mut target_orgs = BTreeSet::new();
        for (&from, &to) in &self.allowed_orgs {
            check_id(from)?;
            check_id(to)?;
            if from == local_org || to == local_org || !target_orgs.insert(to) {
                return Err(Denial::ExternalOrgNotAllowed);
            }
        }

        // Check uniqueness across threads, including users who never shared a DM.
        let mut target_users = BTreeSet::new();
        for (from, to) in &self.verified_identities {
            check_id(from.user)?;
            check_id(to.user)?;
            if self.allowed_orgs.get(from.org) != Some(&to.org) {
                return Err(Denial::ExternalOrgNotAllowed);
            }
            if !target_users.insert(to) {
                return Err(Denial::UnverifiedIdentity);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidId,
    DuplicateThread,
    PublicChannel,
    ThreadKindMismatch,
    InvalidParticipants,
    ExternalOrgNotAllowed,
    UnverifiedIdentity,
    ParticipantMismatch,
    MessageCountMismatch,
    MessageCountOverflow,
}

/// Verify a complete batch and return its exact message total. A source may
/// appear only once and destinations cannot be shared, even by identical DMs.
pub fn verify_migration(
    local_org: &str,
    mappings: &ExternalMappings<'_>,
    migrations: &[ThreadMigration<'_>],
) -> Result<u64, Denial> {
    check_id(local_org)?;
    mappings.validate(local_org)?;

    let mut sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut total = 0_u64;
    for migration in migrations {
        let source = migration.source;
        let destination = migration.destination;
        check_id(source.id)?;
        check_id(destination.id)?;
        if !sources.insert(source.id) || !destinations.insert(destination.id) {
            return Err(Denial::DuplicateThread);
        }
        verify_audience(local_org, mappings, source, destination)?;
        if source.message_count != destination.message_count {
            return Err(Denial::MessageCountMismatch);
        }
        total = total
            .checked_add(source.message_count)
            .ok_or(Denial::MessageCountOverflow)?;
    }
    Ok(total)
}

fn check_id(id: &str) -> Result<(), Denial> {
    if id.is_empty() || id.trim() != id || id.chars().any(char::is_control) {
        return Err(Denial::InvalidId);
    }
    Ok(())
}

fn verify_audience(
    local_org: &str,
    mappings: &ExternalMappings<'_>,
    source: Thread<'_>,
    destination: Thread<'_>,
) -> Result<(), Denial> {
    if destination.kind == ThreadKind::PublicChannel {
        return Err(Denial::PublicChannel);
    }
    let members = source.participants;
    let has_local = members.iter().any(|p| p.org == local_org);
    let has_external = members.iter().any(|p| p.org != local_org);
    let valid = match source.kind {
        ThreadKind::OneToOneDm => members.len() == 2 && !has_external,
        ThreadKind::GroupDm => members.len() >= 3 && !has_external,
        ThreadKind::Federated => has_local && has_external,
        ThreadKind::PublicChannel => return Err(Denial::PublicChannel),
    };
    if source.kind != destination.kind {
        return Err(Denial::ThreadKindMismatch);
    }
    if !valid {
        return Err(Denial::InvalidParticipants);
    }

    // Insert and consume each identity exactly once, regardless of row order.
    let mut expected = BTreeSet::new();
    for &member in members {
        check_id(member.user)?;
        let target = if member.org == local_org {
            member
        } else {
            if !mappings.allowed_orgs.contains_key(member.org) {
                return Err(Denial::ExternalOrgNotAllowed);
            }
            *mappings
                .verified_identities
                .get(&member)
                .ok_or(Denial::UnverifiedIdentity)?
        };
        if !expected.insert(target) {
            return Err(Denial::InvalidParticipants);
        }
    }
    if destination.participants.len() != members.len()
        || !destination.participants.iter().all(|p| expected.remove(p))
    {
        return Err(Denial::ParticipantMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ThreadKind::*;

    const ALICE: Participant<'static> = Participant {
        org: "home",
        user: "a",
    };
    const BOB: Participant<'static> = Participant {
        org: "home",
        user: "b",
    };
    const CAROL: Participant<'static> = Participant {
        org: "home",
        user: "c",
    };
    const PEER: Participant<'static> = Participant {
        org: "peer",
        user: "a",
    };
    const MAPPED: Participant<'static> = Participant {
        org: "partner",
        user: "z",
    };

    fn migration(
        kind: ThreadKind,
        before: &'static [Participant<'static>],
        after: &'static [Participant<'static>],
    ) -> ThreadMigration<'static> {
        let source = Thread {
            id: "src",
            kind,
            participants: before,
            message_count: 7,
        };
        ThreadMigration {
            source,
            destination: Thread {
                id: "dst",
                participants: after,
                ..source
            },
        }
    }

    fn federated() -> ThreadMigration<'static> {
        migration(Federated, &[ALICE, PEER], &[MAPPED, ALICE])
    }

    fn approved() -> ExternalMappings<'static> {
        ExternalMappings {
            allowed_orgs: BTreeMap::from([("peer", "partner")]),
            verified_identities: BTreeMap::from([(PEER, MAPPED)]),
        }
    }

    fn verify_local(batch: &[ThreadMigration<'_>]) -> Result<u64, Denial> {
        verify_migration("home", &ExternalMappings::default(), batch)
    }

    #[test]
    fn external_threads_default_deny_even_for_unchanged_ids() {
        let unchanged = migration(Federated, &[ALICE, PEER], &[ALICE, PEER]);
        assert_eq!(
            verify_local(&[unchanged]),
            Err(Denial::ExternalOrgNotAllowed)
        );
        let mut policy = ExternalMappings::default();
        policy.allowed_orgs.insert("peer", "peer");
        assert_eq!(
            verify_migration("home", &policy, &[unchanged]),
            Err(Denial::UnverifiedIdentity)
        );
    }

    #[test]
    fn federation_requires_both_the_exact_org_pair_and_verified_user() {
        let mut policy = approved();
        assert_eq!(verify_migration("home", &policy, &[federated()]), Ok(7));
        for wrong_org in ["home", "other"] {
            policy.allowed_orgs.insert("peer", wrong_org);
            assert_eq!(
                verify_migration("home", &policy, &[federated()]),
                Err(Denial::ExternalOrgNotAllowed)
            );
        }
        policy = approved();
        policy.verified_identities.clear();
        assert_eq!(
            verify_migration("home", &policy, &[federated()]),
            Err(Denial::UnverifiedIdentity)
        );
    }

    #[test]
    fn external_accounts_cannot_collapse_into_one_identity() {
        let mut policy = approved();
        policy
            .verified_identities
            .insert(Participant { user: "b", ..PEER }, MAPPED);
        assert_eq!(
            verify_migration("home", &policy, &[federated()]),
            Err(Denial::UnverifiedIdentity)
        );
    }

    #[test]
    fn each_external_member_must_match_the_verified_destination() {
        const OTHER: Participant<'static> = Participant {
            org: "other",
            ..PEER
        };
        let mut dm = federated();
        dm.destination.participants = &[ALICE, OTHER];
        assert_eq!(
            verify_migration("home", &approved(), &[dm]),
            Err(Denial::ParticipantMismatch)
        );
        dm.source.participants = &[ALICE, PEER, OTHER];
        dm.destination.participants = &[ALICE, MAPPED, OTHER];
        assert_eq!(
            verify_migration("home", &approved(), &[dm]),
            Err(Denial::ExternalOrgNotAllowed)
        );
    }

    #[test]
    fn private_threads_cannot_be_promoted_or_federated() {
        for mut dm in [
            migration(OneToOneDm, &[ALICE, BOB], &[BOB, ALICE]),
            migration(GroupDm, &[ALICE, BOB, CAROL], &[CAROL, ALICE, BOB]),
        ] {
            assert_eq!(verify_local(&[dm]), Ok(7));
            dm.destination.kind = PublicChannel;
            assert_eq!(verify_local(&[dm]), Err(Denial::PublicChannel));
            dm.destination.kind = Federated;
            assert_eq!(verify_local(&[dm]), Err(Denial::ThreadKindMismatch));
        }
    }

    #[test]
    fn labels_cannot_hide_external_members_or_invent_federation() {
        for dm in [
            migration(OneToOneDm, &[ALICE, PEER], &[ALICE, MAPPED]),
            migration(Federated, &[ALICE, BOB], &[ALICE, BOB]),
            migration(OneToOneDm, &[ALICE, ALICE], &[ALICE, ALICE]),
            migration(GroupDm, &[ALICE, BOB], &[ALICE, BOB]),
        ] {
            assert_eq!(
                verify_migration("home", &approved(), &[dm]),
                Err(Denial::InvalidParticipants)
            );
        }
    }

    #[test]
    fn rejects_substituted_missing_extra_or_duplicate_members() {
        let mut dm = migration(OneToOneDm, &[ALICE, BOB], &[ALICE, CAROL]);
        assert_eq!(verify_local(&[dm]), Err(Denial::ParticipantMismatch));
        dm.destination.participants = &[ALICE];
        assert_eq!(verify_local(&[dm]), Err(Denial::ParticipantMismatch));
        dm.destination.participants = &[ALICE, BOB, CAROL];
        assert_eq!(verify_local(&[dm]), Err(Denial::ParticipantMismatch));
        dm.destination.participants = &[ALICE, ALICE];
        assert_eq!(verify_local(&[dm]), Err(Denial::ParticipantMismatch));
    }

    #[test]
    fn reconciles_each_thread_before_adding_checked_totals() {
        let mut first = migration(OneToOneDm, &[ALICE, BOB], &[ALICE, BOB]);
        let mut second = first;
        second.source.id = "another";
        assert_eq!(verify_local(&[first, second]), Err(Denial::DuplicateThread));
        second.destination.id = "separate";
        assert_eq!(verify_local(&[first, second]), Ok(14));

        first.destination.message_count = 6;
        second.destination.message_count = 8;
        assert_eq!(
            verify_local(&[first, second]),
            Err(Denial::MessageCountMismatch)
        );
        assert_eq!(verify_local(&[second]), Err(Denial::MessageCountMismatch));

        first.source.message_count = u64::MAX;
        first.destination.message_count = u64::MAX;
        second.destination.message_count = 7;
        assert_eq!(verify_local(&[first]), Ok(u64::MAX));
        assert_eq!(
            verify_local(&[first, second]),
            Err(Denial::MessageCountOverflow)
        );
    }
}
