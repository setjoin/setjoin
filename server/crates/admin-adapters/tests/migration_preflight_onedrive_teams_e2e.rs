//! Migration inventory and identity review (#1045, #1046, #1047) and Exchange
//! delegate verification (#1563). Only the sealed-principal case needs PostgreSQL.

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_admin_adapters::migration_cutover_verify::{
    verify_property_manifest, EstateBinding, Trustee, VerificationError,
};
use setjoin_admin_identity::migration_identity_disposition as identity;
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    push::PushIdentity,
};
use setjoin_conformance::{
    fixture,
    harness::{request_tx, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_mailboxes::{
    exchange_estate_facts,
    migration_preflight::{
        verify, Blocker, Counts, Denial, Disposition, Evidence, Inventory, ItemKey, Manifest, Mapping,
        Observation, OneDriveState, Scope, SkipReason, SourceItem, TeamsState, Workload,
    },
    permission_migrator::MailboxGrant::{Read, SendAs, SendOnBehalf},
    write_fence::FenceScope,
};
use setjoin_platform::teams_preflight as teams;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;

#[tokio::test]
async fn only_global_pipeline_can_account_for_the_pinned_inventory() -> Result<(), BoxError> {
    let db = Db::for_case("migration-preflight").ok_or("missing conformance database")?;
    let tx = request_tx(db.app_dsn(), 4)?;
    let conn = db.connect().await?;
    let account = fixture::account(&conn, "preflight").await?;
    let name = format!("migration-preflight-{}", account.user);
    let mut role = None;
    let outcome = AssertUnwindSafe(async {
        let id: i64 = conn
            .query_one(
                "INSERT INTO admin_role_groups(name, permissions)
                 VALUES ($1, ARRAY['mail.pipeline']) RETURNING id",
                &[&name],
            )
            .await?
            .get(0);
        role = Some(id);
        conn.execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id) VALUES ($1, $2)",
            &[&account.user, &id],
        )
        .await?;
        let auth = PushIdentity::from_basic(account.user, "preflight@example.test")
            .command_authorization(tx.app_pool())
            .await
            .ok_or("missing fixture mailbox")?;
        let user = tx.mint_user_from_authorized(&auth, "").await?;
        let admin = tx.mint_admin_from_authorized(&auth, "").await?;
        let scope = Scope {
            tenant_id: account.domain,
            owner: ActorId::new(account.user).unwrap(),
            generation: user.generation(),
            manifest_id: 71,
        };
        let cases = inventory_cases(scope);
        let items = cases.map(|(item, _, _)| item);
        let mappings = directory(scope);
        let input = Inventory {
            scope,
            mappings: &mappings,
            items: &items,
        };
        let mut rows = cases.map(|(item, evidence, _)| Observation { item, evidence });
        rows.reverse();
        let manifest = verify(&user, &admin, input, &rows).unwrap();
        assert!(manifest.scope() == scope);
        assert_eq!(
            manifest.targets(),
            &BTreeMap::from([(11, mappings[0].target), (12, mappings[1].target)])
        );
        assert_eq!(
            manifest.counts(),
            Counts {
                eligible: 2,
                skipped: 2,
                unmigratable: 12
            }
        );
        assert_eq!(manifest.entries().len(), items.len());
        for (item, _, expected) in cases {
            let entry = manifest.entries()[&item.key];
            assert_eq!(entry.owner_source_id, item.owner_source_id);
            assert_eq!(entry.disposition, expected);
        }
        check_independent_workloads(&user, &admin, scope);

        // A single workload is incomplete when the pinned inventory includes both.
        for workload in [Workload::OneDrive, Workload::Teams] {
            let partial: Vec<_> = rows
                .iter()
                .copied()
                .filter(|row| row.item.key.workload == workload)
                .collect();
            assert_eq!(
                verify(&user, &admin, input, &partial).unwrap_err(),
                Denial::InventoryMismatch
            );
        }
        assert_same_manifest(&manifest, &verify(&user, &admin, input, &rows).unwrap());
        check_rejections(&user, &admin, input, &rows);

        // Narrow the same live assignment and mint a fresh principal.
        assert_eq!(
            conn.execute(
                "UPDATE admin_role_assignments SET domain_override = $3
                 WHERE user_id = $1 AND role_group_id = $2",
                &[&account.user, &id, &account.domain],
            )
            .await?,
            1
        );
        let scoped = tx.mint_admin_from_authorized(&auth, "").await?;
        assert!(scoped.has_permission("mail.pipeline"));
        assert_eq!(
            verify(&user, &scoped, input, &rows).unwrap_err(),
            Denial::Forbidden
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    // The fixture role owns its assignment via ON DELETE CASCADE.
    let cleanup = if let Some(id) = role {
        conn.execute(
            "DELETE FROM admin_role_groups WHERE id = $1 AND name = $2",
            &[&id, &name],
        )
        .await
    } else {
        Ok(0)
    };
    fixture::remove(&conn, &account).await?;
    assert_eq!(cleanup?, u64::from(role.is_some()));
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn directory(scope: Scope) -> [Mapping<'static>; 2] {
    let first = Mapping {
        scope,
        source_id: 11,
        source_address: "alex@source.example",
        target_tenant_id: scope.tenant_id,
        target: ActorId::new(101).unwrap(),
        target_address: "alex@target.example",
    };
    [
        first,
        Mapping {
            source_id: 12,
            source_address: "alex+ops@source.example",
            target: ActorId::new(102).unwrap(),
            target_address: "alex+ops@target.example",
            ..first
        },
    ]
}

fn inventory_cases(scope: Scope) -> [(SourceItem, Evidence, Disposition); 16] {
    use Blocker::*;
    use Disposition::{Eligible, Skipped, Unmigratable};
    use OneDriveState as Drive;
    use TeamsState as History;

    // Both workloads allocate the same local IDs. Only owners 11 and 12 are mapped.
    let item = |workload, id, owner_source_id| SourceItem {
        scope,
        key: ItemKey { workload, id },
        owner_source_id,
    };
    let drive = |id, owner, state, expected| {
        (
            item(Workload::OneDrive, id, owner),
            Evidence::OneDrive(state),
            expected,
        )
    };
    let teams = |id, owner, state, expected| {
        (
            item(Workload::Teams, id, owner),
            Evidence::Teams(state),
            expected,
        )
    };
    [
        drive(1, 11, Drive::Live, Eligible),
        drive(2, 11, Drive::Deleted, Skipped(SkipReason::Tombstone)),
        drive(3, 11, Drive::Blocked, Unmigratable(DownloadBlocked)),
        drive(
            4,
            11,
            Drive::UnknownProtection,
            Unmigratable(UnknownProtection),
        ),
        drive(
            5,
            11,
            Drive::ExternalLinkReview,
            Unmigratable(ExternalLinkReview),
        ),
        drive(
            6,
            11,
            Drive::RetentionConflict,
            Unmigratable(RetentionConflict),
        ),
        drive(7, 11, Drive::Unsupported, Unmigratable(Unsupported)),
        drive(8, 13, Drive::Live, Unmigratable(UnmappedOwner)),
        teams(1, 12, History::Collected, Eligible),
        teams(
            2,
            12,
            History::VerifiedEmpty,
            Skipped(SkipReason::VerifiedEmpty),
        ),
        teams(3, 12, History::Partial, Unmigratable(PartialHistory)),
        teams(4, 12, History::Unreadable, Unmigratable(Unreadable)),
        teams(5, 12, History::NotCollected, Unmigratable(NotCollected)),
        teams(6, 12, History::RestrictedFile, Unmigratable(RestrictedFile)),
        teams(7, 12, History::Unsupported, Unmigratable(Unsupported)),
        teams(8, 14, History::Collected, Unmigratable(UnmappedOwner)),
    ]
}

fn assert_same_manifest(first: &Manifest, retry: &Manifest) {
    assert!(retry.scope() == first.scope());
    assert_eq!(retry.targets(), first.targets());
    assert_eq!(retry.counts(), first.counts());
    assert_eq!(retry.entries().len(), first.entries().len());
    for (key, entry) in first.entries() {
        let actual = retry.entries()[key];
        assert_eq!(actual.owner_source_id, entry.owner_source_id);
        assert_eq!(actual.disposition, entry.disposition);
    }
}

fn check_independent_workloads(user: &UserPrincipal, admin: &AdminPrincipal, scope: Scope) {
    struct Snapshot {
        mapping: Mapping<'static>,
        items: [SourceItem; 3],
        rows: [Observation; 3],
        expected: [Disposition; 3],
    }

    let [drive, teams] = [
        (72, Workload::OneDrive, 11, 101),
        (73, Workload::Teams, 12, 102),
    ]
    .map(|(manifest_id, workload, source_id, target_id)| {
        let scope = Scope {
            manifest_id,
            ..scope
        };
        let mapping = directory(scope)
            .into_iter()
            .find(|pair| pair.source_id == source_id)
            .unwrap();
        assert_eq!(mapping.target.get(), target_id);
        // Reuse the fixed dispositions for keys 1–3 under the new manifest ID.
        let cases = inventory_cases(scope);
        let selected = [1, 2, 3].map(|id| {
            let key = ItemKey { workload, id };
            *cases.iter().find(|(item, _, _)| item.key == key).unwrap()
        });
        let mut rows = selected.map(|(item, evidence, _)| Observation { item, evidence });
        rows.reverse();
        Snapshot {
            mapping,
            items: selected.map(|(item, _, _)| item),
            rows,
            expected: selected.map(|(_, _, expected)| expected),
        }
    });

    let submit = |snapshot: &Snapshot, rows: &[Observation]| {
        let input = Inventory {
            scope: snapshot.mapping.scope,
            mappings: std::slice::from_ref(&snapshot.mapping),
            items: &snapshot.items,
        };
        verify(user, admin, input, rows)
    };
    let check = |snapshot: &Snapshot| {
        let report = submit(snapshot, &snapshot.rows).unwrap();
        let pair = snapshot.mapping;
        assert!(report.scope() == pair.scope);
        assert_eq!(
            report.targets(),
            &BTreeMap::from([(pair.source_id, pair.target)])
        );
        assert_eq!(
            report.counts(),
            Counts {
                eligible: 1,
                skipped: 1,
                unmigratable: 1,
            }
        );
        assert_eq!(report.entries().len(), 3);
        for (item, expected) in snapshot.items.into_iter().zip(snapshot.expected) {
            let entry = report.entries()[&item.key];
            assert_eq!(entry.owner_source_id, pair.source_id);
            assert_eq!(entry.disposition, expected);
        }
        report
    };

    let teams_report = check(&teams);
    let mut bad_drive = drive.rows;
    bad_drive[2].evidence = Evidence::Teams(TeamsState::Collected);
    assert_eq!(
        submit(&drive, &bad_drive).unwrap_err(),
        Denial::WrongWorkload
    );
    assert_same_manifest(&teams_report, &check(&teams));

    let drive_report = check(&drive);
    let mut bad_teams = teams.rows;
    bad_teams[2].evidence = Evidence::OneDrive(OneDriveState::Live);
    assert_eq!(
        submit(&teams, &bad_teams).unwrap_err(),
        Denial::WrongWorkload
    );
    assert_same_manifest(&drive_report, &check(&drive));

    let mut restored = teams.rows;
    restored.reverse();
    assert_same_manifest(&teams_report, &submit(&teams, &restored).unwrap());
}

fn check_rejections(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    input: Inventory<'_>,
    rows: &[Observation],
) {
    let deny = |inventory: Inventory<'_>, observations: &[Observation]| {
        verify(user, admin, inventory, observations).unwrap_err()
    };
    // Corrupt only the last row after a valid prefix, including equal-count substitutions.
    let last = rows.len() - 1;
    assert_eq!(deny(input, &rows[..last]), Denial::InventoryMismatch);
    let mut changed = rows.to_vec();
    changed[last].item.owner_source_id = 12;
    assert_eq!(deny(input, &changed), Denial::InventoryMismatch);
    changed[last] = rows[0];
    assert_eq!(deny(input, &changed), Denial::InventoryMismatch);
    changed[last] = rows[last];
    changed[last].evidence = Evidence::Teams(TeamsState::Collected);
    assert_eq!(deny(input, &changed), Denial::WrongWorkload);
    changed[last] = rows[last];
    changed[last].item.scope.manifest_id += 1;
    assert_eq!(deny(input, &changed), Denial::ScopeMismatch);

    let mut stale = input;
    stale.scope.generation = Generation(input.scope.generation.0 + 1);
    assert_eq!(deny(stale, rows), Denial::Forbidden);

    let first = input.mappings[0];
    let second = input.mappings[1];
    let reject_mapping = |other| {
        let mappings = [first, other];
        deny(
            Inventory {
                mappings: &mappings,
                ..input
            },
            rows,
        )
    };
    let mut duplicate = second;
    duplicate.target = first.target;
    assert_eq!(reject_mapping(duplicate), Denial::IdentityCollision);
    let mut reused = second;
    reused.source_id = first.source_id;
    assert_eq!(reject_mapping(reused), Denial::IdentityCollision);
    let mut alias = second;
    alias.source_address = "ALEX@target.example";
    assert_eq!(reject_mapping(alias), Denial::IdentityCollision);
    let mut foreign = second;
    foreign.target_tenant_id += 1;
    assert_eq!(reject_mapping(foreign), Denial::ScopeMismatch);
}

#[test]
fn private_teams_files_keep_only_source_readers_present_at_send_time() {
    use teams::{Channel, ChannelKind, HistoryEvidence, Id, Message, Period, SourceFile, Team};

    let id = |value: &'static str| Id {
        tenant_id: 9,
        value,
    };
    let members = ["author", "departed", "team-only"].map(|name| Period {
        member: id(name),
        joined_at: 1,
        left_at: None,
    });
    let private = [
        members[0],
        Period {
            left_at: Some(50),
            ..members[1]
        },
    ];
    let files = [id("shared"), id("unknown")];
    let readers = members.map(|period| period.member);
    let catalog = [SourceFile {
        id: files[0],
        readers: Some(&readers),
        complete: true,
    }];
    let messages = [Message {
        id: id("message"),
        original_author: Some(id("author")),
        sent_at: 50,
        files: &files,
        complete: true,
    }];
    let channel = Channel {
        id: id("private"),
        kind: ChannelKind::Private(&private),
        complete: true,
        history: HistoryEvidence::SourceCount(1),
        messages: &messages,
    };
    let empty = Channel {
        id: id("empty"),
        kind: ChannelKind::Standard,
        messages: &[],
        history: HistoryEvidence::SourceCount(0),
        ..channel
    };
    let channels = [
        channel,
        empty,
        Channel {
            id: id("unreadable"),
            history: HistoryEvidence::Unreadable,
            ..empty
        },
    ];
    let team = Team {
        id: id("team"),
        members: &members,
        channels: &channels,
        complete: true,
    };
    let reports = teams::verify(9, &[team], &catalog).unwrap();
    let report = &reports[0];
    assert_eq!(report.standard[0].verified_message_count(), Some(0));
    assert_eq!(report.standard[1].verified_message_count(), None);
    assert_eq!(report.standard[1].state, teams::MessageState::Unreadable);
    let history = &report.private[0];
    assert_eq!(history.verified_message_count(), Some(1));
    let message = &history.messages[0];
    assert_eq!(message.author, teams::Attribution::Historical(id("author")));
    assert_eq!(message.files[0].original_readers, Some(readers.as_slice()));
    assert_eq!(message.files[0].eligible_readers, [id("author")]);
    assert_eq!(
        message.files[0].disposition,
        teams::Disposition::Inventoried
    );
    assert!(message.files[1].eligible_readers.is_empty());
    for disposition in [
        message.files[1].disposition,
        message.disposition,
        history.disposition,
        report.disposition,
    ] {
        assert_eq!(disposition, teams::Disposition::RetainAtSource);
    }
}

#[test]
fn identity_review_binds_both_names_guest_expiry_and_protected_item() {
    use identity::{
        verify_cutover, Denial, IdentityKind, MappingApproval, Principal, SourceIdentity,
    };

    let scope = identity::Scope {
        tenant_id: 9,
        manifest_id: 71,
    };
    let principal = |id| Principal {
        tenant_id: scope.tenant_id,
        id,
    };
    let identities = [
        SourceIdentity {
            scope,
            source_id: 11,
            display_name: "Alex",
            kind: IdentityKind::Member,
        },
        SourceIdentity {
            scope,
            source_id: 12,
            display_name: " ALEX ",
            kind: IdentityKind::Guest { expires_at: 90 },
        },
    ];
    let items = [identity::SourceItem {
        scope,
        item_id: 1,
        owner_source_id: 12,
        protection: identity::Protection::Unrecognized,
    }];
    let inventory = identity::Inventory {
        identities: &identities,
        items: &items,
    };
    let member = MappingApproval {
        scope,
        source_id: 11,
        target: principal(101),
        reviewer: principal(201),
        name_collision_reviewed: true,
        expired_guest_reviewed_at: None,
    };
    let guest = MappingApproval {
        source_id: 12,
        target: principal(102),
        expired_guest_reviewed_at: Some(90),
        ..member
    };
    let decision = identity::ItemDecision {
        scope,
        item_id: 1,
        disposition: identity::Disposition::MigratePreserve,
        protection_reviewer: Some(principal(202)),
    };
    let check =
        |first, second, item| verify_cutover(scope, 100, inventory, &[first, second], &[item], &[]);
    assert_eq!(check(member, guest, decision), Ok(()));
    let mut unreviewed = member;
    unreviewed.name_collision_reviewed = false;
    assert_eq!(
        check(unreviewed, guest, decision),
        Err(Denial::NameCollision)
    );
    let mut premature = guest;
    premature.expired_guest_reviewed_at = Some(89);
    assert_eq!(
        check(member, premature, decision),
        Err(Denial::ExpiredGuest)
    );
    let mut duplicate = guest;
    duplicate.target = member.target;
    assert_eq!(
        check(member, duplicate, decision),
        Err(Denial::IdentityCollision)
    );
    let mut missing_review = decision;
    missing_review.protection_reviewer = None;
    assert_eq!(
        check(member, guest, missing_review),
        Err(Denial::UnreviewedProtection)
    );
}

fn estate() -> Value {
    let one = |value: Value| json!({"status":"complete", "count":1, "items":[value]});
    let mailbox = json!({
        "mailboxId":"a".repeat(64), "recipientTypeDetails":"UserMailbox",
        "messageCopyForSentAsEnabled":true, "messageCopyForSendOnBehalfEnabled":false,
        "hiddenFromAddressListsEnabled":false, "legacyExchangeDnPresent":false,
        "legacyExchangeDnHash":"",
        "emailAddresses":{"primarySmtp":1,"secondarySmtp":0,"x500":0,"sip":0,"other":0},
        "issueWarningQuota":1, "prohibitSendQuota":2, "prohibitSendReceiveQuota":3,
        "fullAccess":one(json!("b".repeat(64))),
        "sendAs":one(json!("c".repeat(64))),
        "grantSendOnBehalfTo":one(json!("d".repeat(64)))
    });
    json!({
        "schemaVersion":exchange_estate_facts::SCHEMA_VERSION,
        "mailboxes":one(mailbox),
        "acceptedDomains":{"status":"complete","count":1,
            "domainTypes":{"authoritative":1,"internalRelay":0,"externalRelay":0}},
        "addressBookPolicies":{"status":"complete_zero","count":0}
    })
}

#[test]
fn exchange_requires_exact_individual_grants_without_implied_access() {
    use VerificationError::{Scope, UnresolvedDelegate};

    let scope = FenceScope {
        tenant_id: 9,
        run_id: 71,
        mailbox_id: 41,
        holder_id: 81,
    };
    let report = estate().to_string();
    let mailbox_hash = "a".repeat(64);
    let facts = exchange_estate_facts::validate(report.as_bytes()).unwrap();
    let mut trustees = BTreeMap::new();
    for (key, user_id, grant) in [
        ("b", 101, Read),
        ("c", 102, SendAs),
        ("d", 103, SendOnBehalf),
    ] {
        let hash = key.repeat(64);
        let plan = facts
            .plan_for(&mailbox_hash, &hash, scope.mailbox_id, user_id)
            .unwrap();
        // Legacy planning withholds send-only rights until access is reviewed.
        let rights = plan.permissions;
        if grant == Read {
            assert_eq!(rights.mailbox_grants, BTreeSet::from([Read]));
            assert!(rights.withheld_send_grants.is_empty());
        } else {
            assert!(rights.mailbox_grants.is_empty());
            assert_eq!(rights.withheld_send_grants, BTreeSet::from([grant]));
        }
        assert!(rights.calendar_grants.is_empty());
        trustees.insert(
            hash,
            Trustee {
                tenant_id: scope.tenant_id,
                user_id,
                effective: BTreeSet::from([grant]),
            },
        );
    }
    // The cutover adapter can preserve each explicit send-only right independently.
    let pinned = Sha256::digest(report.as_bytes()).into();
    let check_report = |raw: &[u8], digest, resolved: &BTreeMap<String, Trustee>| {
        verify_property_manifest(
            raw,
            &EstateBinding {
                scope,
                report_sha256: digest,
                mailbox_hash: &mailbox_hash,
                trustees: resolved,
            },
        )
        .map(|_| ())
    };
    let check =
        |resolved: &BTreeMap<String, Trustee>| check_report(report.as_bytes(), pinned, resolved);
    assert_eq!(check(&trustees), Ok(()));
    // The same trustee list cannot establish complete coverage after a partial probe.
    let mut partial = estate();
    partial["mailboxes"]["items"][0]["sendAs"]["status"] = json!("partial");
    let raw = serde_json::to_vec(&partial).unwrap();
    assert_eq!(
        check_report(&raw, pinned, &trustees),
        Err(VerificationError::Digest)
    );
    assert_eq!(
        check_report(&raw, Sha256::digest(&raw).into(), &trustees),
        Err(VerificationError::Incomplete)
    );
    for (key, extra) in [
        ("b", SendAs),
        ("b", SendOnBehalf),
        ("c", Read),
        ("d", SendAs),
    ] {
        let hash = key.repeat(64);
        assert!(trustees.get_mut(&hash).unwrap().effective.insert(extra));
        assert_eq!(check(&trustees), Err(UnresolvedDelegate));
        trustees.get_mut(&hash).unwrap().effective.remove(&extra);
    }
    let key = "d".repeat(64);
    trustees.get_mut(&key).unwrap().user_id = 102;
    assert_eq!(check(&trustees), Err(UnresolvedDelegate));
    trustees.get_mut(&key).unwrap().user_id = scope.holder_id;
    assert_eq!(check(&trustees), Err(Scope));
    trustees.get_mut(&key).unwrap().user_id = 103;
    trustees.get_mut(&key).unwrap().tenant_id += 1;
    assert_eq!(check(&trustees), Err(Scope));
    let mut missing = trustees.remove(&key).unwrap();
    assert_eq!(check(&trustees), Err(UnresolvedDelegate));
    missing.tenant_id = scope.tenant_id;
    trustees.insert("e".repeat(64), missing);
    assert_eq!(check(&trustees), Err(UnresolvedDelegate));
}
