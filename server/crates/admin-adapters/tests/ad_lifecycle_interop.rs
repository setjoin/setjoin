//! Synthetic directory observations at the public configuration, planning and
//! session boundaries. No LDAP listener, directory or database is required.
#![forbid(unsafe_code)]

use std::num::NonZeroU64;

use serde_json::json;
use setjoin_admin_adapters::{
    ad_lifecycle_e2e::{
        AdBind, AdSession, IssuedSession, LoginAttempt, Probe, RevocationCause, SessionAccess,
    },
    directory_sync::source_config,
};
use setjoin_admin_identity::idv2_source::RuntimeConfig;
use setjoin_authz::{
    groups::{CaGroupId, DirectoryGroupId, GroupMembership},
    policy::eval::{evaluate, Context, Policy, Snapshot},
};
use setjoin_directory_sync::{
    ad::{
        client::{domain_to_base_dn, known_manager_subjects},
        guid_from_string, guid_to_string, AdClient, AdUser, ClientConfig,
    },
    ad_diff_planner::{
        plan_ad_diff, AdBatch, AdEntry, Change, Identity, ObjectGuid, PlanError, SetjoinAccount,
    },
    ldap::client::entry_disabled,
};

const DOMAIN: &str = "example.com";
const BASE: &str = "DC=example,DC=com";
const USER: i64 = 41;
const GUID: ObjectGuid = [1; 16];

#[test]
fn root_dse_default_naming_context_survives_catalog_projection() {
    // The fixture supplies the discovery result. Configuration must preserve
    // the domain partition even when another naming context appears first.
    let root_dse = json!({
        "namingContexts": ["CN=Configuration,DC=example,DC=com", BASE],
        "defaultNamingContext": [BASE]
    });
    let derived = domain_to_base_dn(DOMAIN);
    let base = root_dse["namingContexts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .find(|dn| *dn == derived)
        .unwrap();
    assert_eq!(root_dse["defaultNamingContext"][0], base);
    let source = source_config(RuntimeConfig {
        kind: "ad".into(),
        host: "directory.example.com".into(),
        port: 636,
        transport: "ldaps".into(),
        base_dn: base.into(),
        subject_attribute: "objectGUID".into(),
        ..Default::default()
    });
    assert_eq!(source.base_dn, BASE);
    let config = ClientConfig {
        host: source.host,
        port: source.port,
        transport: source.transport,
        base_dn: source.base_dn,
        subject_attribute: source.subject_attribute,
        ..Default::default()
    };
    assert_eq!(
        AdClient::configured(&config).unwrap().hosts(),
        &["directory.example.com"]
    );
    let mut missing = config.clone();
    missing.base_dn.clear();
    assert!(AdClient::configured(&missing).is_err());
    let mut missing = config;
    missing.subject_attribute.clear();
    assert!(AdClient::configured(&missing).is_err());
}

fn entry() -> AdEntry {
    AdEntry {
        object_guid: GUID,
        identity: Identity {
            upn: Some("alex@example.com".into()),
            primary_smtp: "alex@example.com".into(),
            proxy_addresses: vec!["team@example.com".into()],
        },
        disabled: entry_disabled("", "", "512"),
    }
}

fn account() -> SetjoinAccount {
    SetjoinAccount {
        user_id: USER,
        object_guid: Some(GUID),
        identity: entry().identity,
        disabled: false,
        local_aliases: vec![],
    }
}

fn verify_revocation(guid: ObjectGuid, cause: RevocationCause) {
    let session_id = NonZeroU64::MIN;
    let mut session = AdSession::login(LoginAttempt {
        target: guid,
        bind: AdBind::UserAuthenticated(guid),
        local_auth_attempted: false,
        issued: Some(IssuedSession {
            object_guid: guid,
            session_id,
            issued_at: 1,
            expires_at: 100,
        }),
    })
    .unwrap();
    let probe = |at, active| Probe {
        session_id,
        at,
        access: SessionAccess {
            active,
            renewal_allowed: false,
        },
    };
    session
        .record_revocation(cause, probe(10, true), probe(11, true), probe(12, false))
        .unwrap();
    assert!(session.access_at(9, true).renewal_allowed);
    assert_eq!(session.access_at(10, true), probe(10, true).access);
    for reachable in [false, true] {
        assert_eq!(session.access_at(12, reachable), probe(12, false).access);
    }
}

fn assert_soft_removal(batch: AdBatch<'_>) {
    let mut current = [account()];
    let changes = plan_ad_diff(&current, batch, 100).unwrap();
    let [Change::Disable {
        user_id,
        object_guid,
    }] = changes.as_slice()
    else {
        panic!("expected one soft removal, got {changes:?}")
    };
    assert_eq!((*user_id, *object_guid), (USER, GUID));
    verify_revocation(*object_guid, RevocationCause::Disable);
    current[0].disabled = true;
    for _ in 0..3 {
        assert_eq!(plan_ad_diff(&current, batch, 0), Ok(vec![]));
    }
}

#[test]
fn disabled_account_and_deleted_guid_each_revoke_once() {
    assert_soft_removal(AdBatch::Incremental {
        upserts: &[AdEntry {
            disabled: entry_disabled("", "", "514"),
            ..entry()
        }],
        deleted: &[],
    });
    assert_soft_removal(AdBatch::Incremental {
        upserts: &[],
        deleted: &[GUID],
    });
}

#[test]
fn move_preserves_guid_within_scope_and_only_complete_absence_disables() {
    let current = [account()];
    // Resolve the changed manager DN in each snapshot before reconciliation.
    for ou in ["Sales", "Support"] {
        let dn = format!("CN=Alex,OU={ou},{BASE}");
        let mut users = [
            AdUser {
                dn: dn.clone(),
                object_guid: guid_to_string(&GUID),
                ..Default::default()
            },
            AdUser {
                manager_dn: dn,
                ..Default::default()
            },
        ];
        let (_, missing) = known_manager_subjects(&mut users);
        assert!(missing.is_empty());
        let moved = AdEntry {
            object_guid: guid_from_string(&users[1].manager_subject).unwrap(),
            ..entry()
        };
        assert_eq!(
            plan_ad_diff(&current, AdBatch::FullSnapshot(&[moved]), 0),
            Ok(vec![])
        );
    }
    let delta = AdBatch::Incremental {
        upserts: &[],
        deleted: &[],
    };
    assert_eq!(plan_ad_diff(&current, delta, 0), Ok(vec![]));
    let moved_out = AdBatch::FullSnapshot(&[]);
    assert_eq!(
        plan_ad_diff(&current, moved_out, 0),
        Err(PlanError::DeleteLimitExceeded {
            deleting: 1,
            active: 1,
            max_delete_pct: 0
        })
    );
    assert_soft_removal(moved_out);
}

#[test]
fn rename_converges_across_delta_and_full_sync_cycles() {
    let mut current = [account()];
    let mut renamed = entry();
    renamed.identity.primary_smtp = "alex.new@example.com".into();
    renamed
        .identity
        .proxy_addresses
        .push("smtp:TEAM@example.com".into());
    let rows = [renamed];
    let delta = AdBatch::Incremental {
        upserts: &rows,
        deleted: &[],
    };
    let changes = plan_ad_diff(&current, delta, 0).unwrap();
    let [Change::Rename { user_id, entry }] = changes.as_slice() else {
        panic!("expected one rename, got {changes:?}")
    };
    assert_eq!((*user_id, entry.object_guid), (USER, GUID));
    assert_eq!(entry.identity.primary_smtp, "alex.new@example.com");
    assert_eq!(entry.identity.proxy_addresses, ["team@example.com"]);
    current[0].identity = entry.identity.clone();
    for batch in [delta, AdBatch::FullSnapshot(&rows), delta] {
        assert_eq!(plan_ad_diff(&current, batch, 0), Ok(vec![]));
    }
}

#[test]
fn missing_required_attributes_refuse_the_whole_batch() {
    assert_eq!(guid_from_string(""), None);
    let mut missing_mail = entry();
    missing_mail.identity.primary_smtp.clear();
    let missing_guid = AdEntry {
        object_guid: [0; 16],
        identity: Identity {
            upn: None,
            primary_smtp: "unbound@example.com".into(),
            proxy_addresses: vec![],
        },
        ..entry()
    };
    let valid = AdEntry {
        object_guid: [2; 16],
        identity: Identity {
            upn: None,
            primary_smtp: "other@example.com".into(),
            proxy_addresses: vec![],
        },
        ..entry()
    };
    for (invalid, error) in [
        (missing_guid, PlanError::NilGuid),
        (missing_mail, PlanError::InvalidAddress),
    ] {
        assert_eq!(
            plan_ad_diff(
                &[account()],
                AdBatch::FullSnapshot(&[valid.clone(), invalid]),
                100
            ),
            Err(error)
        );
    }
}

#[test]
fn revoked_mapped_membership_removes_policy_exemption_and_forces_logout() {
    // Supply resolved snapshots. A directory ID cannot itself satisfy a CA
    // group exemption, even when the numeric IDs happen to coincide.
    let policies = Snapshot {
        policies: vec![Policy::from_document(json!({
            "id": 1, "state": "on", "scope_type": "global", "exclude_groups": [7],
            "conditions": {}, "actions": {"action": "block"}
        }))],
        ..Default::default()
    };
    let decision = |groups: &GroupMembership| {
        evaluate(
            &policies,
            &Context {
                user_id: USER,
                group_ids: groups.ca_group_ids(),
                ..Default::default()
            },
        )
        .decision
    };
    let mapped = DirectoryGroupId::new(8).unwrap();
    let mut groups = GroupMembership {
        ca_groups: vec![CaGroupId::new(7).unwrap()],
        directory_groups: vec![DirectoryGroupId::new(7).unwrap(), mapped],
        ..Default::default()
    };
    assert!(groups.has_directory_group(mapped));
    assert_eq!(decision(&groups), "allow");
    groups.directory_groups.retain(|id| *id != mapped);
    groups.ca_groups.clear();
    assert!(!groups.has_directory_group(mapped));
    assert_eq!(decision(&groups), "block");
    verify_revocation(GUID, RevocationCause::ForceLogout);
}
