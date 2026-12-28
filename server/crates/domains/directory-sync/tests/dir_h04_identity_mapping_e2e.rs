//! H04 (#1047) directory evidence for migration review. A resolved owner alone
//! does not authorize cutover or supply a missing reply address.

use setjoin_directory_sync::{
    ad::guid_from_string,
    ad_diff_planner::{
        plan_ad_diff, AdBatch, AdEntry, Change, Identity, ObjectGuid, Owner, PlanError,
        SetjoinAccount,
    },
    proxy_addresses::{
        LegacyExchangeDnResolver, ProxyAddresses, ProxyError, Recipient,
        Resolution::{Ambiguous, NotFound, Resolved},
    },
};

const ANCHOR: ObjectGuid = [
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn original_account() -> SetjoinAccount {
    SetjoinAccount {
        user_id: 41,
        object_guid: Some(ANCHOR),
        identity: Identity {
            upn: Some("ada@example.org".into()),
            primary_smtp: "old@example.org".into(),
            proxy_addresses: vec![],
        },
        disabled: false,
        local_aliases: vec![],
    }
}

#[test]
fn renamed_account_keeps_its_target_for_historical_exchange_items() -> Result<(), ProxyError> {
    let rows = [AdEntry {
        object_guid: guid_from_string("00112233-4455-6677-8899-aabbccddeeff").expect("AD GUID"),
        identity: Identity {
            upn: Some("new-login@example.org".into()),
            primary_smtp: "New@EXAMPLE.org".into(),
            proxy_addresses: vec!["X500:/O=Org/CN=Old".into()],
        },
        disabled: false,
    }];
    let changes = plan_ad_diff(&[original_account()], AdBatch::FullSnapshot(&rows), 0)
        .expect("the stored GUID survives both address changes");
    let [Change::Rename { user_id, entry }] = changes.as_slice() else {
        panic!("expected exactly one rename, got {changes:?}");
    };
    assert_eq!((*user_id, entry.object_guid), (41, ANCHOR));
    assert_eq!(entry.identity.upn.as_deref(), Some("new-login@example.org"));

    let primary = format!("SMTP:{}", entry.identity.primary_smtp);
    let mut proxies = vec![primary.as_str()];
    proxies.extend(entry.identity.proxy_addresses.iter().map(String::as_str));
    let resolver = LegacyExchangeDnResolver::build(&[Recipient {
        tenant_id: 7,
        recipient_id: *user_id,
        legacy_exchange_dn: Some("/O=Org/CN=New"),
        proxy_addresses: ProxyAddresses::parse(&proxies)?,
    }])?;
    for target in [
        "/O=Org/CN=New",
        "X500:/O=Org/CN=Old",
        "IMCEAEX-_O=Org_CN=Old@relay.example.org",
    ] {
        assert_eq!(resolver.resolve(7, target)?, Resolved(41));
        assert_eq!(
            resolver.reply_address_for_x500(7, target)?,
            Resolved("new@example.org")
        );
    }
    Ok(())
}

#[test]
fn existing_bindings_must_be_one_to_one_before_planning_changes() {
    let second = SetjoinAccount {
        user_id: 42,
        object_guid: Some([9; 16]),
        identity: Identity {
            upn: None,
            primary_smtp: "ben@example.org".into(),
            proxy_addresses: vec![],
        },
        disabled: false,
        local_aliases: vec![],
    };
    let batch = AdBatch::Incremental {
        upserts: &[],
        deleted: &[ANCHOR],
    };
    let plan = |other| plan_ad_diff(&[original_account(), other], batch, 50);
    assert_eq!(
        plan(second.clone()),
        Ok(vec![Change::Disable {
            user_id: 41,
            object_guid: ANCHOR,
        }])
    );
    assert_eq!(
        plan(SetjoinAccount {
            object_guid: Some(ANCHOR),
            ..second.clone()
        }),
        Err(PlanError::DuplicateGuid(ANCHOR))
    );
    assert_eq!(
        plan(SetjoinAccount {
            user_id: 41,
            ..second
        }),
        Err(PlanError::InvalidUserId(41))
    );
}

#[test]
fn a_recreated_identity_cannot_inherit_items_by_matching_email() {
    let current = [original_account()];
    let replacement = AdEntry {
        object_guid: [9; 16],
        identity: Identity {
            upn: None,
            primary_smtp: "OLD@example.org".into(),
            proxy_addresses: vec![],
        },
        disabled: false,
    };
    let batch = AdBatch::Incremental {
        upserts: &[replacement],
        deleted: &[ANCHOR],
    };
    assert_eq!(
        plan_ad_diff(&current, batch, 100),
        Err(PlanError::AddressCollision {
            owner: Owner::Managed(ANCHOR),
            claimant: Owner::Managed([9; 16]),
        })
    );
}

#[test]
fn account_for_each_unmigrated_reply_even_when_items_share_an_owner() -> Result<(), ProxyError> {
    let recipients = [
        Recipient {
            tenant_id: 7,
            recipient_id: 41,
            legacy_exchange_dn: Some("/cn=Ada"),
            proxy_addresses: ProxyAddresses::parse(&["SMTP:ada@example.org", "X500:/cn=Shared"])?,
        },
        Recipient {
            tenant_id: 7,
            recipient_id: 42,
            legacy_exchange_dn: Some("/CN=SHARED"),
            proxy_addresses: ProxyAddresses::parse(&["SMTP:ben@example.org"])?,
        },
        Recipient {
            tenant_id: 7,
            recipient_id: 43,
            legacy_exchange_dn: Some("/cn=AliasOnly"),
            proxy_addresses: ProxyAddresses::parse(&["smtp:alias@example.org"])?,
        },
        Recipient {
            tenant_id: 8,
            recipient_id: 51,
            legacy_exchange_dn: Some("/cn=Other"),
            proxy_addresses: ProxyAddresses::parse(&["SMTP:other@example.org"])?,
        },
    ];
    assert_eq!(
        LegacyExchangeDnResolver::build(&recipients).err(),
        Some(ProxyError::Conflict {
            tenant_id: 7,
            owner: 41,
            claimant: 42,
        })
    );

    // The existing inventory must still be assessable after preflight rejects it.
    let resolver = LegacyExchangeDnResolver::from_snapshot(&recipients)?;
    assert_eq!(resolver.resolve(8, "/cn=Other")?, Resolved(51));
    assert_eq!(resolver.resolve(7, "/cn=AliasOnly")?, Resolved(43));
    let items = [
        (101, "/cn=Ada"),
        (102, "/cn=Shared"),
        (103, "/cn=Other"),
        (104, "/cn=AliasOnly"),
        (105, "X500:/cn=shared"),
        (106, "ada@example.org"),
        (107, "IMCEAEX-_cn=Ada@example.org"),
    ];
    let mut mapped = Vec::new();
    let mut unmigrated = Vec::new();
    for (item, target) in items {
        match resolver.reply_address_for_x500(7, target) {
            Ok(Resolved(address)) => mapped.push((item, resolver.resolve(7, target)?, address)),
            reason => unmigrated.push((item, reason)),
        }
    }
    assert_eq!(mapped.len() + unmigrated.len(), items.len());
    assert_eq!(
        mapped,
        [
            (101, Resolved(41), "ada@example.org"),
            (107, Resolved(41), "ada@example.org"),
        ]
    );
    assert_eq!(
        unmigrated,
        [
            (102, Ok(Ambiguous)),
            (103, Ok(NotFound)),
            (104, Err(ProxyError::MissingPrimarySmtp)),
            (105, Ok(Ambiguous)),
            (106, Err(ProxyError::InvalidImceaex)),
        ]
    );
    Ok(())
}
