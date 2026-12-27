use super::{
    office::*,
    switches as flags,
    webhooks::{
        Action, Audience, Console, Delivery, DeliveryStatus, Effect, Outcome, Receipt,
        Subscription, Target,
    },
    Access, Error, Read, Scope, SystemAccess,
};
use setjoin_edge_contract::{
    AdminSwitch, SwitchCategory, SwitchChangeMode, SwitchDisableBehavior, SwitchSource,
};

const ADMIN: Access = Access {
    scope: Scope {
        tenant: 1,
        actor: 2,
        auth_generation: 3,
    },
    system: SystemAccess::ConfigureOrganization,
    office_manage: true,
};
const READER: Access = Access {
    system: SystemAccess::Read,
    office_manage: false,
    ..ADMIN
};
const OTHER: Scope = Scope {
    tenant: 4,
    ..ADMIN.scope
};

fn snapshot() -> flags::Snapshot {
    let rows = crate::registry_data::SWITCHES
        .iter()
        .map(|meta| {
            let key = meta.key;
            let stored = (key != "feature.spf").then_some(meta.default_enabled);
            let pinned = key == "feature.ad_sync";
            flags::Row {
                name: match key {
                    "feature.imap" => "IMAP",
                    "feature.ad_sync" => "Directory synchronization",
                    _ => key,
                }
                .into(),
                switch: AdminSwitch {
                    key: key.into(),
                    category: match meta.category {
                        crate::registry_data::SwitchCategory::Protocol => SwitchCategory::Protocol,
                        crate::registry_data::SwitchCategory::Workload => SwitchCategory::Workload,
                        crate::registry_data::SwitchCategory::SecurityPolicy => {
                            SwitchCategory::SecurityPolicy
                        }
                    },
                    display_group: meta.display_group.into(),
                    description: "Synthetic description".into(),
                    impact: "Review active clients before changing this setting".into(),
                    enabled: meta.default_enabled,
                    stored_enabled: stored,
                    default_enabled: meta.default_enabled,
                    gateway_effective: meta.default_enabled && !pinned,
                    gateway_source: if pinned {
                        SwitchSource::Environment
                    } else if stored.is_none() {
                        SwitchSource::Default
                    } else {
                        SwitchSource::Database
                    },
                    change_mode: SwitchChangeMode::Live,
                    disable_behavior: SwitchDisableBehavior::Immediate,
                    dependencies: vec![],
                    confirmation_required: false,
                    sidecars: vec![],
                },
            }
        })
        .collect();
    flags::Snapshot {
        rows,
        mode: flags::Mode::Observe,
        has_unknown_keys: false,
    }
}

fn registry(data: flags::Snapshot) -> flags::Registry {
    flags::Registry::load(ADMIN, ADMIN.scope, Read::Ready(data)).unwrap()
}

const PRESET: &[(&str, bool)] = &[
    ("feature.imap", false),
    ("feature.meet", true),
    ("feature.spf", true),
];

#[test]
fn retry_requires_a_complete_registry_and_preserves_permissions() {
    use flags::{Mode, Registry};
    assert_eq!(
        Registry::load(ADMIN, ADMIN.scope, Read::Failed),
        Err(Error::Failed)
    );
    assert_eq!(
        Registry::load(ADMIN, ADMIN.scope, Read::Loading),
        Err(Error::Loading)
    );
    assert_eq!(
        Registry::load(ADMIN, OTHER, Read::Ready(snapshot())),
        Err(Error::Denied)
    );
    let mut partial = snapshot();
    partial.rows.pop();
    assert_eq!(
        Registry::load(ADMIN, ADMIN.scope, Read::Ready(partial)),
        Err(Error::Invalid)
    );
    let ready = registry(snapshot());
    assert!(ready.preview(READER, PRESET).is_err());
    assert_eq!(
        ready.guard_mode(READER, Mode::Enforce, "review"),
        Err(Error::Denied)
    );
    assert!(ready.guard_mode(ADMIN, Mode::Enforce, "review").is_ok());
    let mut unknown = snapshot();
    unknown.has_unknown_keys = true;
    assert!(registry(unknown)
        .guard_mode(ADMIN, Mode::Enforce, "review")
        .is_err());
}

#[test]
fn saved_gateway_and_default_are_separate_and_searchable() {
    let ready = registry(snapshot());
    let differences = ready.search("DIRECTORY", true).unwrap();
    let [pinned] = differences.as_slice() else {
        panic!("one pinned switch")
    };
    assert_eq!(pinned.switch.key, "feature.ad_sync");
    assert_eq!(pinned.switch.stored_enabled, Some(true));
    assert!(!pinned.switch.gateway_effective);
    assert_eq!(pinned.switch.gateway_source, SwitchSource::Environment);
    assert_eq!(ready.search("AD_SYNC", true).unwrap(), differences);
    assert_eq!(
        ready
            .search("feature.spf", false)
            .unwrap()
            .first()
            .unwrap()
            .relation(),
        flags::Relation::Unknown
    );
    assert!(ready.search("spf", true).unwrap().is_empty());
    assert_eq!(
        ready
            .search("IMAP", false)
            .unwrap()
            .first()
            .unwrap()
            .relation(),
        flags::Relation::Same
    );
    assert!(ready.search(&"x".repeat(257), false).is_err());
}

#[test]
fn only_confirmed_directions_are_submitted_and_read_back() {
    let ready = registry(snapshot());
    let preview = ready.preview(ADMIN, PRESET).unwrap();
    for action in [
        flags::Action::Enable,
        flags::Action::Disable,
        flags::Action::Unchanged,
    ] {
        assert_eq!(preview.count(action), 1);
    }
    assert_eq!(preview.items().first().unwrap().row.name, "IMAP");
    drop(preview);
    assert_eq!(ready, registry(snapshot()));
    let submit = || {
        ready
            .preview(ADMIN, PRESET)
            .unwrap()
            .confirm(ADMIN, &ready, "reduce services")
            .unwrap()
    };
    let writes = &[("feature.imap", false), ("feature.meet", true)];
    assert_eq!(submit().writes(), writes);
    assert_eq!(submit().verify(writes, &ready), Err(Error::Unconfirmed));
    let mut fresh = snapshot();
    for row in &mut fresh.rows {
        if let Some((_, value)) = writes.iter().find(|(key, _)| *key == row.switch.key) {
            row.switch.stored_enabled = Some(*value);
            row.switch.enabled = *value;
            row.switch.gateway_effective = *value;
        }
    }
    let fresh = registry(fresh);
    assert!(ready
        .preview(ADMIN, PRESET)
        .unwrap()
        .confirm(ADMIN, &fresh, "stale")
        .is_err());
    assert!(ready
        .preview(ADMIN, PRESET)
        .unwrap()
        .confirm(READER, &ready, "revoked")
        .is_err());
    assert_eq!(
        submit().verify(&[("feature.imap", false)], &fresh),
        Err(Error::Unconfirmed)
    );
    assert_eq!(
        submit().verify(&[("feature.imap", true), ("feature.meet", true)], &fresh),
        Err(Error::Unconfirmed)
    );
    assert_eq!(submit().verify(writes, &fresh), Ok(()));
}

#[test]
fn invalid_presets_never_silently_omit_entries() {
    let ready = registry(snapshot());
    for key in [
        "feature.imap",
        "feature.missing",
        crate::features::SOD_MODE_KEY,
    ] {
        assert!(ready
            .preview(ADMIN, &[("feature.imap", false), (key, true)])
            .is_err());
    }
    assert!(ready.preview(ADMIN, &[]).is_err());
    assert!(ready
        .preview(ADMIN, PRESET)
        .unwrap()
        .confirm(ADMIN, &ready, " ")
        .is_err());
}

const DRAFT: Draft<'static> = Draft {
    scope: ADMIN.scope,
    provider: "collabora",
    expected_generation: 0,
    discovery: "https://office.example.test/hosting/discovery",
    wopi_base: "https://setjoin.example.test",
    editor: "https://office.example.test/browser",
    build: Some("25.04"),
    private_hosts: &["office.example.test"],
    private_cidrs: &["10.0.0.0/24"],
    reason: "connect editor",
};
const REV: Revision<'static> = Revision {
    scope: ADMIN.scope,
    provider: "collabora",
    generation: 1,
    config_sha256: [4; 32],
};
const SAVE: SaveReceipt<'static> = SaveReceipt {
    revision: REV,
    route: Route::ConnectedInactive,
    qualified: false,
};
const PASS: Qualification<'static> = Qualification {
    revision: REV,
    id: [7; 16],
    status: Status::Passed,
    expires_at: 100,
};
const CURRENT: Provider<'static> = Provider {
    revision: REV,
    active_qualification: Some(PASS.id),
    route: Route::ConnectedInactive,
};

fn save() -> SaveRequest<'static> {
    DRAFT.review(ADMIN).unwrap().confirm(ADMIN).unwrap()
}

#[test]
fn wizard_back_cancel_and_edit_preserve_inputs_without_activation() {
    let mut back = DRAFT.review(ADMIN).unwrap().back();
    assert_eq!(back, DRAFT);
    back.discovery = "https://corrected.example.test/discovery";
    let review = back.review(ADMIN).unwrap();
    assert_eq!(review.draft().private_hosts, DRAFT.private_hosts);
    assert!(review.confirm(READER).is_err());
    let saved = save().saved(SAVE).unwrap();
    let edit = saved.edit();
    assert_eq!(edit.expected_generation, 1);
    assert!(edit.review(ADMIN).is_err());
    let edited = Draft {
        reason: "update",
        ..edit
    }
    .review(ADMIN)
    .unwrap();
    assert_eq!(edited.back().build, DRAFT.build);
    assert_eq!(saved.edit(), edit);
    assert!(save()
        .saved(SaveReceipt {
            qualified: true,
            ..SAVE
        })
        .is_err());
    assert!(save()
        .saved(SaveReceipt {
            revision: Revision {
                scope: OTHER,
                ..REV
            },
            ..SAVE
        })
        .is_err());
    for bad in [
        Draft {
            expected_generation: i64::MAX,
            ..DRAFT
        },
        Draft {
            editor: "http://office.example.test",
            ..DRAFT
        },
        Draft {
            private_cidrs: &["10.0.0.0/2"],
            ..DRAFT
        },
        Draft {
            private_hosts: &[],
            ..DRAFT
        },
    ] {
        assert!(bad.review(ADMIN).is_err());
    }
}

#[test]
fn only_the_current_unexpired_pass_can_be_confirmed() {
    let saved = save().saved(SAVE).unwrap();
    for bad in [
        Qualification {
            status: Status::Pending,
            ..PASS
        },
        Qualification {
            status: Status::Failed,
            ..PASS
        },
        Qualification {
            id: [8; 16],
            ..PASS
        },
        Qualification {
            revision: Revision {
                config_sha256: [6; 32],
                ..REV
            },
            ..PASS
        },
        Qualification {
            revision: Revision {
                generation: 2,
                ..REV
            },
            ..PASS
        },
    ] {
        assert!(saved.review_activation(ADMIN, CURRENT, bad, 90).is_err());
    }
    let preview = || saved.review_activation(ADMIN, CURRENT, PASS, 90).unwrap();
    assert_eq!(preview().target(), (&DRAFT, PASS, SessionScope::All));
    assert!(preview()
        .confirm(ADMIN, CURRENT, PASS, 100, "enable")
        .is_err());
    assert!(preview()
        .confirm(READER, CURRENT, PASS, 99, "enable")
        .is_err());
    assert!(preview()
        .confirm(
            ADMIN,
            Provider {
                active_qualification: None,
                ..CURRENT
            },
            PASS,
            99,
            "enable"
        )
        .is_err());
}

#[test]
fn activation_needs_matching_scope_generation_and_readback() {
    let saved = save().saved(SAVE).unwrap();
    let activate = || {
        saved
            .review_activation(ADMIN, CURRENT, PASS, 90)
            .unwrap()
            .confirm(ADMIN, CURRENT, PASS, 95, "enable")
            .unwrap()
    };
    let receipt = ActivationReceipt {
        scope: ADMIN.scope,
        provider: "collabora",
        generation: 2,
        qualification_id: PASS.id,
        sessions: SessionScope::All,
        route: Route::ActiveForScope,
    };
    let live = Provider {
        revision: Revision {
            generation: 2,
            ..REV
        },
        route: Route::ActiveForScope,
        ..CURRENT
    };
    for bad in [
        ActivationReceipt {
            scope: OTHER,
            ..receipt
        },
        ActivationReceipt {
            sessions: SessionScope::Restricted,
            ..receipt
        },
        ActivationReceipt {
            generation: 1,
            ..receipt
        },
        ActivationReceipt {
            provider: "other",
            ..receipt
        },
        ActivationReceipt {
            qualification_id: [1; 16],
            ..receipt
        },
    ] {
        assert_eq!(activate().verify(bad, live), Err(Error::Unconfirmed));
    }
    assert_eq!(activate().verify(receipt, CURRENT), Err(Error::Unconfirmed));
    assert_eq!(activate().verify(receipt, live), Ok(()));
}

fn sub(id: i64) -> Subscription {
    Subscription {
        tenant: ADMIN.scope.tenant,
        id,
        owner: ADMIN.scope.actor,
        active: true,
        target: Target {
            url: format!("https://hooks.example.test/{id}"),
            audience: Audience::Personal,
            events: vec!["mail.sent".into(), "user.created".into()],
        },
    }
}

fn console() -> Console {
    let mut console = Console::new(ADMIN).unwrap();
    let request = console.load(ADMIN).unwrap();
    console
        .loaded(ADMIN, request, Some(vec![sub(1), sub(2)]))
        .unwrap();
    console
}

#[test]
fn failed_list_is_never_empty_and_old_requests_cannot_replace_retry() {
    let mut console = Console::new(ADMIN).unwrap();
    let first = console.load(ADMIN).unwrap();
    assert_eq!(console.subscriptions(ADMIN), Err(Error::Loading));
    assert_eq!(console.loaded(ADMIN, first, None), Err(Error::Failed));
    assert_eq!(console.subscriptions(ADMIN), Err(Error::Failed));
    let retry = console.load(ADMIN).unwrap();
    assert_eq!(
        console.loaded(ADMIN, first, Some(vec![sub(1)])),
        Err(Error::Stale)
    );
    console.loaded(ADMIN, retry, Some(vec![])).unwrap();
    assert!(console.subscriptions(ADMIN).unwrap().is_empty());
    for invalid in [
        vec![Subscription {
            tenant: OTHER.tenant,
            ..sub(1)
        }],
        vec![Subscription {
            owner: 99,
            ..sub(1)
        }],
        vec![sub(1), sub(1)],
        vec![sub(1); 513],
    ] {
        let request = console.load(ADMIN).unwrap();
        assert!(console.loaded(ADMIN, request, Some(invalid)).is_err());
        assert_eq!(console.subscriptions(ADMIN), Err(Error::Failed));
    }
}

#[test]
fn organization_visibility_does_not_authorize_other_creators_or_sessions() {
    let mut console = console();
    let mut shared = sub(1);
    shared.owner = 3;
    shared.target.audience = Audience::Organization;
    let request = console.load(ADMIN).unwrap();
    console.loaded(ADMIN, request, Some(vec![shared])).unwrap();
    assert!(console.select(READER, 1).is_ok());
    assert!(console.review(ADMIN, Action::Rotate(1)).is_err());
    assert!(console.review(ADMIN, Action::Delete(1)).is_err());
    assert!(console
        .review(READER, Action::Create(sub(2).target))
        .is_err());
    for scope in [
        OTHER,
        Scope {
            actor: 8,
            ..ADMIN.scope
        },
        Scope {
            auth_generation: 4,
            ..ADMIN.scope
        },
    ] {
        assert!(console.log(Access { scope, ..ADMIN }).is_err());
    }
}

#[test]
fn selection_binds_the_title_rows_and_request_even_on_reselection() {
    let mut console = console();
    let a = console.select(ADMIN, 1).unwrap();
    let b = console.select(ADMIN, 2).unwrap();
    assert!(matches!(console.log(ADMIN).unwrap().1, Read::Loading));
    let rows = vec![Delivery {
        id: 41,
        event: "mail.sent".into(),
        status: DeliveryStatus::Success,
        created_at: 123,
    }];
    console.delivered(ADMIN, b, 2, Some(rows)).unwrap();
    assert_eq!(console.delivered(ADMIN, a, 1, None), Err(Error::Stale));
    let (title, rows) = console.log(ADMIN).unwrap();
    assert_eq!(title, &sub(2));
    assert_eq!(rows.ready().unwrap().first().unwrap().id, 41);
    let again = console.select(ADMIN, 1).unwrap();
    assert_eq!(
        console.delivered(ADMIN, a, 1, Some(vec![])),
        Err(Error::Stale)
    );
    assert_eq!(console.delivered(ADMIN, again, 1, None), Err(Error::Failed));
    assert!(matches!(console.log(ADMIN).unwrap().1, Read::Failed));
    let retry = console.select(ADMIN, 1).unwrap();
    console.delivered(ADMIN, retry, 1, Some(vec![])).unwrap();
    assert!(console.log(ADMIN).unwrap().1.ready().unwrap().is_empty());
}

#[test]
fn create_is_single_flight_and_status_requires_a_matching_refresh() {
    let mut console = console();
    let target = sub(3).target;
    let review = console
        .review(ADMIN, Action::Create(target.clone()))
        .unwrap();
    assert_eq!(review.details(), (Effect::Create, None, &target));
    let request = console.submit(ADMIN, &review).unwrap();
    assert_eq!(console.submit(ADMIN, &review), Err(Error::Busy));
    assert!(matches!(
        console.settle(
            Access {
                scope: OTHER,
                ..ADMIN
            },
            request,
            Receipt::Failed
        ),
        Err(Error::Denied)
    ));
    assert_eq!(console.submit(ADMIN, &review), Err(Error::Busy));
    assert!(matches!(
        console.settle(ADMIN, request, Receipt::Failed),
        Err(Error::Failed)
    ));
    assert_eq!(review.details().2, &target);
    let retry = console
        .review(ADMIN, Action::Create(review.details().2.clone()))
        .unwrap();
    let second = console.submit(ADMIN, &retry).unwrap();
    let receipt = || Receipt::Created {
        id: 3,
        url: target.url.clone(),
        audience: target.audience,
        secret: "ab".repeat(32),
    };
    assert!(matches!(
        console.settle(ADMIN, request, receipt()),
        Err(Error::Stale)
    ));
    let Outcome::Created {
        subscription,
        secret,
    } = console.settle(ADMIN, second, receipt()).unwrap()
    else {
        panic!("missing create receipt")
    };
    assert_eq!(secret.reveal(), "ab".repeat(32));
    assert_eq!(subscription.active(ADMIN, &console), Err(Error::Loading));
    let refresh = console.load(ADMIN).unwrap();
    console
        .loaded(
            ADMIN,
            refresh,
            Some(vec![Subscription {
                active: false,
                ..sub(3)
            }]),
        )
        .unwrap();
    assert_eq!(subscription.active(ADMIN, &console), Ok(false));
    let refresh = console.load(ADMIN).unwrap();
    console
        .loaded(
            ADMIN,
            refresh,
            Some(vec![Subscription {
                target: sub(1).target,
                ..sub(3)
            }]),
        )
        .unwrap();
    assert_eq!(
        subscription.active(ADMIN, &console),
        Err(Error::Unconfirmed)
    );
}

#[test]
fn reject_bad_destinations_event_selections_and_wrong_create_receipts() {
    let mut console = console();
    for invalid in [
        Target {
            url: "http://127.0.0.1/hook".into(),
            ..sub(3).target
        },
        Target {
            url: "https:///hooks.example.test".into(),
            ..sub(3).target
        },
        Target {
            events: vec![],
            ..sub(3).target
        },
        Target {
            events: vec!["mail.sent".into(); 2],
            ..sub(3).target
        },
        Target {
            events: vec!["not.registered".into()],
            ..sub(3).target
        },
        Target {
            events: vec!["mail.sent".into(); 26],
            ..sub(3).target
        },
    ] {
        assert!(console.review(ADMIN, Action::Create(invalid)).is_err());
    }
    let review = console
        .review(ADMIN, Action::Create(sub(3).target))
        .unwrap();
    let request = console.submit(ADMIN, &review).unwrap();
    let wrong = Receipt::Created {
        id: 3,
        url: sub(3).target.url,
        audience: Audience::Organization,
        secret: "ab".repeat(32),
    };
    assert!(matches!(
        console.settle(ADMIN, request, wrong),
        Err(Error::Unconfirmed)
    ));
}

#[test]
fn rotation_checks_target_and_never_replays_a_secret() {
    let mut console = console();
    let review = console.review(ADMIN, Action::Rotate(1)).unwrap();
    assert_eq!(
        review.details(),
        (Effect::RotateOnSuccess, Some(1), &sub(1).target)
    );
    drop(review);
    assert_eq!(console.subscriptions(ADMIN).unwrap(), &[sub(1), sub(2)]);
    for receipt in [
        Receipt::Rotated {
            id: 2,
            secret: "ab".repeat(32),
        },
        Receipt::Rotated {
            id: 1,
            secret: String::new(),
        },
        Receipt::Failed,
    ] {
        let review = console.review(ADMIN, Action::Rotate(1)).unwrap();
        let request = console.submit(ADMIN, &review).unwrap();
        assert!(console.settle(ADMIN, request, receipt).is_err());
    }
    let review = console.review(ADMIN, Action::Rotate(1)).unwrap();
    let request = console.submit(ADMIN, &review).unwrap();
    let receipt = || Receipt::Rotated {
        id: 1,
        secret: "cd".repeat(32),
    };
    let Outcome::Rotated(secret) = console.settle(ADMIN, request, receipt()).unwrap() else {
        panic!("missing rotation receipt")
    };
    assert_eq!(secret.reveal(), "cd".repeat(32));
    assert!(matches!(
        console.settle(ADMIN, request, receipt()),
        Err(Error::Stale)
    ));
}

#[test]
fn deletion_only_invalidates_the_selected_log_on_matching_success() {
    let mut console = console();
    let log = console.select(ADMIN, 1).unwrap();
    let review = console.review(ADMIN, Action::Delete(1)).unwrap();
    assert_eq!(
        review.details(),
        (Effect::StopDelivery, Some(1), &sub(1).target)
    );
    drop(review);
    assert_eq!(console.log(ADMIN).unwrap().0, &sub(1));
    let review = console.review(ADMIN, Action::Delete(1)).unwrap();
    assert_eq!(console.submit(READER, &review), Err(Error::Denied));
    let request = console.submit(ADMIN, &review).unwrap();
    assert!(console.settle(ADMIN, request, Receipt::Failed).is_err());
    assert_eq!(console.log(ADMIN).unwrap().0, &sub(1));
    let review = console.review(ADMIN, Action::Delete(1)).unwrap();
    let request = console.submit(ADMIN, &review).unwrap();
    assert!(matches!(
        console.settle(ADMIN, request, Receipt::Deleted { id: 1 }),
        Ok(Outcome::Deleted)
    ));
    assert!(console.log(ADMIN).is_err());
    assert_eq!(
        console.delivered(ADMIN, log, 1, Some(vec![])),
        Err(Error::Stale)
    );
    assert_eq!(console.subscriptions(ADMIN).unwrap(), &[sub(2)]);
}
