use super::*;
use welcome::{
    Config, Content, Control, Field, Layout, Locale, Operation as MailOp, Outcome, Receipt,
    Selection, Welcome,
};

const SCOPE: Scope = Scope {
    tenant: 1,
    user: 20,
    mailbox: 30,
    session: 40,
};
const AUTH: Access = Access {
    scope: SCOPE,
    writable: true,
    welcome_admin: true,
};
const READ: Access = Access {
    writable: false,
    ..AUTH
};

const STEP: Row<'static> = Row {
    scope: SCOPE,
    id: 1,
    name: "Triage",
    item: Item::Step {
        position: 1,
        icon: "Folder",
        actions: &[
            Action::MoveToFolder("Finance"),
            Action::Categorize("Invoices"),
            Action::ForwardTo("team@example.test"),
        ],
    },
};
const TEMPLATE: Row<'static> = Row {
    name: "Thanks",
    item: Item::Template {
        subject: "Received",
        html: "<p>Thank you</p>",
    },
    ..STEP
};
const OLD: Signature<'static> = Signature {
    plain: "Old",
    html: "<b>Old</b>",
    defaults: Defaults {
        new_mail: true,
        reply: true,
    },
};
const SIGNATURE: Row<'static> = Row {
    name: "me@example.test",
    item: Item::Signature(OLD),
    ..STEP
};
const NESTED: Rule<'static> = Rule {
    priority: 2,
    enabled: true,
    run_on: RunOn::Server,
    stop_processing: true,
    conditions: r#"{"operator":"OR","conditions":[["invoice"]]}"#,
    actions: &[RuleAction {
        kind: "flag",
        source: r#"{"type":"flag"}"#,
    }],
    flat_lossless: false,
    restore_verified: true,
};
const RULE: Row<'static> = Row {
    name: "Invoices",
    item: Item::Rule(NESTED),
    ..STEP
};

fn loaded(row: Row<'_>) -> Result<Editor<'_>, Error> {
    let mut editor = Editor::new(SCOPE, row.kind())?;
    let load = editor.load(SCOPE)?;
    editor.loaded(load, Some(&[row]))?;
    Ok(editor)
}

#[test]
fn failed_reads_retain_rows_and_edits_and_only_empty_success_invites_creation() -> Result<(), Error>
{
    for row in [STEP, TEMPLATE, SIGNATURE] {
        let mut e = Editor::new(SCOPE, row.kind())?;
        let first = e.load(SCOPE)?;
        assert_eq!(e.phase(), Phase::Loading);
        e.loaded(first, None)?;
        assert_eq!(e.phase(), Phase::Failed);
        let retry = e.load(SCOPE)?;
        assert_eq!(e.loaded(first, Some(&[])), Err(Error::Stale));
        e.loaded(retry, Some(&[]))?;
        assert_eq!(e.phase(), Phase::Empty);
        let load = e.load(SCOPE)?;
        e.loaded(load, Some(&[row]))?;
        let draft = Row {
            id: 2,
            name: "New",
            ..row
        };
        e.edit(AUTH, draft)?;
        let load = e.load(SCOPE)?;
        e.loaded(load, None)?;
        assert_eq!(e.save(AUTH), Err(Error::ReadOnly));
        assert_eq!(e.rows(), &[row]);
        assert_eq!(e.draft(), Some(draft));
        let retry = e.load(SCOPE)?;
        assert_eq!(e.loaded(retry, Some(&[row, row])), Err(Error::Conflict));
        assert_eq!(e.phase(), Phase::Failed);
        let retry = e.load(SCOPE)?;
        e.loaded(retry, Some(&[row]))?;
        assert_eq!(e.phase(), Phase::Ready);
        assert_eq!(e.draft(), Some(draft));
    }
    Ok(())
}

#[test]
fn switching_creating_and_back_require_explicit_discard() -> Result<(), Error> {
    for row in [STEP, TEMPLATE, SIGNATURE] {
        for to in [Destination::New, Destination::Switch(1), Destination::Back] {
            let mut e = loaded(row)?;
            let draft = Row {
                id: 2,
                name: "New",
                ..row
            };
            e.edit(AUTH, draft)?;
            assert_eq!(e.edit(AUTH, row), Err(Error::Dirty));
            assert_eq!(e.navigate(SCOPE, to, Decision::Ask), Err(Error::Dirty));
            assert_eq!(e.navigate(SCOPE, to, Decision::Cancel)?, None);
            assert_eq!(e.draft(), Some(draft));
            assert_eq!(e.navigate(SCOPE, to, Decision::Discard)?, Some(to));
            assert_eq!(e.draft(), None);
        }
    }
    Ok(())
}

#[test]
fn saves_and_named_irreversible_deletes_require_exact_current_receipts() -> Result<(), Error> {
    for row in [STEP, TEMPLATE, SIGNATURE] {
        let mut e = loaded(row)?;
        let draft = Row {
            id: 2,
            name: "Other",
            item: match row.item {
                Item::Signature(_) => Item::Signature(Signature {
                    html: "<p>Old</p>",
                    ..OLD
                }),
                item => item,
            },
            ..row
        };
        e.edit(AUTH, draft)?;
        assert_eq!(e.save(READ), Err(Error::Permission));
        let save = e.save(AUTH)?;
        let mut wrong = save;
        wrong.request.id = Some(1);
        assert_eq!(e.finish(AUTH, wrong, true), Err(Error::Stale));
        let failed = e.finish(AUTH, save, false)?;
        assert_eq!(
            failed,
            Feedback {
                request: save.request,
                name: "Other",
                success: false
            }
        );
        assert_eq!(e.draft(), Some(draft));
        assert_eq!(e.rows(), &[row]);
        let retry = e.save(AUTH)?;
        assert!(e.finish(AUTH, retry, true)?.success);
        assert_eq!(e.draft(), None);
        let review = e.review(AUTH, 2)?;
        assert!(review.label.contains("Other #2"));
        assert_eq!(
            e.delete(AUTH, &review, false),
            Err(Error::ConfirmationRequired)
        );
        assert_eq!(e.rows().len(), 2);
        let delete = e.delete(AUTH, &review, true)?;
        assert_eq!(e.finish(AUTH, retry, true), Err(Error::Stale));
        assert!(!e.finish(AUTH, delete, false)?.success);
        assert_eq!(e.rows().len(), 2);
        let retry = e.delete(AUTH, &review, true)?;
        let feedback = e.finish(AUTH, retry, true)?;
        assert_eq!(feedback.request.operation, Operation::Delete);
        assert_eq!(feedback.name, draft.name);
        assert_eq!(e.rows().len(), 1);
        assert_eq!(e.undo(AUTH), Err(Error::Invalid));
    }
    Ok(())
}

#[test]
fn names_do_not_overwrite_another_template_or_rebase_a_stale_edit() -> Result<(), Error> {
    let mut e = loaded(TEMPLATE)?;
    e.edit(
        AUTH,
        Row {
            id: 9,
            name: " Thanks\t",
            ..TEMPLATE
        },
    )?;
    assert_eq!(e.save(AUTH), Err(Error::Conflict));
    e.navigate(SCOPE, Destination::Back, Decision::Discard)?;
    e.edit(AUTH, TEMPLATE)?;
    let review = e.review(AUTH, 1)?;
    assert_eq!(e.delete(AUTH, &review, true), Err(Error::Dirty));
    let refresh = e.load(SCOPE)?;
    e.loaded(
        refresh,
        Some(&[Row {
            name: "Updated",
            ..TEMPLATE
        }]),
    )?;
    assert_eq!(e.save(AUTH), Err(Error::Conflict));
    assert_eq!(e.delete(AUTH, &review, true), Err(Error::Stale));
    Ok(())
}

#[test]
fn template_subject_line_breaks_block_save_and_refresh_without_losing_edits() -> Result<(), Error> {
    let template = |subject| Row {
        item: Item::Template {
            subject,
            html: "<p>First</p>\r\n<p>Second</p>",
        },
        ..TEMPLATE
    };
    let original = template("Received");
    for subject in ["One\rTwo", "One\nTwo", "One\r\nCc: team@example.test"] {
        let mut e = loaded(original)?;
        let draft = template(subject);
        e.edit(AUTH, draft)?;
        assert_eq!(e.save(AUTH), Err(Error::Invalid));
        let load = e.load(SCOPE)?;
        assert_eq!(e.loaded(load, Some(&[draft])), Err(Error::Invalid));
        assert_eq!(e.phase(), Phase::Failed);
        assert_eq!(e.rows(), &[original]);
        assert_eq!(e.draft(), Some(draft));
    }
    Ok(())
}

#[test]
fn icon_and_action_names_are_bounded_and_target_specific() -> Result<(), Error> {
    assert!(ICONS
        .iter()
        .all(|(icon, name)| !icon.is_empty() && !name.is_empty()));
    for (index, purpose) in ["move to folder", "categorize", "forward to address"]
        .iter()
        .enumerate()
    {
        let label = STEP.remove_label(SCOPE, index)?;
        assert!(label.contains(*purpose) && label.contains("Triage #1"));
    }
    assert_eq!(
        STEP.remove_label(SCOPE, 1)?,
        "Remove action 2 (categorize) from Triage #1"
    );
    assert_eq!(STEP.remove_label(SCOPE, usize::MAX), Err(Error::Invalid));
    for invalid in [
        Action::MoveToFolder(" "),
        Action::MoveToFolder("Finance\r\n"),
        Action::MoveToRole("\tinbox"),
        Action::Categorize(""),
        Action::Categorize("\nInvoices"),
        Action::ForwardTo("a@@b"),
    ] {
        let actions = [invalid];
        let step = Row {
            item: Item::Step {
                position: 0,
                icon: "Zap",
                actions: &actions,
            },
            ..STEP
        };
        assert_eq!(step.remove_label(SCOPE, 0), Err(Error::Invalid));
        let mut e = loaded(STEP)?;
        e.edit(AUTH, step)?;
        assert_eq!(e.save(AUTH), Err(Error::Invalid));
        assert_eq!(
            e.navigate(SCOPE, Destination::Back, Decision::Ask),
            Err(Error::Dirty)
        );
        let load = e.load(SCOPE)?;
        assert_eq!(e.loaded(load, Some(&[step])), Err(Error::Invalid));
        assert_eq!(e.rows(), &[STEP]);
        assert_eq!(e.draft(), Some(step));
    }
    Ok(())
}

#[test]
fn forwarding_enforces_smtp_octet_limits_on_save_and_reload() -> Result<(), Error> {
    let local = "é".repeat(32);
    let label = "b".repeat(63);
    let domain = format!("{}.{label}.{label}.test", "a".repeat(56));
    let limit = format!("{local}@{domain}");
    assert_eq!(limit.len(), 254);
    // A single é encodes to xn--9ca, eight octets with its DNS length byte.
    let prefix = "é.".repeat(30);
    for (address, error) in [
        (format!("{local}a@example.test"), Some(Error::Limit)),
        (format!("{local}@a{domain}"), Some(Error::Limit)),
        (limit, None),
        (format!("team@{}.test", "é".repeat(57)), None),
        (
            format!("team@{}.test", "é".repeat(58)),
            Some(Error::Invalid),
        ),
        (format!("team@a{}.test", "é".repeat(55)), None),
        (
            format!("team@a{}.test", "é".repeat(56)),
            Some(Error::Invalid),
        ),
        (format!("team@é{}.test", "ü".repeat(55)), None),
        (
            format!("team@é{}.test", "ü".repeat(56)),
            Some(Error::Invalid),
        ),
        (format!("team@{prefix}abcdefgh.test"), None),
        (format!("team@{prefix}abcdefghi.test"), Some(Error::Invalid)),
    ] {
        let actions = [Action::ForwardTo(&address)];
        let draft = Row {
            item: Item::Step {
                position: 1,
                icon: "Forward",
                actions: &actions,
            },
            ..STEP
        };
        let mut e = loaded(STEP)?;
        e.edit(AUTH, draft)?;
        if let Some(error) = error {
            assert_eq!(e.save(AUTH), Err(error));
            let load = e.load(SCOPE)?;
            assert_eq!(e.loaded(load, Some(&[draft])), Err(error));
            assert_eq!(e.rows(), &[STEP]);
            assert_eq!(e.draft(), Some(draft));
        } else {
            let save = e.save(AUTH)?;
            e.finish(AUTH, save, true)?;
            let load = e.load(SCOPE)?;
            e.loaded(load, Some(&[draft]))?;
            assert_eq!(e.rows(), &[draft]);
        }
    }
    Ok(())
}

#[test]
fn forwarding_rejects_empty_dot_components_on_save_and_reload() -> Result<(), Error> {
    let oversized_label = format!("team@{}.test", "a".repeat(64));
    let oversized_unicode = format!("team@{}.test", "é".repeat(60));
    for address in [
        "@example.test",
        "team@",
        ".team@example.test",
        "te..am@example.test",
        "team.@example.test",
        "team@.example.test",
        "team@example..test",
        "team@example.test.",
        "team@\u{3002}example.test",
        "team@example.\u{ff0e}test",
        "team@example.test\u{ff61}",
        "team@-example.test",
        "team@mail.example-.test",
        "team@ab--é.test",
        "team@mail.éa--b.test",
        "team@xn--é.test",
        "team@bad_name.test",
        "team@example.test/path",
        oversized_label.as_str(),
        oversized_unicode.as_str(),
        "\"team@example.test",
        "team\"@example.test",
        "\"te\"am\"@example.test",
        "\"team\\\"@example.test",
        "\"t\\éam\"@example.test",
        "<team@example.test>",
        "team@[example.test",
        "team@example.test]",
        "team@[]",
        "team@[[example.test]]",
        "team@[example.test]",
        "team@[192.0.2.256]",
        "team@[2001:db8::1]",
        "team@[IPv6:2001:db8:::1]",
        "team@[IPv6:]",
        "team@[unknown:value]",
    ] {
        let actions = [Action::ForwardTo(address)];
        let draft = Row {
            item: Item::Step {
                position: 1,
                icon: "Forward",
                actions: &actions,
            },
            ..STEP
        };
        let mut e = loaded(STEP)?;
        e.edit(AUTH, draft)?;
        assert_eq!(e.save(AUTH), Err(Error::Invalid));
        let load = e.load(SCOPE)?;
        assert_eq!(e.loaded(load, Some(&[draft])), Err(Error::Invalid));
        assert_eq!(e.rows(), &[STEP]);
        assert_eq!(e.draft(), Some(draft));
    }
    let unicode = format!("team@{}.test", "é".repeat(40));
    loaded(Row {
        item: Item::Step {
            position: 1,
            icon: "Forward",
            actions: &[
                Action::ForwardTo("team.mail@example.test"),
                Action::ForwardTo("team_name+alerts@mail-2.example.test"),
                Action::ForwardTo("team@bücher.test"),
                Action::ForwardTo("team@xn--bcher-kva.test"),
                Action::ForwardTo("team@é--a.test"),
                Action::ForwardTo(&unicode),
                Action::ForwardTo("\"team..mail\"@example.test"),
                Action::ForwardTo("\"te\\\"am\"@example.test"),
                Action::ForwardTo("\"téam\"@example.test"),
                Action::ForwardTo("team@[192.0.2.1]"),
                Action::ForwardTo("team@[IPv6:2001:db8::1]"),
            ],
        },
        ..STEP
    })?;
    Ok(())
}

#[test]
fn lossless_restore_is_independent_of_flat_editability() -> Result<(), Error> {
    let mut e = loaded(RULE)?;
    let controls = RULE.controls(AUTH)?;
    assert!(controls.checked && controls.can_undo && controls.toggle_label.contains("Invoices #1"));
    assert_eq!(controls.read_only, Some(ReadOnly::CannotRoundTrip));
    assert_eq!(RULE.controls(READ)?.read_only, Some(ReadOnly::Permission));
    assert!(!RULE.controls(READ)?.can_toggle);
    let simplified = Rule {
        flat_lossless: true,
        conditions: "[]",
        ..NESTED
    };
    assert_eq!(
        e.edit(
            AUTH,
            Row {
                item: Item::Rule(simplified),
                ..RULE
            }
        ),
        Err(Error::ReadOnly)
    );
    let review = e.review(AUTH, 1)?;
    assert_eq!(review.impact, Impact::StopsRule);
    let remove = e.delete(AUTH, &review, false)?;
    e.finish(AUTH, remove, true)?;
    assert!(e.rows().is_empty());
    let undo = e.undo(AUTH)?;
    e.finish(AUTH, undo, false)?;
    let undo = e.undo(AUTH)?;
    e.finish(AUTH, undo, true)?;
    assert_eq!(e.rows(), &[RULE]);
    assert_eq!(e.undo(AUTH), Err(Error::Invalid));
    Ok(())
}

#[test]
fn previews_sort_by_priority_and_id_and_never_include_delivery_actions() -> Result<(), Error> {
    let flag = RuleAction {
        kind: "flag",
        source: r#"{"type":"flag"}"#,
    };
    let mixed = [
        flag,
        RuleAction {
            kind: "bcc",
            source: r#"{"type":"bcc"}"#,
        },
    ];
    let forward = [
        flag,
        RuleAction {
            kind: "forward_to",
            source: r#"{"type":"forward_to"}"#,
        },
    ];
    let row = |id, rule| Row {
        id,
        item: Item::Rule(rule),
        ..RULE
    };
    let rows = [
        row(8, NESTED),
        row(
            4,
            Rule {
                actions: &forward,
                ..NESTED
            },
        ),
        row(
            3,
            Rule {
                enabled: false,
                ..NESTED
            },
        ),
        row(
            9,
            Rule {
                priority: 1,
                actions: &mixed,
                ..NESTED
            },
        ),
        row(
            2,
            Rule {
                run_on: RunOn::Client,
                ..NESTED
            },
        ),
        RULE,
    ];
    let mut e = Editor::new(SCOPE, Kind::Rule)?;
    let load = e.load(SCOPE)?;
    e.loaded(load, Some(&rows))?;
    let previews = e.rule_previews(SCOPE)?;
    assert_eq!(
        previews.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![9, 1, 8]
    );
    assert!(previews.iter().all(|p| p.actions == [flag]));
    assert_eq!(e.rows().len(), rows.len());
    Ok(())
}

#[test]
fn changed_rules_cannot_inherit_or_assert_recovery_evidence() -> Result<(), Error> {
    let rule = Rule {
        flat_lossless: true,
        conditions: "[]",
        ..NESTED
    };
    let original = Row {
        item: Item::Rule(rule),
        ..RULE
    };
    let mut e = loaded(original)?;
    assert!(e.review(AUTH, 1)?.undoable);
    e.edit(
        AUTH,
        Row {
            name: "Updated",
            ..original
        },
    )?;
    let save = e.save(AUTH)?;
    e.finish(AUTH, save, true)?;
    assert!(!e.review(AUTH, 1)?.undoable);
    let actions = [RuleAction {
        kind: "flag",
        source: r#"{"type":"flag"}"#,
    }; 21];
    let oversized = Row {
        item: Item::Rule(Rule {
            actions: &actions,
            ..rule
        }),
        ..original
    };
    assert!(!oversized.controls(AUTH)?.can_undo);
    assert_eq!(e.edit(AUTH, oversized), Err(Error::ReadOnly));
    Ok(())
}

#[test]
fn successful_save_after_revocation_invalidates_the_old_delete_review() -> Result<(), Error> {
    let original = Row {
        item: Item::Rule(Rule {
            flat_lossless: true,
            conditions: "[]",
            ..NESTED
        }),
        ..RULE
    };
    let mut e = loaded(original)?;
    let review = e.review(AUTH, original.id)?;
    assert!(review.undoable);
    e.edit(
        AUTH,
        Row {
            name: "Updated",
            ..original
        },
    )?;
    let changed = e.draft().ok_or(Error::Invalid)?;
    let save = e.save(AUTH)?;
    assert_eq!(e.finish(READ, save, true), Err(Error::Permission));
    assert_eq!(e.draft(), Some(changed));
    assert_eq!(e.rows(), &[original]);
    e.navigate(SCOPE, Destination::Back, Decision::Discard)?;
    assert_eq!(e.delete(AUTH, &review, false), Err(Error::ReadOnly));
    let load = e.load(SCOPE)?;
    e.loaded(load, Some(&[changed]))?;
    assert_eq!(e.delete(AUTH, &review, false), Err(Error::Stale));
    let current = e.review(AUTH, changed.id)?;
    assert_eq!(
        e.delete(AUTH, &current, false),
        Err(Error::ConfirmationRequired)
    );
    Ok(())
}

#[test]
fn rule_draft_cannot_reuse_undo_evidence_from_an_intermediate_refresh() -> Result<(), Error> {
    let row = |stop_processing| Row {
        item: Item::Rule(Rule {
            flat_lossless: true,
            conditions: "[]",
            stop_processing,
            ..NESTED
        }),
        ..RULE
    };
    let original = row(true);
    let changed = row(false);
    let mut e = loaded(original)?;
    e.edit(AUTH, original)?;
    let load = e.load(SCOPE)?;
    e.loaded(load, Some(&[changed]))?;
    e.edit(AUTH, changed)?;
    assert_eq!(e.save(AUTH), Err(Error::Conflict));
    let load = e.load(SCOPE)?;
    e.loaded(load, Some(&[original]))?;
    let save = e.save(AUTH)?;
    e.finish(AUTH, save, true)?;
    let review = e.review(AUTH, changed.id)?;
    assert_eq!(
        e.delete(AUTH, &review, false),
        Err(Error::ConfirmationRequired)
    );
    let load = e.load(SCOPE)?;
    e.loaded(load, Some(&[changed]))?;
    assert!(e.review(AUTH, changed.id)?.undoable);
    Ok(())
}

#[test]
fn delivery_and_unverified_rules_require_confirmation() -> Result<(), Error> {
    let delivery = Rule {
        enabled: false,
        actions: &[RuleAction {
            kind: "forward_to",
            source: r#"{"type":"forward_to"}"#,
        }],
        ..NESTED
    };
    let forward = Row {
        item: Item::Rule(delivery),
        ..RULE
    };
    assert!(!forward.controls(AUTH)?.can_toggle);
    assert_eq!(forward.controls(AUTH)?.read_only, Some(ReadOnly::Delivery));
    for row in [
        forward,
        Row {
            item: Item::Rule(Rule {
                restore_verified: false,
                ..NESTED
            }),
            ..RULE
        },
    ] {
        let mut e = loaded(row)?;
        let review = e.review(AUTH, 1)?;
        assert_eq!(
            e.delete(AUTH, &review, false),
            Err(Error::ConfirmationRequired)
        );
        assert_eq!(e.rows(), &[row]);
    }
    Ok(())
}

#[test]
fn signature_preview_reopen_and_compose_use_the_same_escaped_source() -> Result<(), Error> {
    assert_eq!(signature_html(Some(OLD), OLD.plain)?, OLD.html);
    let plain = "A & <B>\r\n\"Thanks\"'";
    let html = signature_html(Some(OLD), plain)?;
    assert_eq!(html, "<p>A &amp; &lt;B&gt;<br>&quot;Thanks&quot;&#39;</p>");
    for (new_mail, reply, role) in [
        (true, true, "both"),
        (false, true, "reply"),
        (true, false, "new"),
        (false, false, "none"),
    ] {
        let mut e = loaded(SIGNATURE)?;
        e.edit(
            AUTH,
            Row {
                item: Item::Signature(Signature { plain, ..OLD }),
                ..SIGNATURE
            },
        )?;
        assert_eq!(e.save(AUTH), Err(Error::Invalid));
        let defaults = Defaults { new_mail, reply };
        let sig = Signature {
            plain,
            html: &html,
            defaults,
        };
        e.edit(
            AUTH,
            Row {
                item: Item::Signature(sig),
                ..SIGNATURE
            },
        )?;
        let save = e.save(AUTH)?;
        e.finish(AUTH, save, true)?;
        let saved = e.rows().to_vec();
        let load = e.load(SCOPE)?;
        e.loaded(load, Some(&saved))?;
        let Some(Item::Signature(reopened)) = e.rows().first().map(|r| r.item) else {
            return Err(Error::Invalid);
        };
        assert_eq!(reopened.defaults.default_for(), role);
        assert_eq!(reopened.compose(false)?, new_mail.then_some(html.as_str()));
        assert_eq!(reopened.compose(true)?, reply.then_some(html.as_str()));
        let review = e.review(AUTH, 1)?;
        assert!(review.label.contains(SIGNATURE.name));
        assert_eq!(review.impact, Impact::ClearsDefaults(defaults));
    }
    Ok(())
}

fn config() -> Config {
    let de = Content {
        subject: "😀Gast".into(),
        plain: "😀Gast".into(),
        html: "😀Gast".into(),
    };
    Config {
        scope: SCOPE,
        de,
        en: Content {
            subject: "Hi {{Username}}".into(),
            plain: "{{OrgName}}".into(),
            html: "{{Unknown}}".into(),
        },
        zh: Content {
            subject: "欢迎".into(),
            plain: "你好".into(),
            html: String::new(),
        },
    }
}

const SELECTION: Selection = Selection {
    scope: SCOPE,
    locale: Locale::De,
    revision: 0,
    field: Some(Field::Html),
    start: 2,
    end: 6,
};
const SAMPLES: [&str; 5] = [
    "Mia",
    "mia@example.test",
    "mia",
    "{{Email}}",
    "https://example.test",
];

#[test]
fn selection_and_single_pass_preview_stay_on_the_active_language_and_field() -> Result<(), Error> {
    let original = config();
    for field in [Field::Subject, Field::Plain, Field::Html] {
        for end in [2, 6] {
            let mut w = Welcome::new(AUTH, &original, Locale::De)?;
            let sel = Selection {
                field: Some(field),
                end,
                ..SELECTION
            };
            let caret = w.insert(AUTH, sel, "{{DisplayName}}")?;
            assert_eq!(
                caret,
                Selection {
                    revision: 1,
                    start: 17,
                    end: 17,
                    ..sel
                }
            );
            let mut expected = original.de.clone();
            let changed = match field {
                Field::Subject => &mut expected.subject,
                Field::Plain => &mut expected.plain,
                Field::Html => &mut expected.html,
            };
            *changed = if end == 6 {
                "😀Mia".into()
            } else {
                "😀MiaGast".into()
            };
            assert_eq!(w.preview(AUTH, SAMPLES)?, expected);
            assert_eq!(w.insert(AUTH, sel, "{{Email}}"), Err(Error::Stale));
            w.select(AUTH, Locale::En)?;
            let en = w.preview(AUTH, SAMPLES)?;
            assert_eq!(en.subject, "Hi mia");
            assert_eq!(en.plain, "{{Email}}");
            assert_eq!(en.html, "{{Unknown}}");
            w.select(AUTH, Locale::Zh)?;
            assert_eq!(w.current(AUTH)?, &original.zh);
        }
    }
    Ok(())
}

#[test]
fn bad_selections_permissions_and_oversized_expansions_never_redirect() -> Result<(), Error> {
    let original = config();
    let mut w = Welcome::new(AUTH, &original, Locale::De)?;
    for (start, end) in [(1, 2), (2, 1), (6, 2), (2, usize::MAX)] {
        assert_eq!(
            w.insert(
                AUTH,
                Selection {
                    start,
                    end,
                    ..SELECTION
                },
                "{{Email}}"
            ),
            Err(Error::InvalidSelection)
        );
    }
    assert_eq!(
        w.insert(
            AUTH,
            Selection {
                field: None,
                ..SELECTION
            },
            "{{Email}}"
        ),
        Err(Error::UnsupportedField)
    );
    assert_eq!(
        w.insert(
            AUTH,
            Selection {
                locale: Locale::En,
                ..SELECTION
            },
            "{{Email}}"
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        w.insert(READ, SELECTION, "{{Email}}"),
        Err(Error::Permission)
    );
    assert_eq!(
        w.insert(AUTH, SELECTION, "{{Unknown}}"),
        Err(Error::Invalid)
    );
    assert_eq!(
        w.begin(
            Access {
                welcome_admin: false,
                ..AUTH
            },
            MailOp::Test
        ),
        Err(Error::Permission)
    );
    assert_eq!(w.current(AUTH)?, &original.de);
    assert!(!w.dirty());
    let mut large = config();
    large.de.plain = "{{Email}}".repeat(1000);
    let w = Welcome::new(AUTH, &large, Locale::De)?;
    let value = "x".repeat(512);
    assert_eq!(w.preview(AUTH, [value.as_str(); 5]), Err(Error::Limit));
    Ok(())
}

#[test]
fn welcome_preview_bounds_expanded_subject_separately_from_body() -> Result<(), Error> {
    let mut original = config();
    original.en.subject = "{{Username}}{{Username}}".into();
    original.en.plain = "{{Username}}".repeat(3);
    let value = "é".repeat(256);
    let samples = [value.as_str(); 5];
    let w = Welcome::new(AUTH, &original, Locale::En)?;
    let preview = w.preview(AUTH, samples)?;
    assert_eq!(preview.subject, value.repeat(2));
    assert_eq!(preview.plain, value.repeat(3));
    for subject in ["{{Username}}{{Username}}!", "!{{Username}}{{Username}}"] {
        original.en.subject = subject.into();
        let w = Welcome::new(AUTH, &original, Locale::En)?;
        assert_eq!(w.preview(AUTH, samples), Err(Error::Limit));
        assert_eq!(w.current(AUTH)?, &original.en);
    }
    Ok(())
}

#[test]
fn failed_load_retries_in_place_and_late_results_preserve_edits() -> Result<(), Error> {
    let original = config();
    let mut w = Welcome::new(AUTH, &original, Locale::De)?;
    let load = w.begin(AUTH, MailOp::Load)?;
    assert_eq!(w.finish(AUTH, load, Receipt::Load(None))?, Outcome::Failed);
    assert!(w.load_failed());
    let retry = w.begin(AUTH, MailOp::Load)?;
    w.insert(AUTH, SELECTION, "{{Email}}")?;
    assert_eq!(
        w.finish(AUTH, load, Receipt::Load(Some(&original))),
        Err(Error::Stale)
    );
    assert_eq!(
        w.finish(AUTH, retry, Receipt::Load(Some(&original)))?,
        Outcome::Preserved
    );
    assert!(!w.load_failed());
    assert!(w.dirty());
    assert_eq!(w.current(AUTH)?.html, "😀{{Email}}");
    let fresh = w.begin(AUTH, MailOp::Load)?;
    assert_eq!(
        w.finish(AUTH, fresh, Receipt::Load(Some(&original)))?,
        Outcome::Preserved
    );
    Ok(())
}

#[test]
fn welcome_load_denied_at_completion_requires_a_fresh_read() -> Result<(), Error> {
    let original = config();
    let revoked = Access {
        welcome_admin: false,
        ..AUTH
    };
    for data in [None, Some(&original)] {
        let mut w = Welcome::new(AUTH, &original, Locale::De)?;
        w.insert(AUTH, SELECTION, "{{Email}}")?;
        let load = w.begin(AUTH, MailOp::Load)?;
        assert_eq!(
            w.finish(revoked, load, Receipt::Load(data)),
            Err(Error::Permission)
        );
        assert!(w.load_failed());
        assert_eq!(w.begin(AUTH, MailOp::Test), Err(Error::ReadOnly));
        assert_eq!(w.begin(AUTH, MailOp::Save), Err(Error::ReadOnly));
        let retry = w.begin(AUTH, MailOp::Load)?;
        assert_eq!(
            w.finish(AUTH, retry, Receipt::Load(Some(&original)))?,
            Outcome::Preserved
        );
        assert_eq!(w.current(AUTH)?.html, "😀{{Email}}");
        let save = w.begin(AUTH, MailOp::Save)?;
        assert_eq!(w.finish(AUTH, save, Receipt::Save(true))?, Outcome::Success);
    }
    Ok(())
}

#[test]
fn test_send_never_saves_and_a_save_cannot_clear_a_newer_revision() -> Result<(), Error> {
    let mut w = Welcome::new(AUTH, &config(), Locale::De)?;
    assert_eq!(w.begin(AUTH, MailOp::Save), Err(Error::Invalid));
    let caret = w.insert(AUTH, SELECTION, "{{Email}}")?;
    for success in [false, true] {
        let test = w.begin(AUTH, MailOp::Test)?;
        assert_eq!(w.begin(AUTH, MailOp::Save), Err(Error::Busy));
        assert_eq!(w.finish(AUTH, test, Receipt::Save(true)), Err(Error::Stale));
        let result = w.finish(AUTH, test, Receipt::Test(success))?;
        assert_eq!(
            result,
            if success {
                Outcome::Success
            } else {
                Outcome::Failed
            }
        );
        assert!(w.dirty());
    }
    let save = w.begin(AUTH, MailOp::Save)?;
    assert_eq!(w.finish(AUTH, save, Receipt::Save(false))?, Outcome::Failed);
    assert!(w.dirty());
    let retry = w.begin(AUTH, MailOp::Save)?;
    w.insert(AUTH, caret, "{{OrgName}}")?;
    assert_eq!(
        w.finish(AUTH, retry, Receipt::Save(true))?,
        Outcome::Preserved
    );
    assert!(w.dirty());
    let latest = w.begin(AUTH, MailOp::Save)?;
    assert_eq!(
        w.finish(AUTH, latest, Receipt::Save(true))?,
        Outcome::Success
    );
    assert!(!w.dirty());
    Ok(())
}

#[test]
fn german_keyboard_layout_requires_visible_unobstructed_controls() -> Result<(), Error> {
    for width in [320, 390, 768] {
        for dirty in [false, true] {
            let test = Control {
                name: "Testnachricht an mich senden",
                left: 12.0,
                right: 308.0,
                top: 312.0,
                bottom: 356.0,
                text_right: 252.0,
                reachable: true,
            };
            let save = Control {
                name: "Speichern",
                top: 364.0,
                bottom: 408.0,
                reachable: dirty,
                ..test
            };
            let discard = Control {
                name: "Änderungen verwerfen",
                top: 416.0,
                bottom: 460.0,
                ..save
            };
            let mut layout = Layout {
                width,
                dirty,
                body_bottom: 300.0,
                caret_bottom: 296.0,
                test,
                save,
                discard,
            };
            layout.verify()?;
            layout.save.top = 320.0;
            assert_eq!(layout.verify(), Err(Error::Conflict));
            layout.save = save;
            layout.test.reachable = false;
            assert_eq!(layout.verify(), Err(Error::Invalid));
            layout.test = test;
            layout.test.text_right = 309.0;
            assert_eq!(layout.verify(), Err(Error::Invalid));
            layout.test = test;
            for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 330.0] {
                layout.caret_bottom = invalid;
                assert_eq!(layout.verify(), Err(Error::Invalid));
                layout.caret_bottom = 296.0;
                layout.save.right = invalid;
                assert_eq!(
                    layout.verify().is_err(),
                    !invalid.is_finite() || width == 320
                );
                layout.save = save;
            }
        }
    }
    Ok(())
}

#[test]
fn scope_mismatches_and_revocation_cannot_replace_cached_state() -> Result<(), Error> {
    assert!(matches!(
        Editor::new(Scope { user: 0, ..SCOPE }, Kind::Step),
        Err(Error::Scope)
    ));
    for foreign in [
        Scope { tenant: 2, ..SCOPE },
        Scope { user: 21, ..SCOPE },
        Scope {
            mailbox: 31,
            ..SCOPE
        },
        Scope {
            session: 41,
            ..SCOPE
        },
    ] {
        let mut e = loaded(STEP)?;
        assert_eq!(
            e.edit(
                AUTH,
                Row {
                    scope: foreign,
                    ..STEP
                }
            ),
            Err(Error::Scope)
        );
        e.edit(AUTH, STEP)?;
        let save = e.save(AUTH)?;
        assert_eq!(
            e.finish(
                AUTH,
                Ticket {
                    scope: foreign,
                    ..save
                },
                true
            ),
            Err(Error::Scope)
        );
        assert_eq!(e.finish(READ, save, true), Err(Error::Permission));
        assert_eq!(e.draft(), Some(STEP));
        let load = e.load(SCOPE)?;
        assert_eq!(
            e.loaded(
                load,
                Some(&[Row {
                    scope: foreign,
                    ..STEP
                }])
            ),
            Err(Error::Scope)
        );
        assert_eq!(e.rows(), &[STEP]);
        let mut w = Welcome::new(AUTH, &config(), Locale::De)?;
        let load = w.begin(AUTH, MailOp::Load)?;
        let data = Config {
            scope: foreign,
            ..config()
        };
        assert_eq!(
            w.finish(AUTH, load, Receipt::Load(Some(&data))),
            Err(Error::Scope)
        );
        assert!(w.load_failed());
    }
    Ok(())
}

#[test]
fn input_caps_reject_before_copy_and_sequence_never_wraps() -> Result<(), Error> {
    let mut e = loaded(STEP)?;
    let load = e.load(SCOPE)?;
    assert_eq!(e.loaded(load, Some(&[STEP; 257])), Err(Error::Limit));
    assert_eq!(e.rows(), &[STEP]);
    let many = Row {
        item: Item::Step {
            position: 0,
            icon: "Zap",
            actions: &[Action::Flag; 33],
        },
        ..STEP
    };
    assert_eq!(many.remove_label(SCOPE, 0), Err(Error::Limit));
    assert_eq!(signature_html(None, &"x".repeat(8193)), Err(Error::Limit));
    let mut requests = Requests::new(SCOPE)?;
    requests.sequence = u64::MAX;
    assert_eq!(requests.begin(Operation::Load), Err(Error::Limit));
    Ok(())
}
