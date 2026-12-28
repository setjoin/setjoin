use super::*;
use crate::quick_commands::{
    App,
    Command::{Compose, Open},
};
use Action::{Mail, RunStep};
use MailAction::{Categorize, Flag, ForwardTo, MarkRead, MoveToFolder, MoveToRole};

const OWNER: Owner = Owner {
    tenant_id: 17,
    user_id: 29,
    primary_mailbox_id: 41,
};
const SCOPE: Scope = Scope {
    owner: OWNER,
    generation: 3,
};
const ACCESS: Access<'static> = Access {
    owner: OWNER,
    personal_member: true,
    enabled_apps: &[App::Mail, App::Calendar],
    writable_mailbox: true,
};
const AUTH: Authority<'static> = Authority {
    access: ACCESS,
    generation: SCOPE.generation,
    organization_id: Some(53),
};
const PINS: Pins<'static> = Pins {
    scope: SCOPE,
    order: &[Compose, Open(App::Calendar)],
};
const KEY: TemplateKey = TemplateKey {
    organization_id: 53,
    template_id: 67,
    revision: 5,
};
const TEMPLATE: OrganizationTemplate<'static> = OrganizationTemplate {
    scope: SCOPE,
    key: KEY,
    approved: true,
    name: "Follow up",
    body: "Draft\r\n\tLiteral <text>",
};
const STEP: Step<'static> = Step {
    scope: SCOPE,
    id: 1,
    name: "Triage",
    actions: &[Mail(Flag)],
};
const CHILD: Step<'static> = Step {
    id: 2,
    name: "File",
    actions: &[Mail(MoveToFolder("Invoices")), Mail(MarkRead)],
    ..STEP
};

fn denied(auth: Authority<'_>, scope: Scope) {
    let pins = Pins { scope, ..PINS };
    let template = OrganizationTemplate { scope, ..TEMPLATE };
    let step = Step { scope, ..STEP };
    assert_eq!(auth.reorder_pins(pins, pins), Err(Error::Denied));
    assert_eq!(
        auth.admit_template(scope, KEY, Some(template)),
        Err(Error::Denied)
    );
    assert_eq!(auth.plan_step(scope, 1, &[step]), Err(Error::Denied));
}

#[test]
fn isolate_requests_and_each_source_row() {
    for scope in [
        Scope {
            owner: Owner {
                tenant_id: 18,
                ..OWNER
            },
            ..SCOPE
        },
        Scope {
            owner: Owner {
                user_id: 30,
                ..OWNER
            },
            ..SCOPE
        },
        Scope {
            owner: Owner {
                primary_mailbox_id: 42,
                ..OWNER
            },
            ..SCOPE
        },
        Scope {
            generation: 2,
            ..SCOPE
        },
        Scope {
            generation: 4,
            ..SCOPE
        },
    ] {
        denied(AUTH, scope);
        let pins = Pins { scope, ..PINS };
        assert_eq!(AUTH.reorder_pins(PINS, pins), Err(Error::Denied));
        assert_eq!(AUTH.reorder_pins(pins, PINS), Err(Error::Denied));
        let template = OrganizationTemplate { scope, ..TEMPLATE };
        assert_eq!(
            AUTH.admit_template(SCOPE, KEY, Some(template)),
            Err(Error::Denied)
        );
        assert_eq!(
            AUTH.admit_template(scope, KEY, Some(TEMPLATE)),
            Err(Error::Denied)
        );
        let foreign = Step { scope, ..CHILD };
        assert_eq!(
            AUTH.plan_step(SCOPE, 1, &[STEP, foreign]),
            Err(Error::Denied)
        );
        assert_eq!(AUTH.plan_step(scope, 1, &[STEP]), Err(Error::Denied));
    }
}

#[test]
fn matching_invalid_identity_or_generation_still_fails() {
    for n in [0, -1] {
        for owner in [
            Owner {
                tenant_id: n,
                ..OWNER
            },
            Owner {
                user_id: n,
                ..OWNER
            },
            Owner {
                primary_mailbox_id: n,
                ..OWNER
            },
        ] {
            let access = Access { owner, ..ACCESS };
            denied(Authority { access, ..AUTH }, Scope { owner, ..SCOPE });
        }
        denied(
            Authority {
                generation: n,
                ..AUTH
            },
            Scope {
                generation: n,
                ..SCOPE
            },
        );
    }
    for access in [
        Access {
            personal_member: false,
            ..ACCESS
        },
        Access {
            enabled_apps: &[],
            ..ACCESS
        },
        Access {
            enabled_apps: &[App::Mail, App::Mail],
            ..ACCESS
        },
    ] {
        denied(Authority { access, ..AUTH }, SCOPE);
    }
}

#[test]
fn mail_operations_require_live_write_access_even_when_calendar_is_available() {
    for access in [
        Access {
            writable_mailbox: false,
            ..ACCESS
        },
        Access {
            enabled_apps: &[App::Calendar],
            ..ACCESS
        },
    ] {
        let auth = Authority { access, ..AUTH };
        assert_eq!(
            auth.admit_template(SCOPE, KEY, Some(TEMPLATE)),
            Err(Error::Denied)
        );
        assert_eq!(auth.plan_step(SCOPE, 1, &[STEP]), Err(Error::Denied));
        assert_eq!(auth.reorder_pins(PINS, PINS), Err(Error::InvalidOrder));
    }
}

#[test]
fn only_visible_slots_move_and_empty_stays_empty() -> Result<(), Error> {
    let calendar = Open(App::Calendar);
    let hidden = Open(App::Chat);
    let saved = Pins {
        order: &[Compose, hidden, calendar],
        ..PINS
    };
    let moved = Pins {
        order: &[calendar, Compose],
        ..PINS
    };
    let plan = AUTH.reorder_pins(saved, moved)?;
    assert_eq!(plan.record().scope, SCOPE);
    assert_eq!(plan.record().order, &[calendar, hidden, Compose]);
    let empty = Pins { order: &[], ..PINS };
    assert_eq!(AUTH.reorder_pins(empty, empty)?.record(), empty);
    let hidden_only = Pins {
        order: &[hidden],
        ..PINS
    };
    assert_eq!(AUTH.reorder_pins(hidden_only, empty)?.record(), hidden_only);
    for order in [
        &[Compose, Compose][..],
        &[Compose],
        &[calendar, hidden],
        &[Compose, Open(App::Mail)],
        &[Compose, calendar, hidden],
        &[Compose; 11],
    ] {
        assert_eq!(
            AUTH.reorder_pins(saved, Pins { order, ..PINS }),
            Err(Error::InvalidOrder)
        );
    }
    for order in [&[hidden, hidden][..], &[Compose; 11]] {
        assert_eq!(
            AUTH.reorder_pins(Pins { order, ..PINS }, empty),
            Err(Error::InvalidOrder)
        );
    }
    Ok(())
}

#[test]
fn reorder_full_ten_pin_catalog() -> Result<(), Error> {
    let apps = [
        App::Mail,
        App::Calendar,
        App::Contacts,
        App::Tasks,
        App::Notes,
        App::Approvals,
        App::Drive,
        App::Chat,
        App::Meet,
    ];
    let auth = Authority {
        access: Access {
            enabled_apps: &apps,
            ..ACCESS
        },
        ..AUTH
    };
    let mut order = vec![Compose];
    order.extend(apps.map(Open));
    let reversed: Vec<_> = order.iter().rev().copied().collect();
    let saved = Pins {
        order: &order,
        ..PINS
    };
    let requested = Pins {
        order: &reversed,
        ..PINS
    };
    assert_eq!(auth.reorder_pins(saved, requested)?.record(), requested);
    Ok(())
}

#[test]
fn require_current_approved_organization_revision() {
    assert_eq!(
        AUTH.admit_template(SCOPE, KEY, Some(TEMPLATE)),
        Ok(TEMPLATE)
    );
    assert_eq!(AUTH.admit_template(SCOPE, KEY, None), Err(Error::Denied));
    let draft = OrganizationTemplate {
        approved: false,
        ..TEMPLATE
    };
    assert_eq!(
        AUTH.admit_template(SCOPE, KEY, Some(draft)),
        Err(Error::Denied)
    );
    for organization_id in [None, Some(54)] {
        let auth = Authority {
            organization_id,
            ..AUTH
        };
        assert_eq!(
            auth.admit_template(SCOPE, KEY, Some(TEMPLATE)),
            Err(Error::Denied)
        );
    }
    for selected in [
        TemplateKey {
            organization_id: 54,
            ..KEY
        },
        TemplateKey {
            template_id: 68,
            ..KEY
        },
        TemplateKey { revision: 4, ..KEY },
        TemplateKey { revision: 6, ..KEY },
    ] {
        assert_eq!(
            AUTH.admit_template(SCOPE, selected, Some(TEMPLATE)),
            Err(Error::Denied)
        );
    }
    for n in [0, -1] {
        for key in [
            TemplateKey {
                organization_id: n,
                ..KEY
            },
            TemplateKey {
                template_id: n,
                ..KEY
            },
            TemplateKey { revision: n, ..KEY },
        ] {
            let auth = Authority {
                organization_id: Some(key.organization_id),
                ..AUTH
            };
            let row = OrganizationTemplate { key, ..TEMPLATE };
            assert_eq!(
                auth.admit_template(SCOPE, key, Some(row)),
                Err(Error::Denied)
            );
        }
    }
}

#[test]
fn bound_literal_template_text_in_utf8_bytes() {
    let name = "é".repeat(64);
    let body = "é".repeat(32_768);
    let row = OrganizationTemplate {
        name: &name,
        body: &body,
        ..TEMPLATE
    };
    assert_eq!(AUTH.admit_template(SCOPE, KEY, Some(row)), Ok(row));
    for row in [
        OrganizationTemplate {
            name: &format!("{name}x"),
            ..TEMPLATE
        },
        OrganizationTemplate {
            body: &format!("{body}x"),
            ..TEMPLATE
        },
    ] {
        assert_eq!(
            AUTH.admit_template(SCOPE, KEY, Some(row)),
            Err(Error::Limit)
        );
    }
    for body in ["", " \t\n", "a\0b", "a\rb", "a\r", "a\u{7f}"] {
        let row = OrganizationTemplate { body, ..TEMPLATE };
        assert_eq!(
            AUTH.admit_template(SCOPE, KEY, Some(row)),
            Err(Error::InvalidText)
        );
    }
}

#[test]
fn flatten_in_order_and_reject_delivery_at_every_depth() -> Result<(), Error> {
    let root = Step {
        actions: &[Mail(Flag), RunStep(2), Mail(Categorize("Paid"))],
        ..STEP
    };
    let plan = AUTH.plan_step(SCOPE, 1, &[root, CHILD])?;
    assert_eq!(plan.scope(), SCOPE);
    assert_eq!(plan.step_id(), 1);
    assert_eq!(
        plan.actions(),
        &[Flag, MoveToFolder("Invoices"), MarkRead, Categorize("Paid")]
    );
    let unsafe_step = Step {
        actions: &[Mail(ForwardTo("outside@example.invalid"))],
        ..CHILD
    };
    assert_eq!(
        AUTH.plan_step(SCOPE, 2, &[unsafe_step]),
        Err(Error::ForbiddenAction)
    );
    for parent in [root, STEP] {
        assert_eq!(
            AUTH.plan_step(SCOPE, 1, &[parent, unsafe_step]),
            Err(Error::ForbiddenAction)
        );
    }
    Ok(())
}

#[test]
fn reject_cycles_dangling_references_and_duplicates() {
    let root = Step {
        actions: &[RunStep(2)],
        ..STEP
    };
    let back = Step {
        actions: &[RunStep(1)],
        ..CHILD
    };
    assert_eq!(AUTH.plan_step(SCOPE, 1, &[root, back]), Err(Error::Cycle));
    let recursive = Step {
        actions: &[RunStep(2)],
        ..CHILD
    };
    assert_eq!(
        AUTH.plan_step(SCOPE, 1, &[STEP, recursive]),
        Err(Error::Cycle)
    );
    for steps in [&[][..], &[root], &[CHILD]] {
        assert_eq!(AUTH.plan_step(SCOPE, 1, steps), Err(Error::MissingStep));
    }
    for step in [
        Step { id: 2, ..STEP },
        Step {
            name: "fILE",
            ..STEP
        },
        Step {
            actions: &[RunStep(2), RunStep(2)],
            ..STEP
        },
        Step {
            actions: &[RunStep(2), Mail(MarkRead)],
            ..STEP
        },
        Step {
            actions: &[Mail(Flag), Mail(Flag)],
            ..STEP
        },
    ] {
        assert_eq!(
            AUTH.plan_step(SCOPE, 1, &[step, CHILD]),
            Err(Error::Duplicate)
        );
    }
    for n in [0, -1] {
        assert_eq!(AUTH.plan_step(SCOPE, n, &[STEP]), Err(Error::InvalidId));
        let invalid = Step { id: n, ..CHILD };
        assert_eq!(
            AUTH.plan_step(SCOPE, 1, &[STEP, invalid]),
            Err(Error::InvalidId)
        );
        let actions = [RunStep(n)];
        let step = Step {
            actions: &actions,
            ..STEP
        };
        assert_eq!(AUTH.plan_step(SCOPE, 1, &[step]), Err(Error::InvalidId));
    }
}

#[test]
fn validate_labels_before_expansion_can_return_any_result() -> Result<(), Error> {
    let max = "é".repeat(160);
    let actions = [Mail(MoveToRole("archive")), Mail(Categorize(&max))];
    let step = Step {
        name: &max,
        actions: &actions,
        ..STEP
    };
    AUTH.plan_step(SCOPE, 1, &[step])?;
    for text in ["", " ", " padded", "bad\nname", "x\0y", &format!("{max}x")] {
        let error = if text.len() > 320 {
            Error::Limit
        } else {
            Error::InvalidText
        };
        let step = Step { name: text, ..STEP };
        assert_eq!(AUTH.plan_step(SCOPE, 1, &[step]), Err(error));
        for action in [MoveToFolder(text), MoveToRole(text), Categorize(text)] {
            let actions = [Mail(action)];
            let step = Step {
                actions: &actions,
                ..STEP
            };
            assert_eq!(AUTH.plan_step(SCOPE, 1, &[step]), Err(error));
        }
        let row = OrganizationTemplate {
            name: text,
            ..TEMPLATE
        };
        assert_eq!(AUTH.admit_template(SCOPE, KEY, Some(row)), Err(error));
    }
    Ok(())
}

#[test]
fn bound_catalog_and_direct_and_expanded_actions() -> Result<(), Error> {
    let names: Vec<_> = (1..=257).map(|n| format!("Step {n}")).collect();
    let steps: Vec<_> = (1..=257)
        .zip(&names)
        .map(|(id, name)| Step { id, name, ..STEP })
        .collect();
    AUTH.plan_step(SCOPE, 256, &steps[..256])?;
    assert_eq!(AUTH.plan_step(SCOPE, 1, &steps), Err(Error::Limit));

    let actions: Vec<_> = names.iter().take(33).map(|s| Mail(Categorize(s))).collect();
    for actions in [&actions[..0], &actions[..]] {
        assert_eq!(
            AUTH.plan_step(SCOPE, 1, &[Step { actions, ..STEP }]),
            Err(Error::Limit)
        );
    }
    let child = Step {
        actions: &actions[..32],
        ..CHILD
    };
    let root = Step {
        actions: &[RunStep(2)],
        ..STEP
    };
    assert_eq!(
        AUTH.plan_step(SCOPE, 1, &[root, child])?.actions().len(),
        32
    );
    let overflow = Step {
        actions: &[Mail(Flag), RunStep(2)],
        ..STEP
    };
    assert_eq!(
        AUTH.plan_step(SCOPE, 1, &[overflow, child]),
        Err(Error::Limit)
    );
    Ok(())
}

#[test]
fn bound_deep_chains_even_when_they_expand_to_one_action() -> Result<(), Error> {
    let names: Vec<_> = (1..=33).map(|n| format!("Step {n}")).collect();
    let edges: Vec<_> = (1..=33).map(|n| [RunStep(n - 1)]).collect();
    let mut steps = vec![STEP];
    for ((id, name), actions) in (2..=33).zip(&names).zip(edges.iter().skip(1)) {
        steps.push(Step {
            id,
            name,
            actions,
            ..STEP
        });
    }
    assert_eq!(AUTH.plan_step(SCOPE, 32, &steps[..32])?.actions(), &[Flag]);
    assert_eq!(AUTH.plan_step(SCOPE, 33, &steps), Err(Error::Limit));
    Ok(())
}

#[test]
fn debug_omits_owner_names_targets_and_body() -> Result<(), Error> {
    let plan = AUTH.plan_step(SCOPE, 2, &[CHILD])?;
    let pins = AUTH.reorder_pins(PINS, PINS)?;
    let action = Mail(ForwardTo("outside@example.invalid"));
    let text = format!(
        "{AUTH:?} {SCOPE:?} {PINS:?} {pins:?} {KEY:?} {TEMPLATE:?} {CHILD:?} {action:?} {plan:?}"
    );
    for secret in [
        "29",
        "41",
        "53",
        "Compose",
        "outside",
        TEMPLATE.name,
        TEMPLATE.body,
        CHILD.name,
        "Invoices",
    ] {
        assert!(!text.contains(secret));
    }
    Ok(())
}
