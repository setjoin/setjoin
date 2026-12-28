//! U05 (#1018) from an owned contact through preview, vCard decoding and import planning.

use setjoin_calendar::{
    http::contacts_vcard::{parse, split, VCard, Value},
    vcard_exchange::{
        prepare,
        Choice::{KeepExisting, UseIncoming},
        Conflict, Error, Field,
        Field::{Company, Name, Phones, Photo, Title},
        Fields, ImportPlan,
        Locale::{Chinese, English},
        Property, Scope, Snapshot,
    },
};

const SCOPE: Scope = Scope {
    tenant_id: 11,
    mailbox_id: 22,
    book_id: 33,
    contact_id: 44,
};
const ALL: [Field; 5] = [Name, Company, Title, Phones, Photo];

fn snapshot(card: &VCard) -> Snapshot<'_> {
    Snapshot { scope: SCOPE, card }
}

fn contact() -> VCard {
    VCard {
        uid: "urn:contact:U05-1018".into(),
        fn_: "林安".into(),
        n: "Hidden;Family;;;".into(),
        org: "Lake, East; Lab".into(),
        phones: vec![
            Value {
                kind: "work".into(),
                value: "tel:+15550101;ext=07".into(),
            },
            Value {
                kind: "cell".into(),
                value: "+1 (555) 0102".into(),
            },
        ],
        photo_uri: "af".repeat(32),
        note: "Hidden note\r\nTITLE:Hidden title".into(),
        emails: vec![Value {
            kind: "home".into(),
            value: "hidden@example.test".into(),
        }],
        ..VCard::default()
    }
}

#[test]
fn every_selection_agrees_across_preview_wire_and_reimport() -> Result<(), Error> {
    let card = contact();
    let properties = [
        (Name, Property::Name("林安"), "FN:林安"),
        (
            Company,
            Property::Company("Lake, East; Lab"),
            r"ORG:Lake\, East\; Lab",
        ),
        (Title, Property::Title(""), "TITLE:"),
        (Phones, Property::Phones(&card.phones), "TEL;TYPE="),
        (
            Photo,
            Property::Photo(&card.photo_uri),
            "PHOTO;VALUE=URI:/blobs/",
        ),
    ];
    for mask in 1..(1 << properties.len()) {
        let mut expected = Fields::new();
        for (bit, (field, value, _)) in properties.iter().copied().enumerate() {
            if mask & (1 << bit) != 0 {
                expected.insert(field, value);
            }
        }
        let selected: Vec<_> = expected.keys().rev().copied().collect();
        let exchange = prepare(SCOPE, snapshot(&card), &selected)?;
        let en = exchange.preview(English);
        let zh = exchange.preview(Chinese);
        assert_eq!(en.fields, &expected);
        assert_eq!(zh.fields, &expected);
        assert_eq!((en.empty_label, zh.empty_label), ("Not provided", "未填写"));
        let alt = match (selected.contains(&Photo), selected.contains(&Name)) {
            (false, _) => (None, None),
            (true, false) => (Some("Contact photo"), Some("联系人照片")),
            (true, true) => (Some("Photo of 林安"), Some("林安的照片")),
        };
        assert_eq!((en.image_alt.as_deref(), zh.image_alt.as_deref()), alt);

        let wire = exchange.vcard();
        assert_eq!(split(wire), [wire]);
        for (field, _, marker) in properties {
            assert_eq!(
                wire.contains(marker),
                selected.contains(&field),
                "{field:?}"
            );
        }
        for excluded in ["Hidden", "NOTE:", "EMAIL", "Not provided", "未填写"] {
            assert!(!wire.contains(excluded));
        }
        let decoded = parse(wire).expect("read the selected vCard");
        assert_eq!(decoded.uid, card.uid);
        assert_eq!(decoded.n, ";;;;");
        assert_eq!(decoded.fn_.is_empty(), !selected.contains(&Name));
        assert_eq!(decoded.org.is_empty(), !selected.contains(&Company));
        assert_eq!(decoded.phones.is_empty(), !selected.contains(&Phones));
        assert_eq!(decoded.photo_uri.is_empty(), !selected.contains(&Photo));
        assert!(decoded.title.is_empty() && decoded.note.is_empty() && decoded.emails.is_empty());
        assert_eq!(
            exchange.plan_import(SCOPE, None, &[])?,
            ImportPlan::Create(expected)
        );
        assert_eq!(
            exchange.plan_import(SCOPE, Some(snapshot(&decoded)), &[])?,
            ImportPlan::Unchanged
        );
    }
    Ok(())
}

#[test]
fn maximum_card_preserves_folded_utf8_escaped_text_and_ordered_phones() -> Result<(), Error> {
    let card = VCard {
        uid: "u".repeat(512),
        fn_: format!("A{}B", "安".repeat(170)),
        org: ",".repeat(512),
        title: ";".repeat(512),
        phones: (0..16)
            .map(|i| Value {
                kind: "x".repeat(24),
                value: format!("{}{i:02}", "1".repeat(62)),
            })
            .collect(),
        ..contact()
    };
    let exchange = prepare(SCOPE, snapshot(&card), &ALL)?;
    let wire = exchange.vcard();
    assert!(wire.len() <= 8192);
    assert!(wire.contains("\r\n 安"));
    let decoded = parse(wire).expect("read folded maximum fields");
    assert_eq!(decoded.uid, card.uid);
    assert_eq!(decoded.fn_, card.fn_);
    assert_eq!(decoded.org, card.org);
    assert_eq!(decoded.title, card.title);
    assert_eq!(decoded.phones, card.phones);
    assert_eq!(decoded.photo_uri, card.photo_uri);
    assert_eq!(
        exchange.plan_import(SCOPE, Some(snapshot(&decoded)), &[])?,
        ImportPlan::Unchanged
    );
    Ok(())
}

#[test]
fn both_snapshots_must_meet_bounds_even_for_unselected_fields() -> Result<(), Error> {
    let card = contact();
    let exchange = prepare(SCOPE, snapshot(&card), &[Name])?;
    let reject = |bad: VCard, error: Error| {
        assert_eq!(prepare(SCOPE, snapshot(&bad), &[Name]).err(), Some(error));
        assert_eq!(
            exchange.plan_import(SCOPE, Some(snapshot(&bad)), &[]),
            Err(error)
        );
    };
    for uid in [
        "u".repeat(513),
        "uid\r\nNOTE:additional".into(),
        String::new(),
    ] {
        reject(VCard { uid, ..contact() }, Error::InvalidUid);
    }
    for org in ["安".repeat(171), "a\u{2029}b".into(), "trailing ".into()] {
        reject(VCard { org, ..contact() }, Error::InvalidText);
    }
    for photo_uri in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        reject(
            VCard {
                photo_uri,
                ..contact()
            },
            Error::InvalidPhoto,
        );
    }
    let first = &card.phones[0];
    for phones in [
        vec![first.clone(); 17],
        vec![Value {
            kind: "x".repeat(25),
            ..first.clone()
        }],
        vec![Value {
            value: "1".repeat(65),
            ..first.clone()
        }],
        vec![Value {
            value: "tel:+123;ext=7b".into(),
            ..first.clone()
        }],
    ] {
        reject(
            VCard {
                phones,
                ..contact()
            },
            Error::InvalidPhones,
        );
    }
    Ok(())
}

#[test]
fn company_space_after_the_fold_marker_survives_only_when_selected() -> Result<(), Error> {
    // ORG plus its colon and 71 letters occupy the first 75 bytes.
    let card = VCard {
        org: "a".repeat(71) + " Lab",
        ..contact()
    };
    let company = prepare(SCOPE, snapshot(&card), &[Company])?;
    let folded = format!("ORG:{}\r\n  Lab\r\n", "a".repeat(71));
    assert!(company.vcard().contains(&folded));
    let decoded = parse(company.vcard()).expect("read folded company");
    assert_eq!(decoded.org, card.org);
    assert_eq!(
        company.plan_import(SCOPE, Some(snapshot(&decoded)), &[])?,
        ImportPlan::Unchanged
    );
    let name = prepare(SCOPE, snapshot(&card), &[Name])?;
    assert!(!name.vcard().contains("ORG:"));
    assert_eq!(
        name.plan_import(SCOPE, None, &[])?,
        ImportPlan::Create(Fields::from([(Name, Property::Name("林安"))]))
    );
    Ok(())
}

#[test]
fn a_clear_and_a_reordered_phone_list_gate_the_entire_patch() -> Result<(), Error> {
    let card = contact();
    let exchange = prepare(SCOPE, snapshot(&card), &[Phones, Title, Company])?;
    let mut saved = VCard {
        title: "Director".into(),
        org: String::new(),
        ..contact()
    };
    saved.phones.reverse();
    let current = Some(snapshot(&saved));
    assert_eq!(
        exchange.plan_import(SCOPE, current, &[(Title, UseIncoming)])?,
        ImportPlan::Review(vec![Conflict {
            field: Phones,
            existing: Property::Phones(&saved.phones),
            incoming: Property::Phones(&card.phones),
        }])
    );
    let choices = [(Title, UseIncoming), (Phones, KeepExisting)];
    assert_eq!(
        exchange.plan_import(SCOPE, current, &choices)?,
        ImportPlan::Update(Fields::from([
            (Company, Property::Company(&card.org)),
            (Title, Property::Title("")),
        ]))
    );
    saved.title.clear();
    saved.org.clone_from(&card.org);
    let updated = Some(snapshot(&saved));
    assert_eq!(
        exchange.plan_import(SCOPE, updated, &choices),
        Err(Error::InvalidDecision)
    );
    assert_eq!(
        exchange.plan_import(SCOPE, updated, &[(Phones, KeepExisting)])?,
        ImportPlan::Unchanged
    );
    Ok(())
}

#[test]
fn five_distinct_conflicts_accept_one_decision_each() -> Result<(), Error> {
    let card = contact();
    let exchange = prepare(SCOPE, snapshot(&card), &ALL)?;
    let saved = VCard {
        fn_: "Local name".into(),
        org: "Local company".into(),
        title: "Director".into(),
        phones: vec![card.phones[0].clone()],
        photo_uri: "bc".repeat(32),
        ..contact()
    };
    let current = Some(snapshot(&saved));
    let choices = ALL.map(|field| (field, KeepExisting));
    assert_eq!(
        exchange.plan_import(SCOPE, current, &choices)?,
        ImportPlan::Unchanged
    );
    let mut extra = choices.to_vec();
    extra.push((Name, UseIncoming));
    for invalid in [&extra[..], &[(Name, KeepExisting), (Name, UseIncoming)]] {
        assert_eq!(
            exchange.plan_import(SCOPE, current, invalid),
            Err(Error::InvalidDecision)
        );
    }
    assert_eq!(
        exchange.plan_import(SCOPE, None, &choices),
        Err(Error::InvalidDecision)
    );
    Ok(())
}

#[test]
fn selection_and_target_identity_are_checked_before_exchange() -> Result<(), Error> {
    let card = contact();
    for selection in [&[][..], &[Name, Name], &[Photo; 6]] {
        assert_eq!(
            prepare(SCOPE, snapshot(&card), selection).err(),
            Some(Error::InvalidSelection)
        );
    }
    let exchange = prepare(SCOPE, snapshot(&card), &ALL)?;
    for scope in [
        Scope {
            tenant_id: 1,
            ..SCOPE
        },
        Scope {
            mailbox_id: 2,
            ..SCOPE
        },
        Scope {
            book_id: 3,
            ..SCOPE
        },
        Scope {
            contact_id: 4,
            ..SCOPE
        },
    ] {
        let foreign = Snapshot { scope, card: &card };
        assert_eq!(
            prepare(SCOPE, foreign, &ALL).err(),
            Some(Error::ScopeMismatch)
        );
        assert_eq!(
            exchange.plan_import(scope, None, &[]),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            exchange.plan_import(SCOPE, Some(foreign), &[]),
            Err(Error::ScopeMismatch)
        );
    }
    let other = VCard {
        uid: card.uid.to_lowercase(),
        ..contact()
    };
    assert_eq!(
        exchange.plan_import(SCOPE, Some(snapshot(&other)), &[]),
        Err(Error::ScopeMismatch)
    );
    Ok(())
}
