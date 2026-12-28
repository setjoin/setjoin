//! U05 Stage A. Preview and re-import one explicitly selected local vCard.
//! The caller authenticates the scope and supplies decoded, owned snapshots.
//! Only our bounded output goes through the permissive contacts wire reader.
//! This does not admit uploads, fetch images, grant access or write contacts.
#![forbid(unsafe_code)]

use crate::contact_dedup::{MAX_FIELD_BYTES, MAX_VALUES_PER_FIELD};
use crate::http::contacts_vcard::{self as vcard, VCard, Value};
use std::collections::BTreeMap;

const MAX_FIELDS: usize = 5;
const MAX_PHONE_BYTES: usize = 64;
const MAX_WIRE_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub book_id: i64,
    pub contact_id: i64,
}

/// Server snapshot. UID is the public vCard identifier. A nonempty photo_uri
/// must be a blob digest already verified for this contact by the caller.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub card: &'a VCard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    English,
    Chinese,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Field {
    Name,
    Company,
    Title,
    Phones,
    Photo,
}

/// Only selected properties appear. Empty values remain empty in the wire
/// projection and in import decisions, independently of the display label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Property<'a> {
    Name(&'a str),
    Company(&'a str),
    Title(&'a str),
    Phones(&'a [Value]),
    Photo(&'a str),
}

impl<'a> Property<'a> {
    fn read(field: Field, card: &'a VCard) -> Self {
        match field {
            Field::Name => Self::Name(&card.fn_),
            Field::Company => Self::Company(&card.org),
            Field::Title => Self::Title(&card.title),
            Field::Phones => Self::Phones(&card.phones),
            Field::Photo => Self::Photo(&card.photo_uri),
        }
    }

    pub fn is_empty(self) -> bool {
        match self {
            Self::Phones(values) => values.is_empty(),
            Self::Name(s) | Self::Company(s) | Self::Title(s) | Self::Photo(s) => s.is_empty(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ScopeMismatch,
    InvalidUid,
    InvalidSelection,
    InvalidText,
    InvalidPhones,
    InvalidPhoto,
    RoundTripLoss,
    InvalidDecision,
}

pub type Fields<'a> = BTreeMap<Field, Property<'a>>;

pub struct Exchange<'a> {
    scope: Scope,
    uid: &'a str,
    fields: Fields<'a>,
    wire: String,
}

pub struct Preview<'a> {
    pub fields: &'a Fields<'a>,
    pub empty_label: &'static str,
    pub image_alt: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    KeepExisting,
    UseIncoming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Conflict<'a> {
    pub field: Field,
    pub existing: Property<'a>,
    pub incoming: Property<'a>,
}

/// Create and Update contain only the selected fields to apply. Never replace
/// a whole contact from a patch. Review deliberately exposes no partial patch.
#[derive(Debug, Eq, PartialEq)]
pub enum ImportPlan<'a> {
    Create(Fields<'a>),
    Unchanged,
    Review(Vec<Conflict<'a>>),
    Update(Fields<'a>),
}

fn check_snapshot(scope: Scope, snapshot: Snapshot<'_>) -> Result<(), Error> {
    if scope != snapshot.scope
        || scope.tenant_id <= 0
        || scope.mailbox_id <= 0
        || scope.book_id <= 0
        || scope.contact_id <= 0
    {
        return Err(Error::ScopeMismatch);
    }
    let card = snapshot.card;
    if card.uid.is_empty()
        || card.uid.len() > MAX_FIELD_BYTES
        || !card
            .uid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:@".contains(&b))
    {
        return Err(Error::InvalidUid);
    }
    for text in [&card.fn_, &card.org, &card.title] {
        if text.len() > MAX_FIELD_BYTES
            || text.trim() != text
            || text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(Error::InvalidText);
        }
    }
    if card.phones.len() > MAX_VALUES_PER_FIELD || !card.phones.iter().all(valid_phone) {
        return Err(Error::InvalidPhones);
    }
    let digest = &card.photo_uri;
    if !digest.is_empty()
        && (digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    {
        return Err(Error::InvalidPhoto);
    }
    Ok(())
}

fn valid_phone(phone: &Value) -> bool {
    if phone.kind.len() > 24
        || phone.kind.is_empty()
        || !phone
            .kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || phone.value.len() > MAX_PHONE_BYTES
        || phone.value.trim() != phone.value
    {
        return false;
    }
    let number = phone.value.strip_prefix("tel:").unwrap_or(&phone.value);
    let number = match number.split_once(";ext=") {
        Some((number, ext)) if !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_digit()) => number,
        Some(_) => return false,
        None => number,
    };
    let subscriber = number.strip_prefix('+').unwrap_or(number);
    subscriber.bytes().any(|b| b.is_ascii_digit())
        && subscriber
            .bytes()
            .all(|b| b.is_ascii_digit() || b" -.()".contains(&b))
}

/// Share only the explicit allowlist. The decoded card's NOTE, structured
/// name, addresses and other unselected data never enter the projection.
pub fn prepare<'a>(
    scope: Scope,
    source: Snapshot<'a>,
    selected: &[Field],
) -> Result<Exchange<'a>, Error> {
    check_snapshot(scope, source)?;
    if selected.is_empty() || selected.len() > MAX_FIELDS {
        return Err(Error::InvalidSelection);
    }
    let mut fields = Fields::new();
    for &field in selected {
        if fields
            .insert(field, Property::read(field, source.card))
            .is_some()
        {
            return Err(Error::InvalidSelection);
        }
    }
    let uid = source.card.uid.as_str();
    let wire = render(uid, &fields);
    verify_round_trip(uid, &fields, &wire)?;
    Ok(Exchange {
        scope,
        uid,
        fields,
        wire,
    })
}

fn verify_round_trip(uid: &str, fields: &Fields<'_>, wire: &str) -> Result<(), Error> {
    if wire.len() > MAX_WIRE_BYTES {
        return Err(Error::RoundTripLoss);
    }
    // Folding and escaping must be lossless through the actual contacts reader.
    let decoded = vcard::parse(wire).map_err(|_| Error::RoundTripLoss)?;
    if decoded.uid != uid
        || !decoded.note.is_empty()
        || fields
            .iter()
            .any(|(&key, &value)| Property::read(key, &decoded) != value)
    {
        return Err(Error::RoundTripLoss);
    }
    Ok(())
}

fn render(uid: &str, fields: &Fields<'_>) -> String {
    let mut wire = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\n");
    let mut line = |text: String| {
        wire.push_str(&vcard::escape_line(&text));
        wire.push_str("\r\n");
    };
    line(format!("UID:{uid}"));
    // Mandatory v3 name properties must never fall back to an unselected N.
    if !fields.contains_key(&Field::Name) {
        line("FN:".into());
    }
    line("N:;;;;".into());
    for property in fields.values() {
        match *property {
            Property::Name(name) => line(format!("FN:{}", vcard::escape(name))),
            Property::Company(org) => line(format!("ORG:{}", vcard::escape(org))),
            Property::Title(title) => line(format!("TITLE:{}", vcard::escape(title))),
            Property::Phones(phones) => {
                for phone in phones {
                    line(format!(
                        "TEL;TYPE={}:{}",
                        phone.kind,
                        vcard::escape(&phone.value)
                    ));
                }
            }
            Property::Photo("") => {}
            Property::Photo(sha) => line(format!("PHOTO;VALUE=URI:/blobs/{sha}")),
        }
    }
    wire.push_str("END:VCARD\r\n");
    wire
}

impl Exchange<'_> {
    pub fn vcard(&self) -> &str {
        &self.wire
    }

    pub fn preview(&self, locale: Locale) -> Preview<'_> {
        let (empty_label, fallback) = match locale {
            Locale::English => ("Not provided", "Contact photo"),
            Locale::Chinese => ("未填写", "联系人照片"),
        };
        let image_alt = self
            .fields
            .get(&Field::Photo)
            .filter(|p| !p.is_empty())
            .map(|_| match self.fields.get(&Field::Name) {
                Some(Property::Name(name)) if !name.is_empty() => match locale {
                    Locale::English => format!("Photo of {name}"),
                    Locale::Chinese => format!("{name}的照片"),
                },
                _ => fallback.to_owned(),
            });
        Preview {
            fields: &self.fields,
            empty_label,
            image_alt,
        }
    }

    /// Recheck the authenticated target and the current UID. A conflicting
    /// phone list is reviewed as a unit to preserve order, types and extensions.
    pub fn plan_import<'a>(
        &'a self,
        scope: Scope,
        current: Option<Snapshot<'a>>,
        choices: &[(Field, Choice)],
    ) -> Result<ImportPlan<'a>, Error> {
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if choices.len() > MAX_FIELDS {
            return Err(Error::InvalidDecision);
        }
        let Some(current) = current else {
            return if choices.is_empty() {
                Ok(ImportPlan::Create(self.fields.clone()))
            } else {
                Err(Error::InvalidDecision)
            };
        };
        check_snapshot(scope, current)?;
        if current.card.uid != self.uid {
            return Err(Error::ScopeMismatch);
        }
        let mut decisions = BTreeMap::new();
        for &(field, choice) in choices {
            if decisions.insert(field, choice).is_some() {
                return Err(Error::InvalidDecision);
            }
        }
        let mut patch = Fields::new();
        let mut conflicts = Vec::new();
        for (&field, &incoming) in &self.fields {
            let existing = Property::read(field, current.card);
            if existing == incoming {
                continue;
            }
            if !existing.is_empty() {
                match decisions.remove(&field) {
                    Some(Choice::KeepExisting) => continue,
                    Some(Choice::UseIncoming) => {}
                    None => {
                        conflicts.push(Conflict {
                            field,
                            existing,
                            incoming,
                        });
                        continue;
                    }
                }
            }
            patch.insert(field, incoming);
        }
        if !decisions.is_empty() {
            return Err(Error::InvalidDecision);
        }
        if !conflicts.is_empty() {
            Ok(ImportPlan::Review(conflicts))
        } else if patch.is_empty() {
            Ok(ImportPlan::Unchanged)
        } else {
            Ok(ImportPlan::Update(patch))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Choice::{KeepExisting, UseIncoming};
    use Field::{Company, Name, Phones, Photo, Title};
    use Locale::{Chinese, English};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        mailbox_id: 2,
        book_id: 3,
        contact_id: 4,
    };
    const ALL: [Field; MAX_FIELDS] = [Name, Company, Title, Phones, Photo];

    fn snapshot(card: &VCard) -> Snapshot<'_> {
        Snapshot { scope: SCOPE, card }
    }

    fn sample() -> VCard {
        VCard {
            uid: "synthetic-1018".into(),
            fn_: "林悦 Alice".into(),
            n: "private-family;private-given;;;".into(),
            org: "星光, Labs; R&D".into(),
            phones: vec![
                Value {
                    kind: "work".into(),
                    value: "+1 (555) 0100".into(),
                },
                Value {
                    kind: "cell".into(),
                    value: "tel:+15550100;ext=2".into(),
                },
            ],
            photo_uri: "ab".repeat(32),
            note: "private-note\r\nNOTE:never export".into(),
            ..VCard::default()
        }
    }

    #[test]
    fn bilingual_preview_and_wire_agree_on_selected_fields() -> Result<(), Error> {
        let card = sample();
        let exchange = prepare(SCOPE, snapshot(&card), &ALL)?;
        let zh = exchange.preview(Chinese);
        let en = exchange.preview(English);
        assert_eq!(zh.fields, en.fields);
        assert_eq!(zh.fields.get(&Name), Some(&Property::Name("林悦 Alice")));
        assert_eq!(zh.fields.get(&Title), Some(&Property::Title("")));
        assert_eq!((zh.empty_label, en.empty_label), ("未填写", "Not provided"));
        assert_eq!(zh.image_alt.as_deref(), Some("林悦 Alice的照片"));
        assert_eq!(en.image_alt.as_deref(), Some("Photo of 林悦 Alice"));
        let wire = exchange.vcard();
        assert!(wire.contains("ORG:星光\\, Labs\\; R&D\r\n"));
        assert!(wire.contains("TITLE:\r\n"));
        for private in ["NOTE:", "private", "never export", "未填写", "Not provided"] {
            assert!(!wire.contains(private));
        }
        let decoded = vcard::parse(wire).map_err(|_| Error::RoundTripLoss)?;
        assert_eq!(decoded.uid, card.uid);
        assert_eq!(decoded.fn_, card.fn_);
        assert_eq!(decoded.org, card.org);
        assert_eq!(decoded.phones, card.phones);
        assert_eq!(decoded.photo_uri, card.photo_uri);
        assert!(decoded.note.is_empty());
        assert_eq!(
            exchange.plan_import(SCOPE, None, &[])?,
            ImportPlan::Create(zh.fields.clone())
        );
        assert_eq!(
            exchange.plan_import(SCOPE, Some(snapshot(&decoded)), &[])?,
            ImportPlan::Unchanged
        );
        Ok(())
    }

    #[test]
    fn hidden_and_empty_names_never_leak_into_photo_descriptions() -> Result<(), Error> {
        let mut card = sample();
        let only_photo = prepare(SCOPE, snapshot(&card), &[Photo])?;
        assert_eq!(
            only_photo.preview(English).image_alt.as_deref(),
            Some("Contact photo")
        );
        assert_eq!(
            only_photo.preview(Chinese).image_alt.as_deref(),
            Some("联系人照片")
        );
        assert_eq!(only_photo.preview(English).fields.len(), 1);
        for hidden in ["Alice", "林悦", "ORG:", "TEL", "private"] {
            assert!(!only_photo.vcard().contains(hidden));
        }
        card.fn_.clear();
        let unnamed = prepare(SCOPE, snapshot(&card), &[Name, Photo])?;
        assert_eq!(
            unnamed.preview(Chinese).image_alt.as_deref(),
            Some("联系人照片")
        );
        card.photo_uri.clear();
        card.phones.clear();
        let empty = prepare(SCOPE, snapshot(&card), &[Name, Photo, Phones])?;
        assert!(empty.preview(English).image_alt.is_none());
        assert!(empty.preview(Chinese).fields.values().all(|p| p.is_empty()));
        assert!(!empty.vcard().contains("PHOTO"));
        Ok(())
    }

    #[test]
    fn explicit_clears_and_phone_replacements_require_independent_decisions() -> Result<(), Error> {
        let incoming = sample();
        let exchange = prepare(SCOPE, snapshot(&incoming), &[Title, Company, Phones])?;
        let mut saved = sample();
        saved.title = "Engineer".into();
        saved.org.clear();
        saved.phones.pop();
        saved.fn_ = "Keep this".into();
        saved.note = "local only".into();
        let current = Some(snapshot(&saved));
        assert_eq!(
            exchange.plan_import(SCOPE, current, &[])?,
            ImportPlan::Review(vec![
                Conflict {
                    field: Title,
                    existing: Property::Title("Engineer"),
                    incoming: Property::Title("")
                },
                Conflict {
                    field: Phones,
                    existing: Property::Phones(&saved.phones),
                    incoming: Property::Phones(&incoming.phones)
                },
            ])
        );
        assert!(matches!(
            exchange.plan_import(SCOPE, current, &[(Title, KeepExisting)])?,
            ImportPlan::Review(remaining) if remaining.len() == 1
        ));
        let decisions = [(Title, KeepExisting), (Phones, UseIncoming)];
        assert_eq!(
            exchange.plan_import(SCOPE, current, &decisions)?,
            ImportPlan::Update(Fields::from([
                (Company, Property::Company(&incoming.org)),
                (Phones, Property::Phones(&incoming.phones)),
            ]))
        );
        let decisions = [(Title, UseIncoming), (Phones, KeepExisting)];
        assert_eq!(
            exchange.plan_import(SCOPE, current, &decisions)?,
            ImportPlan::Update(Fields::from([
                (Company, Property::Company(&incoming.org)),
                (Title, Property::Title("")),
            ]))
        );
        for invalid in [
            &[(Name, UseIncoming)][..],
            &[(Company, UseIncoming)],
            &[(Title, KeepExisting), (Title, UseIncoming)],
            &[(Phones, UseIncoming); 6],
        ] {
            assert_eq!(
                exchange.plan_import(SCOPE, current, invalid),
                Err(Error::InvalidDecision)
            );
        }
        assert_eq!(
            exchange.plan_import(SCOPE, None, &decisions),
            Err(Error::InvalidDecision)
        );
        Ok(())
    }

    #[test]
    fn omitted_photo_is_untouched_and_a_changed_photo_can_be_declined() -> Result<(), Error> {
        let incoming = sample();
        let mut saved = sample();
        saved.photo_uri = "de".repeat(32);
        let current = Some(snapshot(&saved));
        let name = prepare(SCOPE, snapshot(&incoming), &[Name])?;
        assert!(!name.vcard().contains("PHOTO"));
        assert!(name.preview(Chinese).image_alt.is_none());
        assert_eq!(
            name.plan_import(SCOPE, current, &[])?,
            ImportPlan::Unchanged
        );

        let photo = prepare(SCOPE, snapshot(&incoming), &[Photo])?;
        assert_eq!(
            photo.plan_import(SCOPE, current, &[])?,
            ImportPlan::Review(vec![Conflict {
                field: Photo,
                existing: Property::Photo(&saved.photo_uri),
                incoming: Property::Photo(&incoming.photo_uri),
            }])
        );
        assert_eq!(
            photo.plan_import(SCOPE, current, &[(Photo, KeepExisting)])?,
            ImportPlan::Unchanged
        );
        Ok(())
    }

    #[test]
    fn foreign_or_invalid_scope_and_changed_uid_are_denied() -> Result<(), Error> {
        let card = sample();
        let exchange = prepare(SCOPE, snapshot(&card), &ALL)?;
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                mailbox_id: 9,
                ..SCOPE
            },
            Scope {
                book_id: 9,
                ..SCOPE
            },
            Scope {
                contact_id: 9,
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
        let invalid = Scope {
            book_id: 0,
            ..SCOPE
        };
        assert_eq!(
            prepare(
                invalid,
                Snapshot {
                    scope: invalid,
                    card: &card
                },
                &ALL
            )
            .err(),
            Some(Error::ScopeMismatch)
        );
        let mut other = sample();
        other.uid = "different".into();
        assert_eq!(
            exchange.plan_import(SCOPE, Some(snapshot(&other)), &[]),
            Err(Error::ScopeMismatch)
        );
        Ok(())
    }

    #[test]
    fn bounded_selection_utf8_and_phone_lists() -> Result<(), Error> {
        let mut card = sample();
        for selection in [&[][..], &[Name, Name], &[Name; 6]] {
            assert_eq!(
                prepare(SCOPE, snapshot(&card), selection).err(),
                Some(Error::InvalidSelection)
            );
        }
        card.fn_ = "名".repeat(170) + "AB";
        card.phones = vec![
            Value {
                kind: "work".into(),
                value: "1".repeat(MAX_PHONE_BYTES)
            };
            MAX_VALUES_PER_FIELD
        ];
        let full = prepare(SCOPE, snapshot(&card), &ALL)?;
        assert!(full.vcard().contains("\r\n "));
        assert!(full.vcard().len() <= MAX_WIRE_BYTES);
        card.fn_.push('C');
        assert_eq!(
            prepare(SCOPE, snapshot(&card), &ALL).err(),
            Some(Error::InvalidText)
        );
        card.fn_.clear();
        card.phones.push(Value {
            kind: "work".into(),
            value: "1".into(),
        });
        assert_eq!(
            prepare(SCOPE, snapshot(&card), &ALL).err(),
            Some(Error::InvalidPhones)
        );
        Ok(())
    }

    #[test]
    fn malformed_properties_and_lossy_round_trips_fail_closed() {
        let reject = |card: VCard| prepare(SCOPE, snapshot(&card), &ALL).err();
        for uid in ["", "a\r\nNOTE:injected", " "] {
            assert_eq!(
                reject(VCard {
                    uid: uid.into(),
                    ..sample()
                }),
                Some(Error::InvalidUid)
            );
        }
        for org in [
            "Acme\r\nNOTE:secret",
            "Lab\u{2028}next",
            "Lab\north",
            "Acme\0",
            " ",
        ] {
            assert_eq!(
                reject(VCard {
                    org: org.into(),
                    ..sample()
                }),
                Some(Error::InvalidText)
            );
        }
        for uri in ["https://example.test/photo", "../secret", &"g".repeat(64)] {
            assert_eq!(
                reject(VCard {
                    photo_uri: uri.into(),
                    ..sample()
                }),
                Some(Error::InvalidPhoto)
            );
        }
        for (kind, value) in [
            ("work:foo", "123"),
            ("home", "123\r\nNOTE:foo"),
            ("cell", "tel:+;ext=1"),
            ("work", "123;ext="),
        ] {
            let phones = vec![Value {
                kind: kind.into(),
                value: value.into(),
            }];
            assert_eq!(
                reject(VCard { phones, ..sample() }),
                Some(Error::InvalidPhones)
            );
        }
        let card = VCard {
            org: r"Lab\north".into(),
            ..sample()
        };
        let exchange = prepare(SCOPE, snapshot(&card), &ALL).unwrap();
        assert!(exchange.vcard().contains("ORG:Lab\\\\north\r\n"));
        let decoded = vcard::parse(exchange.vcard()).unwrap();
        assert_eq!(decoded.org, card.org);
        assert_eq!(
            exchange.plan_import(SCOPE, Some(snapshot(&decoded)), &[]),
            Ok(ImportPlan::Unchanged)
        );

        // Losing one backslash changes literal text into a newline. The
        // same check used by prepare must still reject the altered wire.
        let damaged = exchange.vcard().replace(r"Lab\\north", r"Lab\north");
        assert_eq!(vcard::parse(&damaged).unwrap().org, "Lab\north");
        assert_eq!(
            verify_round_trip(exchange.uid, &exchange.fields, &damaged),
            Err(Error::RoundTripLoss)
        );
    }
}
