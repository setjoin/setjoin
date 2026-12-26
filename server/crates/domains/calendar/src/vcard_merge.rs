//! Three-way sync of decoded vCard 4.0 and Exchange fields for one contact.
//! Callers match the resource and supply complete snapshots. An empty scalar
//! clears the field. Wire parsing, escaping and conditional writes stay with DAV.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// ADR components in RFC 6350 order: PO box, extended address, street,
/// locality, region, postal code and country.
pub type Address = [String; 7];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Contact {
    pub display_name: String,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    /// Key by stable property ID or Exchange slot (home, business, other).
    pub addresses: BTreeMap<String, Address>,
    pub org: String,
    pub title: String,
    pub notes: String,
}

#[derive(Clone, Copy, Debug)]
pub struct VersionedContact<'a> {
    pub contact: &'a Contact,
    pub etag: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Conflict {
    DisplayName,
    Org,
    Title,
    Notes,
    Address(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Resolution {
    Unchanged,
    /// Use the current strong ETag for If-Match. On another 412, fetch again.
    Update {
        if_match: String,
        rebased: bool,
    },
    /// The preview retains remote values at these fields pending a decision.
    Review(Vec<Conflict>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MergeResult {
    pub contact: Contact,
    pub resolution: Resolution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeError {
    ControlCharacter,
    InvalidEtag,
    /// A strong validator cannot describe two different snapshots.
    InconsistentEtag,
}

fn validate(contact: &Contact) -> Result<(), MergeError> {
    let fields = [
        &contact.display_name,
        &contact.org,
        &contact.title,
        &contact.notes,
    ];
    if fields
        .into_iter()
        .chain(&contact.emails)
        .chain(&contact.phones)
        .chain(contact.addresses.keys())
        .chain(contact.addresses.values().flatten())
        .any(|s| s.chars().any(char::is_control))
    {
        return Err(MergeError::ControlCharacter);
    }
    Ok(())
}

/// Accept one strong wire tag or a bare storage token. Compare opaque bytes
/// case-sensitively and always quote the result when constructing If-Match.
fn opaque_tag(tag: &str) -> Result<&str, MergeError> {
    let value = match tag.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"').ok_or(MergeError::InvalidEtag)?,
        None if tag == "*" || tag.contains(',') || tag.starts_with("W/") => {
            return Err(MergeError::InvalidEtag);
        }
        None => tag,
    };
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic() && b != b'"') {
        return Err(MergeError::InvalidEtag);
    }
    Ok(value)
}

fn choose<T: Eq>(
    base: T,
    local: T,
    remote: T,
    field: Conflict,
    conflicts: &mut Vec<Conflict>,
) -> T {
    if remote == base {
        return local;
    }
    if local != base && local != remote {
        conflicts.push(field);
    }
    remote
}

fn phone_key(value: &str) -> String {
    let number = value
        .split_once(':')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("tel"))
        .map_or(value, |(_, number)| number);
    // Strip visual separators from the subscriber only. Keep international
    // prefixes and URI parameters (especially extensions) distinct.
    let mut parts = number.splitn(2, ';');
    let mut key: String = parts
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '(' | ')'))
        .collect();
    if let Some(params) = parts.next() {
        key.push(';');
        key.push_str(params);
    }
    key
}

/// Merge set membership per key. New entries survive from either side.
/// A base entry survives only if both sides kept it. Preserve remote order
/// and spelling, then append local additions in their original order.
fn merge_values(
    base: &[String],
    local: &[String],
    remote: &[String],
    key: fn(&str) -> String,
) -> Vec<String> {
    let identify = |s: &String| key(s.trim());
    let base_keys: BTreeSet<_> = base.iter().map(identify).collect();
    let local_keys: BTreeSet<_> = local.iter().map(identify).collect();
    let mut seen = BTreeSet::new();
    let mut merged = Vec::new();
    for value in remote {
        let id = identify(value);
        if !id.is_empty()
            && (!base_keys.contains(&id) || local_keys.contains(&id))
            && seen.insert(id)
        {
            merged.push(value.trim().to_owned());
        }
    }
    for value in local {
        let id = identify(value);
        if !id.is_empty() && !base_keys.contains(&id) && seen.insert(id) {
            merged.push(value.trim().to_owned());
        }
    }
    merged
}

/// Reconcile local edits with the latest remote snapshot. Email identity
/// ignores ASCII case. Each address is atomic to avoid mixing two locations.
/// A stale base can be rebased automatically when edits agree or are disjoint.
pub fn merge_contact(
    base: VersionedContact<'_>,
    local: &Contact,
    remote: VersionedContact<'_>,
) -> Result<MergeResult, MergeError> {
    for contact in [base.contact, local, remote.contact] {
        validate(contact)?;
    }
    let current = opaque_tag(remote.etag)?;
    let rebased = opaque_tag(base.etag)? != current;
    let (base, remote) = (base.contact, remote.contact);
    if !rebased && base != remote {
        return Err(MergeError::InconsistentEtag);
    }

    let mut conflicts = Vec::new();
    let mut scalar = |field, get: fn(&Contact) -> &String| {
        choose(get(base), get(local), get(remote), field, &mut conflicts).clone()
    };
    let mut contact = Contact {
        display_name: scalar(Conflict::DisplayName, |c| &c.display_name),
        org: scalar(Conflict::Org, |c| &c.org),
        title: scalar(Conflict::Title, |c| &c.title),
        notes: scalar(Conflict::Notes, |c| &c.notes),
        emails: merge_values(
            &base.emails,
            &local.emails,
            &remote.emails,
            str::to_ascii_lowercase,
        ),
        phones: merge_values(&base.phones, &local.phones, &remote.phones, phone_key),
        addresses: BTreeMap::new(),
    };
    let slots: BTreeSet<_> = local
        .addresses
        .keys()
        .chain(remote.addresses.keys())
        .collect();
    for slot in slots {
        if let Some(address) = choose(
            base.addresses.get(slot),
            local.addresses.get(slot),
            remote.addresses.get(slot),
            Conflict::Address(slot.clone()),
            &mut conflicts,
        ) {
            contact.addresses.insert(slot.clone(), address.clone());
        }
    }

    let resolution = if !conflicts.is_empty() {
        Resolution::Review(conflicts)
    } else if &contact == remote {
        Resolution::Unchanged
    } else {
        Resolution::Update {
            if_match: format!("\"{current}\""),
            rebased,
        }
    };
    Ok(MergeResult {
        contact,
        resolution,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version<'a>(contact: &'a Contact, etag: &'a str) -> VersionedContact<'a> {
        VersionedContact { contact, etag }
    }

    fn stale(base: &Contact, local: &Contact, remote: &Contact) -> MergeResult {
        merge_contact(version(base, "a"), local, version(remote, "\"A\"")).unwrap()
    }

    fn address(city: &str) -> Address {
        ["", "", "Main St", city, "", "", "US"].map(String::from)
    }

    #[test]
    fn matching_etags_allow_local_changes_and_noop_replay() {
        let base = Contact::default();
        let local = Contact {
            display_name: "Renée".into(),
            ..base.clone()
        };
        let result = merge_contact(version(&base, "\"v1\""), &local, version(&base, "v1")).unwrap();
        assert_eq!(result.contact, local);
        assert_eq!(
            result.resolution,
            Resolution::Update {
                if_match: "\"v1\"".into(),
                rebased: false
            }
        );
        assert_eq!(
            stale(&base, &local, &local).resolution,
            Resolution::Unchanged
        );
    }

    #[test]
    fn stale_edits_rebase_disjoint_fields_and_explicit_clears() {
        let base = Contact {
            title: "Engineer".into(),
            notes: "Old".into(),
            ..Contact::default()
        };
        let local = Contact {
            display_name: "A. Lee".into(),
            notes: String::new(),
            addresses: BTreeMap::from([("home".into(), address("Salem"))]),
            ..base.clone()
        };
        let remote = Contact {
            org: "Lab".into(),
            title: "Lead".into(),
            addresses: BTreeMap::from([("work".into(), address("Portland"))]),
            ..base.clone()
        };
        let result = stale(&base, &local, &remote);
        assert_eq!(
            result.resolution,
            Resolution::Update {
                if_match: "\"A\"".into(),
                rebased: true
            }
        );
        let mut expected = remote;
        expected.display_name = local.display_name;
        expected.notes.clear();
        expected.addresses.extend(local.addresses);
        assert_eq!(result.contact, expected);
    }

    #[test]
    fn conflicts_are_ordered_and_do_not_hide_independent_additions() {
        let snapshot = |text: &str| Contact {
            display_name: text.into(),
            org: text.into(),
            title: text.into(),
            notes: text.into(),
            addresses: BTreeMap::from([("work".into(), address(text))]),
            ..Contact::default()
        };
        let base = snapshot("Base");
        let mut local = snapshot("Local");
        local.notes.clear();
        local.addresses.clear();
        local.emails.push("new@example.org".into());
        let mut remote = snapshot("Remote");
        let result = stale(&base, &local, &remote);
        assert_eq!(
            result.resolution,
            Resolution::Review(vec![
                Conflict::DisplayName,
                Conflict::Org,
                Conflict::Title,
                Conflict::Notes,
                Conflict::Address("work".into()),
            ])
        );
        remote.emails = local.emails;
        assert_eq!(result.contact, remote);
    }

    #[test]
    fn repeated_properties_dedup_by_identity_and_preserve_extensions() {
        let base = Contact::default();
        let local = Contact {
            emails: vec![" ada@example.ORG ".into(), "a+lab@example.org".into()],
            phones: vec![
                "+1 (555) 0100".into(),
                "tel:+15550100;ext=2".into(),
                "15550100".into(),
            ],
            ..base.clone()
        };
        let remote = Contact {
            emails: vec![
                "Ada@example.org".into(),
                "ada@example.org".into(),
                "b@example.org".into(),
            ],
            phones: vec!["TEL:+1-555-0100".into(), "tel:+15550100;ext=1".into()],
            ..base.clone()
        };
        let result = stale(&base, &local, &remote);
        assert_eq!(
            result.contact.emails,
            ["Ada@example.org", "b@example.org", "a+lab@example.org"]
        );
        assert_eq!(
            result.contact.phones,
            [
                "TEL:+1-555-0100",
                "tel:+15550100;ext=1",
                "tel:+15550100;ext=2",
                "15550100"
            ]
        );
        let replay = stale(&base, &local, &result.contact);
        assert_eq!(replay.contact, result.contact);
        assert_eq!(replay.resolution, Resolution::Unchanged);
    }

    #[test]
    fn conflicting_edits_need_review_even_when_preview_matches_remote() {
        let base = Contact::default();
        let local = Contact {
            title: "Editor".into(),
            ..base.clone()
        };
        let remote = Contact {
            title: "Author".into(),
            ..base.clone()
        };
        let result = stale(&base, &local, &remote);
        assert_eq!(result.contact, remote);
        assert_eq!(result.resolution, Resolution::Review(vec![Conflict::Title]));
    }

    #[test]
    fn concurrent_replacements_keep_shared_entries_and_both_new_numbers() {
        let base = Contact {
            phones: vec!["123".into(), "456".into()],
            ..Contact::default()
        };
        let local = Contact {
            phones: vec!["tel:123".into(), "789".into(), "7-89".into()],
            ..base.clone()
        };
        let remote = Contact {
            phones: vec!["123".into(), "987".into()],
            ..base.clone()
        };
        let result = stale(&base, &local, &remote);
        assert_eq!(result.contact.phones, ["123", "987", "789"]);
    }

    #[test]
    fn one_sided_removal_survives_formatting_changes_on_the_other_side() {
        let base = Contact {
            emails: vec!["a@example.org".into()],
            phones: vec!["tel:123-456".into()],
            addresses: BTreeMap::from([("home".into(), address("Salem"))]),
            ..Contact::default()
        };
        let kept = Contact {
            emails: vec!["A@example.org".into()],
            phones: vec!["123456".into()],
            ..base.clone()
        };
        let cleared = Contact::default();
        assert_eq!(
            stale(&base, &kept, &cleared).resolution,
            Resolution::Unchanged
        );
        assert_eq!(stale(&base, &cleared, &kept).contact, cleared);
    }

    #[test]
    fn invalid_or_inconsistent_validators_never_authorize_an_update() {
        let base = Contact::default();
        let good = version(&base, "v1");
        for tag in [
            "",
            "*",
            "W/\"v1\"",
            "\"a\", \"b\"",
            "v1\r\nX:1",
            "v1\0",
            "\"a",
        ] {
            let bad = version(&base, tag);
            assert_eq!(
                merge_contact(bad, &base, good),
                Err(MergeError::InvalidEtag)
            );
            assert_eq!(
                merge_contact(good, &base, bad),
                Err(MergeError::InvalidEtag)
            );
        }
        let changed = Contact {
            org: "New".into(),
            ..base.clone()
        };
        assert_eq!(
            merge_contact(good, &base, version(&changed, "\"v1\"")),
            Err(MergeError::InconsistentEtag)
        );
    }

    #[test]
    fn reject_controls_before_trimming_dedup_or_conflict_resolution() {
        let clean = Contact::default();
        let good = version(&clean, "v1");
        for mutate in [
            |c: &mut Contact| c.display_name.push('\0'),
            |c: &mut Contact| c.org.push('\u{7f}'),
            |c: &mut Contact| c.title.push('\u{85}'),
            |c: &mut Contact| c.notes.push_str("\r\nEMAIL:other@example.org"),
            |c: &mut Contact| {
                c.emails
                    .extend(["a@example.org".into(), "a@example.org\n".into()])
            },
            |c: &mut Contact| c.phones.push("\t123".into()),
            |c: &mut Contact| {
                c.addresses.insert("work\r".into(), address("Salem"));
            },
            |c: &mut Contact| {
                c.addresses.insert("work".into(), address("Salem\n"));
            },
        ] {
            let mut bad = clean.clone();
            mutate(&mut bad);
            let invalid = version(&bad, "v2");
            let error = Err(MergeError::ControlCharacter);
            assert_eq!(merge_contact(invalid, &clean, good), error);
            assert_eq!(merge_contact(good, &bad, good), error);
            assert_eq!(merge_contact(good, &clean, invalid), error);
        }
    }
}
