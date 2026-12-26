//! Read-only duplicate review for decoded vCards in one caller-authorized scope.
//! A cluster is a connected set of suggestions. Even a perfect pair score
//! requires human review. No member is designated for retention or deletion.
#![forbid(unsafe_code)]

use crate::vcard_merge::Contact;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CONTACTS: usize = 5_000;
pub const MAX_PAIRS: usize = 50_000;
pub const MAX_VALUES_PER_FIELD: usize = 16;
pub const MAX_FIELD_BYTES: usize = 512;

#[derive(Clone, Copy, Debug)]
pub struct ContactRef<'a> {
    /// Stable, positive resource ID, independent of the input order.
    pub id: i64,
    pub contact: &'a Contact,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DedupError {
    TooManyContacts,
    InvalidId,
    DuplicateId,
    TooManyValues,
    FieldTooLong,
    TooManyPairs,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MatchReason {
    /// 50 points for the same trimmed address ignoring ASCII case.
    ExactEmail,
    /// 40 points for the same 7–15 ASCII digits with a nonzero first digit.
    /// Ignore TEL prefix, leading plus and visual separators. Skip extensions.
    ExactPhone,
    /// 10 points for matching Unicode lowercase names after collapsing whitespace.
    NormalizedName,
}

impl MatchReason {
    fn weight(self) -> u8 {
        match self {
            Self::ExactEmail => 50,
            Self::ExactPhone => 40,
            Self::NormalizedName => 10,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairMatch {
    pub left_id: i64,
    pub right_id: i64,
    /// Review priority out of 100. Each reason contributes at most once.
    pub score: u8,
    pub reasons: Vec<MatchReason>,
}

/// Distinct nonblank source values for side-by-side review. Preserve spelling
/// and conflicting values, including those that could not be used as keys.
/// This covers only FN, EMAIL and TEL and cannot replace a complete vCard.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MergePreview<'a> {
    pub full_names: BTreeSet<&'a str>,
    pub emails: BTreeSet<&'a str>,
    pub phones: BTreeSet<&'a str>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DuplicateCluster<'a> {
    pub contact_ids: Vec<i64>,
    /// Direct matches only, strongest first, then ascending resource IDs.
    pub pairs: Vec<PairMatch>,
    pub preview: MergePreview<'a>,
}

fn email_key(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    let value = value.trim();
    let (local, domain) = value.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || value.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

fn phone_key(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    let value = value.trim();
    let number = match value.split_once(':') {
        Some((scheme, number)) if scheme.eq_ignore_ascii_case("tel") => number.trim(),
        Some(_) => return None,
        None => value,
    };
    // Never guess a country code or fold extension digits into a subscriber.
    let mut digits = String::new();
    for c in number.strip_prefix('+').unwrap_or(number).chars() {
        match c {
            '0'..='9' => digits.push(c),
            ' ' | '-' | '(' | ')' | '.' => {}
            _ => return None,
        }
    }
    ((7..=15).contains(&digits.len()) && !digits.starts_with('0')).then_some(digits)
}

fn name_key(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    let name = value.split_whitespace().collect::<Vec<_>>().join(" ");
    name.chars()
        .any(char::is_alphanumeric)
        .then(|| name.to_lowercase())
}

type Buckets = BTreeMap<(MatchReason, String), BTreeSet<i64>>;

fn index(buckets: &mut Buckets, row: ContactRef<'_>) -> Result<(), DedupError> {
    let card = row.contact;
    if card.emails.len() > MAX_VALUES_PER_FIELD || card.phones.len() > MAX_VALUES_PER_FIELD {
        return Err(DedupError::TooManyValues);
    }
    if std::iter::once(&card.display_name)
        .chain(&card.emails)
        .chain(&card.phones)
        .any(|s| s.len() > MAX_FIELD_BYTES)
    {
        return Err(DedupError::FieldTooLong);
    }
    let mut add = |reason, key: Option<String>| {
        if let Some(key) = key {
            buckets.entry((reason, key)).or_default().insert(row.id);
        }
    };
    add(MatchReason::NormalizedName, name_key(&card.display_name));
    for email in &card.emails {
        add(MatchReason::ExactEmail, email_key(email));
    }
    for phone in &card.phones {
        add(MatchReason::ExactPhone, phone_key(phone));
    }
    Ok(())
}

type Pairs = BTreeMap<(i64, i64), Vec<MatchReason>>;

fn candidate_pairs(buckets: Buckets) -> Result<Pairs, DedupError> {
    let mut pairs = Pairs::new();
    for ((reason, _), ids) in buckets {
        let mut remaining = ids.iter();
        while let Some(&left) = remaining.next() {
            for &right in remaining.clone() {
                let key = (left, right);
                if pairs.len() >= MAX_PAIRS && !pairs.contains_key(&key) {
                    return Err(DedupError::TooManyPairs);
                }
                // Buckets are ordered by reason, so equal reasons are adjacent.
                let reasons = pairs.entry(key).or_default();
                if reasons.last() != Some(&reason) {
                    reasons.push(reason);
                }
            }
        }
    }
    Ok(pairs)
}

/// Roots have no parent. Linking larger IDs to smaller ones keeps the
/// smallest member as the stable cluster key and prevents cycles.
#[derive(Default)]
struct UnionFind {
    parents: BTreeMap<i64, i64>,
}

impl UnionFind {
    fn root(&mut self, mut id: i64) -> i64 {
        while let Some(&parent) = self.parents.get(&id) {
            if let Some(&grandparent) = self.parents.get(&parent) {
                self.parents.insert(id, grandparent);
            }
            id = parent;
        }
        id
    }

    fn join(&mut self, left: i64, right: i64) {
        let a = self.root(left);
        let b = self.root(right);
        if a != b {
            self.parents.insert(a.max(b), a.min(b));
        }
    }
}

/// Group on any shared key, including low-priority name-only matches.
/// Results and member IDs are ordered by ascending ID. Limits apply to the
/// entire request and to distinct unordered pairs across all buckets.
/// An error discards the entire preview.
pub fn detect_duplicates<'a>(
    contacts: &[ContactRef<'a>],
) -> Result<Vec<DuplicateCluster<'a>>, DedupError> {
    if contacts.len() > MAX_CONTACTS {
        return Err(DedupError::TooManyContacts);
    }
    let mut cards = BTreeMap::new();
    let mut buckets = Buckets::new();
    for &row in contacts {
        if row.id <= 0 {
            return Err(DedupError::InvalidId);
        }
        if cards.insert(row.id, row.contact).is_some() {
            return Err(DedupError::DuplicateId);
        }
        index(&mut buckets, row)?;
    }

    let pairs = candidate_pairs(buckets)?;
    let mut groups = UnionFind::default();
    for &(left, right) in pairs.keys() {
        groups.join(left, right);
    }
    let mut clusters = BTreeMap::<i64, DuplicateCluster>::new();
    for ((left_id, right_id), reasons) in pairs {
        let cluster = clusters.entry(groups.root(left_id)).or_default();
        let score = reasons
            .iter()
            .fold(0u8, |s, r| s.saturating_add(r.weight()));
        cluster.pairs.push(PairMatch {
            left_id,
            right_id,
            score,
            reasons,
        });
    }
    for (id, card) in cards {
        let Some(cluster) = clusters.get_mut(&groups.root(id)) else {
            continue;
        };
        cluster.contact_ids.push(id);
        let preview = &mut cluster.preview;
        if !card.display_name.trim().is_empty() {
            preview.full_names.insert(&card.display_name);
        }
        for (source, target) in [
            (&card.emails, &mut preview.emails),
            (&card.phones, &mut preview.phones),
        ] {
            target.extend(
                source
                    .iter()
                    .map(String::as_str)
                    .filter(|v| !v.trim().is_empty()),
            );
        }
    }
    for cluster in clusters.values_mut() {
        cluster
            .pairs
            .sort_unstable_by_key(|p| (std::cmp::Reverse(p.score), p.left_id, p.right_id));
    }
    Ok(clusters.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use MatchReason::{ExactEmail, ExactPhone, NormalizedName};

    fn card(name: &str, emails: &[&str], phones: &[&str]) -> Contact {
        Contact {
            display_name: name.into(),
            emails: emails.iter().map(|s| s.to_string()).collect(),
            phones: phones.iter().map(|s| s.to_string()).collect(),
            ..Contact::default()
        }
    }

    fn row(id: i64, contact: &Contact) -> ContactRef<'_> {
        ContactRef { id, contact }
    }

    #[test]
    fn multiple_shared_values_contribute_each_reason_once() {
        let a = card(
            "  Zoë  Martin ",
            &["Ada@example.org", " ada@EXAMPLE.ORG ", "b@example.org"],
            &["TEL:+1 (202) 555-0100", "+12025550100"],
        );
        let b = card(
            "ZOË\u{a0}MARTIN",
            &["b@example.org", "ada@example.org"],
            &["1202.555.0100"],
        );
        let before = (a.clone(), b.clone());
        let result = detect_duplicates(&[row(2, &a), row(1, &b)]).unwrap();
        let [cluster]: [_; 1] = result.try_into().unwrap();
        assert_eq!(cluster.contact_ids, [1, 2]);
        assert_eq!(
            cluster.pairs,
            [PairMatch {
                left_id: 1,
                right_id: 2,
                score: 100,
                reasons: vec![ExactEmail, ExactPhone, NormalizedName],
            }]
        );
        assert_eq!(
            cluster.preview.full_names,
            BTreeSet::from(["  Zoë  Martin ", "ZOË\u{a0}MARTIN"])
        );
        assert_eq!(cluster.preview.emails.len(), 4);
        assert_eq!(cluster.preview.phones.len(), 3);
        assert_eq!((&a, &b), (&before.0, &before.1));
    }

    #[test]
    fn controls_cannot_be_trimmed_or_collapsed_into_match_keys() {
        for c in ['\t', '\r', '\n', '\0', '\u{85}'] {
            assert_eq!(email_key(&format!("{c}ada@example.org")), None);
            assert_eq!(email_key(&format!("ada@example.org{c}")), None);
            assert_eq!(phone_key(&format!("{c}+1234567")), None);
            assert_eq!(phone_key(&format!("+1234567{c}")), None);
            assert_eq!(phone_key(&format!("tel:{c}+1234567")), None);
            assert_eq!(name_key(&format!("{c}Ada")), None);
            assert_eq!(name_key(&format!("Ada{c}")), None);
            assert_eq!(name_key(&format!("Ada{c}Lovelace")), None);
        }
    }

    #[test]
    fn transitive_links_do_not_invent_evidence_or_select_a_survivor() {
        let a = card("A", &[], &["+44 20 7946 0000"]);
        let bridge = card("B", &["alias@example.org"], &["tel:+44-20-7946-0000"]);
        let c = card("C", &["Alias@EXAMPLE.org"], &[]);
        let namesake = card("  A ", &[], &[]);
        let other = card("D", &[], &[]);
        let single = card("E", &[], &[]);
        let mut input = [
            row(8, &other),
            row(3, &c),
            row(9, &bridge),
            row(2, &a),
            row(5, &other),
            row(7, &namesake),
            row(1, &single),
        ];
        let result = detect_duplicates(&input).unwrap();
        input.reverse();
        assert_eq!(detect_duplicates(&input).unwrap(), result);
        let [first, second]: [_; 2] = result.try_into().unwrap();
        assert_eq!(first.contact_ids, [2, 3, 7, 9]);
        assert_eq!(second.contact_ids, [5, 8]);
        assert_eq!(
            first.pairs,
            [
                PairMatch {
                    left_id: 3,
                    right_id: 9,
                    score: 50,
                    reasons: vec![ExactEmail]
                },
                PairMatch {
                    left_id: 2,
                    right_id: 9,
                    score: 40,
                    reasons: vec![ExactPhone]
                },
                PairMatch {
                    left_id: 2,
                    right_id: 7,
                    score: 10,
                    reasons: vec![NormalizedName]
                },
            ]
        );
        assert_eq!(
            first.preview.full_names,
            BTreeSet::from(["A", "B", "C", "  A "])
        );
    }

    #[test]
    fn empty_or_malformed_keys_and_repetitions_never_create_matches() {
        let empty = card(
            " \t ",
            &["", " ", "missing", "a@", "@b", "a@@b", "a b@c"],
            &[
                "",
                "()",
                "123456",
                "+0123456789",
                "+1234567890123456",
                "123x4567",
                "tel:+1234567;ext=8",
            ],
        );
        let unique = card("", &["one@example.org", "ONE@example.org"], &["+12345678"]);
        assert_eq!(detect_duplicates(&[]), Ok(vec![]));
        assert_eq!(
            detect_duplicates(&[row(1, &empty), row(2, &empty), row(3, &unique)]),
            Ok(vec![])
        );
    }

    #[test]
    fn preserve_email_tags_non_ascii_case_and_country_codes() {
        let a = card(
            "",
            &["x+lab@example.org", "É@example.org"],
            &["+1 202 555 0100"],
        );
        let b = card("", &["x@example.org", "é@example.org"], &["2025550100"]);
        assert_eq!(detect_duplicates(&[row(1, &a), row(2, &b)]), Ok(vec![]));
    }

    #[test]
    fn reject_ambiguous_ids_and_bound_input_before_expanding_buckets() {
        let mut a = Contact::default();
        assert_eq!(detect_duplicates(&[row(0, &a)]), Err(DedupError::InvalidId));
        assert_eq!(
            detect_duplicates(&[row(1, &a); 2]),
            Err(DedupError::DuplicateId)
        );
        assert_eq!(
            detect_duplicates(&vec![row(1, &a); MAX_CONTACTS + 1]),
            Err(DedupError::TooManyContacts)
        );
        a.emails = vec![String::new(); MAX_VALUES_PER_FIELD + 1];
        assert_eq!(
            detect_duplicates(&[row(1, &a)]),
            Err(DedupError::TooManyValues)
        );
        a.emails.clear();
        a.display_name = "a".repeat(MAX_FIELD_BYTES + 1);
        assert_eq!(
            detect_duplicates(&[row(1, &a)]),
            Err(DedupError::FieldTooLong)
        );
    }

    #[test]
    fn pair_limit_counts_unique_edges_across_buckets_and_rejects_the_next() {
        // C(313,2) + C(47,2) + C(14,2) = 50,000. Each group shares two keys.
        let a = card("A", &["a@example.org"], &[]);
        let b = card("B", &["b@example.org"], &[]);
        let c = card("C", &["c@example.org"], &[]);
        let d = card("D", &[], &[]);
        let mut input: Vec<_> = (1..=313)
            .map(|id| row(id, &a))
            .chain((314..=360).map(|id| row(id, &b)))
            .chain((361..=374).map(|id| row(id, &c)))
            .collect();
        let result = detect_duplicates(&input).unwrap();
        assert_eq!(
            result.iter().map(|group| group.pairs.len()).sum::<usize>(),
            MAX_PAIRS
        );
        assert!(result
            .iter()
            .flat_map(|group| &group.pairs)
            .all(|p| p.score == 60));
        input.extend([row(375, &d), row(376, &d)]);
        assert_eq!(detect_duplicates(&input), Err(DedupError::TooManyPairs));
    }
}
