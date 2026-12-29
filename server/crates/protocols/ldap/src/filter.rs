//! Attribute identifiers are a closed map; only assertion values enter SQL
//! parameters. Undefined terms use SQL NULL, including under NOT.
use crate::{ad_schema_map::MAX_LEGACY_DN_BYTES, anr_resolver::MAX_QUERY_BYTES};
use ldap3_proto::proto::{LdapFilter, LdapSubstringFilter};

pub fn sql(f: &LdapFilter, ou: &str, start: usize, values: &mut Vec<String>) -> String {
    if contains_nul(f) {
        return "NULL::boolean".into();
    }
    match f {
        LdapFilter::And(children) | LdapFilter::Or(children) => {
            let and = matches!(f, LdapFilter::And(_));
            if children.is_empty() {
                return if and { "TRUE" } else { "FALSE" }.into();
            }
            children
                .iter()
                .map(|child| format!("({})", sql(child, ou, start, values)))
                .collect::<Vec<_>>()
                .join(if and { " AND " } else { " OR " })
        }
        LdapFilter::Not(child) => format!("NOT ({})", sql(child, ou, start, values)),
        LdapFilter::Equality(name, value) if name.eq_ignore_ascii_case("objectClass") => {
            let Some(classes) = super::directory::projected_classes(ou) else {
                return "NULL::boolean".into();
            };
            if classes
                .iter()
                .any(|class| class.eq_ignore_ascii_case(value))
            {
                "TRUE".into()
            } else {
                "FALSE".into()
            }
        }
        LdapFilter::Present(name) if name.eq_ignore_ascii_case("objectClass") => "TRUE".into(),
        LdapFilter::Equality(name, _)
        | LdapFilter::Approx(name, _)
        | LdapFilter::Substring(name, _)
        | LdapFilter::Present(name) => assertion(ou, name, f, start, values),
        // Unknown matching rules are Undefined, so a negation remains
        // Undefined and cannot turn an unsupported assertion into a match.
        _ => "NULL::boolean".into(),
    }
}

// A decoded assertion may contain a literal NUL. PostgreSQL text cannot
// represent it. Keep just that assertion Undefined, including under NOT.
pub(super) fn contains_nul(filter: &LdapFilter) -> bool {
    match filter {
        LdapFilter::Equality(_, value) | LdapFilter::Approx(_, value) => value.contains('\0'),
        LdapFilter::Substring(_, parts) => parts
            .initial
            .iter()
            .chain(&parts.any)
            .chain(&parts.final_)
            .any(|part| part.contains('\0')),
        _ => false,
    }
}

fn push_literal(pattern: &mut String, value: &str) {
    for ch in value.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
}

pub(super) fn empty_substring(parts: &LdapSubstringFilter) -> bool {
    parts
        .initial
        .iter()
        .chain(&parts.any)
        .chain(&parts.final_)
        .all(String::is_empty)
}

fn substring_pattern(parts: &LdapSubstringFilter) -> Option<String> {
    if empty_substring(parts) {
        return None;
    }
    let mut pattern = String::new();
    if let Some(initial) = &parts.initial {
        push_literal(&mut pattern, initial);
    }
    // ILIKE matches the whole value. Each LDAP gap contributes exactly one %.
    pattern.push('%');
    for part in &parts.any {
        push_literal(&mut pattern, part);
        pattern.push('%');
    }
    if let Some(end) = &parts.final_ {
        push_literal(&mut pattern, end);
    }
    Some(pattern)
}

fn assertion(
    ou: &str,
    name: &str,
    filter: &LdapFilter,
    start: usize,
    values: &mut Vec<String>,
) -> String {
    let name = name.to_ascii_lowercase();
    if ou == "people" {
        match (name.as_str(), filter) {
            ("anr", LdapFilter::Equality(_, query)) => return anr(query, start, values),
            ("proxyaddresses" | "legacyexchangedn", _) => {
                let value = match filter {
                    LdapFilter::Equality(_, value) => Some(value.as_str()),
                    LdapFilter::Present(_) => None,
                    _ => return "NULL::boolean".into(),
                };
                return exchange_attribute(name == "legacyexchangedn", value, start, values);
            }
            ("mail", LdapFilter::Present(_)) => {
                return "COALESCE(v.address_blob,'')<>''".into();
            }
            _ => {}
        }
    }
    let col = match (ou, name.as_str()) {
        ("people", "mail") => "address->>'email'",
        ("people", "cn") => "SPLIT_PART(v.email,'@',1)",
        ("people", "displayname") => "v.display_name",
        ("people", "sn") => "v.last_name",
        ("people", "givenname") => "v.first_name",
        ("people", "telephonenumber") => "v.phone",
        ("people", "title") => "v.job_title",
        ("people", "ou" | "department") => "d.name",
        ("groups", "cn" | "displayname") => "m.display_name",
        ("groups", "mail") => "m.email",
        ("resources", "cn" | "displayname") => "display_name",
        ("resources", "mail") => "email",
        ("contacts", "cn" | "displayname") => "c.display_name",
        ("contacts", "sn") => "c.last_name",
        ("contacts", "givenname") => "c.first_name",
        ("contacts", "title") => "c.job_title",
        ("contacts", "o" | "company") => "c.company",
        ("contacts", "ou" | "department") => "c.department",
        _ => return "NULL::boolean".into(),
    };
    let people_mail = ou == "people" && name == "mail";
    let (value, like) = match filter {
        LdapFilter::Present(_) => return format!("{col} IS NOT NULL"),
        LdapFilter::Equality(_, value) => (value.clone(), false),
        LdapFilter::Substring(_, parts) => {
            let Some(pattern) = substring_pattern(parts) else {
                return "NULL::boolean".into();
            };
            (pattern, true)
        }
        LdapFilter::Approx(_, value) if !value.trim().is_empty() => {
            if name == "mail" && !people_mail {
                (value.trim().to_owned(), false)
            } else {
                let mut pattern = String::from("%");
                push_literal(&mut pattern, value.trim());
                pattern.push('%');
                (pattern, true)
            }
        }
        _ => return "NULL::boolean".into(),
    };
    values.push(value);
    let i = start + values.len();
    let predicate = if like {
        format!(r"{col} ILIKE ${i} ESCAPE E'\\'")
    } else {
        format!("LOWER({col})=LOWER(${i})")
    };
    if people_mail {
        // An ordered substring must match a single address, never span aliases.
        format!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements(v.addresses) address WHERE {predicate})"
        )
    } else {
        predicate
    }
}

// Match the beginning of each visible address individually. This includes
// alias local parts and UPNs without treating SQL pattern characters as wildcards.
fn anr(query: &str, start: usize, values: &mut Vec<String>) -> String {
    if query.len() > MAX_QUERY_BYTES
        || query.trim().is_empty()
        || query.contains(char::is_control)
        || query.contains('*')
    {
        return "NULL::boolean".into();
    }
    let query = query.trim();
    values.push(query.to_owned());
    let i = start + values.len();
    let smtp = owner_proxy(&format!(
        "p.scheme IN ('SMTP', 'smtp') AND starts_with(lower(p.address_value), lower(${i}))"
    ));
    let mut matches = format!(
        "starts_with(lower(v.display_name), lower(${i})) \
         OR starts_with(lower(v.first_name), lower(${i})) \
         OR starts_with(lower(v.last_name), lower(${i})) \
         OR EXISTS (SELECT 1 FROM jsonb_array_elements(v.addresses) a \
                    WHERE starts_with(lower(a->>'email'), lower(${i})) \
                      AND a->>'email' NOT ILIKE 'IMCEAEX-%') \
         OR {smtp}"
    );
    // Like anr_resolver, allow both given/surname orders with partial names.
    if let Some((first, rest)) = query.split_once(' ') {
        values.push(first.to_owned());
        values.push(rest.trim_start().to_owned());
        let (a, b) = (i + 1, i + 2);
        matches += &format!(
            " OR (starts_with(lower(v.first_name), lower(${a})) \
                  AND starts_with(lower(v.last_name), lower(${b}))) \
              OR (starts_with(lower(v.first_name), lower(${b})) \
                  AND starts_with(lower(v.last_name), lower(${a})))"
        );
    }
    format!("COALESCE(({matches}), FALSE)")
}

// People binds the authenticated mailbox at $1. V026 grants only its owner
// access to stored proxies. Other recipients stay Undefined under NOT.
fn owner_proxy(predicate: &str) -> String {
    format!(
        "CASE WHEN v.id = (SELECT user_id FROM public.account_scope($1)) \
              THEN EXISTS (SELECT 1 FROM public.mailbox_proxy_address_list($1) p \
                           WHERE p.mailbox_id = $1 AND {predicate}) END"
    )
}

fn exchange_attribute(
    legacy: bool,
    value: Option<&str>,
    start: usize,
    values: &mut Vec<String>,
) -> String {
    let max = if legacy {
        MAX_LEGACY_DN_BYTES
    } else {
        MAX_LEGACY_DN_BYTES + "X500:".len()
    };
    if let Some(value) = value {
        if value.is_empty()
            || value.len() > max
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return "NULL::boolean".into();
        }
        values.push(value.to_owned());
    }
    let i = start + values.len();
    let predicate = match (legacy, value) {
        (true, None) => "p.is_legacy_exchange_dn".into(),
        (true, Some(_)) => format!(
            "p.is_legacy_exchange_dn AND lower(p.address_value COLLATE \"C\") = lower(${i} COLLATE \"C\")"
        ),
        (false, None) => "TRUE".into(),
        (false, Some(_)) => format!(
            "lower((p.scheme || ':' || p.address_value) COLLATE \"C\") = lower(${i} COLLATE \"C\")"
        ),
    };
    let private = owner_proxy(&predicate);
    if legacy {
        return private;
    }
    // Only primary and alias addresses in the public GAL are SMTP proxies.
    let mut smtp =
        "a->>'type' IN ('primary', 'alias') AND a->>'email' NOT ILIKE 'IMCEAEX-%'".to_owned();
    if value.is_some() {
        smtp += &format!(
            " AND lower(('smtp:' || (a->>'email')) COLLATE \"C\") = lower(${i} COLLATE \"C\")"
        );
    }
    format!("EXISTS (SELECT 1 FROM jsonb_array_elements(v.addresses) a WHERE {smtp}) OR {private}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use LdapFilter::{And, Approx, Equality, Not, Present, Substring};

    #[test]
    fn object_class_equality_matches_only_projected_classes() {
        let mut values = vec![];
        for (class, expected) in [
            ("top", ["TRUE", "TRUE", "TRUE", "TRUE"]),
            ("PeRsOn", ["TRUE", "TRUE", "FALSE", "FALSE"]),
            ("organizationalPerson", ["TRUE", "TRUE", "FALSE", "FALSE"]),
            ("INETorgPerson", ["TRUE", "TRUE", "FALSE", "TRUE"]),
            ("groupOfNames", ["FALSE", "FALSE", "TRUE", "FALSE"]),
            ("room", ["FALSE", "FALSE", "FALSE", "TRUE"]),
            ("person%", ["FALSE", "FALSE", "FALSE", "FALSE"]),
        ] {
            let filter = Equality("ObjectCLASS".into(), class.into());
            let ous = ["people", "contacts", "groups", "resources"];
            for (ou, result) in ous.into_iter().zip(expected) {
                assert_eq!(sql(&filter, ou, 0, &mut values), result, "{ou} {class}");
            }
        }
        assert!(values.is_empty());
    }

    #[test]
    fn equality_binds_the_whole_literal_even_when_empty() {
        let mut values = vec!["Sales".to_owned(), "Sales/%".to_owned()];
        let filter = And(vec![
            Equality("objectClass".into(), "person".into()),
            Equality("cn".into(), r" A%_*\B ".into()),
            Equality("sn".into(), String::new()),
            Present("sn".into()),
        ]);
        assert_eq!(
            sql(&filter, "people", 1, &mut values),
            "(TRUE) AND (LOWER(SPLIT_PART(v.email,'@',1))=LOWER($4)) \
             AND (LOWER(v.last_name)=LOWER($5)) AND (v.last_name IS NOT NULL)"
        );
        assert_eq!(values, ["Sales", "Sales/%", r" A%_*\B ", ""]);
    }

    #[test]
    fn substring_preserves_gaps_anchors_and_literal_pattern_characters() {
        let mut values = vec![];
        let parts = LdapSubstringFilter {
            initial: Some("Al%".into()),
            any: vec![" ".into(), r"b_\c".into()],
            final_: Some("z*".into()),
        };
        let filter = Substring("cn".into(), parts);
        assert_eq!(
            sql(&filter, "contacts", 0, &mut values),
            r"c.display_name ILIKE $1 ESCAPE E'\\'"
        );
        assert_eq!(values, [r"Al\%% %b\_\\c%z*"]);
        for (input, pattern) in [("Al*", "Al%"), ("*Al", "%Al"), ("*Al*", "%Al%")] {
            let filter = Substring("cn".into(), input.into());
            let mut values = vec![];
            assert_eq!(
                sql(&filter, "groups", 0, &mut values),
                r"m.display_name ILIKE $1 ESCAPE E'\\'"
            );
            assert_eq!(values, [pattern]);
        }
    }

    #[test]
    fn approximate_names_still_match_within_a_value() {
        let mut values = vec![];
        let filter = Approx("displayName".into(), "Al_".into());
        assert_eq!(
            sql(&filter, "people", 1, &mut values),
            r"v.display_name ILIKE $2 ESCAPE E'\\'"
        );
        assert_eq!(values, [r"%Al\_%"]);
    }

    #[test]
    fn mail_substrings_cannot_span_aliases() {
        let mut values = vec![];
        let filter = Substring("mail".into(), "bob*@example.test".into());
        let condition = sql(&filter, "people", 1, &mut values);
        assert!(condition.contains("jsonb_array_elements(v.addresses)"));
        assert!(condition.contains("address->>'email' ILIKE $2"));
        assert_eq!(values, ["bob%@example.test"]);
    }

    #[test]
    fn anr_matches_individual_alias_prefixes_after_subtree_parameters() {
        let mut values = vec!["Sales".to_owned(), "Sales/%".to_owned()];
        let filter = And(vec![
            Equality("AnR".into(), " asmith ".into()),
            Equality("anr".into(), "Sm  Al".into()),
            Equality("anr".into(), "a%_b".into()),
        ]);
        let condition = sql(&filter, "people", 1, &mut values);
        assert_eq!(
            values,
            ["Sales", "Sales/%", "asmith", "Sm  Al", "Sm", "Al", "a%_b"]
        );
        assert!(condition.contains("jsonb_array_elements(v.addresses)"));
        assert!(condition.contains("starts_with(lower(a->>'email'), lower($4))"));
        assert!(condition.contains("starts_with(lower(v.display_name), lower($5))"));
        assert!(condition.contains("starts_with(lower(v.last_name), lower($6))"));
        assert!(condition.contains("starts_with(lower(v.first_name), lower($7))"));
        assert!(condition.contains("starts_with(lower(p.address_value), lower($8))"));
        assert!(!condition.contains("asmith"));
    }

    #[test]
    fn exchange_equality_binds_typed_proxies_and_only_the_current_dn() {
        let proxy = "smtp:asmith@example.test";
        let dn = "/o=Example/cn=O'Neil";
        let filter = And(vec![
            Equality("proxyAddresses".into(), proxy.into()),
            Equality("legacyExchangeDN".into(), dn.into()),
        ]);
        let mut values = vec![];
        let condition = sql(&filter, "people", 1, &mut values);
        assert_eq!(values, [proxy, dn]);
        assert!(!condition.contains(proxy) && !condition.contains(dn));
        assert!(condition.contains("a->>'type' IN ('primary', 'alias')"));
        assert!(condition.contains("p.scheme || ':' || p.address_value"));
        assert!(condition.contains("lower($2 COLLATE"));
        assert!(condition.contains("p.is_legacy_exchange_dn AND lower(p.address_value"));
        assert!(condition.contains("lower($3 COLLATE"));
    }

    #[test]
    fn exchange_presence_keeps_stored_values_bound_to_the_mailbox_owner() {
        for name in ["PROXYADDRESSES", "legacyExchangeDN"] {
            let mut values = vec![];
            let filter = Not(Box::new(Present(name.into())));
            let condition = sql(&filter, "people", 1, &mut values);
            assert!(values.is_empty());
            assert!(condition
                .contains("CASE WHEN v.id = (SELECT user_id FROM public.account_scope($1))"));
            assert!(condition.contains("public.mailbox_proxy_address_list($1)"));
            assert!(condition.contains("p.mailbox_id = $1"));
            assert!(!condition.contains("ELSE"));
            assert_eq!(
                condition.contains("p.is_legacy_exchange_dn"),
                name == "legacyExchangeDN"
            );
        }
    }

    #[test]
    fn invalid_or_unsupported_assertions_stay_undefined_under_not() {
        for filter in [
            Equality("anr".into(), "  ".into()),
            Equality("anr".into(), "asm*".into()),
            Equality("anr".into(), "a".repeat(MAX_QUERY_BYTES + 1)),
            Equality("proxyAddresses".into(), String::new()),
            Equality("legacyExchangeDN".into(), "/cn=a\n".into()),
            Approx("legacyExchangeDN".into(), "/cn=a".into()),
            Substring("proxyAddresses".into(), "smtp:*".into()),
            Substring("cn".into(), LdapSubstringFilter::default()),
            Substring("objectClass".into(), "per*".into()),
        ] {
            let mut values = vec![];
            assert_eq!(
                sql(&Not(Box::new(filter)), "people", 1, &mut values),
                "NOT (NULL::boolean)"
            );
            assert!(values.is_empty());
        }
        for ou in ["groups", "resources", "contacts"] {
            for name in ["anr", "proxyAddresses", "legacyExchangeDN"] {
                let mut values = vec![];
                let filter = Equality(name.into(), "asmith".into());
                assert_eq!(sql(&filter, ou, 0, &mut values), "NULL::boolean");
                assert!(values.is_empty());
            }
        }
    }
}
