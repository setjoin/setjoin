//! Attribute identifiers are a closed map; only assertion values enter SQL
//! parameters. Undefined terms use SQL NULL, including under NOT.
use crate::{ad_schema_map::MAX_LEGACY_DN_BYTES, anr_resolver::MAX_QUERY_BYTES};
use ldap3_proto::proto::LdapFilter;

pub fn sql(f: &LdapFilter, ou: &str, start: usize, values: &mut Vec<String>) -> String {
    match f {
        LdapFilter::And(children) | LdapFilter::Or(children) => {
            let parts = children
                .iter()
                .map(|child| sql(child, ou, start, values))
                .filter(|x| !x.is_empty())
                .map(|x| format!("({x})"))
                .collect::<Vec<_>>();
            parts.join(if matches!(f, LdapFilter::And(_)) {
                " AND "
            } else {
                " OR "
            })
        }
        LdapFilter::Not(child) => {
            let child = sql(child, ou, start, values);
            if child.is_empty() {
                child
            } else {
                format!("NOT ({child})")
            }
        }
        LdapFilter::Equality(name, value) | LdapFilter::Approx(name, value) => assertion(
            ou,
            name,
            Some(value),
            matches!(f, LdapFilter::Approx(..)),
            false,
            start,
            values,
        ),
        LdapFilter::Substring(name, parts) => {
            let value = parts
                .initial
                .iter()
                .chain(parts.any.iter())
                .chain(parts.final_.iter())
                .map(String::as_str)
                .collect::<String>();
            assertion(ou, name, Some(&value), false, true, start, values)
        }
        LdapFilter::Present(name) if name.eq_ignore_ascii_case("objectClass") => "TRUE".into(),
        LdapFilter::Present(name) => assertion(ou, name, None, false, false, start, values),
        // Unknown matching rules are Undefined, so a negation remains
        // Undefined and cannot turn an unsupported assertion into a match.
        _ => "NULL::boolean".into(),
    }
}

fn assertion(
    ou: &str,
    name: &str,
    value: Option<&str>,
    approx: bool,
    substring: bool,
    start: usize,
    values: &mut Vec<String>,
) -> String {
    let name = name.trim().to_lowercase();
    // Handle literal assertions before the general substring normalization.
    // An empty equality must never turn into a presence test.
    if ou == "people" && !approx && !substring {
        match (name.as_str(), value) {
            ("anr", Some(query)) => return anr(query, start, values),
            ("proxyaddresses" | "legacyexchangedn", _) => {
                return exchange_attribute(name == "legacyexchangedn", value, start, values);
            }
            _ => {}
        }
    }
    let value = value.unwrap_or_default().trim().replace('*', "");
    if ou == "people" && name == "mail" {
        if value.is_empty() {
            return "COALESCE(v.address_blob,'')<>''".into();
        }
        values.push(if approx || substring {
            format!("%{value}%")
        } else {
            value
        });
        let i = start + values.len();
        return if approx || substring {
            format!("v.address_blob ILIKE ${i}")
        } else {
            format!("EXISTS (SELECT 1 FROM jsonb_array_elements(v.addresses) address WHERE LOWER(address->>'email')=LOWER(${i}))")
        };
    }
    let col = match (ou, name.as_str()) {
        ("people", "cn" | "displayname") => "v.display_name",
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
    if value.is_empty() {
        return format!("{col} IS NOT NULL");
    }
    let like = name != "mail" || substring;
    values.push(if like { format!("%{value}%") } else { value });
    let i = start + values.len();
    if like {
        format!("{col} ILIKE ${i}")
    } else {
        format!("LOWER({col})=LOWER(${i})")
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
