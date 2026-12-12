//! Directory entries from seed.sql and seed-extra.sql. The test names below
//! specify which entries must match, independently of the listener's SQL.
use super::client;
use ldap3_proto::proto::*;

const DOMAIN: &str = "dc=ldap1,dc=test";
const PERSON: &[&str] = &["top", "person", "organizationalPerson", "inetOrgPerson"];

struct Entry<'a> {
    request: &'a LdapSearchRequest,
    entry: LdapSearchResultEntry,
}
impl<'a> Entry<'a> {
    fn new(request: &'a LdapSearchRequest, dn: String) -> Self {
        Self {
            request,
            entry: LdapSearchResultEntry {
                dn,
                attributes: vec![],
            },
        }
    }

    fn add(&mut self, name: &str, values: &[&str]) {
        let filter = &self.request.attrs;
        if filter.is_empty()
            || filter
                .iter()
                .any(|a| a == "*" || a.eq_ignore_ascii_case(name))
        {
            self.entry.attributes.push(LdapPartialAttribute {
                atype: name.into(),
                vals: if self.request.typesonly {
                    vec![]
                } else {
                    values.iter().map(|v| v.as_bytes().to_owned()).collect()
                },
            });
        }
    }

    fn finish(self) -> LdapOp {
        LdapOp::SearchResultEntry(self.entry)
    }
}

fn person(r: &LdapSearchRequest, name: &str, extra: bool) -> LdapOp {
    let local = name.to_ascii_lowercase();
    let bob = extra && name == "Bob";
    let department = if bob { "ou=Engineering," } else { "" };
    let domain = if name == "Foreign" {
        "ldap1-foreign.test"
    } else {
        "ldap1.test"
    };
    let mail = format!("{local}@{domain}");
    let mut entry = Entry::new(r, format!("cn={local},{department}ou=People,{DOMAIN}"));
    entry.add("objectClass", PERSON);
    entry.add("cn", &[&local]);
    if r.scope == LdapSearchScope::Base {
        entry.add("mail", &[&mail]);
        entry.add("displayname", &[name]);
    } else {
        entry.add("displayname", &[name]);
        entry.add("givenname", &[if bob { "Robert" } else { "" }]);
        entry.add("sn", &[if bob { "Builder" } else { "" }]);
        entry.add("mail", &[&mail]);
        if bob {
            entry.add("telephonenumber", &["+123"]);
            entry.add("title", &["Engineer"]);
            entry.add("ou", &["Engineering"]);
            entry.add("department", &["Engineering"]);
            entry.add("jpegPhoto", &["/blobs/ldap1-fixture-avatar"]);
        }
    }
    entry.finish()
}

fn organization(r: &LdapSearchRequest, name: &str) -> LdapOp {
    let (unit, classes): (&str, &[&str]) = match name {
        "Team" => ("Groups", &["top", "groupOfNames"]),
        "Room" => ("Resources", &["top", "room", "inetOrgPerson"]),
        "External" => ("Contacts", PERSON),
        _ => unreachable!(),
    };
    let mut entry = Entry::new(r, format!("cn={name},ou={unit},{DOMAIN}"));
    entry.add("objectClass", classes);
    entry.add("cn", &[name]);
    if r.scope != LdapSearchScope::Base || name == "External" {
        entry.add("displayname", &[name]);
    }
    if name != "External" {
        entry.add(
            "mail",
            &[&format!("{}@ldap1.test", name.to_ascii_lowercase())],
        );
    } else if r.scope != LdapSearchScope::Base {
        for (key, value) in [
            ("givenname", "Ex"),
            ("sn", "Ternal"),
            ("o", "Example Inc"),
            ("title", "Contact"),
            ("department", "Vendor"),
            ("jpegPhoto", "/blobs/ldap1-fixture-contact"),
        ] {
            entry.add(key, &[value]);
        }
    }
    entry.finish()
}

fn search(name: &str, r: &LdapSearchRequest, extra: bool) -> Vec<LdapOp> {
    use LdapResultCode::*;
    let mut code = Success;
    let mut entries = match name {
        "people" | "types-only" | "people-all-attrs" | "people-star-attrs" | "filter-presence" =>
        // ADR-004 includes the other local domain, but hidden and guest
        // principals must never appear in the organization-wide directory.
        {
            ["Alice", "Bob", "Foreign"]
                .iter()
                .map(|n| person(r, n, extra))
                .collect()
        }
        "base-person"
        | "alias"
        | "upn"
        | "people-cn-filter"
        | "people-boolean-filter"
        | "people-department-subtree"
        | "filter-substring"
        | "filter-approx" => vec![person(r, "Bob", extra)],
        "filter-not" => vec![person(r, "Alice", extra), person(r, "Foreign", extra)],
        "size-limit" | "paged-offset" => {
            // No continuation support. The page size bounds the result and
            // the client receives SizeLimitExceeded without a response cookie.
            code = SizeLimitExceeded;
            vec![person(r, "Alice", extra)]
        }
        "hidden-denial"
        | "people-department-miss"
        | "groups-empty"
        | "resources-empty"
        | "contacts-empty"
        | "groups-missing-filter"
        | "resources-missing-filter"
        | "contacts-missing-filter"
        | "contact-private-denial"
        | "filter-unknown"
        | "filter-greater-unsupported" => vec![],
        "groups-search" | "groups-base" | "groups-filter" => vec![organization(r, "Team")],
        "resources-search" | "resources-base" | "resources-filter" => vec![organization(r, "Room")],
        "contacts-search" | "contacts-base" | "contacts-filter" => {
            vec![organization(r, "External")]
        }
        "failed-rebind" => {
            code = InsufficentAccessRights;
            vec![]
        }
        "unknown-base" => {
            code = NoSuchObject;
            vec![]
        }
        "root-empty" | "base-domain" => {
            let mut root = Entry::new(r, r.base.clone());
            root.add("objectClass", &["top", "dcObject", "organization"]);
            root.add("dc", &[if name == "base-domain" { "ldap1" } else { "" }]);
            root.add("o", &["ldap1.test"]);
            vec![root.finish()]
        }
        "root-children" => ["People", "Groups", "Resources", "Contacts"]
            .into_iter()
            .map(|unit| {
                let mut ou = Entry::new(r, format!("ou={unit},{DOMAIN}"));
                ou.add("objectClass", &["top", "organizationalUnit"]);
                ou.add("ou", &[unit]);
                ou.finish()
            })
            .collect(),
        _ => panic!("unexpected LDAP search {name}"),
    };
    entries.push(LdapOp::SearchResultDone(client::result(code, "")));
    entries
}

pub fn replies(name: &str, index: usize, request: LdapMsg, extra: bool) -> Vec<LdapOp> {
    use LdapResultCode::*;
    let refused = || {
        client::result(
            UnwillingToPerform,
            "LDAP GAL is read-only; use admin console or JMAP for provisioning",
        )
    };
    let op = match request.op {
        LdapOp::BindRequest(_) => {
            let denied = matches!(name, "bad-password" | "unknown-user")
                || (name == "failed-rebind" && index == 1);
            client::bind(if denied { InvalidCredentials } else { Success })
        }
        LdapOp::SearchRequest(r) => return search(name, &r, extra),
        LdapOp::CompareRequest(_) => {
            let code = match name {
                "compare-true" | "groups-compare" | "resources-compare" | "contacts-compare" => {
                    CompareTrue
                }
                "compare-false" => CompareFalse,
                "compare-missing" => NoSuchAttribute,
                "compare-no-cn" => NoSuchObject,
                _ => panic!("unexpected LDAP compare {name}"),
            };
            LdapOp::CompareResult(client::result(code, ""))
        }
        LdapOp::AddRequest(_) if name == "add" => LdapOp::AddResponse(refused()),
        LdapOp::DelRequest(_) if name == "delete" => LdapOp::DelResponse(refused()),
        LdapOp::ModifyRequest(_) if name == "modify" => LdapOp::ModifyResponse(refused()),
        LdapOp::ModifyDNRequest(_) if name == "modifydn" => LdapOp::ModifyDNResponse(refused()),
        LdapOp::ExtendedRequest(_) if name == "empty-extension" => {
            client::extended(UnwillingToPerform, "")
        }
        _ => panic!("unmapped operation {name} step {index}"),
    };
    vec![op]
}
