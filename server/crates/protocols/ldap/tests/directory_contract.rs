//! Directory entries from seed.sql and seed-extra.sql. The test names below
//! specify which entries must match, independently of the listener's SQL.
use super::client;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::*;
use tokio::io::{AsyncRead, AsyncWrite};

const DOMAIN: &str = "dc=ldap1,dc=test";
const PERSON: &[&str] = &["top", "person", "organizationalPerson", "inetOrgPerson"];
const ALICE: &str = "cn=alice,ou=People,dc=ldap1,dc=test";
const BOB: &str = "cn=bob,ou=Engineering,ou=People,dc=ldap1,dc=test";
const FOREIGN: &str = "cn=foreign,ou=People,dc=ldap1,dc=test";
const TEAM: &str = "cn=Team,ou=Groups,dc=ldap1,dc=test";
const ROOM: &str = "cn=Room,ou=Resources,dc=ldap1,dc=test";
const CONTACT: &str = "cn=External,ou=Contacts,dc=ldap1,dc=test";

fn search_request(base: &str, scope: LdapSearchScope, filter: LdapFilter) -> LdapSearchRequest {
    LdapSearchRequest {
        base: base.into(),
        scope,
        aliases: LdapDerefAliases::Never,
        sizelimit: 0,
        timelimit: 0,
        typesonly: false,
        filter,
        attrs: vec!["1.1".into()],
    }
}

// A DN-only projection must not remove the attributes needed by the filter.
// Check the whole response, including empty matched DN and absent cookie.
async fn check_dns(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    id: i32,
    search: LdapSearchRequest,
    ctrl: Vec<LdapControl>,
    dns: &[&str],
    code: LdapResultCode,
) {
    let mut request = client::message(id, LdapOp::SearchRequest(search));
    request.ctrl = ctrl;
    client::send(socket, request).await;
    for dn in dns {
        let entry = LdapSearchResultEntry {
            dn: (*dn).into(),
            attributes: vec![],
        };
        assert_eq!(
            client::receive(socket).await,
            client::message(id, LdapOp::SearchResultEntry(entry))
        );
    }
    let done = LdapOp::SearchResultDone(client::result(code, ""));
    assert_eq!(client::receive(socket).await, client::message(id, done));
}

pub async fn domain_filters(socket: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    use LdapFilter::{And, Approx, Equality, Not, Or, Present, Substring};
    use LdapResultCode::{SizeLimitExceeded, Success};
    use LdapSearchScope::{Base, OneLevel, Subtree};
    let class = |value: &str| Equality("ObjectCLASS".into(), value.into());
    let mut id = 530;
    let mut check = async |base: &str, scope, filter, dns: &[&str]| {
        id += 1;
        check_dns(
            socket,
            id,
            search_request(base, scope, filter),
            vec![],
            dns,
            Success,
        )
        .await;
    };

    check("", Base, Equality("dc".into(), String::new()), &[""]).await;
    check("", Base, Equality("dc".into(), "ldap1".into()), &[]).await;
    check("", Subtree, class("top"), &[]).await;
    check(DOMAIN, Base, class("organization"), &[DOMAIN]).await;
    check(DOMAIN, Base, class("person"), &[]).await;
    check(
        DOMAIN,
        OneLevel,
        Substring("ou".into(), "G*ou*s".into()),
        &["ou=Groups,dc=ldap1,dc=test"],
    )
    .await;
    check(
        "ou=Engineering,ou=People,dc=ldap1,dc=test",
        OneLevel,
        class("person"),
        &[BOB],
    )
    .await;
    check(
        DOMAIN,
        Subtree,
        class("top"),
        &[
            DOMAIN,
            "ou=People,dc=ldap1,dc=test",
            "ou=Groups,dc=ldap1,dc=test",
            "ou=Resources,dc=ldap1,dc=test",
            "ou=Contacts,dc=ldap1,dc=test",
            ALICE,
            BOB,
            FOREIGN,
            TEAM,
            ROOM,
            CONTACT,
        ],
    )
    .await;
    check(
        DOMAIN,
        Subtree,
        class("pERson"),
        &[ALICE, BOB, FOREIGN, CONTACT],
    )
    .await;
    check(DOMAIN, Subtree, class("groupOfNames"), &[TEAM]).await;
    check(DOMAIN, Subtree, class("room"), &[ROOM]).await;
    check(
        BOB,
        Base,
        Equality("mail".into(), "BOB-ALIAS@ldap1.test".into()),
        &[BOB],
    )
    .await;
    for base in [BOB, TEAM, ROOM, CONTACT] {
        check(base, Base, Equality("displayName".into(), "%".into()), &[]).await;
    }
    for (pattern, expected) in [
        ("bo*-ali*@ldap1.test", &[BOB][..]),
        ("bo*ali*-*@ldap1.test", &[]),
        ("bob-alias*@identity.test", &[]),
        ("b_b*@ldap1.test", &[]),
    ] {
        check(
            BOB,
            Base,
            Substring("mail".into(), pattern.into()),
            expected,
        )
        .await;
    }

    let empty = LdapSubstringFilter {
        any: vec![String::new()],
        ..Default::default()
    };
    for assertion in [
        Substring("objectClass".into(), "to*".into()),
        Substring("objectClass".into(), "absent*".into()),
        Approx("objectClass".into(), "top".into()),
        Approx("objectClass".into(), "absent".into()),
        Substring("o".into(), empty),
    ] {
        check(DOMAIN, Subtree, assertion.clone(), &[]).await;
        check(DOMAIN, Subtree, Not(Box::new(assertion)), &[]).await;
    }
    check(
        DOMAIN,
        Subtree,
        Or(vec![
            class("room"),
            Approx("objectClass".into(), "top".into()),
        ]),
        &[ROOM],
    )
    .await;

    // Bob is a grandchild of People and must not consume a page slot.
    id += 1;
    check_dns(
        socket,
        id,
        search_request("ou=People,dc=ldap1,dc=test", OneLevel, class("person")),
        vec![LdapControl::SimplePagedResults {
            size: 2,
            cookie: vec![],
        }],
        &[ALICE, FOREIGN],
        Success,
    )
    .await;

    // Three People exactly fill the page. Only a fourth visible match in
    // Contacts warrants truncation, even with two other views in between.
    for (filter, code) in [
        (And(vec![class("person"), Present("mail".into())]), Success),
        (class("person"), SizeLimitExceeded),
    ] {
        id += 1;
        let page = LdapControl::SimplePagedResults {
            size: 3,
            cookie: vec![],
        };
        check_dns(
            socket,
            id,
            search_request(DOMAIN, Subtree, filter),
            vec![page],
            &[ALICE, BOB, FOREIGN],
            code,
        )
        .await;
    }
}

pub async fn people_cn_after_rename(socket: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    use LdapResultCode::{CompareFalse, CompareTrue, Success};
    for (name, value, code) in [
        ("CN", "BOB", CompareTrue),
        ("cn", "Robert Builder", CompareFalse),
        ("displayName", "Robert Builder", CompareTrue),
        ("displayName", "bob", CompareFalse),
    ] {
        let filter = LdapFilter::Equality(name.into(), value.into());
        check_dns(
            socket,
            561,
            search_request(BOB, LdapSearchScope::Base, filter),
            vec![],
            if code == CompareTrue { &[BOB] } else { &[] },
            Success,
        )
        .await;
        let compare = LdapOp::CompareRequest(LdapCompareRequest {
            dn: BOB.into(),
            atype: name.into(),
            val: value.as_bytes().to_vec(),
        });
        client::send(socket, client::message(562, compare)).await;
        assert_eq!(
            client::receive(socket).await,
            client::message(562, LdapOp::CompareResult(client::result(code, "")))
        );
    }
}

pub async fn mailbox_visibility(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut compare: LdapMsg,
    mail: &str,
    visible: bool,
) {
    use LdapResultCode::{CompareTrue, NoSuchAttribute, Success};
    use LdapSearchScope::{Base, Subtree};
    let LdapOp::CompareRequest(assertion) = &compare.op else {
        panic!("expected Compare")
    };
    let dn = assertion.dn.as_str();
    let hit = [dn];
    for (id, base, scope) in [(601, DOMAIN, Subtree), (602, dn, Base)] {
        let filter = LdapFilter::Equality("mail".into(), mail.into());
        check_dns(
            socket,
            id,
            search_request(base, scope, filter),
            vec![],
            if visible { &hit } else { &[] },
            Success,
        )
        .await;
    }
    compare.msgid = 603;
    client::send(socket, compare).await;
    let code = if visible {
        CompareTrue
    } else {
        NoSuchAttribute
    };
    assert_eq!(
        client::receive(socket).await,
        client::message(603, LdapOp::CompareResult(client::result(code, "")))
    );
}

pub async fn guest_visibility(socket: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    use LdapSearchScope::{Base, Subtree};
    // In the TOTP fixture Bob is a guest and Hidden has a hidden mailbox.
    for (id, base, scope, expected) in [
        (4, DOMAIN, Subtree, &[ALICE, FOREIGN][..]),
        (5, "cn=bob,ou=People,dc=ldap1,dc=test", Base, &[]),
        (6, "cn=hidden,ou=People,dc=ldap1,dc=test", Base, &[]),
    ] {
        let filter = LdapFilter::Equality("objectClass".into(), "person".into());
        check_dns(
            socket,
            id,
            search_request(base, scope, filter),
            vec![],
            expected,
            LdapResultCode::Success,
        )
        .await;
    }
}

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
        "paged-offset" => {
            code = UnwillingToPerform;
            vec![]
        }
        "size-limit" => {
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
