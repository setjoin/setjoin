//! People visibility is reducer-owned and
//! keyed by the authenticated principal's primary mailbox (never the base DN).
use super::{result, BoundPrincipal, Server};
use ldap3_proto::{control::LdapControl, proto::*};
use setjoin_pg::{AdminWorkerPool, Param, Row, StatementFailure, Type};

pub fn base(domain: &str) -> String {
    domain
        .split('.')
        .map(|x| format!("dc={x}"))
        .collect::<Vec<_>>()
        .join(",")
}

const PERSON_CLASSES: &[&str] = &["top", "person", "organizationalPerson", "inetOrgPerson"];

struct View {
    kind: &'static str,
    ou: &'static str,
    classes: &'static [&'static str],
}

const VIEWS: &[View] = &[
    View {
        kind: "people",
        ou: "People",
        classes: PERSON_CLASSES,
    },
    View {
        kind: "groups",
        ou: "Groups",
        classes: &["top", "groupOfNames"],
    },
    View {
        kind: "resources",
        ou: "Resources",
        classes: &["top", "room", "inetOrgPerson"],
    },
    View {
        kind: "contacts",
        ou: "Contacts",
        classes: PERSON_CLASSES,
    },
];

pub(super) fn projected_classes(kind: &str) -> Option<&'static [&'static str]> {
    VIEWS.iter().find(|v| v.kind == kind).map(|v| v.classes)
}

#[derive(Default)]
struct DirectoryDn {
    view: Option<&'static View>,
    cn: Option<String>,
    departments: Vec<String>,
}

impl DirectoryDn {
    fn rdns(dn: &str) -> Option<Vec<(&str, String)>> {
        super::dn_depth_guard::validate_dn(dn).ok()?;
        // Consume escaped separators as data. Hex pairs encode octets, so
        // decode UTF-8 only after collecting a complete single-valued RDN.
        let mut input = dn.chars();
        let mut parts = Vec::new();
        while !input.as_str().is_empty() {
            let (name, rest) = input.as_str().split_once('=')?;
            input = rest.chars();
            let mut value = Vec::new();
            while let Some(c) = input.next() {
                match c {
                    ',' => break,
                    '+' => return None,
                    '\\' => {
                        let first = input.next()?;
                        if let Some(high) = first.to_digit(16) {
                            let low = input.next()?.to_digit(16)?;
                            value.push(((high << 4) | low) as u8);
                        } else {
                            value.push(u8::try_from(first).ok()?);
                        }
                    }
                    _ => value.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
                }
            }
            parts.push((name, String::from_utf8(value).ok()?));
        }
        Some(parts)
    }

    fn parse(dn: &str, domain: &str) -> Option<Self> {
        if dn.is_empty() {
            return Some(Self::default());
        }
        let mut parts = Self::rdns(dn)?;
        for label in domain.rsplit('.') {
            let (name, value) = parts.pop()?;
            if !name.eq_ignore_ascii_case("dc") || !value.eq_ignore_ascii_case(label) {
                return None;
            }
        }
        let Some((name, unit)) = parts.pop() else {
            return Some(Self::default());
        };
        if !name.eq_ignore_ascii_case("ou") {
            return None;
        }
        let view = VIEWS.iter().find(|v| unit.eq_ignore_ascii_case(v.ou))?;
        let mut target = Self {
            view: Some(view),
            ..Self::default()
        };
        while let Some((name, value)) = parts.pop() {
            if name.eq_ignore_ascii_case("cn") && parts.is_empty() {
                target.cn = Some(value);
            } else if name.eq_ignore_ascii_case("ou") && view.kind == "people" {
                target.departments.push(value);
            } else {
                return None;
            }
        }
        // Person DNs contain only the immediate department. A subtree
        // search, in contrast, can start at a nested department path.
        if target.cn.is_some() && target.departments.len() > 1 {
            return None;
        }
        // A decoded slash inside one OU cannot be represented in the
        // slash-delimited department path. Person lookups use the literal name.
        if target.cn.is_none() && target.departments.iter().any(|ou| ou.contains('/')) {
            return None;
        }
        Some(target)
    }
}

pub(super) fn bind_address(name: &str, domain: &str) -> Option<String> {
    if !name.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("cn=")) {
        return Some(name.to_owned());
    }
    let mut parts = DirectoryDn::rdns(name)?.into_iter();
    let (_, local) = parts.next()?;
    if local.contains('@') {
        return None;
    }
    // Short CN binds may omit the naming context. An explicit DC suffix
    // must match every configured label, including when spelled as an OID.
    let mut labels = domain.split('.');
    let mut in_domain = false;
    for (key, value) in parts {
        if key.eq_ignore_ascii_case("dc") || key == "0.9.2342.19200300.100.1.25" {
            in_domain = true;
            if !value.eq_ignore_ascii_case(labels.next()?) {
                return None;
            }
        } else if in_domain {
            return None;
        }
    }
    if in_domain && labels.next().is_some() {
        return None;
    }
    Some(format!("{local}@{domain}"))
}

fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\5C"),
            ',' => out.push_str("\\2C"),
            '+' => out.push_str("\\2B"),
            '"' => out.push_str("\\22"),
            '<' => out.push_str("\\3C"),
            '>' => out.push_str("\\3E"),
            ';' => out.push_str("\\3B"),
            _ => out.push(c),
        }
    }
    if out.starts_with('#') {
        out.replace_range(..1, "\\23");
    }
    if out.starts_with(' ') {
        out.replace_range(..1, "\\20");
    }
    if out.ends_with(' ') {
        out.pop();
        out.push_str("\\20");
    }
    out
}
fn attr(
    entry: &mut LdapSearchResultEntry,
    request: &LdapSearchRequest,
    name: &str,
    values: &[&str],
) {
    // RFC 4511 section 4.5.1.8. An empty list or "*" requests all
    // available user attributes. A named list applies to photos too.
    if request.attrs.is_empty()
        || request
            .attrs
            .iter()
            .any(|a| a == "*" || a.eq_ignore_ascii_case(name))
    {
        entry.attributes.push(LdapPartialAttribute {
            atype: name.into(),
            vals: if request.typesonly {
                vec![]
            } else {
                values.iter().map(|v| v.as_bytes().to_vec()).collect()
            },
        })
    }
}
fn entry(dn: String) -> LdapSearchResultEntry {
    LdapSearchResultEntry {
        dn,
        attributes: vec![],
    }
}

fn substring(value: &str, parts: &LdapSubstringFilter) -> bool {
    let value = value.to_lowercase();
    let mut rest = value.as_str();
    if let Some(initial) = &parts.initial {
        let Some(tail) = rest.strip_prefix(&initial.to_lowercase()) else {
            return false;
        };
        rest = tail;
    }
    for part in &parts.any {
        let Some((_, tail)) = rest.split_once(&part.to_lowercase()) else {
            return false;
        };
        rest = tail;
    }
    parts
        .final_
        .as_ref()
        .is_none_or(|end| rest.ends_with(&end.to_lowercase()))
}

// Generated entries have no SQL row. Match their full attributes before
// projection, preserving Undefined for unsupported assertions even under NOT.
fn matches_static(filter: &LdapFilter, attrs: &[(&str, &[&str])]) -> Option<bool> {
    if super::filter::contains_nul(filter) {
        return None;
    }
    let values = |name: &str| {
        attrs
            .iter()
            .find_map(|(key, values)| name.eq_ignore_ascii_case(key).then_some(*values))
    };
    match filter {
        LdapFilter::And(children) | LdapFilter::Or(children) => {
            let and = matches!(filter, LdapFilter::And(_));
            let mut result = Some(and);
            for child in children {
                match matches_static(child, attrs) {
                    Some(value) if value != and => return Some(value),
                    None => result = None,
                    _ => {}
                }
            }
            result
        }
        LdapFilter::Not(child) => matches_static(child, attrs).map(|v| !v),
        LdapFilter::Present(name) => Some(!values(name)?.is_empty()),
        LdapFilter::Equality(name, expected) => Some(
            values(name)?
                .iter()
                .any(|value| value.eq_ignore_ascii_case(expected)),
        ),
        LdapFilter::Approx(name, expected)
            if !name.eq_ignore_ascii_case("objectClass") && !expected.trim().is_empty() =>
        {
            let expected = expected.trim().to_lowercase();
            Some(
                values(name)?
                    .iter()
                    .any(|value| value.to_lowercase().contains(&expected)),
            )
        }
        LdapFilter::Substring(name, parts)
            if !name.eq_ignore_ascii_case("objectClass")
                && !super::filter::empty_substring(parts) =>
        {
            Some(values(name)?.iter().any(|value| substring(value, parts)))
        }
        _ => None,
    }
}

fn add_container(
    ops: &mut Vec<LdapOp>,
    request: &LdapSearchRequest,
    dn: String,
    attrs: &[(&str, &[&str])],
) {
    if matches_static(&request.filter, attrs) == Some(true) {
        let mut e = entry(dn);
        for (name, values) in attrs {
            attr(&mut e, request, name, values);
        }
        ops.push(LdapOp::SearchResultEntry(e));
    }
}

fn search_views(
    target: &DirectoryDn,
    request: &LdapSearchRequest,
    domain: &str,
    ops: &mut Vec<LdapOp>,
) -> &'static [View] {
    use LdapSearchScope::{Base, OneLevel, Subtree};
    let units = if let Some(view) = target.view {
        if target.cn.is_some() {
            return if matches!(request.scope, Base | Subtree) {
                std::slice::from_ref(view)
            } else {
                &[]
            };
        }
        if request.scope != Base {
            return std::slice::from_ref(view);
        }
        if !target.departments.is_empty() {
            return &[];
        }
        std::slice::from_ref(view)
    } else {
        // Empty-DN discovery is limited to the existing Base and OneLevel
        // requests. Only the configured naming context admits traversal.
        let subtree = request.scope == Subtree && !request.base.is_empty();
        if request.scope == Base || subtree {
            let dc = if request.base.is_empty() {
                ""
            } else {
                domain.split('.').next().unwrap_or_default()
            };
            add_container(
                ops,
                request,
                request.base.clone(),
                &[
                    ("objectClass", &["top", "dcObject", "organization"]),
                    ("dc", &[dc]),
                    ("o", &[domain]),
                ],
            );
        }
        if request.scope != OneLevel && !subtree {
            return &[];
        }
        VIEWS
    };
    let base = base(domain);
    for view in units {
        add_container(
            ops,
            request,
            format!("ou={},{base}", view.ou),
            &[
                ("objectClass", &["top", "organizationalUnit"]),
                ("ou", &[view.ou]),
            ],
        );
    }
    if request.scope == Subtree {
        units
    } else {
        &[]
    }
}

// Bound the work before either container matching or SQL expansion. The
// listener accepts discovery filters outside the Outlook attribute profile.
fn check_filter_shape(
    filter: &LdapFilter,
    depth: usize,
    nodes: &mut usize,
    wildcards: &mut usize,
) -> Result<(), LdapResultCode> {
    use LdapResultCode::AdminLimitExceeded;
    let depth = depth.checked_sub(1).ok_or(AdminLimitExceeded)?;
    *nodes = nodes.checked_sub(1).ok_or(AdminLimitExceeded)?;
    let gaps = match filter {
        LdapFilter::And(children) | LdapFilter::Or(children) => {
            if children.len() > *nodes {
                return Err(AdminLimitExceeded);
            }
            return children
                .iter()
                .try_for_each(|child| check_filter_shape(child, depth, nodes, wildcards));
        }
        LdapFilter::Not(child) => return check_filter_shape(child, depth, nodes, wildcards),
        LdapFilter::Present(_) => 1,
        LdapFilter::Substring(_, parts) => parts.any.len().saturating_add(1),
        _ => 0,
    };
    *wildcards = wildcards.checked_sub(gaps).ok_or(AdminLimitExceeded)?;
    Ok(())
}

fn search_limit(
    request: &LdapSearchRequest,
    controls: &[LdapControl],
) -> Result<usize, LdapResultCode> {
    if request.sizelimit < 0 || request.timelimit < 0 {
        return Err(LdapResultCode::ProtocolError);
    }
    if request.scope == LdapSearchScope::Children {
        return Err(LdapResultCode::UnwillingToPerform);
    }
    if request.attrs.len() > super::gal_filter::MAX_REQUESTED_ATTRIBUTES {
        return Err(LdapResultCode::AdminLimitExceeded);
    }
    let mut nodes = super::gal_filter::MAX_NODES;
    let mut wildcards = super::gal_filter::MAX_WILDCARDS;
    check_filter_shape(
        &request.filter,
        super::gal_filter::MAX_DEPTH,
        &mut nodes,
        &mut wildcards,
    )?;
    let mut limit = if request.sizelimit > 0 {
        request.sizelimit.min(1000) as usize
    } else {
        1000
    };
    let mut pages = controls.iter().filter_map(|control| match control {
        LdapControl::SimplePagedResults { size, cookie } => Some((*size, cookie)),
        _ => None,
    });
    if let Some((size, cookie)) = pages.next() {
        // RFC 4511 section 4.1.11 and RFC 2696 allow one size in 0..maxInt.
        if pages.next().is_some() || !(0..=2_147_483_647).contains(&size) {
            return Err(LdapResultCode::ProtocolError);
        }
        // Without continuation state we can neither abandon nor resume a cursor.
        if size == 0 || !cookie.is_empty() {
            return Err(LdapResultCode::UnwillingToPerform);
        }
        limit = limit.min(size.min(1000) as usize);
    }
    Ok(limit)
}

fn finish_search(mut ops: Vec<LdapOp>, limit: usize) -> Vec<LdapOp> {
    let code = if ops.len() > limit {
        ops.truncate(limit);
        LdapResultCode::SizeLimitExceeded
    } else {
        LdapResultCode::Success
    };
    ops.push(LdapOp::SearchResultDone(result(code)));
    ops
}

fn search_query(
    view: &View,
    target: &DirectoryDn,
    request: &LdapSearchRequest,
) -> Result<(String, Vec<String>), ()> {
    let (mut query, name) = match view.kind {
        "people" => (
            "SELECT v.email,v.display_name,COALESCE(v.first_name,''),COALESCE(v.last_name,''),\
             COALESCE(v.phone,''),COALESCE(v.job_title,''),COALESCE(v.dept_name,''),\
             COALESCE(v.avatar_sha256,'') FROM directory_visible_users($1) v \
             LEFT JOIN departments d ON d.id=v.department_id WHERE TRUE"
                .to_owned(),
            "v.display_name",
        ),
        "groups" => (
            "SELECT m.display_name,m.email FROM distribution_groups dg \
             JOIN mailboxes m ON m.id=dg.mailbox_id WHERE m.enabled AND NOT m.hidden_from_gal"
                .to_owned(),
            "m.display_name",
        ),
        "resources" => (
            "SELECT display_name,email FROM mailboxes \
             WHERE resource_type IS NOT NULL AND enabled AND NOT hidden_from_gal"
                .to_owned(),
            "display_name",
        ),
        "contacts" => (
            "SELECT c.display_name,COALESCE(c.first_name,''),COALESCE(c.last_name,''),\
             COALESCE(c.company,''),COALESCE(c.job_title,''),COALESCE(c.department,''),\
             COALESCE(c.avatar_sha256,'') FROM contacts c \
             JOIN addressbooks ab ON ab.id=c.addressbook_id \
             JOIN mailboxes m ON m.id=ab.mailbox_id WHERE ab.is_shared=TRUE"
                .to_owned(),
            "c.display_name",
        ),
        _ => return Err(()),
    };
    let people = view.kind == "people";
    let start = usize::from(people); // $1 is always the authenticated mailbox for People.
    let mut values = Vec::new();
    if let Some(cn) = &target.cn {
        values.push(cn.clone());
        if people {
            query += " AND (LOWER(v.display_name)=LOWER($2) OR EXISTS (\
                      SELECT 1 FROM jsonb_array_elements(v.addresses) address \
                      WHERE LOWER(SPLIT_PART(address->>'email','@',1))=LOWER($2) \
                      OR LOWER(address->>'email')=LOWER($2)))";
            if let Some(department) = target.departments.last() {
                query += " AND LOWER(v.dept_name)=LOWER($3)";
                values.push(department.clone());
            }
        } else {
            query += &format!(" AND LOWER({name})=LOWER($1)");
        }
    } else if !target.departments.is_empty() {
        query += if request.scope == LdapSearchScope::OneLevel {
            " AND d.path=$2"
        } else {
            " AND (d.path=$2 OR starts_with(d.path, $2 || '/'))"
        };
        values.push(target.departments.join("/").to_lowercase());
    } else if people && request.scope == LdapSearchScope::OneLevel {
        query += " AND COALESCE(v.dept_name,'')=''";
    }
    let condition = super::filter::sql(&request.filter, view.kind, start, &mut values);
    query += &format!(
        " AND ({condition}) ORDER BY {name} LIMIT ${}",
        start + values.len() + 1
    );
    Ok((query, values))
}

impl Server {
    pub(crate) async fn search(
        &self,
        principal: &BoundPrincipal,
        request: LdapSearchRequest,
        controls: &[LdapControl],
    ) -> Vec<LdapOp> {
        let limit = match search_limit(&request, controls) {
            Ok(limit) => limit,
            Err(code) => return vec![LdapOp::SearchResultDone(result(code))],
        };
        let search = self.search_inner(principal, &request, limit);
        let outcome = if request.timelimit == 0 {
            search.await
        } else {
            // One deadline covers every view. Discard buffered entries on expiry.
            let duration = std::time::Duration::from_secs(request.timelimit as u64);
            match tokio::time::timeout(duration, search).await {
                Ok(outcome) => outcome,
                Err(_) => {
                    return vec![LdapOp::SearchResultDone(result(
                        LdapResultCode::TimeLimitExceeded,
                    ))];
                }
            }
        };
        match outcome {
            Ok(ops) => ops,
            Err(()) => vec![LdapOp::SearchResultDone(result(
                LdapResultCode::OperationsError,
            ))],
        }
    }
    async fn search_inner(
        &self,
        principal: &BoundPrincipal,
        request: &LdapSearchRequest,
        limit: usize,
    ) -> Result<Vec<LdapOp>, ()> {
        self.tx_factory.as_ref().ok_or(())?;
        let Some(target) = DirectoryDn::parse(&request.base, &self.domain) else {
            return Ok(vec![LdapOp::SearchResultDone(result(
                LdapResultCode::NoSuchObject,
            ))]);
        };
        let mut ops = Vec::new();
        let views = search_views(&target, request, &self.domain, &mut ops);
        let base = base(&self.domain);
        for view in views {
            // Fetch one extra match across the whole search. An exact fill
            // still needs a probe in subsequent views to prove truncation.
            if ops.len() > limit {
                break;
            }
            let fetch = if target.cn.is_some() {
                1
            } else {
                (limit + 1 - ops.len()) as i64
            };
            let (query, values) = search_query(view, &target, request)?;
            let rows = self
                .search_rows(principal, view.kind, &query, &values, fetch)
                .await?;
            for row in &rows {
                let e = match view.kind {
                    "people" => person(row, &base, request)?,
                    "contacts" => contact(row, &base, request)?,
                    _ => organization(row, view, &base, request)?,
                };
                ops.push(LdapOp::SearchResultEntry(e));
            }
        }
        Ok(finish_search(ops, limit))
    }

    async fn search_rows(
        &self,
        principal: &BoundPrincipal,
        kind: &str,
        query: &str,
        values: &[String],
        fetch: i64,
    ) -> Result<Vec<Row>, ()> {
        let tx_factory = self.tx_factory.as_ref().ok_or(())?;
        let mut params: Vec<Param<'_>> = Vec::with_capacity(values.len() + 2);
        for value in values {
            params.push((value, Type::TEXT));
        }
        params.push((&fetch, Type::INT8));
        if kind == "people" {
            let cap = principal
                .mailbox
                .as_ref()
                .ok_or(())?
                .require_read()
                .map_err(|_| ())?;
            let mailbox = cap.mailbox().get();
            params.insert(0, (&mailbox, Type::INT8));
            let mut tx = tx_factory.begin_mailbox_read(&cap).await.map_err(|_| ())?;
            let rows = tx.query(query, &params).await.map_err(|_| ())?;
            tx.finish().await.map_err(|_| ())?;
            Ok(rows)
        } else if let Some(worker) = self.gal_worker_for(kind) {
            gal_worker_read(worker, query, &params)
                .await
                .map_err(|_| ())
        } else {
            let mut tx = tx_factory
                .begin_user_read(&principal.user)
                .await
                .map_err(|_| ())?;
            let rows = tx.query(query, &params).await.map_err(|_| ())?;
            tx.finish().await.map_err(|_| ())?;
            Ok(rows)
        }
    }
}

fn person(row: &Row, base: &str, r: &LdapSearchRequest) -> Result<LdapSearchResultEntry, ()> {
    let values = (0..8)
        .map(|i| row.try_get::<_, String>(i).map_err(|_| ()))
        .collect::<Result<Vec<_>, _>>()?;
    let (email, display, first, last, phone, title, dept, avatar) = (
        &values[0], &values[1], &values[2], &values[3], &values[4], &values[5], &values[6],
        &values[7],
    );
    let local = email.split('@').next().unwrap_or_default();
    let mut dn = format!("cn={},", escape(local));
    if !dept.is_empty() {
        dn += &format!("ou={},", escape(dept).replace('/', "\\2f"));
    }
    dn += &format!("ou=People,{base}");
    let mut e = entry(dn);
    attr(&mut e, r, "objectClass", PERSON_CLASSES);
    attr(&mut e, r, "cn", &[local]);
    if r.scope == LdapSearchScope::Base {
        attr(&mut e, r, "mail", &[email]);
        attr(&mut e, r, "displayname", &[display]);
        return Ok(e);
    }
    attr(&mut e, r, "displayname", &[display]);
    attr(&mut e, r, "givenname", &[first]);
    attr(&mut e, r, "sn", &[last]);
    attr(&mut e, r, "mail", &[email]);
    if !phone.is_empty() {
        attr(&mut e, r, "telephonenumber", &[phone])
    }
    if !title.is_empty() {
        attr(&mut e, r, "title", &[title])
    }
    if !dept.is_empty() {
        attr(&mut e, r, "ou", &[dept]);
        attr(&mut e, r, "department", &[dept])
    }
    if !avatar.is_empty() {
        attr(&mut e, r, "jpegPhoto", &[&format!("/blobs/{avatar}")])
    }
    Ok(e)
}

fn organization(
    row: &Row,
    view: &View,
    base: &str,
    r: &LdapSearchRequest,
) -> Result<LdapSearchResultEntry, ()> {
    let name = row.try_get::<_, String>(0).map_err(|_| ())?;
    let email = row.try_get::<_, String>(1).map_err(|_| ())?;
    let mut e = entry(format!("cn={},ou={},{base}", escape(&name), view.ou));
    attr(&mut e, r, "objectClass", view.classes);
    attr(&mut e, r, "cn", &[&name]);
    if r.scope != LdapSearchScope::Base {
        attr(&mut e, r, "displayname", &[&name]);
    }
    if !email.is_empty() {
        attr(&mut e, r, "mail", &[&email]);
    }
    Ok(e)
}

fn contact(row: &Row, base: &str, r: &LdapSearchRequest) -> Result<LdapSearchResultEntry, ()> {
    let v = (0..7)
        .map(|i| row.try_get::<_, String>(i).map_err(|_| ()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut e = entry(format!("cn={},ou=Contacts,{base}", escape(&v[0])));
    attr(&mut e, r, "objectClass", PERSON_CLASSES);
    attr(&mut e, r, "cn", &[&v[0]]);
    attr(&mut e, r, "displayname", &[&v[0]]);
    if r.scope != LdapSearchScope::Base {
        attr(&mut e, r, "givenname", &[&v[1]]);
        attr(&mut e, r, "sn", &[&v[2]]);
        for (index, name) in [(3, "o"), (4, "title"), (5, "department")] {
            if !v[index].is_empty() {
                attr(&mut e, r, name, &[&v[index]])
            }
        }
        if !v[6].is_empty() {
            attr(&mut e, r, "jpegPhoto", &[&format!("/blobs/{}", v[6])])
        }
    }
    Ok(e)
}

fn compare_value<T, E>(read: Result<Option<T>, E>) -> Result<T, LdapResultCode> {
    read.map_err(|_| LdapResultCode::OperationsError)?
        .ok_or(LdapResultCode::NoSuchAttribute)
}

fn compare_row<T, E>(rows: Result<Vec<T>, E>) -> Result<T, LdapResultCode> {
    compare_value(rows.map(|rows| rows.into_iter().next()))
}

impl Server {
    pub(crate) async fn compare(
        &self,
        principal: &BoundPrincipal,
        r: &LdapCompareRequest,
    ) -> LdapResultCode {
        let Some(DirectoryDn {
            cn: Some(cn),
            view: Some(view),
            departments,
        }) = DirectoryDn::parse(&r.dn, &self.domain)
        else {
            return LdapResultCode::NoSuchObject;
        };
        let Some(tx_factory) = &self.tx_factory else {
            return LdapResultCode::OperationsError;
        };
        let Ok(value) = std::str::from_utf8(&r.val) else {
            return LdapResultCode::InvalidAttributeSyntax;
        };
        if value.contains('\0') {
            return LdapResultCode::InvalidAttributeSyntax;
        }
        if view.kind != "people" {
            return self
                .compare_other(principal, view.kind, r, &cn, value)
                .await;
        }
        let Some(read_cap) = principal
            .mailbox
            .as_ref()
            .and_then(|mb| mb.require_read().ok())
        else {
            return LdapResultCode::OperationsError;
        };
        let mailbox = read_cap.mailbox().get();
        let department = departments.last();
        let query = "SELECT LOWER(v.display_name),LOWER(SPLIT_PART(v.email,'@',1)),\
                     COALESCE(LOWER(v.last_name),''),\
                     COALESCE(LOWER(v.first_name),''),COALESCE(LOWER(v.phone),''),\
                     COALESCE(LOWER(v.job_title),''),EXISTS(\
                     SELECT 1 FROM jsonb_array_elements(v.addresses) asserted \
                     WHERE LOWER(asserted->>'email')=LOWER($3)) \
                     FROM directory_visible_users($1) v \
                     WHERE ($4::text IS NULL OR LOWER(v.dept_name)=LOWER($4)) \
                     AND (LOWER(v.display_name)=LOWER($2) OR EXISTS(\
                     SELECT 1 FROM jsonb_array_elements(v.addresses) address \
                     WHERE LOWER(SPLIT_PART(address->>'email','@',1))=LOWER($2) \
                     OR LOWER(address->>'email')=LOWER($2))) LIMIT 1";
        let rows = tx_factory
            .run_mailbox_read_pipelined(
                &read_cap,
                query,
                &[
                    (&mailbox, Type::INT8),
                    (&cn, Type::TEXT),
                    (&value, Type::TEXT),
                    (&department, Type::TEXT),
                ],
            )
            .await;
        let row = match compare_row(rows) {
            Ok(row) => row,
            Err(code) => return code,
        };
        let name = r.atype.to_ascii_lowercase();
        let matched = if name == "mail" {
            let Ok(matched) = row.try_get::<_, bool>(6) else {
                return LdapResultCode::OperationsError;
            };
            matched
        } else {
            let index = match name.as_str() {
                "cn" => 1,
                "displayname" => 0,
                "sn" => 2,
                "givenname" => 3,
                "telephonenumber" => 4,
                "title" => 5,
                _ => return LdapResultCode::NoSuchAttribute,
            };
            let actual = match compare_value(row.try_get::<_, Option<String>>(index)) {
                Ok(actual) => actual,
                Err(code) => return code,
            };
            if actual.is_empty() {
                return LdapResultCode::NoSuchAttribute;
            }
            actual == value.to_lowercase()
        };
        if matched {
            LdapResultCode::CompareTrue
        } else {
            LdapResultCode::CompareFalse
        }
    }
}

impl Server {
    fn gal_worker_for(&self, kind: &str) -> Option<&AdminWorkerPool> {
        self.gal_worker
            .as_ref()
            .filter(|_| matches!(kind, "groups" | "resources"))
    }

    async fn compare_other(
        &self,
        principal: &BoundPrincipal,
        kind: &str,
        r: &LdapCompareRequest,
        cn: &str,
        value: &str,
    ) -> LdapResultCode {
        let Some(tx_factory) = &self.tx_factory else {
            return LdapResultCode::OperationsError;
        };
        let query = match kind {
            "groups" => {
                "SELECT LOWER(m.display_name),LOWER(m.email),'','','','' \
                 FROM distribution_groups dg JOIN mailboxes m ON m.id=dg.mailbox_id \
                 WHERE m.enabled AND NOT m.hidden_from_gal \
                 AND LOWER(m.display_name)=LOWER($1) LIMIT 1"
            }
            "resources" => {
                "SELECT LOWER(display_name),LOWER(email),'','','','' FROM mailboxes \
                 WHERE resource_type IS NOT NULL AND enabled AND NOT hidden_from_gal \
                 AND LOWER(display_name)=LOWER($1) LIMIT 1"
            }
            "contacts" => {
                "SELECT LOWER(c.display_name),'',COALESCE(LOWER(c.last_name),''),\
                 COALESCE(LOWER(c.first_name),''),COALESCE(LOWER(c.company),''),\
                 COALESCE(LOWER(c.job_title),'') FROM contacts c \
                 JOIN addressbooks ab ON ab.id=c.addressbook_id \
                 WHERE LOWER(c.display_name)=LOWER($1) AND ab.is_shared=TRUE LIMIT 1"
            }
            _ => return LdapResultCode::NoSuchObject,
        };
        let params: &[Param<'_>] = &[(&cn, Type::TEXT)];
        let rows = if let Some(worker) = self.gal_worker_for(kind) {
            gal_worker_read(worker, query, params).await
        } else {
            tx_factory
                .run_user_read_pipelined(&principal.user, query, params)
                .await
        };
        let row = match compare_row(rows) {
            Ok(row) => row,
            Err(code) => return code,
        };
        let index = match r.atype.to_ascii_lowercase().as_str() {
            "cn" | "displayname" => 0,
            "mail" => 1,
            "sn" => 2,
            "givenname" => 3,
            "o" | "company" if kind == "contacts" => 4,
            "title" => 5,
            _ => return LdapResultCode::NoSuchAttribute,
        };
        let actual = match compare_value(row.try_get::<_, Option<String>>(index)) {
            Ok(actual) => actual,
            Err(code) => return code,
        };
        if actual.is_empty() {
            return LdapResultCode::NoSuchAttribute;
        }
        if actual == value.to_lowercase() {
            LdapResultCode::CompareTrue
        } else {
            LdapResultCode::CompareFalse
        }
    }
}

// Groups and Resources are organization-wide. The caller builds the directory query here.
async fn gal_worker_read(
    worker: &AdminWorkerPool,
    sql: &str,
    params: &[Param<'_>],
) -> Result<Vec<Row>, StatementFailure> {
    let mut tx = worker.begin_pre_auth_read().await?;
    let rows = tx.query(sql, params).await;
    let finish = tx.finish().await;
    let rows = rows?;
    finish?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LdapFilter::{And, Approx, Equality, Not, Or, Present, Substring};
    use LdapSearchScope::{Base, OneLevel, Subtree};

    const DOMAIN: &str = "example.test";

    #[test]
    fn compare_distinguishes_failed_reads_from_absent_attributes() {
        use LdapResultCode::{NoSuchAttribute, OperationsError};

        assert_eq!(compare_row::<_, ()>(Ok(vec!["ada"])), Ok("ada"));
        assert_eq!(compare_row::<&str, _>(Err(())), Err(OperationsError));
        assert_eq!(compare_row::<&str, ()>(Ok(vec![])), Err(NoSuchAttribute));
        assert_eq!(compare_value::<String, _>(Err(())), Err(OperationsError));
        assert_eq!(compare_value::<String, ()>(Ok(None)), Err(NoSuchAttribute));
    }

    fn request(scope: LdapSearchScope, filter: LdapFilter) -> LdapSearchRequest {
        LdapSearchRequest {
            base: base(DOMAIN),
            scope,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter,
            attrs: vec![],
        }
    }

    #[test]
    fn undefined_assertions_survive_negation_in_containers_and_every_view() {
        let attrs: &[(&str, &[&str])] = &[
            ("objectClass", &["top", "organizationalUnit"]),
            ("ou", &["People"]),
        ];
        let empty = LdapSubstringFilter {
            initial: Some(String::new()),
            any: vec![String::new(), String::new()],
            final_: Some(String::new()),
        };
        let target = DirectoryDn::default();
        for assertion in [
            Equality(" ou".into(), "People".into()),
            Present("ou ".into()),
            Equality("objectClass".into(), "top\0".into()),
            Equality("ou".into(), "Pe\0ople".into()),
            Approx("ou".into(), "Pe\0".into()),
            Substring("ou".into(), "Pe*\0*le".into()),
            Substring("ObjectCLASS".into(), "to*".into()),
            Substring("objectClass".into(), "absent*".into()),
            Approx("objectClass".into(), "top".into()),
            Approx("ObjectClass".into(), "absent".into()),
            Substring("ou".into(), LdapSubstringFilter::default()),
            Substring("ou".into(), empty),
            Approx("ou".into(), "   ".into()),
        ] {
            assert_eq!(matches_static(&assertion, attrs), None);
            let negated = Not(Box::new(assertion));
            assert_eq!(matches_static(&negated, attrs), None);
            let r = request(Subtree, negated.clone());
            for view in VIEWS {
                let (query, values) = search_query(view, &target, &r).unwrap();
                assert!(
                    query.contains(" AND (NOT (NULL::boolean)) ORDER BY "),
                    "{query}"
                );
                assert!(values.is_empty());
            }
            for (class, expected) in [("top", true), ("person", false)] {
                let known = Equality("objectClass".into(), class.into());
                assert_eq!(
                    matches_static(&And(vec![negated.clone(), known.clone()]), attrs),
                    (!expected).then_some(false)
                );
                assert_eq!(
                    matches_static(&Or(vec![negated.clone(), known]), attrs),
                    expected.then_some(true)
                );
            }
        }
    }

    #[test]
    fn generated_values_match_whole_literals_and_ordered_nonoverlapping_parts() {
        let attrs: &[(&str, &[&str])] = &[("ou", &[r"A%_B\CD"])];
        for (filter, expected) in [
            (Equality("OU".into(), r"a%_b\cd".into()), true),
            (Equality("ou".into(), "A%".into()), false),
            (Equality("ou".into(), r"A%_B\CD ".into()), false),
            (Approx("ou".into(), "  %_  ".into()), true),
            (Substring("ou".into(), r"a%*_*\*D".into()), true),
            (Substring("ou".into(), r"a%*\*_*D".into()), false),
            (Substring("ou".into(), r"a%*_B*B\cd".into()), false),
            (Substring("ou".into(), "%*D".into()), false),
            (Substring("ou".into(), "a*C".into()), false),
        ] {
            assert_eq!(matches_static(&filter, attrs), Some(expected), "{filter:?}");
        }
    }

    #[test]
    fn empty_boolean_filters_have_the_same_identity_for_rows_and_containers() {
        for (filter, expected, sql) in [(And(vec![]), true, "TRUE"), (Or(vec![]), false, "FALSE")] {
            let negated = Not(Box::new(filter));
            assert_eq!(matches_static(&negated, &[]), Some(!expected));
            let r = request(Subtree, negated);
            let (query, values) = search_query(&VIEWS[0], &DirectoryDn::default(), &r).unwrap();
            assert!(query.contains(&format!(" AND (NOT ({sql})) ORDER BY ")));
            assert!(values.is_empty());
        }
    }

    #[test]
    fn domain_subtree_visits_all_views_and_filters_before_projection() {
        let mut r = request(
            Subtree,
            Or(vec![
                Equality("ou".into(), "GROUPS".into()),
                Equality("objectClass".into(), "person".into()),
            ]),
        );
        r.attrs = vec!["1.1".into()];
        let target = DirectoryDn::parse(&r.base, DOMAIN).unwrap();
        let mut ops = vec![];
        let views = search_views(&target, &r, DOMAIN, &mut ops);
        assert_eq!(
            views.iter().map(|v| v.kind).collect::<Vec<_>>(),
            ["people", "groups", "resources", "contacts"]
        );
        assert!(matches!(
            ops.as_slice(),
            [LdapOp::SearchResultEntry(e)]
                if e.dn == "ou=Groups,dc=example,dc=test" && e.attributes.is_empty()
        ));
        for view in views {
            let (query, _) = search_query(view, &target, &r).unwrap();
            assert_eq!(
                query.contains(" OR (TRUE)"),
                matches!(view.kind, "people" | "contacts")
            );
        }
    }

    #[test]
    fn children_scope_cannot_fall_through_to_an_ou_subtree() {
        let mut r = request(LdapSearchScope::Children, Present("objectClass".into()));
        r.base = format!("ou=People,{}", base(DOMAIN));
        assert_eq!(
            search_limit(&r, &[]),
            Err(LdapResultCode::UnwillingToPerform)
        );
    }

    #[test]
    fn page_size_does_not_relax_the_projection_limit() {
        use crate::gal_filter::MAX_REQUESTED_ATTRIBUTES;
        let mut r = request(Subtree, Present("objectClass".into()));
        let page = [LdapControl::SimplePagedResults {
            size: 1,
            cookie: vec![],
        }];
        r.attrs = vec!["cn".into(); MAX_REQUESTED_ATTRIBUTES];
        assert_eq!(search_limit(&r, &page), Ok(1));
        r.attrs.push("*".into());
        assert_eq!(
            search_limit(&r, &page),
            Err(LdapResultCode::AdminLimitExceeded)
        );
    }

    #[test]
    fn small_pages_still_bound_the_entire_decoded_filter() {
        use crate::gal_filter::{MAX_DEPTH, MAX_NODES, MAX_WILDCARDS};
        use LdapResultCode::AdminLimitExceeded;
        let page = [LdapControl::SimplePagedResults {
            size: 1,
            cookie: vec![],
        }];
        let check = |filter| search_limit(&request(Subtree, filter), &page);
        let leaf = Equality("cn".into(), "a%_*".into());
        let mut deep = leaf.clone();
        for _ in 1..MAX_DEPTH {
            deep = Not(Box::new(deep));
        }
        assert_eq!(check(deep.clone()), Ok(1));
        assert_eq!(check(Not(Box::new(deep))), Err(AdminLimitExceeded));
        let branch = Or(vec![leaf.clone(); MAX_NODES - 3]);
        assert_eq!(check(And(vec![branch.clone(), leaf.clone()])), Ok(1));
        assert_eq!(
            check(And(vec![branch, Not(Box::new(leaf))])),
            Err(AdminLimitExceeded)
        );
        let gaps = Substring(
            "cn".into(),
            LdapSubstringFilter {
                any: vec!["a".into(); MAX_WILDCARDS - 1],
                ..Default::default()
            },
        );
        assert_eq!(check(gaps.clone()), Ok(1));
        assert_eq!(
            check(Or(vec![Present("objectClass".into()), gaps])),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn search_limits_reject_invalid_bounds_and_never_restart_an_abandon() {
        use LdapResultCode::{ProtocolError, UnwillingToPerform};
        let mut r = request(Subtree, Present("objectClass".into()));
        for (size, time) in [(-1, 0), (0, i32::MIN)] {
            r.sizelimit = size;
            r.timelimit = time;
            assert_eq!(search_limit(&r, &[]), Err(ProtocolError));
        }
        r.sizelimit = i32::MAX;
        r.timelimit = i32::MAX;
        let page = |size, cookie| LdapControl::SimplePagedResults { size, cookie };
        for size in [0, 1] {
            let repeated = [page(size, vec![]), page(2, vec![1])];
            assert_eq!(search_limit(&r, &repeated), Err(ProtocolError));
        }
        for cookie in [vec![], vec![1]] {
            assert_eq!(
                search_limit(&r, &[page(0, cookie)]),
                Err(UnwillingToPerform)
            );
        }
        assert_eq!(search_limit(&r, &[page(2_147_483_647, vec![])]), Ok(1000));
        assert_eq!(search_limit(&r, &[page(1, vec![])]), Ok(1));
        assert_eq!(
            search_limit(&r, &[page(1, vec![1])]),
            Err(UnwillingToPerform)
        );
    }

    #[test]
    fn subtree_shares_one_page_and_reports_only_actual_overflow() {
        let mut r = request(Subtree, Present("objectClass".into()));
        let controls = [LdapControl::SimplePagedResults {
            size: 6,
            cookie: vec![],
        }];
        let target = DirectoryDn::parse(&r.base, DOMAIN).unwrap();
        let mut ops = vec![];
        let views = search_views(&target, &r, DOMAIN, &mut ops);
        assert_eq!(views.len(), 4);
        assert_eq!(ops.len(), 5);
        assert_eq!(search_limit(&r, &[]), Ok(1000));
        r.sizelimit = 10;
        let limit = search_limit(&r, &controls).unwrap();
        assert_eq!(limit, 6);
        ops.push(LdapOp::SearchResultEntry(entry(
            "cn=A,ou=People,dc=example,dc=test".into(),
        )));
        let exact = finish_search(ops.clone(), limit);
        assert!(matches!(
            exact.last(),
            Some(LdapOp::SearchResultDone(done)) if done.code == LdapResultCode::Success
        ));
        ops.push(LdapOp::SearchResultEntry(entry(
            "cn=B,ou=Groups,dc=example,dc=test".into(),
        )));
        let partial = finish_search(ops, limit);
        assert_eq!(partial.len(), 7);
        assert!(matches!(
            partial.as_slice(),
            [.., LdapOp::SearchResultEntry(e), LdapOp::SearchResultDone(done)]
                if e.dn.starts_with("cn=A,") && done.code == LdapResultCode::SizeLimitExceeded
        ));
        r.sizelimit = 2;
        assert_eq!(search_limit(&r, &controls), Ok(2));
    }

    #[test]
    fn base_and_one_level_match_only_the_requested_containers() {
        let mut r = request(Base, Equality("dc".into(), "other".into()));
        let root = DirectoryDn::parse(&r.base, DOMAIN).unwrap();
        let mut ops = vec![];
        assert!(search_views(&root, &r, DOMAIN, &mut ops).is_empty());
        assert!(ops.is_empty());
        r.filter = Not(Box::new(Present("unknown".into())));
        assert!(search_views(&root, &r, DOMAIN, &mut ops).is_empty());
        assert!(ops.is_empty());
        r.scope = OneLevel;
        r.filter = LdapFilter::Substring(
            "ou".into(),
            LdapSubstringFilter {
                initial: Some("Peo".into()),
                ..Default::default()
            },
        );
        assert!(search_views(&root, &r, DOMAIN, &mut ops).is_empty());
        assert!(matches!(
            ops.as_slice(),
            [LdapOp::SearchResultEntry(e)] if e.dn == "ou=People,dc=example,dc=test"
        ));
    }

    #[test]
    fn department_path_separators_must_come_from_distinct_rdns() {
        let suffix = format!("ou=People,{}", base(DOMAIN));
        for unit in [
            "ou=North/Sales",
            r"ou=North\2fSales",
            r"ou=Sales,ou=North\2FWest",
        ] {
            assert!(DirectoryDn::parse(&format!("{unit},{suffix}"), DOMAIN).is_none());
        }
        let nested = format!("ou=Sales,ou=North,{suffix}");
        let target = DirectoryDn::parse(&nested, DOMAIN).unwrap();
        assert_eq!(target.departments, ["North", "Sales"]);

        let person = format!(r"cn=A,ou=North\2fSales,{suffix}");
        let target = DirectoryDn::parse(&person, DOMAIN).unwrap();
        assert_eq!(target.departments, ["North/Sales"]);
    }

    #[test]
    fn one_level_department_excludes_descendant_paths_before_limit() {
        let mut r = request(OneLevel, Equality("cn".into(), "alice".into()));
        r.base = format!(r"ou=R\2CD,ou=People,{}", base(DOMAIN));
        let target = DirectoryDn::parse(&r.base, DOMAIN).unwrap();
        for scope in [OneLevel, Subtree] {
            r.scope = scope;
            let (query, values) = search_query(&VIEWS[0], &target, &r).unwrap();
            assert_eq!(values, ["r,d", "alice"]);
            assert!(query.contains("d.path=$2"));
            assert_eq!(query.contains("starts_with(d.path,"), r.scope == Subtree);
            assert!(query.ends_with("LIMIT $4"));
        }
    }

    #[test]
    fn base_predicate_follows_exact_cn_and_precedes_limit_in_every_view() {
        let mut r = request(
            Base,
            And(vec![
                Present("objectClass".into()),
                Equality("displayName".into(), "Absent".into()),
            ]),
        );
        for view in VIEWS {
            r.base = format!(r"cn=A%_\2CB,ou={},dc=example,dc=test", view.ou);
            let target = DirectoryDn::parse(&r.base, DOMAIN).unwrap();
            let mut ops = vec![];
            let views = search_views(&target, &r, DOMAIN, &mut ops);
            assert_eq!(views.len(), 1);
            assert!(ops.is_empty());
            let (query, values) = search_query(&views[0], &target, &r).unwrap();
            assert_eq!(values, ["A%_,B", "Absent"]);
            assert!(!query.contains("Absent"));
            if view.kind == "people" {
                assert!(query.contains("directory_visible_users($1)"));
                assert!(query.contains("LOWER(v.display_name)=LOWER($2)"));
                assert!(query.contains("AND ((TRUE) AND (LOWER(v.display_name)=LOWER($3)))"));
                assert!(query.ends_with("LIMIT $4"));
            } else {
                assert!(query.contains("display_name)=LOWER($1) AND ((TRUE) AND ("));
                assert!(query.contains("display_name)=LOWER($2)))"));
                assert!(query.ends_with("LIMIT $3"));
            }
        }
    }

    #[test]
    fn bind_address_decodes_the_complete_leading_cn_once() {
        for (name, address) in [
            ("reader+tag@example.test", "reader+tag@example.test"),
            (r"CN=reader\+tag", "reader+tag@example.test"),
            (
                r"Cn=reader\2Btag,ou=People,dc=example,dc=test",
                "reader+tag@example.test",
            ),
            (r"cn=J\C3\B6rg\,A,ou=People", "Jörg,A@example.test"),
            (r"cn=a\5C2B", r"a\2B@example.test"),
        ] {
            assert_eq!(bind_address(name, DOMAIN).as_deref(), Some(address));
        }
        for name in [
            r"cn=a\2",
            r"cn=a\FF",
            r"cn=a\00",
            r"cn=a\40other",
            "cn=a+uid=b",
            "cn=a,ou=",
        ] {
            assert_eq!(bind_address(name, DOMAIN), None);
        }
    }

    #[test]
    fn bind_requires_a_complete_matching_domain_when_supplied() {
        assert_eq!(
            bind_address(r"CN=a\2Cdc=other,ou=People,DC=\45xample,dc=TEST", DOMAIN).as_deref(),
            Some("a,dc=other@example.test")
        );
        for name in [
            "cn=a,ou=People,dc=other,dc=test",
            "cn=a,dc=example",
            "cn=a,dc=example,dc=test,dc=extra",
            "cn=a,dc=example,ou=People,dc=test",
            "cn=a,dc=example,dc=test,ou=People",
            "cn=a,0.9.2342.19200300.100.1.25=other,dc=example,dc=test",
        ] {
            assert_eq!(bind_address(name, DOMAIN), None);
        }
    }

    #[test]
    fn escaped_names_round_trip_without_changing_the_view() {
        for name in [r#"#A,B+C\D";<> "#, " leading", "Jörg,ou=People"] {
            let dn = format!("cn={},ou=Groups,dc=example,dc=test", escape(name));
            let target = DirectoryDn::parse(&dn, DOMAIN).unwrap();
            assert_eq!(target.cn.as_deref(), Some(name));
            assert_eq!(target.view.unwrap().kind, "groups");
        }
        let dn = r"CN=J\c3\B6rg\, A\+B\\C,ou=R\2CD,OU=People,DC=example,dc=test";
        let target = DirectoryDn::parse(dn, DOMAIN).unwrap();
        assert_eq!(target.cn.as_deref(), Some(r"Jörg, A+B\C"));
        assert_eq!(target.departments, ["R,D"]);
    }

    #[test]
    fn malformed_or_out_of_context_dns_do_not_resolve() {
        for dn in [
            r"cn=A\2,ou=People,dc=example,dc=test",
            r"cn=A\FF,ou=People,dc=example,dc=test",
            r"cn=A\00,ou=People,dc=example,dc=test",
            r"cn=A\,ou=Groups,dc=example,dc=test",
            "cn=A+cn=B,ou=Groups,dc=example,dc=test",
            "cn=A,ou=People,dc=other,dc=test",
            "cn=A,ou=PeopleExtra,dc=example,dc=test",
        ] {
            assert!(DirectoryDn::parse(dn, DOMAIN).is_none());
        }
    }
}
