//! CalDAV REPORT handlers: sync-collection, free-busy-query, calendar-multiget,
//! and calendar-query with recursive nested comp-filter time-range extraction (#302).
use super::super::{Body, RequestContext};
use super::{read_body, read_failed, reply, xml, MOUNT};
use hyper::{Request, Response};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::MailboxId;
use setjoin_pg::StatementFailure;
use std::collections::HashSet;

#[derive(Debug, PartialEq)]
enum FilterError {
    Invalid,
    Unsupported,
    UnsupportedCondition,
}

#[derive(Default)]
struct QueryFilters {
    after: String,
    before: String,
    components: Vec<String>,
    uid: Option<String>,
}

impl QueryFilters {
    fn matches(&self, event: &serde_json::Value) -> bool {
        let kind = super::ical::text(event, "component_type");
        let kind = if kind.is_empty() { "VEVENT" } else { kind };
        (self.components.is_empty() || self.components.iter().any(|wanted| wanted == kind))
            && self
                .uid
                .as_deref()
                .is_none_or(|uid| uid == super::ical::text(event, "uid"))
    }
}

fn bounds(range: &xml::Input) -> Result<(String, String), FilterError> {
    if !range.children.is_empty() || !range.text.trim().is_empty() {
        return Err(FilterError::Invalid);
    }
    let bound = |key: &str| {
        let mut attrs = range.attrs.iter().filter(|(name, _)| name == key);
        let Some((_, value)) = attrs.next() else {
            return Ok(None);
        };
        const FORMAT: &str = "%Y%m%dT%H%M%SZ";
        let dt =
            jiff::civil::DateTime::strptime(FORMAT, value).map_err(|_| FilterError::Invalid)?;
        if attrs.next().is_some() || dt.year() <= 0 || dt.strftime(FORMAT).to_string() != *value {
            return Err(FilterError::Invalid);
        }
        jiff::tz::Offset::UTC
            .to_timestamp(dt)
            .map(Some)
            .map_err(|_| FilterError::Invalid)
    };
    match (bound("start")?, bound("end")?) {
        (Some(start), Some(end)) if start < end => Ok((start.to_string(), end.to_string())),
        (None, Some(_)) | (Some(_), None) => Err(FilterError::Unsupported),
        _ => Err(FilterError::Invalid),
    }
}

fn free_busy_bounds(root: &xml::Input) -> Result<(String, String), FilterError> {
    let mut ranges = root
        .children
        .iter()
        .filter(|n| n.name == "time-range" && n.ns == xml::CAL);
    let (Some(range), None) = (ranges.next(), ranges.next()) else {
        return Err(FilterError::Invalid);
    };
    bounds(range)
}

fn query_filters(root: &xml::Input) -> Result<QueryFilters, FilterError> {
    let mut range = None;
    let mut filters = QueryFilters::default();
    for filter in root
        .children
        .iter()
        .filter(|n| n.name == "filter" && n.ns == xml::CAL)
    {
        extract_query_filters(filter, &mut range, &mut filters)?;
    }
    if filters.uid.is_some() && filters.components.len() != 1 {
        return Err(FilterError::UnsupportedCondition);
    }
    if let Some(range) = range {
        (filters.after, filters.before) = bounds(range)?;
    }
    Ok(filters)
}

fn parse_report(bytes: &[u8], parts: &[String]) -> Result<(xml::Input, i64), u16> {
    let root = xml::parse(bytes).map_err(|_| 400u16)?;
    let namespace = match root.name.as_str() {
        "sync-collection" => "DAV:",
        "calendar-query" | "calendar-multiget" | "free-busy-query" => xml::CAL,
        _ => return Err(501),
    };
    if root.ns != namespace {
        return Err(400);
    }
    let calendar = match parts {
        [] if root.name != "sync-collection" => 0,
        [id] => id.parse::<i64>().ok().filter(|id| *id > 0).ok_or(404u16)?,
        _ => return Err(404),
    };
    Ok((root, calendar))
}

fn sync_cursor(root: &xml::Input) -> Option<String> {
    let mut tokens = root
        .children
        .iter()
        .filter(|n| n.name == "sync-token" && n.ns == "DAV:");
    let token = tokens.next()?;
    if tokens.next().is_some() || !token.children.is_empty() {
        return None;
    }
    valid_token(&token.text)
}

fn valid_token(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return Some(String::new());
    }
    let value = value.rsplit('/').next()?;
    let number = value.parse::<i64>().ok()?;
    (number >= 0).then(|| number.to_string())
}

fn invalid_token(c: &RequestContext<'_>, id: String) -> Response<Body> {
    reply(
        403,
        format!(
            "{}<D:error xmlns:D=\"DAV:\"><D:valid-sync-token/></D:error>",
            xml::HEADER
        ),
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}

fn uid_match(property: &xml::Input) -> Result<String, FilterError> {
    let [condition] = property.children.as_slice() else {
        return Err(FilterError::UnsupportedCondition);
    };
    if !property.attr("name").eq_ignore_ascii_case("UID")
        || property
            .attrs
            .iter()
            .any(|(key, _)| key != "name" && key != "xmlns" && !key.starts_with("xmlns:"))
        || !property.text.trim().is_empty()
        || condition.ns != xml::CAL
        || condition.name != "text-match"
        || !condition.children.is_empty()
    {
        return Err(FilterError::UnsupportedCondition);
    }
    for (key, value) in &condition.attrs {
        let supported = match key.as_str() {
            "negate-condition" => value == "no",
            "match-type" => value == "equals",
            "collation" => matches!(
                value.to_ascii_lowercase().as_str(),
                "i;octet" | "i;ascii-casemap" | "i;unicode-casemap"
            ),
            _ => key == "xmlns" || key.starts_with("xmlns:"),
        };
        if !supported {
            return Err(FilterError::UnsupportedCondition);
        }
    }
    if condition.text.is_empty() || condition.text.contains('\0') {
        return Err(FilterError::Invalid);
    }
    Ok(condition.text.clone())
}

/// Recursively extract one `<C:time-range>` inside nested `<C:comp-filter>`
/// elements (e.g. `<filter><comp-filter name="VCALENDAR"><comp-filter name="VEVENT"><time-range .../>`)
/// plus any non-VCALENDAR component filter names (#302).
fn extract_query_filters<'a>(
    node: &'a xml::Input,
    time_range: &mut Option<&'a xml::Input>,
    filters: &mut QueryFilters,
) -> Result<(), FilterError> {
    let component =
        node.name == "comp-filter" && !node.attr("name").trim().eq_ignore_ascii_case("VCALENDAR");
    for child in &node.children {
        if child.ns != xml::CAL {
            if child.name == "prop-filter" {
                return Err(FilterError::Invalid);
            }
            continue;
        }
        if child.name == "time-range" {
            if time_range.replace(child).is_some() {
                return Err(FilterError::Unsupported);
            }
        } else if child.name == "comp-filter" {
            let comp = child.attr("name").trim().to_ascii_uppercase();
            if comp.is_empty() {
                return Err(FilterError::Invalid);
            }
            if component || comp == "VALARM" {
                return Err(FilterError::UnsupportedCondition);
            }
            if comp != "VCALENDAR" && !filters.components.contains(&comp) {
                filters.components.push(comp);
            }
            extract_query_filters(child, time_range, filters)?;
        } else if child.name == "prop-filter" && component && filters.uid.is_none() {
            filters.uid = Some(uid_match(child)?);
        } else {
            return Err(FilterError::UnsupportedCondition);
        }
    }
    Ok(())
}

/// Parse a CalDAV resource href (mounted `/caldav/{cal}/{uid}.ics` or unmounted
/// `/{cal}/{uid}.ics`) into `(calendar_id, uid)`.
fn parse_event_href(raw: &str) -> Option<(i64, String)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("/caldav/")
        .or_else(|| trimmed.strip_prefix("caldav/"))
        .unwrap_or(trimmed)
        .trim_matches('/');
    let mut parts = stripped.split('/');
    let cal_str = parts.next()?;
    let file_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let cal_id = cal_str.parse::<i64>().ok()?;
    let uid = file_str.strip_suffix(".ics").unwrap_or(file_str);
    if cal_id <= 0 || uid.is_empty() {
        return None;
    }
    Some((cal_id, uid.to_owned()))
}

pub(super) async fn handle(
    tx: &TxFactory,
    auth: &setjoin_authz::Authorized,
    user: &UserPrincipal,
    r: &mut Request<Body>,
    c: &RequestContext<'_>,
    id: String,
) -> Response<Body> {
    let client_ip = c.client_ip.to_string();
    let bytes = match read_body(r, 1 << 20).await {
        Ok(b) => b,
        Err(status) => return MOUNT.body_error(status, r, c, id),
    };
    let (_, parts) = MOUNT.path(r);
    let (root, calendar) = match parse_report(&bytes, &parts) {
        Ok(report) => report,
        Err(status) => return reply(status, String::new(), None, c.scheme, id),
    };
    if root.name == "sync-collection" {
        let cal = match crate::dav::calendar(tx, user, calendar).await {
            Ok(Some(cal)) => cal,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return read_failed(r, c, id),
        };
        let Some(since) = sync_cursor(&root) else {
            return invalid_token(c, id);
        };
        let Ok(cal_mb_id) = MailboxId::new(cal.mailbox) else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let Ok(mb_principal) = tx
            .mint_mailbox_from_authorized(auth, cal_mb_id, &client_ip)
            .await
        else {
            return read_failed(r, c, id);
        };
        let Ok(cal_cap) = mb_principal.require_manage_calendar() else {
            return reply(404, String::new(), None, c.scheme, id);
        };
        let raw = match crate::dav::sync(tx, &cal_cap, cal.id, &since).await {
            Ok(Some(raw)) => raw,
            Ok(None) => return reply(404, String::new(), None, c.scheme, id),
            Err(_) => return read_failed(r, c, id),
        };
        let response = match super::super::dav_wire::sync_response(
            &raw,
            |uid| format!("/{calendar}/{uid}.ics"),
            xml::multistatus,
        ) {
            Ok(Some(delta)) => delta,
            Ok(None) => return invalid_token(c, id),
            Err(_) => return read_failed(r, c, id),
        };
        return reply(
            207,
            response,
            Some("application/xml; charset=utf-8"),
            c.scheme,
            id,
        );
    }
    let responses = if root.name == "free-busy-query" {
        let Ok(range) = free_busy_bounds(&root) else {
            return reply(400, String::new(), None, c.scheme, id);
        };
        free_busy(tx, auth, user, &client_ip, calendar, range).await
    } else {
        let filters = if root.name == "calendar-query" {
            match query_filters(&root) {
                Ok(filters) => filters,
                Err(FilterError::Invalid) => return reply(400, String::new(), None, c.scheme, id),
                Err(error) => {
                    let description = if error == FilterError::UnsupportedCondition {
                        "Use a top-level calendar component with an optional exact UID match."
                    } else {
                        "Use one time-range with both start and end."
                    };
                    return reply(
                        403,
                        format!(
                            r#"{}<D:error xmlns:D="DAV:" xmlns:C="{}"><C:supported-filter/><D:responsedescription>{description}</D:responsedescription></D:error>"#,
                            xml::HEADER,
                            xml::CAL
                        ),
                        Some("application/xml; charset=utf-8"),
                        c.scheme,
                        id,
                    );
                }
            }
        } else {
            QueryFilters::default()
        };
        let target = if calendar > 0 {
            match crate::dav::calendar(tx, user, calendar).await {
                Ok(Some(cal)) => Some(cal),
                Ok(None) => return reply(404, String::new(), None, c.scheme, id),
                Err(_) => return read_failed(r, c, id),
            }
        } else {
            None
        };
        if root.name == "calendar-multiget" {
            multiget_events(tx, user, calendar, &root).await
        } else {
            query_events(tx, user, target, &root, filters).await
        }
    };
    let Ok(responses) = responses else {
        return read_failed(r, c, id);
    };
    reply(
        207,
        xml::multistatus(responses, None),
        Some("application/xml; charset=utf-8"),
        c.scheme,
        id,
    )
}

async fn free_busy(
    tx: &TxFactory,
    auth: &setjoin_authz::Authorized,
    user: &UserPrincipal,
    client_ip: &str,
    calendar: i64,
    (start, end): (String, String),
) -> Result<Vec<xml::Element>, StatementFailure> {
    let Some(cal) = crate::dav::calendar(tx, user, calendar).await? else {
        return Ok(vec![]);
    };
    let mailbox = auth.context().mailbox_id();
    let Ok(mb_id) = MailboxId::new(mailbox) else {
        return Ok(vec![]);
    };
    let principal = match tx
        .mint_mailbox_from_authorized(auth, mb_id, client_ip)
        .await
    {
        Ok(principal) => principal,
        Err(setjoin_authz::principals::PrincipalError::Unavailable(_)) => {
            return Err(crate::invalid())
        }
        Err(_) => return Ok(vec![]),
    };
    let Ok(read) = principal.require_read() else {
        return Ok(vec![]);
    };
    let uid = user.user().get();
    let rows = tx
        .run_mailbox_read_pipelined(
            &read,
            crate::sql::DAV_FREE_BUSY.sql,
            &[
                (&mailbox, setjoin_pg::Type::INT8),
                (&calendar, setjoin_pg::Type::INT8),
                (&uid, setjoin_pg::Type::INT8),
                (&start, setjoin_pg::Type::TEXT),
                (&end, setjoin_pg::Type::TEXT),
            ],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(vec![]);
    };
    let raw: &str = row.try_get(0).map_err(|_| crate::invalid())?;
    let Some(intervals) =
        super::ical::owner_intervals(raw, cal.mailbox).map_err(|_| crate::invalid())?
    else {
        return Ok(vec![]);
    };
    let owners = tx
        .run_user_read_contract(user, &crate::sql::DAV_OWNER_EMAIL, &[&cal.mailbox, &uid])
        .await?;
    let Some(owner) = owners.first() else {
        return Ok(vec![]);
    };
    let email: &str = owner.try_get(0).map_err(|_| crate::invalid())?;
    if email.is_empty() {
        return Ok(vec![]);
    }
    Ok(vec![xml::response(
        &format!("mailto:{email}"),
        vec![xml::property(
            "calendar-data",
            super::ical::vfreebusy(&intervals),
        )],
        vec![],
        false,
    )])
}

async fn multiget_events(
    tx: &TxFactory,
    user: &UserPrincipal,
    calendar: i64,
    root: &xml::Input,
) -> Result<Vec<xml::Element>, StatementFailure> {
    let req = xml::requested(Some(root));
    let mut seen = HashSet::new();
    let mut responses = vec![];
    for href in root.dav_hrefs() {
        let Some((href_cal, uid)) = parse_event_href(href) else {
            continue;
        };
        if calendar > 0 && href_cal != calendar {
            continue;
        }
        if !seen.insert((href_cal, uid.clone())) {
            continue;
        }
        if let Some(event) = crate::dav::event(tx, user, href_cal, &uid).await? {
            let item_href = format!("/{href_cal}/{uid}.ics");
            responses.push(super::event_props(tx, user, &item_href, req.as_deref(), &event).await?);
        }
    }
    Ok(responses)
}

async fn query_events(
    tx: &TxFactory,
    user: &UserPrincipal,
    target: Option<crate::dav::Calendar>,
    root: &xml::Input,
    filters: QueryFilters,
) -> Result<Vec<xml::Element>, StatementFailure> {
    let req = xml::requested(Some(root));
    let calendars = match target {
        Some(cal) => vec![cal],
        None => crate::dav::calendars(tx, user).await?,
    };
    let mut responses = vec![];
    for cal in calendars {
        let events = match filters.uid.as_deref() {
            Some(uid) if filters.after.is_empty() => crate::dav::event(tx, user, cal.id, uid)
                .await?
                .into_iter()
                .collect(),
            _ => {
                crate::dav::events(tx, user, cal.id, &filters.after, &filters.before, None).await?
            }
        };
        for event in events {
            if !filters.matches(&event) {
                continue;
            }
            let href = format!("/{}/{}.ics", cal.id, super::ical::text(&event, "uid"));
            responses.push(super::event_props(tx, user, &href, req.as_deref(), &event).await?);
        }
    }
    Ok(responses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_dispatch_uses_the_root_even_when_a_uid_contains_a_report_name() {
        let (root, _) = parse_report(
            br#"<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
                <d:href>/42/sync-collection.ics</d:href>
                <d:href>/42/free-busy-query.ics</d:href>
            </c:calendar-multiget>"#,
            &[],
        )
        .unwrap();
        assert_eq!(root.name, "calendar-multiget");
        assert_eq!(parse_report(b"<sync-collection/>", &[]).err(), Some(400));
        assert_eq!(parse_report(b"<unknown/>", &[]).err(), Some(501));
    }

    #[test]
    fn invalid_report_targets_never_expand_to_the_calendar_home() {
        for report in ["calendar-query", "calendar-multiget"] {
            let doc = format!(r#"<{report} xmlns="{}"/>"#, xml::CAL);
            let target = |parts: &[String]| parse_report(doc.as_bytes(), parts).map(|(_, id)| id);
            assert_eq!(target(&[]), Ok(0));
            assert_eq!(target(&["42".into()]), Ok(42));
            for id in ["bad", "0", "-1", "9223372036854775808"] {
                assert_eq!(target(&[id.into()]), Err(404), "{report} {id}");
            }
            assert_eq!(target(&["42".into(), "event.ics".into()]), Err(404));
        }
    }

    #[test]
    fn sync_targets_only_the_collection_itself() {
        let doc = br#"<sync-collection xmlns="DAV:"><sync-token/></sync-collection>"#;
        let target = |parts: &[String]| parse_report(doc, parts).map(|(_, id)| id);
        assert_eq!(target(&["42".into()]), Ok(42));
        assert_eq!(target(&[]), Err(404));
        assert_eq!(target(&["42".into(), "event.ics".into()]), Err(404));
    }

    #[test]
    fn sync_requires_one_explicit_dav_token_without_child_elements() {
        let cursor = |fields: &str| {
            let doc = format!(r#"<sync-collection xmlns="DAV:">{fields}</sync-collection>"#);
            sync_cursor(&xml::parse(doc.as_bytes()).unwrap())
        };
        assert_eq!(cursor("<sync-token/>").as_deref(), Some(""));
        assert_eq!(cursor("<sync-token>42</sync-token>").as_deref(), Some("42"));
        for invalid in [
            "",
            r#"<sync-token xmlns="urn:other"/>"#,
            "<sync-token/><sync-token>42</sync-token>",
            "<sync-token>42</sync-token><sync-token/>",
            "<sync-token>4<other/>2</sync-token>",
        ] {
            assert_eq!(cursor(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn parses_mounted_and_unmounted_event_hrefs() {
        assert_eq!(
            parse_event_href("/caldav/42/ev-1.ics"),
            Some((42, "ev-1".to_owned()))
        );
        assert_eq!(
            parse_event_href("/42/ev-1.ics"),
            Some((42, "ev-1".to_owned()))
        );
        assert_eq!(parse_event_href("/caldav/bad/ev-1.ics"), None);
        assert_eq!(parse_event_href("/caldav/42/a/b.ics"), None);
    }

    #[test]
    fn extracts_nested_comp_filter_time_range() {
        let doc = xml::parse(
            br#"<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
                  <d:prop><d:getetag/></d:prop>
                  <c:filter>
                    <c:comp-filter name="VCALENDAR">
                      <c:comp-filter name="VEVENT">
                        <c:time-range start="20261201T000000Z" end="20261202T000000Z"/>
                      </c:comp-filter>
                    </c:comp-filter>
                  </c:filter>
                </c:calendar-query>"#,
        )
        .unwrap();
        let mut range = None;
        let mut filters = QueryFilters::default();
        extract_query_filters(doc.child("filter").unwrap(), &mut range, &mut filters).unwrap();
        let range = range.expect("nested time-range must be found");
        assert_eq!(range.attr("start"), "20261201T000000Z");
        assert_eq!(range.attr("end"), "20261202T000000Z");
        assert_eq!(filters.components, vec!["VEVENT"]);
    }

    #[test]
    fn event_by_uid_matches_only_the_exact_uid_and_component() {
        let doc = xml::parse(
            br#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">
                <D:prop><D:getetag/><C:calendar-data/></D:prop>
                <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
                  <C:prop-filter name="UID">
                    <C:text-match collation="i;octet" negate-condition="no">cal4-client</C:text-match>
                  </C:prop-filter>
                </C:comp-filter></C:comp-filter></C:filter>
            </C:calendar-query>"#,
        )
        .unwrap();
        let filters = query_filters(&doc).unwrap();
        let matches = |uid: &str, kind: &str| {
            filters.matches(&serde_json::json!({"uid": uid, "component_type": kind}))
        };
        assert!(matches("cal4-client", "VEVENT"));
        assert!(!matches("cal4-client", "VTODO"));
        for other in ["cal4-client-2", "CAL4-client", "cal4", " cal4-client"] {
            assert!(!matches(other, "VEVENT"), "{other}");
        }
    }

    fn event_filters(condition: &str) -> Result<QueryFilters, FilterError> {
        let doc = format!(
            r#"<calendar-query xmlns="{}"><filter><comp-filter name="VCALENDAR">
            <comp-filter name="VEVENT">{condition}</comp-filter>
            </comp-filter></filter></calendar-query>"#,
            xml::CAL
        );
        query_filters(&xml::parse(doc.as_bytes()).unwrap())
    }

    #[test]
    fn uid_match_preserves_xml_text_and_time_range() {
        let filters = event_filters(
            r#"<time-range start="20261201T000000Z" end="20261202T000000Z"/>
            <prop-filter name="UID"><text-match> a&amp;b </text-match></prop-filter>"#,
        )
        .unwrap();
        assert_eq!(filters.after, "2026-12-01T00:00:00Z");
        assert_eq!(filters.before, "2026-12-02T00:00:00Z");
        assert!(filters.matches(&serde_json::json!({"uid": " a&b ", "component_type": "VEVENT"})));
        assert!(!filters.matches(&serde_json::json!({"uid": "a&b", "component_type": "VEVENT"})));
    }

    #[test]
    fn query_never_drops_conditions_or_treats_a_nested_alarm_as_an_alternative() {
        let uid = r#"<prop-filter name="UID"><text-match>one</text-match></prop-filter>"#;
        for condition in [
            r#"<prop-filter name="SUMMARY"><text-match>review</text-match></prop-filter>"#,
            "<is-not-defined/>",
            r#"<comp-filter name="VALARM"/>"#,
            r#"<prop-filter name="UID"><is-not-defined/></prop-filter>"#,
            r#"<prop-filter name="UID" test="anyof"><text-match>x</text-match></prop-filter>"#,
            r#"<prop-filter name="UID"><text-match negate-condition="yes">x</text-match></prop-filter>"#,
            r#"<prop-filter name="UID"><text-match match-type="contains">x</text-match></prop-filter>"#,
            r#"<prop-filter name="UID"><text-match collation="unknown">x</text-match></prop-filter>"#,
            r#"<prop-filter name="UID"><text-match xmlns="DAV:">x</text-match></prop-filter>"#,
            r#"<prop-filter name="UID"><text-match>a<b/>c</text-match></prop-filter>"#,
            &uid.repeat(2),
            &format!("{uid}<is-not-defined/>"),
        ] {
            assert_eq!(
                event_filters(condition).err(),
                Some(FilterError::UnsupportedCondition),
                "{condition}"
            );
        }
        for condition in [
            r#"<prop-filter name="UID"><text-match/></prop-filter>"#,
            r#"<prop-filter xmlns="DAV:" name="UID"><text-match>x</text-match></prop-filter>"#,
        ] {
            assert_eq!(event_filters(condition).err(), Some(FilterError::Invalid));
        }
    }

    #[test]
    fn component_filters_require_an_unqualified_nonempty_name() {
        for attrs in [
            "",
            r#"name="""#,
            r#"name=" ""#,
            r#"d:name="VEVENT""#,
            r#"xmlns:name="urn:x""#,
        ] {
            let doc = format!(
                r#"<calendar-query xmlns="{}" xmlns:d="DAV:">
                <filter><comp-filter name="VCALENDAR"><comp-filter {attrs}/></comp-filter></filter>
                </calendar-query>"#,
                xml::CAL
            );
            assert_eq!(
                query_filters(&xml::parse(doc.as_bytes()).unwrap()).err(),
                Some(FilterError::Invalid),
                "{attrs}"
            );
        }
    }

    #[test]
    fn free_busy_requires_exactly_one_caldav_time_range() {
        let parse = |ranges: &str| {
            let doc = format!(
                r#"<free-busy-query xmlns="{}">{ranges}</free-busy-query>"#,
                xml::CAL
            );
            free_busy_bounds(&xml::parse(doc.as_bytes()).unwrap())
        };
        let range = r#"<time-range start="20261201T000000Z" end="20261202T000000Z"/>"#;
        assert_eq!(
            parse(range),
            Ok(("2026-12-01T00:00:00Z".into(), "2026-12-02T00:00:00Z".into()))
        );
        for invalid in [
            "",
            r#"<time-range xmlns="DAV:" start="20261201T000000Z" end="20261202T000000Z"/>"#,
            r#"<time-range start="20261201T000000Z" end="20261202T000000Z">bad</time-range>"#,
            &range.repeat(2),
            &format!("{range}<time-range/>"),
        ] {
            assert_eq!(parse(invalid), Err(FilterError::Invalid));
        }
    }

    #[test]
    fn query_ranges_are_optional_but_never_partially_applied() {
        let parse = |ranges: &str| {
            let doc = format!(
                r#"<calendar-query xmlns="urn:ietf:params:xml:ns:caldav">
                <filter><comp-filter name="VEVENT">{ranges}</comp-filter></filter>
                </calendar-query>"#
            );
            query_filters(&xml::parse(doc.as_bytes()).unwrap())
                .map(|filters| (filters.after, filters.before))
        };
        assert_eq!(parse(""), Ok((String::new(), String::new())));
        let range = r#"<time-range start="20261201T000000Z" end="20261202T000000Z"/>"#;
        assert_eq!(
            parse(range),
            Ok(("2026-12-01T00:00:00Z".into(), "2026-12-02T00:00:00Z".into()))
        );
        for unsupported in [
            r#"<time-range start="20261201T000000Z"/>"#,
            r#"<time-range end="20261202T000000Z"/>"#,
            &range.repeat(2),
        ] {
            assert_eq!(parse(unsupported), Err(FilterError::Unsupported));
        }
        for invalid in [
            "<time-range/>",
            &format!(
                r#"<time-range start="20261201T000000Z" end="20261202T000000Z">{range}</time-range>"#
            ),
            r#"<time-range xmlns:d="DAV:" d:start="20261201T000000Z" d:end="20261202T000000Z"/>"#,
            r#"<time-range start="20261201T000000Z" end=""/>"#,
            r#"<time-range start="20261201T000000Z" end="20261201T000000Z"/>"#,
            r#"<time-range start="20261202T000000Z" end="20261201T000000Z"/>"#,
            r#"<time-range start="20261201T000000" end="20261202T000000Z"/>"#,
            r#"<time-range start="20260229T000000Z" end="20261202T000000Z"/>"#,
        ] {
            assert_eq!(parse(invalid), Err(FilterError::Invalid));
        }
    }

    #[test]
    fn sync_cursor_and_multiget_href_reject_ambiguous_components() {
        assert_eq!(valid_token("  ").as_deref(), Some(""));
        assert_eq!(valid_token(" calendars/12/00032 ").as_deref(), Some("32"));
        for invalid in ["-1", "abc", "calendar/", "9223372036854775808"] {
            assert_eq!(valid_token(invalid), None);
        }
        assert_eq!(
            parse_event_href("caldav/7/agenda.ics"),
            Some((7, "agenda".into()))
        );
        for bad in ["0/day.ics", "2/.ics", "7/a/b.ics", "missing"] {
            assert_eq!(parse_event_href(bad), None);
        }
        let doc = xml::parse(
            br#"<c:filter xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
             <d:comp-filter name="VEVENT"/><c:comp-filter name="VTODO"/>
             <c:comp-filter name="vtodo"/><c:comp-filter name="VCALENDAR"/>
         </c:filter>"#,
        )
        .unwrap();
        let mut filters = QueryFilters::default();
        let mut range = None;
        extract_query_filters(&doc, &mut range, &mut filters).unwrap();
        assert_eq!(filters.components, ["VTODO"]);
        assert!(range.is_none());
    }

    #[tokio::test]
    async fn rejected_sync_cursor_has_a_dav_error_and_no_replacement_cursor() {
        use hyper::body::Body as _;
        let ctx = RequestContext {
            scheme: "https",
            client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        };
        let response = invalid_token(&ctx, "calendar-sync".into());
        assert_eq!(response.status(), 403);
        assert_eq!(response.headers()["x-request-id"], "calendar-sync");
        assert_eq!(
            response.headers()["content-type"],
            "application/xml; charset=utf-8"
        );
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) =
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
        {
            bytes.extend_from_slice(&frame.unwrap().into_data().expect("DAV error body"));
        }
        assert_eq!(bytes, b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:valid-sync-token/></D:error>");
    }
}
