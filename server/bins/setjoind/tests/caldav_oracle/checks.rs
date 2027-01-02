//! The expected DAV resources are built from the application contract and
//! fixture values, without using the server's DAV or iCalendar renderer.
use super::{roundtrip::timed_move, BoxError, Reply, RequestData, Window, CAL, OTHER};
use crate::calendar_mail_checks::row;
use crate::dav_checks::{
    attr, empty, folded, forbidden, group, multistatus, ns, reports, resource, text, too_large,
    xml, Delta,
};
use crate::dav_live::REQUEST_ID;
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture::Account};

const NS: &str = "urn:ietf:params:xml:ns:caldav";
const ICS: &str = "text/calendar; charset=utf-8";
const STANDARD: &str = "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n";

pub(super) struct Call<'a> {
    pub request: &'a RequestData,
    pub route: &'a str,
    pub label: &'a str,
    pub fault: Option<&'a str>,
    pub a: &'a Account,
    pub window: &'a Window,
    pub after: &'a Value,
}

fn cal(name: &str, value: impl Into<String>) -> Value {
    ns(text(name, value), NS)
}

fn timezone(id: &str, offset: &str) -> String {
    format!("BEGIN:VTIMEZONE\r\nTZID:{id}\r\n{STANDARD}TZOFFSETFROM:{offset}\r\nTZOFFSETTO:{offset}\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n")
}

fn plain_404(reply: &Reply) -> Result<(), BoxError> {
    reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
    if reply.body != "404 page not found\n" {
        return Err("unexpected DAV fallback body".into());
    }
    Ok(())
}

impl Call<'_> {
    pub(super) fn verify(
        &self,
        reply: &Reply,
        s: &mut Value,
        changes: &mut Delta,
    ) -> Result<(), BoxError> {
        let path = &self.request.path;
        if self.route.ends_with("-limit") {
            return too_large(
                reply,
                path.strip_prefix("/caldav").ok_or("missing DAV mount")?,
            );
        }
        if self.route == "entitlement" {
            changes.blocked(self.a.user, "calendar");
            return forbidden(reply, path);
        }
        if matches!(
            self.fault,
            Some("missing-etag" | "malformed-destroy" | "wrong-transparency")
        ) {
            if reply.headers.contains_key("x-operation-id") {
                return Err("rolled-back DAV write exposed an operation handle".into());
            }
            return reply.json(
                REQUEST_ID,
                500,
                &check::problem(500, path, "request failed"),
                &[],
            );
        }
        if self.fault.is_some_and(|fault| fault.starts_with("read-")) {
            let language = [("content-language", "en")];
            return reply.json(
                REQUEST_ID,
                500,
                &check::problem(500, path, "request failed"),
                if matches!(self.route, "put" | "delete") {
                    &[]
                } else {
                    &language
                },
            );
        }
        if self.fault == Some("reject-item") {
            // A per-item refusal must leave the resource, counter and notifications unchanged.
            if !matches!(
                (self.route, self.label),
                ("put", "success" | "update") | ("delete", "success")
            ) {
                return Err("unexpected rejection case".into());
            }
            return reply.json(
                REQUEST_ID,
                500,
                &check::problem(500, path, "request failed"),
                &[],
            );
        }
        if matches!(self.fault, Some("commit-before" | "commit-after")) {
            if reply.headers.contains_key("x-operation-id") {
                return Err("DAV mutation published a receipt handle".into());
            }
            reply.json(
                REQUEST_ID,
                503,
                &check::problem(503, "", "operation outcome unknown"),
                &[],
            )?;
            if self.fault == Some("commit-after") {
                self.put(s, changes)?;
            }
            return Ok(());
        }
        match (self.route, self.label) {
            ("options", _) => empty(
                reply,
                200,
                &[
                    ("dav", "1, 2, calendar-access"),
                    (
                        "allow",
                        "OPTIONS, GET, PUT, DELETE, PROPFIND, REPORT, MKCALENDAR",
                    ),
                ],
            ),
            ("head", _) => crate::dav_checks::empty_head(reply, 405),
            ("unsupported", _) => empty(reply, 405, &[]),
            ("get", "encoded") | ("principal", _) => plain_404(reply),
            ("get", "cross-tenant" | "invalid-input")
            | ("put" | "query" | "multiget" | "sync", "cross-tenant")
            | ("delete", "cross-tenant" | "invalid-input" | "repeat") => empty(reply, 404, &[]),
            ("get", _) => {
                let id = if self.label == "peer" { OTHER } else { CAL };
                let event = if timed_move(self.label).is_some() {
                    row(&s["events"], "recurrence_override", &Value::Null)?
                } else if self.label == "recurring" {
                    row(&s["events"], "id", &json!(2))?
                } else {
                    row(&s["events"], "calendar_id", &json!(id))?
                };
                let etag = format!("\"{}\"", event["etag"].as_str().ok_or("missing ETag")?);
                reply.api(REQUEST_ID, 200, Some(ICS), &[("etag", &etag)])?;
                let text = self.ical(reply, event)?;
                if reply.body != text {
                    return Err(format!("incorrect {} iCalendar payload", self.label).into());
                }
                Ok(())
            }
            ("propfind", _) => self.properties(reply, s),
            (
                "query" | "sync" | "multiget" | "freebusy" | "put" | "mkcalendar",
                "invalid-input",
            ) => empty(reply, 400, &[]),
            ("query" | "sync" | "multiget" | "freebusy", _) => self.report(reply, s),
            ("put", "journal" | "journal-override") => {
                let refusal = attr(
                    attr(
                        group(
                            "d:error",
                            vec![
                                text("c:supported-calendar-component", ""),
                                text("d:responsedescription", "unsupported calendar component"),
                            ],
                        ),
                        "xmlns:d",
                        "DAV:",
                    ),
                    "xmlns:c",
                    NS,
                );
                xml(reply, 403, &refusal)
            }
            ("put", "recurrence-invalid" | "todo-mixed-dates") => empty(reply, 400, &[]),
            ("put", "bad-path") => empty(reply, 409, &[]),
            ("put", "uid-mismatch") => empty(reply, 403, &[]),
            ("put", "if-none" | "if-match" | "if-match-create") | ("delete", "if-match") => {
                empty(reply, 412, &[])
            }
            ("put", _) => {
                let (status, tag) = self.put(s, changes)?;
                empty(reply, status, &[("etag", &tag)])
            }
            ("delete", _) => {
                self.delete(s, changes)?;
                empty(reply, 204, &[])
            }
            ("mkcalendar", "cross-tenant") => {
                let refusal = attr(
                    attr(
                        group(
                            "d:error",
                            vec![
                                text("c:calendar-collection-location-ok", ""),
                                text(
                                    "d:responsedescription",
                                    "calendar must be created directly under calendar home",
                                ),
                            ],
                        ),
                        "xmlns:d",
                        "DAV:",
                    ),
                    "xmlns:c",
                    NS,
                );
                xml(reply, 403, &refusal)
            }
            ("mkcalendar", _) => {
                let calendar = self.create_calendar(s, changes)?;
                empty(reply, 201, &[("location", &format!("/caldav/{calendar}/"))])
            }
            _ => Err("unrecognized CalDAV request".into()),
        }
    }

    fn stamp(&self, reply: &Reply, index: usize) -> Result<String, BoxError> {
        let raw = std::str::from_utf8(&reply.body)?;
        let value = raw
            .split("DTSTAMP:")
            .nth(index + 1)
            .and_then(|part| part.get(..16))
            .ok_or("missing iCalendar stamp")?;
        for sec in self.window.0.as_second()..=self.window.1.as_second() {
            if jiff::Timestamp::from_second(sec)?
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y%m%dT%H%M%SZ")
                .to_string()
                == value
            {
                return Ok(value.into());
            }
        }
        Err("iCalendar stamp outside request".into())
    }

    fn ical(&self, reply: &Reply, event: &Value) -> Result<String, BoxError> {
        let start = self.stamp(reply, 0)?;
        if let Some(case) = timed_move(self.label) {
            return Ok(case.calendar(&start, &self.stamp(reply, 1)?));
        }
        let mut calendar =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Mailserver//CalDAV//EN\r\n".to_owned();
        let kind = match self.label {
            "todo" => "VTODO",
            "journal" => "VJOURNAL",
            _ => "VEVENT",
        };
        if self.label == "timezone" {
            calendar.push_str(&timezone("Asia/Kathmandu", "+0545"));
        }
        let uid = event["uid"].as_str().ok_or("missing calendar UID")?;
        let title = event["title"]
            .as_str()
            .ok_or("missing calendar title")?
            .replace(',', "\\,")
            .replace(';', "\\;");
        let sequence = event["sequence"].as_i64().ok_or("missing event sequence")?;
        let summary = folded(&format!("SUMMARY:{title}"));
        calendar.push_str(&format!(
            "BEGIN:{kind}\r\nDTSTAMP:{start}\r\nSEQUENCE:{sequence}\r\nUID:{uid}\r\n{summary}\r\n"
        ));
        if !matches!(self.label, "peer" | "client") {
            calendar.push_str("DESCRIPTION:first\\nsecond\r\n");
            if kind == "VEVENT" {
                calendar.push_str("LOCATION:Room\\; A\r\n");
            }
        }
        calendar.push_str(match self.label{
            "todo"=>"DTSTART:20261201T090000Z\r\nDUE:20261202T120000Z\r\nPRIORITY:2\r\nPERCENT-COMPLETE:30\r\nSTATUS:NEEDS-ACTION\r\n",
            "journal"=>"DTSTART:20261201T090000Z\r\n",
            "timezone"=>"DTSTART;TZID=Asia/Kathmandu:20261201T144500\r\nDTEND;TZID=Asia/Kathmandu:20261201T154500\r\n",
            "all-day"=>"DTSTART;VALUE=DATE:20261201\r\nDTEND;VALUE=DATE:20261201\r\n",
            "client"=>"DTSTART:21000102T100000Z\r\nDTEND:21000102T110000Z\r\n",
            _=>"DTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\n",
        });
        if kind == "VEVENT" {
            calendar.push_str("STATUS:CONFIRMED\r\nTRANSP:OPAQUE\r\n");
        }
        if self.label == "recurring" {
            calendar.push_str(
                "RRULE:FREQ=DAILY;COUNT=3\r\nRDATE:20261205T090000Z\r\nEXDATE:20261203T090000Z\r\n",
            );
            let second = self.stamp(reply, 1)?;
            calendar.push_str(&format!("END:VEVENT\r\nBEGIN:VEVENT\r\nDTSTAMP:{second}\r\nSEQUENCE:0\r\nUID:cal4-event\r\nSUMMARY:Moved occurrence\r\nDTSTART:20261202T110000Z\r\nDTEND:20261202T120000Z\r\nSTATUS:CONFIRMED\r\nTRANSP:OPAQUE\r\nRECURRENCE-ID:20261202T090000Z\r\n"));
        }
        calendar.push_str(&format!("END:{kind}\r\nEND:VCALENDAR\r\n"));
        Ok(calendar)
    }

    fn properties(&self, reply: &Reply, s: &Value) -> Result<(), BoxError> {
        let cal_href = format!("/{CAL}");
        let resource_type = group(
            "resourcetype",
            vec![text("collection", ""), cal("calendar", "")],
        );
        let name = text("displayname", "CAL4 Owner");
        let content = text("getcontenttype", "text/calendar");
        let supported = ns(
            group(
                "supported-calendar-component-set",
                vec![
                    attr(cal("comp", ""), "name", "VEVENT"),
                    attr(cal("comp", ""), "name", "VTODO"),
                ],
            ),
            NS,
        );
        let resources = match self.label {
            "success" | "invalid-input" => vec![
                resource(
                    "/",
                    vec![
                        group("resourcetype", vec![text("collection", "")]),
                        text("displayname", "Calendars"),
                    ],
                    vec![],
                ),
                resource(
                    &format!("{cal_href}/"),
                    vec![resource_type, name, content, supported],
                    vec![],
                ),
            ],
            "cross-tenant" => vec![],
            "principal" => vec![resource(
                "/",
                vec![group(
                    "current-user-principal",
                    vec![text("href", format!("/principals/{}", self.a.user))],
                )],
                vec![],
            )],
            "name" => vec![resource(&cal_href, vec![name], vec![])],
            "timezone-foreign" => vec![resource(
                &cal_href,
                vec![],
                vec![cal("calendar-timezone", "")],
            )],
            "timezone-owned" | "timezone-cache" | "reload" => {
                let value = if self.label == "reload"
                    && std::str::from_utf8(&reply.body)?.contains("updated")
                {
                    "updated"
                } else {
                    "owned"
                };
                let offset = format!(r#"{{"cal4": "{value}"}}"#);
                vec![resource(
                    &cal_href,
                    vec![cal("calendar-timezone", timezone("CAL4/Shared", &offset))],
                    vec![],
                )]
            }
            "properties" => vec![resource(
                &cal_href,
                vec![
                    resource_type,
                    name,
                    content,
                    reports(
                        NS,
                        &[
                            "calendar-query",
                            "calendar-multiget",
                            "free-busy-query",
                            "sync-collection",
                        ],
                    ),
                    supported,
                ],
                vec![
                    text("getetag", ""),
                    text("getcontentlength", ""),
                    cal("calendar-data", ""),
                    cal("calendar-home-set", ""),
                    cal("calendar-user-address-set", ""),
                    text("principal-URL", ""),
                    text("current-user-principal", ""),
                    cal("calendar-timezone", ""),
                    cal("schedule-inbox-URL", ""),
                    cal("schedule-outbox-URL", ""),
                ],
            )],
            "event" | "members" | "length" => {
                let mut responses = Vec::new();
                if self.label == "members" {
                    responses.push(resource(
                        &cal_href,
                        vec![resource_type, name, content],
                        vec![
                            text("getetag", ""),
                            text("getcontentlength", ""),
                            cal("calendar-data", ""),
                        ],
                    ));
                }
                let props = if self.label == "length" {
                    vec![]
                } else {
                    let event = row(&s["events"], "id", &json!(2))?;
                    vec![
                        text("resourcetype", ""),
                        text("displayname", "CAL4 caf\u{e9}, planning"),
                        text("getetag", "\"cal4-etag\""),
                        text("getcontenttype", "text/calendar; component=vevent"),
                        cal("calendar-data", self.ical(reply, event)?),
                    ]
                };
                responses.push(resource(
                    &format!("{cal_href}/cal4-event.ics"),
                    props,
                    vec![],
                ));
                responses
            }
            _ => return Err("unrecognized PROPFIND".into()),
        };
        multistatus(reply, NS, resources, None)
    }

    fn report(&self, reply: &Reply, s: &Value) -> Result<(), BoxError> {
        if self.route == "freebusy" {
            let responses = if matches!(self.label, "cross-tenant" | "unknown-zone") {
                vec![]
            } else {
                let mailbox = row(&s["mailboxes"], "id", &json!(self.a.mailbox))?;
                let owner = mailbox["email"].as_str().ok_or("missing calendar owner")?;
                let stamp = self.stamp(reply, 0)?;
                let calendar=format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//mailserver//NONSGML CalDAV//EN\r\nBEGIN:VFREEBUSY\r\nDTSTAMP:{stamp}\r\nFREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T100000Z\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n");
                vec![resource(
                    &format!("mailto:{owner}"),
                    vec![cal("calendar-data", calendar)],
                    vec![],
                )]
            };
            return multistatus(reply, NS, responses, None);
        }
        let event = if timed_move(self.label).is_some() {
            row(&s["events"], "recurrence_override", &Value::Null)?
        } else {
            row(&s["events"], "calendar_id", &json!(CAL))?
        };
        let uid = event["uid"].as_str().ok_or("missing calendar UID")?;
        let mut props = vec![text(
            "getetag",
            format!("\"{}\"", event["etag"].as_str().ok_or("missing event tag")?),
        )];
        let token = if self.route == "sync" {
            Some("https://setjoin.invalid/ns/sync/1".into())
        } else {
            props.push(cal("calendar-data", self.ical(reply, event)?));
            None
        };
        multistatus(
            reply,
            NS,
            vec![resource(&format!("/{CAL}/{uid}.ics"), props, vec![])],
            token,
        )
    }
}
