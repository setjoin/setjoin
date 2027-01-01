use super::{CAL, OTHER};

pub(super) struct Spec {
    pub method: &'static str,
    pub path: String,
    pub body: String,
    pub headers: Vec<(&'static str, String)>,
    pub repeat: bool,
    pub wanted: u16,
}
pub(super) fn spec(route: &str, label: &str) -> Spec {
    if matches!(route, "session" | "executable" | "roundtrip") {
        return spec("options", "success");
    }
    if route == "entitlement" {
        return Spec {
            method: "OPTIONS",
            path: if label == "cross-tenant" {
                format!("/caldav/{OTHER}/")
            } else {
                "/caldav/".into()
            },
            body: if label == "invalid-input" {
                "<invalid".into()
            } else {
                String::new()
            },
            headers: vec![],
            repeat: false,
            wanted: 403,
        };
    }
    if route.ends_with("-limit") {
        let method = match route {
            "propfind-limit" => "PROPFIND",
            "report-limit" => "REPORT",
            "put-limit" => "PUT",
            _ => "MKCALENDAR",
        };
        let cap = if method == "PUT" { 10 << 20 } else { 1 << 20 };
        return Spec {
            method,
            path: if method == "PUT" {
                format!("/caldav/{CAL}/cal4-write.ics")
            } else {
                format!("/caldav/{CAL}/")
            },
            body: "x".repeat(cap + 1),
            headers: vec![],
            repeat: false,
            wanted: 413,
        };
    }
    if route == "get" && label == "encoded" {
        let mut s = spec("get", "success");
        s.path = s.path.replacen("/caldav/", "/%63aldav/", 1);
        s.wanted = 404;
        return s;
    }
    if matches!(route, "query" | "multiget" | "freebusy" | "sync") {
        let name = match route {
            "query" => "calendar-query",
            "multiget" => "calendar-multiget",
            "freebusy" => "free-busy-query",
            _ => "sync-collection",
        };
        let ns = if route == "sync" {
            "DAV:"
        } else {
            "urn:ietf:params:xml:ns:caldav"
        };
        let mut body=format!("<r:{name} xmlns:r=\"{ns}\" xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop><d:getetag/><c:calendar-data/></d:prop>");
        if route == "freebusy" {
            body.push_str("<c:time-range start=\"20261201T000000Z\" end=\"20261203T000000Z\"/>");
        }
        if route == "multiget" {
            body.push_str(&format!("<d:href>/{CAL}/cal4-event.ics</d:href>"));
        }
        if route == "sync" {
            body.push_str("<d:sync-token></d:sync-token><d:sync-level>1</d:sync-level>");
        }
        body.push_str(&format!("</r:{name}>"));
        if label == "invalid-input" {
            body = format!("<r:{name}");
        }
        let calendar = if label == "cross-tenant" { OTHER } else { CAL };
        let wanted = if label == "invalid-input" {
            400
        } else if label == "cross-tenant" && route != "freebusy" {
            404
        } else {
            207
        };
        return Spec {
            method: "REPORT",
            path: format!("/caldav/{calendar}/"),
            body,
            headers: vec![],
            repeat: false,
            wanted,
        };
    }
    if route == "propfind" && matches!(label, "members" | "event" | "length") {
        let path = if label == "members" {
            format!("/caldav/{CAL}/")
        } else {
            format!("/caldav/{CAL}/cal4-event.ics")
        };
        let body = if label == "length" {
            r#"<d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/></d:prop></d:propfind>"#
                .to_owned()
        } else {
            r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:resourcetype/><d:displayname/><d:getetag/><d:getcontenttype/><d:getcontentlength/><c:calendar-data/></d:prop></d:propfind>"#.to_owned()
        };
        return Spec {
            method: "PROPFIND",
            path,
            body,
            headers: vec![],
            repeat: false,
            wanted: 207,
        };
    }
    if matches!(route, "get" | "options" | "propfind")
        && matches!(label, "cross-tenant" | "invalid-input")
    {
        let mut s = spec(route, "success");
        if label == "cross-tenant" {
            s.path = if route == "get" {
                format!("/caldav/{OTHER}/cal4-event.ics")
            } else {
                format!("/caldav/{OTHER}/")
            };
        } else {
            s.body = "<propfind".into();
            if route == "get" {
                s.path = "/caldav/not-a-calendar/cal4-event.ics".into();
            }
        }
        if route == "get" {
            s.wanted = 404;
        }
        return s;
    }
    if route == "put" && label != "success" {
        let mut s = spec("put", "success");
        match label {
            "cross-tenant"=>{s.path=format!("/caldav/{OTHER}/cal4-write.ics");s.wanted=404;},
            "invalid-input"=>{s.body="invalid calendar".into();s.wanted=400;},
            "update"=>s.wanted=204,
            "repeat"=>{s.repeat=true;s.wanted=204;},
            "if-none"=>{s.headers.push(("if-none-match","*".into()));s.wanted=412;},
            "if-match"=>{s.headers.push(("if-match","\"wrong\"".into()));s.wanted=412;},
            "if-match-create"=>{s.headers.push(("if-match","*".into()));s.wanted=412;},
            "uid-mismatch"=>{s.body=s.body.replace("UID:cal4-write","UID:other");s.wanted=403;},
            "bad-path"=>{s.path=format!("/caldav/{CAL}/");s.wanted=409;},
            "todo"=>s.body=s.body.replace("VEVENT","VTODO"),
            "journal"=>{s.body=s.body.replace("VEVENT","VJOURNAL");s.wanted=403;},
            "journal-override"=>{
                s.body=s.body.replace("END:VEVENT", concat!(
                    "RRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n",
                    "BEGIN:VJOURNAL\r\nUID:cal4-write\r\n",
                    "RECURRENCE-ID:21000103T100000Z\r\n",
                    "DTSTART:21000103T100000Z\r\nEND:VJOURNAL"
                ));
                s.wanted=403;
            },
            "attendees"=>s.body=s.body.replace("END:VEVENT", concat!(
                "ATTENDEE;CN=Guest;ROLE=REQ-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=TRUE:mailto:guest@example.test\r\n",
                "ATTENDEE;CN=Team\r\n  Member:mailto:member@example.test\r\n",
                "ATTENDEE;CN=Room;ROLE=NON-PARTICIPANT;RSVP=FALSE:mailto:room@example.test\r\n",
                "END:VEVENT"
            )),
            "todo-date"=>s.body=s.body.replace("VEVENT","VTODO").replace(
                "DTSTART:21000102T100000Z\r\nDTEND:21000102T110000Z",
                "DTSTART;VALUE=DATE:21000102\r\nDUE;VALUE=DATE:21000103",
            ),
            "todo-mixed-dates"=>{
                s.body=s.body.replace("VEVENT","VTODO").replace("END:VTODO","DUE;VALUE=DATE:21000103\r\nEND:VTODO");
                s.wanted=400;
            },
            "recurrence-invalid"|"recurrence-parameters"=>{
                let rid=if label=="recurrence-invalid" {
                    s.wanted=400;
                    "RECURRENCE-ID:21000103T100000Z,21000104T100000Z"
                } else {
                    "RECURRENCE-ID;VALUE=DATE-TIME;VALUE=DATE:21000103T100000Z"
                };
                s.body=s.body.replace("END:VEVENT",&format!("RRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:cal4-write\r\n{rid}\r\nDTSTART:21000103T120000Z\r\nDTEND:21000103T130000Z\r\nSUMMARY:Changed occurrence\r\nEND:VEVENT"));
            },
            "recurring"=>s.body=s.body.replace("END:VEVENT","RRULE:FREQ=DAILY;COUNT=3\r\nEXDATE:21000104T100000Z\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:cal4-write\r\nRECURRENCE-ID:21000103T100000Z\r\nDTSTART:21000103T120000Z\r\nDTEND:21000103T130000Z\r\nSUMMARY:Changed occurrence\r\nEND:VEVENT"),
            _=>panic!("unknown PUT label {label}"),
        }
        return s;
    }
    if route == "delete" {
        let target = if label == "cross-tenant" { OTHER } else { CAL };
        let path = if label == "invalid-input" {
            format!("/caldav/{CAL}/")
        } else {
            format!("/caldav/{target}/cal4-delete.ics")
        };
        return Spec {
            method: "DELETE",
            path,
            body: String::new(),
            headers: if label == "if-match" {
                vec![("if-match", "\"wrong\"".into())]
            } else {
                vec![]
            },
            repeat: label == "repeat",
            wanted: match label {
                "cross-tenant" | "invalid-input" | "repeat" => 404,
                "if-match" => 412,
                _ => 204,
            },
        };
    }
    if route == "mkcalendar" {
        return Spec {
            method: "MKCALENDAR",
            path: if label == "cross-tenant" {
                format!("/caldav/{OTHER}/new/")
            } else {
                "/caldav/new/".into()
            },
            body: if label == "invalid-input" {
                "<mkcalendar".into()
            } else if label == "properties" {
                r#"<c:mkcalendar xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:" xmlns:a="http://apple.com/ns/ical/">
                    <d:set><d:prop>
                      <d:displayname>  Team travel  </d:displayname>
                      <c:calendar-description>Rail &amp; ferry</c:calendar-description>
                      <a:calendar-color> #01a9cf </a:calendar-color>
                      <c:calendar-timezone>BEGIN:VCALENDAR
BEGIN:VTIMEZONE
TZID:Asia/Shanghai
END:VTIMEZONE
END:VCALENDAR</c:calendar-timezone>
                    </d:prop></d:set>
                </c:mkcalendar>"#.into()
            } else if label == "fallback-name" {
                r#"<c:mkcalendar xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
                    <d:set><d:prop><d:displayname>   </d:displayname><c:calendar-timezone>TZID: </c:calendar-timezone></d:prop></d:set>
                </c:mkcalendar>"#.into()
            } else {
                r#"<c:mkcalendar xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:"><d:set><d:prop><d:displayname>New CAL4 calendar</d:displayname></d:prop></d:set></c:mkcalendar>"#.into()
            },
            headers: vec![],
            repeat: false,
            wanted: match label {
                "invalid-input" => 400,
                "cross-tenant" => 403,
                _ => 201,
            },
        };
    }
    if route == "unsupported" || route == "head" {
        return Spec {
            method: if route == "head" { "HEAD" } else { "POST" },
            path: if label == "cross-tenant" {
                format!("/caldav/{OTHER}/outbox/")
            } else {
                "/caldav/outbox/".into()
            },
            body: if label == "invalid-input" {
                "invalid scheduling input".into()
            } else {
                String::new()
            },
            headers: vec![],
            repeat: false,
            wanted: 405,
        };
    }
    match route {
        "put"=> Spec {method:"PUT",path:format!("/caldav/{CAL}/cal4-write.ics"),body:"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:cal4-write\r\nSUMMARY:CAL4 write\r\nDTSTART:21000102T100000Z\r\nDTEND:21000102T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".into(),headers:vec![("content-type","text/calendar".into())],repeat:false,wanted:201},
        "get" => Spec { method:"GET",path:format!("/caldav/{CAL}/cal4-event.ics"),body:String::new(),headers:vec![],repeat:false,wanted:200 },
        "options" => Spec {
            method: "OPTIONS",
            path: "/caldav/".into(),
            body: String::new(),
            headers: vec![],
            repeat: false,
            wanted: 200,
        },
        "propfind" if matches!(label,"timezone-owned"|"timezone-foreign"|"timezone-cache") => Spec {method:"PROPFIND",path:format!("/caldav/{CAL}/"),body:r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-timezone/></d:prop></d:propfind>"#.into(),headers:vec![("depth","0".into())],repeat:false,wanted:207},
        "propfind" if label == "properties" => Spec {
            method:"PROPFIND", path:format!("/caldav/{CAL}/"), headers:vec![("depth","0".into())],repeat:false,wanted:207,
            body:r#"<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:resourcetype/><d:displayname/><d:getetag/><d:getcontenttype/><d:getcontentlength/><c:calendar-data/><c:calendar-home-set/><c:calendar-user-address-set/><d:principal-URL/><d:current-user-principal/><d:supported-report-set/><c:supported-calendar-component-set/><c:calendar-timezone/><c:schedule-inbox-URL/><c:schedule-outbox-URL/></d:prop></d:propfind>"#.into()
        },
        "propfind" => Spec {
            method: "PROPFIND",
            path: "/caldav/".into(),
            body: String::new(),
            headers: vec![],
            repeat: false,
            wanted: 207,
        },
        _ => panic!("unknown route {route}"),
    }
}
