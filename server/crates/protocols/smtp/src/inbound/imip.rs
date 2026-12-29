//! Best-effort post-commit iMIP. Calendar business transactions stay in reducers.
use serde_json::json;
use setjoin_pg::{Type, WorkerPool};

pub(crate) struct Transport<'a> {
    pub envelope: &'a str,
    pub from: &'a str,
    pub spf: bool,
    pub dkim: &'a crate::mail_auth::DkimVerification,
    pub recipients: &'a [String],
    /// The envelope recipient of this delivery (already committed to its mailbox).
    pub to: &'a str,
}
impl Transport<'_> {
    fn dns(&self, role: &str) -> bool {
        let role = role.trim_matches(['<', '>', ' ', '\t']);
        !role.is_empty()
            && ((self.spf && equal(self.envelope.trim_matches(['<', '>', ' ', '\t']), role))
                || (self.dkim.result == "pass"
                    && self.dkim.signed_len == 0
                    && equal(self.from.trim_matches(['<', '>', ' ', '\t']), role)
                    && crate::mail_auth::relaxed_aligned(
                        &self.dkim.domain,
                        self.from.rsplit_once('@').map_or("", |(_, d)| d),
                    )))
    }
}
fn equal(a: &str, b: &str) -> bool {
    setjoin_authz::address::equal_fold(a, b)
}
pub(crate) async fn process(
    pipeline: &super::Pipeline,
    pool_db: &WorkerPool,
    msg: &[u8],
    transport: Transport<'_>,
) {
    let original = msg;
    let contains = |value: &[u8]| {
        msg.windows(value.len())
            .any(|part| part.eq_ignore_ascii_case(value))
    };
    if !contains(b"text/calendar") {
        return;
    }
    let mut smime = None;
    let mut verified_bytes: Vec<u8> = Vec::new();
    if super::smime::is_signed(original) {
        let mut recipient = "";
        for to in transport.recipients {
            let Some((_, domain)) = to.rsplit_once('@') else {
                continue;
            };
            if crate::worker_query(
                pool_db,
                "SELECT id FROM domains WHERE lower(name)=lower($1)",
                &[(&domain, Type::TEXT)],
            )
            .await
            .is_ok_and(|r| !r.is_empty())
            {
                recipient = to;
                break;
            }
        }
        let Some((v, content)) = pipeline
            .smime_checked(pool_db, recipient, transport.from, original, false)
            .await
        else {
            return;
        };
        if v.status != "valid" {
            return;
        }
        let scope = scope(pool_db, &v.anchor).await;
        verified_bytes = content;
        smime = Some((v, scope));
    }
    let raw_source = if smime.is_some() {
        verified_bytes.as_slice()
    } else {
        original
    };
    let Some(calendar) = extract_calendar_utf8(raw_source) else {
        return;
    };
    let Ok((method, event)) = setjoin_calendar_format::parse_itip(&calendar.text) else {
        return;
    };
    if !calendar.matches_method(&method) {
        return;
    }
    if method == "REPLY" {
        let Some(a) = event.attendees.first() else {
            return;
        };
        let email = a["email"].as_str().unwrap_or("");
        if !transport.dns(email)
            && !smime
                .as_ref()
                .is_some_and(|(v, s)| smime_role(v, s, email, false))
        {
            return;
        }
        let name = a["name"].as_str().unwrap_or("");
        let status = match a["participationStatus"].as_str().unwrap_or("") {
            s @ ("accepted" | "tentative" | "declined") => s,
            _ => "needs-action",
        };
        let recurrence = event
            .recurrence_id
            .filter(|v| *v != -62_135_596_800)
            .map(|v| timestamp(Some(v)));
        let Some((mailbox, _)) =
            crate::delivery::resolve_recipient_mailbox(pool_db, transport.to).await
        else {
            return;
        };
        let _ = crate::worker_query(
            pool_db,
            "SELECT calendar_process_itip_reply($1,$2,$3,$4,$5,$6,$7::text::timestamptz)",
            &[
                (&event.uid, Type::TEXT),
                (&email, Type::TEXT),
                (&name, Type::TEXT),
                (&status, Type::TEXT),
                (&event.sequence, Type::INT4),
                (&mailbox, Type::INT8),
                (&recurrence, Type::TEXT),
            ],
        )
        .await;
        return;
    }
    if !matches!(method.as_str(), "REQUEST" | "CANCEL") {
        return;
    }
    let recurrence = event.recurrence_id.map(|v| timestamp(Some(v)));
    let organizer = event
        .migration
        .get("organizer_email")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sent_by = event.migration.get("sent_by").and_then(|v| v.as_str());
    let sender = sent_by.unwrap_or(organizer);
    // SENT-BY names the sole transport role. Never fall back to the organizer
    // after a failed delegated check. SQL locks that sender's live grant.
    // Every detached occurrence requires authentication, even at sequence zero.
    let has_detached = event
        .detached
        .as_ref()
        .is_some_and(|items| !items.is_empty());
    let require_sender = method == "CANCEL"
        || recurrence.is_some()
        || sent_by.is_some()
        || event.sequence > 0
        || has_detached;
    let dns = transport.dns(sender);
    let signed = smime
        .as_ref()
        .filter(|(v, scope)| smime_role(v, scope, sender, true));
    if require_sender
        && (organizer.is_empty()
            || sender.is_empty()
            || sent_by.is_some_and(|s| equal(s, organizer))
            || (!dns && signed.is_none()))
    {
        return;
    }
    // The reducer applies one event or one occurrence per transaction.
    // Refuse the entire bundle before charging the recipient or writing a
    // master without its overrides. The delivered message remains available.
    if has_detached {
        return;
    }
    let accepts = |domain: &str| dns || signed.is_some_and(|(_, scope)| scope.covers(domain));
    if method == "CANCEL" {
        let mailbox = if recurrence.is_some() {
            let Some((id, _)) =
                crate::delivery::resolve_recipient_mailbox(pool_db, transport.to).await
            else {
                return;
            };
            Some(id)
        } else {
            None
        };
        let Ok(domains) = crate::worker_query(
            pool_db,
            "SELECT DISTINCT lower(d.name) FROM public.calendar_events ce \
             JOIN public.calendars c ON c.id=ce.calendar_id \
             JOIN public.mailboxes mb ON mb.id=c.mailbox_id JOIN public.domains d ON d.id=mb.domain_id \
             WHERE ce.uid=$1 AND lower(ce.organizer_email)=lower($2) AND ce.status<>'cancelled' \
               AND ($3::bigint IS NULL OR c.mailbox_id=$3)",
            &[(&event.uid, Type::TEXT), (&organizer, Type::TEXT), (&mailbox, Type::INT8)],
        ).await else {
            return;
        };
        for row in domains {
            let domain: String = row.get(0);
            if !accepts(&domain) {
                continue;
            }
            let _ = crate::worker_query(
                pool_db,
                "SELECT rust_smtp_imip_cancel($1,$2,$3,$4,$5,$6,$7::text::timestamptz)",
                &[
                    (&event.uid, Type::TEXT),
                    (&organizer, Type::TEXT),
                    (&sender, Type::TEXT),
                    (&event.sequence, Type::INT4),
                    (&domain, Type::TEXT),
                    (&mailbox, Type::INT8),
                    (&recurrence, Type::TEXT),
                ],
            )
            .await;
        }
        return;
    }
    let attendees = json!(event.attendees).to_string();
    // #544 (owner-approved security fix 2026-11-05): only an attendee that is the
    // owner of this delivery's envelope recipient may receive the event.
    let recipient = transport.to;
    let Ok(rows) = crate::worker_query(
        pool_db,
        "SELECT rust_smtp_imip_request_gate($1::jsonb,$2)::text",
        &[(&attendees, Type::TEXT), (&recipient, Type::TEXT)],
    )
    .await
    else {
        return;
    };
    let Some(context) = rows.first().and_then(|r| r.get::<_, Option<String>>(0)) else {
        return;
    };
    // Only the server-owned gate context can carry transport evidence.
    let Ok(mut context) = serde_json::from_str::<serde_json::Value>(&context) else {
        return;
    };
    if require_sender {
        let Some(domain) = context["domain"].as_str() else {
            return;
        };
        if !accepts(domain) {
            return;
        }
        context["authenticatedSender"] = json!(sender);
    }
    let context = context.to_string();
    let mut obj = json!({"uid":event.uid,"sequence":event.sequence,"title":event.title,"start":timestamp(event.start),"end":timestamp(event.end),"isAllDay":event.all_day,"timeZone":event.timezone,"status":"tentative"});
    for (name, value) in [
        ("description", event.description),
        ("location", event.location),
        ("recurrenceRule", event.rrule),
    ] {
        if !value.is_empty() {
            obj[name] = json!(value)
        }
    }
    // #325: preserve organizer, attendees, and EXDATE on iMIP REQUEST imports.
    if let Some(org) = event
        .migration
        .get("organizer_email")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        obj["organizerEmail"] = json!(org);
    }
    if let Some(org_name) = event
        .migration
        .get("organizer_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        obj["organizerName"] = json!(org_name);
    }
    if !event.attendees.is_empty() {
        obj["attendees"] = json!(event.attendees);
    }
    if !event.exdates.is_empty() {
        let exdates: Vec<String> = event
            .exdates
            .iter()
            .map(|&ts| timestamp(Some(ts)))
            .collect();
        obj["exdates"] = json!(exdates);
    }
    let obj = obj.to_string();
    let _ = crate::worker_query(
        pool_db,
        "SELECT rust_smtp_imip_request_apply($1::jsonb,$2::jsonb,$3::text::timestamptz)",
        &[
            (&context, Type::TEXT),
            (&obj, Type::TEXT),
            (&recurrence, Type::TEXT),
        ],
    )
    .await;
}
fn timestamp(value: Option<i64>) -> String {
    jiff::Timestamp::from_second(value.unwrap_or(-62_135_596_800))
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

struct CalendarPart {
    method: Vec<u8>,
    text: String,
}
impl CalendarPart {
    // RFC 5545 §3.7.2 requires the selected part's method to match its iTIP METHOD.
    fn matches_method(&self, method: &str) -> bool {
        !method.is_empty() && self.method.eq_ignore_ascii_case(method.as_bytes())
    }
}

/// #325: extract the raw `text/calendar` MIME part bytes before lossy UTF-8
/// conversion, decode Content-Transfer-Encoding and `charset=` (e.g. ISO-8859-1),
/// and return UTF-8 text for `parse_itip`. Uses `setjoin_mime::walk_parts` for
/// `multipart/*` so header ordering (e.g. CTE before Content-Type), base64 parts,
/// and trailing attachments/boundaries are handled strictly.
fn extract_calendar_utf8(raw: &[u8]) -> Option<CalendarPart> {
    let crlf = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let (hdr_end, sep_len) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (a, b) => a.or(b)?,
    };
    let top_headers = &raw[..hdr_end];
    let top_body = &raw[hdr_end + sep_len..];
    let top_ct = setjoin_mime::extract_header(top_headers, "Content-Type");
    let (top_media, params) = setjoin_mime::parse_media_type(&top_ct).ok()?;

    let calendar = |headers: &[u8], body: &[u8], ct: &[u8], method: Option<Vec<u8>>| {
        let method = method.filter(|m| !m.is_empty())?;
        let cte = setjoin_mime::extract_header(headers, "Content-Transfer-Encoding");
        let decoded = setjoin_mime::decode_transfer_encoding(body, &cte).ok()?;
        let text = String::from_utf8(setjoin_mime::decode_charset(&decoded, ct))
            .ok()
            .filter(|s| !s.contains('\0'))?;
        Some(CalendarPart { method, text })
    };
    if top_media.eq_ignore_ascii_case(b"text/calendar") {
        let method = params.get(b"method".as_slice()).cloned();
        return calendar(top_headers, top_body, &top_ct, method);
    }
    if top_media.to_ascii_lowercase().starts_with(b"multipart/") {
        let mut found = None;
        setjoin_mime::walk_parts(&top_ct, top_body, &mut |headers, body| {
            if found.is_some() {
                return;
            }
            let part_ct = setjoin_mime::extract_header(headers, "Content-Type");
            if let Ok((media, params)) = setjoin_mime::parse_media_type(&part_ct) {
                if media.eq_ignore_ascii_case(b"text/calendar") {
                    let method = params.get(b"method".as_slice()).cloned();
                    found = Some(calendar(headers, body, &part_ct, method));
                }
            }
        })
        .ok()?;
        return found.flatten();
    }
    None
}

enum Scope {
    None,
    Unrestricted,
    Domains(Vec<String>),
}
impl Scope {
    fn covers(&self, domain: &str) -> bool {
        if domain.is_empty() {
            return false;
        }
        match self {
            Self::None => false,
            Self::Unrestricted => true,
            Self::Domains(ds) => ds.iter().any(|d| equal(d, domain)),
        }
    }
}
fn smime_role(v: &super::smime::Verdict, scope: &Scope, role: &str, cancel: bool) -> bool {
    let role = role.trim_matches(['<', '>', ' ', '\t']);
    if role.is_empty() {
        return false;
    }
    // #325: match ANY SAN/subject email on the verified signer certificate,
    // not only the first SAN, so a valid second-SAN organizer/attendee succeeds.
    let candidates: &[String] = if !v.emails.is_empty() {
        &v.emails
    } else {
        std::slice::from_ref(&v.email)
    };
    candidates.iter().any(|candidate| {
        let trimmed = candidate.trim_matches(['<', '>', ' ', '\t']);
        equal(trimmed, role)
            && if cancel {
                !matches!(scope, Scope::None)
            } else {
                scope.covers(trimmed.rsplit_once('@').map_or("", |(_, d)| d))
            }
    })
}
async fn scope(pool_db: &WorkerPool, anchor: &[u8]) -> Scope {
    if anchor.is_empty() {
        return Scope::None;
    }
    let fp = setjoin_certificates::fingerprint(anchor);
    let Ok(rows) = crate::worker_query(
        pool_db,
        "SELECT coalesce(bool_or(t.domain_id IS NULL),false),coalesce(array_agg(DISTINCT lower(d.name)) FILTER(WHERE d.name IS NOT NULL),'{}') FROM smime_trust_anchors t LEFT JOIN domains d ON d.id=t.domain_id WHERE t.fingerprint=$1",
        &[(&fp, Type::TEXT)],
    )
    .await
    else {
        return Scope::None;
    };
    if rows[0].get::<_, bool>(0) {
        return Scope::Unrestricted;
    }
    let domains: Vec<String> = rows[0].get(1);
    if !domains.is_empty() {
        Scope::Domains(domains)
    } else if super::smime::bundled_anchor(anchor) {
        Scope::Unrestricted
    } else {
        Scope::None
    }
}

#[cfg(test)]
mod tests {
    use super::extract_calendar_utf8;

    #[test]
    fn calendar_method_must_be_declared_on_the_selected_part() {
        let missing = b"Subject: method=REQUEST\r\nContent-Type: text/calendar\r\n\r\n\
                        METHOD:REQUEST\r\n";
        assert!(extract_calendar_utf8(missing).is_none());
        let nested = b"Content-Type: multipart/mixed; boundary=b; method=REQUEST\r\n\r\n\
                       --b\r\nContent-Type: text/calendar\r\n\r\nMETHOD:REQUEST\r\n--b--\r\n";
        assert!(extract_calendar_utf8(nested).is_none());
    }

    #[test]
    fn calendar_method_is_case_insensitive_and_must_agree_with_itip() {
        let single = b"Content-Type: text/calendar; METHOD=\"reQuest\"\n\nMETHOD:REQUEST\n";
        let part = extract_calendar_utf8(single).unwrap();
        assert_eq!(part.text, "METHOD:REQUEST\n");
        assert!(part.matches_method("REQUEST"));
        assert!(!part.matches_method("CANCEL"));

        let nested = b"Content-Type: multipart/mixed; boundary=b; method=CANCEL\r\n\r\n\
                       --b\r\nContent-Type: text/calendar; method=REPLY\r\n\r\n\
                       METHOD:CANCEL\r\n--b--\r\n";
        let part = extract_calendar_utf8(nested).unwrap();
        assert!(part.matches_method("REPLY"));
        assert!(!part.matches_method("CANCEL"));
    }
}
