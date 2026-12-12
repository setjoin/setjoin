//! Pin the method sequence as well as python-caldav's interpretation of it.
use super::{BoxError, Driver, CAL};
use crate::{calendar_mail_checks::row, dav_live};
use serde_json::json;
use setjoin_conformance::check;

pub(super) async fn drive(driver: &Driver<'_>) -> Result<(), BoxError> {
    let (count, operations) = dav_live::drive("caldav", |index, step| async move {
        let collection = format!("/caldav/{CAL}/");
        let event = format!("{collection}cal4-client.ics");
        let principal = format!("/principals/{}", driver.a.user);
        let (method, path, depth, route, label) = match index {
            0 => ("PROPFIND", "/caldav/", Some("0"), "propfind", "principal"),
            1 => (
                "PROPFIND",
                principal.as_str(),
                Some("0"),
                "principal",
                "missing",
            ),
            2 => (
                "PROPFIND",
                collection.as_str(),
                Some("0"),
                "propfind",
                "name",
            ),
            3 => ("PUT", event.as_str(), None, "put", "client-create"),
            4 => ("GET", event.as_str(), None, "get", "client"),
            5 | 6 => ("REPORT", collection.as_str(), Some("1"), "query", "client"),
            7 => ("PUT", event.as_str(), None, "put", "client-update"),
            8 => ("DELETE", event.as_str(), None, "delete", "client"),
            _ => return Err("unexpected python-caldav request".into()),
        };
        if step.method != method || step.path != path {
            return Err("wrong client method or resource".into());
        }
        check::header(&step.headers, "depth", depth)?;
        check::header(&step.headers, "if-none-match", None)?;
        let prior = if index == 7 {
            let state = driver.snapshot().await?;
            let saved = row(&state["events"], "uid", &json!("cal4-client"))?;
            Some(format!(
                "\"{}\"",
                saved["etag"].as_str().ok_or("missing client ETag")?
            ))
        } else {
            None
        };
        check::header(&step.headers, "if-match", prior.as_deref())?;
        let raw = std::str::from_utf8(&step.body)?;
        let valid = match index {
            0 => raw.contains("current-user-principal"),
            1 => raw.contains("calendar-home-set"),
            2 => raw.contains("displayname"),
            3 | 7 => {
                raw.contains("UID:cal4-client\r\n")
                    && raw.contains(if index == 3 {
                        "SUMMARY:Real client round trip"
                    } else {
                        "SUMMARY:Real client updated"
                    })
            }
            5 | 6 => {
                raw.contains("calendar-query")
                    && raw.contains("calendar-data")
                    && raw.contains("getetag")
                    && raw.contains("cal4-client") == (index == 6)
            }
            _ => raw.is_empty(),
        };
        if !valid {
            return Err("unexpected python-caldav request content".into());
        }
        driver.exchange(&step, route, label, None).await
    })
    .await?;
    if count != 9 {
        return Err("incomplete python-caldav session".into());
    }
    // The unmounted principal endpoint returns 404. The second session
    // explicitly selects a known calendar and performs the full lifecycle.
    check::same(
        "python-caldav",
        &json!([
            ["discover-principal", "ok", null],
            ["discover-calendars", "NotFoundError", null],
            ["configured-calendar-name", "ok", null],
            ["create-event", "ok", null],
            ["fetch-event", "ok", null],
            ["query-events", "ok", 1],
            ["lookup-uid", "ok", null],
            ["update-event", "ok", null],
            ["delete-event", "ok", null]
        ]),
        &operations,
    )?;
    Ok(())
}
