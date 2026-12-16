//! vdirsyncer drives both vCard revisions and the read-only directory.
//! Also send the principal fallback and bare hrefs of older clients since
//! successful mounted discovery no longer asks the client to use them.
use super::{BoxError, Driver, RequestData, BOOK};
use crate::{calendar_mail_checks::row, dav_live};
use serde_json::json;
use setjoin_conformance::check;

async fn fallback(driver: &Driver<'_>) -> Result<(), BoxError> {
    let headers = [
        ("depth", "0".to_owned()),
        ("content-type", "application/xml; charset=UTF-8".to_owned()),
        ("user-agent", "vdirsyncer/0.20.0".to_owned()),
    ];
    let lookup="\n        <propfind xmlns=\"DAV:\">\n            <prop>\n                <current-user-principal />\n            </prop>\n        </propfind>\n        ";
    let principal = RequestData::new("PROPFIND", "/carddav/", lookup, &headers)?;
    driver
        .exchange(&principal, "propfind", "principal", None)
        .await?;
    let lookup="\n    <propfind xmlns=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:carddav\">\n        <prop>\n            <c:addressbook-home-set />\n        </prop>\n    </propfind>\n    ";
    let home = RequestData::new(
        "PROPFIND",
        &format!("/principals/{}/", driver.a.user),
        lookup,
        &headers,
    )?;
    driver.exchange(&home, "principal", "missing", None).await?;
    Ok(())
}
pub(super) async fn drive(driver: &Driver<'_>) -> Result<(), BoxError> {
    let (count, operations) = dav_live::drive("carddav", |index, step| async move {
        let book = format!("/carddav/{BOOK}/");
        let (version, label) = if index < 9 {
            ("3", "client-v3")
        } else {
            ("4", "client-v4")
        };
        let uid = format!("cal5-client-v{version}");
        let href = format!("{book}{uid}.vcf");
        let body = std::str::from_utf8(&step.body)?;
        let first = format!("<href>/carddav/gal/u{}.vcf</href>", driver.a.user);
        let second = format!("<href>/carddav/gal/u{}.vcf</href>", driver.b.user);
        let (method, path, depth, route, label) = match index {
            0 => ("PROPFIND", "/carddav/", Some("1"), "propfind", "discovery"),
            1 | 9 => ("PROPFIND", book.as_str(), Some("0"), "propfind", "name"),
            2 | 10 => ("PUT", href.as_str(), None, "put", label),
            3 | 5 | 11 | 13 => ("REPORT", book.as_str(), None, "multiget", label),
            4 | 12 => ("PROPFIND", book.as_str(), Some("1"), "propfind", label),
            6 | 14 => ("PUT", href.as_str(), None, "put-update", label),
            7 | 15 => ("DELETE", href.as_str(), None, "delete", label),
            8 | 16 => (
                "PROPFIND",
                book.as_str(),
                Some("1"),
                "propfind",
                "client-empty",
            ),
            17 => (
                "PROPFIND",
                "/carddav/gal/",
                Some("1"),
                "gal-propfind",
                "client-list",
            ),
            18 => {
                // get_multi deduplicates a set. Check that both members
                // return in exactly the order requested in this session.
                let a = body.find(&first).ok_or("missing owner href")?;
                let b = body.find(&second).ok_or("missing other directory member")?;
                (
                    "REPORT",
                    "/carddav/gal/",
                    None,
                    "gal-multiget",
                    if a < b {
                        "client-multi"
                    } else {
                        "client-reverse"
                    },
                )
            }
            19 => (
                "PUT",
                "/carddav/gal/cal5-client-forbidden.vcf",
                None,
                "gal-put",
                "client",
            ),
            _ => return Err("unexpected vdirsyncer request".into()),
        };
        if step.method != method || step.path != path {
            return Err("wrong client method or resource".into());
        }
        check::header(&step.headers, "depth", depth)?;
        check::header(
            &step.headers,
            "if-none-match",
            matches!(index, 2 | 10 | 19).then_some("*"),
        )?;
        let prior = if matches!(index, 6 | 7 | 14 | 15) {
            let state = driver.snapshot().await?;
            let saved = row(&state["contacts"], "addressbook_id", &json!(BOOK))?;
            Some(format!(
                "\"{}\"",
                saved["etag"].as_str().ok_or("missing client ETag")?
            ))
        } else {
            None
        };
        check::header(&step.headers, "if-match", prior.as_deref())?;
        let valid=match index{
            0=>body.contains("resourcetype"),
            1|9=>body.contains("displayname"),
            2|6|10|14=>{
                let title=if matches!(index,2|10){"Real client round trip"}else{"Real client updated"};
                body==format!("BEGIN:VCARD\r\nVERSION:{version}.0\r\nUID:{uid}\r\nFN:{title}\r\nN:Client;Alice;;;\r\nEMAIL;TYPE=WORK:alice@example.test\r\nEND:VCARD\r\n")
            }
            3|5|11|13=>body.contains("addressbook-multiget")&&body.contains("address-data")&&body.contains("getetag")&&body.contains(&format!("<href>{href}</href>")),
            7|15=>body.is_empty(),
            18=>body.matches("<href>").count()==2&&body.contains("addressbook-multiget")&&body.contains("address-data")&&body.contains("getetag"),
            19=>body=="BEGIN:VCARD\r\nVERSION:3.0\r\nUID:cal5-client-forbidden\r\nFN:Forbidden\r\nEND:VCARD\r\n",
            _=>body.contains("resourcetype")&&body.contains("getcontenttype")&&body.contains("getetag"),
        };
        if !valid {
            return Err("unexpected vdirsyncer request content".into());
        }
        let reply = driver.exchange(&step, route, label, None).await?;
        if index == 0 {
            fallback(driver).await?;
        }
        if matches!(index, 5 | 13 | 18) {
            let body = body
                .replace(&format!("{second}\n{first}"), &format!("{first}\n{second}"))
                .replace("<href>/carddav/", "<href>/");
            let mut bare = RequestData {
                method: step.method,
                path: step.path,
                headers: step.headers,
                body: body.into(),
            };
            bare.headers.remove("content-length");
            driver
                .exchange(
                    &bare,
                    route,
                    if index == 18 { "client-multi" } else { label },
                    None,
                )
                .await?;
        }
        Ok(reply)
    }).await?;
    if count != 20 {
        return Err("incomplete vdirsyncer session".into());
    }
    let mut wanted = vec![json!(["discovery", "discover-addressbooks", "ok", 2])];
    for phase in ["configured-vcard-3.0", "configured-vcard-4.0"] {
        for (name, items) in [
            ("addressbook-name", None),
            ("create-contact", None),
            ("get-returned-href", None),
            ("list-contacts", Some(1)),
            ("get-listed-contacts", Some(1)),
            ("update-contact", None),
            ("delete-contact", None),
            ("empty-after-delete", Some(0)),
        ] {
            wanted.push(json!([phase, name, "ok", items]));
        }
    }
    wanted.extend([
        json!(["configured-gal", "list-directory", "ok", 2]),
        json!(["configured-gal", "read-directory", "ok", 2]),
        json!([
            "configured-gal",
            "directory-is-read-only",
            "ClientResponseError",
            null
        ]),
    ]);
    check::same("vdirsyncer", &json!(wanted), &operations)?;
    Ok(())
}
