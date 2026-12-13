//! Calendar contacts. Check both address books and every client-visible delta after each request.
use crate::calendar_mail_checks::{
    audit_id, clock, increment, row, scoped, Receipts, Reply, Window,
};
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{contacts::ContactsRoute, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, PartialEq, Eq)]
enum Caller {
    A,
    B,
}

const BOUNDARY: &str = "cal2boundary7f3a";
const BOOK_A: i64 = 971001;
const BOOK_B: i64 = 971002;
const CONTACT_1: i64 = 972001;
const CONTACT_2: i64 = 972002;
const CONTACT_B: i64 = 972003;

struct Spec {
    method: &'static str,
    path: String,
    query: String,
    content_type: String,
    body: String,
    caller: Caller,
    wanted: u16,
    first: bool,
    seed: &'static str,
}

fn part(name: &str, filename: Option<&str>, content: &str) -> String {
    let file = filename
        .map(|f| format!("; filename=\"{f}\""))
        .unwrap_or_default();
    format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n{content}\r\n")
}
fn form(parts: &[String]) -> String {
    format!("{}--{BOUNDARY}--\r\n", parts.concat())
}
fn upload(book: Option<i64>, file: Option<&str>, extra: &[(&str, &str)]) -> String {
    let mut parts = vec![];
    if let Some(b) = book {
        parts.push(part("addressBookId", None, &b.to_string()));
    }
    for (k, v) in extra {
        parts.push(part(k, None, v));
    }
    if let Some(f) = file {
        parts.push(part("file", Some("contacts.csv"), f));
    }
    form(&parts)
}

const CSV: &str = "First Name,Last Name,E-mail Address,Company,Mobile Phone,Notes\nDana,Import,dana@imp.test,Imp Co,+200,note one\nEli,Import,ELI@imp.test,,,\n";
const CSV_CHANGED: &str = "First Name,Last Name,E-mail Address,Company,Mobile Phone,Notes\nDana,Import,dana@imp.test,Changed Co,+201,note two\n";

fn vcf(uid: &str, name: &str, extra: &str) -> String {
    format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{name}\r\nN:Card;{name};;;\r\nEMAIL;TYPE=work:{uid}@v.test\r\nTEL;TYPE=cell:+300\r\nORG:Vcorp\r\nTITLE:Boss\r\nNOTE:hello\\, world\r\nADR;TYPE=home:;;1 Rd;City;ST;999;Land\r\nURL:https://v.test\r\n{extra}END:VCARD\r\n")
}

fn spec(route: &str, label: &str) -> Spec {
    let mut s = Spec {
        method: "POST",
        path: String::new(),
        query: String::new(),
        content_type: format!("multipart/form-data; boundary={BOUNDARY}"),
        body: String::new(),
        caller: Caller::A,
        wanted: 200,
        first: false,
        seed: "",
    };
    let two = format!(
        "{}{}",
        vcf("cal2-v1", "Vera", ""),
        vcf("cal2-v2", "Walt", "")
    );
    match route {
        "csv-preview" => {
            s.path = "/api/contacts/import/csv/preview".into();
            s.body = upload(None, Some(CSV), &[]);
            match label {
                "cross-tenant" => s.caller = Caller::B,
                "invalid-input" => {
                    s.content_type = "application/json".into();
                    s.body = "{}".into();
                    s.wanted = 400;
                }
                "missing-file" => {
                    s.body = upload(Some(BOOK_A), None, &[]);
                    s.wanted = 400;
                }
                "empty" => {
                    s.body = upload(None, Some("  \n"), &[]);
                    s.wanted = 400;
                }
                "bad-header" => {
                    s.body = upload(None, Some("a,b\"c\n1,2\n"), &[]);
                    s.wanted = 400;
                }
                "bad-row" => s.body = upload(None, Some("Name,Email\nx,y\nbad\"quote,z\n"), &[]),
                "header-only" => s.body = upload(None, Some("Name,Email\n"), &[]),
                "bad-query" => {
                    s.query = "?x=%zz".into();
                    s.wanted = 400;
                }
                "wrong-method" => {
                    s.method = "GET";
                    s.body = String::new();
                    s.wanted = 404;
                }
                _ => {}
            }
        }
        "csv-import" => {
            s.path = "/api/contacts/import/csv".into();
            s.body = upload(Some(BOOK_A), Some(CSV), &[]);
            match label {
                "repeat" => s.first = true,
                "cross-tenant" => {
                    s.body = upload(Some(BOOK_B), Some(CSV), &[]);
                    s.wanted = 403;
                }
                "invalid-input" => {
                    s.content_type = "application/json".into();
                    s.body = "{}".into();
                    s.wanted = 400;
                }
                "missing-file" => {
                    s.body = upload(Some(BOOK_A), None, &[]);
                    s.wanted = 400;
                }
                "bad-book" => {
                    s.body = form(&[
                        part("addressBookId", None, "abc"),
                        part("file", Some("c.csv"), CSV),
                    ]);
                    s.wanted = 400;
                }
                "no-book" => {
                    s.body = upload(None, Some(CSV), &[]);
                    s.wanted = 400;
                }
                "unknown-book" => {
                    s.body = upload(Some(999999), Some(CSV), &[]);
                    s.wanted = 403;
                }
                "bad-dialect" => {
                    s.body = upload(Some(BOOK_A), Some(CSV), &[("dialect", "excel")]);
                    s.wanted = 400;
                }
                "bad-mapping" => {
                    s.body = upload(Some(BOOK_A), Some(CSV), &[("mapping", "{\"email\":\"x\"}")]);
                    s.wanted = 400;
                }
                "duplicate-file" => {
                    s.body = form(&[
                        part("addressBookId", None, &BOOK_A.to_string()),
                        part("file", Some("a.csv"), CSV),
                        part("file", Some("b.csv"), CSV_CHANGED),
                    ]);
                    s.wanted = 400;
                }
                "duplicate-field" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some(CSV),
                        &[("strategy", "skip"), ("strategy", "overwrite")],
                    );
                    s.wanted = 400;
                }
                "invalid-utf8" => s.wanted = 400,
                "explicit-mapping" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some("a,b,c\nDana,Import,mapped@imp.test\n"),
                        &[("mapping", "{\"email\":2,\"firstName\":0,\"lastName\":1}")],
                    );
                }
                "mapping" => {
                    s.wanted = 400;
                    s.body = upload(
                        Some(BOOK_A),
                        Some("a,b,c\nDana,Import,mapped@imp.test\n"),
                        &[("mapping", "{\"Email\":2,\"firstname\":0,\"lastName\":1}")],
                    )
                }
                "skip" => {
                    s.first = true;
                    s.body = upload(Some(BOOK_A), Some(CSV), &[("strategy", "skip")]);
                }
                "overwrite" => {
                    s.first = true;
                    s.body = upload(
                        Some(BOOK_A),
                        Some(CSV_CHANGED),
                        &[("strategy", "overwrite")],
                    );
                }
                "setjoin-dialect" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some("Display Name,E-mail Address,Notes\n'=SUM(1),sj@imp.test,'+123\n"),
                        &[("dialect", "setjoin")],
                    )
                }
                "parse-error" => s.body = upload(Some(BOOK_A), Some("a,b\nx\"y,z\n"), &[]),
                "empty" => s.body = upload(Some(BOOK_A), Some(""), &[]),
                "blank-email" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some("Name,Email\nNo Mail,\nHas Mail,hm@imp.test\nShort\n"),
                        &[],
                    )
                }
                "no-email-column" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some("Name,Notes\nOnly Name,n1\n,orphan\n"),
                        &[],
                    )
                }
                "query-wins" => {
                    s.query = format!("?addressBookId={BOOK_A}");
                    s.body = upload(Some(BOOK_B), Some(CSV), &[]);
                }
                "nul-cell" => {
                    s.body = upload(
                        Some(BOOK_A),
                        Some("Name,Email,Notes\nNul,nul@imp.test,a\u{0}b\n"),
                        &[],
                    )
                }
                _ => {}
            }
        }
        "vcf-import" => {
            s.path = "/api/contacts/import/vcf".into();
            let file = |text: &str, extra: &[(&str, &str)]| {
                let mut parts = vec![part("addressBookId", None, &BOOK_A.to_string())];
                for (k, v) in extra {
                    parts.push(part(k, None, v));
                }
                parts.push(part("file", Some("c.vcf"), text));
                form(&parts)
            };
            s.body = file(&two, &[]);
            match label {
                "repeat" => s.first = true,
                "cross-tenant" => {
                    s.body = upload(Some(BOOK_B), Some(&two), &[]);
                    s.wanted = 403;
                }
                "invalid-input" => {
                    s.content_type = "text/plain".into();
                    s.body = "x".into();
                    s.wanted = 400;
                }
                "missing-uid" => {
                    s.body = file(
                        &format!(
                            "{}BEGIN:VCARD\r\nFN:No Uid\r\nEND:VCARD\r\n",
                            vcf("cal2-v3", "Xena", "")
                        ),
                        &[],
                    )
                }
                "rename" => {
                    s.first = true;
                    s.body = file(&two, &[("strategy", "rename")]);
                }
                "overwrite" => {
                    s.first = true;
                    s.body = file(&two, &[("strategy", "overwrite")]);
                }
                "skip" => {
                    s.first = true;
                    s.body = file(&two, &[("strategy", "skip")]);
                }
                "dates" => {
                    s.body = file(
                        &vcf(
                            "cal2-v4",
                            "Yuri",
                            "BDAY:19900203\r\nANNIVERSARY:20100405\r\n",
                        ),
                        &[],
                    )
                }
                "bad-date" => s.body = file(&vcf("cal2-v5", "Zed", "BDAY:00000101\r\n"), &[]),
                _ => {}
            }
        }
        "csv-export" => {
            s.method = "GET";
            s.path = "/api/contacts/export/csv".into();
            s.query = format!("?addressBookId={BOOK_A}");
            s.content_type = String::new();
            match label {
                "cross-tenant" => {
                    s.query = format!("?addressBookId={BOOK_B}");
                    s.wanted = 403;
                }
                "invalid-input" => {
                    s.query = "?addressBookId=0".into();
                    s.wanted = 400;
                }
                "empty-book" => s.seed = "empty-book",
                "bad-json" => {
                    s.seed = "bad-json";
                    s.wanted = 500;
                }
                "wrong-method" => {
                    s.method = "POST";
                    s.wanted = 404;
                }
                _ => {}
            }
        }
        "vcf-export" => {
            s.method = "GET";
            s.path = "/api/contacts/export/vcf".into();
            s.query = format!("?addressBookId={BOOK_A}");
            s.content_type = String::new();
            match label {
                "cross-tenant" => {
                    s.query = format!("?addressBookId={BOOK_B}");
                    s.wanted = 403;
                }
                "invalid-input" => {
                    s.query = String::new();
                    s.wanted = 400;
                }
                "contact" => s.query = format!("?contactId={CONTACT_1}"),
                "contact-foreign" => {
                    s.query = format!("?contactId={CONTACT_B}");
                    s.wanted = 403;
                }
                "contact-missing" => {
                    s.query = "?contactId=999999".into();
                    s.wanted = 403;
                }
                "bad-contact" => {
                    s.query = "?contactId=-4".into();
                    s.wanted = 400;
                }
                "bad-json" => {
                    s.seed = "bad-json";
                    s.wanted = 500;
                }
                "long-line" => s.seed = "long-line",
                _ => {}
            }
        }
        other => panic!("unknown contacts route {other}"),
    }
    s
}

const REQUEST_ID: &str = "contact-import-export";

async fn snapshot(c: &tokio_postgres::Client, boxes: &[i64]) -> Result<Value, BoxError> {
    Ok(json!({
        "contacts": scoped(c,"SELECT to_jsonb(c)::text FROM contacts c JOIN addressbooks b ON b.id=c.addressbook_id WHERE b.mailbox_id=ANY($1) ORDER BY c.id",boxes).await?,
        "books": scoped(c,"SELECT to_jsonb(b)::text FROM addressbooks b WHERE mailbox_id=ANY($1) ORDER BY id",boxes).await?,
        "journal": scoped(c,"SELECT to_jsonb(j)::text FROM jmap_changes_journal j WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype,state_seq,entity_id",boxes).await?,
        "states": scoped(c,"SELECT to_jsonb(s)::text FROM jmap_entity_state s WHERE mailbox_id=ANY($1) ORDER BY mailbox_id,datatype",boxes).await?,
    }))
}

fn refusal(route: &str, label: &str) -> Result<&'static str, BoxError> {
    Ok(match (route, label) {
        (_, "wrong-method") => "not found",
        ("csv-preview", "empty") => "empty csv",
        ("csv-preview", "bad-header") => "could not parse csv header",
        ("csv-import", "bad-mapping" | "mapping") => "invalid mapping",
        ("csv-import", "bad-dialect") => "invalid dialect",
        ("csv-export" | "vcf-export", "bad-json") => "export failed",
        ("csv-export" | "vcf-export", "invalid-input") | (_, "bad-book" | "no-book") => {
            "invalid addressBookId"
        }
        ("vcf-export", "bad-contact") => "invalid contactId",
        ("vcf-export", "contact-foreign" | "contact-missing") => "contact not found",
        (_, "cross-tenant" | "unknown-book") => "address book not found",
        (_, "missing-file") => "missing file",
        (_, "bad-query") => "invalid URL encoding",
        (_, "invalid-input" | "invalid-utf8" | "duplicate-file" | "duplicate-field") => {
            "invalid upload"
        }
        _ => return Err("unclassified contacts error".into()),
    })
}

fn preview(label: &str) -> Result<Value, BoxError> {
    Ok(match label {
        "bad-row" | "header-only" => json!({
            "headers":["Name","Email"],
            "mapping":{"fullName":0,"firstName":-1,"lastName":-1,"email":1,"company":-1,"jobTitle":-1,"phone":-1,"notes":-1},
            "sample": if label=="bad-row" {Value::Null} else {json!([])}
        }),
        "success" | "cross-tenant" => json!({
            "headers":["First Name","Last Name","E-mail Address","Company","Mobile Phone","Notes"],
            "mapping":{"fullName":-1,"firstName":0,"lastName":1,"email":2,"company":3,"jobTitle":-1,"phone":4,"notes":5},
            "sample":[["Dana","Import","dana@imp.test","Imp Co","+200","note one"], ["Eli","Import","ELI@imp.test","","",""]]
        }),
        _ => return Err("missing preview expectation".into()),
    })
}

fn export(reply: &Reply, route: &str, label: &str, before: &Value) -> Result<(), BoxError> {
    let (kind, filename, mut body) = match route {
        "csv-export" => {
            let mut csv=String::from("First Name,Last Name,Display Name,E-mail Address,Company,Job Title,Mobile Phone,Notes\n");
            match label {
                "success"=>csv.push_str("Alice,Seed,Alice Seed,alice@seed.test,'=Evil Corp,Engineer,'+100,\"line1\nline2, with comma\"\nBob,Seed,Bob Seed,bob@seed.test,,,'+101,\n"),
                "empty-book"=>{},
                _=>return Err("missing CSV export expectation".into())
            }
            ("text/csv; charset=utf-8", "contacts.csv", csv)
        }
        "vcf-export" => (
            "text/vcard; charset=utf-8",
            if label == "contact" {
                "alice-seed.vcf"
            } else {
                "contacts.vcf"
            },
            String::new(),
        ),
        _ => return Err("unknown export".into()),
    };
    if route == "vcf-export" {
        let mut card = |uid: &str,
                        name: &str,
                        properties: &str,
                        links: &str|
         -> Result<(), BoxError> {
            let contact = row(&before["contacts"], "vcard_uid", &json!(uid))?;
            let stamp: jiff::Timestamp = contact["updated_at"]
                .as_str()
                .ok_or("missing revision")?
                .parse()?;
            let rev = stamp.strftime("%Y%m%dT%H%M%SZ");
            let (first, last) = if uid == "cal2-long" {
                ("", "")
            } else {
                name.split_once(' ').ok_or("expected first and last name")?
            };
            body.push_str(&format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{name}\r\nN:{last};{first};;;\r\n{properties}KIND:individual\r\nPRODID:-//Mailserver//CardDAV//EN\r\n{links}REV:{rev}\r\nEND:VCARD\r\n"));
            Ok(())
        };
        card("cal2-seed-1","Alice Seed","ORG:=Evil Corp\r\nTITLE:Engineer\r\nROLE:Sales\r\nNOTE:line1\\nline2\\, with comma\r\nBDAY:19900203\r\n",
        "EMAIL;TYPE=work:alice@seed.test\r\nTEL;TYPE=work:+100\r\nADR;TYPE=home:\\;\\;1 Main St\\;Town\\;R\\;123\\;X\r\nURL;TYPE=work:https://seed.test\r\nCATEGORIES:friends\\,work\r\n")?;
        if label != "contact" {
            card(
                "cal2-seed-2",
                "Bob Seed",
                "",
                "EMAIL;TYPE=home:bob@seed.test\r\nTEL;TYPE=home:+101\r\n",
            )?;
        }
        if label == "long-line" {
            let e = "\u{e9}";
            card(
                "cal2-long",
                "Long Line",
                &format!(
                    "NOTE:{}\r\n {}\r\n {}\r\n",
                    e.repeat(35),
                    e.repeat(37),
                    e.repeat(28)
                ),
                "",
            )?;
        }
    }
    let disposition = format!("attachment; filename=\"{filename}\"");
    reply.api(
        REQUEST_ID,
        200,
        Some(kind),
        &[("content-disposition", &disposition)],
    )?;
    if reply.body != body {
        return Err("contact export bytes differ".into());
    }
    Ok(())
}

struct Import {
    contacts: Vec<Value>,
    skipped: usize,
    errors: Value,
}

fn contact(uid: &str, display: &str, first: &str, last: &str, mail: &str) -> Value {
    let emails = if mail.is_empty() {
        json!([])
    } else {
        json!([{"type":"work","address":mail}])
    };
    json!({"addressbook_id":BOOK_A,"vcard_uid":uid,"display_name":display,"first_name":first,"last_name":last,
        "company":"","job_title":"","department":null,"emails":emails,"phones":[],"addresses":[],"urls":[],
        "instant_msgs":[],"notes":"","birthday":null,"anniversary":null,"avatar_sha256":null,"categories":[],
        "etag":"","jmap_state":0})
}

fn csv(display: &str, first: &str, last: &str, mail: &str) -> Value {
    use sha2::{Digest, Sha256};
    let (key, value) = if mail.is_empty() {
        ("name", display)
    } else {
        ("email", mail)
    };
    let identity = format!(
        "setjoin-csv-contact-v1\0{BOOK_A}\0{key}\0{}",
        value.to_ascii_lowercase()
    );
    let uid = format!("csv-{:x}", Sha256::digest(identity.as_bytes()));
    contact(&uid, display, first, last, mail)
}

fn vcard(uid: &str, name: &str, rename: bool) -> Value {
    let suffix = if rename { "-migrated" } else { "" };
    let mut r = contact(
        &format!("{uid}{suffix}"),
        name,
        name,
        "Card",
        &format!("{uid}@v.test"),
    );
    r["company"] = json!("Vcorp");
    r["job_title"] = json!("Boss");
    r["notes"] = json!("hello, world");
    r["phones"] = json!([{"type":"cell","number":"+300"}]);
    r["urls"] = json!([{"type":"other","url":"https://v.test"}]);
    r["addresses"] = json!([{"type":"home","street":"1 Rd","city":"City","region":"ST","code":"999","country":"Land"}]);
    r
}

fn import(route: &str, label: &str, repeated: bool) -> Result<Import, BoxError> {
    let mut skipped = 0;
    let mut errors = Value::Null;
    let contacts = match (route, label, repeated) {
        (_, "skip", true) => {
            skipped = 2;
            vec![]
        }
        ("csv-import", "repeat", true) => {
            errors = json!(["row 2: database error", "row 3: database error"]);
            vec![]
        }
        ("vcf-import", "repeat", true) => {
            errors = json!([
                "contact cal2-v1: database error",
                "contact cal2-v2: database error"
            ]);
            vec![]
        }
        ("csv-import", "success" | "repeat" | "skip" | "query-wins" | "overwrite", _) => {
            let changed = label == "overwrite";
            let mut dana = csv("Dana Import", "Dana", "Import", "dana@imp.test");
            let (company, phone, note) = if changed {
                ("Changed Co", "+201", "note two")
            } else {
                ("Imp Co", "+200", "note one")
            };
            dana["company"] = json!(company);
            dana["phones"] = json!([{"type":"work","number":phone}]);
            dana["notes"] = json!(note);
            if changed {
                vec![dana]
            } else {
                vec![dana, csv("Eli Import", "Eli", "Import", "ELI@imp.test")]
            }
        }
        ("csv-import", "explicit-mapping", _) => {
            vec![csv("Dana Import", "Dana", "Import", "mapped@imp.test")]
        }
        ("csv-import", "setjoin-dialect", _) => {
            let mut item = csv("=SUM(1)", "", "", "sj@imp.test");
            item["notes"] = json!("+123");
            vec![item]
        }
        ("csv-import", "parse-error", _) => {
            errors =
                json!(["csv parse: parse error on line 2, column 2: bare \" in non-quoted-field"]);
            vec![]
        }
        ("csv-import", "empty", _) => {
            errors = json!(["empty csv"]);
            vec![]
        }
        ("csv-import", "blank-email", _) => {
            skipped = 1;
            vec![
                csv("Has Mail", "", "", "hm@imp.test"),
                csv("Short", "", "", ""),
            ]
        }
        ("csv-import", "no-email-column", _) => {
            skipped = 1;
            let mut item = csv("Only Name", "", "", "");
            item["notes"] = json!("n1");
            vec![item]
        }
        ("csv-import", "nul-cell", _) => {
            errors = json!(["row 2: database error"]);
            vec![]
        }
        ("vcf-import", "success" | "repeat" | "skip" | "rename" | "overwrite", _) => {
            let rename = label == "rename" && repeated;
            vec![
                vcard("cal2-v1", "Vera", rename),
                vcard("cal2-v2", "Walt", rename),
            ]
        }
        ("vcf-import", "dates", _) => {
            let mut item = vcard("cal2-v4", "Yuri", false);
            item["birthday"] = json!("1990-02-03");
            item["anniversary"] = json!("2010-04-05");
            vec![item]
        }
        ("vcf-import", "missing-uid", _) => {
            errors = json!(["vcard parse: missing UID"]);
            vec![vcard("cal2-v3", "Xena", false)]
        }
        ("vcf-import", "bad-date", _) => {
            errors = json!(["contact cal2-v5: database error"]);
            vec![]
        }
        _ => return Err("missing contacts import expectation".into()),
    };
    Ok(Import {
        contacts,
        skipped,
        errors,
    })
}

fn journal(
    expected: &mut Value,
    after: &Value,
    window: &Window,
    mailbox: i64,
    contact: Option<&Value>,
    op: &str,
) -> Result<(), BoxError> {
    let (datatype, id, book, uid) = if let Some(c) = contact {
        (
            "ContactCard",
            c["id"].clone(),
            json!(BOOK_A),
            c["vcard_uid"].clone(),
        )
    } else {
        ("AddressBook", json!(BOOK_A), Value::Null, Value::Null)
    };
    let state = expected["states"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["mailbox_id"] == mailbox && r["datatype"] == datatype)
        .ok_or("missing seed state")?;
    let seq = increment(&mut state["seq"])?;
    let event = after["journal"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["mailbox_id"] == mailbox && r["datatype"] == datatype && r["state_seq"] == seq)
        .ok_or_else(|| format!("missing {datatype} event"))?;
    let created = window.stamp(&event["created_at"])?;
    if op != "destroyed" && contact.is_some_and(|r| r["updated_at"] != created) {
        return Err("contact row and journal entry were not committed together".into());
    }
    expected["journal"].as_array_mut().unwrap().push(json!({
        "mailbox_id":mailbox,"datatype":datatype,"state_seq":seq,"entity_id":id,"op":op,
        "collection_id":book,"resource_uid":uid,"created_at":created,"imap_uid":null
    }));
    Ok(())
}

fn apply(
    expected: &mut Value,
    after: &Value,
    window: &Window,
    mailbox: i64,
    imported: Vec<Value>,
    overwrite: Option<&str>,
) -> Result<(), BoxError> {
    for mut change in imported {
        let saved = row(&after["contacts"], "vcard_uid", &change["vcard_uid"])?;
        let id = saved["id"]
            .as_i64()
            .filter(|i| *i > 980000)
            .ok_or("invalid generated contact id")?;
        change["id"] = json!(id);
        change["updated_at"] = window.stamp(&saved["updated_at"])?;
        let mut op = "created";
        if let Some(route) = overwrite {
            let rows = expected["contacts"].as_array_mut().unwrap();
            let index = rows
                .iter()
                .position(|r| {
                    r["vcard_uid"] == change["vcard_uid"] && r["addressbook_id"] == BOOK_A
                })
                .ok_or("overwrite did not name an existing contact")?;
            let prior = rows.remove(index);
            if route == "csv-import" {
                if prior["id"] != id
                    || prior["etag"] == saved["etag"]
                    || saved["etag"]
                        .as_str()
                        .is_none_or(|s| s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err("upsert lost identity or did not regenerate the etag".into());
                }
                op = "updated";
                change["created_at"] = prior["created_at"].clone();
                change["etag"] = saved["etag"].clone();
            } else {
                if prior["id"] == id {
                    return Err("VCF overwrite must replace the contact".into());
                }
                journal(expected, after, window, mailbox, Some(&prior), "destroyed")?;
            }
        }
        if op == "created" {
            change["created_at"] = change["updated_at"].clone();
        }
        journal(expected, after, window, mailbox, Some(&change), op)?;
        expected["contacts"].as_array_mut().unwrap().push(change);
    }
    increment(&mut check::row_mut(&mut expected["books"], "id", &json!(BOOK_A))?["jmap_state"])?;
    journal(expected, after, window, mailbox, None, "updated")?;
    expected["contacts"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|r| r["id"].as_i64());
    expected["journal"].as_array_mut().unwrap().sort_by(|a, b| {
        let key = |r: &Value| {
            (
                r["mailbox_id"].as_i64(),
                r["datatype"].to_string(),
                r["state_seq"].as_i64(),
                r["entity_id"].as_i64(),
            )
        };
        key(a).cmp(&key(b))
    });
    Ok(())
}
pub async fn run(route: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(route, label).await
}

async fn run_inner(route: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("cal2-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "cal2-owner").await?;
    let b = fixture::account(&owner, "cal2-other").await?;
    for sequence in ["addressbooks", "contacts"] {
        owner.batch_execute(&format!("SELECT setval(pg_get_serial_sequence('{sequence}','id'), greatest(980000, (SELECT last_value FROM {sequence}_id_seq)))")).await?;
    }
    owner.batch_execute(&format!(
        "DELETE FROM addressbooks WHERE id IN ({BOOK_A},{BOOK_B}) OR mailbox_id IN ({},{});\
         INSERT INTO addressbooks(id,mailbox_id,name,is_default) VALUES({BOOK_A},{},'cal2-a-book',true),({BOOK_B},{},'cal2-b-book',true)",
        a.mailbox, b.mailbox, a.mailbox, b.mailbox
    )).await?;
    owner.batch_execute(&format!(
        "INSERT INTO contacts(id,addressbook_id,vcard_uid,display_name,first_name,last_name,company,job_title,department,emails,phones,addresses,urls,notes,categories,birthday) VALUES\
         ({CONTACT_1},{BOOK_A},'cal2-seed-1','Alice Seed','Alice','Seed','=Evil Corp','Engineer','Sales','[{{\"type\":\"work\",\"address\":\"alice@seed.test\"}}]','[{{\"type\":\"work\",\"number\":\"+100\"}}]','[{{\"type\":\"home\",\"street\":\"1 Main St\",\"city\":\"Town\",\"region\":\"R\",\"code\":\"123\",\"country\":\"X\"}}]','[{{\"type\":\"work\",\"value\":\"https://seed.test\"}}]','line1\nline2, with comma','{{friends,work}}','1990-02-03'),\
         ({CONTACT_2},{BOOK_A},'cal2-seed-2','Bob Seed','Bob','Seed',NULL,NULL,NULL,'[{{\"type\":\"home\",\"value\":\"bob@seed.test\"}}]','[{{\"type\":\"home\",\"value\":\"+101\"}}]','[]','[]',NULL,'{{}}',NULL),\
         ({CONTACT_B},{BOOK_B},'cal2-other-1','Carol Other','Carol','Other',NULL,NULL,NULL,'[]','[]','[]','[]',NULL,'{{}}',NULL)"
    )).await?;
    let spec = spec(route, label);
    match spec.seed {
        "empty-book" => {
            owner
                .batch_execute(&format!(
                    "DELETE FROM contacts WHERE addressbook_id={BOOK_A}"
                ))
                .await?;
        }
        "bad-json" => {
            owner.batch_execute(&format!("INSERT INTO contacts(addressbook_id,vcard_uid,display_name,emails) VALUES({BOOK_A},'cal2-badjson','Zed Bad','[1]')")).await?;
        }
        "long-line" => {
            owner.batch_execute(&format!("INSERT INTO contacts(addressbook_id,vcard_uid,display_name,notes) VALUES({BOOK_A},'cal2-long','Long Line','{}')", "\u{e9}".repeat(100))).await?;
        }
        _ => {}
    }
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F17'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let result = async {
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
        .map_err(|e| e.0)?;
        let adapter = ContactsRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
            exec,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let token = common::recovery_token(if spec.caller == Caller::A {
            a.user
        } else {
            b.user
        });
        let send = || {
            let uri = format!("{}{}", spec.path, spec.query);
            let mut request = Request::builder()
                .method(spec.method)
                .uri(uri)
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", REQUEST_ID)
                .header("authorization", format!("Bearer {token}"));
            if !spec.content_type.is_empty() {
                request = request.header("content-type", spec.content_type.clone());
            }
            let mut body = spec.body.as_bytes().to_vec();
            if label == "invalid-utf8" {
                let at = body
                    .windows(4)
                    .position(|w| w == b"Dana")
                    .expect("file marker");
                body[at..at + 2].copy_from_slice(&[0xe2, 0x82]);
            }
            async move {
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };
        for attempt in 0..=usize::from(spec.first) {
            let mut expected = snapshot(&owner, &[a.mailbox, b.mailbox]).await?;
            let mut notices_a = db.listen(&format!("contact:{}", a.mailbox)).await?;
            let mut notices_b = db.listen(&format!("contact:{}", b.mailbox)).await?;
            let writes = Receipts::start(&owner, "F17").await?;
            let mut bells = db.listen("sync").await?;
            let start = clock(&owner).await?;
            let reply = Reply::read(send().await?).await;
            let window = Window(start, clock(&owner).await?);
            let after = snapshot(&owner, &[a.mailbox, b.mailbox]).await?;
            let mut notification = json!([]);
            let mut wakes = vec![];
            if spec.wanted >= 400 {
                let problem = check::problem(spec.wanted, "", refusal(route, label)?);
                reply.json(REQUEST_ID, spec.wanted, &problem, &[])?;
            } else if route == "csv-preview" {
                reply.json(REQUEST_ID, 200, &preview(label)?, &[])?;
            } else if route.ends_with("-export") {
                export(&reply, route, label, &expected)?;
            } else {
                let result = import(route, label, attempt != 0)?;
                let counts = json!({"imported":result.contacts.len(),"skipped":result.skipped,"errors":result.errors});
                reply.json(REQUEST_ID, 200, &counts, &[])?;
                if !result.contacts.is_empty() {
                    let overwrite = (attempt != 0 && label == "overwrite").then_some(route);
                    apply(
                        &mut expected,
                        &after,
                        &window,
                        a.mailbox,
                        result.contacts,
                        overwrite,
                    )?;
                    notification = json!([{"event":"contact_created","contact_id":null}]);
                    wakes.push(format!("mailbox:{}:0:Contact", a.mailbox));
                }
            }
            check::same("contact state", &expected, &after)?;
            writes.check(&owner, &window, &[]).await?;
            if bells.drain(&owner).await? != wakes {
                return Err("unexpected contact sync wakeups".into());
            }
            if audit_id(&owner).await? != audit_start {
                return Err("unexpected contact audit".into());
            }
            for (listener, events) in [(&mut notices_a, notification), (&mut notices_b, json!([]))]
            {
                let got = listener
                    .drain(&owner)
                    .await?
                    .into_iter()
                    .map(|e| serde_json::from_str::<Value>(&e))
                    .collect::<Result<Vec<_>, _>>()?;
                check::same("contact notices", &events, &json!(got))?;
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .batch_execute(&format!(
            "DELETE FROM contacts WHERE addressbook_id IN (SELECT id FROM addressbooks WHERE mailbox_id IN ({0},{1}));\
             DELETE FROM jmap_changes_journal WHERE mailbox_id IN ({0},{1});\
             DELETE FROM addressbooks WHERE mailbox_id IN ({0},{1});",
            a.mailbox, b.mailbox
        ))
        .await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload IN ($1,$2)",
            &[
                &format!("mailbox:{}:0:Contact", a.mailbox),
                &format!("mailbox:{}:0:Contact", b.mailbox),
            ],
        )
        .await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F17' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
