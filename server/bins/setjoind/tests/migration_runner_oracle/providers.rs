//! The real connectors use a TLS peer pinned to an ephemeral loopback socket.
use super::*;
#[path = "../common/fake_microsoft.rs"]
pub mod fake;

pub struct Providers {
    pub peer: fake::Peer,
}

impl Providers {
    pub async fn start(label: &str) -> Result<Self, BoxError> {
        let scenario = if label.ends_with("negotiate") {
            "negotiate"
        } else if label.ends_with("contacts-only") {
            "contacts-only"
        } else if label == "verify-failure" {
            "empty-users"
        } else if label.ends_with("http-error") {
            "http-error"
        } else if label.starts_with("m365-") && label.ends_with("calendar-failure") {
            "empty-contacts"
        } else if label.starts_with("m365-") && !label.ends_with("contact-failure") {
            "mail-only"
        } else {
            "success"
        };
        let peer = fake::Peer::start("127.0.0.1:0", scenario).await?;
        Ok(Self { peer })
    }
    pub async fn seed(
        &mut self,
        c: &tokio_postgres::Client,
        fx: &Fx,
        action: &str,
        label: &str,
    ) -> Result<(), BoxError> {
        for mailbox in [fx.a.mailbox, fx.b.mailbox] {
            c.execute("INSERT INTO calendars(mailbox_id,name,is_default) SELECT $1,'Migration',true WHERE NOT EXISTS(SELECT 1 FROM calendars WHERE mailbox_id=$1 AND is_default)",&[&mailbox]).await?;
            c.execute("INSERT INTO addressbooks(mailbox_id,name,is_default) SELECT $1,'Migration',true WHERE NOT EXISTS(SELECT 1 FROM addressbooks WHERE mailbox_id=$1 AND is_default)",&[&mailbox]).await?;
        }
        for (key, value) in [
            (
                "ews.global",
                json!({"serverURL":"https://ews.mbox7.test/EWS","username":"service","password":"pw","authMode":"impersonation","insecureSkipVerify":false}),
            ),
            (
                "m365.app",
                json!({"client_id":"client","client_secret":"secret","tenant_id":"tenant","cloud":if label.contains("china"){"china"}else{"global"},"source_email":"source@example.test"}),
            ),
        ] {
            if label == "no-config" && key == "m365.app" {
                continue;
            }
            let key_bytes =
                setjoin_mailboxes::migration::derive_key(&plan::root(), "system").unwrap();
            let wrapped = setjoin_mailboxes::migration::wrapper(
                &setjoin_mailboxes::migration::seal(value.to_string().as_bytes(), &key_bytes)
                    .unwrap(),
            );
            c.execute("INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,true) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,encrypted=true",&[&key,&wrapped]).await?;
        }
        if label == "bad-config" {
            c.execute(
                "UPDATE system_config SET value='{}' WHERE key='m365.app'",
                &[],
            )
            .await?;
        }
        if action == "callback" && label != "fabricated" {
            let actor = if label == "other-actor" {
                fx.b.user
            } else {
                fx.a.user
            };
            c.execute("INSERT INTO m365_consent_states(actor_user_id,state_token,cloud,issued_at,expires_at) VALUES($1,'fixture-state','global',now()-interval '20 minutes',now()+CASE WHEN $2 THEN interval '-1 second' ELSE interval '10 minutes' END)",&[&actor,&(label=="expired")]).await?;
        }
        Ok(())
    }
    pub async fn upload_job(
        &self,
        c: &tokio_postgres::Client,
        fx: &Fx,
        s3: &fake_s3::DriveS3,
        label: &str,
    ) -> Result<(), BoxError> {
        use setjoin_worker_adapters::blob_store::{ObjectStore, S3Store};
        let phase = if label.contains("compound") {
            "imap|ics|vcf"
        } else if label.contains("ics") {
            "ics"
        } else {
            "vcf"
        };
        let strategy = if label.ends_with("overwrite") {
            "overwrite"
        } else if label.ends_with("rename") {
            "rename"
        } else {
            "skip"
        };
        c.execute(
            "UPDATE migration_jobs SET source_type=$1,conflict_strategy=$2 WHERE id=$3",
            &[&phase, &strategy, &fx.pending],
        )
        .await?;
        if label.ends_with("overwrite") || label.ends_with("rename") || label.ends_with("-skip") {
            if phase == "ics" {
                c.execute("INSERT INTO calendar_events(calendar_id,uid,title,start_at,end_at) SELECT id,'m7-event','Existing event','2026-11-07 10:00Z','2026-11-07 11:00Z' FROM calendars WHERE mailbox_id=$1 AND is_default",&[&fx.b.mailbox]).await?;
            } else {
                c.execute("INSERT INTO contacts(addressbook_id,vcard_uid,display_name) SELECT id,'m7-contact','Existing contact' FROM addressbooks WHERE mailbox_id=$1 AND is_default",&[&fx.b.mailbox]).await?;
            }
        }
        if !label.ends_with("missing") {
            let store = S3Store::new(
                &format!("http://{}", s3.addr),
                "mailblobs",
                "test-access",
                "test-secret",
            )?;
            for (suffix, data) in [("ics", fake::ICS), ("vcf", fake::VCF)] {
                if phase.contains(suffix) {
                    store
                        .put(
                            &format!("migration/upload/{}/{suffix}", fx.pending),
                            data.as_bytes(),
                            "application/octet-stream",
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }
    pub async fn control_job(
        &self,
        c: &tokio_postgres::Client,
        fx: &Fx,
        source: &str,
    ) -> Result<(), BoxError> {
        let config = json!({"use_global_auth":true,"self_service":false,"source_type":source,"ews":{"impersonateAs":"source@example.test"},"m365":{"source_email":"source@example.test"}});
        let key = setjoin_mailboxes::migration::derive_key(&plan::root(), "migration").unwrap();
        let sealed =
            setjoin_mailboxes::migration::seal(config.to_string().as_bytes(), &key).unwrap();
        c.execute(
            "UPDATE migration_jobs SET source_type=$1,source_config_enc=$2 WHERE id=$3",
            &[&source, &sealed, &fx.j2],
        )
        .await?;
        Ok(())
    }
}

// Compare the resource and query parameters, operation, anchor and credentials.
// The negotiate exchange has randomized payloads. Its three message types must
// share a connection.
fn observed(peer: &fake::Peer, negotiate: bool) -> Result<Value, BoxError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let seen = std::mem::take(&mut *peer.seen.lock().map_err(|_| "provider log poisoned")?);
    let mut requests = vec![];
    for v in &seen {
        if negotiate && v["connection"] != seen[0]["connection"] {
            return Err("negotiation changed connection".into());
        }
        let uri = v["path"].as_str().ok_or("missing provider path")?;
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let mut query: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
        query.sort();
        let mut auth = v["authorization"].clone();
        if let Some(token) = auth.as_str().and_then(|s| s.strip_prefix("Negotiate ")) {
            let bytes = STANDARD.decode(token)?;
            let kind = bytes
                .get(8..12)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes);
            auth = json!(match kind {
                Some(1) => "Negotiate (init)",
                Some(3) => "Negotiate (authenticate)",
                _ => return Err("unexpected negotiate message".into()),
            });
        }
        requests.push(json!({"path":path,"query":query,"operation":v["operation"],"authorization":auth,"prefer":v["prefer"],"anchor":v["anchor"]}));
    }
    Ok(Value::Array(requests))
}

fn soap(operation: &str, auth: &str, anchor: &str) -> Value {
    json!({"path":"/EWS","query":[],"operation":operation,"authorization":auth,"prefer":"","anchor":anchor})
}

fn graph(path: &str, query: &[(&str, &str)], immutable: bool) -> Value {
    json!({"path":format!("/v1.0/users{path}"),"query":query,"operation":"","authorization":"Bearer fixture-token","prefer":if immutable{r#"IdType="ImmutableId""#}else{""},"anchor":""})
}

fn microsoft(tenant: &str, label: &str, worker: bool) -> Vec<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let token = |auth: &str| json!({"path":format!("/{tenant}/oauth2/v2.0/token"),"query":[],"operation":"","authorization":auth,"prefer":"","anchor":""});
    let mut calls = vec![token(&format!(
        "Basic {}",
        STANDARD.encode("client:secret")
    ))];
    if label == "m365-http-error" {
        calls.push(token(""));
    } else if !worker {
        calls.push(graph("", &[("$top", "1")], false));
    } else {
        calls.push(graph(
            "/source%40example.test",
            &[("$select", "id,mail,userPrincipalName")],
            false,
        ));
        let page = |path: &str, select: &str| {
            graph(
                &format!("/source-user/{path}"),
                &[("$select", select), ("$top", "100")],
                true,
            )
        };
        let contacts = if label == "m365-china" {
            "contacts"
        } else {
            for path in ["contactFolders", "contactFolders/book/childFolders"] {
                calls.push(page(path, "id,displayName,parentFolderId"));
            }
            "contactFolders/book/contacts/delta"
        };
        calls.push(page(
            "mailFolders",
            "id,displayName,parentFolderId,childFolderCount",
        ));
        calls.push(page(
            contacts,
            "id,changeKey,displayName,givenName,surname,companyName,jobTitle,businessPhones,mobilePhone,homePhones,emailAddresses",
        ));
        calls.push(page(
            "events",
            "id,changeKey,subject,iCalUId,start,end,body,location,isCancelled,isAllDay,type,recurrence,originalStartTimeZone",
        ));
        for name in ["deleteditems", "drafts", "inbox", "junkemail", "sentitems"] {
            calls.push(page(
                &format!("mailFolders/{name}/messages/delta"),
                "id,changeKey,parentFolderId,isRead,flag,categories,receivedDateTime,sentDateTime",
            ));
            if name == "inbox" {
                calls.push(graph("/source-user/messages/mail-1/$value", &[], true));
            }
        }
    }
    calls
}

impl Providers {
    pub fn verify(
        &self,
        action: &str,
        label: &str,
        outcome: reply::Outcome,
    ) -> Result<(), BoxError> {
        use reply::Outcome::*;
        let mut expected = vec![];
        match (action, label, outcome) {
            ("callback", _, Callback(302, _)) | ("callback", "verify-failure", _) => {
                expected = microsoft("candidate", label, false)
            }
            ("test-connection", "m365-success" | "m365-repeat" | "m365-http-error", _) => {
                expected = microsoft("tenant", label, false)
            }
            (
                "test-connection",
                "ews-success" | "ews-repeat" | "ews-http-error" | "ews-negotiate",
                _,
            ) => {
                expected.push(soap("GetFolder", "", ""));
                if label == "ews-negotiate" {
                    expected.push(soap("GetFolder", "Negotiate (init)", ""));
                    expected.push(soap("GetFolder", "Negotiate (authenticate)", ""));
                }
            }
            ("start", source, Scheduled) if source.starts_with("m365-") => {
                expected = microsoft("tenant", label, true)
            }
            ("start", source, Scheduled | CalendarConflict) if source.starts_with("ews-") => {
                let request = |op| soap(op, "", "source@example.test");
                expected.push(request("FindFolder"));
                for _ in 0..if label == "ews-contacts-only" || outcome == CalendarConflict {
                    2
                } else {
                    3
                } {
                    expected.push(request("SyncFolderItems"));
                    expected.push(request("GetItem"));
                }
            }
            _ => {}
        }
        check::same(
            "provider requests",
            &Value::Array(expected),
            &observed(&self.peer, label == "ews-negotiate")?,
        )?;
        Ok(())
    }
}
