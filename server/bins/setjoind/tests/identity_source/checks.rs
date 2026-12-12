//! Expectations come from the original directory attributes and the source
//! configuration. A successful batch must link every applied subject.
use super::{entries, BoxError, Directory, Entry, FakeLdap, Opt, Reach, Secret, Setup, Src, BASE};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_postgres::Row;

fn attribute<'a>(entry: &'a Entry, key: &str) -> &'a str {
    entry
        .attrs
        .iter()
        .find(|(name, _)| name == key)
        .and_then(|(_, values)| values.first())
        .map_or("", String::as_str)
}

fn subject(source: &Src, entry: &Entry) -> String {
    if source.kind == "ldap" {
        return attribute(entry, source.subject).to_owned();
    }
    let raw = &entry
        .bin
        .iter()
        .find(|(name, _)| name == source.subject)
        .unwrap()
        .1;
    if source.subject == "msDS-ConsistencyGuid" {
        return base64::engine::general_purpose::STANDARD.encode(raw);
    }
    // Active Directory encodes the first three GUID fields little-endian.
    let mut bytes = raw.clone();
    bytes[..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn cursor(source: &Src) -> Value {
    source
        .cursor
        .map_or(Value::Null, |value| serde_json::from_str(value).unwrap())
}

fn calls(source: &Src, active: bool) -> Vec<String> {
    if !active || source.reach == Reach::Down {
        return vec![];
    }
    let mut expected = Vec::new();
    if source.starttls {
        expected.push("starttls".to_owned());
    }
    if source.reach == Reach::BadPassword {
        expected.push(format!("bind dn=CN=svc,{BASE} password=wrong"));
        return expected;
    }
    expected.push(format!("bind dn=CN=svc,{BASE} password=ok"));
    let base = format!("search base={BASE} scope=2 sizeLimit=0");
    let (filter, attrs) = if source.kind == "ad" {
        let query = if source.filter.is_empty() {
            "(&(objectClass=user)(objectCategory=person))"
        } else {
            source.filter
        };
        let mark = cursor(source);
        let usn = mark["usn"].as_str().unwrap_or("0");
        (format!("(&{query}(uSNChanged>={usn}))"),
         format!("{},mail,displayName,givenName,sn,sAMAccountName,userPrincipalName,userAccountControl,department,title,manager,telephoneNumber,proxyAddresses,uSNChanged",source.subject))
    } else {
        let query = if source.filter.is_empty() {
            "(objectClass=person)"
        } else {
            source.filter
        };
        let filter = if let Some(mark) = cursor(source)["modifyTimestamp"].as_str() {
            format!("(&{query}(modifyTimestamp>={mark}))")
        } else {
            query.to_owned()
        };
        (filter,format!("dn,mail,displayName,givenName,sn,title,telephoneNumber,department,userPrincipalName,modifyTimestamp,manager,nsAccountLock,pwdAccountLockedTime,userAccountControl,{}",source.subject))
    };
    expected.push(format!("{base} filter={filter} attrs={attrs} page=500"));
    if source.kind == "ldap" && source.cursor.is_some() {
        // Bob references a manager outside the incremental page.
        expected.push(format!(
            "{base} filter=(|(distinguishedName=CN=ann,OU=People,{BASE})) attrs=entryUUID page=0"
        ));
    }
    expected
}

fn included(source: &Src, entry: &Entry) -> bool {
    if source.kind == "ldap" {
        attribute(entry, "modifyTimestamp")
            >= cursor(source)["modifyTimestamp"].as_str().unwrap_or("")
            && (source.filter.is_empty() || !attribute(entry, "mail").is_empty())
    } else {
        attribute(entry, "uSNChanged").parse::<u64>().unwrap()
            >= cursor(source)["usn"]
                .as_str()
                .unwrap_or("0")
                .parse::<u64>()
                .unwrap()
            && (source.filter.is_empty() || attribute(entry, "department").starts_with("Eng"))
    }
}

fn decoded(row: &Row, column: &str) -> Value {
    row.get::<_, Option<&str>>(column)
        .map_or(Value::Null, |v| serde_json::from_str(v).unwrap())
}

pub(super) async fn catalog(
    st: &Setup,
    list: &[Src],
    dirs: &[Directory],
    keys: &[String],
    inactive: bool,
    after: bool,
) -> Opt {
    let db = &st.owner;
    let mut applied = 0;
    let sources=db.query("SELECT id,source_key,state,generation,committed_cursor::text,pending_cursor::text,last_success_at IS NOT NULL AS succeeded,last_failure_at IS NOT NULL AS failed,last_error_code FROM identity_sources WHERE source_key=ANY($1)",&[&keys]).await?;
    assert_eq!(sources.len(), keys.len());
    let leases=db.query("SELECT l.source_id FROM identity_source_leases l JOIN identity_sources s ON s.id=l.source_id WHERE s.source_key=ANY($1)",&[&keys]).await?;
    assert!(leases.is_empty());
    for (source, dir) in list.iter().zip(dirs) {
        let row = sources
            .iter()
            .find(|r| r.get::<_, &str>("source_key") == source.key)
            .unwrap();
        let requested = after && source.state == "active";
        let running = requested && source.secret == Secret::Set;
        let connected = running && source.reach == Reach::Up;
        let history = dir.fake.as_ref().map(FakeLdap::log).unwrap_or_default();
        assert_eq!(history, calls(source, running), "{}", source.key);
        assert!(history
            .iter()
            .all(|line| !line.contains(&format!(":{}", dir.port))));
        let failure = if !requested {
            None
        } else if !running {
            Some("SOURCE_BUILD_FAILED")
        } else if source.reach == Reach::BadPassword {
            Some("BIND_AUTH_FAILED")
        } else if source.reach == Reach::Down {
            Some("DIRECTORY_UNREACHABLE")
        } else {
            match source.key {
                "ldap:alpha" => Some("BZ230"),
                "ad:beta" => Some("IDENTITY_PENDING"),
                _ => None,
            }
        };
        let all = entries(source, &st.domain);
        let page: Vec<_> = all
            .iter()
            .filter(|e| connected && included(source, e))
            .collect();
        let (cursor_key, mark) = if source.kind == "ad" {
            ("usn", "uSNChanged")
        } else {
            ("modifyTimestamp", "modifyTimestamp")
        };
        let last = page.iter().map(|e| attribute(e, mark)).max();
        let high = last.map_or(Value::Null, |value| json!({(cursor_key):value}));
        let committed = connected && failure.is_none();
        assert_eq!(row.get::<_, &str>("state"), source.state);
        assert_eq!(row.get::<_, i64>("generation"), 1);
        assert_eq!(row.get::<_, bool>("succeeded"), committed);
        assert_eq!(row.get::<_, bool>("failed"), failure.is_some());
        assert_eq!(row.get::<_, Option<&str>>("last_error_code"), failure);
        assert_eq!(
            decoded(row, "committed_cursor"),
            if committed {
                high.clone()
            } else {
                cursor(source)
            }
        );
        assert_eq!(
            decoded(row, "pending_cursor"),
            if connected && !committed {
                high.clone()
            } else {
                Value::Null
            }
        );
        let id = row.get::<_, i64>("id");
        let mut processed = 0;
        let mut quarantined = 0;
        for entry in &page {
            if attribute(entry, "mail").is_empty() {
                quarantined += 1;
                let q=db.query_one("SELECT reason_code,occurrences::int FROM identity_source_quarantines WHERE source_id=$1 AND object_key=$2",&[&id,&subject(source,entry)]).await?;
                assert_eq!(q.get::<_, &str>(0), "NO_USABLE_MAIL_ATTRIBUTE");
                assert_eq!(q.get::<_, i32>(1), 1);
            } else if check_entry(st, id, source, entry, &all, mark).await? {
                processed += 1;
            }
        }
        let valid = page.len() - quarantined;
        let counts=db.query_one("SELECT (SELECT count(*) FROM identity_source_quarantines WHERE source_id=$1),(SELECT count(*) FROM identity_source_inbox WHERE source_id=$1),(SELECT count(*) FROM user_identity_links WHERE source_id=$1)",&[&id]).await?;
        assert_eq!(counts.get::<_, i64>(0), quarantined as i64);
        assert_eq!(counts.get::<_, i64>(1), valid as i64);
        assert_eq!(counts.get::<_, i64>(2), processed);
        let batches=db.query("SELECT batch_id::text,source_generation,remote_cursor::text,remote_cursor_digest,state,entry_count,applied_count,quarantined_count,last_error_code FROM identity_source_batches WHERE source_id=$1",&[&id]).await?;
        let logs=db.query("SELECT source,users_checked,users_created,users_updated,users_disabled,fields_skipped,conflicts_found,error,details::text FROM identity_sync_log WHERE source_id=$1",&[&id]).await?;
        assert_eq!(batches.len(), usize::from(connected));
        assert_eq!(logs.len(), usize::from(committed));
        if let Some(batch) = batches.first() {
            let text = format!(r#"{{"{cursor_key}": "{}"}}"#, last.unwrap());
            let digest = Sha256::digest(text.as_bytes());
            assert_eq!(decoded(batch, "remote_cursor"), high);
            assert_eq!(batch.get::<_, &[u8]>("remote_cursor_digest"), &digest[..]);
            assert_eq!(batch.get::<_, i64>("source_generation"), 1);
            assert_eq!(
                batch.get::<_, &str>("state"),
                if committed { "completed" } else { "blocked" }
            );
            assert_eq!(batch.get::<_, i32>("entry_count"), valid as i32);
            assert_eq!(batch.get::<_, i32>("applied_count"), processed as i32);
            assert_eq!(batch.get::<_, i32>("quarantined_count"), 0);
            assert_eq!(batch.get::<_, Option<&str>>("last_error_code"), failure);
            if let Some(log) = logs.first() {
                let batch_id = batch.get::<_, &str>("batch_id");
                assert_eq!(log.get::<_, &str>("source"), source.kind);
                assert_eq!(log.get::<_, i32>("users_checked"), valid as i32);
                assert_eq!(log.get::<_, i32>("users_created"), processed as i32);
                for field in [
                    "users_updated",
                    "users_disabled",
                    "fields_skipped",
                    "conflicts_found",
                ] {
                    assert_eq!(log.get::<_, i32>(field), 0);
                }
                assert!(log.get::<_, Option<&str>>("error").is_none());
                assert_eq!(
                    decoded(log, "details"),
                    json!({"batchId":batch_id,"cursorDigest":format!("{digest:x}"),"quarantined":0})
                );
            }
        }
        applied += processed;
    }
    let legacy = sources
        .iter()
        .find(|r| r.get::<_, &str>("source_key") == "legacy:ad")
        .unwrap();
    let invalid = after && !inactive;
    assert_eq!(
        legacy.get::<_, &str>("state"),
        if inactive { "paused" } else { "active" }
    );
    assert_eq!(legacy.get::<_, i64>("generation"), 1);
    assert_eq!(decoded(legacy, "committed_cursor"), Value::Null);
    assert_eq!(decoded(legacy, "pending_cursor"), Value::Null);
    assert!(!legacy.get::<_, bool>("succeeded"));
    assert_eq!(legacy.get::<_, bool>("failed"), invalid);
    assert_eq!(
        legacy.get::<_, Option<&str>>("last_error_code"),
        invalid.then_some("SOURCE_BUILD_FAILED")
    );
    let no_sync = db
        .query_one(
            "SELECT
        (SELECT count(*) FROM identity_source_batches WHERE source_id=$1)+
        (SELECT count(*) FROM identity_source_inbox WHERE source_id=$1)+
        (SELECT count(*) FROM identity_source_quarantines WHERE source_id=$1)+
        (SELECT count(*) FROM identity_sync_log WHERE source_id=$1)",
            &[&legacy.get::<_, i64>("id")],
        )
        .await?;
    assert_eq!(no_sync.get::<_, i64>(0), 0);
    let totals=db.query_one("SELECT count(DISTINCT u.id),count(l.id) FROM users u LEFT JOIN user_identity_links l ON l.user_id=u.id WHERE u.domain_id=$1",&[&st.account.domain]).await?;
    assert_eq!(totals.get::<_, i64>(0), 2 + applied);
    assert_eq!(totals.get::<_, i64>(1), applied);
    for (local, display) in [("is7-admin", "is7-admin"), ("bob", "Bob Local")] {
        let mail = format!("{local}@{}", st.domain);
        let row = user(st, &mail).await?;
        assert_eq!(row.get::<_, &str>("sync_source"), "local");
        assert_eq!(row.get::<_, &str>("display_name"), display);
        assert_eq!(row.get::<_, &str>("username"), mail);
        for key in [
            "department",
            "manager",
            "ad_upn",
            "krb5_principal",
            "job_title",
            "first_name",
            "last_name",
        ] {
            assert!(row.get::<_, Option<&str>>(key).is_none());
        }
    }
    Ok(())
}

async fn user(st: &Setup, mail: &str) -> Result<Row, BoxError> {
    let row=st.owner.query_one("SELECT u.id,u.email,u.username,u.display_name,u.sync_source,u.enabled,u.first_name,u.last_name,
            u.phone,u.job_title,u.krb5_principal,u.ad_upn,u.local_overrides::text,m.email AS manager,d.path AS department
        FROM users u LEFT JOIN users m ON m.id=u.manager_id LEFT JOIN departments d ON d.id=u.department_id
        WHERE u.domain_id=$1 AND u.email=$2",&[&st.account.domain,&mail]).await?;
    assert_eq!(row.get::<_, &str>("email"), mail);
    assert!(row.get::<_, bool>("enabled"));
    assert!(row.get::<_, Option<&str>>("phone").is_none());
    assert_eq!(decoded(&row, "local_overrides"), json!({}));
    Ok(row)
}

async fn check_entry(
    st: &Setup,
    id: i64,
    source: &Src,
    entry: &Entry,
    all: &[Entry],
    mark: &str,
) -> Result<bool, BoxError> {
    let field = |name: &str| attribute(entry, name);
    let enabled = field("nsAccountLock") != "TRUE" && field("userAccountControl") != "514";
    let mail = field("mail");
    let subject_key = subject(source, entry);
    let manager = all.iter().find(|other| other.dn == field("manager"));
    let payload = json!({
        "cursorValue":field(mark),"email":mail,"operation":if enabled{"upsert"}else{"disable"},
        "enabled":enabled,"displayName":field("displayName"),"department":field("department"),
        "upn":field("userPrincipalName"),"phone":field("telephoneNumber"),"firstName":field("givenName"),
        "lastName":field("sn"),"jobTitle":field("title"),
        "managerSubject":manager.map(|m|subject(source,m)).unwrap_or_default()
    });
    let error = if !enabled {
        Some("BZ230")
    } else if mail == format!("bob@{}", st.domain) {
        Some("BZ231")
    } else {
        None
    };
    let row=st.owner.query_one("SELECT immutable_subject,state,attempt_count,last_error_code,sanitized_payload::text FROM identity_source_inbox WHERE source_id=$1 AND object_key=$2",&[&id,&subject_key]).await?;
    assert_eq!(row.get::<_, &str>("immutable_subject"), subject_key);
    assert_eq!(
        row.get::<_, &str>("state"),
        if error.is_none() {
            "applied"
        } else {
            "pending"
        }
    );
    assert_eq!(row.get::<_, i32>("attempt_count"), 1);
    assert_eq!(row.get::<_, Option<&str>>("last_error_code"), error);
    assert_eq!(decoded(&row, "sanitized_payload"), payload);
    if error.is_some() {
        return Ok(false);
    }
    let account = user(st, mail).await?;
    assert_eq!(account.get::<_, &str>("sync_source"), source.kind);
    assert_eq!(account.get::<_, &str>("display_name"), field("displayName"));
    assert_eq!(
        account.get::<_, &str>("username"),
        mail.split_once('@').unwrap().0
    );
    for (column, attr) in [
        ("ad_upn", "userPrincipalName"),
        ("krb5_principal", "userPrincipalName"),
        ("department", "department"),
        ("job_title", "title"),
        ("first_name", "givenName"),
        ("last_name", "sn"),
    ] {
        let value = field(attr);
        assert_eq!(
            account.get::<_, Option<&str>>(column),
            (!value.is_empty()).then_some(value)
        );
    }
    let manager = manager
        .filter(|other| attribute(other, "userAccountControl") != "514")
        .map(|other| attribute(other, "mail"));
    assert_eq!(account.get::<_, Option<&str>>("manager"), manager);
    let link=st.owner.query_one("SELECT user_id,state,purposes::text[],link_method FROM user_identity_links WHERE source_id=$1 AND external_subject=$2",&[&id,&subject_key]).await?;
    assert_eq!(link.get::<_, i64>(0), account.get::<_, i64>("id"));
    assert_eq!(link.get::<_, &str>(1), "active");
    assert_eq!(link.get::<_, Vec<String>>(2), ["provision"]);
    assert_eq!(link.get::<_, &str>(3), "hard_anchor");
    Ok(true)
}
