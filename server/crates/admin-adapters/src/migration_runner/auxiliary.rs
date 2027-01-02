//! Provider config merge, calendar/contact projection and uploaded ICS/VCF phases.
use super::*;
use ews::EwsConfig;
fn string(v: &Value, key: &str) -> String {
    codec::field(v, key).unwrap_or_default()
}

fn merge_ews_config(job: &Value, global: Option<&Value>) -> Result<EwsConfig, String> {
    let inner = job.get("ews").unwrap_or(job);
    let mut cfg = codec::Ews::from_value(inner).map_err(|_| "invalid EWS job config")?;
    let impersonate_as = match inner.get("impersonateAs") {
        None => "",
        Some(Value::String(address)) if !address.trim().is_empty() => address.trim(),
        Some(_) => return Err("invalid EWS impersonation mailbox".into()),
    };
    let self_service = job.get("self_service").and_then(Value::as_bool);
    if self_service != Some(false) && !impersonate_as.is_empty() {
        return Err("EWS impersonation is admin-only".into());
    }

    if let Some(value) = global {
        let self_service = self_service.ok_or(
            "merge global config: legacy migration job predates credential provenance; re-create the job",
        )?;
        let profile = codec::Ews::from_value(value)
            .map_err(|_| "merge global config: invalid EWS profile")?;
        if profile.url.is_empty() {
            return Err("merge global config: EWS server URL is required".into());
        }
        cfg.url = profile.url;
        cfg.insecure = profile.insecure;
        cfg.hosts = profile.hosts;
        cfg.cidrs = profile.cidrs;

        // Admin start stores the requested source in username for per-user jobs
        // and in impersonateAs otherwise. Never lose it when the profile changes.
        if !self_service {
            match profile.auth_mode.as_str() {
                "per_user" if impersonate_as.is_empty() => {}
                "impersonation" if !impersonate_as.is_empty() => {
                    cfg.username = profile.username;
                    cfg.password = profile.password;
                }
                _ => return Err("merge global config: incompatible EWS authentication mode".into()),
            }
        }
    } else if !cfg.hosts.is_empty() || !cfg.cidrs.is_empty() {
        return Err("migration private-network policy is administrator-owned; per-job privateHosts/privateCIDRs are not accepted".into());
    }
    if cfg.username.trim().is_empty() || cfg.password.is_empty() {
        return Err("EWS migration requires a username and password".into());
    }

    // Both job writers serialize omitted options as three false values.
    // Until the connector can filter folders, never expand a subset to all.
    let selection = ["includeMail", "includeCalendar", "includeContacts"].map(|key| inner.get(key));
    match selection {
        [None, None, None] => {}
        [Some(Value::Bool(mail)), Some(Value::Bool(calendar)), Some(Value::Bool(contacts))]
            if mail == calendar && calendar == contacts => {}
        _ => return Err("EWS migration requires a full mailbox selection".into()),
    }

    Ok(EwsConfig {
        server_url: cfg.url,
        username: cfg.username,
        password: cfg.password,
        impersonate_as: impersonate_as.to_owned(),
        insecure_skip_verify: cfg.insecure,
        private_hosts: cfg.hosts,
        private_cidrs: cfg.cidrs,
    })
}

impl Inner {
    async fn global(&self, db: &Db, key: &str, name: &str) -> Result<Value, String> {
        let rows = db
            .query(
                "SELECT value::text,encrypted FROM system_config WHERE key=$1",
                &[(&key, Type::TEXT)],
            )
            .await
            .map_err(|e| format!("no global {name} config: {e}"))?;
        let row = rows
            .first()
            .ok_or_else(|| format!("no global {name} config: no rows in result set"))?;
        if !row.get::<_, bool>(1) {
            return Err(format!("{name} global config is not encrypted"));
        }
        let raw: String = row.get(0);
        match codec::unseal(&raw, &self.root) {
            codec::Unsealed::Plain(value) => Ok(value),
            codec::Unsealed::BadWrapper => {
                Err(format!("parse {name} config wrapper: invalid JSON"))
            }
            codec::Unsealed::BadBase64 => Err(format!(
                "decode {name} config: illegal base64 data at input byte 0"
            )),
            _ => Err(format!(
                "decrypt global {name} config: cipher: message authentication failed"
            )),
        }
    }
    pub(super) async fn ews_config(
        &self,
        db: &Db,
        job: &Value,
        global: bool,
    ) -> Result<EwsConfig, String> {
        let global_value = if global {
            Some(
                self.global(db, "ews.global", "EWS")
                    .await
                    .map_err(|e| format!("merge global config: {e}"))?,
            )
        } else {
            None
        };
        merge_ews_config(job, global_value.as_ref())
    }
    pub(super) async fn m365_config(
        &self,
        db: &Db,
        job: &Value,
        global: bool,
    ) -> Result<m365::M365Config, String> {
        let inner = job.get("m365").filter(|v| !v.is_null()).unwrap_or(job);
        let mut cfg = if global {
            let v = self
                .global(db, "m365.app", "M365")
                .await
                .map_err(|e| format!("merge global config: {e}"))?;
            codec::M365::from_value(&v)
                .map_err(|_| "merge global config: parse global M365 config")?
        } else {
            codec::M365::from_value(inner).map_err(|_| "decrypt m365 config")?
        };
        if global {
            for (field, target) in [
                ("client_id", &mut cfg.client_id),
                ("client_secret", &mut cfg.client_secret),
                ("tenant_id", &mut cfg.tenant_id),
            ] {
                let value = string(inner, field);
                if !value.is_empty() {
                    *target = value;
                }
            }
            if job.get("m365").is_some_and(|v| !v.is_null()) {
                cfg.source_email = string(inner, "source_email");
                cfg.source_user_id = string(inner, "source_user_id");
            }
        }
        Ok(cfg)
    }
    pub(super) async fn load_delta(
        &self,
        db: &Db,
        id: i64,
        mailbox: i64,
    ) -> Result<BTreeMap<String, String>, String> {
        let rows = db
            .query(
                "SELECT COALESCE(resume_cursor,'{}') FROM migration_jobs WHERE id=$1 AND target_mailbox_id=$2",
                &[(&id, Type::INT8),(&mailbox, Type::INT8)],
            )
            .await?;
        let invalid = "invalid migration resume cursor";
        let [row] = rows.as_slice() else {
            return Err(invalid.into());
        };
        let raw: &str = row.try_get(0).map_err(|_| invalid)?;
        let mut cursor: BTreeMap<String, Value> =
            setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| invalid)?;
        match cursor.remove("delta") {
            None => Ok(BTreeMap::new()),
            Some(delta) => serde_json::from_value(delta).map_err(|_| invalid.into()),
        }
    }
}

fn cards(data: &str) -> (Vec<crate::contacts_vcard::VCard>, Vec<String>) {
    let mut cards = vec![];
    let mut errors = vec![];
    for block in crate::contacts_vcard::split(data) {
        match crate::contacts_vcard::parse(&block) {
            Ok(card) => cards.push(card),
            Err(e) => errors.push(format!("vcard parse: {e}")),
        }
    }
    (cards, errors)
}
fn card_json(c: &crate::contacts_vcard::VCard) -> Value {
    use crate::contacts_vcard as v;
    let parse_arr = |raw: String| {
        serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| Value::Array(Vec::new()))
    };
    let mut out = json!({"uid":c.uid,"displayName":c.fn_,"firstName":v::first_name(&c.n),"lastName":v::last_name(&c.n),"company":c.org,"jobTitle":c.title,"emails":parse_arr(v::values_json(&c.emails,"address")),"phones":parse_arr(v::values_json(&c.phones,"number")),"urls":parse_arr(v::values_json(&c.urls,"url")),"instantMessengers":parse_arr(v::values_json(&c.impps,"value")),"addresses":parse_arr(v::addresses_json(&c.addresses)),"notes":c.note});
    if let Some(value) = &c.birthday {
        out["birthday"] = json!(value);
    }
    if let Some(value) = &c.anniversary {
        out["anniversary"] = json!(value);
    }
    out
}
fn events(data: &str) -> (Vec<crate::ics::Event>, Vec<String>) {
    let mut events = vec![];
    let mut errors = vec![];
    for block in crate::ics::split_components(data) {
        match crate::ics::parse_component(&block) {
            Ok(event) => events.push(event),
            Err(error) => errors.push(format!("parse error: {error}")),
        }
    }
    (events, errors)
}

enum LegacyParent {
    Calendar(i64),
    AddressBook(i64),
}

impl Inner {
    pub(super) async fn import_aux_item(
        &self,
        db: &Db,
        id: i64,
        mailbox: i64,
        item: &SourceItem,
        identity: bool,
        series: Option<&ews_series::Series>,
    ) -> Result<String, String> {
        if !identity {
            let errors = if item.kind == ItemKind::Calendar {
                // #536 (owner-approved divergence): frozen Go passed the mailbox ID as the
                // calendar ID, so another tenant's calendar could be probed and written.
                // The target is the mailbox's own default calendar, and every statement
                // below carries the calendar-belongs-to-mailbox predicate.
                let (calendar, owner) = {
                    let rows=db.query("SELECT id FROM calendars WHERE mailbox_id=$1 AND is_default=true ORDER BY id LIMIT 1",&[(&mailbox,Type::INT8)]).await.map_err(|e|format!("resolve default calendar for mailbox {mailbox}: {e}"))?;
                    let calendar: i64 = rows
                        .first()
                        .ok_or_else(|| {
                            format!("migration target mailbox {mailbox} has no default calendar")
                        })?
                        .get(0);
                    (calendar, mailbox)
                };
                self.import_ics(db, &item.ics, calendar, owner, "", "skip")
                    .await
                    .2
            } else {
                let rows=db.query("SELECT id FROM addressbooks WHERE mailbox_id=$1 AND is_default=true LIMIT 1",&[(&mailbox,Type::INT8)]).await.map_err(|e|format!("resolve default address book for mailbox {mailbox}: {e}"))?;
                let book: i64 = rows
                    .first()
                    .ok_or_else(|| {
                        format!("migration target mailbox {mailbox} has no default address book")
                    })?
                    .get(0);
                self.import_vcf(db, &item.vcf, book, mailbox, "skip")
                    .await
                    .2
            };
            return errors.first().map_or(Ok(String::new()), |e| Err(e.clone()));
        }
        let payload = if item.kind == ItemKind::Calendar {
            &item.ics
        } else {
            &item.vcf
        };
        use sha2::{Digest, Sha256};
        let hash =
            (item.change != Change::Delete).then(|| imap::hex(&Sha256::digest(payload.as_bytes())));
        let (objects, parse_error) = if let Some(series) = series {
            (series.master_json()?, None)
        } else if item.kind == ItemKind::Calendar {
            let (events, errors) = events(payload);
            (
                crate::ics::events_to_json(&events),
                (!errors.is_empty() || events.len() != 1).then_some(
                    "calendar source object must contain exactly one valid event".to_owned(),
                ),
            )
        } else {
            let (cards, errors) = cards(payload);
            (
                Value::Array(cards.iter().map(card_json).collect()).to_string(),
                errors.first().cloned().or_else(|| {
                    (cards.len() != 1).then_some(
                        "contact source object must contain exactly one valid vCard".into(),
                    )
                }),
            )
        };
        let op = operation_id(id, item);
        let kind = item.kind.as_str();
        let change = item.change.as_str();
        let mut tx = db.begin().await?;
        let result = async {
            let rows = tx.query(
                "SELECT rust_migration_apply_aux_object($1,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9::text::jsonb,$10)->>'outcome'",
                &[
                    (&id, Type::INT8),
                    (&op, Type::TEXT),
                    (&kind, Type::TEXT),
                    (&item.object_id, Type::TEXT),
                    (&item.version, Type::TEXT),
                    (&item.folder_id, Type::TEXT),
                    (&change, Type::TEXT),
                    (&hash, Type::TEXT),
                    (&objects, Type::TEXT),
                    (&parse_error, Type::TEXT),
                ],
            ).await.map_err(format_pg_error).map_err(|e| {
                if let Some(p) = parse_error.as_ref().filter(|p| e.contains(p.as_str())) {
                    p.clone()
                } else if e.contains("projection reducer did not create an object") {
                    "projection reducer did not create an object".into()
                } else {
                    e
                }
            })?;
            let [row] = rows.as_slice() else {
                return Err("missing auxiliary receipt".into());
            };
            let outcome: String = row.try_get(0).map_err(|_| "invalid auxiliary receipt")?;
            match outcome.as_str() {
                "imported" | "updated" | "moved" => {
                    if let Some(series) = series {
                        series.apply_exceptions(&mut tx, id, mailbox, &op).await?;
                    }
                }
                "replay" | "unchanged" | "deleted" => {}
                _ => return Err("unknown auxiliary receipt".into()),
            }
            Ok(outcome)
        }.await;
        Db::finish(tx, result).await
    }
    async fn import_ics(
        &self,
        db: &Db,
        data: &str,
        calendar: i64,
        owner: i64,
        email: &str,
        strategy: &str,
    ) -> (i64, i64, Vec<String>) {
        let (mut events, mut errors) = events(data);
        let (mut imported, mut skipped) = (0, 0);
        for event in &mut events {
            if let Err(e) = self
                .legacy_conflict(
                    db,
                    LegacyParent::Calendar(calendar),
                    &mut event.uid,
                    owner,
                    strategy,
                )
                .await
            {
                if e == "skip" {
                    skipped += 1;
                    continue;
                }
                errors.push(e);
                continue;
            }
            let Ok(mut value) = serde_json::from_str::<Value>(&crate::ics::events_to_json(
                std::slice::from_ref(event),
            )) else {
                errors.push("invalid event json".into());
                continue;
            };
            let mut obj = value[0].take();
            if let Some(map) = obj.as_object_mut() {
                map.extend(event.migration.clone());
            }
            obj["component"] = json!(event.component);
            obj["exdate"] = json!(event
                .exdates
                .iter()
                .filter_map(|n| jiff::Timestamp::from_second(*n).ok())
                .map(|t| t
                    .to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%dT%H:%M:%S+00:00")
                    .to_string())
                .collect::<Vec<_>>());
            if let Some(t) = event
                .recurrence_id
                .and_then(|n| jiff::Timestamp::from_second(n).ok())
            {
                obj["recurrence_id"] = json!(t
                    .to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%dT%H:%M:%S+00:00")
                    .to_string());
            }
            if obj["organizer_email"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case(email))
            {
                obj["organizer_email"] = json!(email);
            }
            let text = obj.to_string();
            // #317 item 11: bump parent calendar jmap_state and emit calendar:{mailbox_id}
            // pg_notify atomically with the event insert via notify_calendar_state.
            let query="WITH m AS MATERIALIZED (SELECT id FROM mailboxes WHERE id IN (SELECT mailbox_id FROM calendars WHERE id=$1 AND ($4<=0 OR mailbox_id=$4)) FOR KEY SHARE), p AS MATERIALIZED (SELECT c.id, c.mailbox_id FROM calendars c WHERE c.id=$1 AND c.mailbox_id IN (SELECT id FROM m) FOR NO KEY UPDATE), ins AS (INSERT INTO calendar_events(calendar_id,uid,component_type,title,description,location,start_at,end_at,all_day,timezone,rrule,rdate,exdate,status,priority,percent_complete,completed_at,due_at,organizer_email,organizer_name,recurrence_id) SELECT p.id,x->>'uid',x->>'component',x->>'title',x->>'description',x->>'location',(x->>'start')::timestamptz,(x->>'end')::timestamptz,(x->>'isAllDay')::boolean,x->>'timeZone',x->>'recurrenceRule',NULLIF(ARRAY(SELECT v::timestamptz FROM jsonb_array_elements_text(COALESCE(x->'rdate','[]')) v),ARRAY[]::timestamptz[]),NULLIF(ARRAY(SELECT v::timestamptz FROM jsonb_array_elements_text(COALESCE(x->'exdate','[]')) v),ARRAY[]::timestamptz[]),$3,NULLIF((x->>'priority')::int,0),COALESCE((x->>'percent_complete')::int,0),(x->>'completed_at')::timestamptz,(x->>'due_at')::timestamptz,NULLIF(x->>'organizer_email',''),NULLIF(x->>'organizer_name',''),(x->>'recurrence_id')::timestamptz FROM p CROSS JOIN (SELECT $2::text::jsonb x) q RETURNING id, calendar_id), n AS (SELECT ins.id, CASE WHEN $4 > 0 THEN notify_calendar_state($4, ins.id, ins.calendar_id, 'event_created') ELSE NULL END FROM ins) SELECT id FROM n";
            match db
                .query(
                    query,
                    &[
                        (&calendar, Type::INT8),
                        (&text, Type::TEXT),
                        (&event.status, Type::TEXT),
                        (&owner, Type::INT8),
                    ],
                )
                .await
            {
                Ok(r) if r.is_empty() => errors.push(format!(
                    "event {}: calendar not owned by verified mailbox",
                    event.uid
                )),
                Ok(_) => imported += 1,
                Err(e) => errors.push(format!("event {}: {e}", event.uid)),
            }
        }
        (imported, skipped, errors)
    }
    async fn legacy_conflict(
        &self,
        db: &Db,
        target: LegacyParent,
        uid: &mut String,
        mailbox: i64,
        strategy: &str,
    ) -> Result<(), String> {
        if !matches!(strategy, "skip" | "rename" | "overwrite") {
            return Ok(());
        }
        let (parent_id, table, parent, uidcol, parent_table, scope) = match target {
            LegacyParent::Calendar(id) => (
                id,
                "calendar_events",
                "calendar_id",
                "uid",
                "calendars",
                " AND EXISTS(SELECT 1 FROM calendars a WHERE a.id=t.calendar_id AND a.mailbox_id=$3)",
            ),
            LegacyParent::AddressBook(id) => (
                id,
                "contacts",
                "addressbook_id",
                "vcard_uid",
                "addressbooks",
                " AND EXISTS(SELECT 1 FROM addressbooks a WHERE a.id=t.addressbook_id AND a.mailbox_id=$3)",
            ),
        };
        let ownership = if mailbox > 0 {
            scope
        } else {
            " AND $3::bigint>=0"
        };
        let sql=format!("SELECT EXISTS(SELECT 1 FROM {table} t WHERE t.{parent}=$1 AND t.{uidcol}=$2{ownership})");
        if strategy == "overwrite" {
            let sql = format!(
                "WITH m AS MATERIALIZED (SELECT id FROM mailboxes WHERE id IN (SELECT mailbox_id FROM {parent_table} WHERE id=$1 AND ($3<=0 OR mailbox_id=$3)) FOR KEY SHARE), p AS MATERIALIZED (SELECT a.id FROM {parent_table} a WHERE a.id=$1 AND a.mailbox_id IN (SELECT id FROM m) FOR SHARE) DELETE FROM {table} t USING p WHERE t.{parent}=p.id AND t.{uidcol}=$2"
            );
            let _ = db
                .query(
                    &sql,
                    &[
                        (&parent_id, Type::INT8),
                        (&*uid, Type::TEXT),
                        (&mailbox, Type::INT8),
                    ],
                )
                .await;
            return Ok(());
        }
        loop {
            // A failed probe is a row error. Treating it as "no conflict" (as Go's bool-only
            // `exists` does) would let the insert proceed past a conflict it never checked.
            let probed = db
                .query(
                    &sql,
                    &[
                        (&parent_id, Type::INT8),
                        (&*uid, Type::TEXT),
                        (&mailbox, Type::INT8),
                    ],
                )
                .await;
            let rows = probed.map_err(|e| format!("conflict probe for {uid}: {e}"))?;
            let exists = rows.first().is_some_and(|r| r.get::<_, bool>(0));
            if !exists {
                return Ok(());
            }
            if strategy == "skip" {
                return Err("skip".into());
            }
            uid.push_str("-migrated");
        }
    }
    async fn import_vcf(
        &self,
        db: &Db,
        data: &str,
        book: i64,
        mailbox: i64,
        strategy: &str,
    ) -> (i64, i64, Vec<String>) {
        let (mut cards, mut errors) = cards(data);
        let (mut imported, mut skipped) = (0, 0);
        for card in &mut cards {
            if let Err(e) = self
                .legacy_conflict(
                    db,
                    LegacyParent::AddressBook(book),
                    &mut card.uid,
                    mailbox,
                    strategy,
                )
                .await
            {
                if e == "skip" {
                    skipped += 1;
                    continue;
                }
                errors.push(e);
                continue;
            }
            let mut obj = card_json(card);
            if card.fn_.is_empty() {
                obj["displayName"] = json!(card.n);
            }
            let text = obj.to_string();
            // #317 item 11: bump parent addressbook jmap_state and emit contact:{mailbox_id}
            // pg_notify atomically with the contact insert via notify_contact_state.
            let query="WITH m AS MATERIALIZED (SELECT id FROM mailboxes WHERE id IN (SELECT mailbox_id FROM addressbooks WHERE id=$1 AND ($3<=0 OR mailbox_id=$3)) FOR KEY SHARE), locks AS MATERIALIZED (SELECT a.id FROM addressbooks a WHERE a.mailbox_id IN (SELECT id FROM m) ORDER BY a.id FOR NO KEY UPDATE), p AS MATERIALIZED (SELECT a.id FROM addressbooks a WHERE a.id=$1 AND a.id IN (SELECT id FROM locks)), ins AS (INSERT INTO contacts(addressbook_id,vcard_uid,display_name,first_name,last_name,company,job_title,emails,phones,urls,instant_msgs,addresses,notes,birthday,anniversary) SELECT p.id,x->>'uid',x->>'displayName',x->>'firstName',x->>'lastName',x->>'company',x->>'jobTitle',x->'emails',x->'phones',x->'urls',x->'instantMessengers',x->'addresses',x->>'notes',(x->>'birthday')::date,(x->>'anniversary')::date FROM p CROSS JOIN (SELECT $2::text::jsonb x) q RETURNING id), n AS (SELECT ins.id, CASE WHEN $3 > 0 THEN notify_contact_state($3, 'contact_created', ins.id) ELSE NULL END FROM ins) SELECT id FROM n";
            match db
                .query(
                    query,
                    &[
                        (&book, Type::INT8),
                        (&text, Type::TEXT),
                        (&mailbox, Type::INT8),
                    ],
                )
                .await
            {
                Ok(r) if r.is_empty() => errors.push(format!(
                    "contact {}: address book not owned by verified mailbox",
                    card.uid
                )),
                Ok(_) => imported += 1,
                Err(e) => errors.push(format!("contact {}: {e}", card.uid)),
            }
        }
        (imported, skipped, errors)
    }
    pub(super) async fn upload_phase(&self, db: &Db, id: i64, job: &JobRow, phase: &str) {
        let key = format!("migration/upload/{id}/{phase}");
        let data = self.store.read(&key, 64 << 20).await.unwrap_or_default();
        let (imported, skipped, errors) = if data.is_empty() {
            (
                0,
                0,
                vec![format!(
                    "{phase}: no uploaded {} data",
                    phase.to_uppercase()
                )],
            )
        } else {
            let table = if phase == "ics" {
                "calendars"
            } else {
                "addressbooks"
            };
            let resolved = if let Some(mb) = job.target_mailbox_id {
                let query = format!(
                    "SELECT id, mailbox_id FROM {table} WHERE mailbox_id=$1 AND is_default=true ORDER BY id LIMIT 1"
                );
                db.query(&query, &[(&mb, Type::INT8)])
                    .await
                    .ok()
                    .and_then(|r| {
                        r.first()
                            .map(|row| (row.get::<_, i64>(0), row.get::<_, i64>(1)))
                    })
            } else {
                let query = format!(
                    "SELECT t.id, t.mailbox_id FROM {table} t JOIN mailboxes m ON m.id=t.mailbox_id WHERE m.user_id=$1 AND t.is_default=true ORDER BY t.id LIMIT 1"
                );
                db.query(&query, &[(&job.user_id, Type::INT8)])
                    .await
                    .ok()
                    .and_then(|r| {
                        r.first()
                            .map(|row| (row.get::<_, i64>(0), row.get::<_, i64>(1)))
                    })
            };
            let Some((target, owner_mailbox)) = resolved else {
                let err = format!(
                    "{phase}: no {} found for user",
                    if phase == "ics" {
                        "calendar"
                    } else {
                        "address book"
                    }
                );
                let _ = self
                    .orchestrate(db, id, "progress", Some(json!({"errors":[err]})))
                    .await;
                return;
            };
            if phase == "ics" {
                let email = db
                    .query(
                        "SELECT email FROM users WHERE id=$1",
                        &[(&job.user_id, Type::INT8)],
                    )
                    .await
                    .ok()
                    .and_then(|r| r.first().map(|r| r.get::<_, String>(0)))
                    .unwrap_or_default();
                self.import_ics(
                    db,
                    &String::from_utf8_lossy(&data),
                    target,
                    owner_mailbox,
                    &email,
                    &job.conflict_strategy,
                )
                .await
            } else {
                self.import_vcf(
                    db,
                    &String::from_utf8_lossy(&data),
                    target,
                    owner_mailbox,
                    &job.conflict_strategy,
                )
                .await
            }
        };
        for error in &errors {
            let _ = self
                .orchestrate(db, id, "progress", Some(json!({"errors":[error]})))
                .await;
        }
        if data.is_empty()
            || errors
                .first()
                .is_some_and(|e| e.starts_with(&format!("{phase}: no ")))
        {
            return;
        }
        self.update_progress(
            db,
            id,
            phase,
            json!({"imported":imported,"skipped":skipped}),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(mode: &str) -> Value {
        json!({
            "serverURL": "https://exchange.example.test/EWS",
            "authMode": mode, "username": "service", "password": "service-fixture",
            "privateHosts": ["exchange.example.test"]
        })
    }

    fn user_job(self_service: bool) -> Value {
        json!({"self_service": self_service, "ews": {
            "serverURL": "https://source.example.test/EWS",
            "username": "source@example.test", "password": "user-fixture",
            "includeMail": false, "includeCalendar": false, "includeContacts": false
        }})
    }

    #[test]
    fn admin_credentials_must_match_the_source_selector() -> Result<(), String> {
        let per_user = profile("per_user");
        let service = profile("impersonation");
        let mut job = user_job(false);
        assert!(merge_ews_config(&job, Some(&service)).is_err());
        assert!(merge_ews_config(&job, Some(&profile("unknown"))).is_err());
        let cfg = merge_ews_config(&job, Some(&per_user))?;
        assert_eq!(cfg.username, "source@example.test");
        assert_eq!(cfg.password, "user-fixture");
        assert!(cfg.impersonate_as.is_empty());

        job["ews"]["impersonateAs"] = json!("other@example.test");
        assert!(merge_ews_config(&job, Some(&per_user)).is_err());
        // Resumed jobs may have only the selector and no local credentials.
        job["ews"] = json!({"impersonateAs": "other@example.test"});
        let cfg = merge_ews_config(&job, Some(&service))?;
        assert_eq!(cfg.username, "service");
        assert_eq!(cfg.password, "service-fixture");
        assert_eq!(cfg.impersonate_as, "other@example.test");
        for invalid in [json!(""), json!("  "), Value::Null, json!(false)] {
            job["ews"]["impersonateAs"] = invalid;
            assert!(merge_ews_config(&job, Some(&service)).is_err());
        }
        Ok(())
    }

    #[test]
    fn non_global_impersonation_requires_explicit_admin_marker() -> Result<(), String> {
        let mut job = json!({"ews": user_job(false)["ews"]});
        job["ews"]["impersonateAs"] = json!("other@example.test");
        assert!(merge_ews_config(&job, None).is_err());

        job["self_service"] = json!("false");
        assert!(merge_ews_config(&job, None).is_err());

        job["self_service"] = json!(false);
        let cfg = merge_ews_config(&job, None)?;
        assert_eq!(cfg.impersonate_as, "other@example.test");
        Ok(())
    }

    #[test]
    fn missing_job_credentials_never_fall_back_to_the_service_account() {
        for field in ["username", "password"] {
            let mut job = user_job(false);
            job["ews"][field] = json!("");
            assert!(merge_ews_config(&job, Some(&profile("per_user"))).is_err());
            job["self_service"] = json!(true);
            assert!(merge_ews_config(&job, Some(&profile("impersonation"))).is_err());
        }
    }

    #[test]
    fn self_service_uses_only_the_global_endpoint_and_policy() -> Result<(), String> {
        let service = profile("impersonation");
        let mut job = user_job(true);
        let cfg = merge_ews_config(&job, Some(&service))?;
        assert_eq!(cfg.server_url, "https://exchange.example.test/EWS");
        assert_eq!(cfg.private_hosts, ["exchange.example.test"]);
        assert_eq!(cfg.username, "source@example.test");
        assert_eq!(cfg.password, "user-fixture");
        assert!(cfg.impersonate_as.is_empty());
        job["ews"]["privateHosts"] = json!(["source.example.test"]);
        assert!(merge_ews_config(&job, None).is_err());
        job["ews"]["privateHosts"] = json!([]);
        job["ews"]["impersonateAs"] = json!("other@example.test");
        assert!(merge_ews_config(&job, Some(&service)).is_err());
        assert!(merge_ews_config(&job, None).is_err());
        job["self_service"] = Value::Null;
        assert!(merge_ews_config(&job, Some(&service)).is_err());
        Ok(())
    }

    #[test]
    fn partial_ews_selections_cannot_start_a_full_import() {
        let service = profile("impersonation");
        let mut job = user_job(true);
        for mask in 0..8 {
            job["ews"]["includeMail"] = json!(mask & 1 != 0);
            job["ews"]["includeCalendar"] = json!(mask & 2 != 0);
            job["ews"]["includeContacts"] = json!(mask & 4 != 0);
            for global in [None, Some(&service)] {
                assert_eq!(
                    merge_ews_config(&job, global).is_ok(),
                    matches!(mask, 0 | 7)
                );
            }
        }
        job["ews"]["includeMail"] = json!("false");
        assert!(merge_ews_config(&job, None).is_err());
    }
}
