//! Identity read projections and pagination over the rows seeded before each request.
use super::*;
use crate::common::admin_cases as admin;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

pub(super) struct ReadCase<'a> {
    pub action: &'a str,
    pub label: &'a str,
    pub path: &'a str,
    pub began: i64,
    pub etag: Option<&'a str>,
}

pub(super) struct Read<'a> {
    pub db: &'a Client,
    pub actor: i64,
    pub other: i64,
    pub third: i64,
    pub domains: &'a [(String, &'static str); 3],
    pub scope: i64,
    pub link: i64,
}
fn permission(action: &str) -> &'static str {
    match action {
        "inventory" | "mappings" => {
            "users.read|identity.write|access.policy_read|access.policy_write"
        }
        "events" => "audit.read",
        "job" | "results" => "audit.export|system.upgrade&identity.write",
        "export" => "audit.export",
        _ => "users.read",
    }
}
fn refusal(action: &str, label: &str) -> Option<(u16, &'static str)> {
    let invalid = |s| Some((400, s));
    Some(match (action, label) {
        (_, "denied") | ("export" | "events" | "job" | "results", "scoped") => (403, "Forbidden"),
        ("mappings" | "inventory", "scoped") => (
            403,
            "source-wide identity operations require unscoped authority",
        ),
        ("source" | "source-export", "scoped") => (
            403,
            "source-wide identity operations require a live unscoped permission grant",
        ),
        (_, l) if l.starts_with("non-utf8") => return invalid("invalid URL encoding"),
        (_, "bad-limit" | "bad-limit-text" | "over-limit") => {
            return invalid("identity list limit must be between 1 and 500")
        }
        (_, "bad-sort") => return invalid("unsupported identity list sort"),
        ("events", "bad-state") => {
            return invalid("unsupported or repeated identity list query parameter")
        }
        ("mappings", "malformed" | "db-error" | "bad-oidc") => {
            (500, "identity mappings unavailable")
        }
        (_, "bad-state") => return invalid("unsupported identity list state"),
        (_, "unknown-param" | "repeated" | "semicolon") | ("events", "state") => {
            return invalid("unsupported or repeated identity list query parameter")
        }
        (_, "long-filter") => return invalid("identity list filter exceeds 256 bytes"),
        (_, "long-source") => return invalid("identity list source exceeds 64 bytes"),
        (_, "bad-source") => return invalid("invalid identity source filter"),
        (
            _,
            "bad-cursor"
            | "cursor-shape"
            | "cursor-trailing"
            | "cursor-null"
            | "cursor-duplicate"
            | "cursor-folded"
            | "cursor-fields"
            | "cursor-noncanonical",
        ) => return invalid("invalid identity list cursor"),
        (_, "cursor-empty" | "cursor-mismatch" | "cursor-version") => {
            return invalid("identity list cursor does not match the requested filters")
        }
        (_, "cursor-expired") => (410, "identity list cursor has expired"),
        ("person", "foreign" | "missing") => (404, "identity person not found"),
        ("person", "bad-id" | "zero-id") => return invalid("invalid person id"),
        ("conflict", "foreign" | "missing") => (404, "identity conflict not found"),
        ("conflict", "bad-id" | "nil-id") => return invalid("invalid conflict id"),
        ("job" | "results", "other-actor" | "missing") => (404, "identity job not found"),
        ("job" | "results", "bad-id" | "nil-id") => return invalid("invalid identity job id"),
        ("job" | "results", "kind-denied") => (403, "identity job permission is no longer held"),
        ("results", "bad-after" | "bad-after-text") => {
            return invalid("invalid identity job result cursor")
        }
        ("results", "bad-limit-job" | "over-limit-job" | "bad-limit-job-text") => {
            return invalid("identity job result limit must be between 1 and 500")
        }
        ("source", "unknown-field" | "corrupt") => {
            (500, "identity source stored document cannot be decrypted")
        }
        ("source" | "source-export", "missing") => (404, "identity source not found"),
        ("source" | "source-export", "bad-key") => return invalid("invalid identity source key"),
        _ => return None,
    })
}
fn source(key: &str) -> Value {
    let (name, kind, state, generation) = match key {
        ALPHA_KEY => ("Admin7 Alpha <&>", "local", "active", "3"),
        BETA_KEY => ("Admin7 Beta", "ldap", "paused", "5"),
        GAMMA_KEY => ("Admin7 Gamma", "scim", "draft", "1"),
        write::DELTA_KEY => ("Admin7 Delta", "scim", "draft", "1"),
        _ => unreachable!(),
    };
    let delta = key == write::DELTA_KEY;
    let failed = key == BETA_KEY;
    json!({"sourceKey":key,"displayName":name,"kind":kind,"state":state,"generation":generation,"mappingVersion":if delta{"1"}else{"2"},
 "capabilities":{"authenticate":!delta,"provision_lifecycle":delta,"stable_immutable_subject":true},
 "lastErrorCode":failed.then_some("connect_failed"),"lastFailureAt":failed.then_some("2026-10-02T11:00:00Z"),
 "lastSuccessAt":(failed||key==ALPHA_KEY).then_some("2026-10-01T10:00:00.25Z")})
}
fn source_detail(label: &str) -> Value {
    let key = match label {
        "draft" => write::DELTA_KEY,
        "with-secrets" => BETA_KEY,
        "no-envelope" => GAMMA_KEY,
        _ => ALPHA_KEY,
    };
    let mut item = source(key);
    item["secretConfigured"] = match key {
        BETA_KEY => json!({"bindPassword":true}),
        ALPHA_KEY => json!({}),
        _ => json!({"bearerToken":false}),
    };
    item["document"] = match key {
        GAMMA_KEY => Value::Null,
        write::DELTA_KEY => json!({"spec":{"type":"scim"}}),
        _ => {
            let mut spec = json!({"type":item["kind"]});
            if key == BETA_KEY {
                spec["baseDN"] = json!("dc=example,dc=test");
            }
            json!({"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":key,"displayName":item["displayName"]},"spec":spec})
        }
    };
    item
}
fn candidate(id: &str) -> Value {
    let (class, state, text, time) = match id {
        C1 => ("hard", "pending", "hard anchor <match>", "08:00:00.5"),
        C2 => ("soft", "deferred", "soft name match", "09:00:00"),
        C3 => ("composite", "pending", "composite", "09:00:00"),
        C4 => ("hard", "rejected", "rejected", "10:00:00"),
        _ => unreachable!(),
    };
    json!({"id":id,"createdAt":format!("2026-10-04T{time}Z"),"evidenceClass":class,"expiresAt":"2100-01-01T00:00:00Z","explanation":format!("admin7 {text}"),"generation":if id==C3{"5"}else{"3"},"sourceKey":if id==C3{BETA_KEY}else{ALPHA_KEY},"state":state})
}

fn fingerprint(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))[..16].to_string()
}
fn time(value: &Value) -> Value {
    json!(value.as_str().unwrap().replace('Z', "+00:00"))
}
impl Read<'_> {
    fn profile(&self, index: usize) -> Value {
        let name = ["admin7-admin", "admin7-other", "admin7-third"][index];
        let id = [self.actor, self.other, self.third][index];
        json!({"userId":id.to_string(),"enabled":true,"displayName":name,"email":format!("{name}@{}",self.domains[index].0)})
    }
    fn user(&self, index: usize) -> Value {
        let mut p = self.profile(index);
        p["activeLinks"] = json!(usize::from(index != 0));
        p["detachedLinks"] = json!(usize::from(index == 0));
        p["sourceKey"] = json!((index == 1).then_some(ALPHA_KEY));
        p["lifecycleAuthority"] = json!(if index == 1 { "source" } else { "local" });
        p
    }
    async fn events(&self) -> Result<Vec<Value>, BoxError> {
        let mut items = Vec::new();
        for n in (1..=3).rev() {
            let correlation = format!("96000000-0000-4000-8000-{n:012}");
            let id: String = self
                .db
                .query_one(
                    "SELECT id::text FROM identity_link_events WHERE correlation_id=$1::text::uuid",
                    &[&correlation],
                )
                .await?
                .get(0);
            let (action, reason, user, meta) = match n {
                1 => ("link_activated", "seeded", Some(self.other), json!({"k":1})),
                2 => ("source_created", "seeded <&>", None, json!({})),
                _ => (
                    "link_detached",
                    "moved",
                    Some(self.actor),
                    json!({"n":[1,2],"note":"<x>"}),
                ),
            };
            items.push(json!({"action":action,"correlationId":correlation,"id":id,"linkId":(n==1).then(||self.link.to_string()),"metadata":meta,"occurredAt":if n==3{"2026-10-07T00:00:00.123456Z"}else{"2026-10-06T00:00:00Z"},"reason":reason,"sourceKey":if n==3{BETA_KEY}else{ALPHA_KEY},"transitionId":null,"userId":user.map(|u|u.to_string())}));
        }
        Ok(items)
    }
    async fn person(&self) -> Result<Value, BoxError> {
        let mut v = self.profile(1);
        let id = self.link.to_string();
        let r=self.db.query_one("SELECT to_jsonb(first_seen_at)::text,to_jsonb(last_seen_at)::text FROM user_identity_links WHERE id=$1 AND user_id=$2",&[&self.link,&self.other]).await?;
        let first: Value = serde_json::from_str(&r.get::<_, String>(0))?;
        let last: Value = serde_json::from_str(&r.get::<_, String>(1))?;
        v["links"] = json!([{"id":id,"state":"active","purposes":["authenticate","provision"],"sourceKey":ALPHA_KEY,"detachedAt":null,"generation":"1","lastSeenAt":last,"linkMethod":"operator","sourceKind":"local","firstSeenAt":first,"subjectFingerprint":fingerprint("admin7-subject-b")}]);
        let event = &self.events().await?[2];
        v["linkHistory"] = json!([{"id":event["id"],"action":"link_activated","linkId":id,"reason":"seeded","sourceKey":ALPHA_KEY,"occurredAt":time(&event["occurredAt"]),"correlationId":event["correlationId"]}]);
        v["lifecycleAuthority"] =
            json!({"kind":"source","linkId":id,"sourceKey":ALPHA_KEY,"generation":"1"});
        v["relationship"] = json!("member");
        v["protected"] = json!(false);
        v["recovery"] =
            json!({"passkeyCount":0,"hasLocalPassword":true,"activeAuthenticationLinks":1});
        for k in [
            "fieldAuthority",
            "transitionHistory",
            "entitlementProvenance",
        ] {
            v[k] = json!([]);
        }
        Ok(v)
    }
    async fn conflict(&self, label: &str) -> Result<Value, BoxError> {
        let (id, n) = match label {
            "soft" => (C2, 2),
            "rejected" => (C4, 4),
            _ => (C1, 1),
        };
        let mut v = candidate(id);
        for k in ["expiresAt", "createdAt"] {
            v[k] = time(&v[k]);
        }
        v.as_object_mut().unwrap().remove("sourceKey");
        v["source"] = json!({"kind":"local","state":"active","generation":"3","sourceKey":ALPHA_KEY,"displayName":"Admin7 Alpha <&>"});
        v["decidedAt"] = json!((id != C1).then_some("2026-10-05T00:00:00+00:00"));
        v["subjectFingerprint"] = json!(fingerprint(&format!("admin7-ext-{n}")));
        v["evidenceDigest"] = json!(format!("{n:02}").repeat(32));
        v["candidatePerson"] = if id == C2 {
            Value::Null
        } else {
            let mut p = self.profile(if id == C4 { 2 } else { 1 });
            p["protected"] = json!(false);
            p
        };
        v["allowedDecisions"] = match id {
            C4 => json!([]),
            C2 => json!(["reject", "defer"]),
            _ => json!(["link", "reject", "defer"]),
        };
        let mut decisions = vec![];
        if id != C4 {
            let decision_id:String=self.db.query_one("SELECT id::text FROM identity_match_decisions WHERE candidate_id=$1::text::uuid",&[&id]).await?.get(0);
            decisions.push(json!({"id":decision_id,"linkId":null,"reason":if id==C1{"earlier"}else{"later"},"decision":"defer","personId":null,"decidedBy":self.actor.to_string(),"occurredAt":if id==C1{"2026-10-04T12:00:00+00:00"}else{"2026-10-05T00:00:00+00:00"}}));
        }
        v["decisionHistory"] = json!(decisions);
        Ok(v)
    }
    async fn list(
        &self,
        action: &str,
        label: &str,
        wire: &Value,
        began: i64,
    ) -> Result<Value, BoxError> {
        let mut items = match action {
            "sources" => [ALPHA_KEY, BETA_KEY, GAMMA_KEY]
                .map(|key| {
                    let mut v = source(key);
                    v["attentionCount"] = json!(0);
                    v["hasCursor"] = json!(key == ALPHA_KEY);
                    v
                })
                .to_vec(),
            "people" => (0..3).map(|i| self.user(i)).collect(),
            "conflicts" => [C3, C2, C1].map(candidate).to_vec(),
            "events" => self.events().await?,
            _ => return Err("unrecognized list".into()),
        };
        match (action, label) {
            ("sources", "filter" | "state" | "scoped")
            | ("conflicts", "filter")
            | ("events", "source") => items.truncate(1),
            ("people", "scoped" | "filter") | ("sources", "source") | ("conflicts", "state") => {
                items = vec![items.remove(1)]
            }
            ("people", "state" | "source") | ("conflicts", "source") => items.clear(),
            ("conflicts", "scoped") => items.drain(..2).for_each(drop),
            ("events", "filter") => {
                items.remove(1);
            }
            _ => {}
        }
        if label == "page2" {
            items.remove(0);
        }
        if !matches!(label, "limit" | "limit-plus" | "page2") {
            return Ok(json!({"items":items}));
        }
        items.truncate(if label == "limit-plus" { 2 } else { 1 });
        let tail = items.last().ok_or("page lacks final item")?;
        let encoded = wire["nextCursor"].as_str().ok_or("no continuation")?;
        let body: Value = setjoin_http_wire::input::parse_json(&URL_SAFE_NO_PAD.decode(encoded)?)?;
        let expires = body["expires"].as_i64().ok_or("missing expiry")?;
        if expires < began + 900 || expires > now() + 900 {
            return Err("invalid cursor expiry".into());
        }
        let binding = format!(
            "v1\n{action}\n{}\n0\n{}\nadmin7\n\n",
            self.actor,
            pattern_sort(action)
        );
        let mut cursor = json!({"binding":format!("{:x}",Sha256::digest(binding.as_bytes())),"v":1,"expires":expires,"resource":action});
        match action {
            "people" => {
                cursor["number"] = json!(tail["userId"].as_str().unwrap().parse::<i64>()?)
            }
            "events" => {
                cursor["number"] = json!(tail["id"].as_str().unwrap().parse::<i64>()?);
                cursor["time"] = tail["occurredAt"].clone();
            }
            "conflicts" => {
                cursor["time"] = tail["createdAt"].clone();
                cursor["id"] = tail["id"].clone();
            }
            _ => cursor["text"] = tail["sourceKey"].clone(),
        }
        check::same("page cursor", &cursor, &body)?;
        Ok(json!({"items":items,"nextCursor":encoded}))
    }

    async fn report(&self, window: &admin::Window<'_>, wire: &Value) -> Result<Value, BoxError> {
        let generated = window.timestamp(&wire["generatedAt"]).await?;
        let count = |sql: &'static str| async move {
            Ok::<i64, BoxError>(self.db.query_one(sql, &[]).await?.get(0))
        };
        let users = count("SELECT count(*) FROM users").await?;
        let active = count("SELECT count(*) FROM users WHERE enabled").await?;
        let guests = count("SELECT count(*) FROM guest_accounts").await?;
        let unclassified=count("SELECT count(*) FROM users u WHERE NOT EXISTS (SELECT 1 FROM mailboxes WHERE user_id=u.id AND is_primary) AND NOT EXISTS (SELECT 1 FROM guest_accounts WHERE user_id=u.id)").await?;
        let mut lifecycle = serde_json::Map::new();
        for r in self.db.query("SELECT coalesce(nullif(trim(sync_source),''),'unknown'),count(*) FROM users GROUP BY 1",&[]).await?{
 lifecycle.insert(r.get(0),json!(r.get::<_,i64>(1)));
 }
        Ok(json!({"schemaVersion":1,"generatedAt":generated,
 "people":{"total":users,"enabled":active,"disabled":users-active,"guests":guests,"members":users-guests,"unclassifiedWithoutMailbox":unclassified},
 "mailboxes":{"shared":count("SELECT count(*) FROM mailboxes WHERE user_id IS NULL AND resource_type IS NULL").await?,
 "resources":count("SELECT count(*) FROM mailboxes WHERE user_id IS NULL AND resource_type IS NOT NULL").await?},
 "lifecycleSources":lifecycle,
 "federationPairs":{"oidcComplete":0,"oidcPartial":0,"samlComplete":0,"samlPartial":0,"legacyInventoried":0},
 "protectedAccounts":{"total":1,"breakGlass":0,"sensitiveRoleHolders":1},
 "entitlementAmbiguity":{"distributionGroupMemberships":0,"adminRoleAssignments":0},
 "connectorSecrets":{"ad":"encrypted","ldap":"unset"},"blockers":[]}))
    }

    async fn export(&self, window: &admin::Window<'_>, wire: &Value) -> Result<Value, BoxError> {
        let schema: i64 = self
            .db
            .query_one("SELECT max(version)::bigint FROM schema_migrations", &[])
            .await?
            .get(0);
        let generated = window.timestamp(&wire["generatedAt"]).await?;
        let mut sources = vec![];
        for row in self.db.query("SELECT source_key,kind,state,generation::text,read_mode FROM identity_sources ORDER BY source_key",&[]).await?{
 let key:String=row.get(0);
 let links=if key==ALPHA_KEY{2}else{0};
 let open=match key.as_str(){ALPHA_KEY=>2,BETA_KEY=>1,_=>0};
 sources.push(json!({"sourceKey":key,"kind":row.get::<_,String>(1),"state":row.get::<_,String>(2),"generation":row.get::<_,String>(3),"readMode":row.get::<_,String>(4),"activeLinks":links,"openConflicts":open}));
 }
        let people = [0, 1, 2].map(|i| {
            let mut p = self.user(i);
            for k in ["displayName", "email", "sourceKey"] {
                p.as_object_mut().unwrap().remove(k);
            }
            p["accountClass"] = json!("member");
            p
        });
        let conflicts = [C1, C2, C3, C4].map(|id| {
            let mut c = candidate(id);
            c.as_object_mut().unwrap().remove("explanation");
            for k in ["createdAt", "expiresAt"] {
                c[k] = time(&c[k]);
            }
            c
        });
        let mut doc = json!({"manifestVersion":"1","schemaVersion":schema,"generatedAt":generated,"redactionPolicy":"identity-inventory-v1","people":people,"sources":sources,"conflicts":conflicts,"redactionCounts":{"emailsOmitted":3,"externalSubjectsOmitted":3,"candidateSubjectsOmitted":4,"secretsOmitted":0}});
        let canonical: String = self
            .db
            .query_one("SELECT $1::text::jsonb::text", &[&doc.to_string()])
            .await?
            .get(0);
        doc["sha256"] = json!(format!("{:x}", Sha256::digest(canonical.as_bytes())));
        Ok(doc)
    }
    fn results(&self, label: &str) -> Value {
        let mut items = vec![];
        for (i, (state, user, result)) in [
            (
                "completed",
                Some(self.other),
                json!({"ok":true,"note":"<x>"}),
            ),
            ("failed", Some(self.third), json!({"error":"conflict"})),
            ("skipped", None, json!({})),
        ]
        .into_iter()
        .enumerate()
        {
            let mut row = json!({"state":state,"result":result,"sequence":(i+1).to_string(),"createdAt":format!("2026-10-03T00:00:0{i}+00:00")});
            if let Some(id) = user {
                row["userId"] = json!(id.to_string());
            }
            items.push(row);
        }
        match label {
            "after-end" => items.clear(),
            "page" => items = vec![items.remove(1)],
            "page-limit" => items.truncate(2),
            _ => {}
        }
        let mut result = json!({"items":items,"nextSequence":null});
        if let Some(last) = items.last() {
            result["nextSequence"] = last["sequence"].clone();
        }
        result
    }
    pub async fn verify(
        &self,
        reply: &admin::Reply,
        window: &admin::Window<'_>,
        request: ReadCase<'_>,
    ) -> Result<(), BoxError> {
        let ReadCase {
            action,
            label,
            path,
            began,
            etag,
        } = request;
        if let Some((status, detail)) = refusal(action, label) {
            let audit = if detail == "Forbidden" {
                let perm = if label == "scoped" {
                    format!(
                        "{} (domain-scoped principal; org-wide-only surface, domain={})",
                        permission(action).replace('&', "|"),
                        self.scope
                    )
                } else {
                    permission(action).to_owned()
                };
                vec![admin::denied(path, &perm)]
            } else {
                vec![]
            };
            window.verify(&audit, &[])?;
            return reply.problem(&check::problem(status, "", detail));
        }
        window.verify(&[], &[])?;
        if matches!(label, "etag-match" | "etag-star") {
            return reply.with_headers(
                304,
                &Value::Null,
                &[("etag", etag.ok_or("missing original tag")?)],
            );
        }
        let wire = reply.json()?;
        let expected = match action {
            "person" => self.person().await?,
            "conflict" => self.conflict(label).await?,
            "source" | "source-export" => source_detail(label),
            "job" => {
                let running = label == "running";
                let id = if running { J_RUNNING } else { J_DONE };
                json!({"jobId":id,"kind":"diagnostics","state":if running{"queued"}else{"completed"},"terminal":!running,"cancelRequested":false,
 "progress":{"failed":0,"processed":7},"createdAt":"2026-10-01T00:00:00+00:00","expiresAt":"2026-10-07T00:00:00+00:00","sourceKey":ALPHA_KEY,"nextAction":"wait <&>","snapshotId":id})
            }
            "results" => self.results(label),
            "export" => self.export(window, &wire).await?,
            "inventory" => self.report(window, &wire).await?,
            "mappings" => {
                json!({"oidc":{"admin7-oidc-a":[{"idp_group":"g1","department_id":3},{"idp_group":"g2"}],"admin7-oidc-b":[]},"saml":{"admin7-idp-a":[{"idp_group":"eng <&>","distribution_group_id":5,"admin_role":"auditor","department_id":9},{"idp_group":"ops"}],"admin7-idp-b":[],"admin7-idp-c":[]}})
            }
            _ => self.list(action, label, &wire, began).await?,
        };
        let digest = Sha256::digest(&reply.bytes);
        let tag = format!("\"{digest:x}\"");
        let encoded = format!("sha-256={}", STANDARD.encode(digest));
        let mut extras = vec![];
        if !matches!(action, "mappings" | "inventory") {
            extras.push(("etag", tag.as_str()));
        }
        if action == "job" && label == "running" {
            extras.push(("retry-after", "2"));
        }
        if action == "export" {
            extras.push(("digest", encoded.as_str()));
            extras.push((
                "content-disposition",
                "attachment; filename=\"setjoin-identity-inventory.json\"",
            ));
        }
        reply.with_headers(200, &expected, &extras)
    }
}
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
