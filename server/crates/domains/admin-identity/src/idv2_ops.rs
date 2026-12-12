//! Admin identity (F01) slice `idv2-sources`, second half: the group mapping and
//! inventory reads, the identity job reads and the source detail. Reads only; the
//! writes live in `idv2_writes`. Wire shapes follow `encoding/json` (struct order or
//! sorted maps, HTML-escaped by the caller).
use super::idv2::Refusal;
use super::{s, sql};
use serde_json::Value;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::StatementFailure;

fn failed(detail: &str) -> Refusal {
    Refusal {
        status: 500,
        detail: detail.to_owned(),
        reducer: None,
    }
}

/// Go's `sensitiveList`: `SensitivePermissions` sorted.
pub const SENSITIVE: [&str; 34] = [
    "access.policy_write",
    "approvals.manage",
    "apps.manage",
    "audit.export",
    "backup.write",
    "chat.compliance_manage",
    "chat.ediscovery",
    "compliance.write",
    "directory.groups.manage",
    "domains.write",
    "drive.manage",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
    "exchange.assessment.decide",
    "exchange.assessment.delete",
    "exchange.assessment.publish",
    "exchange.assessment.run",
    "federation.manage",
    "guests.manage",
    "identity.write",
    "mail.export",
    "mail.offline_policy",
    "mail.security",
    "mam.write",
    "office.manage",
    "roles.manage",
    "security.write",
    "sharing.manage",
    "system.config",
    "system.recovery",
    "system.upgrade",
    "users.delete",
    "users.impersonate",
    "users.suspend",
];

fn member<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    object.get(name)
}

/// A failed component invalidates the whole list. Returning part of it could
/// turn a subsequent full replacement into an unintended deletion.
pub async fn group_mappings(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, Refusal> {
    use super::idv2_writes::{
        decode_group_mappings, render_group_mappings, validate_group_mappings,
    };
    use std::collections::BTreeMap;
    let unavailable = || failed("identity mappings unavailable");
    let parse = |raw: &str| -> Result<String, Refusal> {
        let list = decode_group_mappings(raw.as_bytes()).ok_or_else(unavailable)?;
        validate_group_mappings(&list).map_err(|_| unavailable())?;
        Ok(render_group_mappings(&list))
    };
    let mut saml = BTreeMap::new();
    let mut oidc = BTreeMap::new();
    for row in factory
        .run_admin_read_contract(admin, &sql::IDV2_GROUP_MAPPINGS_SAML, &[])
        .await
        .map_err(|_| unavailable())?
    {
        let idp: String = row.try_get(0).map_err(|_| unavailable())?;
        let raw: String = row.try_get(1).map_err(|_| unavailable())?;
        saml.insert(idp, parse(&raw)?);
    }
    for row in factory
        .run_admin_read_contract(admin, &sql::IDV2_GROUP_MAPPINGS_OIDC, &[])
        .await
        .map_err(|_| unavailable())?
    {
        let raw: String = row.try_get(1).map_err(|_| unavailable())?;
        let config: Value = serde_json::from_str(&raw).map_err(|_| unavailable())?;
        let name = config["name"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(unavailable)?;
        let items = match config.get("group_mappings") {
            None | Some(Value::Null) => "[]".to_string(),
            Some(value) => parse(&value.to_string())?,
        };
        if oidc.insert(name.to_owned(), items).is_some() {
            return Err(unavailable());
        }
    }
    let object = |m: &std::collections::BTreeMap<String, String>| {
        let items: Vec<String> = m.iter().map(|(k, v)| format!("{}:{v}", s(k))).collect();
        format!("{{{}}}", items.join(","))
    };
    Ok(format!(
        "{{\"oidc\":{},\"saml\":{}}}\n",
        object(&oidc),
        object(&saml)
    ))
}

fn inventory_failed() -> Refusal {
    failed("inventory unavailable")
}

/// `GET /admin/identity/inventory` on the admin pool.
pub async fn inventory(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, Refusal> {
    let people = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_PEOPLE, &[])
        .await
        .map_err(|_| inventory_failed())?;
    let people = people.first().ok_or_else(inventory_failed)?;
    let n =
        |row: &setjoin_pg::Row, i: usize| row.try_get::<_, i64>(i).map_err(|_| inventory_failed());
    let generated: String = people.try_get(10).map_err(|_| inventory_failed())?;
    let mailboxes = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_MAILBOXES, &[])
        .await
        .map_err(|_| inventory_failed())?;
    let mailboxes = mailboxes.first().ok_or_else(inventory_failed)?;
    let lifecycle = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_LIFECYCLE, &[])
        .await
        .map_err(|_| inventory_failed())?;
    let lifecycle: String = lifecycle
        .first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(inventory_failed)?;
    let Ok(Value::Object(lifecycle)) = serde_json::from_str::<Value>(&lifecycle) else {
        return Err(inventory_failed());
    };
    let legacy = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_LEGACY, &[])
        .await
        .map_err(|_| inventory_failed())?;
    let legacy = legacy.first().ok_or_else(inventory_failed)?;
    let sensitive: Vec<String> = SENSITIVE.iter().map(|p| (*p).to_owned()).collect();
    let protected = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_PROTECTED, &[&sensitive])
        .await
        .map_err(|_| inventory_failed())?;
    let protected = protected.first().ok_or_else(inventory_failed)?;
    let secrets = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_SECRETS, &[])
        .await
        .map_err(|_| inventory_failed())?;
    let secrets = secrets.first().ok_or_else(inventory_failed)?;
    let ad: String = secrets.try_get(0).map_err(|_| inventory_failed())?;
    let ldap: String = secrets.try_get(1).map_err(|_| inventory_failed())?;
    let unclassified = n(people, 5)?;
    let (oidc_partial, saml_partial, legacy_pairs) = (n(people, 7)?, n(people, 9)?, n(legacy, 0)?);
    let (groups, roles) = (n(legacy, 1)?, n(legacy, 2)?);
    let mut blockers: Vec<&str> = Vec::new();
    if unclassified > 0 {
        blockers.push("unclassified_user_without_primary_mailbox");
    }
    if oidc_partial > 0 || saml_partial > 0 || legacy_pairs > 0 {
        blockers.push("legacy_incomplete_federation_pair");
    }
    if groups > 0 || roles > 0 {
        blockers.push("legacy_sso_entitlement_provenance");
    }
    if ad == "attention_required" || ldap == "attention_required" {
        blockers.push("connector_secret_attention_required");
    }
    let sources: Vec<String> = lifecycle
        .iter()
        .map(|(k, v)| format!("{}:{}", s(k), v))
        .collect();
    let body = format!(
        "{{\"schemaVersion\":1,\"generatedAt\":{},\"people\":{{\"total\":{},\"enabled\":{},\"disabled\":{},\"guests\":{},\"members\":{},\"unclassifiedWithoutMailbox\":{}}},\
         \"mailboxes\":{{\"shared\":{},\"resources\":{}}},\"lifecycleSources\":{{{}}},\
         \"federationPairs\":{{\"oidcComplete\":{},\"oidcPartial\":{},\"samlComplete\":{},\"samlPartial\":{},\"legacyInventoried\":{}}},\
         \"protectedAccounts\":{{\"total\":{},\"breakGlass\":{},\"sensitiveRoleHolders\":{}}},\
         \"entitlementAmbiguity\":{{\"distributionGroupMemberships\":{},\"adminRoleAssignments\":{}}},\
         \"connectorSecrets\":{{\"ad\":{},\"ldap\":{}}},\"blockers\":[{}]}}\n",
        s(&generated),
        n(people, 0)?,
        n(people, 1)?,
        n(people, 2)?,
        n(people, 3)?,
        n(people, 4)?,
        unclassified,
        n(mailboxes, 0)?,
        n(mailboxes, 1)?,
        sources.join(","),
        n(people, 6)?,
        oidc_partial,
        n(people, 8)?,
        saml_partial,
        legacy_pairs,
        n(protected, 0)?,
        n(protected, 1)?,
        n(protected, 2)?,
        groups,
        roles,
        s(&ad),
        s(&ldap),
        blockers.iter().map(|b| s(b)).collect::<Vec<_>>().join(",")
    );
    Ok(body)
}

/// `GET /admin/identity/v2/inventory/export`: the reducer's jsonb text.
pub async fn inventory_export(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, Refusal> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::IDV2_INVENTORY_EXPORT, &[])
        .await
        .map_err(|e| classify(&e).unwrap_or_else(|| failed("identity inventory export failed")))?;
    rows.first()
        .ok_or_else(|| failed("identity inventory export failed"))?
        .try_get::<_, String>(0)
        .map_err(|_| failed("identity inventory export failed"))
}

/// `identity_job_read`: the jsonb text, empty when no row is visible to the actor.
pub async fn job(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    id: &str,
) -> Result<String, Refusal> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::IDV2_JOB_READ, &[&actor, &id])
        .await
        .map_err(|_| failed("identity job read failed"))?;
    let value = rows
        .first()
        .ok_or_else(|| failed("identity job read failed"))?
        .try_get::<_, Option<String>>(0)
        .map_err(|_| failed("identity job read failed"))?;
    Ok(value.unwrap_or_default())
}

/// `identity_job_results` after the permission re-check.
pub async fn job_results(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    id: &str,
    after: i64,
    limit: i32,
) -> Result<String, Refusal> {
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::IDV2_JOB_RESULTS,
            &[&actor, &id, &after, &limit],
        )
        .await
        .map_err(|e| classify(&e).unwrap_or_else(|| failed("identity job results failed")))?;
    let value = rows
        .first()
        .ok_or_else(|| failed("identity job results failed"))?
        .try_get::<_, Option<String>>(0)
        .map_err(|_| failed("identity job results failed"))?;
    Ok(value.unwrap_or_default())
}

/// A known reducer refusal projected like `reducererr.WriteClassified`.
pub fn classify(e: &StatementFailure) -> Option<Refusal> {
    let code = e.sqlstate.as_deref()?;
    let (status, detail) = match code {
        "BZ228" | "BZ241" => (400, "invalidArguments"),
        "BZ229" | "BZ230" | "BZ232" | "BZ233" | "BZ234" | "BZ235" | "BZ237" | "BZ238" | "BZ240" => {
            (409, "conflict")
        }
        "BZ231" => (422, "unprocessable"),
        "BZ236" | "BZ239" => (403, "forbidden"),
        _ => return None,
    };
    let class_remediation = match status {
        409 => "Refresh current state, resolve the conflict, and retry.",
        403 => "Complete the required authorization, approval, or recovery step before retrying.",
        400 => "Correct the request fields and retry.",
        _ => "Correct the requested operation using the documented runbook and retry.",
    };
    // A HINT's `remediation` replaces the class text; a malformed HINT is no reducer error.
    let remediation = match e.hint.as_deref().filter(|h| !h.is_empty()) {
        None => class_remediation.to_owned(),
        Some(hint) => {
            let Ok(Value::Object(object)) = serde_json::from_str::<Value>(hint) else {
                return None;
            };
            match member(&object, "remediation") {
                Some(Value::String(text)) if !text.is_empty() => text.clone(),
                None | Some(Value::Null) | Some(Value::String(_)) => class_remediation.to_owned(),
                Some(_) => return None,
            }
        }
    };
    Some(Refusal {
        status,
        detail: detail.to_owned(),
        reducer: Some((code.to_owned(), remediation)),
    })
}

/// Go's `identitySourceSecretCatalog`.
pub fn secret_catalog(kind: &str) -> &'static [&'static str] {
    match kind {
        "ad" | "ldap" => &["bindPassword"],
        "scim" => &["bearerToken"],
        "saml" => &["metadataClientSecret"],
        "oidc" => &["clientSecret"],
        _ => &[],
    }
}

/// The decrypted stored source (`identityStoredSourceDocument`).
pub struct Stored {
    /// Compacted JSON of `document` (what `json.Marshal` writes), `null` when absent.
    pub document: String,
    /// The stored bytes of `document` verbatim; empty when absent (Go's nil `RawMessage`).
    pub raw: String,
    pub secrets: std::collections::BTreeMap<String, String>,
}

/// `decodeStoredIdentitySource`: an empty envelope is an empty document, anything else
/// is opened and strictly decoded. Any failure is Go's one "cannot be decrypted" 500.
pub fn decode_stored(
    codec: &setjoin_config_secret::ConfigSecretCodec,
    key: &str,
    envelope: &[u8],
) -> Option<Stored> {
    if envelope.is_empty() {
        return Some(Stored {
            document: "null".into(),
            raw: String::new(),
            secrets: Default::default(),
        });
    }
    let plain = codec
        .decrypt(&format!("identity_source.{key}"), envelope)
        .ok()?;
    let text = std::str::from_utf8(&plain).ok()?;
    let members: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        setjoin_http_wire::input::parse_json(text.as_bytes()).ok()?;
    let mut stored = Stored {
        document: "null".into(),
        raw: String::new(),
        secrets: Default::default(),
    };
    for (name, raw) in &members {
        match name.as_str() {
            "document" => {
                stored.document = super::idv2::compact(raw.get());
                stored.raw = raw.get().to_owned();
            }
            "secrets" => {
                let parsed: Option<std::collections::BTreeMap<String, String>> =
                    serde_json::from_str(raw.get()).ok()?;
                stored.secrets = parsed.unwrap_or_default();
            }
            _ => return None,
        }
    }
    Some(stored)
}

/// One `identity_sources` row for the detail and the write paths.
pub struct SourceRow {
    pub id: i64,
    pub display_name: String,
    pub kind: String,
    pub state: String,
    pub generation: i64,
    pub mapping_version: i64,
    pub envelope: Vec<u8>,
    pub capabilities: String,
    pub last_success: Option<String>,
    pub last_failure: Option<String>,
    pub last_error: Option<String>,
}

/// `loadIdentitySource`; `None` is `pgx.ErrNoRows`.
pub async fn load_source(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    key: &str,
) -> Result<Option<SourceRow>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::IDV2_LOAD_SOURCE, &[&key])
        .await?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let bad = |_| StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid identity source row".into(),
    };
    Ok(Some(SourceRow {
        id: r.try_get(0).map_err(bad)?,
        display_name: r.try_get(1).map_err(bad)?,
        kind: r.try_get(2).map_err(bad)?,
        state: r.try_get(3).map_err(bad)?,
        generation: r.try_get(4).map_err(bad)?,
        mapping_version: r.try_get(5).map_err(bad)?,
        envelope: r
            .try_get::<_, Option<Vec<u8>>>(6)
            .map_err(bad)?
            .unwrap_or_default(),
        capabilities: r.try_get(7).map_err(bad)?,
        last_success: r.try_get(8).map_err(bad)?,
        last_failure: r.try_get(9).map_err(bad)?,
        last_error: r.try_get(10).map_err(bad)?,
    }))
}

/// `GET /admin/identity/v2/sources/{sourceKey}` body (sorted map keys, compact).
pub fn source_detail_body(key: &str, row: &SourceRow, stored: &Stored) -> String {
    let posture: Vec<String> = {
        let mut names: Vec<&str> = secret_catalog(&row.kind).to_vec();
        names.sort_unstable();
        names
            .iter()
            .map(|n| {
                format!(
                    "{}:{}",
                    s(n),
                    stored.secrets.get(*n).is_some_and(|v| !v.is_empty())
                )
            })
            .collect()
    };
    let opt = |v: &Option<String>| v.as_deref().map(s).unwrap_or_else(|| "null".into());
    format!(
        "{{\"capabilities\":{},\"displayName\":{},\"document\":{},\"generation\":{},\"kind\":{},\"lastErrorCode\":{},\"lastFailureAt\":{},\"lastSuccessAt\":{},\"mappingVersion\":{},\"secretConfigured\":{{{}}},\"sourceKey\":{},\"state\":{}}}",
        super::idv2::compact(&row.capabilities),
        s(&row.display_name),
        stored.document,
        s(&row.generation.to_string()),
        s(&row.kind),
        opt(&row.last_error),
        opt(&row.last_failure),
        opt(&row.last_success),
        s(&row.mapping_version.to_string()),
        posture.join(","),
        s(key),
        s(&row.state)
    )
}
