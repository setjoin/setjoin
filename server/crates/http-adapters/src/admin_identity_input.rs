//! A complete request object with exact field names. Optional fields
//! may be omitted and explicit null is valid only for nullable properties.
pub use setjoin_http_wire::input::read_json_object as first;

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alias {
    pub email: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    #[serde(rename = "quotaBytes")]
    pub quota_bytes: Option<i64>,
    #[serde(rename = "sendingQuotaDay")]
    pub sending_quota_day: Option<i64>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCreate {
    pub email: String,
    #[serde(default)]
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    #[serde(rename = "isLocalAdmin")]
    pub is_local_admin: bool,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserUpdate {
    #[serde(rename = "displayName")]
    pub display_name: Option<String>,
    pub enabled: Option<bool>,
    #[serde(rename = "isLocalAdmin")]
    pub is_local_admin: Option<bool>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReset {
    pub password: String,
    #[serde(rename = "mustChange")]
    pub must_change: Option<bool>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entitlement {
    pub enabled: bool,
}

pub use setjoin_http_wire::query::atoi;

/// Go `r.URL.Query().Get(name)`: pairs with `;` or bad escapes are dropped.
pub fn query(uri: &hyper::Uri, name: &str) -> Option<String> {
    setjoin_http_wire::query::query_param(uri.query(), name)
}

/// Go's `identity.ValidateAndCanonicalizeEmail`: structural validation, then the
/// RFC 2142 reserved local-part gate (a quoted local part is judged unquoted).
pub fn address(raw: &str) -> Result<String, &'static str> {
    let value = crate::guests_input::email(raw)?;
    let local = value.rsplit_once('@').map_or("", |(local, _)| local);
    let bare = local
        .strip_prefix('"')
        .and_then(|l| l.strip_suffix('"'))
        .unwrap_or(local);
    if [
        "postmaster",
        "abuse",
        "webmaster",
        "hostmaster",
        "mailer-daemon",
        "nobody",
    ]
    .contains(&bare)
    {
        return Err("email local-part is reserved (RFC 2142)");
    }
    Ok(value)
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleCreate {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(rename = "domainScope")]
    pub domain_scope: Option<i64>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleUpdate {
    pub name: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(rename = "domainScope")]
    pub domain_scope: Option<i64>,
    #[serde(rename = "sodClass")]
    pub sod_class: Option<String>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleAssign {
    #[serde(rename = "userId")]
    pub user_id: i64,
    #[serde(rename = "domainOverride")]
    pub domain_override: Option<i64>,
    #[serde(rename = "expiresAt")]
    pub expires_at: Option<String>,
    #[serde(rename = "scopeType")]
    pub scope_type: Option<String>,
    #[serde(rename = "scopeId")]
    pub scope_id: Option<i64>,
    pub eligible: Option<bool>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBulk {
    #[serde(rename = "userIds")]
    pub user_ids: Vec<i64>,
    #[serde(rename = "expiresAt")]
    pub expires_at: Option<String>,
    #[serde(rename = "scopeType")]
    pub scope_type: Option<String>,
    #[serde(rename = "scopeId")]
    pub scope_id: Option<i64>,
    pub eligible: Option<bool>,
}

pub use setjoin_http_wire::input::time::{rfc3339, timestamptz};

#[cfg(test)]
mod tests {
    use super::{rfc3339, timestamptz};

    fn utc(raw: &str) -> Option<String> {
        rfc3339(raw).map(timestamptz)
    }

    #[test]
    fn rfc3339_matches_go_time_parse() {
        assert_eq!(
            utc("2031-01-01T00:00:00+02:00").as_deref(),
            Some("2030-12-31 22:00:00.000000+00")
        );
        assert_eq!(
            utc("2031-02-28T10:20:30.123456789Z").as_deref(),
            Some("2031-02-28 10:20:30.123456+00")
        );
        assert!(utc("2031-02-29T00:00:00Z").is_none(), "no leap day");
        assert!(utc("2028-02-29T00:00:00Z").is_some());
        assert!(utc("2031-01-01T24:00:00Z").is_none());
        assert!(utc("2031-01-01T00:00:60Z").is_none());
        assert!(utc("2031-01-01t00:00:00Z").is_none());
        assert!(utc("2031-01-01T00:00:00z").is_none());
        assert!(utc("2031-01-01T00:00:00").is_none(), "zone required");
        assert!(utc("2031-01-01T00:00:00.Z").is_none());
        assert!(utc("tomorrow").is_none());
        assert!(utc("9999-12-31T23:59:59-01:00").is_none());
        assert!(utc("0000-01-01T00:00:00+01:00").is_some());
    }
}
