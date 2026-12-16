//! Named guest requests. The shared body reader rejects duplicate keys before deserialization.
use serde::{Deserialize, Deserializer};
use serde_json::{json, value::RawValue};
pub use setjoin_http_wire::input::{
    domain, read_json_object as read,
    time::{parse_time, timestamp},
};

/// Preserve the difference between an absent property and an explicit JSON null.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(d).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    #[serde(default, rename = "hostDomainId")]
    host: i64,
    #[serde(default)]
    name: String,
    can_post: Option<bool>,
    history_from_join: Option<bool>,
    allow_download: Option<bool>,
    allow_meet_create: Option<bool>,
    allow_meet_host: Option<bool>,
    can_initiate_dm: Option<bool>,
    allow_native_shell: Option<bool>,
    #[serde(default, rename = "defaultExpiryDays", deserialize_with = "present")]
    days: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present")]
    apps: Option<Box<RawValue>>,
}
impl Profile {
    pub fn payload(self) -> Result<String, &'static str> {
        if self.host <= 0 {
            return Err("invalid hostDomainId");
        }
        let boolean =
            |value: Option<bool>| value.ok_or("all guest profile boolean fields are required");
        let mut result = json!({
            "hostDomainId":self.host,"name":self.name,
            "canPost":boolean(self.can_post)?,
            "historyFromJoin":boolean(self.history_from_join)?,
            "allowDownload":boolean(self.allow_download)?,
            "allowMeetCreate":boolean(self.allow_meet_create)?,
            "allowMeetHost":boolean(self.allow_meet_host)?,
            "canInitiateDm":boolean(self.can_initiate_dm)?,
            "allowNativeShell":boolean(self.allow_native_shell)?
        });
        let days = self.days.ok_or("defaultExpiryDays is required")?;
        result["defaultExpiryDays"] = json!(serde_json::from_str::<Option<i64>>(days.get())
            .map_err(|_| "defaultExpiryDays must be an integer or null")?);
        let apps = self.apps.ok_or("apps is required")?;
        result["apps"] =
            json!(serde_json::from_str::<Vec<String>>(apps.get())
                .map_err(|_| "apps must be an array")?);
        Ok(result.to_string())
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    #[serde(default, rename = "profileId", deserialize_with = "present")]
    value: Option<Box<RawValue>>,
}
impl Assignment {
    pub fn target(self) -> Result<Option<i64>, &'static str> {
        let value = self.value.ok_or("profileId is required")?;
        if value.get() == "null" {
            return Ok(None);
        }
        serde_json::from_str::<i64>(value.get())
            .ok()
            .filter(|n| *n > 0)
            .map(Some)
            .ok_or("invalid profileId")
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sponsor {
    #[serde(default, rename = "sponsorUserId")]
    pub user: i64,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    #[serde(default, rename = "domain")]
    pub value: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoke {
    #[serde(default, rename = "expectedInviteId")]
    pub value: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    #[serde(default, rename = "invitedEmail")]
    pub email: String,
    pub message: Option<String>,
}
/// Identity's ASCII-only address fold precedes structural validation.
pub fn email(raw: &str) -> Result<String, &'static str> {
    let folded = raw.trim().to_ascii_lowercase();
    let value = mailparse::addrparse(&folded)
        .ok()
        .and_then(|xs| {
            if xs.len() == 1 {
                match &xs[0] {
                    mailparse::MailAddr::Single(a) => Some(a.addr.clone()),
                    _ => None,
                }
            } else {
                None
            }
        })
        .unwrap_or(folded);
    if value.is_empty() {
        return Err("email must not be empty");
    }
    if value.len() > 254 {
        return Err("email exceeds 254 characters");
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("email contains control character");
    }
    let Some((local, host)) = value
        .rsplit_once('@')
        .filter(|(l, h)| !l.is_empty() && !h.is_empty())
    else {
        return Err("invalid email format");
    };
    if local.contains("..") {
        return Err("local-part contains consecutive dots");
    }
    if local.starts_with('.') {
        return Err("local-part starts with a dot");
    }
    if local.ends_with('.') {
        return Err("local-part ends with a dot");
    }
    if !local.is_ascii() {
        return Err("non-ASCII local-part requires SMTPUTF8");
    }
    if host.starts_with('[') && host.ends_with(']') {
        return Err("IP domain literals are not supported");
    }
    if !host.contains('.') {
        return Err("domain must contain at least one dot");
    }
    if host.contains('_') {
        return Err("domain contains underscore");
    }
    if value.chars().any(char::is_whitespace) && !local.starts_with('"') {
        return Err("invalid email format");
    }
    if mailparse::addrparse(&value).is_err() {
        return Err("invalid email format");
    }
    Ok(value)
}

fn expiry<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|v| timestamp(&v))
        .transpose()
        .map_err(|_| serde::de::Error::custom("invalid time"))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    #[serde(default)]
    pub email: String,
    #[serde(default, rename = "displayName")]
    pub name: String,
    #[serde(default, rename = "expiresAt", deserialize_with = "expiry")]
    pub expires: Option<String>,
    #[serde(rename = "profileId")]
    pub profile: Option<i64>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reinvite {
    #[serde(default, rename = "expiresAt", deserialize_with = "expiry")]
    pub value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpiryRequest {
    #[serde(rename = "expiresAt")]
    value: Option<String>,
}
#[derive(Default, Deserialize)]
#[serde(try_from = "ExpiryRequest")]
pub struct Expires {
    pub value: Option<String>,
    pub zero: bool,
}
impl TryFrom<ExpiryRequest> for Expires {
    type Error = &'static str;
    fn try_from(request: ExpiryRequest) -> Result<Self, Self::Error> {
        let Some(raw) = request.value else {
            return Ok(Self::default());
        };
        let t = parse_time(&raw).map_err(|_| "invalid time")?;
        Ok(Self {
            value: Some(timestamp(&raw).map_err(|_| "invalid time")?),
            zero: t.as_second() == -62135596800 && t.subsec_nanosecond() == 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::email;

    #[test]
    fn guest_address_folds_ascii_and_preserves_the_first_validation_error() {
        assert_eq!(
            email(" Team Lead <Alice+Guest@Example.TEST> ").as_deref(),
            Ok("alice+guest@example.test")
        );
        assert_eq!(
            email(&format!("{}@example.test", "a".repeat(242))),
            Err("email exceeds 254 characters")
        );
        for (input, reason) in [
            (" ", "email must not be empty"),
            ("no-domain", "invalid email format"),
            (".first@example.test", "local-part starts with a dot"),
            ("last.@example.test", "local-part ends with a dot"),
            (
                "two..dots@example.test",
                "local-part contains consecutive dots",
            ),
            (
                "姓名@example.test",
                "non-ASCII local-part requires SMTPUTF8",
            ),
            ("guest@[127.0.0.1]", "IP domain literals are not supported"),
            ("guest@local", "domain must contain at least one dot"),
            ("guest@invalid_domain.test", "domain contains underscore"),
            ("guest space@example.test", "invalid email format"),
        ] {
            assert_eq!(email(input), Err(reason), "{input:?}");
        }
    }
}
