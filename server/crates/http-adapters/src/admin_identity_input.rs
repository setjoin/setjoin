//! Go `json.NewDecoder(r.Body).Decode(&struct)` semantics for the F01 admin
//! bodies: first value only, case-folded keys, null keeps zero values.
use serde::de::{MapAccess, Visitor};
use std::fmt;

pub use crate::guests_input::fold;

pub use setjoin_http_wire::input::read_first_json as first;

macro_rules! body {
    ($name:ident { $($field:ident : $ty:ty = $key:literal),+ $(,)? }) => {
        #[derive(Default)]
        pub struct $name { $(pub $field: $ty),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                struct Fields;
                impl<'de> Visitor<'de> for Fields {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<$name, E> {
                        Ok($name::default())
                    }
                    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<$name, M::Error> {
                        let mut body = $name::default();
                        while let Some(key) = map.next_key::<String>()? {
                            match fold(&key).as_str() {
                                $($key => {
                                    if let Some(value) = map.next_value::<Option<$ty>>()? {
                                        body.$field = value;
                                    }
                                })+
                                _ => {
                                    let _: serde::de::IgnoredAny = map.next_value()?;
                                }
                            }
                        }
                        Ok(body)
                    }
                }
                decoder.deserialize_any(Fields)
            }
        }
    };
}
body!(Alias {
    email: String = "email"
});
body!(Quota {
    quota_bytes: Option<i64> = "quotabytes",
    sending_quota_day: Option<i64> = "sendingquotaday"
});
body!(UserCreate {
    email: String = "email",
    display_name: String = "displayname",
    password: String = "password",
    is_local_admin: bool = "islocaladmin"
});
body!(UserUpdate {
    display_name: Option<String> = "displayname",
    enabled: Option<bool> = "enabled",
    is_local_admin: Option<bool> = "islocaladmin"
});
body!(PasswordReset {
    password: String = "password",
    must_change: Option<bool> = "mustchange"
});
body!(Entitlement {
    enabled: bool = "enabled"
});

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

body!(RoleCreate {
    name: String = "name",
    description: String = "description",
    permissions: Vec<Option<String>> = "permissions",
    domain_scope: Option<i64> = "domainscope"
});
body!(RoleUpdate {
    name: Option<String> = "name",
    description: Option<String> = "description",
    permissions: Vec<Option<String>> = "permissions",
    domain_scope: Option<i64> = "domainscope",
    sod_class: Option<String> = "sodclass"
});
body!(RoleAssign {
    user_id: i64 = "userid",
    domain_override: Option<i64> = "domainoverride",
    expires_at: Option<String> = "expiresat",
    scope_type: Option<String> = "scopetype",
    scope_id: Option<i64> = "scopeid",
    eligible: Option<bool> = "eligible"
});
body!(RoleBulk {
    user_ids: Vec<Option<i64>> = "userids",
    expires_at: Option<String> = "expiresat",
    scope_type: Option<String> = "scopetype",
    scope_id: Option<i64> = "scopeid",
    eligible: Option<bool> = "eligible"
});

/// A `[]string` element: JSON `null` decodes to the zero value.
pub fn strings(items: Vec<Option<String>>) -> Vec<String> {
    items.into_iter().map(Option::unwrap_or_default).collect()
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
