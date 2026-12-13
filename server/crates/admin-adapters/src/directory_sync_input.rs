//! A complete request object with exact field names. Optional fields
//! may be omitted and explicit null is valid only for nullable properties.
pub use setjoin_http_wire::input::read_json_object as first;

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub resolution: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldPolicy {
    #[serde(rename = "userId")]
    pub user_id: i64,
    pub field: String,
    pub policy: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    #[serde(rename = "userId")]
    pub user_id: i64,
    #[serde(rename = "krb5Principal")]
    pub krb5_principal: String,
}

/// Read from the gateway-validated request target.
pub fn query(uri: &hyper::Uri, name: &str) -> Option<String> {
    setjoin_http_wire::query::query_param(uri.query(), name)
}
