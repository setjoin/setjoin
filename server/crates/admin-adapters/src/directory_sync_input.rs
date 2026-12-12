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

/// `strconv.Atoi`/`ParseInt` with the error ignored: syntax errors give 0 and
/// range errors saturate.
pub fn atoi(text: &str) -> i64 {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    match digits.parse::<i64>() {
        Ok(n) if negative => -n,
        Ok(n) => n,
        Err(_) if negative => i64::MIN,
        Err(_) => i64::MAX,
    }
}

/// Go `r.URL.Query().Get(name)`: pairs with `;` or bad escapes are dropped.
pub fn query(uri: &hyper::Uri, name: &str) -> Option<String> {
    setjoin_http_wire::query::query_param(uri.query(), name)
}
