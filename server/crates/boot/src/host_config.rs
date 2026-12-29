//! Host configuration applies compiled defaults, YAML, then environment overrides.
//! The service manager loads the environment file.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const OPTIONAL_JWT_SECRETS: [(&str, &str); 3] = [
    ("JWT_MAIL_ATTACHMENT_SECRET", "jwt.mail_attachment_secret"),
    (
        "JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET",
        "jwt.mail_attachment_previous_secret",
    ),
    (
        "JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET",
        "jwt.link_protect_token_previous_secret",
    ),
];

pub(super) const IDENTITY_SECRET_ENV_KEYS: [&str; 3] = [
    "IDENTITY_CONFIG_SECRET_KEY",
    "IDENTITY_CONFIG_SECRET_KEY_VERSION",
    "IDENTITY_CONFIG_SECRET_RETIRING_KEYS",
];

const BOOT_FILE_ENV_KEYS: [&str; 5] = [
    "CONFIG_PATH",
    "GEOIP_DB_PATH",
    "GEOIP_DB_SHA256",
    "TLS_CERT",
    "TLS_KEY",
];

const SCOPED_SECRET_ENV_KEYS: [&str; 6] = [
    "MAIL_ATTACHMENT_TOKEN_SECRET",
    "MAIL_ATTACHMENT_TOKEN_PREVIOUS_SECRET",
    "DRIVE_NATIVE_TOKEN_SECRET",
    "APPROVAL_LINK_SECRET",
    "WEBHOOK_SECRET_KEY",
    "DEVICE_HMAC_KEY",
];

#[derive(Clone)]
pub struct HostConfig {
    values: BTreeMap<String, Value>,
    file_keys: BTreeSet<String>,
    scoped_secrets: BTreeMap<String, String>,
}
impl HostConfig {
    pub fn load(environment: &BTreeMap<String, String>) -> Result<Self, String> {
        let ordered: Vec<(String, String)> = environment
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Self::load_ordered(&ordered)
    }
    pub fn load_ordered(environment: &[(String, String)]) -> Result<Self, String> {
        let yaml = match environment
            .iter()
            .rev()
            .find(|(k, _)| k == "SETJOIN_CONFIG")
            .map(|(_, v)| v.as_str())
            .filter(|p| !p.is_empty())
        {
            Some(path) => std::fs::read_to_string(path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    format!("open {path}: no such file or directory")
                } else {
                    format!("open {path}: {error}")
                }
            })?,
            None => String::new(),
        };
        Self::parse_ordered(&yaml, environment)
    }
    pub fn set_network_mode(&mut self, mode: String) {
        self.values.insert("network.mode".into(), mode.into());
    }

    pub fn parse(yaml: &str, environment: &BTreeMap<String, String>) -> Result<Self, String> {
        let ordered: Vec<(String, String)> = environment
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Self::parse_ordered(yaml, &ordered)
    }
    pub fn parse_ordered(yaml: &str, environment: &[(String, String)]) -> Result<Self, String> {
        let env_get = |k: &str| {
            environment
                .iter()
                .rev()
                .find(|(name, _)| name == k)
                .map(|(_, value)| value.as_str())
        };
        let env_has = |k: &str| environment.iter().any(|(name, _)| name == k);
        let mut values: BTreeMap<String, Value> =
            serde_json::from_str(include_str!("defaults.json"))
                .map_err(|_| "invalid compiled host defaults")?;
        let mut file = BTreeMap::new();
        if !yaml.trim().is_empty() {
            let normalized_yaml = normalize_yaml_underscore_numbers(yaml);
            let value: Value =
                serde_saphyr::from_str(&normalized_yaml).map_err(|e| format!("yaml: {e}"))?;
            if !value.is_null() && !value.is_object() {
                return Err("yaml: configuration must be a mapping".into());
            }
            flatten("", &value, &mut file);
        }
        let mut file_keys: BTreeSet<String> = file.keys().cloned().collect();
        values.extend(file);
        let mut scoped_secrets = BTreeMap::new();
        for (name, value) in environment {
            if SCOPED_SECRET_ENV_KEYS.contains(&name.as_str()) {
                scoped_secrets.insert(name.clone(), value.clone());
            }
            let key = transform(name);
            let key = if values.contains_key(&key) {
                Some(key)
            } else {
                let candidates: Vec<_> = values
                    .keys()
                    .filter(|key| key.replace('.', "_").eq_ignore_ascii_case(name))
                    .cloned()
                    .collect();
                (candidates.len() == 1).then(|| candidates[0].clone())
            };
            if let Some(key) = key {
                file_keys.insert(key.clone());
                values.insert(key, value.clone().into());
            }
        }
        for (key, name, default) in [
            ("s3.endpoint", "MINIO_ENDPOINT", "127.0.0.1:9000"),
            ("s3.access_key", "MINIO_ACCESS_KEY", ""),
            ("s3.secret_key", "MINIO_SECRET_KEY", ""),
            ("s3.bucket", "MINIO_BUCKET", "mailblobs"),
        ] {
            if values.get(key).and_then(Value::as_str) == Some(default) {
                if let Some(value) = env_get(name).filter(|v| !v.is_empty()) {
                    values.insert(key.into(), value.to_owned().into());
                    file_keys.insert(key.into());
                }
            }
        }
        // Mirror Go config.go:615-620 and 634-637 fallback rules when the explicit env vars are absent.
        if !env_has("INTERNAL_DOMAINS")
            && values.get("internal.domains").and_then(Value::as_str) == Some("localhost")
        {
            if let Some(host) = env_get("HOSTNAME").filter(|v| !v.is_empty()) {
                values.insert("internal.domains".into(), host.to_owned().into());
                file_keys.insert("internal.domains".into());
            }
        }
        let worm_mode = values
            .get("worm.mode")
            .and_then(Value::as_str)
            .ok_or("WORM_MODE must be a string")?;
        let worm_mode_non_empty = !worm_mode.is_empty();
        if worm_mode_non_empty
            && matches!(
                values.get("worm.retention_days"),
                Some(Value::Object(_) | Value::Array(_) | Value::Null)
            )
        {
            return Err("WORM_RETENTION_DAYS must be a scalar".into());
        }
        if !env_has("WORM_LEGAL_HOLD_ENABLED") {
            values.insert(
                "worm.legal_hold_enabled".into(),
                Value::Bool(worm_mode_non_empty),
            );
            if worm_mode_non_empty || file_keys.contains("worm.legal_hold_enabled") {
                file_keys.insert("worm.legal_hold_enabled".into());
            }
        }
        // Installation folds case and replaces dots with underscores. Reserve
        // compiled names even when unset so YAML cannot shadow a checked key
        // (or publish an owner DSN that admission saw as absent).
        let mut names = BTreeSet::from(["WORM__MODE".to_owned()]);
        for (key, alias) in [("tls.cert", "TLS_CERT_FILE"), ("tls.key", "TLS_KEY_FILE")] {
            if file_keys.contains(key) {
                names.insert(alias.to_owned());
            }
        }
        for (key, value) in &values {
            if key.contains(['=', '\0']) || value.as_str().is_some_and(|s| s.contains('\0')) {
                return Err("invalid startup environment name or value".into());
            }
            let name = key.replace('.', "_").to_ascii_uppercase();
            if BOOT_FILE_ENV_KEYS.contains(&name.as_str())
                && matches!(value, Value::Object(_) | Value::Array(_) | Value::Null)
            {
                return Err(format!("{name} must be a scalar"));
            }
            if file_keys.contains(key) && SCOPED_SECRET_ENV_KEYS.contains(&name.as_str()) {
                let secret = value.as_str().ok_or("scoped secret must be a string")?;
                scoped_secrets.insert(name.clone(), secret.to_owned());
            }
            if !names.insert(name) {
                return Err("ambiguous startup environment setting".into());
            }
        }
        Ok(Self {
            values,
            file_keys,
            scoped_secrets,
        })
    }
    /// A subsystem with its own defaults must only inherit operator overrides.
    /// In particular the gateway's default listen.addr is not an auth listener.
    pub fn explicit(&self, key: &str) -> Option<String> {
        if !self.file_keys.contains(key) {
            return None;
        }
        match self.values.get(key)? {
            Value::Bool(_) | Value::Number(_) | Value::String(_) => Some(self.string(key)),
            _ => None,
        }
    }
    pub fn string(&self, key: &str) -> String {
        match self.values.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }
    pub fn boolean(&self, key: &str) -> bool {
        match self.values.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => {
                n.as_f64() == Some(1.0) || n.as_i64() == Some(1) || n.as_u64() == Some(1)
            }
            Some(Value::String(s)) => {
                matches!(s.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
            }
            _ => false,
        }
    }
    /// The operator-visible settings used by the HTTP host.
    pub fn projection(&self) -> Value {
        let mut out = serde_json::Map::new();
        for key in [
            "network.mode",
            "website.dir",
            "scim.enabled",
            "ad.sync_enabled",
            "ldap.sync_enabled",
            "imap.tls_addr",
            "auth.login_field",
            "auth.login_domain_hint",
            "crypto.algorithm_profile",
        ] {
            let value = if key.ends_with("enabled") {
                self.boolean(key).to_string()
            } else {
                self.string(key)
            };
            out.insert(key.into(), value.into());
        }
        out.into()
    }
    /// Bridge existing startup adapters to resolved file/env keys, including
    /// aliases such as SCIM__ENABLED. Defaults alone do not populate env. Call only
    /// once, BEFORE constructing the async runtime or starting any tasks.
    pub fn install_startup_environment(&self) {
        for key in &self.file_keys {
            // Publishing the YAML value as an environment override here would
            // permanently shadow changes to this reloadable key on SIGHUP.
            if key == "internal.api_key" {
                continue;
            }
            let name = key.replace('.', "_").to_ascii_uppercase();
            let env_value = if key == "s3.secure"
                && matches!(
                    self.values.get(key.as_str()),
                    Some(Value::Bool(_) | Value::Number(_))
                ) {
                if self.boolean(key) {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                }
            } else if key == "worm.retention_days" {
                canonical_worm_retention_value(self.values.get(key.as_str()))
                    .unwrap_or_else(|| self.string(key))
            } else {
                self.string(key)
            };
            std::env::set_var(&name, env_value);
            // Existing protocol adapters use Go's field-oriented spelling.
            match key.as_str() {
                "tls.cert" => std::env::set_var("TLS_CERT_FILE", self.string(key)),
                "tls.key" => std::env::set_var("TLS_KEY_FILE", self.string(key)),
                _ => {}
            }
        }
    }
}
fn valid_underscore_digits(s: &str, pred: fn(u8) -> bool) -> bool {
    let bytes = s.as_bytes();
    let mut saw_digit = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            if i == 0 || i + 1 == bytes.len() || bytes[i - 1] == b'_' || bytes[i + 1] == b'_' {
                return false;
            }
        } else if pred(b) {
            saw_digit = true;
        } else {
            return false;
        }
    }
    saw_digit
}

fn parse_go_hex_float64(s: &str) -> Option<f64> {
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let rest = rest
        .strip_prefix("0x")
        .or_else(|| rest.strip_prefix("0X"))?;
    let p_idx = rest.find(['p', 'P'])?;
    let mant_raw = &rest[..p_idx];
    let exp_raw = &rest[p_idx + 1..];
    let (exp_neg, exp_digits) = if let Some(r) = exp_raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = exp_raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, exp_raw)
    };
    if !valid_underscore_digits(exp_digits, |b| b.is_ascii_digit()) {
        return None;
    }
    let exp_mag: i32 = exp_digits.replace('_', "").parse().ok()?;
    let exp_p = if exp_neg { -exp_mag } else { exp_mag };
    let (int_hex, frac_hex) = match mant_raw.split_once('.') {
        Some((i, f)) => {
            if !i.is_empty()
                && !valid_underscore_digits(i.strip_prefix('_').unwrap_or(i), |b| {
                    b.is_ascii_hexdigit()
                })
            {
                return None;
            }
            if !f.is_empty() && !valid_underscore_digits(f, |b| b.is_ascii_hexdigit()) {
                return None;
            }
            (i, f)
        }
        None => {
            if !valid_underscore_digits(mant_raw.strip_prefix('_').unwrap_or(mant_raw), |b| {
                b.is_ascii_hexdigit()
            }) {
                return None;
            }
            (mant_raw, "")
        }
    };
    let int_clean = int_hex.replace('_', "");
    let frac_clean = frac_hex.replace('_', "");
    if int_clean.is_empty() && frac_clean.is_empty() {
        return None;
    }
    let mut val = 0.0_f64;
    for b in int_clean.bytes() {
        val = val * 16.0 + (b as char).to_digit(16)? as f64;
    }
    let mut frac_scale = 1.0_f64 / 16.0;
    for b in frac_clean.bytes() {
        val += ((b as char).to_digit(16)? as f64) * frac_scale;
        frac_scale /= 16.0;
    }
    let scaled = val * 2.0_f64.powi(exp_p);
    let result = if neg { -scaled } else { scaled };
    result.is_finite().then_some(result)
}

fn parse_go_float64(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
        return parse_go_hex_float64(s);
    }
    let mantissa = match unsigned.find(['e', 'E']) {
        Some(idx) => {
            let exp_raw = &unsigned[idx + 1..];
            let exp_digits = exp_raw.strip_prefix(['+', '-']).unwrap_or(exp_raw);
            if !valid_underscore_digits(exp_digits, |b| b.is_ascii_digit()) {
                return None;
            }
            &unsigned[..idx]
        }
        None => unsigned,
    };
    match mantissa.split_once('.') {
        Some((int_part, frac_part)) => {
            if int_part.is_empty() && frac_part.is_empty() {
                return None;
            }
            if !int_part.is_empty() && !valid_underscore_digits(int_part, |b| b.is_ascii_digit()) {
                return None;
            }
            if !frac_part.is_empty() && !valid_underscore_digits(frac_part, |b| b.is_ascii_digit())
            {
                return None;
            }
        }
        None => {
            if !valid_underscore_digits(mantissa, |b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    let v: f64 = s.replace('_', "").parse().ok()?;
    v.is_finite().then_some(v)
}

fn normalize_go_yaml_number(raw: &str) -> Option<String> {
    let sign = if raw.starts_with('-') { "-" } else { "" };
    let unsigned = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    if let Some(hex) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        if !raw.contains('_') {
            return None;
        }
        let digits = hex.strip_prefix('_').unwrap_or(hex);
        if valid_underscore_digits(digits, |b| b.is_ascii_hexdigit()) {
            return Some(raw.replace('_', ""));
        }
        return None;
    }
    if let Some(oct) = unsigned
        .strip_prefix("0o")
        .or_else(|| unsigned.strip_prefix("0O"))
    {
        if !raw.contains('_') {
            return None;
        }
        let digits = oct.strip_prefix('_').unwrap_or(oct);
        if valid_underscore_digits(digits, |b| matches!(b, b'0'..=b'7')) {
            return Some(raw.replace('_', ""));
        }
        return None;
    }
    if let Some(bin) = unsigned
        .strip_prefix("0b")
        .or_else(|| unsigned.strip_prefix("0B"))
    {
        if !raw.contains('_') {
            return None;
        }
        let digits = bin.strip_prefix('_').unwrap_or(bin);
        if valid_underscore_digits(digits, |b| matches!(b, b'0' | b'1')) {
            return Some(raw.replace('_', ""));
        }
        return None;
    }
    if unsigned.starts_with('0') && unsigned.len() > 1 && !unsigned.contains(['.', 'e', 'E']) {
        let digits = unsigned[1..].strip_prefix('_').unwrap_or(&unsigned[1..]);
        if valid_underscore_digits(digits, |b| matches!(b, b'0'..=b'7')) {
            if let Ok(v) = i64::from_str_radix(&digits.replace('_', ""), 8) {
                return Some(format!("{sign}{v}"));
            }
        }
        return None;
    }
    if !raw.contains('_') {
        return None;
    }
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(idx) => {
            let exp_raw = &unsigned[idx + 1..];
            let exp = exp_raw.strip_prefix(['+', '-']).unwrap_or(exp_raw);
            if !valid_underscore_digits(exp, |b| b.is_ascii_digit()) {
                return None;
            }
            (&unsigned[..idx], Some(exp))
        }
        None => (unsigned, None),
    };
    let int_ok = |part: &str| {
        part == "0"
            || (part
                .as_bytes()
                .first()
                .is_some_and(|b| matches!(b, b'1'..=b'9'))
                && valid_underscore_digits(part, |b| b.is_ascii_digit()))
    };
    if let Some((int_part, frac_part)) = mantissa.split_once('.') {
        if int_part.is_empty() && frac_part.is_empty() {
            return None;
        }
        if !int_part.is_empty() && !int_ok(int_part) {
            return None;
        }
        if !frac_part.is_empty() && !valid_underscore_digits(frac_part, |b| b.is_ascii_digit()) {
            return None;
        }
        return Some(raw.replace('_', ""));
    }
    if int_ok(mantissa) && exponent.is_some() {
        return Some(raw.replace('_', ""));
    }
    if int_ok(mantissa) {
        return Some(raw.replace('_', ""));
    }
    None
}

fn normalize_yaml_underscore_numbers(yaml: &str) -> String {
    use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle};

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for item in Parser::new_from_str(yaml) {
        let Ok((event, span)) = item else {
            return yaml.to_owned();
        };
        let Event::Scalar(text, style, _, tag) = event else {
            continue;
        };
        let is_numeric_tag = tag.as_ref().is_some_and(|t| {
            (t.handle() == "tag:yaml.org,2002:" && matches!(t.suffix(), "int" | "float"))
                || (t.handle().is_empty()
                    && matches!(
                        t.suffix(),
                        "tag:yaml.org,2002:int" | "tag:yaml.org,2002:float"
                    ))
        });
        if tag.is_some() && !is_numeric_tag {
            continue;
        }
        if tag.is_none() && style != ScalarStyle::Plain {
            continue;
        }
        let Some(normalized) = normalize_go_yaml_number(text.as_ref()) else {
            continue;
        };
        let (Some(start), Some(end)) = (span.start.byte_offset(), span.end.byte_offset()) else {
            continue;
        };
        match style {
            ScalarStyle::Plain => {
                if yaml.get(start..end) == Some(text.as_ref()) {
                    edits.push((start, end, normalized));
                }
            }
            ScalarStyle::DoubleQuoted => {
                if end >= start + 2
                    && yaml.as_bytes().get(start) == Some(&b'"')
                    && yaml.as_bytes().get(end - 1) == Some(&b'"')
                    && yaml.get(start + 1..end - 1) == Some(text.as_ref())
                {
                    edits.push((start, end, format!("\"{normalized}\"")));
                }
            }
            ScalarStyle::SingleQuoted
                if end >= start + 2
                    && yaml.as_bytes().get(start) == Some(&b'\'')
                    && yaml.as_bytes().get(end - 1) == Some(&b'\'')
                    && yaml.get(start + 1..end - 1) == Some(text.as_ref()) =>
            {
                edits.push((start, end, format!("'{normalized}'")));
            }
            _ => {}
        }
    }
    if edits.is_empty() {
        return yaml.to_owned();
    }
    edits.sort_by_key(|(start, _, _)| *start);
    let mut out = String::with_capacity(yaml.len());
    let mut cursor = 0usize;
    for (start, end, replacement) in edits {
        if start < cursor {
            continue;
        }
        out.push_str(&yaml[cursor..start]);
        out.push_str(&replacement);
        cursor = end;
    }
    out.push_str(&yaml[cursor..]);
    out
}

fn canonical_worm_retention_value(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                n.as_f64()
                    .filter(|f| {
                        f.is_finite() && *f >= (i64::MIN as f64) && *f < 9_223_372_036_854_775_808.0
                    })
                    .map(|f| (f as i64).to_string())
            }
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(exact) = trimmed.parse::<i64>() {
                return Some(exact.to_string());
            }
            parse_go_float64(trimmed)
                .filter(|f| *f >= (i64::MIN as f64) && *f < 9_223_372_036_854_775_808.0)
                .map(|f| (f as i64).to_string())
        }
        _ => None,
    }
}

fn transform(name: &str) -> String {
    let mut key = name.to_lowercase().replace("__", ".");
    if let Some(at) = key.find('_') {
        key.replace_range(at..=at, ".");
    }
    key
}
fn flatten(prefix: &str, value: &Value, out: &mut BTreeMap<String, Value>) {
    if let Value::Object(map) = value {
        // Keep malformed scalar settings visible to admission after env overrides.
        let name = prefix.replace('.', "_").to_ascii_uppercase();
        if [
            "DB_OWNER_DSN",
            "WORM_MODE",
            "WORM_RETENTION_DAYS",
            "CRYPTO_ALGORITHM_PROFILE",
            "DB_ENCRYPTION_KEY",
            "AUDIT_HMAC_KEY",
            "JWT_LINK_PROTECT_TOKEN_VERSION",
            "S3_ENDPOINT",
            "S3_BUCKET",
            "S3_SECURE",
            "SANDBOX_FAIL_MODE",
            "SMIME_ENCRYPT_ALGORITHM",
        ]
        .contains(&name.as_str())
            || OPTIONAL_JWT_SECRETS.iter().any(|(env, _)| *env == name)
            || IDENTITY_SECRET_ENV_KEYS.contains(&name.as_str())
            || BOOT_FILE_ENV_KEYS.contains(&name.as_str())
            || SCOPED_SECRET_ENV_KEYS.contains(&name.as_str())
        {
            out.insert(prefix.into(), value.clone());
            return;
        }
        for (key, value) in map {
            // A literal dot in YAML cannot shadow a nested setting.
            if key.contains('.') {
                continue;
            }
            let key = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            flatten(&key, value, out);
        }
    } else if !prefix.is_empty() {
        out.insert(prefix.into(), value.clone());
    }
}

impl HostConfig {
    /// Validate a fresh configuration on reload. Required deployment credentials are
    /// checked here even when the front door itself can boot without local routes.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_for(crate::Subsystems::ALL)
    }

    /// Stage B admission for a database-backed host, before installing its environment.
    pub fn validate_runtime_dsns(&self) -> Result<(), &'static str> {
        let dsn = |key: &str| {
            self.values
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        crate::startup_guard::validate(
            dsn("db.dsn"),
            dsn("db.direct_dsn"),
            dsn("db.worker_dsn"),
            self.file_keys.contains("db.owner_dsn"),
        )
        .map(|_| ())
    }

    fn policy_scalar(&self, key: &str) -> Result<String, String> {
        match self.values.get(key) {
            Some(Value::String(_) | Value::Number(_) | Value::Bool(_)) => Ok(self.string(key)),
            _ => Err(format!(
                "{} must be a scalar",
                key.replace('.', "_").to_ascii_uppercase()
            )),
        }
    }

    /// Legacy host credential checks. Stage B also requires [Self::validate_runtime_dsns].
    pub fn validate_credentials(&self, auth: bool) -> Result<usize, String> {
        let get = |key| self.string(key);
        if get("db.dsn").trim().is_empty() {
            return Err("DB_DSN is required".into());
        }
        let profile = self.policy_scalar("crypto.algorithm_profile")?;
        if !matches!(profile.as_str(), "" | "standard" | "smx" | "hybrid") {
            return Err("CRYPTO_ALGORITHM_PROFILE must be standard, smx, or hybrid".into());
        }
        let floor = if profile == "smx" { 16 } else { 32 };
        if auth && get("jwt.secret").len() < floor {
            return Err(format!(
                "JWT_SECRET must be at least {floor} characters for profile {profile}"
            ));
        }
        let key = self.policy_scalar("db.encryption_key")?;
        if !key.is_empty() && key.len() < floor {
            return Err(if profile == "smx" {
                "DB_ENCRYPTION_KEY must be at least 16 characters for profile smx"
            } else {
                "DB_ENCRYPTION_KEY must be at least 32 characters or empty"
            }
            .into());
        }
        self.policy_scalar("audit.hmac_key")?;
        if auth && profile == "smx" && get("sm2.private_key_file").is_empty() {
            return Err("SM2_PRIVATE_KEY_FILE is required for profile smx".into());
        }
        Ok(floor)
    }

    /// The email capability root is independent of all token signing keys. It
    /// is optional only when the notifier is disabled. Never infer it from JWT.
    pub fn approval_link_root(&self) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, String> {
        let Some(value) = self.scoped_secrets.get("APPROVAL_LINK_SECRET") else {
            return Ok(None);
        };
        const INVALID: &str =
            "APPROVAL_LINK_SECRET must encode 32 independent random bytes in lowercase hexadecimal";
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(INVALID.into());
        }
        let mut root = zeroize::Zeroizing::new([0; 32]);
        for (slot, pair) in root.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
            *slot = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| INVALID)?, 16)
                .map_err(|_| INVALID)?;
        }
        let jwt_keys = std::iter::once("jwt.secret")
            .chain(OPTIONAL_JWT_SECRETS.map(|(_, key)| key))
            .filter_map(|key| self.values.get(key).and_then(Value::as_str));
        let token_keys = [
            "MAIL_ATTACHMENT_TOKEN_SECRET",
            "MAIL_ATTACHMENT_TOKEN_PREVIOUS_SECRET",
            "DRIVE_NATIVE_TOKEN_SECRET",
        ]
        .into_iter()
        .filter_map(|name| self.scoped_secrets.get(name).map(String::as_str));
        if *root == [0; 32]
            || jwt_keys
                .chain(token_keys)
                .any(|key| key.eq_ignore_ascii_case(value) || key.as_bytes() == root.as_slice())
        {
            return Err(INVALID.into());
        }
        Ok(Some(root))
    }

    /// Subsystem-gated configuration validation.
    ///
    /// Non-`auth` nodes do not require `JWT_SECRET` or `SM2_PRIVATE_KEY_FILE`;
    /// `auth`-only / `protocols`-only nodes do not require S3/MinIO storage
    /// credentials; non-`protocols` nodes do not require SMTP/IMAP listeners.
    pub fn validate_for(&self, subsystems: crate::Subsystems) -> Result<(), String> {
        if subsystems.is_empty() {
            return Err("at least one subsystem must be enabled".into());
        }
        let floor = self.validate_credentials(subsystems.auth)?;
        let get = |key| self.string(key);
        let profile = get("crypto.algorithm_profile");
        if get("tls.cert").is_empty() != get("tls.key").is_empty() {
            return Err("TLS_CERT and TLS_KEY must both be set or both empty".into());
        }
        if subsystems.auth || subsystems.workers {
            for name in IDENTITY_SECRET_ENV_KEYS {
                self.policy_scalar(&transform(name))?;
            }
        }
        if subsystems.http || subsystems.workers {
            self.approval_link_root()?;
            for (name, key) in OPTIONAL_JWT_SECRETS {
                let secret = self.policy_scalar(key)?;
                if !secret.is_empty() && secret.len() < floor {
                    return Err(format!(
                        "{name} must be at least {floor} characters for profile {profile}"
                    ));
                }
            }
            for name in SCOPED_SECRET_ENV_KEYS {
                if let Some(secret) = self.scoped_secrets.get(name) {
                    if !secret.is_empty() && secret.len() < floor {
                        return Err(format!(
                            "{name} must be at least {floor} characters for profile {profile}"
                        ));
                    }
                }
            }
            let raw = self.policy_scalar("jwt.link_protect_token_version")?;
            let raw = raw.trim();
            let version = if raw.is_empty() {
                0
            } else {
                raw.parse::<i64>().map_err(|_|format!("JWT_LINK_PROTECT_TOKEN_VERSION: invalid integer {} — it selects the link-protect token key generation (a malformed value must not silently fall back to version 1)",setjoin_contracts::go_quote::quote(raw.as_bytes())))?
            };
            if version < 0 {
                return Err(format!("JWT_LINK_PROTECT_TOKEN_VERSION must be >= 1 (got {version}) — it selects the link-protect token key generation"));
            }
            if !get("jwt.link_protect_token_previous_secret").is_empty() && version <= 1 {
                return Err("JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET is set but JWT_LINK_PROTECT_TOKEN_VERSION=1 has no previous generation — bump the version (rotating the gateway secret at the same time) to open the overlap window, or remove the previous secret".into());
            }
            for key in ["s3.endpoint", "s3.bucket", "s3.secure"] {
                self.policy_scalar(key)?;
            }
            if get("s3.access_key").is_empty() || get("s3.secret_key").is_empty() {
                return Err("MINIO_ACCESS_KEY and MINIO_SECRET_KEY must be set".into());
            }
            let mode = self.policy_scalar("sandbox.fail_mode")?;
            if !matches!(mode.as_str(), "" | "open" | "closed") {
                return Err(format!("SANDBOX_FAIL_MODE must be \"open\" or \"closed\" (got {}) — an unknown spelling must not fail open",setjoin_contracts::go_quote::quote(mode.as_bytes())));
            }
            let algorithm = self.policy_scalar("smime.encrypt_algorithm")?;
            if !matches!(algorithm.as_str(), "" | "aes-256-gcm" | "aes-256-cbc") {
                return Err(format!(
                    "SMIME_ENCRYPT_ALGORITHM must be \"aes-256-gcm\" or \"aes-256-cbc\" (got {})",
                    setjoin_contracts::go_quote::quote(algorithm.as_bytes())
                ));
            }
        }
        if subsystems.protocols {
            if get("smtp.inbound_addr").is_empty()
                && get("smtp.submission_addr").is_empty()
                && get("imap.addr").is_empty()
            {
                return Err(
                    "at least one of SMTP_INBOUND_ADDR, SMTP_SUBMISSION_ADDR, or IMAP_ADDR must be set"
                        .into(),
                );
            }
            for (key, name, label) in [
                ("imap.addr", "IMAP_ADDR", "IMAP authentication"),
                (
                    "smtp.submission_addr",
                    "SMTP_SUBMISSION_ADDR",
                    "submission authentication",
                ),
            ] {
                let address = get(key);
                if !address.is_empty()
                    && (get("tls.cert").is_empty() || get("tls.key").is_empty())
                    && !loopback_listener(&address)
                {
                    return Err(format!("TLS_CERT and TLS_KEY are required when {name} listens beyond loopback; {label} must not be exposed without STARTTLS"));
                }
            }
        }
        Ok(())
    }
}
fn loopback_listener(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
        || address
            .strip_prefix("localhost:")
            .is_some_and(|port| !port.contains(':'))
}

#[cfg(test)]
mod tests {
    use super::HostConfig;
    use std::collections::BTreeMap;

    #[test]
    fn settings_boolean_matches_koanf_numeric_one() {
        let numeric = HostConfig::parse("s3:\n  secure: 1.0\n", &BTreeMap::new()).unwrap();
        assert!(numeric.boolean("s3.secure"));

        let quoted = HostConfig::parse("s3:\n  secure: \"1.0\"\n", &BTreeMap::new()).unwrap();
        assert!(!quoted.boolean("s3.secure"));
    }

    #[test]
    fn scoped_secrets_validate_the_value_exported_at_startup() {
        let http = crate::Subsystems::parse("http").unwrap();
        let env = [
            ("DB_DSN".into(), "user=app host=db.example.org".into()),
            ("MINIO_ACCESS_KEY".into(), "ak".into()),
            ("MINIO_SECRET_KEY".into(), "sk".into()),
        ];
        for (yaml, name) in [
            ("approval:\n  link_secret: short", "APPROVAL_LINK_SECRET"),
            ("device_hmac_key: short", "DEVICE_HMAC_KEY"),
        ] {
            let host = HostConfig::parse_ordered(yaml, &env).unwrap();
            assert!(host.validate_for(http).unwrap_err().contains(name));
        }
        let mut overrides = env.to_vec();
        overrides.push(("APPROVAL_LINK_SECRET".into(), "ab".repeat(32)));
        let host =
            HostConfig::parse_ordered("approval:\n  link_secret: short", &overrides).unwrap();
        assert!(host.validate_for(http).is_ok());
        assert_eq!(*host.approval_link_root().unwrap().unwrap(), [0xab; 32]);
    }

    #[test]
    fn yaml_cannot_shadow_worm_mode_through_the_runtime_alias() {
        let yaml = "worm:\n  mode: compliance\nworm__mode: ''";
        assert_eq!(
            HostConfig::parse_ordered(yaml, &[]).err().as_deref(),
            Some("ambiguous startup environment setting")
        );
    }

    #[test]
    fn settings_parse_ordered_preserves_last_slot_alias_precedence() {
        let worm_on = HostConfig::parse_ordered(
            "",
            &[
                ("WORM__MODE".into(), String::new()),
                ("WORM_MODE".into(), "compliance".into()),
            ],
        )
        .unwrap();
        assert_eq!(worm_on.string("worm.mode"), "compliance");
        assert!(worm_on.boolean("worm.legal_hold_enabled"));

        let worm_off = HostConfig::parse_ordered(
            "",
            &[
                ("WORM_MODE".into(), "compliance".into()),
                ("WORM__MODE".into(), String::new()),
            ],
        )
        .unwrap();
        assert_eq!(worm_off.string("worm.mode"), "");
        assert!(!worm_off.boolean("worm.legal_hold_enabled"));

        let bucket_single = HostConfig::parse_ordered(
            "",
            &[
                ("S3__BUCKET".into(), "first".into()),
                ("S3_BUCKET".into(), "second".into()),
            ],
        )
        .unwrap();
        assert_eq!(bucket_single.string("s3.bucket"), "second");

        let bucket_double = HostConfig::parse_ordered(
            "",
            &[
                ("S3_BUCKET".into(), "first".into()),
                ("S3__BUCKET".into(), "second".into()),
            ],
        )
        .unwrap();
        assert_eq!(bucket_double.string("s3.bucket"), "second");
    }

    #[test]
    fn yaml_underscore_numbers_and_canonical_retention_match_go() {
        let float_one = HostConfig::parse("s3:\n  secure: 1_0e-1\n", &BTreeMap::new()).unwrap();
        assert!(float_one.boolean("s3.secure"));

        let tagged_float =
            HostConfig::parse("s3:\n  secure: !!float 1_0e-1\n", &BTreeMap::new()).unwrap();
        assert!(tagged_float.boolean("s3.secure"));

        let hex_one = HostConfig::parse("s3:\n  secure: 0x_1\n", &BTreeMap::new()).unwrap();
        assert!(hex_one.boolean("s3.secure"));

        let legacy_oct_one = HostConfig::parse("s3:\n  secure: 0_1\n", &BTreeMap::new()).unwrap();
        assert!(legacy_oct_one.boolean("s3.secure"));

        let verbatim_float = HostConfig::parse(
            "s3:\n  secure: !<tag:yaml.org,2002:float> 1_0e-1\n",
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(verbatim_float.boolean("s3.secure"));

        let tagged_quoted_float =
            HostConfig::parse("s3:\n  secure: !!float \"1_0e-1\"\n", &BTreeMap::new()).unwrap();
        assert!(tagged_quoted_float.boolean("s3.secure"));

        let verbatim_squote = HostConfig::parse(
            "s3:\n  secure: !<tag:yaml.org,2002:float> '1_0e-1'\n",
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(verbatim_squote.boolean("s3.secure"));

        let quoted = HostConfig::parse("s3:\n  secure: \"1_0e-1\"\n", &BTreeMap::new()).unwrap();
        assert!(!quoted.boolean("s3.secure"));

        let quoted_oct = HostConfig::parse("s3:\n  secure: \"0_1\"\n", &BTreeMap::new()).unwrap();
        assert!(!quoted_oct.boolean("s3.secure"));

        let str_tagged =
            HostConfig::parse("s3:\n  secure: !!str 1_0e-1\n", &BTreeMap::new()).unwrap();
        assert!(!str_tagged.boolean("s3.secure"));

        let yaml_retention =
            HostConfig::parse("worm:\n  retention_days: 3650.0\n", &BTreeMap::new()).unwrap();
        assert_eq!(
            super::canonical_worm_retention_value(yaml_retention.values.get("worm.retention_days"))
                .as_deref(),
            Some("3650")
        );

        let mut env = BTreeMap::new();
        env.insert("WORM_RETENTION_DAYS".into(), "0x1p+4".into());
        let env_retention = HostConfig::parse("", &env).unwrap();
        assert_eq!(
            super::canonical_worm_retention_value(env_retention.values.get("worm.retention_days"))
                .as_deref(),
            Some("16")
        );

        let mut bad_hex = BTreeMap::new();
        bad_hex.insert("WORM_RETENTION_DAYS".into(), "0x10".into());
        let env_bad_hex = HostConfig::parse("", &bad_hex).unwrap();
        assert_eq!(
            super::canonical_worm_retention_value(env_bad_hex.values.get("worm.retention_days")),
            None
        );

        let mut exact_i64 = BTreeMap::new();
        exact_i64.insert("WORM_RETENTION_DAYS".into(), "9007199254740993".into());
        let env_exact_i64 = HostConfig::parse("", &exact_i64).unwrap();
        assert_eq!(
            super::canonical_worm_retention_value(env_exact_i64.values.get("worm.retention_days"))
                .as_deref(),
            Some("9007199254740993")
        );
    }

    #[test]
    fn validate_for_gates_auth_storage_and_protocol_requirements_by_subsystem() {
        use crate::Subsystems;

        let http_only = Subsystems {
            http: true,
            auth: false,
            protocols: false,
            workers: false,
        };
        let auth_only = Subsystems {
            http: false,
            auth: true,
            protocols: false,
            workers: false,
        };
        let protocols_only = Subsystems {
            http: false,
            auth: false,
            protocols: true,
            workers: false,
        };

        let database = BTreeMap::from([
            ("DB_DSN".into(), "user=app host=db.example.org".into()),
            (
                "DB_DIRECT_DSN".into(),
                "user=listener host=db.example.org".into(),
            ),
            (
                "DB_WORKER_DSN".into(),
                "user=worker host=db.example.org".into(),
            ),
        ]);

        // Non-auth HTTP node validates without JWT_SECRET, SM2_PRIVATE_KEY_FILE,
        // or protocol TLS certs (even under profile=smx).
        let mut env = database.clone();
        env.insert("CRYPTO_ALGORITHM_PROFILE".into(), "smx".into());
        env.insert("MINIO_ACCESS_KEY".into(), "ak".into());
        env.insert("MINIO_SECRET_KEY".into(), "sk".into());
        let s = HostConfig::parse("", &env).unwrap();
        assert!(s.validate_for(http_only).is_ok());
        assert!(s.validate_for(Subsystems::ALL).is_err());
        assert!(s.validate().is_err());

        // Auth-only node requires JWT_SECRET + SM2_PRIVATE_KEY_FILE for smx,
        // but does NOT require MinIO or SMTP/IMAP listeners.
        let mut auth_env = database.clone();
        auth_env.insert("CRYPTO_ALGORITHM_PROFILE".into(), "smx".into());
        auth_env.insert("JWT_SECRET".into(), "0123456789abcdef".into());
        let s_auth_missing_sm2 = HostConfig::parse("", &auth_env).unwrap();
        assert!(s_auth_missing_sm2
            .validate_for(auth_only)
            .unwrap_err()
            .contains("SM2_PRIVATE_KEY_FILE"));
        auth_env.insert("SM2_PRIVATE_KEY_FILE".into(), "/etc/mail/sm2.pem".into());
        let s_auth = HostConfig::parse("", &auth_env).unwrap();
        assert!(s_auth.validate_for(auth_only).is_ok());
        assert!(s_auth.validate_for(http_only).is_err());

        // Protocols-only node does not require JWT_SECRET or MinIO, but does
        // enforce STARTTLS for non-loopback IMAP/submission.
        let mut proto_env = database.clone();
        proto_env.insert("IMAP_ADDR".into(), "127.0.0.1:143".into());
        proto_env.insert("SMTP_SUBMISSION_ADDR".into(), "127.0.0.1:587".into());
        let s_proto = HostConfig::parse("", &proto_env).unwrap();
        assert!(s_proto.validate_for(protocols_only).is_ok());

        // Empty subsystem bitset is rejected.
        assert!(s_proto.validate_for(Subsystems::NONE).is_err());

        // Approval links always use an independent 256-bit root, even under SMX.
        for profile in ["standard", "smx"] {
            env.insert("CRYPTO_ALGORITHM_PROFILE".into(), profile.into());
            for secret in [
                "ab".repeat(8),
                "ab".repeat(16),
                "gg".repeat(32),
                "00".repeat(32),
                String::new(),
            ] {
                env.insert("APPROVAL_LINK_SECRET".into(), secret);
                let settings = HostConfig::parse("", &env).unwrap();
                assert!(settings
                    .validate_for(http_only)
                    .unwrap_err()
                    .contains("APPROVAL_LINK_SECRET"));
            }
            env.insert("APPROVAL_LINK_SECRET".into(), "ab".repeat(32));
            assert!(HostConfig::parse("", &env)
                .unwrap()
                .validate_for(http_only)
                .is_ok());
        }

        // Scoped edge secrets enforce the profile length floor (32 standard, 16 smx).
        for secret_env in [
            "MAIL_ATTACHMENT_TOKEN_SECRET",
            "MAIL_ATTACHMENT_TOKEN_PREVIOUS_SECRET",
            "DRIVE_NATIVE_TOKEN_SECRET",
            "WEBHOOK_SECRET_KEY",
            "DEVICE_HMAC_KEY",
        ] {
            let mut std_env = database.clone();
            std_env.insert("MINIO_ACCESS_KEY".into(), "ak".into());
            std_env.insert("MINIO_SECRET_KEY".into(), "sk".into());
            std_env.insert(secret_env.into(), "too-short-31-chars-012345678901".into());
            let bad = HostConfig::parse("", &std_env).unwrap();
            let err = bad.validate_for(http_only).unwrap_err();
            assert!(
                err.contains(secret_env) && err.contains("32"),
                "expected floor error for {secret_env}, got {err}"
            );

            std_env.insert(secret_env.into(), "0123456789abcdef0123456789abcdef".into());
            assert!(HostConfig::parse("", &std_env)
                .unwrap()
                .validate_for(http_only)
                .is_ok());

            // Under profile=smx, 16 chars is accepted and 15 chars is rejected.
            std_env.insert("CRYPTO_ALGORITHM_PROFILE".into(), "smx".into());
            std_env.insert(secret_env.into(), "0123456789abcde".into());
            let bad_smx = HostConfig::parse("", &std_env).unwrap();
            assert!(bad_smx.validate_for(http_only).unwrap_err().contains("16"));
            std_env.insert(secret_env.into(), "0123456789abcdef".into());
            assert!(HostConfig::parse("", &std_env)
                .unwrap()
                .validate_for(http_only)
                .is_ok());
        }
    }

    #[test]
    fn quoted_retention_days_keep_integer_precision_and_truncate_finite_days() {
        for (raw, days) in [
            ("  +1_200.7_5e-1  ", "120"),
            ("9.E+1", "90"),
            (".5e1", "5"),
            ("-1.875", "-1"),
            ("7_3", "73"),
            ("0X_1.8P+4", "24"),
            ("+0x.8p1", "1"),
            ("-0x1_Fp-1", "-15"),
            ("9223372036854775807", "9223372036854775807"),
        ] {
            let value = super::Value::String(raw.to_owned());
            assert_eq!(
                super::canonical_worm_retention_value(Some(&value)).as_deref(),
                Some(days),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn malformed_and_out_of_range_retention_text_has_no_canonical_value() {
        for raw in [
            "  ",
            ".",
            ".e2",
            "1__0",
            "2_.1",
            "2._1",
            "2.1_",
            "2e+",
            "2e1__0",
            "0x.p0",
            "0x_1_.2p4",
            "0x1._2p0",
            "0x1__0p0",
            "0x2p_1",
            "0x10",
            "0x1p1024",
            "0x1p63",
            "1e500",
            "9223372036854775808",
        ] {
            let value = super::Value::String(raw.to_owned());
            assert_eq!(
                super::canonical_worm_retention_value(Some(&value)),
                None,
                "{raw:?}"
            );
        }
    }
}
