//! vCard 3.0 reader and writer and the multi-card splitter of the importer.
//! Property prefixes and TYPE= parameters are matched and stripped
//! case-insensitively (#210), and JSONB export accepts both canonical
//! (`address`/`number`/`url`/`code`) and legacy (`value`/`postcode`) keys (#210/#304).

pub(crate) use crate::ical_wire::fold as escape_line;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Value {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Address {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "pobox")]
    pub po_box: String,
    #[serde(rename = "extaddr")]
    pub ext: String,
    pub street: String,
    pub city: String,
    pub region: String,
    pub code: String,
    pub country: String,
}

#[derive(Clone, Debug, Default)]
pub struct VCard {
    pub uid: String,
    pub fn_: String,
    /// Structured N stays escaped until the family and given names are separated.
    pub n: String,
    pub org: String,
    pub title: String,
    pub role: String,
    pub photo_uri: String,
    pub categories: Vec<String>,
    pub note: String,
    pub emails: Vec<Value>,
    pub phones: Vec<Value>,
    pub addresses: Vec<Address>,
    pub urls: Vec<Value>,
    pub impps: Vec<Value>,
    /// `YYYY-MM-DD`.
    pub birthday: Option<String>,
    pub anniversary: Option<String>,
}

pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some(ch @ ('\\' | ',' | ';')) => out.push(ch),
            other => {
                out.push('\\');
                out.extend(other);
            }
        }
    }
    out
}

/// A pair of backslashes encodes one literal slash. Only an odd run
/// immediately before a separator quotes that separator.
fn components(value: &str, separator: char) -> impl Iterator<Item = String> + '_ {
    let mut quoted = false;
    value
        .split(move |ch| {
            if quoted {
                quoted = false;
                return false;
            }
            quoted = ch == '\\';
            ch == separator
        })
        .map(unescape)
}

pub fn escape(s: &str) -> String {
    crate::ical_wire::escape_text(s)
}

/// vCard property and parameter names use ASCII case insensitivity.
fn upper(s: &str) -> String {
    s.to_ascii_uppercase()
}

fn unfold(data: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in data.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(continuation) = line.strip_prefix([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.push_str(continuation);
            }
        } else {
            out.push(line.to_owned());
        }
    }
    out
}

fn unquoted(delimiter: char) -> impl FnMut(char) -> bool {
    let mut quoted = false;
    move |ch| {
        if ch == '"' {
            quoted = !quoted;
        }
        !quoted && ch == delimiter
    }
}

fn param_type(prop: &str) -> String {
    for part in prop.split(unquoted(';')) {
        if upper(part).starts_with("TYPE=") {
            if let Some((_, val)) = part.split_once('=') {
                return val.to_lowercase();
            }
        }
    }
    String::new()
}

fn param_value(line: &str) -> Result<Value, String> {
    let (property, value) = line
        .split_once(unquoted(':'))
        .ok_or("missing property value")?;
    let mut kind = param_type(property);
    if kind.is_empty() {
        kind = "other".into();
    }
    Ok(Value {
        kind,
        value: unescape(value),
    })
}

fn address(line: &str) -> Result<Address, String> {
    let (property, value) = line.split_once(unquoted(':')).ok_or("missing ADR value")?;
    let mut kind = param_type(property);
    if kind.is_empty() {
        kind = "other".into();
    }
    let mut parts = components(value, ';');
    let address = Address {
        kind,
        po_box: parts.next().unwrap_or_default(),
        ext: parts.next().unwrap_or_default(),
        street: parts.next().unwrap_or_default(),
        city: parts.next().unwrap_or_default(),
        region: parts.next().unwrap_or_default(),
        code: parts.next().unwrap_or_default(),
        country: parts.next().unwrap_or_default(),
    };
    if parts.next().is_some() {
        return Err("too many ADR components".into());
    }
    Ok(address)
}

/// Go's `time.Parse("20060102", s)` rendered `YYYY-MM-DD`.
fn day(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() != 8 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let (y, m, d): (i16, i8, i8) = (
        s[..4].parse().ok()?,
        s[4..6].parse().ok()?,
        s[6..].parse().ok()?,
    );
    jiff::civil::Date::new(y, m, d).ok()?;
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// Go's `parseVCard`; `Err` carries the error text.
pub fn parse(data: &str) -> Result<VCard, String> {
    parse_for_import(data, false)
}

fn is_birthday_property(upper_line: &str) -> bool {
    let name = upper_line.split([';', ':']).next().unwrap_or_default();
    name.rsplit('.').next() == Some("BDAY")
}

/// On overwrite an ignored birthday would erase the previously stored date.
pub(super) fn parse_for_import(data: &str, overwrite: bool) -> Result<VCard, String> {
    parse_lines(unfold(data), overwrite)
}

#[derive(PartialEq, Eq)]
enum Boundary {
    Begin,
    End,
}

/// RFC 2426 §4 permits an independent optional group on each v3 boundary.
fn boundary(line: &str) -> Option<Boundary> {
    let (name, value) = line.split_once(':')?;
    if !value.eq_ignore_ascii_case("VCARD") {
        return None;
    }
    let name = if let Some((group, name)) = name.split_once('.') {
        if group.is_empty()
            || !group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        name
    } else {
        name
    };
    if name.eq_ignore_ascii_case("BEGIN") {
        Some(Boundary::Begin)
    } else if name.eq_ignore_ascii_case("END") {
        Some(Boundary::End)
    } else {
        None
    }
}

/// RFC 6352 §5.1 permits exactly one vCard per address object. Check logical
/// lines so a folded NOTE containing a component marker stays part of the note.
pub(super) fn parse_resource(data: &str) -> Result<VCard, String> {
    let mut lines = unfold(data);
    lines.retain(|line| !line.is_empty());
    let mut lines = lines.into_iter();
    if lines.next().as_deref().and_then(boundary) != Some(Boundary::Begin)
        || lines.next_back().as_deref().and_then(boundary) != Some(Boundary::End)
        || lines.as_slice().iter().any(|line| boundary(line).is_some())
    {
        return Err("expected one complete vCard".into());
    }
    // Only the fields remain. A group named EMAIL or TEL is not a property.
    parse_lines(lines, false)
}

fn parse_lines(lines: impl IntoIterator<Item = String>, overwrite: bool) -> Result<VCard, String> {
    let mut vc = VCard::default();
    let mut unsupported_birthday = false;
    for line in lines {
        let line = line.as_str();
        let up = upper(line);
        if up == "BEGIN:VCARD" || up == "END:VCARD" {
            continue;
        }
        let property = up.split([';', ':']).next().unwrap_or_default();
        let after_colon = || line.split_once(':').map(|(_, v)| v).unwrap_or("");
        if up.starts_with("UID:") {
            vc.uid = unescape(after_colon());
        } else if up.starts_with("FN:") {
            vc.fn_ = unescape(after_colon());
        } else if up.starts_with("N:") {
            vc.n = after_colon().to_owned();
        } else if up.starts_with("ORG:") {
            vc.org = unescape(after_colon());
        } else if up.starts_with("TITLE:") {
            vc.title = unescape(after_colon());
        } else if up.starts_with("ROLE:") {
            vc.role = unescape(after_colon());
        } else if up.starts_with("NOTE:") {
            vc.note = unescape(after_colon());
        } else if up.starts_with("BDAY:") {
            if let Some(d) = day(after_colon()) {
                vc.birthday = Some(d);
            } else if overwrite {
                unsupported_birthday = true;
            }
        } else if overwrite && is_birthday_property(&up) {
            // Grouped or parameterized properties are not read by this importer.
            unsupported_birthday = true;
        } else if up.starts_with("ANNIVERSARY:") {
            if let Some(d) = day(after_colon()) {
                vc.anniversary = Some(d);
            }
        } else if up.starts_with("NICKNAME:")
            || up.starts_with("GENDER:")
            || up.starts_with("KIND:")
            || up.starts_with("PRODID:")
        {
        } else if matches!(property, "X-IMPP" | "IMPP") {
            vc.impps.push(param_value(line)?);
        } else if property == "EMAIL" {
            vc.emails.push(param_value(line)?);
        } else if property == "TEL" {
            vc.phones.push(param_value(line)?);
        } else if up.starts_with("ADR:") || up.starts_with("ADR;") {
            vc.addresses.push(address(line)?);
        } else if property == "URL" {
            vc.urls.push(param_value(line)?);
        }
        if up.starts_with("CATEGORIES:") || up.starts_with("CATEGORIES;") {
            let (_, value) = line
                .split_once(unquoted(':'))
                .ok_or("missing CATEGORIES value")?;
            vc.categories.extend(components(value, ','));
        } else if property == "PHOTO" && line.contains("/blobs/") {
            let parts = line.split("/blobs/").collect::<Vec<_>>();
            if parts.len() == 2 {
                vc.photo_uri = parts[1].trim().into();
            }
        }
        // The importer intentionally does not store these three CardDAV fields.
    }
    if vc.fn_.is_empty() && !vc.n.is_empty() {
        let (family, given) = name_parts(&vc.n);
        vc.fn_ = format!("{given} {family}").trim().to_owned();
    }
    if vc.uid.is_empty() {
        return Err("missing UID".into());
    }
    if unsupported_birthday {
        return Err(format!(
            "contact {}: unsupported birthday (use BDAY:YYYYMMDD)",
            vc.uid
        ));
    }
    Ok(vc)
}

/// Go's `splitVCF`: raw text of each `BEGIN:VCARD` .. `END:VCARD` block.
pub fn split(data: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current = None;
    let mut depth = 0usize;
    let mut lines = data.split_inclusive('\n').peekable();
    let mut offset = 0;
    while let Some(line) = lines.next() {
        let start = offset;
        offset += line.len();
        while let Some(next) = lines.next_if(|s| s.starts_with([' ', '\t'])) {
            offset += next.len();
        }
        let marker = if offset - start == line.len() {
            boundary(line.trim_end_matches(['\r', '\n']))
        } else {
            unfold(&data[start..offset])
                .first()
                .and_then(|s| boundary(s))
        };
        match marker {
            Some(Boundary::Begin) => {
                current = (depth == 0).then_some(start);
                depth += 1;
            }
            Some(Boundary::End) => {
                depth = depth.saturating_sub(1);
                if let Some(begin) = current.take() {
                    blocks.push(data[begin..offset].to_owned());
                }
            }
            None => {}
        }
    }
    blocks
}

/// Go's `vcardValuesToJSON` array text (keys sorted, as `json.Marshal` of a map).
pub fn values_json(values: &[Value], key: &str) -> String {
    let items: Vec<String> = values
        .iter()
        .map(|v| {
            let (a, b) = (json_string(&v.kind), json_string(&v.value));
            if key < "type" {
                format!("{{\"{key}\":{b},\"type\":{a}}}")
            } else {
                format!("{{\"type\":{a},\"{key}\":{b}}}")
            }
        })
        .collect();
    format!("[{}]", items.join(","))
}

pub fn addresses_json(values: &[Address]) -> String {
    serde_json::json!(values).to_string()
}

use setjoin_http_wire::json_string;

pub(super) fn name_parts(n: &str) -> (String, String) {
    let mut parts = components(n, ';');
    (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    )
}

pub fn first_name(n: &str) -> String {
    name_parts(n).1.trim().to_owned()
}

pub fn last_name(n: &str) -> String {
    name_parts(n).0.trim().to_owned()
}

// ---- export ----

/// Go's JSON decoding of a jsonb array into `[]T` where `T` has the given string
/// fields (exact names only, other keys ignored). `None` is Go's
/// scan error.
pub fn decode_objects(text: &str, fields: &[&str]) -> Option<Vec<Vec<String>>> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let items = match value {
        serde_json::Value::Null => return Some(Vec::new()),
        serde_json::Value::Array(items) => items,
        _ => return None,
    };
    let mut out = Vec::new();
    for item in items {
        let mut row = vec![String::new(); fields.len()];
        match item {
            serde_json::Value::Null => {}
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if let Some(at) = fields.iter().position(|f| *f == key) {
                        match value {
                            serde_json::Value::Null => {}
                            serde_json::Value::String(s) => row[at] = s,
                            _ => return None,
                        }
                    }
                }
            }
            _ => return None,
        }
        out.push(row);
    }
    Some(out)
}

/// A jsonb array decoded as Go's `[]map[string]any`: every element an object or
/// `null`; `None` is Go's scan error.
pub fn decode_any_objects(text: &str) -> Option<Vec<serde_json::Map<String, serde_json::Value>>> {
    match serde_json::from_str::<serde_json::Value>(text).ok()? {
        serde_json::Value::Null => Some(Vec::new()),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                serde_json::Value::Null => Some(serde_json::Map::new()),
                serde_json::Value::Object(map) => Some(map),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// Decode a JSONB typed-value array (`emails`, `phones`, `urls`, `instant_msgs`),
/// accepting both the canonical key (`primary_key`, e.g. `address`, `number`, `url`)
/// and the legacy `value` key (#210/#304). Returns `None` on malformed JSON.
fn decode_typed_values(text: &str, primary_key: &str) -> Option<Vec<(String, String)>> {
    let rows = decode_objects(text, &["type", primary_key, "value"])?;
    Some(
        rows.into_iter()
            .map(|r| {
                let val = if !r[1].is_empty() {
                    r[1].clone()
                } else {
                    r[2].clone()
                };
                (r[0].clone(), val)
            })
            .collect(),
    )
}

/// Render a contact row to vCard 3.0; `None` when a jsonb column is malformed.
pub fn render(c: &crate::contacts::ContactRow) -> Option<String> {
    let emails = decode_typed_values(&c.emails, "address")?;
    let phones = decode_typed_values(&c.phones, "number")?;
    let urls = decode_typed_values(&c.urls, "url")?;
    let addresses = decode_objects(
        &c.addresses,
        &[
            "type", "pobox", "extaddr", "street", "city", "region", "code", "postcode", "country",
        ],
    )?;
    decode_typed_values(&c.instant_msgs, "value")?;
    let categories: Vec<String> = serde_json::from_str(&c.categories).ok()?;
    let some = |s: &Option<String>| s.clone().unwrap_or_default();
    let mut b = String::new();
    b.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
    let line2 = |b: &mut String, s: String| {
        b.push_str(&escape_line(&s));
        b.push_str("\r\n");
    };
    line2(&mut b, format!("UID:{}", escape(&c.uid)));
    line2(&mut b, format!("FN:{}", escape(&c.display_name)));
    line2(
        &mut b,
        format!(
            "N:{};{};;;",
            escape(&some(&c.last_name)),
            escape(&some(&c.first_name))
        ),
    );
    if !some(&c.company).is_empty() {
        line2(&mut b, format!("ORG:{}", escape(&some(&c.company))));
    }
    if !some(&c.job_title).is_empty() {
        line2(&mut b, format!("TITLE:{}", escape(&some(&c.job_title))));
    }
    if !some(&c.department).is_empty() {
        line2(&mut b, format!("ROLE:{}", escape(&some(&c.department))));
    }
    if !some(&c.notes).is_empty() {
        line2(&mut b, format!("NOTE:{}", escape(&some(&c.notes))));
    }
    if let Some(d) = &c.birthday {
        b.push_str(&format!("BDAY:{d}\r\n"));
    }
    if let Some(d) = &c.anniversary {
        b.push_str(&format!("ANNIVERSARY:{d}\r\n"));
    }
    b.push_str("KIND:individual\r\nPRODID:-//Mailserver//CardDAV//EN\r\n");
    if let Some(sha) = c.avatar_sha256.as_ref().filter(|s| !s.is_empty()) {
        b.push_str(&format!("PHOTO;VALUE=URI:/blobs/{sha}\r\n"));
    }
    for (kind, val) in &emails {
        line2(&mut b, format!("EMAIL;TYPE={kind}:{}", escape(val)));
    }
    for (kind, val) in &phones {
        line2(&mut b, format!("TEL;TYPE={kind}:{}", escape(val)));
    }
    for a in &addresses {
        let code = if !a[6].is_empty() { &a[6] } else { &a[7] };
        let adr = [&a[1], &a[2], &a[3], &a[4], &a[5], code, &a[8]]
            .map(|field| crate::ical_wire::escape_text(field))
            .join(";");
        line2(&mut b, format!("ADR;TYPE={}:{}", a[0], adr));
    }
    for (kind, val) in &urls {
        line2(&mut b, format!("URL;TYPE={kind}:{}", escape(val)));
    }
    if !categories.is_empty() {
        let values = categories
            .iter()
            .map(|category| crate::ical_wire::escape_text(category))
            .collect::<Vec<_>>()
            .join(",");
        line2(&mut b, format!("CATEGORIES:{values}"));
    }
    b.push_str(&format!("REV:{}\r\nEND:VCARD\r\n", c.updated_at));
    Some(b)
}

/// Go's `vcfFilename`: a slug of the display name, `contact.vcf` when empty.
pub fn filename(display_name: &str) -> String {
    let mut b = String::new();
    let mut last_dash = true;
    for c in display_name.chars() {
        let lowered: Vec<char> = if c == '\u{130}' {
            vec!['i']
        } else {
            c.to_lowercase().collect()
        };
        for r in lowered {
            if r.is_ascii_lowercase() || r.is_ascii_digit() {
                b.push(r);
                last_dash = false;
            } else if !last_dash {
                b.push('-');
                last_dash = true;
            }
        }
    }
    let slug = b.trim_matches('-');
    format!("{}.vcf", if slug.is_empty() { "contact" } else { slug })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcard_fold_keeps_utf8_whole_and_counts_only_content_bytes() {
        let first = "a".repeat(74);
        let second = format!("周{}", "b".repeat(72));
        assert_eq!(escape_line(&second), second);
        assert_eq!(
            escape_line(&format!("{first}{second}c")),
            format!("{first}\r\n {second}\r\n c")
        );
    }

    #[test]
    fn parses_case_insensitively() {
        let vc = parse("begin:vcard\r\nUID:u1\r\nN:Doe;Jane;;;\r\nEMAIL;type=WORK:jane@x.test\r\nuid:lower-uid\r\nTEL:+1\\;2\r\nend:vcard\r\n").unwrap();
        // Case-insensitive prefixes and parameters strip cleanly (#210).
        assert_eq!(vc.uid, "lower-uid");
        assert_eq!(vc.fn_, "Jane Doe");
        assert_eq!(vc.emails[0].kind, "work");
        assert_eq!(
            vc.phones[0],
            Value {
                kind: "other".into(),
                value: "+1;2".into()
            }
        );
        assert_eq!(parse("FN:x").unwrap_err(), "missing UID");
    }

    #[test]
    fn vcard_group_names_do_not_create_contact_fields() {
        let card = parse_resource(concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:one\r\nFN:Lee\r\nN:Lee;;;;\r\n",
            "EMAIL.NOTE:label\r\nTEL.X-Label:desk\r\nURL.X-Label:site\r\n",
            "IMPP.X-Label:work\r\nX-IMPP.X-Label:home\r\nPHOTO.X-Label:/blobs/label\r\n",
            "email;TYPE=WORK:lee@example.test\r\nTEL:123\r\nEND:VCARD\r\n"
        ))
        .unwrap();
        assert_eq!(card.emails.len(), 1);
        assert_eq!(card.emails[0].value, "lee@example.test");
        assert_eq!(card.phones.len(), 1);
        assert_eq!(card.phones[0].value, "123");
        assert!(card.urls.is_empty());
        assert!(card.impps.is_empty());
        assert!(card.photo_uri.is_empty());
    }

    #[test]
    fn overwrite_rejects_explicit_birthdays_the_importer_would_drop() {
        for property in [
            "BDAY:--0229",
            "bDa\r\n y:--02\r\n\t29",
            "BDAY;VALUE=date:--0229",
            "item1.BDAY:--0229",
            "item2.bday;VALUE=text:February 29",
            "BDAY;VALUE=date:20000229",
            "BDAY:19000229",
            "BDAY:",
        ] {
            let wire = format!("BEGIN:VCARD\r\n{property}\r\nUID:one\r\nFN:Lee\r\nEND:VCARD\r\n");
            assert_eq!(parse(&wire).unwrap().birthday, None, "{property}");
            assert_eq!(
                parse_for_import(&wire, true).unwrap_err(),
                "contact one: unsupported birthday (use BDAY:YYYYMMDD)",
                "{property}"
            );
        }
        for properties in [
            "BDAY:20000229\r\nBDAY:--0229",
            "BDAY:--0229\r\nBDAY:20000229",
        ] {
            let wire = format!("UID:one\r\n{properties}");
            assert!(parse_for_import(&wire, true).is_err());
        }
    }

    #[test]
    fn overwrite_accepts_supported_or_absent_birthdays() {
        let card = parse_for_import("UID:one\r\nbDaY:2000\r\n 0229", true).unwrap();
        assert_eq!(card.birthday.as_deref(), Some("2000-02-29"));
        let other = "UID:two\r\nX-BDAY:--0229\r\nNOTE:BDAY:--0229\r\nANNIVERSARY:19920304";
        let card = parse_for_import(other, true).unwrap();
        assert_eq!(card.birthday, None);
        assert_eq!(card.anniversary.as_deref(), Some("1992-03-04"));
    }

    #[test]
    fn render_preserves_canonical_keys_and_single_role_note() {
        let row = crate::contacts::ContactRow {
            uid: "u-canon".into(),
            display_name: "Alice Seed".into(),
            first_name: Some("Alice".into()),
            last_name: Some("Seed".into()),
            company: Some("Acme".into()),
            job_title: Some("Engineer".into()),
            department: Some("Platform".into()),
            emails: r#"[{"type":"work","address":"alice@seed.test"}]"#.into(),
            phones: r#"[{"type":"work","number":"+15550100"}]"#.into(),
            addresses: r#"[{"type":"home","street":"1 Main","city":"Paris","region":"IDF","postcode":"75001","country":"FR"}]"#.into(),
            urls: r#"[{"type":"work","url":"https://seed.test"}]"#.into(),
            instant_msgs: "[]".into(),
            notes: Some("hello".into()),
            birthday: Some("19900203".into()),
            anniversary: None,
            avatar_sha256: None,
            categories: "[]".into(),
            updated_at: "20310102T030405Z".into(),
        };
        let out = render(&row).expect("valid vcard");
        assert!(out.contains("EMAIL;TYPE=work:alice@seed.test\r\n"), "{out}");
        assert!(out.contains("TEL;TYPE=work:+15550100\r\n"), "{out}");
        assert!(out.contains("URL;TYPE=work:https://seed.test\r\n"), "{out}");
        assert!(
            out.contains("ADR;TYPE=home:;;1 Main;Paris;IDF;75001;FR\r\n"),
            "{out}"
        );
        assert_eq!(out.matches("ROLE:").count(), 1, "ROLE duplicated: {out}");
        assert_eq!(out.matches("NOTE:").count(), 1, "NOTE duplicated: {out}");
    }

    #[test]
    fn quoted_parameters_do_not_split_contact_values_or_supply_types() {
        let body = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:one\r\nFN:Lee\r\nN:Lee;;;;\r\n",
            "ADR;X-LABEL=\"Office: west; desk\";TYPE=WORK:;;Main;Paris;;75001;FR\r\n",
            "EMAIL;X-LABEL=\"Main;TYPE=home: west\";TYPE=WORK:lee@example.test\r\n",
            "CATEGORIES;X-LABEL=\"Tags: a,b\":Blue,Red\r\nEND:VCARD\r\n"
        );
        let card = parse_resource(body).unwrap();
        assert_eq!(card.addresses[0].kind, "work");
        assert_eq!(card.addresses[0].street, "Main");
        assert_eq!(card.emails[0].kind, "work");
        assert_eq!(card.emails[0].value, "lee@example.test");
        assert_eq!(card.categories, ["Blue", "Red"]);
        assert!(parse_resource(&body.replace("75001;FR", "75001;FR;extra")).is_err());
        let unclosed = body.replace("home: west\"", "home: west");
        assert!(parse_resource(&unclosed).is_err());
    }

    #[test]
    fn structured_text_keeps_escaped_separators_and_empty_slots() {
        let body = concat!(
            "BEGIN:VCARD\r\nUID:structured\r\nN:Van\\;Dyke;Jo\\,Ann;;;\r\n",
            "ADR;TYPE=WORK:Box\\\\;Suite\\;3;A\\,B\\\\\\;C;City;;123;\r\n",
            "ADR:;;;;;;\r\nCATEGORIES:Blue\\,Red,,A\\\\,B\\;C,\r\n",
            "CATEGORIES;LANGUAGE=en:Blue\\,Red,\\\\n,one\\Ntwo\r\nEND:VCARD\r\n"
        );
        let vc = parse(body).unwrap();
        assert_eq!(vc.fn_, "Jo,Ann Van;Dyke");
        assert_eq!(first_name(&vc.n), "Jo,Ann");
        assert_eq!(last_name(&vc.n), "Van;Dyke");
        assert_eq!(
            vc.categories,
            ["Blue,Red", "", "A\\", "B;C", "", "Blue,Red", "\\n", "one\ntwo"]
        );
        let addresses: serde_json::Value =
            serde_json::from_str(&addresses_json(&vc.addresses)).unwrap();
        assert_eq!(
            addresses,
            serde_json::json!([
                {"type":"work","pobox":"Box\\","extaddr":"Suite;3","street":"A,B\\;C","city":"City","region":"","code":"123","country":""},
                {"type":"other","pobox":"","extaddr":"","street":"","city":"","region":"","code":"","country":""}
            ])
        );
        assert!(parse("UID:bad\nADR:one;two;three;four;five;six;seven;eight").is_err());
    }

    #[test]
    fn escaped_text_preserves_carriage_returns_without_raw_line_breaks() {
        let note = "one\r\ntwo\rthree\\r";
        let escaped = escape(note);
        assert_eq!(escaped, r"one\r\ntwo\rthree\\r");
        let wire = format!("BEGIN:VCARD\r\nUID:u\r\nNOTE:{escaped}\r\nEND:VCARD\r\n");
        assert_eq!(parse_resource(&wire).unwrap().note, note);
    }

    #[test]
    fn unfolding_consumes_only_the_continuation_marker() {
        let card = "BEGIN:VCARD\r\nUID:folded\r\nNOTE:one\r\n  two\r\n\t\tthree \r\n END:VCARD\r\nEND:VCARD\r\n";
        assert_eq!(split(card), [card]);
        assert_eq!(parse(card).unwrap().note, "one two\tthree END:VCARD");
        let prefix = "x".repeat(64);
        let folded = escape_line(&format!("CATEGORIES:{prefix}   next,\tlast "));
        assert_eq!(folded, format!("CATEGORIES:{prefix}\r\n    next,\tlast "));
        assert_eq!(
            parse(&format!("UID:u\r\n{folded}\r\n")).unwrap().categories,
            [format!("{prefix}   next"), "\tlast ".to_owned()]
        );
    }

    #[test]
    fn carddav_resource_keeps_import_and_single_card_folding_distinct() {
        let first = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:one\r\nFN:Renée\r\n",
            "NOTE:literal \r\n END:VCARD\r\nEMAIL:one@example.test\r\nEND:VCARD\r\n"
        );
        let second = concat!(
            "beGin:vCaRd\nversion:4.0\nuid:old\nUID:two\nFN:Renée\n",
            "EMAIL:two@example.test\nenD:VcaRd\n"
        );
        let card = parse_resource(&format!("\r\n{first}\r\n")).unwrap();
        assert_eq!(card.note, "literal END:VCARD");
        assert_eq!(parse_resource(second).unwrap().uid, "two");

        let batch = format!("{first}{second}");
        assert!(parse_resource(&batch).is_err());
        assert!(parse_resource(&first.repeat(2)).is_err());
        let blocks = split(&batch);
        assert_eq!(blocks, [first, second]);
        for (block, uid) in blocks.iter().zip(["one", "two"]) {
            let imported = parse(block).unwrap();
            assert_eq!(imported.uid, uid);
            assert_eq!(imported.fn_, "Renée");
            assert_eq!(imported.emails.len(), 1);
            assert_eq!(imported.emails[0].value, format!("{uid}@example.test"));
        }
    }

    #[test]
    fn carddav_resource_checks_independent_v3_groups_on_all_boundaries() {
        // RFC 2426 §4 permits a separate optional group on each marker.
        let one = concat!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:one\r\nFN:Jane Doe\r\n",
            "N:Doe;Jane;;;\r\nEMAIL:one@example.test\r\na.END:VCARD\r\n"
        );
        let two = concat!(
            "b.BEGIN:VCARD\r\nVERSION:3.0\r\nUID:two\r\nFN:Jane Doe\r\n",
            "N:Doe;Jane;;;\r\nEMAIL:two@example.test\r\nEND:VCARD\r\n"
        );
        assert!(parse_resource(&format!("{one}{two}")).is_err());
        assert_eq!(parse_resource(one).unwrap().uid, "one");
        assert_eq!(parse_resource(two).unwrap().uid, "two");
        let grouped = parse_resource(&two.replace("END:VCARD", "b.END:VCARD")).unwrap();
        assert_eq!(grouped.emails.len(), 1);
        assert_eq!(grouped.emails[0].value, "two@example.test");

        let card = parse_resource(concat!(
            "EMAIL.BEGIN:VCARD\r\nVERSION:3.0\r\nUID:three\r\nFN:Jane Doe\r\n",
            "N:Doe;Jane;;;\r\nNOTE:see \r\n a.END:VCARD\r\nTEL.END:VCARD\r\n"
        ))
        .unwrap();
        assert_eq!(card.note, "see a.END:VCARD");
        assert!(card.emails.is_empty());
        assert!(card.phones.is_empty());
        let folded = "x-1.bEg\r\n in:VCARD\r\nUID:folded\r\ny-2.eNd:vCaRd\r\n";
        assert_eq!(parse_resource(folded).unwrap().uid, "folded");
        for marker in ["a.END:VCARD", "b.BEGIN:VCARD", "x-3.BeG\r\n iN:VCARD"] {
            let nested = format!("BEGIN:VCARD\r\nUID:u\r\n{marker}\r\nEND:VCARD");
            assert!(parse_resource(&nested).is_err(), "{marker:?}");
        }
        for prefix in [".", "a.b.", "a_b.", "é."] {
            let start = format!("{prefix}BEGIN:VCARD\nUID:u\nEND:VCARD");
            let end = format!("BEGIN:VCARD\nUID:u\n{prefix}END:VCARD");
            assert!(parse_resource(&start).is_err(), "{prefix:?}");
            assert!(parse_resource(&end).is_err(), "{prefix:?}");
        }
    }

    #[test]
    fn carddav_resource_rejects_incomplete_nested_and_unframed_data() {
        assert_eq!(parse("UID:legacy").unwrap().uid, "legacy");
        for input in [
            "",
            "\r\n\r\n",
            "UID:legacy",
            "UID:one\nEND:VCARD",
            "BEGIN:VCARD\nUID:one",
            "BEGIN:VCARD\nEND:VCARD",
            "BEGIN:VCARD\nUID:one\nbegin:vcard\nEND:VCARD",
            "BEGIN:VCARD\nUID:one\nend:vcard\nEND:VCARD",
            "BEGIN:VCARD\nBEGIN:VCARD\nUID:one\nEND:VCARD\nEND:VCARD",
            "EMAIL:other@example.test\nBEGIN:VCARD\nUID:one\nEND:VCARD",
            "BEGIN:VCARD\nUID:one\nEND:VCARD\nEMAIL:other@example.test",
        ] {
            assert!(parse_resource(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn bulk_import_keeps_contacts_separate_across_grouped_and_folded_boundaries() {
        for (end, begin) in [("a.END", "b.BEGIN"), ("E\r\n ND", "BE\r\n\tGIN")] {
            let first = format!("BEGIN:VCARD\r\nUID:a\r\nEMAIL:a@example.test\r\n{end}:VCARD\r\n");
            let second =
                format!("{begin}:VCARD\r\nUID:b\r\nNOTE:see \r\n a.END:VCARD\r\nEND:VCARD");
            let blocks = split(&format!("{first}{second}"));
            assert_eq!(blocks, [first, second]);
            let a = parse_for_import(&blocks[0], true).unwrap();
            let b = parse_for_import(&blocks[1], true).unwrap();
            assert_eq!(a.uid, "a");
            assert_eq!(a.emails[0].value, "a@example.test");
            assert_eq!(b.uid, "b");
            assert!(b.emails.is_empty());
            assert_eq!(b.note, "see a.END:VCARD");
        }
    }

    #[test]
    fn stray_and_nested_boundaries_never_replay_or_merge_imports() {
        let first = "BEGIN:VCARD\nUID:a\nEND:VCARD\n";
        let second = "BEGIN:VCARD\nUID:b\nEND:VCARD\n";
        let batch = format!("{first}END:VCARD\n{second}");
        assert_eq!(split(&batch), [first, second]);
        let nested = format!("BEGIN:VCARD\nUID:outer\n{first}END:VCARD\n{second}");
        assert_eq!(split(&nested), [second]);
    }

    #[test]
    fn splits_blocks_and_drops_stray_text() {
        let blocks = split("junk\nBEGIN:VCARD\nUID:a\nEND:VCARD\nBEGIN:VCARD\nUID:b\nEND:VCARD\n");
        assert_eq!(blocks.len(), 2);
    }

    #[test]
    fn filenames_slug() {
        assert_eq!(filename("Jane  Q. Doe"), "jane-q-doe.vcf");
        assert_eq!(filename("***"), "contact.vcf");
        assert_eq!(filename("\u{130}stanbul"), "istanbul.vcf");
    }
}
