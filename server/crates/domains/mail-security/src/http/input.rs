//! Go `encoding/json` request decoding for the F06 HTTP slices (#684).

use serde::de::{MapAccess, Visitor};
use setjoin_http_wire::{fold, go_json_bytes, read_json_first};

/// One decoded field: `prev` is what the struct held before this key was read.
pub trait GoField: Sized {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, prev: Self) -> Result<Self, M::Error>;
}
impl GoField for String {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, prev: Self) -> Result<Self, M::Error> {
        Ok(map.next_value::<Option<String>>()?.unwrap_or(prev))
    }
}
impl GoField for bool {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, prev: Self) -> Result<Self, M::Error> {
        Ok(map.next_value::<Option<bool>>()?.unwrap_or(prev))
    }
}
impl GoField for Option<i64> {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, prev: Self) -> Result<Self, M::Error> {
        Ok(map.next_value::<Option<i64>>()?.or(prev))
    }
}
impl GoField for i64 {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, prev: Self) -> Result<Self, M::Error> {
        Ok(map.next_value::<Option<i64>>()?.unwrap_or(prev))
    }
}
impl GoField for Option<String> {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, _: Self) -> Result<Self, M::Error> {
        map.next_value::<Option<String>>()
    }
}
impl GoField for Option<bool> {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, _: Self) -> Result<Self, M::Error> {
        map.next_value::<Option<bool>>()
    }
}
impl GoField for Option<Vec<String>> {
    fn read<'de, M: MapAccess<'de>>(map: &mut M, _: Self) -> Result<Self, M::Error> {
        Ok(map
            .next_value::<Option<Vec<Option<String>>>>()?
            .map(|items| items.into_iter().map(Option::unwrap_or_default).collect()))
    }
}

macro_rules! go_body {
    ($name:ident, $strict:expr, { $($field:ident : $ty:ty = $key:literal),+ $(,)? }) => {
        #[derive(Default)]
        pub struct $name { $(pub $field: $ty),+ }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
                struct Fields;
                impl<'de> Visitor<'de> for Fields {
                    type Value = $name;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
                                    body.$field = GoField::read(&mut map, std::mem::take(&mut body.$field))?;
                                })+
                                _ => {
                                    if $strict {
                                        return Err(serde::de::Error::custom("unknown field"));
                                    }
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

go_body!(SenderList, false, {
    safe: Option<Vec<String>> = "safe",
    blocked: Option<Vec<String>> = "blocked",
    expected_generation: String = "expectedgeneration",
    operation_id: String = "operationid",
});
go_body!(Sender, false, { sender: String = "sender" });
go_body!(External, false, { enabled: Option<bool> = "enabled" });
go_body!(Report, false, {
    email_id: String = "emailid",
    kind: String = "type",
    note: String = "note",
});
go_body!(TlsPolicy, false, {
    enforce: Option<Vec<String>> = "enforce_domains",
    skip: Option<Vec<String>> = "skip_domains",
    mode: String = "global_mode",
});
go_body!(DlpPattern, false, {
    id: Option<i64> = "id",
    name: String = "name",
    regex: String = "regex",
    severity: String = "severity",
    enabled: bool = "enabled",
});
go_body!(AntiPhishBody, false, {
    display_name: bool = "display_name_enabled",
    lookalike: bool = "lookalike_enabled",
    contact_graph: bool = "contact_graph_enabled",
    strict_mode: bool = "strict_mode",
    domains: Option<Vec<String>> = "exclusion_domains",
    users: Option<Vec<String>> = "exclusion_users",
});
go_body!(LinkClaims, false, {
    url: String = "u",
    message_id: String = "m",
    mailbox: i64 = "b",
    expires: i64 = "e",
});
go_body!(IpRule, false, {
    cidr: String = "cidr",
    action: String = "action",
    description: String = "description",
    expires: Option<String> = "expiresat",
});
go_body!(ControlAction, true, {
    mailbox_id: String = "mailboxid",
    message_id: String = "messageid",
    received_at: String = "receivedat",
    operation_id: String = "operationid",
    action: String = "action",
    expected_generation: String = "expectedgeneration",
    target_operation_id: String = "targetoperationid",
});
go_body!(SpamTrain, false, {
    user_id: i64 = "user_id",
    message_id: i64 = "message_id",
    is_spam: bool = "is_spam",
});

pub async fn lenient<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
) -> Result<T, ()> {
    read_json_first(r, usize::MAX).await
}

pub async fn strict_one<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
) -> Result<T, bool> {
    one_capped(r, 64 << 10).await
}

pub async fn one_capped<T: serde::de::DeserializeOwned>(
    r: &mut hyper::Request<super::Body>,
    cap: usize,
) -> Result<T, bool> {
    use http_body_util::BodyExt;
    let cap_bytes = cap;
    let mut bytes = Vec::new();
    let mut over = false;
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| true)?;
        if let Ok(data) = frame.into_data() {
            let room = cap_bytes - bytes.len();
            if data.len() > room {
                bytes.extend_from_slice(&data[..room]);
                over = true;
                break;
            }
            bytes.extend_from_slice(&data);
        }
    }
    let fixed = go_json_bytes(&bytes);
    let mut stream = serde_json::Deserializer::from_slice(&fixed).into_iter::<T>();
    let value = match stream.next() {
        Some(Ok(value)) => value,
        _ => return Err(true),
    };
    let rest = &fixed[stream.byte_offset()..];
    if !over
        && rest
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        Ok(value)
    } else {
        Err(false)
    }
}

pub fn normalize_sender(raw: &str) -> String {
    let value = raw.trim().to_lowercase();
    if valid_email(&value) {
        value
    } else {
        String::new()
    }
}

fn valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 254 {
        return false;
    }
    if email.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if let Some(at) = email.rfind('@').filter(|at| *at >= 1) {
        let local = &email[..at];
        if local.contains("..") || local.starts_with('.') || local.ends_with('.') {
            return false;
        }
    }
    let parse = |text: &str| -> Option<String> {
        match mailparse::addrparse(text).ok()?.as_slice() {
            [mailparse::MailAddr::Single(a)] => Some(a.addr.clone()),
            _ => None,
        }
    };
    let address = match parse(email) {
        Some(a) => a,
        None if !email.starts_with('<') => match parse(&format!("<{email}>")) {
            Some(a) => a,
            None => return false,
        },
        None => return false,
    };
    let Some(at) = address.rfind('@') else {
        return false;
    };
    if at < 1 || at == address.len() - 1 {
        return false;
    }
    let domain = &address[at + 1..];
    domain.len() <= 255
        && !(domain.starts_with('[') && domain.ends_with(']'))
        && domain.contains('.')
        && !domain.contains('_')
}

pub fn go_string(text: &str) -> String {
    setjoin_http_wire::go_string(text)
}

pub fn go_strings(items: &Option<Vec<String>>) -> String {
    match items {
        None => "null".into(),
        Some(list) => format!(
            "[{}]",
            list.iter()
                .map(|s| go_string(s))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

/// Go's `time.Parse(time.RFC3339, raw)`.
pub fn rfc3339(raw: &str) -> Option<jiff::Timestamp> {
    let b = raw.as_bytes();
    let digits = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let delimiters = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if b.len() < 20 || delimiters.iter().any(|(i, c)| b[*i] != *c) {
        return None;
    }
    let (year, month, day) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (hour, minute, second) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut at = 19;
    let mut nanos = 0u32;
    if matches!(b[at], b'.' | b',') {
        let start = at + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return None;
        }
        for (i, d) in b[start..end].iter().take(9).enumerate() {
            nanos += u32::from(d - b'0') * 10u32.pow(8 - i as u32);
        }
        at = end;
    }
    let offset = if b.get(at) == Some(&b'Z') && at + 1 == b.len() {
        0
    } else if b.len() == at + 6 && matches!(b[at], b'+' | b'-') && b[at + 3] == b':' {
        let (hh, mm) = (digits(at + 1, 2)?, digits(at + 4, 2)?);
        if hh > 24 || mm > 59 {
            return None;
        }
        let seconds = hh * 3600 + mm * 60;
        if b[at] == b'-' {
            -seconds
        } else {
            seconds
        }
    } else {
        return None;
    };
    let date = jiff::civil::Date::new(year as i16, month as i8, day as i8).ok()?;
    let dt = date.at(hour as i8, minute as i8, second as i8, nanos as i32);
    let local = jiff::tz::Offset::UTC.to_timestamp(dt).ok()?;
    local
        .checked_sub(jiff::SignedDuration::from_secs(offset))
        .ok()
}

pub fn timestamptz(at: jiff::Timestamp) -> String {
    at.to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%d %H:%M:%S%.6f+00")
        .to_string()
}
