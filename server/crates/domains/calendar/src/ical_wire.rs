//! Calendar content lines shared by the booking, iMIP, and DAV renderers.
//! iMIP text drops carriage returns and counts the continuation whitespace
//! against its line limit. Booking and CalDAV use the two helpers below.

pub(crate) fn escape_text(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// Fold at 75 bytes without splitting a UTF-8 sequence.
pub(crate) fn fold(mut line: &str) -> String {
    let mut out = String::new();
    while line.len() > 75 {
        let mut cut = 75;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push_str(&line[..cut]);
        out.push_str("\r\n ");
        line = &line[cut..];
    }
    out.push_str(line);
    out
}

/// Validate the spelling only. Each caller checks its own timezone source.
pub(crate) fn valid_tzid_syntax(tzid: &str) -> bool {
    !tzid.is_empty()
        && tzid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
}

pub(crate) fn strip_header_ctrl(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

pub(crate) fn strip_param_ctrl(s: &str) -> String {
    s.chars()
        .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7F)
        .collect()
}

pub(crate) fn param_value(s: &str) -> String {
    let cleaned = strip_param_ctrl(s);
    if cleaned.is_empty() {
        return "\"\"".to_owned();
    }
    if cleaned.chars().any(|c| matches!(c, '"' | ';' | ':' | ',')) {
        let mut quoted = String::with_capacity(cleaned.len() + 2);
        quoted.push('"');
        for c in cleaned.chars() {
            match c {
                '"' => {}
                '\\' => quoted.push_str("\\\\"),
                _ => quoted.push(c),
            }
        }
        quoted.push('"');
        quoted
    } else {
        cleaned
    }
}

pub(crate) fn cal_address_value(email: &str) -> Option<&str> {
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    let valid_char =
        |c: char| c.is_ascii_alphanumeric() || c == '@' || "!#$%&'*+-/=?^_`{|}~.".contains(c);
    if !email.chars().all(valid_char)
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
    {
        return None;
    }
    Some(email)
}
