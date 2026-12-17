//! Calendar content lines shared by booking, iMIP, and DAV. vCard also
//! uses the 75-byte fold. iMIP has its own text and folding rules.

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

fn strip_param_ctrl(s: &str) -> String {
    s.chars()
        .filter(|&c| (c as u32) >= 0x20 && (c as u32) != 0x7F)
        .collect()
}

pub(crate) fn param_value(s: &str) -> String {
    let cleaned = strip_param_ctrl(s);
    if cleaned.is_empty() || cleaned.contains(['"', ';', ':', ',']) {
        quote_param(&cleaned)
    } else {
        cleaned
    }
}

/// SENT-BY always uses a quoted calendar address (RFC 5545 section 3.2.18).
pub(crate) fn param_value_quoted(s: &str) -> String {
    quote_param(&strip_param_ctrl(s))
}

fn quote_param(cleaned: &str) -> String {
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
}

fn cal_address_value(email: &str) -> Option<&str> {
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

/// Values from the two mail payloads. CalDAV accepts a different address
/// grammar and treats delegated and mixed-case statuses differently.
pub(crate) struct MailAttendee<'a> {
    pub email: &'a str,
    pub name: &'a str,
    pub role: &'a str,
    pub status: &'a str,
    pub rsvp: bool,
    pub delegated_from: &'a str,
}

impl MailAttendee<'_> {
    pub fn line(&self, kind: &str) -> Option<String> {
        let email = cal_address_value(self.email)?;
        let mut line = kind.to_owned();
        if !self.name.is_empty() && !self.name.contains('"') {
            line.push_str(";CN=");
            line.push_str(&param_value(self.name));
        }
        if kind == "ORGANIZER" {
            if let Some(sender) = cal_address_value(self.delegated_from) {
                line.push_str(";SENT-BY=");
                line.push_str(&param_value_quoted(&format!("mailto:{sender}")));
            }
        }
        line.push_str(match self.role {
            "required" | "req-participant" => ";ROLE=REQ-PARTICIPANT",
            "optional" | "opt-participant" => ";ROLE=OPT-PARTICIPANT",
            "resource" | "non-participant" => ";ROLE=NON-PARTICIPANT",
            "chair" => ";ROLE=CHAIR",
            _ => "",
        });
        line.push_str(match self.status {
            "" => "",
            "accepted" => ";PARTSTAT=ACCEPTED",
            "declined" => ";PARTSTAT=DECLINED",
            "tentative" => ";PARTSTAT=TENTATIVE",
            _ => ";PARTSTAT=NEEDS-ACTION",
        });
        if self.rsvp {
            line.push_str(";RSVP=TRUE");
        }
        line.push_str(":mailto:");
        line.push_str(email);
        Some(line)
    }
}

/// Check the wire grammar before inserting an RRULE content line.
pub(crate) fn clean_rrule(rule: &str) -> Option<&str> {
    if rule.is_empty() {
        return None;
    }
    let mut saw_freq = false;
    for (idx, part) in rule.split(';').enumerate() {
        let (name, value) = part.split_once('=')?;
        if name.is_empty()
            || value.is_empty()
            || !name.chars().all(|c| c.is_ascii_alphabetic())
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '.' | '+' | '-'))
        {
            return None;
        }
        if idx == 0 && name.eq_ignore_ascii_case("FREQ") {
            saw_freq = true;
        }
    }
    saw_freq.then_some(rule)
}
