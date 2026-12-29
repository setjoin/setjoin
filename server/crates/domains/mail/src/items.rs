use super::{label, text, Access, Error, Scope, BODY_BYTES};

const MAX_ACTIONS: usize = 32;

pub const ICONS: [(&str, &str); 7] = [
    ("Zap", "Lightning"),
    ("FileText", "Document"),
    ("Archive", "Archive box"),
    ("Flag", "Flag"),
    ("Forward", "Forward arrow"),
    ("Folder", "Folder"),
    ("CheckSquare", "Checked box"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<'a> {
    MoveToFolder(&'a str),
    MoveToRole(&'a str),
    Categorize(&'a str),
    ForwardTo(&'a str),
    Flag,
    MarkRead,
}

fn valid_address_literal(inner: &str) -> bool {
    // RFC 5321 §4.1.3 permits one to three decimal digits per IPv4 octet.
    match inner.split_once(':') {
        None => {
            inner.split('.').count() == 4
                && inner.split('.').all(|part| {
                    part.len() <= 3
                        && part.bytes().all(|b| b.is_ascii_digit())
                        && part.parse::<u8>().is_ok()
                })
        }
        Some((tag, value)) => {
            tag.eq_ignore_ascii_case("IPv6") && value.parse::<std::net::Ipv6Addr>().is_ok()
        }
    }
}

// Count the ASCII label octets without building a second address (RFC 3492 §§6.1, 6.3).
// The SMTP path bound limits each delta to at most 255 times the Unicode range.
fn dns_label_len(label: &str) -> usize {
    if label.is_ascii() {
        return label.len();
    }
    let basic = label.bytes().filter(u8::is_ascii).count();
    let mut len = 4 + basic + usize::from(basic != 0); // xn-- and optional delimiter
    let mut handled = basic;
    let (mut n, mut delta, mut bias) = (128, 0, 72);
    let points = || label.chars().map(|c| c as usize);
    while let Some(next) = points().filter(|&c| c >= n).min() {
        delta += (next - n) * (handled + 1);
        for c in points() {
            if c < next {
                delta += 1;
            }
            if c != next {
                continue;
            }
            let mut q = delta;
            let mut k = 36usize;
            loop {
                len += 1;
                let threshold = k.saturating_sub(bias).clamp(1, 26);
                if q < threshold {
                    break;
                }
                q = (q - threshold) / (36 - threshold);
                k += 36;
            }
            let mut scaled = delta / if handled == basic { 700 } else { 2 };
            handled += 1;
            scaled += scaled / handled;
            bias = 0;
            while scaled > 455 {
                scaled /= 35;
                bias += 36;
            }
            bias += 36 * scaled / (scaled + 38);
            delta = 0;
        }
        delta += 1;
        n = next + 1;
    }
    len
}

fn valid_forward_parts(user: &str, domain: &str) -> bool {
    let dot_atom = |part: &str| {
        !part.contains(['"', '\\', '[', ']', '(', ')', '<', '>', ':'])
            && !part.split('.').any(str::is_empty)
    };
    if let Some(inner) = user.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '"' || (c == '\\' && !matches!(chars.next(), Some(' '..='~'))) {
                return false;
            }
        }
    } else if !dot_atom(user) {
        return false;
    }
    match domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(inner) => valid_address_literal(inner),
        None => {
            // RFC 6531 §3.3 requires ASCII dots between U-labels.
            if domain.contains(['\u{3002}', '\u{ff0e}', '\u{ff61}']) {
                return false;
            }
            let mut wire_len = 1; // terminating root label
            domain.split('.').all(|label| {
                let len = dns_label_len(label);
                wire_len += 1 + len;
                (1..=63).contains(&len)
                    && wire_len <= 255
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    // RFC 5891 §5.4 reserves positions 3–4 in U-labels, counted in code points.
                    && (label.is_ascii() || !label.chars().skip(2).take(2).eq(['-', '-']))
                    && label
                        .bytes()
                        .all(|b| !b.is_ascii() || b.is_ascii_alphanumeric() || b == b'-')
            })
        }
    }
}

impl Action<'_> {
    fn check_size(self) -> Result<(), Error> {
        match self {
            Self::MoveToFolder(v)
            | Self::MoveToRole(v)
            | Self::Categorize(v)
            | Self::ForwardTo(v) => text(v, 320),
            Self::Flag | Self::MarkRead => Ok(()),
        }
    }

    fn purpose(self) -> Result<&'static str, Error> {
        let (name, target) = match self {
            Self::MoveToFolder(v) => ("move to folder", v),
            Self::MoveToRole(v) => ("move to folder role", v),
            Self::Categorize(v) => ("categorize", v),
            Self::ForwardTo(v) => {
                // RFC 5321 §4.5.3.1: the 256-octet path includes both angle brackets.
                text(v, 254)?;
                let (user, domain) = v.split_once('@').ok_or(Error::Invalid)?;
                text(user, 64)?;
                if !valid_forward_parts(user, domain)
                    || domain.contains('@')
                    || v.contains([',', ';'])
                    || v.contains(char::is_whitespace)
                {
                    return Err(Error::Invalid);
                }
                ("forward to address", v)
            }
            Self::Flag => return Ok("flag"),
            Self::MarkRead => return Ok("mark read"),
        };
        text(target, 320)?;
        if target.trim().is_empty() || target.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        Ok(name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Defaults {
    pub new_mail: bool,
    pub reply: bool,
}

impl Defaults {
    pub fn default_for(self) -> &'static str {
        match (self.new_mail, self.reply) {
            (true, true) => "both",
            (true, false) => "new",
            (false, true) => "reply",
            (false, false) => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature<'a> {
    pub plain: &'a str,
    pub html: &'a str,
    pub defaults: Defaults,
}

impl<'a> Signature<'a> {
    pub fn compose(self, reply: bool) -> Result<Option<&'a str>, Error> {
        text(self.html, BODY_BYTES)?;
        text(self.plain, 8192)?;
        let enabled = if reply {
            self.defaults.reply
        } else {
            self.defaults.new_mail
        };
        Ok(enabled.then_some(self.html))
    }
}

/// Source text only. An unchanged signature may keep its original formatting.
pub fn signature_html(stored: Option<Signature<'_>>, plain: &str) -> Result<String, Error> {
    text(plain, 8192)?;
    if let Some(old) = stored {
        text(old.plain, 8192)?;
        text(old.html, BODY_BYTES)?;
        if old.plain == plain && !old.html.is_empty() {
            return Ok(old.html.to_owned());
        }
    }
    // At most six output bytes per input byte plus the paragraph tags.
    let mut html = String::from("<p>");
    let mut cr = false;
    for c in plain.chars() {
        match c {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\'' => html.push_str("&#39;"),
            '\n' if cr => (),
            '\r' | '\n' => html.push_str("<br>"),
            _ => html.push(c),
        }
        cr = c == '\r';
    }
    html.push_str("</p>");
    Ok(html)
}

/// Opaque decoded program fragments. Evidence comes from the fixture adapter,
/// independently for flat editing and exact recreation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule<'a> {
    pub priority: i32,
    pub enabled: bool,
    pub run_on: RunOn,
    pub stop_processing: bool,
    pub conditions: &'a str,
    pub actions: &'a [RuleAction<'a>],
    pub flat_lossless: bool,
    pub restore_verified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunOn {
    Server,
    Client,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleAction<'a> {
    pub kind: &'a str,
    /// Original serialized action, including all extension fields.
    pub source: &'a str,
}

impl RuleAction<'_> {
    fn organizing(&self) -> bool {
        matches!(
            self.kind,
            "move_to"
                | "flag"
                | "mark_read"
                | "categorize"
                | "archive"
                | "mute_thread"
                | "delete"
                | "discard"
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RulePreview<'a> {
    pub id: i64,
    pub conditions: &'a str,
    pub actions: Vec<RuleAction<'a>>,
}

impl RulePreview<'_> {
    pub const DAYS: u16 = 90;
    pub const MESSAGE_LIMIT: u16 = 1000;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOnly {
    Permission,
    Delivery,
    CannotRoundTrip,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Controls {
    pub toggle_label: String,
    pub checked: bool,
    pub can_toggle: bool,
    pub read_only: Option<ReadOnly>,
    pub can_undo: bool,
}

impl<'a> Rule<'a> {
    /// Map an already bounded row to a preview. Never evaluate a condition.
    pub(super) fn preview(self, id: i64) -> Option<RulePreview<'a>> {
        if !self.enabled
            || !self.fits_program()
            || self.run_on == RunOn::Client
            || self.actions.iter().any(|a| a.kind == "forward_to")
            || matches!(self.conditions.trim(), "" | "null")
        {
            return None;
        }
        let actions: Vec<_> = self
            .actions
            .iter()
            .copied()
            .filter(RuleAction::organizing)
            .collect();
        (!actions.is_empty()).then_some(RulePreview {
            id,
            conditions: self.conditions,
            actions,
        })
    }

    // Count the compact array delimiters as well as each original action.
    fn fits_program(self) -> bool {
        let bytes = self.actions.iter().try_fold(1usize, |n, action| {
            n.checked_add(action.source.len())?.checked_add(1)
        });
        self.conditions.len() <= 16_384
            && self.actions.len() <= 20
            && bytes.is_some_and(|n| n <= 16_384)
    }

    fn controls(self, writable: bool, name: &str, id: i64) -> Controls {
        let delivery = self.actions.iter().any(|a| {
            matches!(
                a.kind,
                "forward_to" | "redirect" | "bcc" | "add_header" | "append_footer"
            )
        });
        let supported = name.len() <= 200
            && self.fits_program()
            && !matches!(self.conditions.trim(), "" | "null")
            && !self.actions.is_empty()
            && self.actions.iter().all(RuleAction::organizing);
        let read_only = if !writable {
            Some(ReadOnly::Permission)
        } else if delivery {
            Some(ReadOnly::Delivery)
        } else if !supported || !self.flat_lossless {
            Some(ReadOnly::CannotRoundTrip)
        } else {
            None
        };
        Controls {
            toggle_label: format!("Enable rule {name} #{id}"),
            checked: self.enabled,
            can_toggle: writable && (self.enabled || supported),
            read_only,
            can_undo: writable && supported && self.restore_verified,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Step,
    Template,
    Signature,
    Rule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item<'a> {
    Step {
        position: u32,
        icon: &'a str,
        actions: &'a [Action<'a>],
    },
    Template {
        subject: &'a str,
        html: &'a str,
    },
    Signature(Signature<'a>),
    Rule(Rule<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    pub scope: Scope,
    pub id: i64,
    /// Alias for signatures.
    pub name: &'a str,
    pub item: Item<'a>,
}

impl Row<'_> {
    pub fn kind(self) -> Kind {
        match self.item {
            Item::Step { .. } => Kind::Step,
            Item::Template { .. } => Kind::Template,
            Item::Signature(_) => Kind::Signature,
            Item::Rule(_) => Kind::Rule,
        }
    }

    /// Incomplete drafts still need navigation protection.
    pub(super) fn check_draft(self, scope: Scope, kind: Kind) -> Result<(), Error> {
        scope.check(self.scope)?;
        if self.id <= 0 || self.kind() != kind {
            return Err(Error::Invalid);
        }
        text(self.name, 320)?;
        match self.item {
            Item::Step { icon, actions, .. } => {
                text(icon, 32)?;
                if actions.len() > MAX_ACTIONS {
                    return Err(Error::Limit);
                }
                for action in actions {
                    action.check_size()?;
                }
            }
            Item::Template { subject, html } => {
                text(subject, 1024)?;
                text(html, BODY_BYTES)?;
            }
            Item::Signature(sig) => {
                text(sig.plain, 8192)?;
                text(sig.html, BODY_BYTES)?;
            }
            Item::Rule(rule) => {
                text(rule.conditions, BODY_BYTES)?;
                if rule.actions.len() > MAX_ACTIONS {
                    return Err(Error::Limit);
                }
                for a in rule.actions {
                    label(a.kind)?;
                    text(a.source, 16_384)?;
                    if a.source.trim().is_empty() {
                        return Err(Error::Invalid);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn check(self, scope: Scope, kind: Kind) -> Result<(), Error> {
        self.check_draft(scope, kind)?;
        label(self.name)?;
        if matches!(self.item, Item::Template { subject, .. } if subject.contains(['\r', '\n'])) {
            return Err(Error::Invalid);
        }
        if let Item::Step { icon, actions, .. } = self.item {
            if !ICONS.iter().any(|(key, _)| *key == icon) || actions.is_empty() {
                return Err(Error::Invalid);
            }
            for action in actions {
                action.purpose()?;
            }
        }
        Ok(())
    }

    pub fn controls(self, access: Access) -> Result<Controls, Error> {
        self.check(access.scope, Kind::Rule)?;
        let Item::Rule(rule) = self.item else {
            return Err(Error::Invalid);
        };
        Ok(rule.controls(access.writable, self.name, self.id))
    }

    pub fn remove_label(self, scope: Scope, index: usize) -> Result<String, Error> {
        self.check(scope, Kind::Step)?;
        let Item::Step { actions, .. } = self.item else {
            return Err(Error::Invalid);
        };
        let purpose = actions.get(index).ok_or(Error::Invalid)?.purpose()?;
        let position = index.checked_add(1).ok_or(Error::Limit)?;
        Ok(format!(
            "Remove action {position} ({purpose}) from {} #{}",
            self.name, self.id
        ))
    }
}
