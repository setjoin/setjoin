//! Welcome mail source editing and synthetic acknowledgements. Never render or send.
use super::{label, text, Access, Error, Requests, Scope, Ticket, BODY_BYTES};

const SUBJECT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    De,
    Zh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Subject,
    Plain,
    Html,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub subject: String,
    pub plain: String,
    pub html: String,
}

impl Content {
    fn check(&self) -> Result<(), Error> {
        text(&self.subject, SUBJECT_BYTES)?;
        if self.subject.contains(['\r', '\n']) {
            return Err(Error::Invalid);
        }
        text(&self.plain, BODY_BYTES)?;
        text(&self.html, BODY_BYTES)
    }

    fn complete(&self) -> bool {
        !self.subject.trim().is_empty() && !self.plain.trim().is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub scope: Scope,
    pub en: Content,
    pub de: Content,
    pub zh: Content,
}

impl Config {
    fn check(&self, scope: Scope) -> Result<(), Error> {
        scope.check(self.scope)?;
        self.en.check()?;
        self.de.check()?;
        self.zh.check()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub scope: Scope,
    pub locale: Locale,
    pub revision: u64,
    pub field: Option<Field>,
    /// DOM offsets in UTF-16 code units.
    pub start: usize,
    pub end: usize,
}

fn byte_offset(source: &str, units: usize) -> Result<usize, Error> {
    let mut seen = 0usize;
    for (byte, ch) in source.char_indices() {
        if seen == units {
            return Ok(byte);
        }
        seen = seen.checked_add(ch.len_utf16()).ok_or(Error::Limit)?;
        if seen > units {
            return Err(Error::InvalidSelection);
        }
    }
    if seen == units {
        Ok(source.len())
    } else {
        Err(Error::InvalidSelection)
    }
}

const TOKENS: [&str; 5] = [
    "{{DisplayName}}",
    "{{Email}}",
    "{{Username}}",
    "{{OrgName}}",
    "{{WebmailURL}}",
];

/// One pass over bounded UTF-8. Substitutions and unknown tokens stay literal.
fn substitute(source: &str, values: &[&str; 5], limit: usize) -> Result<String, Error> {
    let mut output = String::new();
    let mut rest = source;
    for _ in 0..source.len() {
        let Some(first) = rest.chars().next() else {
            break;
        };
        if let Some((tail, sample)) = TOKENS
            .iter()
            .zip(values)
            .find_map(|(token, sample)| rest.strip_prefix(*token).map(|tail| (tail, *sample)))
        {
            if output.len().checked_add(sample.len()).ok_or(Error::Limit)? > limit {
                return Err(Error::Limit);
            }
            output.push_str(sample);
            rest = tail;
        } else {
            output.push(first);
            rest = rest.get(first.len_utf8()..).ok_or(Error::Invalid)?;
        }
        if output.len() > limit {
            return Err(Error::Limit);
        }
    }
    Ok(output)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Load,
    Test,
    Save,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub locale: Locale,
    pub revision: u64,
    pub operation: Operation,
}

pub enum Receipt<'a> {
    Load(Option<&'a Config>),
    Test(bool),
    Save(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Failed,
    Preserved,
    Success,
}

pub struct Welcome {
    requests: Requests<Request>,
    config: Config,
    active: Locale,
    revision: u64,
    dirty: bool,
    load_failed: bool,
}

impl Welcome {
    pub fn new(access: Access, config: &Config, active: Locale) -> Result<Self, Error> {
        if !access.welcome_admin {
            return Err(Error::Permission);
        }
        config.check(access.scope)?;
        Ok(Self {
            requests: Requests::new(access.scope)?,
            config: config.clone(),
            active,
            revision: 0,
            dirty: false,
            load_failed: false,
        })
    }

    fn check(&self, access: Access) -> Result<(), Error> {
        self.requests.scope.check(access.scope)?;
        if !access.welcome_admin {
            return Err(Error::Permission);
        }
        Ok(())
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    pub fn load_failed(&self) -> bool {
        self.load_failed
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn select(&mut self, access: Access, locale: Locale) -> Result<(), Error> {
        self.check(access)?;
        self.active = locale;
        Ok(())
    }

    pub fn current(&self, access: Access) -> Result<&Content, Error> {
        self.check(access)?;
        Ok(match self.active {
            Locale::En => &self.config.en,
            Locale::De => &self.config.de,
            Locale::Zh => &self.config.zh,
        })
    }

    pub fn insert(
        &mut self,
        access: Access,
        selection: Selection,
        token: &str,
    ) -> Result<Selection, Error> {
        self.check(access)?;
        self.requests.scope.write(access)?;
        self.requests.scope.check(selection.scope)?;
        if selection.locale != self.active || selection.revision != self.revision {
            return Err(Error::Stale);
        }
        text(token, 32)?;
        if !TOKENS.contains(&token) {
            return Err(Error::Invalid);
        }
        let current = match self.active {
            Locale::En => &mut self.config.en,
            Locale::De => &mut self.config.de,
            Locale::Zh => &mut self.config.zh,
        };
        let field = selection.field.ok_or(Error::UnsupportedField)?;
        let (source, limit) = match field {
            Field::Subject => (&mut current.subject, SUBJECT_BYTES),
            Field::Plain => (&mut current.plain, BODY_BYTES),
            Field::Html => (&mut current.html, BODY_BYTES),
        };
        let start = byte_offset(source, selection.start)?;
        let end = byte_offset(source, selection.end)?;
        let removed = end.checked_sub(start).ok_or(Error::InvalidSelection)?;
        let size = source
            .len()
            .checked_sub(removed)
            .and_then(|n| n.checked_add(token.len()))
            .ok_or(Error::Limit)?;
        if size > limit {
            return Err(Error::Limit);
        }
        let caret = selection
            .start
            .checked_add(token.encode_utf16().count())
            .ok_or(Error::Limit)?;
        let revision = self.revision.checked_add(1).ok_or(Error::Limit)?;
        // Both byte offsets are validated character boundaries in this exact field.
        source.replace_range(start..end, token);
        self.revision = revision;
        self.dirty = true;
        Ok(Selection {
            revision,
            start: caret,
            end: caret,
            ..selection
        })
    }

    /// Samples in DisplayName, Email, Username, OrgName, WebmailURL order.
    pub fn preview(&self, access: Access, samples: [&str; 5]) -> Result<Content, Error> {
        let c = self.current(access)?;
        for sample in samples {
            text(sample, 512)?;
            if sample.contains(['\r', '\n']) {
                return Err(Error::Invalid);
            }
        }
        Ok(Content {
            subject: substitute(&c.subject, &samples, SUBJECT_BYTES)?,
            plain: substitute(&c.plain, &samples, BODY_BYTES)?,
            html: substitute(&c.html, &samples, BODY_BYTES)?,
        })
    }

    pub fn begin(
        &mut self,
        access: Access,
        operation: Operation,
    ) -> Result<Ticket<Request>, Error> {
        self.check(access)?;
        if operation != Operation::Load {
            self.requests.scope.write(access)?;
            if self.load_failed {
                return Err(Error::ReadOnly);
            }
            if match operation {
                Operation::Test => !self.current(access)?.complete(),
                Operation::Save => !self.dirty || !self.config.en.complete(),
                Operation::Load => false,
            } {
                return Err(Error::Invalid);
            }
        }
        self.requests.begin(Request {
            operation,
            locale: self.active,
            revision: self.revision,
        })
    }

    pub fn finish(
        &mut self,
        access: Access,
        ticket: Ticket<Request>,
        receipt: Receipt<'_>,
    ) -> Result<Outcome, Error> {
        self.requests.scope.check(access.scope)?;
        let op = match receipt {
            Receipt::Load(_) => Operation::Load,
            Receipt::Test(_) => Operation::Test,
            Receipt::Save(_) => Operation::Save,
        };
        if op != ticket.request.operation {
            return Err(Error::Stale);
        }
        self.requests.consume(ticket)?;
        if op == Operation::Load {
            self.load_failed = true;
        }
        self.check(access)?;
        if op != Operation::Load {
            self.requests.scope.write(access)?;
        }
        let changed = ticket.request.revision != self.revision;
        match receipt {
            Receipt::Load(data) => {
                let Some(data) = data else {
                    return Ok(Outcome::Failed);
                };
                data.check(self.requests.scope)?;
                if self.dirty || changed {
                    self.load_failed = false;
                    return Ok(Outcome::Preserved);
                }
                self.revision = self.revision.checked_add(1).ok_or(Error::Limit)?;
                self.config = data.clone();
                self.load_failed = false;
            }
            Receipt::Test(false) | Receipt::Save(false) => return Ok(Outcome::Failed),
            Receipt::Test(true) => (),
            Receipt::Save(true) if changed => return Ok(Outcome::Preserved),
            Receipt::Save(true) => self.dirty = false,
        }
        Ok(Outcome::Success)
    }
}

/// Measured CSS edges after keyboard scrolling. Using edges avoids computing
/// potentially overflowing coordinates from untrusted widths and heights.
#[derive(Clone, Copy, Debug)]
pub struct Control<'a> {
    pub name: &'a str,
    pub left: f64,
    pub right: f64,
    pub top: f64,
    pub bottom: f64,
    pub text_right: f64,
    pub reachable: bool,
}

pub struct Layout<'a> {
    pub width: u16,
    pub dirty: bool,
    pub body_bottom: f64,
    pub caret_bottom: f64,
    pub test: Control<'a>,
    pub save: Control<'a>,
    pub discard: Control<'a>,
}

impl Layout<'_> {
    pub fn verify(&self) -> Result<(), Error> {
        if !matches!(self.width, 320 | 390 | 768) {
            return Err(Error::Invalid);
        }
        for (c, required) in [
            (self.test, true),
            (self.save, self.dirty),
            (self.discard, self.dirty),
        ] {
            label(c.name)?;
            let edges = [
                self.body_bottom,
                self.caret_bottom,
                c.left,
                c.right,
                c.top,
                c.bottom,
                c.text_right,
            ];
            if !edges.iter().all(|n| n.is_finite() && *n >= 0.0)
                || c.left >= c.right
                || c.top >= c.bottom
                || c.right > f64::from(self.width)
                || c.text_right <= c.left
                || c.text_right > c.right
                || c.top < self.body_bottom
                || c.top < self.caret_bottom
                || (required && !c.reachable)
            {
                return Err(Error::Invalid);
            }
        }
        for (a, b) in [
            (self.test, self.save),
            (self.test, self.discard),
            (self.save, self.discard),
        ] {
            if a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
}
