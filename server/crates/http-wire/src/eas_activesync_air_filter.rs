//! AirSync planning for one authorized, ordered snapshot of mail changes.
//! The host resolves incoming edits, owns collection access and SyncKeys, and
//! commits a continuation only after successful encoding. Keep cursors on the
//! server with that device, collection and snapshot. No clock or I/O here.
#![forbid(unsafe_code)]

pub use crate::eas_sync::MAX_WINDOW_SIZE;
use crate::wbxml::{self, Document, Element, Node};

pub const MAX_CHANGES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MalformedOptions,
    InvalidFilterType,
    InvalidWindowSize,
    InvalidMimeSupport,
    InvalidConflict,
    InvalidUtc,
    InvalidBudget,
    InvalidBody,
    TooManyChanges,
}

/// UTC Gregorian date and elapsed milliseconds since UTC midnight.
/// Field order also defines chronological order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UtcDateTime {
    year: u16,
    month: u8,
    day: u8,
    millis: u32,
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl UtcDateTime {
    pub fn new(year: u16, month: u8, day: u8, millis: u32) -> Result<Self, Error> {
        if !(1..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=days_in_month(year, month)).contains(&day)
            || millis >= 86_400_000
        {
            return Err(Error::InvalidUtc);
        }
        Ok(Self {
            year,
            month,
            day,
            millis,
        })
    }

    // Shift the month first. Clamping at each intermediate February would
    // lose days for a multi-month lookback ending on the 30th or 31st.
    fn lookback(mut self, months: u8, days: u8) -> Option<Self> {
        for _ in 0..months {
            self.previous_month()?;
        }
        self.day = self.day.min(days_in_month(self.year, self.month));
        // The longest day-based window spans at most one month boundary.
        if self.day <= days {
            self.previous_month()?;
            self.day = self.day.checked_add(days_in_month(self.year, self.month))?;
        }
        self.day = self.day.checked_sub(days)?;
        Some(self)
    }

    fn previous_month(&mut self) -> Option<()> {
        if self.month == 1 {
            self.year = self.year.checked_sub(1).filter(|&y| y != 0)?;
            self.month = 12;
        } else {
            self.month = self.month.checked_sub(1)?;
        }
        Some(())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum FilterType {
    #[default]
    All = 0,
    OneDay = 1,
    ThreeDays = 2,
    OneWeek = 3,
    TwoWeeks = 4,
    OneMonth = 5,
    ThreeMonths = 6,
    SixMonths = 7,
}

impl TryFrom<u32> for FilterType {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::All),
            1 => Ok(Self::OneDay),
            2 => Ok(Self::ThreeDays),
            3 => Ok(Self::OneWeek),
            4 => Ok(Self::TwoWeeks),
            5 => Ok(Self::OneMonth),
            6 => Ok(Self::ThreeMonths),
            7 => Ok(Self::SixMonths),
            _ => Err(Error::InvalidFilterType),
        }
    }
}

impl FilterType {
    /// Inclusive lower bound. UTC days preserve the time of day across DST.
    /// Clamp a lookback crossing year 1 to the earliest representable instant.
    pub fn cutoff(self, now: UtcDateTime) -> Option<UtcDateTime> {
        let (months, days) = match self {
            Self::All => return None,
            Self::OneDay => (0, 1),
            Self::ThreeDays => (0, 3),
            Self::OneWeek => (0, 7),
            Self::TwoWeeks => (0, 14),
            Self::OneMonth => (1, 0),
            Self::ThreeMonths => (3, 0),
            Self::SixMonths => (6, 0),
        };
        Some(now.lookback(months, days).unwrap_or(UtcDateTime {
            year: 1,
            month: 1,
            day: 1,
            millis: 0,
        }))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum MimeSupport {
    #[default]
    Never = 0,
    SmimeOnly = 1,
    All = 2,
}

impl MimeSupport {
    pub fn allows(self, is_smime: bool) -> bool {
        match self {
            Self::Never => false,
            Self::SmimeOnly => is_smime,
            Self::All => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum Conflict {
    ClientWins = 0,
    #[default]
    ServerWins = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Unchanged,
    ApplyClient,
    SendServer,
}

impl Conflict {
    /// Compare both versions with the last common synchronized version.
    pub fn resolve(self, client_changed: bool, server_changed: bool) -> Resolution {
        match (client_changed, server_changed) {
            (false, false) => Resolution::Unchanged,
            (true, false) => Resolution::ApplyClient,
            (false, true) => Resolution::SendServer,
            (true, true) => match self {
                Self::ClientWins => Resolution::ApplyClient,
                Self::ServerWins => Resolution::SendServer,
            },
        }
    }
}

/// Carry completeness with the rendition so ItemOperations can forward it
/// alongside TruncationSize even when no explicit byte cap was requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyType {
    PlainText,
    Mime,
    CompletePlainText,
    CompleteMime,
}

impl BodyType {
    pub fn all_or_none(self) -> bool {
        matches!(self, Self::CompletePlainText | Self::CompleteMime)
    }

    /// Byte ceiling for one authorized Sync or Fetch rendition. Text prefixes
    /// must additionally end on a UTF-8 boundary.
    pub fn transfer_limit(
        self,
        size: usize,
        truncation_size: Option<u32>,
        budget: usize,
    ) -> Result<usize, Error> {
        let limit = usize::try_from(truncation_size.unwrap_or(u32::MAX))
            .map_err(|_| Error::InvalidBudget)?
            .min(budget);
        Ok(if self.all_or_none() && size > limit {
            0
        } else {
            size.min(limit)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncOptions {
    pub window_size: u32,
    pub filter_type: FilterType,
    pub conflict: Conflict,
    pub mime_support: MimeSupport,
    /// With no preference, use MIME when permitted and available.
    pub body_type: Option<BodyType>,
    /// AirSyncBase TruncationSize in bytes. Zero requests an empty prefix.
    pub truncation_size: Option<u32>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            window_size: 100,
            filter_type: FilterType::All,
            conflict: Conflict::ServerWins,
            mime_support: MimeSupport::Never,
            body_type: None,
            truncation_size: None,
        }
    }
}

// MS-ASWBXML page 0 (AirSync) and page 17 (AirSyncBase).
type Tag = (u8, u8);
const MORE_AVAILABLE: Tag = (0, 0x14);
const WINDOW_SIZE: Tag = (0, 0x15);
const OPTIONS: Tag = (0, 0x17);
const FILTER_TYPE: Tag = (0, 0x18);
const CONFLICT: Tag = (0, 0x1b);
const MIME_SUPPORT: Tag = (0, 0x22);
const BODY_PREFERENCE: Tag = (17, 0x05);
const TYPE: Tag = (17, 0x06);
const TRUNCATION_SIZE: Tag = (17, 0x07);
const ALL_OR_NONE: Tag = (17, 0x08);
const PREVIEW: Tag = (17, 0x18);

fn number(doc: &Document<'_>, element: &Element<'_>) -> Result<u32, Error> {
    let value = match element.children.as_slice() {
        [Node::Text(text)] => *text,
        [Node::TableString(offset)] => doc
            .table_string(*offset)
            .map_err(|_| Error::MalformedOptions)?,
        _ => return Err(Error::MalformedOptions),
    };
    if !(1..=10).contains(&value.len())
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::MalformedOptions);
    }
    value.parse().map_err(|_| Error::MalformedOptions)
}

// Each permitted child is a singleton. Reject duplicates, unexpected code
// pages and mixed content before interpreting any field.
fn fields<'d, 'a, const N: usize>(
    nodes: &'d [Node<'a>],
    tags: [Tag; N],
) -> Result<[Option<&'d Element<'a>>; N], Error> {
    let mut result = [None; N];
    if nodes.len() > N {
        return Err(Error::MalformedOptions);
    }
    for node in nodes {
        let Node::Element(e) = node else {
            return Err(Error::MalformedOptions);
        };
        let slot = tags
            .iter()
            .position(|&t| t == (e.page, e.tag))
            .and_then(|i| result.get_mut(i))
            .ok_or(Error::MalformedOptions)?;
        if slot.replace(e).is_some() {
            return Err(Error::MalformedOptions);
        }
    }
    Ok(result)
}

#[derive(Default)]
struct BodyPreferences {
    plain: Option<BodyPreference>,
    html: Option<BodyPreference>,
    mime: Option<BodyPreference>,
}

struct BodyPreference {
    truncation_size: Option<u32>,
    all_or_none: bool,
}

impl BodyPreferences {
    fn insert(&mut self, doc: &Document<'_>, preference: &Element<'_>) -> Result<(), Error> {
        let [kind, size, all, preview] = fields(
            &preference.children,
            [TYPE, TRUNCATION_SIZE, ALL_OR_NONE, PREVIEW],
        )?;
        let slot = match number(doc, kind.ok_or(Error::MalformedOptions)?)? {
            1 => &mut self.plain,
            2 => &mut self.html,
            4 => &mut self.mime,
            _ => return Err(Error::MalformedOptions),
        };
        if slot.is_some() {
            return Err(Error::MalformedOptions);
        }
        let all_or_none = match all.map(|e| number(doc, e)).transpose()? {
            None | Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::MalformedOptions),
        };
        // Preview is an optional character count independent of the body byte cap.
        if let Some(preview) = preview {
            u8::try_from(number(doc, preview)?).map_err(|_| Error::MalformedOptions)?;
        }
        *slot = Some(BodyPreference {
            truncation_size: size.map(|e| number(doc, e)).transpose()?,
            all_or_none,
        });
        Ok(())
    }
}

impl SyncOptions {
    /// Pass just the WindowSize and Options children of one decoded Collection.
    /// The command layer handles envelope fields, SyncKey and client commands.
    /// Negotiate one rendition for the snapshot. HTML uses the host's safe
    /// plain text, with an explicit text preference taking precedence.
    pub fn from_wbxml(doc: &Document<'_>, nodes: &[Node<'_>]) -> Result<Self, Error> {
        if doc.string_table.len() > wbxml::MAX_STRING_TABLE_BYTES {
            return Err(Error::MalformedOptions);
        }
        let [window, options] = fields(nodes, [WINDOW_SIZE, OPTIONS])?;
        let mut out = Self::default();
        if let Some(window) = window {
            out.window_size = number(doc, window)?;
        }
        out.validate()?;
        if let Some(options) = options {
            let mut filter = None;
            let mut conflict = None;
            let mut mime = None;
            let mut preferences = BodyPreferences::default();
            for child in &options.children {
                let Node::Element(field) = child else {
                    return Err(Error::MalformedOptions);
                };
                let slot = match (field.page, field.tag) {
                    FILTER_TYPE => &mut filter,
                    CONFLICT => &mut conflict,
                    MIME_SUPPORT => &mut mime,
                    BODY_PREFERENCE => {
                        preferences.insert(doc, field)?;
                        continue;
                    }
                    _ => return Err(Error::MalformedOptions),
                };
                if slot.replace(field).is_some() {
                    return Err(Error::MalformedOptions);
                }
            }
            if let Some(filter) = filter {
                out.filter_type = FilterType::try_from(number(doc, filter)?)?;
            }
            if let Some(conflict) = conflict {
                out.conflict = match number(doc, conflict)? {
                    0 => Conflict::ClientWins,
                    1 => Conflict::ServerWins,
                    _ => return Err(Error::InvalidConflict),
                };
            }
            if let Some(mime) = mime {
                out.mime_support = match number(doc, mime)? {
                    0 => MimeSupport::Never,
                    1 => MimeSupport::SmimeOnly,
                    2 => MimeSupport::All,
                    _ => return Err(Error::InvalidMimeSupport),
                };
            }
            if let Some(preference) = preferences.plain.or(preferences.html) {
                out.body_type = Some(if preference.all_or_none {
                    // Enrolled stores also use MIME support to admit raw bodies.
                    out.mime_support = MimeSupport::Never;
                    BodyType::CompletePlainText
                } else {
                    BodyType::PlainText
                });
                out.truncation_size = preference.truncation_size;
            } else if let Some(preference) = preferences.mime {
                out.body_type = Some(if preference.all_or_none {
                    BodyType::CompleteMime
                } else {
                    BodyType::Mime
                });
                out.truncation_size = preference.truncation_size;
            }
        }
        Ok(out)
    }

    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_WINDOW_SIZE).contains(&self.window_size) {
            return Err(Error::InvalidWindowSize);
        }
        Ok(())
    }
}

/// An authorized server change. The host supplies a safe plain-text rendition
/// and, when available, the original MIME octets. S/MIME classification must
/// come from trusted message metadata.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub received_at: UtcDateTime,
    pub client_changed: bool,
    pub text: &'a str,
    pub mime: Option<&'a [u8]>,
    pub is_smime: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Body<'a> {
    PlainText(&'a str),
    Mime(&'a [u8]),
}

impl Body<'_> {
    fn byte_len(self) -> usize {
        match self {
            Self::PlainText(text) => text.len(),
            Self::Mime(bytes) => bytes.len(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedChange<'a> {
    /// Position in the original snapshot, including skipped changes.
    pub index: usize,
    pub body: Body<'a>,
    pub estimated_data_size: u32,
    pub truncated: bool,
}

impl<'a> Change<'a> {
    fn plan(
        self,
        index: usize,
        options: SyncOptions,
        budget: usize,
    ) -> Result<PlannedChange<'a>, Error> {
        let kind = options.body_type.unwrap_or(BodyType::Mime);
        let mime = self.mime.filter(|_| {
            matches!(kind, BodyType::Mime | BodyType::CompleteMime)
                && options.mime_support.allows(self.is_smime)
        });
        let size = mime.map_or(self.text.len(), <[u8]>::len);
        let limit = kind.transfer_limit(size, options.truncation_size, budget)?;
        let body = if let Some(bytes) = mime {
            Body::Mime(bytes.get(..limit).ok_or(Error::InvalidBody)?)
        } else {
            let end = self.text.floor_char_boundary(limit);
            let prefix = self.text.get(..end).ok_or(Error::InvalidBody)?;
            if prefix.contains('\0') {
                return Err(Error::InvalidBody);
            }
            Body::PlainText(prefix)
        };
        Ok(PlannedChange {
            index,
            body,
            estimated_data_size: u32::try_from(size).map_err(|_| Error::InvalidBody)?,
            truncated: body.byte_len() < size,
        })
    }
}

/// Immutable continuation. The snapshot, cutoff and bounds stay fixed across
/// retries. A page has a continuation iff another server command qualifies.
#[derive(Clone, Copy)]
pub struct Cursor<'a> {
    changes: &'a [Change<'a>],
    options: SyncOptions,
    cutoff: Option<UtcDateTime>,
    now: UtcDateTime,
    body_budget: usize,
    offset: usize,
}

pub struct Page<'a> {
    pub changes: Vec<PlannedChange<'a>>,
    pub next_cursor: Option<Cursor<'a>>,
}

impl Page<'_> {
    pub fn more_available(&self) -> bool {
        self.next_cursor.is_some()
    }

    /// Empty AirSync:MoreAvailable element for the response Collection.
    pub fn more_available_element(&self) -> Option<Element<'static>> {
        self.more_available().then(|| Element {
            page: MORE_AVAILABLE.0,
            tag: MORE_AVAILABLE.1,
            children: Vec::new(),
        })
    }
}

/// Plan a page in caller order. Reserve WBXML framing and metadata separately
/// before supplying the page's aggregate body byte budget. A body larger than
/// that budget is truncated (empty for AllOrNone), while one that fits a
/// fresh page is deferred intact if the current page lacks room.
pub fn plan_sync<'a>(
    changes: &'a [Change<'a>],
    options: SyncOptions,
    now: UtcDateTime,
    body_budget: usize,
) -> Result<Page<'a>, Error> {
    options.validate()?;
    if changes.len() > MAX_CHANGES {
        return Err(Error::TooManyChanges);
    }
    if !(1..=wbxml::MAX_BODY_BYTES).contains(&body_budget) {
        return Err(Error::InvalidBudget);
    }
    Cursor {
        changes,
        options,
        cutoff: options.filter_type.cutoff(now),
        now,
        body_budget,
        offset: 0,
    }
    .page()
}

impl<'a> Cursor<'a> {
    /// Index of the first unsent eligible change.
    pub fn offset(self) -> usize {
        self.offset
    }

    pub fn page(self) -> Result<Page<'a>, Error> {
        let window =
            usize::try_from(self.options.window_size).map_err(|_| Error::InvalidWindowSize)?;
        let mut changes = Vec::new();
        let mut remaining = self.body_budget;
        let mut next_cursor = None;
        for (index, change) in self.changes.iter().enumerate().skip(self.offset) {
            if change.received_at > self.now
                || self.cutoff.is_some_and(|start| change.received_at < start)
                || self.options.conflict.resolve(change.client_changed, true)
                    != Resolution::SendServer
            {
                continue;
            }
            if changes.len() == window {
                next_cursor = Some(Self {
                    offset: index,
                    ..self
                });
                break;
            }
            let planned = change.plan(index, self.options, self.body_budget)?;
            let Some(left) = remaining.checked_sub(planned.body.byte_len()) else {
                next_cursor = Some(Self {
                    offset: index,
                    ..self
                });
                break;
            };
            remaining = left;
            changes.push(planned);
        }
        Ok(Page {
            changes,
            next_cursor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: u16, month: u8, day: u8) -> UtcDateTime {
        UtcDateTime::new(year, month, day, 45_678_901).unwrap()
    }

    fn change(received_at: UtcDateTime) -> Change<'static> {
        Change {
            received_at,
            client_changed: false,
            text: "mail",
            mime: None,
            is_smime: false,
        }
    }

    #[test]
    fn wire_windows_preserve_utc_time_and_clamp_only_the_target_month() {
        let now = utc(2024, 3, 31);
        for (code, expected) in [
            (0, None),
            (1, Some(utc(2024, 3, 30))),
            (2, Some(utc(2024, 3, 28))),
            (3, Some(utc(2024, 3, 24))),
            (4, Some(utc(2024, 3, 17))),
            (5, Some(utc(2024, 2, 29))),
            (6, Some(utc(2023, 12, 31))),
            (7, Some(utc(2023, 9, 30))),
        ] {
            assert_eq!(FilterType::try_from(code).unwrap().cutoff(now), expected);
        }
        assert_eq!(FilterType::try_from(8), Err(Error::InvalidFilterType));
        assert_eq!(
            FilterType::OneMonth.cutoff(utc(2100, 3, 31)),
            Some(utc(2100, 2, 28))
        );
        assert_eq!(
            FilterType::TwoWeeks.cutoff(utc(2025, 1, 1)),
            Some(utc(2024, 12, 18))
        );
        assert_eq!(
            FilterType::OneDay.cutoff(utc(2024, 11, 4)),
            Some(utc(2024, 11, 3))
        );
        assert_eq!(
            FilterType::ThreeDays.cutoff(utc(2024, 3, 2)),
            Some(utc(2024, 2, 28))
        );
    }

    #[test]
    fn validates_utc_and_saturates_at_the_calendar_floor() {
        for (year, month, day, millis) in [
            (0, 1, 1, 0),
            (10000, 1, 1, 0),
            (2024, 0, 1, 0),
            (2024, 13, 1, 0),
            (2024, 1, 0, 0),
            (1900, 2, 29, 0),
            (2024, 4, 31, 0),
            (2024, 3, 1, 86_400_000),
        ] {
            assert_eq!(
                UtcDateTime::new(year, month, day, millis),
                Err(Error::InvalidUtc)
            );
        }
        assert!(UtcDateTime::new(2000, 2, 29, 86_399_999).is_ok());
        for filter in [FilterType::SixMonths, FilterType::OneDay] {
            assert_eq!(
                filter.cutoff(utc(1, 1, 1)),
                Some(UtcDateTime::new(1, 1, 1, 0).unwrap())
            );
        }
    }

    #[test]
    fn decodes_collection_options_with_page_switches_and_table_reference() {
        // Collection, WindowSize, Options(FilterType, Conflict, MIMESupport,
        // BodyPreference(Type, TruncationSize)).
        let bytes = [
            3, 1, 106, 2, b'6', 0, 0x4f, 0x55, 3, b'1', 0, 1, 0x57, 0x58, 0x83, 0, 1, 0x5b, 3,
            b'0', 0, 1, 0x62, 3, b'1', 0, 1, 0, 17, 0x45, 0x46, 3, b'4', 0, 1, 0x47, 3, b'6', b'4',
            0, 1, 1, 1, 1,
        ];
        let doc = wbxml::decode(&bytes).unwrap();
        assert_eq!(
            SyncOptions::from_wbxml(&doc, &doc.root.children),
            Ok(SyncOptions {
                window_size: 1,
                filter_type: FilterType::ThreeMonths,
                conflict: Conflict::ClientWins,
                mime_support: MimeSupport::SmimeOnly,
                body_type: Some(BodyType::Mime),
                truncation_size: Some(64),
            })
        );
        assert_eq!(
            SyncOptions::from_wbxml(&doc, &[]),
            Ok(SyncOptions::default())
        );
    }

    fn node(tag: Tag, children: Vec<Node<'_>>) -> Node<'_> {
        Node::Element(Element {
            page: tag.0,
            tag: tag.1,
            children,
        })
    }

    fn scalar(tag: Tag, value: &str) -> Node<'_> {
        node(tag, vec![Node::Text(value)])
    }

    #[test]
    fn html_uses_bounded_plain_text_even_when_mime_is_available() {
        // Collection/Options: MIMESupport=2, BodyPreference(Type=2,
        // TruncationSize=3, AllOrNone=0, Preview=255).
        let bytes = b"\x03\x01\x6a\0\x4f\x57\x62\x032\0\x01\0\x11\x45\
            \x46\x032\0\x01\x47\x033\0\x01\x48\x030\0\x01\x58\x03255\0\x01\x01\x01\x01";
        let doc = wbxml::decode(bytes).unwrap();
        let options = SyncOptions::from_wbxml(&doc, &doc.root.children).unwrap();
        assert_eq!(options.body_type, Some(BodyType::PlainText));
        assert_eq!(options.truncation_size, Some(3));
        let now = utc(2026, 1, 1);
        let items = [Change {
            text: "ab🌍",
            mime: Some(b"raw"),
            ..change(now)
        }];
        let page = plan_sync(&items, options, now, 8).unwrap();
        assert_eq!(
            page.changes,
            [PlannedChange {
                index: 0,
                body: Body::PlainText("ab"),
                estimated_data_size: 6,
                truncated: true,
            }]
        );
    }

    #[test]
    fn all_or_none_checks_each_text_body_and_defers_a_fresh_page_fit() {
        let doc = wbxml::decode(&[3, 1, 106, 0, 0x0f]).unwrap();
        let html = node(
            BODY_PREFERENCE,
            vec![
                scalar(TYPE, "2"),
                scalar(TRUNCATION_SIZE, "4"),
                scalar(ALL_OR_NONE, "1"),
            ],
        );
        let nodes = [node(OPTIONS, vec![scalar(MIME_SUPPORT, "2"), html])];
        let options = SyncOptions::from_wbxml(&doc, &nodes).unwrap();
        assert_eq!(options.truncation_size, Some(4));
        assert_eq!(options.body_type, Some(BodyType::CompletePlainText));
        let now = utc(2026, 1, 1);
        let items = [
            Change {
                text: "a🌍",
                mime: Some(b"raw"),
                ..change(now)
            },
            change(now),
            Change {
                text: "ok",
                ..change(now)
            },
        ];
        let page = plan_sync(&items, options, now, 5).unwrap();
        assert_eq!(page.changes.len(), 2);
        assert_eq!(page.changes[0].body, Body::PlainText(""));
        assert_eq!(page.changes[0].estimated_data_size, 5);
        assert!(page.changes[0].truncated);
        assert_eq!(page.changes[1].body, Body::PlainText("mail"));
        assert!(!page.changes[1].truncated);
        let next = page.next_cursor.unwrap().page().unwrap();
        assert_eq!(next.changes[0].body, Body::PlainText("ok"));
        assert!(!next.changes[0].truncated);
    }

    #[test]
    fn all_or_none_without_a_cap_uses_the_transfer_budget_for_mime_and_fallback() {
        let doc = wbxml::decode(&[3, 1, 106, 0, 0x0f]).unwrap();
        let mime = node(
            BODY_PREFERENCE,
            vec![scalar(TYPE, "4"), scalar(ALL_OR_NONE, "1")],
        );
        let nodes = [node(OPTIONS, vec![scalar(MIME_SUPPORT, "2"), mime])];
        let options = SyncOptions::from_wbxml(&doc, &nodes).unwrap();
        assert_eq!(options.truncation_size, None);
        let kind = options.body_type.unwrap();
        assert_eq!(kind, BodyType::CompleteMime);
        assert_eq!(kind.transfer_limit(3, Some(0), 3), Ok(0));
        assert_eq!(kind.transfer_limit(3, Some(2), 3), Ok(0));
        assert_eq!(kind.transfer_limit(3, Some(3), 3), Ok(3));
        let now = utc(2026, 1, 1);
        let items = [
            Change {
                mime: Some(b"\xff\0x"),
                ..change(now)
            },
            change(now),
        ];
        let page = plan_sync(&items, options, now, 3).unwrap();
        assert_eq!(page.changes[0].body, Body::Mime(b"\xff\0x"));
        assert!(!page.changes[0].truncated);
        assert_eq!(page.changes[1].body, Body::PlainText(""));
        assert!(page.changes[1].truncated);
        let smaller = plan_sync(&items, options, now, 2).unwrap();
        assert_eq!(smaller.changes[0].body, Body::Mime(b""));
        assert_eq!(smaller.changes[0].estimated_data_size, 3);
        assert!(smaller.changes[0].truncated);
    }

    #[test]
    fn multiple_preferences_keep_the_selected_types_own_limit() {
        let doc = wbxml::decode(&[3, 1, 106, 0, 0x0f]).unwrap();
        let parse = |children| SyncOptions::from_wbxml(&doc, &[node(OPTIONS, children)]).unwrap();
        let plain = node(
            BODY_PREFERENCE,
            vec![scalar(TYPE, "1"), scalar(TRUNCATION_SIZE, "2")],
        );
        let html = node(
            BODY_PREFERENCE,
            vec![
                scalar(TYPE, "2"),
                scalar(TRUNCATION_SIZE, "3"),
                scalar(ALL_OR_NONE, "1"),
            ],
        );
        let mime = node(BODY_PREFERENCE, vec![scalar(TYPE, "4")]);
        let mut fields = vec![html.clone(), scalar(MIME_SUPPORT, "2"), mime, plain];
        let options = parse(fields.clone());
        fields.reverse();
        assert_eq!(parse(fields), options);
        assert_eq!(options.body_type, Some(BodyType::PlainText));
        assert_eq!(options.truncation_size, Some(2));

        let now = utc(2026, 1, 1);
        let items = [change(now)];
        let page = plan_sync(&items, options, now, 8).unwrap();
        assert_eq!(page.changes[0].body, Body::PlainText("ma"));
        let page = plan_sync(&items, parse(vec![html]), now, 8).unwrap();
        assert_eq!(page.changes[0].body, Body::PlainText(""));
        assert!(page.changes[0].truncated);
    }

    #[test]
    fn rejects_duplicate_types_and_malformed_unselected_preferences() {
        let doc = wbxml::decode(&[3, 1, 106, 0, 0x0f]).unwrap();
        let plain = node(BODY_PREFERENCE, vec![scalar(TYPE, "1")]);
        let html = |extra| node(BODY_PREFERENCE, vec![scalar(TYPE, "2"), extra]);
        for other in [
            plain.clone(),
            node(BODY_PREFERENCE, vec![scalar(TYPE, "5")]),
            html(scalar(ALL_OR_NONE, "2")),
            html(scalar(PREVIEW, "256")),
            html(scalar(PREVIEW, "01")),
            html(scalar((0, 0x08), "1")),
            html(node(PREVIEW, vec![Node::Opaque(b"1")])),
            node(
                BODY_PREFERENCE,
                vec![
                    scalar(TYPE, "2"),
                    scalar(PREVIEW, "0"),
                    scalar(PREVIEW, "1"),
                ],
            ),
        ] {
            let nodes = [node(OPTIONS, vec![plain.clone(), other])];
            assert_eq!(
                SyncOptions::from_wbxml(&doc, &nodes),
                Err(Error::MalformedOptions)
            );
        }
    }

    #[test]
    fn rejects_invalid_values_duplicates_wrong_pages_and_non_scalar_content() {
        let doc = wbxml::decode(&[3, 1, 106, 0, 0x0f]).unwrap();
        let parse = |children| SyncOptions::from_wbxml(&doc, &[node(OPTIONS, children)]);
        for (tag, value, error) in [
            (MIME_SUPPORT, "3", Error::InvalidMimeSupport),
            (CONFLICT, "2", Error::InvalidConflict),
            (FILTER_TYPE, "8", Error::InvalidFilterType),
            ((17, 0x18), "1", Error::MalformedOptions),
            (TRUNCATION_SIZE, "10", Error::MalformedOptions),
        ] {
            assert_eq!(parse(vec![node(tag, vec![Node::Text(value)])]), Err(error));
        }
        for value in [
            "",
            "00",
            "+1",
            "-1",
            " 1",
            "1 ",
            "4294967296",
            "10000000000",
        ] {
            assert_eq!(
                parse(vec![node(FILTER_TYPE, vec![Node::Text(value)])]),
                Err(Error::MalformedOptions)
            );
        }
        for children in [
            vec![node(FILTER_TYPE, vec![Node::Text("0")]); 2],
            vec![node(FILTER_TYPE, vec![Node::Text("0"); 2])],
            vec![node(FILTER_TYPE, vec![Node::Opaque(b"1")])],
            vec![node(FILTER_TYPE, vec![Node::TableString(0)])],
            vec![node(
                BODY_PREFERENCE,
                vec![node(TRUNCATION_SIZE, vec![Node::Text("0")])],
            )],
            vec![node(
                BODY_PREFERENCE,
                vec![node(TYPE, vec![Node::Text("4")]); 2],
            )],
        ] {
            assert_eq!(parse(children), Err(Error::MalformedOptions));
        }
        for value in ["0", "513"] {
            assert_eq!(
                SyncOptions::from_wbxml(&doc, &[node(WINDOW_SIZE, vec![Node::Text(value)])]),
                Err(Error::InvalidWindowSize)
            );
        }
    }

    #[test]
    fn only_a_concurrent_change_uses_the_conflict_policy() {
        for policy in [Conflict::ClientWins, Conflict::ServerWins] {
            assert_eq!(policy.resolve(false, false), Resolution::Unchanged);
            assert_eq!(policy.resolve(true, false), Resolution::ApplyClient);
            assert_eq!(policy.resolve(false, true), Resolution::SendServer);
        }
        assert_eq!(
            Conflict::ClientWins.resolve(true, true),
            Resolution::ApplyClient
        );
        assert_eq!(
            Conflict::ServerWins.resolve(true, true),
            Resolution::SendServer
        );
    }

    #[test]
    fn filters_before_windowing_and_retries_the_same_snapshot() {
        let now = utc(2024, 3, 11);
        let boundary = utc(2024, 3, 10);
        let old = change(UtcDateTime::new(2024, 3, 10, 45_678_900).unwrap());
        let concurrent = Change {
            client_changed: true,
            ..change(now)
        };
        let items = [
            old,
            change(boundary),
            concurrent,
            old,
            change(now),
            old,
            change(utc(2024, 3, 12)),
        ];
        let options = SyncOptions {
            window_size: 1,
            conflict: Conflict::ClientWins,
            filter_type: FilterType::OneDay,
            ..SyncOptions::default()
        };
        let first = plan_sync(&items, options, now, 10).unwrap();
        assert_eq!(first.changes.len(), 1);
        assert_eq!(first.changes[0].index, 1);
        assert!(first.more_available());
        let marker = first.more_available_element().unwrap();
        assert_eq!(
            wbxml::encode(&Document {
                string_table: "",
                root: marker
            })
            .unwrap(),
            [3, 1, 106, 0, 0x14]
        );
        let cursor = first.next_cursor.unwrap();
        assert_eq!(cursor.offset(), 4);
        let last = cursor.page().unwrap();
        assert_eq!(last.changes, cursor.page().unwrap().changes);
        assert_eq!(last.changes.len(), 1);
        assert_eq!(last.changes[0].index, 4);
        assert!(!last.more_available());
        assert_eq!(last.more_available_element(), None);
        let server = plan_sync(
            &items,
            SyncOptions {
                conflict: Conflict::ServerWins,
                window_size: 3,
                ..options
            },
            now,
            12,
        )
        .unwrap();
        assert_eq!(
            server
                .changes
                .iter()
                .map(|item| item.index)
                .collect::<Vec<_>>(),
            [1, 2, 4]
        );
        assert!(!server.more_available());
        let excluded = [old];
        let empty = plan_sync(&excluded, options, now, 10).unwrap();
        assert!(empty.changes.is_empty());
        assert!(!empty.more_available());
    }

    #[test]
    fn body_budget_defers_whole_items_and_preserves_utf8_boundaries() {
        let now = utc(2025, 1, 1);
        let items = [
            change(now),
            Change {
                text: "a🌍b",
                ..change(now)
            },
            change(now),
        ];
        let first = plan_sync(&items, SyncOptions::default(), now, 5).unwrap();
        assert_eq!(first.changes.len(), 1);
        let second = first.next_cursor.unwrap().page().unwrap();
        assert_eq!(
            second.changes,
            [PlannedChange {
                index: 1,
                body: Body::PlainText("a🌍"),
                estimated_data_size: 6,
                truncated: true
            }]
        );
        let last = second.next_cursor.unwrap().page().unwrap();
        assert_eq!(last.changes[0].index, 2);
        assert!(!last.more_available());
        for (size, expected) in [
            (0, ""),
            (4, "a"),
            (5, "a🌍"),
            (6, "a🌍b"),
            (u32::MAX, "a🌍b"),
        ] {
            let options = SyncOptions {
                truncation_size: Some(size),
                ..SyncOptions::default()
            };
            let page = plan_sync(&items, options, now, 20).unwrap();
            assert_eq!(page.changes[1].body, Body::PlainText(expected));
            assert_eq!(page.changes[1].truncated, size < 6);
        }
    }

    #[test]
    fn mime_is_opaque_and_requires_the_requested_level_of_support() {
        let now = utc(2025, 1, 1);
        let ordinary = Change {
            mime: Some(b"\xff\0a"),
            ..change(now)
        };
        let items = [
            ordinary,
            Change {
                is_smime: true,
                ..ordinary
            },
            change(now),
        ];
        let text = Body::PlainText("ma");
        let mime = Body::Mime(b"\xff\0");
        for (support, expected) in [
            (MimeSupport::Never, [text, text, text]),
            (MimeSupport::SmimeOnly, [text, mime, text]),
            (MimeSupport::All, [mime, mime, text]),
        ] {
            let options = SyncOptions {
                mime_support: support,
                truncation_size: Some(2),
                ..SyncOptions::default()
            };
            let page = plan_sync(&items, options, now, 6).unwrap();
            assert_eq!(
                page.changes.iter().map(|c| c.body).collect::<Vec<_>>(),
                expected
            );
            assert!(page.changes.iter().all(|c| c.truncated));
            let plain = SyncOptions {
                body_type: Some(BodyType::PlainText),
                ..options
            };
            let page = plan_sync(&items, plain, now, 6).unwrap();
            assert!(page.changes.iter().all(|c| c.body == text));
        }
    }

    #[test]
    fn bounds_hold_even_for_direct_callers() {
        let now = utc(2026, 1, 1);
        let items = [change(now); 513];
        let options = SyncOptions {
            window_size: 512,
            ..SyncOptions::default()
        };
        let first = plan_sync(&items, options, now, wbxml::MAX_BODY_BYTES).unwrap();
        assert_eq!(first.changes.len(), 512);
        let last = first.next_cursor.unwrap().page().unwrap();
        assert_eq!(last.changes.len(), 1);
        assert!(!last.more_available());
        for window_size in [0, 513, u32::MAX] {
            assert_eq!(
                plan_sync(
                    &[],
                    SyncOptions {
                        window_size,
                        ..options
                    },
                    now,
                    1
                )
                .err(),
                Some(Error::InvalidWindowSize)
            );
        }
        for limit in [0, wbxml::MAX_BODY_BYTES + 1, usize::MAX] {
            assert_eq!(
                plan_sync(&[], options, now, limit).err(),
                Some(Error::InvalidBudget)
            );
        }
        assert_eq!(
            plan_sync(&vec![change(now); MAX_CHANGES + 1], options, now, 8).err(),
            Some(Error::TooManyChanges)
        );
        assert_eq!(
            plan_sync(
                &[Change {
                    text: "a\0b",
                    ..change(now)
                }],
                options,
                now,
                8
            )
            .err(),
            Some(Error::InvalidBody)
        );
    }
}
