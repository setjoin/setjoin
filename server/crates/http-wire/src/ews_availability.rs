//! Server-side EWS GetUserAvailability, using the SOAP 1.1 envelope and
//! fixed or annually recurring body TimeZone rules. Local window endpoints
//! must be unambiguous. Meeting suggestions are unsupported.
//!
//! The caller authorizes each mailbox and supplies events and merged slots
//! in request order. This module neither looks up nor infers availability.
#![forbid(unsafe_code)]

pub use crate::ews_soap::MAX_BODY_BYTES;
use crate::ews_soap::{classify_request, Operation, SoapError};
use crate::xml_escape;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

pub const MAX_ATTENDEES: usize = 100;
pub const MAX_WINDOW_DAYS: u32 = 42;
pub const MAX_OFFSET_MINUTES: i16 = 14 * 60;
pub const MAX_EVENTS_PER_ATTENDEE: usize = 512;
const MAX_DETAIL_BYTES: usize = 1024;
const MAX_PERIODS: usize = 14;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AvailabilityError {
    Soap(SoapError),
    InvalidRequest,
    InvalidAttendee,
    AttendeeCount,
    InvalidWindow,
    InvalidOffset,
    InvalidInterval,
    InvalidWorkingHours,
    InvalidView,
    TooLarge,
}

use AvailabilityError::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusyStatus {
    Free,
    Tentative,
    Busy,
    OOF,
    NoData,
}

impl BusyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Tentative => "Tentative",
            Self::Busy => "Busy",
            Self::OOF => "OOF",
            Self::NoData => "NoData",
        }
    }

    pub fn merged_code(self) -> char {
        match self {
            Self::Free => '0',
            Self::Tentative => '1',
            Self::Busy => '2',
            Self::OOF => '3',
            Self::NoData => '4',
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViewType {
    MergedOnly,
    FreeBusy,
    FreeBusyMerged,
    Detailed,
    DetailedMerged,
}

impl ViewType {
    fn name(self) -> &'static str {
        match self {
            Self::MergedOnly => "MergedOnly",
            Self::FreeBusy => "FreeBusy",
            Self::FreeBusyMerged => "FreeBusyMerged",
            Self::Detailed => "Detailed",
            Self::DetailedMerged => "DetailedMerged",
        }
    }

    fn merged(self) -> bool {
        matches!(
            self,
            Self::MergedOnly | Self::FreeBusyMerged | Self::DetailedMerged
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub start: String,
    pub end: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attendee {
    pub address: String,
    pub attendee_type: String,
    pub exclude_conflicts: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityRequest {
    pub attendees: Vec<Attendee>,
    pub window: TimeWindow,
    /// Minutes east of UTC at the window start. For seasonal zones each
    /// endpoint carries its own explicit offset, which takes precedence.
    pub offset_minutes: i16,
    pub interval_minutes: u16,
    pub view: ViewType,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CalendarEvent {
    pub window: TimeWindow,
    pub status: BusyStatus,
    /// Only emitted for detailed views. Supply authorized public text only.
    pub subject: Option<String>,
    pub location: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Weekday {
    fn name(self) -> &'static str {
        match self {
            Self::Monday => "Monday",
            Self::Tuesday => "Tuesday",
            Self::Wednesday => "Wednesday",
            Self::Thursday => "Thursday",
            Self::Friday => "Friday",
            Self::Saturday => "Saturday",
            Self::Sunday => "Sunday",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkingPeriod {
    pub day: Weekday,
    pub start_minutes: u16,
    pub end_minutes: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkingHours {
    /// Mailbox local time in minutes east of UTC.
    pub offset_minutes: i16,
    pub periods: Vec<WorkingPeriod>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FreeBusyView {
    pub events: Vec<CalendarEvent>,
    /// One entry per interval, including a final partial interval, for merged views.
    pub merged: Vec<BusyStatus>,
    pub working_hours: Option<WorkingHours>,
}

// The SOAP classifier has already validated every name, reference, closing
// tag and attribute. Project just the operation into scoped, expanded names.
// Never interpret a Header value or a quoted '>' as operation content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token<'a> {
    Open(&'a str, &'a str),
    Text(&'a str),
    Close,
}

fn operation_tokens(body: &[u8]) -> Result<Vec<Token<'_>>, AvailabilityError> {
    if classify_request(body).map_err(Soap)? != Operation::GetUserAvailability {
        return Err(InvalidRequest);
    }
    let mut rest = std::str::from_utf8(body).map_err(|_| InvalidRequest)?;
    rest = rest.trim_start_matches('\u{feff}');
    if rest.starts_with("<?xml") {
        rest = rest.split_once("?>").ok_or(InvalidRequest)?.1;
    }
    let mut bindings = Vec::new();
    let mut scopes = Vec::new();
    let mut in_body = false;
    let mut tokens = Vec::new();
    while let Some((text, tag)) = rest.split_once('<') {
        let text = text.trim_matches([' ', '\t', '\r', '\n']);
        if in_body && !text.is_empty() {
            tokens.push(Token::Text(text));
        }
        if let Some(end) = tag.strip_prefix('/') {
            rest = end.split_once('>').ok_or(InvalidRequest)?.1;
        } else {
            scopes.push(bindings.len());
            let stop = tag
                .find([' ', '\t', '\n', '\r', '/', '>'])
                .ok_or(InvalidRequest)?;
            let (name, attrs) = tag.split_at(stop);
            rest = attrs.trim_start();
            while !rest.starts_with(['/', '>']) {
                let (key, value) = rest.split_once('=').ok_or(InvalidRequest)?;
                let mut value = value.trim_start().chars();
                let quote = value.next().ok_or(InvalidRequest)?;
                let (uri, tail) = value.as_str().split_once(quote).ok_or(InvalidRequest)?;
                rest = tail.trim_start();
                let key = key.trim_end();
                if key == "xmlns" {
                    bindings.push(("", uri));
                } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                    bindings.push((prefix, uri));
                } else if in_body {
                    return Err(InvalidRequest);
                }
            }
            let (prefix, local) = name.split_once(':').unwrap_or(("", name));
            let ns = bindings
                .iter()
                .rev()
                .find(|(key, _)| *key == prefix)
                .map(|(_, uri)| *uri);
            if scopes.len() == 2 {
                in_body = ns == Some(SOAP) && local == "Body";
            } else if in_body {
                // At most seven fields per mailbox plus view options.
                if tokens.len() >= 32 * MAX_ATTENDEES {
                    return Err(TooLarge);
                }
                tokens.push(Token::Open(ns.ok_or(InvalidRequest)?, local));
            }
            if let Some(tail) = rest.strip_prefix('>') {
                rest = tail;
                continue;
            }
            rest = rest.strip_prefix("/>").ok_or(InvalidRequest)?;
        }
        if scopes.len() == 2 {
            in_body = false;
        }
        if in_body {
            tokens.push(Token::Close);
        }
        bindings.truncate(scopes.pop().ok_or(InvalidRequest)?);
    }
    Ok(tokens)
}

// Expand validated character references exactly once.
fn decode_text(mut raw: &str) -> Result<String, AvailabilityError> {
    let mut value = String::new();
    while let Some((plain, entity)) = raw.split_once('&') {
        value.push_str(plain);
        let (name, tail) = entity.split_once(';').ok_or(InvalidRequest)?;
        value.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let number = name.strip_prefix('#').ok_or(InvalidRequest)?;
                let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or(InvalidRequest)?
            }
        });
        raw = tail;
    }
    value.push_str(raw);
    Ok(value)
}

struct Fields<'a>(&'a [Token<'a>]);

impl Fields<'_> {
    fn take(&mut self, token: Token<'_>) -> bool {
        if let Some((first, tail)) = self.0.split_first() {
            if *first == token {
                self.0 = tail;
                return true;
            }
        }
        false
    }

    fn require(&mut self, token: Token<'_>) -> Result<(), AvailabilityError> {
        self.take(token).then_some(()).ok_or(InvalidRequest)
    }

    fn optional(&mut self, name: &str) -> Result<Option<String>, AvailabilityError> {
        if !self.take(Token::Open(TYPES, name)) {
            return Ok(None);
        }
        let Some((Token::Text(text), tail)) = self.0.split_first() else {
            return Err(InvalidRequest);
        };
        self.0 = tail;
        self.require(Token::Close)?;
        decode_text(text).map(Some)
    }

    fn field(&mut self, name: &str) -> Result<String, AvailabilityError> {
        self.optional(name)?.ok_or(InvalidRequest)
    }

    fn bias(&mut self) -> Result<i16, AvailabilityError> {
        let bias = self.field("Bias")?.parse().map_err(|_| InvalidOffset)?;
        validate_offset(bias)?;
        Ok(bias)
    }

    fn transition(&mut self, name: &str, bias: i16) -> Result<Transition, AvailabilityError> {
        self.require(Token::Open(TYPES, name))?;
        let total = bias.checked_add(self.bias()?).ok_or(InvalidOffset)?;
        validate_offset(total)?;
        let seconds = clock_seconds(&self.field("Time")?).ok_or(InvalidOffset)?;
        let order: u8 = self.field("DayOrder")?.parse().map_err(|_| InvalidOffset)?;
        let month: u8 = self.field("Month")?.parse().map_err(|_| InvalidOffset)?;
        if !(1..=5).contains(&order) || !(1..=12).contains(&month) {
            return Err(InvalidOffset);
        }
        let weekday = match self.field("DayOfWeek")?.as_str() {
            "Monday" => 0,
            "Tuesday" => 1,
            "Wednesday" => 2,
            "Thursday" => 3,
            "Friday" => 4,
            "Saturday" => 5,
            "Sunday" => 6,
            _ => return Err(InvalidOffset),
        };
        self.require(Token::Close)?;
        Ok(Transition {
            offset: -total,
            seconds,
            order,
            month,
            weekday,
        })
    }

    fn time_zone(&mut self) -> Result<RequestZone, AvailabilityError> {
        if !self.take(Token::Open(TYPES, "TimeZone")) {
            return Ok(RequestZone::Fixed(0));
        }
        let bias = self.bias()?;
        if self.take(Token::Close) {
            return Ok(RequestZone::Fixed(-bias));
        }
        let standard = self.transition("StandardTime", bias)?;
        let daylight = self.transition("DaylightTime", bias)?;
        self.require(Token::Close)?;
        if standard.offset == daylight.offset {
            return Ok(RequestZone::Fixed(standard.offset));
        }
        Ok(RequestZone::Seasonal { standard, daylight })
    }

    fn attendee(&mut self) -> Result<Attendee, AvailabilityError> {
        self.require(Token::Open(TYPES, "Email"))?;
        self.optional("Name")?;
        let address = self.field("Address")?;
        validate_address(&address)?;
        if self
            .optional("RoutingType")?
            .is_some_and(|s| !s.eq_ignore_ascii_case("SMTP"))
        {
            return Err(InvalidAttendee);
        }
        self.require(Token::Close)?;
        let attendee_type = self
            .optional("AttendeeType")?
            .unwrap_or_else(|| "Required".into());
        if !matches!(
            attendee_type.as_str(),
            "Required" | "Optional" | "Organizer" | "Room" | "Resource"
        ) {
            return Err(InvalidAttendee);
        }
        let exclude_conflicts = match self.optional("ExcludeConflicts")?.as_deref() {
            None | Some("false" | "0") => false,
            Some("true" | "1") => true,
            _ => return Err(InvalidAttendee),
        };
        self.require(Token::Close)?;
        Ok(Attendee {
            address,
            attendee_type,
            exclude_conflicts,
        })
    }
}

fn validate_address(address: &str) -> Result<(), AvailabilityError> {
    let (local, domain) = address.split_once('@').ok_or(InvalidAttendee)?;
    if address.len() > 254
        || local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&c))
        })
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(InvalidAttendee);
    }
    Ok(())
}

/// Decode a complete SOAP document. Omitted TimeZone means UTC. The default
/// view is DetailedMerged with 30-minute intervals.
pub fn decode_request(body: &[u8]) -> Result<AvailabilityRequest, AvailabilityError> {
    use Token::{Close, Open};
    let tokens = operation_tokens(body)?;
    let mut fields = Fields(&tokens);
    if !fields.take(Open(MESSAGES, "GetUserAvailabilityRequest")) {
        fields.require(Open(MESSAGES, "GetUserAvailability"))?;
    }
    let zone = fields.time_zone()?;
    fields.require(Open(MESSAGES, "MailboxDataArray"))?;
    let mut attendees = Vec::new();
    while fields.take(Open(TYPES, "MailboxData")) {
        if attendees.len() == MAX_ATTENDEES {
            return Err(AttendeeCount);
        }
        attendees.push(fields.attendee()?);
    }
    fields.require(Close)?;
    fields.require(Open(TYPES, "FreeBusyViewOptions"))?;
    fields.require(Open(TYPES, "TimeWindow"))?;
    let mut window = TimeWindow {
        start: fields.field("StartTime")?,
        end: fields.field("EndTime")?,
    };
    fields.require(Close)?;
    let interval_minutes = match fields.optional("MergedFreeBusyIntervalInMinutes")? {
        Some(s) => s.parse().map_err(|_| InvalidInterval)?,
        None => 30,
    };
    let view = match fields.optional("RequestedView")?.as_deref() {
        Some("MergedOnly") => ViewType::MergedOnly,
        Some("FreeBusy") => ViewType::FreeBusy,
        Some("FreeBusyMerged") => ViewType::FreeBusyMerged,
        Some("Detailed") => ViewType::Detailed,
        None | Some("DetailedMerged") => ViewType::DetailedMerged,
        _ => return Err(InvalidView),
    };
    fields.require(Close)?;
    fields.require(Close)?;
    if !fields.0.is_empty() {
        return Err(InvalidRequest);
    }
    let offset_minutes = zone.resolve(&mut window.start)?;
    zone.resolve(&mut window.end)?;
    let request = AvailabilityRequest {
        attendees,
        window,
        offset_minutes,
        interval_minutes,
        view,
    };
    request.bounds()?;
    Ok(request)
}

fn validate_offset(minutes: i16) -> Result<(), AvailabilityError> {
    if !(-MAX_OFFSET_MINUTES..=MAX_OFFSET_MINUTES).contains(&minutes) {
        return Err(InvalidOffset);
    }
    Ok(())
}

const NANOS: i128 = 1_000_000_000;
const MINUTE: i128 = 60 * NANOS;

fn clock_seconds(clock: &str) -> Option<u32> {
    let &[h, hh, b':', m, mm, b':', s, ss] = clock.as_bytes() else {
        return None;
    };
    let pair = |a: u8, b: u8| {
        (a.is_ascii_digit() && b.is_ascii_digit()).then(|| u32::from((a - b'0') * 10 + (b - b'0')))
    };
    let (hour, minute, second) = (pair(h, hh)?, pair(m, mm)?, pair(s, ss)?);
    (hour < 24 && minute < 60 && second < 60).then_some(hour * 3600 + minute * 60 + second)
}

struct Transition {
    offset: i16,
    seconds: u32,
    order: u8,
    month: u8,
    weekday: u8,
}

impl Transition {
    fn local_time(&self, year: i128) -> Result<i128, AvailabilityError> {
        let (first, length) = month_info(year, i128::from(self.month))?;
        // Day zero (0001-01-01) was Monday. EWS order 5 means last,
        // even if this month has only four occurrences of the weekday.
        let weekday = i128::from(self.weekday);
        let day = if self.order == 5 {
            let last = first + length - 1;
            last - (last - weekday).rem_euclid(7)
        } else {
            first + (weekday - first).rem_euclid(7) + 7 * (i128::from(self.order) - 1)
        };
        Ok((day * 86400 + i128::from(self.seconds)) * NANOS)
    }
}

enum RequestZone {
    Fixed(i16),
    Seasonal {
        standard: Transition,
        daylight: Transition,
    },
}

impl RequestZone {
    fn resolve(&self, text: &mut String) -> Result<i16, AvailabilityError> {
        let (standard, daylight) = match self {
            Self::Fixed(offset) => return Ok(*offset),
            Self::Seasonal { standard, daylight } => (standard, daylight),
        };
        let time = parse_date_time(text)?;
        // Transition clocks use the offset in force *before* the change.
        // Include adjacent years for southern summers and New Year crossings.
        let mut changes = Vec::with_capacity(6);
        for year in time.year - 1..=time.year + 1 {
            for (before, after) in [(daylight, standard), (standard, daylight)] {
                let local = after.local_time(year)?;
                let utc = local - i128::from(before.offset) * MINUTE;
                changes.push((local, utc, after.offset));
            }
        }
        changes.sort_unstable();
        // Rules must alternate and be strictly ordered on both clocks.
        for pair in changes.windows(2) {
            let (local, utc, offset) = pair[0];
            let (next_local, next_utc, next_offset) = pair[1];
            if local == next_local || utc >= next_utc || offset == next_offset {
                return Err(InvalidOffset);
            }
        }
        let offset_at = |utc: i128| {
            changes
                .iter()
                .rev()
                .find_map(|&(_, at, offset)| (at <= utc).then_some(offset))
                .ok_or(InvalidOffset)
        };
        if let Some(offset) = time.offset {
            return offset_at(time.utc(offset));
        }
        // A skipped wall time has no valid UTC candidate, a repeated one
        // has two. Both require an explicit offset from the caller.
        let offset = match (
            offset_at(time.utc(standard.offset))? == standard.offset,
            offset_at(time.utc(daylight.offset))? == daylight.offset,
        ) {
            (true, false) => standard.offset,
            (false, true) => daylight.offset,
            _ => return Err(InvalidWindow),
        };
        let sign = if offset < 0 { '-' } else { '+' };
        let magnitude = offset.unsigned_abs();
        text.push_str(&format!(
            "{sign}{:02}:{:02}",
            magnitude / 60,
            magnitude % 60
        ));
        Ok(offset)
    }
}

// Zero-based day of the first of the month and number of days in it.
fn month_info(year: i128, month: i128) -> Result<(i128, i128), AvailabilityError> {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_index = usize::try_from(month - 1).map_err(|_| InvalidWindow)?;
    let (prior, current) = months.split_at_checked(month_index).ok_or(InvalidWindow)?;
    let y = year - 1;
    let first = y * 365 + y.div_euclid(4) - y.div_euclid(100)
        + y.div_euclid(400)
        + prior.iter().sum::<i128>();
    Ok((first, *current.first().ok_or(InvalidWindow)?))
}

struct DateTime {
    year: i128,
    local: i128,
    offset: Option<i16>,
}

impl DateTime {
    fn utc(&self, offset: i16) -> i128 {
        self.local - i128::from(offset) * MINUTE
    }
}

// EWS also permits local XML date-times without a suffix. Compare as integer
// nanoseconds from 0001-01-01, without a system clock or host time zone.
fn parse_date_time(text: &str) -> Result<DateTime, AvailabilityError> {
    if !(19..=35).contains(&text.len()) || !text.is_ascii() {
        return Err(InvalidWindow);
    }
    let number = |digits: &str| {
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidWindow);
        }
        digits.parse::<i128>().map_err(|_| InvalidWindow)
    };
    let (stamp, mut suffix) = text.split_at(19);
    let (date, clock) = stamp.split_once('T').ok_or(InvalidWindow)?;
    let seconds = clock_seconds(clock).ok_or(InvalidWindow)?;
    let mut parts = date.split('-');
    let mut next = || number(parts.next().ok_or(InvalidWindow)?);
    let (year, month, day) = (next()?, next()?, next()?);
    if date != format!("{year:04}-{month:02}-{day:02}") || year == 0 {
        return Err(InvalidWindow);
    }
    let (first, length) = month_info(year, month)?;
    if day == 0 || day > length {
        return Err(InvalidWindow);
    }
    let days = first + day - 1;
    let mut fraction = 0;
    if let Some(rest) = suffix.strip_prefix('.') {
        let len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=9).contains(&len) {
            return Err(InvalidWindow);
        }
        let (digits, zone) = rest.split_at(len);
        fraction = number(digits)? * 10i128.pow(9 - len as u32);
        suffix = zone;
    }
    let offset = match suffix {
        "" => None,
        "Z" => Some(0),
        zone if zone.len() == 6 && zone.starts_with(['+', '-']) => {
            let (hours, mins) = zone[1..].split_once(':').ok_or(InvalidOffset)?;
            if hours.len() != 2 || number(mins)? > 59 {
                return Err(InvalidOffset);
            }
            let magnitude =
                i16::try_from(number(hours)? * 60 + number(mins)?).map_err(|_| InvalidOffset)?;
            validate_offset(magnitude)?;
            Some(if zone.starts_with('-') {
                -magnitude
            } else {
                magnitude
            })
        }
        _ => return Err(InvalidWindow),
    };
    Ok(DateTime {
        year,
        local: (days * 86400 + i128::from(seconds)) * NANOS + fraction,
        offset,
    })
}

fn instant(text: &str, local_offset: i16) -> Result<i128, AvailabilityError> {
    let time = parse_date_time(text)?;
    Ok(time.utc(time.offset.unwrap_or(local_offset)))
}

impl TimeWindow {
    fn bounds(&self, offset: i16) -> Result<(i128, i128), AvailabilityError> {
        let start = instant(&self.start, offset)?;
        let end = instant(&self.end, offset)?;
        if end <= start || end - start > i128::from(MAX_WINDOW_DAYS) * 86400 * NANOS {
            return Err(InvalidWindow);
        }
        Ok((start, end))
    }
}

impl AvailabilityRequest {
    fn bounds(&self) -> Result<(i128, i128), AvailabilityError> {
        if !(1..=MAX_ATTENDEES).contains(&self.attendees.len()) {
            return Err(AttendeeCount);
        }
        validate_offset(self.offset_minutes)?;
        if !(5..=1440).contains(&self.interval_minutes) {
            return Err(InvalidInterval);
        }
        self.window.bounds(self.offset_minutes)
    }
}

impl WorkingHours {
    fn write_xml(&self, out: &mut String) -> Result<(), AvailabilityError> {
        validate_offset(self.offset_minutes)?;
        if !(1..=MAX_PERIODS).contains(&self.periods.len()) {
            return Err(InvalidWorkingHours);
        }
        let bias = -self.offset_minutes;
        out.push_str(&format!("<t:WorkingHours><t:TimeZone><t:Bias>{bias}</t:Bias></t:TimeZone><t:WorkingPeriodArray>"));
        for (index, period) in self.periods.iter().enumerate() {
            let WorkingPeriod {
                day,
                start_minutes: start,
                end_minutes: end,
            } = *period;
            if start >= end
                || end > 1440
                || self.periods[..index]
                    .iter()
                    .any(|p| p.day == day && p.start_minutes < end && p.end_minutes > start)
            {
                return Err(InvalidWorkingHours);
            }
            let day = day.name();
            out.push_str(&format!(
                "<t:WorkingPeriod><t:DayOfWeek>{day}</t:DayOfWeek>\
                 <t:StartTimeInMinutes>{start}</t:StartTimeInMinutes>\
                 <t:EndTimeInMinutes>{end}</t:EndTimeInMinutes></t:WorkingPeriod>"
            ));
        }
        out.push_str("</t:WorkingPeriodArray></t:WorkingHours>");
        Ok(())
    }
}

impl CalendarEvent {
    fn write_xml(&self, out: &mut String, detailed: bool) -> Result<(), AvailabilityError> {
        out.push_str(&format!(
            "<t:CalendarEvent><t:StartTime>{}</t:StartTime><t:EndTime>{}</t:EndTime>\
             <t:BusyType>{}</t:BusyType>",
            xml_escape(&self.window.start),
            xml_escape(&self.window.end),
            self.status.as_str()
        ));
        if detailed && (self.subject.is_some() || self.location.is_some()) {
            out.push_str("<t:CalendarEventDetails>");
            for (tag, field) in [("Subject", &self.subject), ("Location", &self.location)] {
                if let Some(value) = field {
                    if value.len() > MAX_DETAIL_BYTES {
                        return Err(TooLarge);
                    }
                    if value.contains('\0') {
                        return Err(InvalidView);
                    }
                    out.push_str(&format!("<t:{tag}>{}</t:{tag}>", xml_escape(value)));
                }
            }
            out.push_str("</t:CalendarEventDetails>");
        }
        out.push_str("</t:CalendarEvent>");
        Ok(())
    }
}

/// Encode one authorized result per requested mailbox, preserving order.
/// Events must intersect the requested window. Only merged views take slots.
/// For events longer than 42 days, pass only the intersection with the
/// request window. The encoder enforces [`MAX_WINDOW_DAYS`] on each event.
pub fn encode_response(
    request: &AvailabilityRequest,
    results: &[FreeBusyView],
) -> Result<String, AvailabilityError> {
    let (start, end) = request.bounds()?;
    if results.len() != request.attendees.len() {
        return Err(AttendeeCount);
    }
    let interval = i128::from(request.interval_minutes) * 60 * NANOS;
    let slots = if request.view.merged() {
        (end - start + interval - 1) / interval
    } else {
        0
    };
    let mut out = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:GetUserAvailabilityResponse><m:FreeBusyResponseArray>"#
    );
    for result in results {
        if result.merged.len() as i128 != slots
            || (request.view == ViewType::MergedOnly && !result.events.is_empty())
        {
            return Err(InvalidView);
        }
        if result.events.len() > MAX_EVENTS_PER_ATTENDEE {
            return Err(TooLarge);
        }
        out.push_str(
            "<m:FreeBusyResponse><m:ResponseMessage ResponseClass=\"Success\">\
             <m:ResponseCode>NoError</m:ResponseCode></m:ResponseMessage>\
             <m:FreeBusyView><t:FreeBusyViewType>",
        );
        out.push_str(request.view.name());
        out.push_str("</t:FreeBusyViewType>");
        if request.view.merged() {
            out.push_str("<t:MergedFreeBusy>");
            out.extend(result.merged.iter().map(|status| status.merged_code()));
            out.push_str("</t:MergedFreeBusy>");
        }
        if !result.events.is_empty() {
            out.push_str("<t:CalendarEventArray>");
            for event in &result.events {
                let (from, until) = event.window.bounds(request.offset_minutes)?;
                if from >= end || until <= start {
                    return Err(InvalidWindow);
                }
                let detailed =
                    matches!(request.view, ViewType::Detailed | ViewType::DetailedMerged);
                event.write_xml(&mut out, detailed)?;
                if out.len() > MAX_BODY_BYTES {
                    return Err(TooLarge);
                }
            }
            out.push_str("</t:CalendarEventArray>");
        }
        if let Some(hours) = &result.working_hours {
            hours.write_xml(&mut out)?;
        }
        out.push_str("</m:FreeBusyView></m:FreeBusyResponse>");
        if out.len() > MAX_BODY_BYTES {
            return Err(TooLarge);
        }
    }
    out.push_str(
        "</m:FreeBusyResponseArray></m:GetUserAvailabilityResponse></s:Body></s:Envelope>",
    );
    if out.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: &str = "<t:MailboxData><t:Email><t:Address>A&amp;B&#64;example.org</t:Address>\
        <t:RoutingType>SMTP</t:RoutingType></t:Email><t:AttendeeType>Optional</t:AttendeeType>\
        <t:ExcludeConflicts>true</t:ExcludeConflicts></t:MailboxData>";

    fn request(mailboxes: &str) -> String {
        format!(
            "<?xml version='1.0' encoding='UTF-8'?>\
            <s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'>
              <s:Header><t:Address value='a > b'>ignored@example.org</t:Address></s:Header>
              <s:Body><m:GetUserAvailabilityRequest>
                <t:TimeZone><t:Bias>-330</t:Bias></t:TimeZone>
                <m:MailboxDataArray>{mailboxes}</m:MailboxDataArray>
                <t:FreeBusyViewOptions>
                  <t:TimeWindow>
                    <t:StartTime>2024-02-29T09:00:00</t:StartTime>
                    <t:EndTime>2024-02-29T11:01:00</t:EndTime>
                  </t:TimeWindow>
                  <t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes>
                  <t:RequestedView>DetailedMerged</t:RequestedView>
                </t:FreeBusyViewOptions>
              </m:GetUserAvailabilityRequest></s:Body>
            </s:Envelope>"
        )
    }

    fn parse(xml: &str) -> Result<AvailabilityRequest, AvailabilityError> {
        decode_request(xml.as_bytes())
    }

    fn eastern(start: &str, end: &str) -> String {
        request(MAILBOX)
            .replace(
                "<t:Bias>-330</t:Bias>",
                "<t:Bias>300</t:Bias>
                 <t:StandardTime>
                   <t:Bias>0</t:Bias><t:Time>02:00:00</t:Time>
                   <t:DayOrder>1</t:DayOrder><t:Month>11</t:Month>
                   <t:DayOfWeek>Sunday</t:DayOfWeek>
                 </t:StandardTime>
                 <t:DaylightTime>
                   <t:Bias>-60</t:Bias><t:Time>02:00:00</t:Time>
                   <t:DayOrder>2</t:DayOrder><t:Month>3</t:Month>
                   <t:DayOfWeek>Sunday</t:DayOfWeek>
                 </t:DaylightTime>",
            )
            .replace("2024-02-29T09:00:00", start)
            .replace("2024-02-29T11:01:00", end)
    }

    #[test]
    fn seasonal_windows_use_elapsed_time_for_merged_slots() {
        for (start, end, offset, expected_start, expected_end, slots) in [
            (
                "2024-03-10T01:30:00.125",
                "2024-03-10T03:30:00.125",
                -300,
                "2024-03-10T01:30:00.125-05:00",
                "2024-03-10T03:30:00.125-04:00",
                2,
            ),
            (
                "2024-11-03T00:30:00",
                "2024-11-03T02:30:00",
                -240,
                "2024-11-03T00:30:00-04:00",
                "2024-11-03T02:30:00-05:00",
                6,
            ),
        ] {
            let req = parse(&eastern(start, end)).unwrap();
            assert_eq!(req.offset_minutes, offset);
            assert_eq!(req.window.start, expected_start);
            assert_eq!(req.window.end, expected_end);
            let view = FreeBusyView {
                merged: vec![BusyStatus::Free; slots],
                ..FreeBusyView::default()
            };
            assert!(encode_response(&req, &[view]).is_ok());
        }
        // The 42-day limit also applies to elapsed time.
        assert!(parse(&eastern("2024-02-15T12:00:00", "2024-03-28T13:00:00")).is_ok());
        assert_eq!(
            parse(&eastern("2024-10-01T12:00:00", "2024-11-12T12:00:00")),
            Err(InvalidWindow)
        );
    }

    #[test]
    fn southern_season_wraps_new_year_and_uses_last_weekday_and_both_biases() {
        let southern = |start, end| {
            eastern(start, end)
                .replace(">300<", ">-570<")
                .replace(">0<", ">-30<")
                .replace(">11<", ">4<")
                .replace(">1<", ">5<")
                .replace(">3<", ">10<")
        };
        let req = parse(&southern("2023-12-31T23:30:00", "2024-01-01T00:30:00")).unwrap();
        assert_eq!(req.offset_minutes, 630);
        assert_eq!(req.window.end, "2024-01-01T00:30:00+10:30");
        // April 2024 has only four Sundays.
        let req = parse(&southern("2024-04-28T01:00:00", "2024-04-28T02:00:00")).unwrap();
        assert_eq!(req.window.start, "2024-04-28T01:00:00+10:30");
        assert_eq!(req.window.end, "2024-04-28T02:00:00+10:00");
    }

    #[test]
    fn gaps_and_folds_require_explicit_offsets() {
        for (start, end) in [
            ("2024-03-10T02:00:00", "2024-03-10T03:30:00"),
            ("2024-11-03T00:30:00", "2024-11-03T01:59:59.999"),
        ] {
            assert_eq!(parse(&eastern(start, end)), Err(InvalidWindow));
        }
        let start = "2024-11-03T01:30:00-04:00";
        let end = "2024-11-03T06:30:00Z";
        let req = parse(&eastern(start, end)).unwrap();
        assert_eq!(req.window.start, start);
        assert_eq!(req.window.end, end);
        let (from, until) = req.bounds().unwrap();
        assert_eq!(until - from, 60 * MINUTE);
        assert_eq!(
            parse(&eastern("2024-07-01T13:00:00Z", "2024-07-01T09:00:00")),
            Err(InvalidWindow)
        );
    }

    #[test]
    fn rejects_incomplete_or_invalid_transition_definitions() {
        let xml = eastern("2024-07-01T09:00:00", "2024-07-01T10:00:00");
        for bad in [
            xml.replace("t:DaylightTime", "t:StandardTime"),
            xml.replace("t:StandardTime", "m:StandardTime"),
            xml.replace("<t:DaylightTime>", "<t:DaylightTime id='extra'>"),
            xml.replace("<t:Bias>-60</t:Bias>", ""),
            xml.replace(">300<", ">-800<"),
            xml.replace(">-60<", ">-32768<"),
            xml.replace("02:00:00", "24:00:00"),
            xml.replace("02:00:00", "02:0+:00"),
            xml.replace(">2<", ">6<"),
            xml.replace(">11<", ">13<"),
            xml.replace("Sunday", "WeekendDay"),
            xml.replace(">11<", ">3<").replace(">1<", ">2<"),
            xml.replace("</t:DaylightTime>", "<t:Month>6</t:Month></t:DaylightTime>"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn decodes_scoped_names_and_ordered_smtp_mailboxes() {
        let second = format!("<MailboxData xmlns='{TYPES}'><Email><Address>c@example.org</Address></Email></MailboxData>");
        let xml = request(&format!("{MAILBOX}{second}"))
            .replace("m:", "x:")
            .replace("xmlns:m=", "xmlns:x=");
        let req = parse(&xml).unwrap();
        assert_eq!(req.offset_minutes, 330);
        assert_eq!(req.interval_minutes, 30);
        assert_eq!(req.view, ViewType::DetailedMerged);
        assert_eq!(req.attendees.len(), 2);
        assert_eq!(req.attendees[0].address, "A&B@example.org");
        assert_eq!(req.attendees[0].attendee_type, "Optional");
        assert!(req.attendees[0].exclude_conflicts);
        assert_eq!(req.attendees[1].address, "c@example.org");
        assert!(!req.attendees[1].exclude_conflicts);
        assert_eq!(encode_response(&req, &[]), Err(AttendeeCount));
    }

    #[test]
    fn utc_defaults_and_alias_match_the_soap_classifier() {
        let xml = request(MAILBOX)
            .replace("GetUserAvailabilityRequest", "GetUserAvailability")
            .replace("<t:TimeZone><t:Bias>-330</t:Bias></t:TimeZone>", "")
            .replace(
                "<t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes>",
                "",
            )
            .replace("<t:RequestedView>DetailedMerged</t:RequestedView>", "");
        let req = parse(&xml).unwrap();
        assert_eq!(req.offset_minutes, 0);
        assert_eq!(req.interval_minutes, 30);
        assert_eq!(req.view, ViewType::DetailedMerged);
    }

    #[test]
    fn refuses_unsafe_markup_everywhere_and_incomplete_envelopes() {
        let xml = request(MAILBOX);
        for bad in [
            "<!DOCTYPE x [<!ENTITY x SYSTEM 'urn:external'>]>",
            "<!ENTITY x 'value'>",
            "<!--hidden-->",
            "<?x a?>",
            "<![CDATA[data]]>",
            "\0",
            "&#0;",
            "&external;",
        ] {
            for input in [
                format!("{bad}{xml}"),
                format!("{xml}{bad}"),
                xml.replace("ignored", bad),
                xml.replace("A&amp;B", bad),
            ] {
                assert!(parse(&input).is_err(), "{bad}");
            }
        }
        for end in 0..xml.len() {
            assert!(decode_request(&xml.as_bytes()[..end]).is_err());
        }
        assert_eq!(decode_request(&[0xff]), Err(Soap(SoapError::InvalidXml)));
        assert_eq!(
            decode_request(&vec![b' '; MAX_BODY_BYTES + 1]),
            Err(Soap(SoapError::TooLarge))
        );
    }

    #[test]
    fn rejects_field_smuggling_and_wrong_shapes() {
        let xml = request(MAILBOX);
        for bad in [
            xml.replace("GetUserAvailabilityRequest", "GetItem"),
            xml.replace("xmlns:t=", "xmlns:xmlns:t="),
            xml.replace("<t:Email>", "<t:Email xmlns:t='urn:other'>"),
            xml.replace("t:MailboxData", "m:MailboxData"),
            xml.replace(
                "</t:Address>",
                "</t:Address><t:Address>x@example.org</t:Address>",
            ),
            xml.replace("A&amp;B", "<t:Name>name</t:Name>"),
            xml.replace("A&amp;B&#64;", "a@@"),
            xml.replace("SMTP", "EX"),
            xml.replace("Optional", "Unknown"),
            xml.replace("true", "maybe"),
            xml.replace("DetailedMerged", "custom"),
            xml.replace("</t:TimeZone>", "<t:DaylightTime/></t:TimeZone>"),
            xml.replace(
                "</t:TimeWindow>",
                "<t:StartTime>extra</t:StartTime></t:TimeWindow>",
            ),
            xml.replace("<t:TimeWindow>", "<t:TimeWindow id='x'>"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bounds_counts_bias_and_interval() {
        assert_eq!(parse(&request("")), Err(AttendeeCount));
        let max = request(&MAILBOX.repeat(MAX_ATTENDEES));
        assert_eq!(parse(&max).unwrap().attendees.len(), MAX_ATTENDEES);
        assert_eq!(
            parse(&request(&MAILBOX.repeat(MAX_ATTENDEES + 1))),
            Err(AttendeeCount)
        );
        let xml = request(MAILBOX);
        for bias in ["-32768", "841", "-841", "1.5"] {
            assert_eq!(parse(&xml.replace("-330", bias)), Err(InvalidOffset));
        }
        assert_eq!(
            parse(&xml.replace("-330", "840")).unwrap().offset_minutes,
            -840
        );
        for n in [0, 4, 1441, 65536] {
            assert_eq!(
                parse(&xml.replace(">30<", &format!(">{n}<"))),
                Err(InvalidInterval)
            );
        }
    }

    #[test]
    fn windows_compare_instants_including_offsets_and_fractional_seconds() {
        let xml = request(MAILBOX);
        let ending = |end: &str| parse(&xml.replace("2024-02-29T11:01:00", end));
        assert!(ending("2024-04-11T03:30:00Z").is_ok());
        assert!(ending("2024-02-29T03:30:00.000000001Z").is_ok());
        for invalid in [
            "2024-04-11T03:30:00.000000001Z",
            "2024-02-29T03:30:00Z",
            "2024-02-29T09:00:00+06:00",
            "2024-02-30T12:00:00",
            "2024-02-29T11:01:00+14:01",
            "2024-02-29T11:01:00-01:60",
            "2024-02-29T24:00:00",
            "2024-02-29T12:00:60",
            "2024-02-29T12:00:00.0Zx",
            "2024-02-29T12:00:中",
            "9999",
            "2024-13-01T00:00:00",
        ] {
            assert!(ending(invalid).is_err(), "{invalid}");
        }
        assert!(parse(&xml.replace("2024", "2100")).is_err());
        assert!(parse(&xml.replace("2024", "2000")).is_ok());
    }

    fn result() -> FreeBusyView {
        let statuses = vec![
            BusyStatus::Free,
            BusyStatus::Tentative,
            BusyStatus::Busy,
            BusyStatus::OOF,
            BusyStatus::NoData,
        ];
        FreeBusyView {
            events: statuses
                .iter()
                .map(|&status| CalendarEvent {
                    window: TimeWindow {
                        start: "2024-02-29T04:00:00Z".into(),
                        end: "2024-02-29T04:30:00Z".into(),
                    },
                    status,
                    subject: Some("A & <B> \"'".into()),
                    location: Some("</t:Location>\n".into()),
                })
                .collect(),
            merged: statuses,
            working_hours: Some(WorkingHours {
                offset_minutes: -480,
                periods: vec![WorkingPeriod {
                    day: Weekday::Monday,
                    start_minutes: 540,
                    end_minutes: 1020,
                }],
            }),
        }
    }

    #[test]
    fn serializes_per_mailbox_views_without_interpolating_xml() {
        let req = parse(&request(&MAILBOX.repeat(2))).unwrap();
        let other = FreeBusyView {
            merged: vec![BusyStatus::NoData; 5],
            ..FreeBusyView::default()
        };
        let xml = encode_response(&req, &[result(), other]).unwrap();
        assert_eq!(xml.matches("<m:FreeBusyResponse>").count(), 2);
        assert!(xml.ends_with(
            "</m:FreeBusyResponseArray></m:GetUserAvailabilityResponse></s:Body></s:Envelope>"
        ));
        assert!(xml.contains("<t:MergedFreeBusy>01234</t:MergedFreeBusy>"));
        assert!(xml.contains("<t:MergedFreeBusy>44444</t:MergedFreeBusy>"));
        assert!(xml.find("01234") < xml.find("44444"));
        for status in ["Free", "Tentative", "Busy", "OOF", "NoData"] {
            assert!(xml.contains(&format!("<t:BusyType>{status}</t:BusyType>")));
        }
        assert!(xml.contains("<t:Subject>A &amp; &lt;B&gt; &#34;&#39;</t:Subject>"));
        assert!(xml.contains("<t:Location>&lt;/t:Location&gt;&#xA;</t:Location>"));
        assert!(xml.contains("<t:TimeZone><t:Bias>480</t:Bias></t:TimeZone>"));
        assert!(xml.contains("<t:DayOfWeek>Monday</t:DayOfWeek><t:StartTimeInMinutes>540</t:StartTimeInMinutes><t:EndTimeInMinutes>1020</t:EndTimeInMinutes>"));
        // Independently check the generated document with the SOAP reader.
        assert_eq!(
            classify_request(
                xml.replace("GetUserAvailabilityResponse", "GetUserAvailabilityRequest")
                    .as_bytes()
            ),
            Ok(Operation::GetUserAvailability)
        );
    }

    #[test]
    fn long_events_must_be_clipped_to_the_request_window() {
        let req = parse(&request(MAILBOX)).unwrap();
        let mut view = result();
        let event = view.events.first_mut().unwrap();
        event.window.start = "2024-01-01T00:00:00Z".into();
        event.window.end = "2024-04-01T00:00:00Z".into();
        assert_eq!(
            encode_response(&req, std::slice::from_ref(&view)),
            Err(InvalidWindow)
        );
        view.events.first_mut().unwrap().window = req.window.clone();
        assert!(encode_response(&req, &[view]).is_ok());
    }

    #[test]
    fn enforces_view_and_event_constraints() {
        let mut req = parse(&request(MAILBOX)).unwrap();
        let mut view = result();
        view.merged.pop();
        assert_eq!(encode_response(&req, &[view.clone()]), Err(InvalidView));
        req.view = ViewType::FreeBusy;
        view.merged.clear();
        let xml = encode_response(&req, std::slice::from_ref(&view)).unwrap();
        assert!(!xml.contains("CalendarEventDetails"));
        assert!(!xml.contains("MergedFreeBusy"));
        req.view = ViewType::MergedOnly;
        view.merged = vec![BusyStatus::Free; 5];
        assert_eq!(encode_response(&req, &[view.clone()]), Err(InvalidView));
        view.events.clear();
        assert!(encode_response(&req, &[view]).is_ok());
        let req = parse(&request(MAILBOX)).unwrap();
        let mut view = result();
        view.events[0].window.start = "2024-02-29T04:30:00Z".into();
        assert_eq!(encode_response(&req, &[view]), Err(InvalidWindow));
    }

    #[test]
    fn validates_working_periods_and_limits_expanded_output() {
        let req = parse(&request(MAILBOX)).unwrap();
        for (start, end) in [(0, 0), (1440, 1441), (500, 499), (0, 1441)] {
            let mut view = result();
            view.working_hours.as_mut().unwrap().periods[0] = WorkingPeriod {
                day: Weekday::Friday,
                start_minutes: start,
                end_minutes: end,
            };
            assert_eq!(encode_response(&req, &[view]), Err(InvalidWorkingHours));
        }
        let mut view = result();
        let hours = view.working_hours.as_mut().unwrap();
        hours.periods.push(hours.periods[0]);
        assert_eq!(encode_response(&req, &[view]), Err(InvalidWorkingHours));
        let mut view = result();
        view.working_hours.as_mut().unwrap().offset_minutes = i16::MIN;
        assert_eq!(encode_response(&req, &[view]), Err(InvalidOffset));
        let mut view = result();
        view.events[0].subject = Some("a\0b".into());
        assert_eq!(encode_response(&req, &[view]), Err(InvalidView));
        let mut view = result();
        view.events[0].subject = Some("&".repeat(MAX_DETAIL_BYTES));
        view.events = vec![view.events[0].clone(); MAX_EVENTS_PER_ATTENDEE];
        assert_eq!(encode_response(&req, &[view]), Err(TooLarge));
    }
}
