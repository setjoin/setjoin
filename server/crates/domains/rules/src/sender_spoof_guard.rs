//! Offline evidence for one authorized transport-rule evaluation. Supply the
//! complete unfolded header block, preserving duplicates and mailbox syntax.
//! Decode MIME display names first. Never truncate a field or pick one author.
//! A clean receipt is not proof of sender authentication.
//!
//! Accept one From and at most one Reply-To, each a bare SMTP address or an
//! angle address with an optional simple phrase or quoted name. Refuse lists
//! even with Sender, groups, comments, escapes and undecoded encoded words.
//! Confusable checks cover common Latin, Cyrillic and Greek substitutions.
//! This conservative subset does not implement full RFC 5322, IDNA or UTS #39.
#![forbid(unsafe_code)]

use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
use std::collections::BTreeSet;

pub const MAX_VIPS: usize = 100;
pub const MAX_INTERNAL_DOMAINS: usize = 100;
pub const MAX_DISPLAY_BYTES: usize = 256;

/// Trusted directory binding. Supply one row per authorized address. Name
/// matching ignores whitespace and punctuation and folds case and lookalikes.
#[derive(Clone, Copy)]
pub struct Vip<'a> {
    pub display_name: &'a str,
    pub address: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Finding {
    VipImpersonation,
    ExternalReplyTo,
    LookalikeDomain,
    MixedScript,
    Punycode,
    UnicodeDomain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidPolicy,
    InvalidHeaderName,
    HeaderControl,
    MissingFrom,
    MultipleFrom,
    MultipleReplyTo,
    InvalidMailbox,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Risk {
    Clean,
    Review,
    High,
    Block,
}

/// Only closed enums enter the receipt. No message, policy, hash or matched text.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Receipt {
    Complete(BTreeSet<Finding>),
    Refused(Error),
}

impl Receipt {
    pub fn risk(&self) -> Risk {
        match self {
            Self::Refused(_) => Risk::Block,
            Self::Complete(hits) => hits.iter().fold(Risk::Clean, |risk, hit| {
                risk.max(match hit {
                    Finding::VipImpersonation
                    | Finding::ExternalReplyTo
                    | Finding::LookalikeDomain => Risk::High,
                    Finding::MixedScript | Finding::Punycode | Finding::UnicodeDomain => {
                        Risk::Review
                    }
                })
            }),
        }
    }
}

/// Match exact ASCII domains and SMTP addresses case-insensitively, as in
/// Exchange transport evaluation. Subdomains need their own entries. Empty
/// lists confer no trust. Both VIP and internal domains are protected against
/// lookalikes. A different Reply-To domain must be explicitly internal.
/// Inspect even a matching VIP's other signals and every policy row.
pub fn evaluate(
    headers: &[(String, String)],
    vips: &[Vip<'_>],
    internal_domains: &[&str],
) -> Receipt {
    match scan(headers, vips, internal_domains) {
        Ok(hits) => Receipt::Complete(hits),
        Err(error) => Receipt::Refused(error),
    }
}

fn scan(
    headers: &[(String, String)],
    vips: &[Vip<'_>],
    internal_domains: &[&str],
) -> Result<BTreeSet<Finding>, Error> {
    if vips.len() > MAX_VIPS || internal_domains.len() > MAX_INTERNAL_DOMAINS {
        return Err(Error::Limit);
    }
    let (from, reply) = identity_fields(headers)?;
    let mut hits = BTreeSet::new();
    let from = mailbox(from, Error::MultipleFrom, &mut hits)?;
    let reply = reply
        .map(|value| mailbox(value, Error::MultipleReplyTo, &mut hits))
        .transpose()?;

    for domain in internal_domains {
        let key = policy_domain(domain)?;
        for sender in std::iter::once(&from).chain(&reply) {
            sender.check_lookalike(domain, &key, &mut hits);
        }
    }
    for sender in std::iter::once(&from).chain(&reply) {
        let mut collision = false;
        let mut authorized = false;
        for vip in vips {
            let name = display_key(vip.display_name).map_err(|_| Error::InvalidPolicy)?;
            let domain = address_domain(vip.address).ok_or(Error::InvalidPolicy)?;
            let key = policy_domain(domain)?;
            sender.check_lookalike(domain, &key, &mut hits);
            if sender.display.as_ref() == Some(&name) {
                collision = true;
                authorized |= sender.address.eq_ignore_ascii_case(vip.address);
            }
        }
        if collision && !authorized {
            hits.insert(Finding::VipImpersonation);
        }
    }
    if let Some(reply) = reply {
        reply.check_lookalike(from.domain, &from.key, &mut hits);
        if !reply.domain.eq_ignore_ascii_case(from.domain)
            && !internal_domains
                .iter()
                .any(|d| reply.domain.eq_ignore_ascii_case(d))
        {
            hits.insert(Finding::ExternalReplyTo);
        }
    }
    Ok(hits)
}

// Input must already be unfolded. Reject even tabs, joiners, variation
// selectors and the full tag/selector range (including reserved gaps) in
// every field so invisible distinctions cannot hide an identity boundary.
fn control(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{3164}' | '\u{ffa0}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0000}'..='\u{e01ef}'
        )
}

fn identity_fields(headers: &[(String, String)]) -> Result<(&str, Option<&str>), Error> {
    if headers.len() > MAX_HEADERS {
        return Err(Error::Limit);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut from = None;
    let mut reply = None;
    for (name, value) in headers {
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Error::Limit)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Error::Limit)?;
        if name.chars().chain(value.chars()).any(control) {
            return Err(Error::HeaderControl);
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err(Error::InvalidHeaderName);
        }
        if name.eq_ignore_ascii_case("from") && from.replace(value.as_str()).is_some() {
            return Err(Error::MultipleFrom);
        }
        if name.eq_ignore_ascii_case("reply-to") && reply.replace(value.as_str()).is_some() {
            return Err(Error::MultipleReplyTo);
        }
    }
    Ok((from.ok_or(Error::MissingFrom)?, reply))
}

struct Mailbox<'a> {
    display: Option<String>,
    address: &'a str,
    domain: &'a str,
    key: String,
}

impl Mailbox<'_> {
    fn check_lookalike(&self, domain: &str, key: &str, hits: &mut BTreeSet<Finding>) {
        if !self.domain.eq_ignore_ascii_case(domain) && self.key == key {
            hits.insert(Finding::LookalikeDomain);
        }
    }
}

fn mailbox<'a>(
    value: &'a str,
    multiple: Error,
    hits: &mut BTreeSet<Finding>,
) -> Result<Mailbox<'a>, Error> {
    let value = value.trim_matches(' ');
    // Only a leading, balanced quoted name may contain a comma.
    let (quoted, rest) = match value.strip_prefix('"') {
        Some(text) => {
            let (name, tail) = text.split_once('"').ok_or(Error::InvalidMailbox)?;
            (Some(name), tail.trim_start_matches(' '))
        }
        None => (None, value),
    };
    if rest.contains(',') {
        return Err(multiple);
    }
    let (display, address) = match rest.split_once('<') {
        Some((prefix, tail)) => {
            let prefix = prefix.trim_end_matches(' ');
            let name = match (quoted, prefix) {
                (Some(name), "") => Some(name),
                (None, "") => None,
                (None, name) => Some(name),
                _ => return Err(Error::InvalidMailbox),
            };
            (name, tail.strip_suffix('>').ok_or(Error::InvalidMailbox)?)
        }
        None if quoted.is_none() => (None, rest),
        None => return Err(Error::InvalidMailbox),
    };
    let display = display
        .map(|name| {
            let key = display_key(name)?;
            if mixed_script(name) {
                hits.insert(Finding::MixedScript);
            }
            Ok(key)
        })
        .transpose()?;
    let domain = address_domain(address).ok_or(Error::InvalidMailbox)?;
    let key = domain_key(domain, hits).ok_or(Error::InvalidMailbox)?;
    Ok(Mailbox {
        display,
        address,
        domain,
        key,
    })
}

// Same conservative dot-atom local part as exchange_transport_rules.
fn address_domain(address: &str) -> Option<&str> {
    if address.len() > 254 || address.contains("=?") {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        }))
    .then_some(domain)
}

fn policy_domain(domain: &str) -> Result<String, Error> {
    if domain.len() > 253 || !domain.is_ascii() {
        return Err(Error::InvalidPolicy);
    }
    domain_key(domain, &mut BTreeSet::new()).ok_or(Error::InvalidPolicy)
}

// Collision keys are never used to grant domain or address trust. Fold common
// Latin, Cyrillic and Greek lookalikes, including single-script substitutions.
fn confusable(c: char) -> char {
    // Fullwidth ASCII letters and digits have a fixed Unicode offset.
    let c = match c {
        'ａ'..='ｚ' | '０'..='９' => u32::from(c)
            .checked_sub(0xfee0)
            .and_then(char::from_u32)
            .unwrap_or(c),
        _ => c,
    };
    match c {
        'а' | 'α' => 'a',
        'в' | 'β' => 'b',
        'с' | 'ϲ' => 'c',
        'ԁ' => 'd',
        'е' | 'ε' => 'e',
        'н' | 'η' => 'h',
        'і' | 'ι' | 'ı' => 'i',
        'ј' => 'j',
        'к' | 'κ' => 'k',
        'ӏ' | 'ⅼ' | '1' => 'l',
        'м' | 'μ' => 'm',
        'ν' => 'v',
        'о' | 'ο' | '0' => 'o',
        'р' | 'ρ' => 'p',
        'ѕ' => 's',
        'т' | 'τ' => 't',
        'х' | 'χ' => 'x',
        'у' | 'υ' => 'y',
        'ζ' => 'z',
        _ => c,
    }
}

fn mixed_script(text: &str) -> bool {
    let mut scripts = 0_u8;
    for c in text.chars().filter(|c| c.is_alphabetic()) {
        scripts |= match c {
            'a'..='z' | 'A'..='Z' | '\u{c0}'..='\u{24f}' | '\u{1e00}'..='\u{1eff}' => 1,
            '\u{370}'..='\u{3ff}' | '\u{1f00}'..='\u{1fff}' => 2,
            '\u{400}'..='\u{52f}' | '\u{a640}'..='\u{a69f}' => 4,
            _ => 0,
        };
    }
    scripts.count_ones() > 1
}

fn display_key(name: &str) -> Result<String, Error> {
    if name.len() > MAX_DISPLAY_BYTES {
        return Err(Error::Limit);
    }
    if name.chars().any(control) {
        return Err(Error::HeaderControl);
    }
    if name.contains("=?")
        || name.contains(['<', '>', '"', '@', ':', ';', '(', ')', '[', ']', '\\'])
    {
        return Err(Error::InvalidMailbox);
    }
    let key: String = name
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|c| c.is_alphanumeric())
        .map(confusable)
        .collect();
    if key.is_empty() {
        return Err(Error::InvalidMailbox);
    }
    Ok(key)
}

// Assess script mixing per label, so a non-Latin name with a Latin TLD
// alone is not mixed. Every internationalized domain merits at least review.
fn domain_key(domain: &str, hits: &mut BTreeSet<Finding>) -> Option<String> {
    if domain.len() > 253 {
        return None;
    }
    let mut key = String::new();
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        let lower = label.to_ascii_lowercase();
        let decoded;
        let text = if let Some(payload) = lower.strip_prefix("xn--") {
            hits.insert(Finding::Punycode);
            decoded = decode_punycode(payload)?;
            decoded.as_str()
        } else {
            if !label.is_ascii() {
                hits.insert(Finding::UnicodeDomain);
            }
            label
        };
        if text.starts_with('-')
            || text.ends_with('-')
            || !text
                .chars()
                .all(|c| (c.is_alphanumeric() && !control(c)) || c == '-')
        {
            return None;
        }
        if mixed_script(text) {
            hits.insert(Finding::MixedScript);
        }
        if !key.is_empty() {
            key.push('.');
        }
        // Lowercasing U+0130 adds a combining dot. Keep only label characters
        // in the collision key, preserving hyphens and the original address.
        key.extend(
            text.chars()
                .flat_map(char::to_lowercase)
                .filter(|c| c.is_alphanumeric() || *c == '-')
                .map(confusable),
        );
    }
    Some(key)
}

// RFC 3492 section 6.1, with the Punycode parameters from section 5.
fn adapt_bias(delta: u32, points: u32, first: bool) -> Option<u32> {
    let mut delta = if first { delta / 700 } else { delta / 2 };
    delta = delta.checked_add(delta.checked_div(points)?)?;
    let mut k = 0_u32;
    while delta > 455 {
        delta /= 35;
        k = k.checked_add(36)?;
    }
    k.checked_add(
        36_u32
            .checked_mul(delta)?
            .checked_div(delta.checked_add(38)?)?,
    )
}

// RFC 3492 section 6.2. The caller caps the entire A-label at 63 octets.
// Each decoded scalar consumes at least one input byte, bounding insertion work.
fn decode_punycode(payload: &str) -> Option<String> {
    if payload.is_empty() || payload.len() > 59 || !payload.is_ascii() {
        return None;
    }
    let (basic, encoded) = match payload.rsplit_once('-') {
        Some(("", _)) | Some((_, "")) => return None,
        Some(parts) => parts,
        None => ("", payload),
    };
    let mut output: Vec<char> = basic.chars().collect();
    let mut digits = encoded.bytes().peekable();
    let (mut n, mut i, mut bias) = (128_u32, 0_u32, 72_u32);
    while digits.peek().is_some() {
        let old = i;
        let mut weight = 1_u32;
        let mut k = 36_u32;
        loop {
            let digit = match digits.next()? {
                b @ b'a'..=b'z' => u32::from(b.checked_sub(b'a')?),
                b @ b'0'..=b'9' => u32::from(b.checked_sub(b'0')?).checked_add(26)?,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let threshold = k.saturating_sub(bias).clamp(1, 26);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36_u32.checked_sub(threshold)?)?;
            k = k.checked_add(36)?;
        }
        let points = u32::try_from(output.len()).ok()?.checked_add(1)?;
        bias = adapt_bias(i.checked_sub(old)?, points, old == 0)?;
        n = n.checked_add(i.checked_div(points)?)?;
        i = i.checked_rem(points)?;
        let mut carry = char::from_u32(n)?;
        for slot in output.get_mut(usize::try_from(i).ok()?..)? {
            std::mem::swap(slot, &mut carry);
        }
        output.push(carry);
        i = i.checked_add(1)?;
    }
    Some(output.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Finding::*;

    const VIP: Vip<'static> = Vip {
        display_name: "Alice Park",
        address: "alice@apple.test",
    };

    fn field(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    fn from(value: &str) -> (String, String) {
        field("fRoM", value)
    }

    fn scan_from(value: &str) -> Receipt {
        evaluate(&[from(value)], &[VIP], &["office.test"])
    }

    fn complete(hits: &[Finding]) -> Receipt {
        Receipt::Complete(hits.iter().copied().collect())
    }

    #[test]
    fn exact_vip_binding_includes_aliases_but_not_domain_peers() {
        let alias = Vip {
            address: "alias@office.test",
            ..VIP
        };
        for value in [
            "ALICE   park <ALICE@APPLE.TEST>",
            "\"Alice, Park\" <alias@office.test>",
            "<a+tag@another.test>",
            "李明 <other@office.test>",
        ] {
            let receipt = evaluate(&[from(value)], &[alias, VIP], &["office.test"]);
            assert_eq!(receipt, complete(&[]));
            assert_eq!(receipt.risk(), Risk::Clean);
        }
        for address in [
            "peer@apple.test",
            "alice+tag@apple.test",
            "alice@apple.test.other",
        ] {
            let receipt = scan_from(&format!("A.L.I.C.E\u{a0}Park <{address}>"));
            assert_eq!(receipt, complete(&[VipImpersonation]));
            assert_eq!(receipt.risk(), Risk::High);
        }
    }

    #[test]
    fn combined_evidence_is_order_independent_and_deduplicated() {
        let mut headers = [
            from("Аlice Ρark <a@XN--PPLE-43D.test>"),
            field("rEplY-To", "Alice Park <b@оffice.test>"),
        ];
        let expected = complete(&[
            VipImpersonation,
            LookalikeDomain,
            MixedScript,
            Punycode,
            UnicodeDomain,
            ExternalReplyTo,
        ]);
        for _ in 0..2 {
            let receipt = evaluate(&headers, &[VIP, VIP], &["OFFICE.test"]);
            assert_eq!(receipt, expected);
            assert_eq!(receipt.risk(), Risk::High);
            headers.reverse();
        }
    }

    #[test]
    fn display_confusables_are_independent_of_address_and_domain_checks() {
        assert_eq!(
            scan_from("Ａｌｉｃｅ Ｐａｒｋ <other@foreign.test>"),
            complete(&[VipImpersonation])
        );
        assert_eq!(
            scan_from("Аlice Ρark <someone@foreign.test>"),
            complete(&[MixedScript, VipImpersonation])
        );
        assert_eq!(
            scan_from("Аlice Ρark <alice@apple.test>"),
            complete(&[MixedScript])
        );
        assert_eq!(scan_from("Оther <other@foreign.test>").risk(), Risk::Review);
        assert_eq!(scan_from("Мария <other@foreign.test>"), complete(&[]));
    }

    #[test]
    fn punycode_is_decoded_before_per_label_checks() {
        for (payload, expected) in [
            ("bcher-kva", "bücher"),
            ("fsqu00a", "例子"),
            ("ab-qt3cb", "a例b例"),
            ("hxajbheg2az3al", "παράδειγμα"),
            ("80ak6aa92e", "аррӏе"),
        ] {
            assert_eq!(decode_punycode(payload).as_deref(), Some(expected));
        }
        assert_eq!(
            scan_from("x@xn--80ak6aa92e.test"),
            complete(&[Punycode, LookalikeDomain])
        );
        assert_eq!(
            scan_from("x@аpple.test"),
            complete(&[MixedScript, UnicodeDomain, LookalikeDomain])
        );
        assert_eq!(scan_from("x@0ffice.test"), complete(&[LookalikeDomain]));
        assert_eq!(
            scan_from("x@mail.XN--BCHER-KVA.test"),
            complete(&[Punycode])
        );
        assert_eq!(scan_from("x@例子.test"), complete(&[UnicodeDomain]));
        assert_eq!(scan_from("x@notxn--abc.test"), complete(&[]));
    }

    #[test]
    fn lowercase_expansion_cannot_hide_a_domain_collision() {
        assert_eq!(
            scan_from("x@off\u{130}ce.test"),
            complete(&[UnicodeDomain, LookalikeDomain])
        );
        assert_eq!(
            scan_from("x@off-\u{130}ce.test"),
            complete(&[UnicodeDomain])
        );
    }

    #[test]
    fn reply_domain_exceptions_are_exact_and_never_suppress_other_findings() {
        let sender = from("Alice Park <alice@apple.test>");
        let check = |reply: &str| {
            evaluate(
                &[sender.clone(), field("Reply-To", reply)],
                &[VIP],
                &["Office.test"],
            )
        };
        for reply in ["list@APPLE.test", "help@OFFICE.test"] {
            assert_eq!(check(reply), complete(&[]));
        }
        for reply in ["a@other.test", "a@sub.office.test", "a@office.test.evil"] {
            assert_eq!(check(reply), complete(&[ExternalReplyTo]));
        }
        assert_eq!(
            check("Alice Park <a@office.test>"),
            complete(&[VipImpersonation])
        );
        assert_eq!(
            check("x@xn--pple-43d.test"),
            complete(&[ExternalReplyTo, Punycode, MixedScript, LookalikeDomain])
        );
        let external = [
            from("x@paypal.test"),
            field("Reply-To", "y@xn--pypal-4ve.test"),
        ];
        assert_eq!(
            evaluate(&external, &[], &[]),
            complete(&[ExternalReplyTo, Punycode, MixedScript, LookalikeDomain])
        );
    }

    #[test]
    fn requires_one_unambiguous_author_even_with_sender() {
        let first = from("a@one.test");
        let reply = field("Reply-To", "a@one.test");
        assert_eq!(
            evaluate(std::slice::from_ref(&reply), &[], &[]),
            Receipt::Refused(Error::MissingFrom)
        );
        assert_eq!(
            evaluate(&[first.clone(), field("From", "a@one.test")], &[], &[]),
            Receipt::Refused(Error::MultipleFrom)
        );
        for list in [
            "a@one.test, b@two.test",
            "\"Last, First\" <a@one.test>, Other <b@two.test>",
            "a@one.test,",
        ] {
            assert_eq!(
                evaluate(&[from(list), field("Sender", "a@one.test")], &[], &[]),
                Receipt::Refused(Error::MultipleFrom)
            );
            assert_eq!(
                evaluate(&[first.clone(), field("reply-to", list)], &[], &[]),
                Receipt::Refused(Error::MultipleReplyTo)
            );
        }
        let duplicate = [first, reply, field("REPLY-TO", "b@two.test")];
        assert_eq!(
            evaluate(&duplicate, &[], &[]),
            Receipt::Refused(Error::MultipleReplyTo)
        );
    }

    #[test]
    fn controls_in_any_field_block_the_whole_scan() {
        for c in [
            '\r', '\n', '\t', '\0', '\u{7f}', '\u{85}', '\u{ad}', '\u{61c}', '\u{200b}',
            '\u{200d}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2067}', '\u{feff}',
        ] {
            for name in ["Reply-To", "Subject", "Received"] {
                let headers = [from("a@one.test"), field(name, &format!("a@one.test{c}"))];
                let receipt = evaluate(&headers, &[], &[]);
                assert_eq!(receipt, Receipt::Refused(Error::HeaderControl));
                assert_eq!(receipt.risk(), Risk::Block);
            }
        }
        assert_eq!(
            scan_from("x@one.test\r\nBcc: y@other.test"),
            Receipt::Refused(Error::HeaderControl)
        );
        for name in ["From ", "Fr:om", "Frоm", ""] {
            assert_eq!(
                evaluate(&[from("a@one.test"), field(name, "b@two.test")], &[], &[]),
                Receipt::Refused(Error::InvalidHeaderName)
            );
        }
    }

    #[test]
    fn unsupported_mailboxes_and_invalid_payloads_are_never_clean() {
        for value in [
            "",
            " ",
            "<>",
            "a..b@one.test",
            "a@@one.test",
            "a@one..test",
            "a@-bad.test",
            "x@one.test <y@two.test>",
            "<x@one.test> <y@two.test>",
            "x@one.test (name)",
            "group: a@one.test;",
            "=?utf-8?Q?name?= <a@one.test>",
            "\"a <b@two.test>",
            "\"A\" B <a@one.test>",
            "a@xn--.test",
            "a@xn--a.test",
            "a@xn--9.test",
            "a@xn--99999999999999999.test",
            "a@xn--foo-.test",
            "a@xn--é.test",
        ] {
            assert_eq!(
                scan_from(value),
                Receipt::Refused(Error::InvalidMailbox),
                "{value}"
            );
            let headers = [from("a@one.test"), field("Reply-To", value)];
            assert_eq!(evaluate(&headers, &[], &[]).risk(), Risk::Block);
        }
    }

    #[test]
    fn invalid_policy_rows_after_a_match_cannot_be_ignored() {
        let headers = [from("Alice Park <alice@apple.test>")];
        for bad in [
            Vip {
                display_name: "  ",
                ..VIP
            },
            Vip {
                display_name: "Alice\u{202e}",
                ..VIP
            },
            Vip {
                address: "a@.test",
                ..VIP
            },
            Vip {
                address: "no-address",
                ..VIP
            },
        ] {
            assert_eq!(
                evaluate(&headers, &[VIP, bad], &[]),
                Receipt::Refused(Error::InvalidPolicy)
            );
        }
        for bad in ["", "*.test", "a.test.", " xn--", "xn--a.test", "аpple.test"] {
            assert_eq!(
                evaluate(&headers, &[VIP], &["apple.test", bad]),
                Receipt::Refused(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn limits_apply_to_bytes_and_whole_inventories() {
        let limit = Receipt::Refused(Error::Limit);
        let mut headers = vec![from("a@test")];
        headers.resize(MAX_HEADERS, field("X", ""));
        let vips = [VIP; MAX_VIPS];
        let domains = ["example.test"; MAX_INTERNAL_DOMAINS];
        assert_eq!(evaluate(&headers, &vips, &domains), complete(&[]));
        assert_eq!(evaluate(&headers, &[VIP; MAX_VIPS + 1], &[]), limit);
        assert_eq!(
            evaluate(&headers, &[], &["example.test"; MAX_INTERNAL_DOMAINS + 1]),
            limit
        );
        headers.push(field("X", ""));
        assert_eq!(evaluate(&headers, &[], &[]), limit);
        let mut block = vec![field("X", &"x".repeat(995)); 65];
        block.push(from("a@test")); // 14 wire bytes
        block.push(field("X", &"x".repeat(517)));
        assert_eq!(evaluate(&block, &[], &[]), complete(&[]));
        block.push(field("X", ""));
        assert_eq!(evaluate(&block, &[], &[]), limit);
        assert_eq!(
            evaluate(&[from("a@test"), field("X", &"x".repeat(996))], &[], &[]),
            limit
        );
        let name = "é".repeat(MAX_DISPLAY_BYTES / 2);
        assert_eq!(scan_from(&format!("{name} <a@test>")), complete(&[]));
        assert_eq!(scan_from(&format!("{name}x <a@test>")), limit);
        assert_eq!(
            scan_from(&format!("{}@test", "x".repeat(65))).risk(),
            Risk::Block
        );
        assert_eq!(
            scan_from(&format!("x@{}.test", "a".repeat(64))).risk(),
            Risk::Block
        );
    }

    #[test]
    fn receipts_retain_no_message_or_directory_values() {
        let receipt = scan_from("Alice Park <private@other.test>");
        assert_eq!(format!("{receipt:?}"), "Complete({VipImpersonation})");
        let rejected = scan_from("Alice Park <private@other.test>\n");
        assert_eq!(format!("{rejected:?}"), "Refused(HeaderControl)");
    }
}
