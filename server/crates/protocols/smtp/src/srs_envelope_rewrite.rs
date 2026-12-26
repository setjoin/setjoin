//! Sender Rewriting Scheme for bare ASCII SMTP envelope addresses.
//!
//! - `SRS0=tag=TT=origin=local@forwarder`
//! - `SRS1=tag=previous==prior_tag=TT=origin=local@forwarder`
//!
//! Only the "=" separator profile is emitted and accepted. TT encodes the low
//! ten bits of the UTC day in Base32. A second forwarder preserves the first
//! one's opaque tag and timestamp. Each verifies only its own hop. Never fall
//! back to relaying an unverified recipient on failure.
#![forbid(unsafe_code)]

const MAX_LOCAL: usize = 64;
const MAX_ADDRESS: usize = 254;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CYCLE: u32 = 1024;

/// Sixteen unpadded standard Base64 characters encoding 96 bits of HMAC.
pub type Tag = [u8; 16];

/// The host owns the keys. Sign the exact bytes supplied with HMAC-SHA-256,
/// truncating to the first 12 bytes before Base64 encoding. Verification must
/// compare the entire tag in constant time and fail closed on backend errors.
/// Use an SRS-specific key. Never log the message, tag or key.
pub trait SrsMac: Send + Sync {
    fn sign(&self, message: &[u8]) -> Option<Tag>;
    fn verify(&self, message: &[u8], tag: &Tag) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrsError {
    InvalidDomain,
    InvalidMailbox,
    TooLong,
    InvalidTtl,
    InvalidSrs,
    OutsideWindow,
    Loop,
    NonNullSender,
    WrongDomain,
    SigningFailed,
    InvalidMac,
}

/// One dedicated return-path domain. Days are UTC days since the Unix epoch.
pub struct Srs<'a> {
    domain: String,
    ttl_days: u32,
    mac: &'a dyn SrsMac,
}

impl<'a> Srs<'a> {
    /// The inclusive maximum age must be less than half the timestamp cycle.
    /// Zero permits only addresses issued today.
    pub fn new(domain: &str, ttl_days: u32, mac: &'a dyn SrsMac) -> Result<Self, SrsError> {
        validate_domain(domain)?;
        if ttl_days >= CYCLE / 2 {
            return Err(SrsError::InvalidTtl);
        }
        Ok(Self {
            domain: domain.to_ascii_lowercase(),
            ttl_days,
            mac,
        })
    }

    /// Rewrite MAIL FROM once. Null paths stay null (the listener's empty
    /// string). Refuse a third hop, a return to this domain or a nested SRS0.
    pub fn rewrite(&self, sender: &str, today: u32) -> Result<String, SrsError> {
        if matches!(sender, "" | "<>") {
            return Ok(String::new());
        }
        let mailbox = Mailbox::parse(sender)?;
        let Mailbox { local, domain } = mailbox;
        let (version, day, body) = if let Some(tail) = local.strip_prefix("SRS0=") {
            let day = self.foreign_day(domain, tail, today)?;
            ("SRS1", day, format!("{domain}=={tail}"))
        } else {
            self.check_origin(mailbox)?;
            let stamp = timestamp(today)?;
            ("SRS0", today, format!("{stamp}={domain}={local}"))
        };

        // Check expansion before calling the signer. Neither tags nor sender
        // fields can be shortened to fit an SMTP path.
        let local_len = version
            .len()
            .checked_add(2 + size_of::<Tag>())
            .and_then(|n| n.checked_add(body.len()))
            .ok_or(SrsError::TooLong)?;
        check_lengths(local_len, self.domain.len())?;
        let message = self.mac_input(version, day, &body);
        let tag = self
            .mac
            .sign(message.as_bytes())
            .filter(|tag| valid_tag(tag))
            .ok_or(SrsError::SigningFailed)?;
        let tag = std::str::from_utf8(&tag).map_err(|_| SrsError::SigningFailed)?;
        Ok(format!("{version}={tag}={body}@{}", self.domain))
    }

    /// Validate a bounce RCPT TO and return exactly one previous mailbox.
    /// Keep MAIL FROM null when relaying the bounce, including on SRS1.
    pub fn reverse(&self, mail_from: &str, rcpt_to: &str, today: u32) -> Result<String, SrsError> {
        if !matches!(mail_from, "" | "<>") {
            return Err(SrsError::NonNullSender);
        }
        let recipient = Mailbox::parse(rcpt_to)?;
        if !recipient.domain.eq_ignore_ascii_case(&self.domain) {
            return Err(SrsError::WrongDomain);
        }
        let (version, rest) = field(recipient.local)?;
        let (tag, body) = field(rest)?;
        let tag: &Tag = tag
            .as_bytes()
            .try_into()
            .map_err(|_| SrsError::InvalidSrs)?;
        if !valid_tag(tag) {
            return Err(SrsError::InvalidSrs);
        }
        let (day, target) = match version {
            "SRS0" => {
                let (day, origin) = self.original(body, today)?;
                (day, origin.address())
            }
            "SRS1" => {
                let (previous, tail) = body.split_once("==").ok_or(SrsError::InvalidSrs)?;
                let day = self.foreign_day(previous, tail, today)?;
                let local = format!("SRS0={tail}");
                let target = Mailbox::new(&local, previous)?;
                (day, target.address())
            }
            _ => return Err(SrsError::InvalidSrs),
        };
        let message = self.mac_input(version, day, body);
        if !self.mac.verify(message.as_bytes(), tag) {
            return Err(SrsError::InvalidMac);
        }
        Ok(target)
    }

    // Bind the full day so an old tag cannot become valid at the next wrap.
    // The version and return domain prevent reuse across hops or domains.
    fn mac_input(&self, version: &str, day: u32, body: &str) -> String {
        format!("setjoin-srs\0{version}\0{}\0{day}\0{body}", self.domain)
    }

    fn check_origin(&self, origin: Mailbox<'_>) -> Result<(), SrsError> {
        if origin.domain.eq_ignore_ascii_case(&self.domain) || reserved(origin.local) {
            return Err(SrsError::Loop);
        }
        Ok(())
    }

    fn original<'b>(&self, body: &'b str, today: u32) -> Result<(u32, Mailbox<'b>), SrsError> {
        let (stamp, rest) = field(body)?;
        let (domain, local) = field(rest)?;
        let origin = Mailbox::new(local, domain)?;
        self.check_origin(origin)?;
        let day = issued_day(stamp, today, self.ttl_days)?;
        Ok((day, origin))
    }

    // A foreign signer may use a shorter Base64 tag. Only that forwarder
    // can authenticate it. Never use the embedded origin as the SRS1 target.
    fn foreign_day(&self, previous: &str, tail: &str, today: u32) -> Result<u32, SrsError> {
        validate_domain(previous)?;
        let (tag, body) = field(tail)?;
        if tag.len() < 4 || !valid_tag(tag.as_bytes()) {
            return Err(SrsError::InvalidSrs);
        }
        let (day, origin) = self.original(body, today)?;
        if previous.eq_ignore_ascii_case(&self.domain)
            || previous.eq_ignore_ascii_case(origin.domain)
        {
            return Err(SrsError::Loop);
        }
        Ok(day)
    }
}

fn field(input: &str) -> Result<(&str, &str), SrsError> {
    input.split_once('=').ok_or(SrsError::InvalidSrs)
}

fn valid_tag(tag: &[u8]) -> bool {
    tag.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

// Don't wrap malformed or alternate SRS prefixes as ordinary senders.
fn reserved(local: &str) -> bool {
    local
        .get(..3)
        .is_some_and(|s| s.eq_ignore_ascii_case("SRS"))
        && local.as_bytes().get(3).is_some_and(u8::is_ascii_digit)
        && matches!(local.as_bytes().get(4), None | Some(b'=' | b'+' | b'-'))
}

fn timestamp(day: u32) -> Result<String, SrsError> {
    let digit = |n: u32| {
        BASE32
            .get((n & 31) as usize)
            .copied()
            .map(char::from)
            .ok_or(SrsError::InvalidSrs)
    };
    Ok(format!("{}{}", digit(day >> 5)?, digit(day)?))
}

fn issued_day(stamp: &str, today: u32, ttl: u32) -> Result<u32, SrsError> {
    let [hi, lo] = stamp.as_bytes() else {
        return Err(SrsError::InvalidSrs);
    };
    let digit = |b: &u8| {
        BASE32
            .iter()
            .position(|c| c == b)
            .map(|n| n as u32)
            .ok_or(SrsError::InvalidSrs)
    };
    let encoded = (digit(hi)? << 5) | digit(lo)?;
    let mut cycle_start = today & !(CYCLE - 1);
    if encoded > today % CYCLE {
        cycle_start = cycle_start
            .checked_sub(CYCLE)
            .ok_or(SrsError::OutsideWindow)?;
    }
    let day = cycle_start | encoded;
    if today.checked_sub(day).is_some_and(|age| age <= ttl) {
        Ok(day)
    } else {
        Err(SrsError::OutsideWindow)
    }
}

#[derive(Clone, Copy)]
struct Mailbox<'a> {
    local: &'a str,
    domain: &'a str,
}

impl<'a> Mailbox<'a> {
    fn parse(address: &'a str) -> Result<Self, SrsError> {
        if address.len() > MAX_ADDRESS {
            return Err(SrsError::TooLong);
        }
        let (local, domain) = address.split_once('@').ok_or(SrsError::InvalidMailbox)?;
        Self::new(local, domain)
    }

    fn new(local: &'a str, domain: &'a str) -> Result<Self, SrsError> {
        check_lengths(local.len(), domain.len())?;
        validate_domain(domain)?;
        if !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        }) {
            return Err(SrsError::InvalidMailbox);
        }
        Ok(Self { local, domain })
    }

    fn address(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
}

fn check_lengths(local: usize, domain: usize) -> Result<(), SrsError> {
    if local > MAX_LOCAL
        || local
            .checked_add(1)
            .and_then(|n| n.checked_add(domain))
            .is_none_or(|len| len > MAX_ADDRESS)
    {
        return Err(SrsError::TooLong);
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), SrsError> {
    if domain.len() > 253
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(SrsError::InvalidDomain);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use SrsError::*;

    const FIRST: &str = "SRS0=Abcd0123456789+/=77=X.test=A+=.b@fwd.test";
    const SECOND: &str =
        "SRS1=Second0123456789=fwd.test==Abcd0123456789+/=77=X.test=A+=.b@next.test";

    // Exact test vectors pin the bytes passed to each host operation. No
    // reusable key or fallback MAC implementation lives in this module.
    struct Vector<'a>(&'a [u8], Tag);

    const ONE: Vector<'_> = Vector(
        b"setjoin-srs\0SRS0\0fwd.test\x001023\x0077=X.test=A+=.b",
        *b"Abcd0123456789+/",
    );
    const TWO: Vector<'_> = Vector(
        b"setjoin-srs\0SRS1\0next.test\x001023\0fwd.test==Abcd0123456789+/=77=X.test=A+=.b",
        *b"Second0123456789",
    );

    impl SrsMac for Vector<'_> {
        fn sign(&self, message: &[u8]) -> Option<Tag> {
            (message == self.0).then_some(self.1)
        }

        fn verify(&self, message: &[u8], tag: &Tag) -> bool {
            message == self.0 && tag == &self.1
        }
    }

    #[test]
    fn two_forwarders_reverse_one_hop_each_without_refreshing_the_timestamp() {
        let first = Srs::new("FWD.test", 2, &ONE).unwrap();
        let second = Srs::new("next.test", 2, &TWO).unwrap();
        assert_eq!(first.rewrite("A+=.b@X.test", 1023).unwrap(), FIRST);
        assert_eq!(second.rewrite(FIRST, 1024).unwrap(), SECOND);
        assert_eq!(second.reverse("<>", SECOND, 1025).unwrap(), FIRST);
        let upper = FIRST.replace("@fwd.test", "@FwD.Test");
        assert_eq!(first.reverse("", &upper, 1025).unwrap(), "A+=.b@X.test");

        assert_eq!(first.reverse("", FIRST, 1022), Err(OutsideWindow));
        assert_eq!(first.reverse("", FIRST, 1026), Err(OutsideWindow));
        assert_eq!(second.rewrite(FIRST, 1026), Err(OutsideWindow));
        assert_eq!(second.reverse("", SECOND, 1026), Err(OutsideWindow));
        assert_eq!(first.reverse("", FIRST, 2047), Err(InvalidMac));
        assert_eq!(second.reverse("", SECOND, 2047), Err(InvalidMac));
    }

    #[test]
    fn preserves_a_foreign_tag_but_never_relays_directly_to_its_embedded_origin() {
        let foreign = "SRS0=a+B/=AA=origin.test==User@Prev.test";
        let mac = Vector(
            b"setjoin-srs\0SRS1\0next.test\x001024\0Prev.test==a+B/=AA=origin.test==User",
            TWO.1,
        );
        let second = Srs::new("next.test", 2, &mac).unwrap();
        let rewritten = second.rewrite(foreign, 1025).unwrap();
        assert_eq!(second.reverse("", &rewritten, 1026).unwrap(), foreign);
        let third = Srs::new("third.test", 2, &ONE).unwrap();
        assert_eq!(third.rewrite(&rewritten, 1025), Err(Loop));
    }

    #[test]
    fn timestamp_window_covers_every_code_and_both_integer_boundaries() {
        assert!(matches!(Srs::new("f.test", 512, &ONE), Err(InvalidTtl)));
        assert!(Srs::new("f.test", 511, &ONE).is_ok());
        assert_eq!(timestamp(0).unwrap(), "AA");
        assert_eq!(timestamp(32).unwrap(), "BA");
        assert_eq!(issued_day("77", 0, 511), Err(OutsideWindow));
        assert_eq!(issued_day("77", u32::MAX, 0), Ok(u32::MAX));
        for day in 0..CYCLE {
            let stamp = timestamp(day).unwrap();
            assert_eq!(issued_day(&stamp, day, 0), Ok(day));
            assert_eq!(issued_day(&stamp, day + 1, 0), Err(OutsideWindow));
            assert_eq!(issued_day(&stamp, day + 511, 511), Ok(day));
            assert_eq!(issued_day(&stamp, day + 512, 511), Err(OutsideWindow));
        }
    }

    #[test]
    fn null_paths_do_not_generate_bounces_or_authorize_ordinary_mail() {
        let srs = Srs::new("fwd.test", 2, &ONE).unwrap();
        for null in ["", "<>"] {
            assert_eq!(srs.rewrite(null, 1023).unwrap(), "");
            assert!(srs.reverse("", null, 1023).is_err());
        }
        for sender in ["user@x.test", " ", "<> ", FIRST] {
            assert_eq!(srs.reverse(sender, FIRST, 1023), Err(NonNullSender));
        }
        assert_eq!(srs.reverse("", "user@fwd.test", 1023), Err(InvalidSrs));
        assert_eq!(srs.reverse("", SECOND, 1023), Err(WrongDomain));
    }

    #[test]
    fn rejects_modified_fields_even_when_syntax_and_age_are_valid() {
        let first = Srs::new("fwd.test", 2, &ONE).unwrap();
        for (old, new) in [
            ("Abcd", "abcd"),
            ("9+/", "9++"),
            ("77=", "AA="),
            ("X.test", "Y.test"),
            ("A+=", "a+="),
        ] {
            assert_eq!(
                first.reverse("", &FIRST.replace(old, new), 1024),
                Err(InvalidMac)
            );
        }
        let other = Srs::new("other.test", 2, &ONE).unwrap();
        let moved = FIRST.replace("@fwd.test", "@other.test");
        assert_eq!(other.reverse("", &moved, 1024), Err(InvalidMac));

        let second = Srs::new("next.test", 2, &TWO).unwrap();
        for (old, new) in [
            ("Second", "second"),
            ("fwd", "bad"),
            ("Abcd", "AbcD"),
            ("A+=", "B+="),
        ] {
            assert_eq!(
                second.reverse("", &SECOND.replace(old, new), 1024),
                Err(InvalidMac)
            );
        }
    }

    #[test]
    fn rejects_self_routes_reserved_senders_and_excess_hops() {
        let srs = Srs::new("next.test", 2, &TWO).unwrap();
        for sender in [
            "a@NEXT.test",
            "sRs0=bad@x.test",
            "SRS0+tag@x.test",
            "SRS1-tag@x.test",
            "SRS2=bad@x.test",
            "SRS0=abcd=77=a=x@NEXT.test",
            "SRS0=abcd=77=NEXT.test=x@a",
            "SRS0=abcd=77=a=x@A",
            "SRS0=abcd=77=a=SRS1=bad@b",
            SECOND,
        ] {
            assert_eq!(srs.rewrite(sender, 1023), Err(Loop), "{sender}");
        }
        for body in [
            "NEXT.test==abcd=77=a=x",
            "a==abcd=77=A=x",
            "b==abcd=77=a=srs0=x",
        ] {
            let recipient = format!("SRS1=Second0123456789={body}@next.test");
            assert_eq!(srs.reverse("", &recipient, 1023), Err(Loop));
        }
    }

    #[test]
    fn malformed_fields_fail_before_mac_operations() {
        let srs = Srs::new("fwd.test", 2, &ONE).unwrap();
        for sender in [
            "a",
            "@x",
            "a@",
            "a@x@y",
            " a@x",
            "<a@x>",
            "\"a\"@x",
            "a..b@x",
            ".a@x",
            "a.@x",
            "a@x\r\n",
            "a\0@x",
            "a@x SIZE=0",
            "a@é",
            "é@x",
            "a\u{202e}@x",
            "a@x..y",
            "a@x-",
            "a@-x",
            "a@x.",
            "a@a_b",
            "a@[example.test]",
            "SRS0=bad@x",
            "SRS0=abc=77=a=b@x",
            "SRS0=ab_d=77=a=b@x",
            "SRS0=abcd=77=a=.b@x",
            "SRS0=abcd=77=-a=b@x",
        ] {
            let result = srs.rewrite(sender, 1023);
            assert!(
                result.is_err() && result != Err(SigningFailed),
                "{sender:?}"
            );
        }
        for domain in ["", "a..b", "a@b", "a\r", &"a".repeat(64), &"a.".repeat(128)] {
            assert!(matches!(Srs::new(domain, 1, &ONE), Err(InvalidDomain)));
        }
        for (old, new) in [
            ("SRS0", "SRS2"),
            ("SRS0", "srs0"),
            ("Abcd", "Abc"),
            ("Abcd", "A_cd"),
            ("77=", "7="),
            ("77=", "777="),
            ("77=", "78="),
            ("77=", "zz="),
            ("X.test", ""),
            ("A+=.b", ""),
            ("A+=.b", ".a"),
            ("X.test", "-a"),
        ] {
            let result = srs.reverse("", &FIRST.replace(old, new), 1023);
            assert!(result.is_err() && result != Err(InvalidMac), "{new:?}");
        }
        for body in [
            "a=abcd=77=x=y",
            "==abcd=77=x=y",
            "a===abcd=77=x=y",
            "a==abcd=77=x=",
        ] {
            let recipient = format!("SRS1=Abcd0123456789+/={body}@fwd.test");
            let result = srs.reverse("", &recipient, 1023);
            assert!(result.is_err() && result != Err(InvalidMac), "{body}");
        }
    }

    #[test]
    fn rejects_missing_and_invalid_signer_output() {
        let broken = Vector(ONE.0, [b'='; 16]);
        for provider in [&broken, &TWO] {
            let srs = Srs::new("fwd.test", 2, provider).unwrap();
            assert_eq!(srs.rewrite("A+=.b@X.test", 1023), Err(SigningFailed));
        }
    }

    #[test]
    fn enforces_byte_bounds_before_signing_or_verifying() {
        let srs = Srs::new("next.test", 2, &TWO).unwrap();
        let full = srs.rewrite(FIRST, 1023).unwrap();
        assert_eq!(full.split_once('@').unwrap().0.len(), 64);
        assert_eq!(srs.rewrite(&FIRST.replace("A+", "AA+"), 1023), Err(TooLong));
        assert_eq!(
            srs.reverse("", &full.replace("A+", "AA+"), 1023),
            Err(TooLong)
        );
        assert_eq!(
            srs.rewrite(&format!("{}@x", "a".repeat(65)), 0),
            Err(TooLong)
        );
        assert_eq!(srs.rewrite(&"a".repeat(100_000), 0), Err(TooLong));

        let domain = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(61));
        let message = format!(
            "setjoin-srs\0SRS1\0{domain}\x001023\0fwd.test==Abcd0123456789+/=77=X.test=A+=.b"
        );
        let mac = Vector(message.as_bytes(), TWO.1);
        let exact = Srs::new(&domain, 2, &mac).unwrap();
        let address = exact.rewrite(FIRST, 1023).unwrap();
        assert_eq!(address.len(), 254);
        assert_eq!(exact.reverse("", &address, 1023).unwrap(), FIRST);
        let longer = Srs::new(&format!("{domain}d"), 2, &mac).unwrap();
        assert_eq!(longer.rewrite(FIRST, 1023), Err(TooLong));
        assert_eq!(
            longer.reverse("", &format!("{address}d"), 1023),
            Err(TooLong)
        );
    }
}
