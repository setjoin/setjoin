//! Transaction-local ESMTP parameters. Keep DSN xtext in its original wire form.
use crate::framing::MAX_MESSAGE;

#[derive(Default)]
pub(crate) struct Envelope {
    pub from: String,
    pub to: Vec<String>,
    pub smtp_utf8: bool,
    pub size: Option<usize>,
    body: Option<BodyType>,
    ret: Option<Return>,
    envid: Option<String>,
    // Indexed by accepted RCPT, including duplicate addresses with different ORCPT.
    recipient_dsn: Vec<RecipientDsn>,
}

#[derive(PartialEq)]
enum BodyType {
    SevenBit,
    EightBit,
    Binary,
}

#[derive(Debug, PartialEq)]
enum Return {
    Full,
    Headers,
}

pub(crate) struct Recipient {
    pub address: String,
    dsn: RecipientDsn,
}

#[derive(Default)]
struct RecipientDsn {
    notify: Option<Notify>,
    orcpt: Option<(String, String)>,
}

#[derive(Debug, PartialEq)]
enum Notify {
    Never,
    Events {
        success: bool,
        failure: bool,
        delay: bool,
    },
}

#[derive(Debug, PartialEq)]
pub(crate) enum Error {
    Syntax,
    TooLarge,
}

impl Error {
    pub fn reply(&self) -> &'static str {
        match self {
            Self::Syntax => "501 Syntax error\r\n",
            Self::TooLarge => "552 Message size exceeds fixed maximum message size\r\n",
        }
    }
}

impl Envelope {
    pub fn mail(arg: &str) -> Result<Self, Error> {
        let (address, params) = path(arg, "FROM")?;
        let mut mail = Self {
            from: address.to_owned(),
            ..Self::default()
        };
        for param in params {
            if param.eq_ignore_ascii_case("SMTPUTF8") && !mail.smtp_utf8 {
                mail.smtp_utf8 = true;
                continue;
            }
            let (key, value) = param.split_once('=').ok_or(Error::Syntax)?;
            match key.to_ascii_uppercase().as_str() {
                "BODY" if mail.body.is_none() => {
                    mail.body = Some(match value.to_ascii_uppercase().as_str() {
                        "7BIT" => BodyType::SevenBit,
                        "8BITMIME" => BodyType::EightBit,
                        "BINARYMIME" => BodyType::Binary,
                        _ => return Err(Error::Syntax),
                    });
                }
                "SIZE" if mail.size.is_none() => {
                    if value.is_empty()
                        || value.len() > 20
                        || !value.bytes().all(|c| c.is_ascii_digit())
                    {
                        return Err(Error::Syntax);
                    }
                    let size = value.parse().map_err(|_| Error::TooLarge)?;
                    if size > MAX_MESSAGE {
                        return Err(Error::TooLarge);
                    }
                    mail.size = Some(size);
                }
                "RET" if mail.ret.is_none() => {
                    mail.ret = Some(match value.to_ascii_uppercase().as_str() {
                        "FULL" => Return::Full,
                        "HDRS" => Return::Headers,
                        _ => return Err(Error::Syntax),
                    });
                }
                "ENVID" if mail.envid.is_none() && value.len() <= 100 && xtext(value) => {
                    mail.envid = Some(value.to_owned());
                }
                _ => return Err(Error::Syntax),
            }
        }
        if !address.is_ascii() && !mail.smtp_utf8 {
            return Err(Error::Syntax);
        }
        Ok(mail)
    }

    pub fn binary(&self) -> bool {
        self.body == Some(BodyType::Binary)
    }

    pub fn rcpt(&self, arg: &str) -> Result<Recipient, Error> {
        let (address, params) = path(arg, "TO")?;
        if address.is_empty() || (!self.smtp_utf8 && !address.is_ascii()) {
            return Err(Error::Syntax);
        }
        let mut dsn = RecipientDsn::default();
        for param in params {
            let (key, value) = param.split_once('=').ok_or(Error::Syntax)?;
            match key.to_ascii_uppercase().as_str() {
                "NOTIFY" if dsn.notify.is_none() => dsn.notify = Some(notify(value)?),
                "ORCPT" if dsn.orcpt.is_none() && value.len() <= 500 => {
                    let (kind, original) = value.split_once(';').ok_or(Error::Syntax)?;
                    if kind.is_empty()
                        || !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        || !xtext(original)
                    {
                        return Err(Error::Syntax);
                    }
                    dsn.orcpt = Some((kind.to_owned(), original.to_owned()));
                }
                _ => return Err(Error::Syntax),
            }
        }
        Ok(Recipient {
            address: address.to_owned(),
            dsn,
        })
    }

    pub fn accept(&mut self, recipient: Recipient) {
        self.to.push(recipient.address);
        self.recipient_dsn.push(recipient.dsn);
    }
}

// Retain the listener's bare and display-name path forms. Split at ASCII
// delimiters before examining parameters so xtext never becomes an address.
fn path<'a>(arg: &'a str, prefix: &str) -> Result<(&'a str, impl Iterator<Item = &'a str>), Error> {
    let (key, raw) = arg.split_once(':').ok_or(Error::Syntax)?;
    if !key.eq_ignore_ascii_case(prefix) || raw.chars().any(char::is_control) {
        return Err(Error::Syntax);
    }
    let raw = raw.trim_start_matches(' ');
    let (address, tail) = if let Some((name, rest)) = raw.split_once('<').filter(|(name, _)| {
        name.is_empty() || (name.ends_with(' ') && !name.contains(['@', '=', '>']))
    }) {
        let (address, tail) = rest.split_once('>').ok_or(Error::Syntax)?;
        if (!tail.is_empty() && !tail.starts_with(' ')) || (address.is_empty() && !name.is_empty())
        {
            return Err(Error::Syntax);
        }
        (address, tail)
    } else {
        if raw.is_empty() {
            return Err(Error::Syntax);
        }
        raw.split_once(' ').unwrap_or((raw, ""))
    };
    if address.contains(['<', '>']) || (address.contains(' ') && !address.starts_with('"')) {
        return Err(Error::Syntax);
    }
    Ok((address, tail.split(' ').filter(|s| !s.is_empty())))
}

fn xtext(value: &str) -> bool {
    let mut bytes = value.bytes();
    let hex = |b: u8| b.is_ascii_digit() || matches!(b, b'A'..=b'F');
    while let Some(b) = bytes.next() {
        match b {
            b'+' => {
                if !bytes.next().is_some_and(hex) || !bytes.next().is_some_and(hex) {
                    return false;
                }
            }
            b'=' => return false,
            b'!'..=b'~' => {}
            _ => return false,
        }
    }
    !value.is_empty()
}

fn notify(value: &str) -> Result<Notify, Error> {
    if value.eq_ignore_ascii_case("NEVER") {
        return Ok(Notify::Never);
    }
    let (mut success, mut failure, mut delay) = (false, false, false);
    for item in value.split(',') {
        match item.to_ascii_uppercase().as_str() {
            "SUCCESS" if !success => success = true,
            "FAILURE" if !failure => failure = true,
            "DELAY" if !delay => delay = true,
            _ => return Err(Error::Syntax),
        }
    }
    Ok(Notify::Events {
        success,
        failure,
        delay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn international_envelope_keeps_dsn_per_accepted_recipient() {
        let mut mail = Envelope::mail(
            "from:<发件人@例子.test> smtputf8 RET=hDrS ENVID=Ab+2B+3D BODY=8BITMIME",
        )
        .unwrap();
        assert_eq!(mail.from, "发件人@例子.test");
        assert_eq!(mail.ret, Some(Return::Headers));
        assert_eq!(mail.envid.as_deref(), Some("Ab+2B+3D"));
        let first = mail
            .rcpt("to:<收件人@例子.test> NOTIFY=delay,SUCCESS,Failure ORCPT=rfc822;X+2BY@test")
            .unwrap();
        mail.accept(first);
        let second = mail.rcpt("TO:<收件人@例子.test> notify=never").unwrap();
        mail.accept(second);
        assert_eq!(mail.to, ["收件人@例子.test", "收件人@例子.test"]);
        assert_eq!(
            mail.recipient_dsn[0].notify,
            Some(Notify::Events {
                success: true,
                failure: true,
                delay: true
            })
        );
        assert_eq!(
            mail.recipient_dsn[0].orcpt,
            Some(("rfc822".into(), "X+2BY@test".into()))
        );
        assert_eq!(mail.recipient_dsn[1].notify, Some(Notify::Never));
        let headers = crate::message::Headers::parse(
            "From: 发件人@例子.test\r\nSubject: 测试\r\n\r\n".as_bytes(),
        )
        .unwrap();
        assert_eq!(headers.from, mail.from);
        assert_eq!(headers.subject, "测试");
    }

    #[test]
    fn rejects_invalid_or_duplicate_parameters_and_missing_smtputf8() {
        assert!(Envelope::mail("FROM:<é@test>").is_err());
        for param in [
            "SMTPUTF8=1",
            "SMTPUTF8 smtputf8",
            "BODY=other",
            "BODY=7BIT BODY=BINARYMIME",
            "RET=HEADERS",
            "RET=FULL RET=HDRS",
            "ENVID=",
            "ENVID=ab=",
            "ENVID=x+",
            "ENVID=+A",
            "ENVID=+0g",
            "ENVID=+2b",
            "ENVID=é",
            "ENVID=a ENVID=b",
            "NOTIFY=NEVER",
            "SIZE=-1",
            "SIZE=1 SIZE=1",
        ] {
            assert!(
                Envelope::mail(&format!("FROM:<> {param}")).is_err(),
                "{param}"
            );
        }
        let mail = Envelope::mail(&format!("FROM:<> RET=FULL ENVID={}", "X".repeat(100))).unwrap();
        assert_eq!(mail.ret, Some(Return::Full));
        assert!(Envelope::mail(&format!("FROM:<> ENVID={}", "X".repeat(101))).is_err());
        assert!(matches!(
            Envelope::mail("FROM:<> SIZE=157286401"),
            Err(Error::TooLarge)
        ));
        assert!(mail.rcpt("TO:<é@test>").is_err());
        for param in [
            "NOTIFY=NEVER,FAILURE",
            "NOTIFY=DELAY,never",
            "NOTIFY=",
            "NOTIFY=DELAY,",
            "NOTIFY=other",
            "NOTIFY=DELAY,delay",
            "NOTIFY=NEVER NOTIFY=NEVER",
            "ORCPT=ignored",
            "ORCPT=;x",
            "ORCPT=x;",
            "ORCPT=a@b;x",
            "ORCPT=rfc822;bad+G1",
            "ORCPT=x;a ORCPT=x;b",
            "ORCPT=rfc822;x=y",
            "RET=FULL",
        ] {
            assert!(
                mail.rcpt(&format!("TO:<r@test> {param}")).is_err(),
                "{param}"
            );
        }
        assert!(mail
            .rcpt(&format!("TO:<r@test> ORCPT=rfc822;{}", "x".repeat(493)))
            .is_ok());
        assert!(mail
            .rcpt(&format!("TO:<r@test> ORCPT=rfc822;{}", "x".repeat(494)))
            .is_err());
    }
}
