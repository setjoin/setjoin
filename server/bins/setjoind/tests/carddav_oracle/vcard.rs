//! Derive vCard bytes from the fields used to seed the two books or from
//! the pinned client's input. REV, generated tags and addresses are tied
//! to their own actor's stored version.
use super::{checks::Call, BoxError, BOOK, OTHER};
use crate::calendar_mail_checks::row;
use crate::dav_checks::folded;
use serde_json::{json, Value};

pub(super) struct Card {
    pub href: String,
    pub name: String,
    pub tag: String,
    pub body: String,
}
const HEADER: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\n";
const PRODUCT: &str = "KIND:individual\r\nPRODID:-//Mailserver//CardDAV//EN\r\n";

impl Call<'_> {
    pub(super) fn contact(&self, state: &Value) -> Result<Card, BoxError> {
        let peer = self.label == "peer";
        let book = if peer { OTHER } else { BOOK };
        let contact = row(&state["contacts"], "addressbook_id", &json!(book))?;
        let uid = match self.label {
            "client-v3" => "cal5-client-v3",
            "client-v4" => "cal5-client-v4",
            _ => "cal5-contact",
        };
        let tag = contact["etag"].as_str().ok_or("contact etag")?;
        let name = match self.label {
            "peer" => "Foreign private contact".into(),
            "fold" => "\u{6f22}\u{5b57}\u{e9},;".repeat(30),
            "client-v3" | "client-v4" => "Real client round trip".into(),
            _ => "CAL5 caf\u{e9}, planning".into(),
        };
        let line = folded(&format!(
            "FN:{}",
            name.replace(',', "\\,").replace(';', "\\;")
        ));
        let mut body = format!("{HEADER}UID:{uid}\r\n{line}\r\n");
        if peer {
            body.push_str(&format!("N:;;;;\r\n{PRODUCT}"));
        } else if self.label.starts_with("client-") {
            body.push_str(&format!(
                "N:Client;Alice;;;\r\n{PRODUCT}EMAIL;TYPE=work:alice@example.test\r\n"
            ));
        } else {
            body.push_str("N:Owner;Alice;;;\r\nORG:Setjoin\r\nTITLE:Engineer\r\nROLE:Platform\r\nNOTE:first\\nsecond\r\nBDAY:20000229\r\nANNIVERSARY:20200304\r\n");
            body.push_str(PRODUCT);
            if self.label == "typed" {
                body.push_str("EMAIL;TYPE=work:alice@example.test\r\nTEL;TYPE=work:+15550100\r\nADR;TYPE=home:\\;\\;One\\; Street\\;Paris\\;\\;75001\\;\r\nURL;TYPE=work:https://example.test\r\n");
            } else {
                // The original stored rows use Type/Value/Street/... instead
                // of the exact typed keys. Keep their empty fields visible.
                body.push_str(
                    "EMAIL;TYPE=:\r\nTEL;TYPE=:\r\nADR;TYPE=:\\;\\;\\;\\;\\;\\;\r\nURL;TYPE=:\r\n",
                );
            }
            body.push_str("CATEGORIES:Friends\\,Work\r\n");
        }
        let timestamp = contact["updated_at"]
            .as_str()
            .ok_or("contact revision")?
            .parse::<jiff::Timestamp>()?;
        let rev = timestamp
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
            .to_string();
        body.push_str(&format!("REV:{rev}\r\nEND:VCARD\r\n"));
        Ok(Card {
            href: format!("/carddav/{book}/{uid}.vcf"),
            name,
            tag: format!("\"{tag}\""),
            body,
        })
    }

    pub(super) fn directory(&self, state: &Value, user: i64) -> Result<Card, BoxError> {
        let (account, name, personal, phone, title, seconds) = if user == self.a.user {
            (
                self.a,
                "cal5-owner",
                "Owner;Alice",
                "+15550100",
                "Engineer",
                5,
            )
        } else if user == self.b.user {
            (self.b, "cal5-other", "Other;Bob", "+15550101", "Manager", 6)
        } else {
            return Err("unrecognized directory fixture".into());
        };
        let mailbox = row(&state["mailboxes"], "id", &json!(account.mailbox))?;
        let email = mailbox["email"].as_str().ok_or("missing mailbox email")?;
        let domain = email
            .strip_prefix(&format!("{name}@"))
            .ok_or("directory address belongs to another user")?;
        let address = folded(&format!("EMAIL;TYPE=INTERNET,WORK,PREF:{email}"));
        let extra = if user == self.a.user {
            "alice@upn.example.test".to_owned()
        } else {
            format!("alias@{domain}")
        };
        let second = folded(&format!("EMAIL;TYPE=INTERNET,WORK:{extra}"));
        let mut body=format!("{HEADER}UID:setjoin-gal-u{user}\r\nFN:{name}\r\nN:{personal};;;\r\n{address}\r\n{second}\r\nTEL;TYPE=WORK:{phone}\r\nTITLE:{title}\r\n");
        if user == self.a.user && !matches!(self.label, "hidden-manager" | "cross-tenant") {
            body.push_str("X-MANAGER:cal5-other\r\n");
        }
        if user == self.b.user && self.label == "full-profile" {
            body.push_str(&format!(
                "ORG:CAL5 Platform\r\nPHOTO;VALUE=URI:/blobs/{}\r\n",
                "c5".repeat(32)
            ));
        }
        body.push_str(&format!(
            "{PRODUCT}REV:21000102T03040{seconds}Z\r\nEND:VCARD\r\n"
        ));
        Ok(Card {
            href: format!("/carddav/gal/u{user}.vcf"),
            name: name.into(),
            tag: format!("\"u{user}-410254224{seconds}000000\""),
            body,
        })
    }
}
