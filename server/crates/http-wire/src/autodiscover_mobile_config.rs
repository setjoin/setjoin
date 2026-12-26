//! Unsigned Apple Mail configuration profiles. The caller authorizes the mailbox,
//! supplies trusted public services and delivers the profile over HTTPS. This
//! builder neither resolves hosts nor verifies service availability or certificates.
//! Authentication is interactive on the device.
#![forbid(unsafe_code)]

use crate::xml_escape;

pub const CONTENT_TYPE: &str = "application/x-apple-aspen-config";
pub const MAX_PROFILE_BYTES: usize = 8 * 1024;
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;
const MAX_HOST_BYTES: usize = 253;
const MAX_URL_BYTES: usize = 320;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    InvalidDisplayName,
    InvalidEmail,
    InvalidEndpoint,
    InvalidUuid,
}

/// Select one native account. Exchange URLs must name the standard HTTPS
/// service on port 443. Mail takes bare DNS names for implicit TLS only.
#[derive(Clone, Copy)]
pub enum Account<'a> {
    ActiveSync {
        url: &'a str,
    },
    ExchangeWebServices {
        url: &'a str,
    },
    ImapSmtp {
        imap_host: &'a str,
        smtp_host: &'a str,
    },
}

/// Supply distinct, stable UUIDs in network byte order as integers. Reuse
/// them only for updates to the same profile and account. The mailbox is
/// also the login name. No credential or certificate override is accepted.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub profile_uuid: u128,
    pub account_uuid: u128,
    pub email: &'a str,
    pub display_name: &'a str,
    pub account: Account<'a>,
}

fn uuid_text(id: u128) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
        id >> 96,
        (id >> 80) & 0xffff,
        (id >> 64) & 0xffff,
        (id >> 48) & 0xffff,
        id & 0xffff_ffff_ffff
    )
}

// Match the offline Autodiscover scope, including its exclusion of numeric
// final labels (legacy IPv4 spellings). Input is already ASCII-lowercased.
fn dns_name(name: &str) -> bool {
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            last,
            "internal" | "local" | "localdomain" | "lan" | "arpa" | "onion"
        )
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn mailbox_domain(email: &str) -> Result<String, Error> {
    if email.len() > 254 {
        return Err(Error::TooLarge);
    }
    let (local, domain) = email.split_once('@').ok_or(Error::InvalidEmail)?;
    let domain = domain.to_ascii_lowercase();
    if !dns_name(&domain)
        || local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&b))
        })
    {
        return Err(Error::InvalidEmail);
    }
    Ok(domain)
}

fn service_host(host: &str, domain: &str) -> Result<String, Error> {
    if host.len() > MAX_HOST_BYTES {
        return Err(Error::TooLarge);
    }
    let host = host.to_ascii_lowercase();
    if !dns_name(&host)
        || !(host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.')))
    {
        return Err(Error::InvalidEndpoint);
    }
    Ok(host)
}

// Apple takes a host and SSL flag. Never silently discard a nonstandard
// path, port, userinfo, query or fragment when converting the URL.
fn exchange_host(url: &str, domain: &str, path: &str) -> Result<String, Error> {
    if url.len() > MAX_URL_BYTES {
        return Err(Error::TooLarge);
    }
    let (scheme, rest) = url.split_once("://").ok_or(Error::InvalidEndpoint)?;
    let (authority, service) = rest.split_once('/').ok_or(Error::InvalidEndpoint)?;
    if !scheme.eq_ignore_ascii_case("https") || !service.eq_ignore_ascii_case(path) {
        return Err(Error::InvalidEndpoint);
    }
    service_host(authority.strip_suffix(":443").unwrap_or(authority), domain)
}

/// Build a UTF-8 plist with one account for iOS ActiveSync, macOS EWS or
/// IMAP and SMTP on either platform. Hosts must equal the mailbox domain
/// or be its DNS descendants. Supply raw text, never pre-escaped XML.
pub fn build_mobile_config(settings: &Settings<'_>) -> Result<String, Error> {
    let name = settings.display_name;
    if name.len() > MAX_DISPLAY_NAME_BYTES {
        return Err(Error::TooLarge);
    }
    if name.trim().is_empty()
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return Err(Error::InvalidDisplayName);
    }
    if settings.profile_uuid == 0
        || settings.account_uuid == 0
        || settings.profile_uuid == settings.account_uuid
    {
        return Err(Error::InvalidUuid);
    }
    let domain = mailbox_domain(settings.email)?;
    let email = xml_escape(settings.email);
    let name = xml_escape(name);
    let profile_uuid = uuid_text(settings.profile_uuid);
    let account_uuid = uuid_text(settings.account_uuid);

    // Fixed templates bound the number of copies of each escaped field.
    // The DNS grammar excludes all XML metacharacters.
    let (kind, fields) = match settings.account {
        Account::ActiveSync { url } => {
            let host = exchange_host(url, &domain, "Microsoft-Server-ActiveSync")?;
            (
                "com.apple.eas.account",
                format!(
                    r#"<key>Host</key><string>{host}</string>
<key>SSL</key><true/>
<key>UserName</key><string>{email}</string>"#
                ),
            )
        }
        Account::ExchangeWebServices { url } => {
            let host = exchange_host(url, &domain, "EWS/Exchange.asmx")?;
            (
                "com.apple.ews.account",
                format!(
                    r#"<key>Host</key><string>{host}</string>
<key>Port</key><integer>443</integer>
<key>SSL</key><true/>
<key>ExternalHost</key><string>{host}</string>
<key>ExternalPort</key><integer>443</integer>
<key>ExternalSSL</key><true/>
<key>UserName</key><string>{email}</string>"#
                ),
            )
        }
        Account::ImapSmtp {
            imap_host,
            smtp_host,
        } => {
            let imap = service_host(imap_host, &domain)?;
            let smtp = service_host(smtp_host, &domain)?;
            (
                "com.apple.mail.managed",
                format!(
                    r#"<key>EmailAccountType</key><string>EmailTypeIMAP</string>
<key>EmailAccountName</key><string>{name}</string>
<key>EmailAccountDescription</key><string>{email}</string>
<key>IncomingMailServerHostName</key><string>{imap}</string>
<key>IncomingMailServerPortNumber</key><integer>993</integer>
<key>IncomingMailServerUseSSL</key><true/>
<key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>IncomingMailServerUsername</key><string>{email}</string>
<key>OutgoingMailServerHostName</key><string>{smtp}</string>
<key>OutgoingMailServerPortNumber</key><integer>465</integer>
<key>OutgoingMailServerUseSSL</key><true/>
<key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>OutgoingMailServerUsername</key><string>{email}</string>"#
                ),
            )
        }
    };

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.setjoin.mail.{profile_uuid}</string>
<key>PayloadUUID</key><string>{profile_uuid}</string>
<key>PayloadDisplayName</key><string>Setjoin Mail ({email})</string>
<key>PayloadContent</key>
<array>
<dict>
<key>PayloadType</key><string>{kind}</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.setjoin.mail.{profile_uuid}.account</string>
<key>PayloadUUID</key><string>{account_uuid}</string>
<key>PayloadDisplayName</key><string>{name}</string>
<key>EmailAddress</key><string>{email}</string>
{fields}
</dict>
</array>
</dict>
</plist>
"#
    );
    if xml.len() > MAX_PROFILE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EAS: Account<'static> = Account::ActiveSync {
        url: "https://Mail.Example.org:443/Microsoft-Server-ActiveSync",
    };
    const EWS: Account<'static> = Account::ExchangeWebServices {
        url: "https://example.org/EWS/Exchange.asmx",
    };
    const MAIL: Account<'static> = Account::ImapSmtp {
        imap_host: "imap.example.org",
        smtp_host: "smtp.example.org",
    };

    fn settings(account: Account<'_>) -> Settings<'_> {
        Settings {
            profile_uuid: 0x01234567_89ab_4cde_8123_456789abcdef,
            account_uuid: 0x00112233_4455_4677_8899_aabbccddeeff,
            email: "Sam&Co@Example.org",
            display_name: "Sam",
            account,
        }
    }

    #[test]
    fn stable_profile_with_one_account_and_no_secret_or_trust_settings() {
        for account in [EAS, EWS, MAIL] {
            let s = settings(account);
            let xml = build_mobile_config(&s).unwrap();
            assert_eq!(build_mobile_config(&s).unwrap(), xml);
            assert!(xml.starts_with(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n"
            ));
            assert!(xml.ends_with("</dict>\n</array>\n</dict>\n</plist>\n"));
            assert!(xml.contains("<key>PayloadType</key><string>Configuration</string>"));
            assert!(xml.contains("<key>PayloadContent</key>\n<array>\n<dict>"));
            assert_eq!(xml.matches("<key>PayloadType</key>").count(), 2);
            assert_eq!(
                xml.matches("<key>PayloadVersion</key><integer>1</integer>")
                    .count(),
                2
            );
            for uuid in [
                "01234567-89AB-4CDE-8123-456789ABCDEF",
                "00112233-4455-4677-8899-AABBCCDDEEFF",
            ] {
                assert!(xml.contains(&format!("<key>PayloadUUID</key><string>{uuid}</string>")));
            }
            assert!(!xml.contains("http://"));
            assert!(!xml.contains("<false/>"));
            assert!(!xml.contains('\r'));
            for key in xml.split("<key>").skip(1) {
                let (key, _) = key.split_once("</key>").unwrap();
                for forbidden in [
                    "password",
                    "token",
                    "secret",
                    "certificate",
                    "trust",
                    "allow",
                ] {
                    assert!(!key.to_ascii_lowercase().contains(forbidden));
                }
            }
        }
    }

    #[test]
    fn exchange_payloads_use_https_hosts_and_the_mailbox_login() {
        for (account, kind, host) in [
            (EAS, "com.apple.eas.account", "mail.example.org"),
            (EWS, "com.apple.ews.account", "example.org"),
        ] {
            let xml = build_mobile_config(&settings(account)).unwrap();
            assert!(xml.contains(&format!("<key>PayloadType</key><string>{kind}</string>")));
            assert!(xml.contains(&format!("<key>Host</key><string>{host}</string>")));
            assert!(xml.contains("<key>SSL</key><true/>"));
            assert!(xml.contains("<key>UserName</key><string>Sam&amp;Co@Example.org</string>"));
            assert!(!xml.contains("://"));
            assert!(!xml.contains("MailServer"));
        }
        let ews = build_mobile_config(&settings(EWS)).unwrap();
        assert!(ews.contains("<key>Port</key><integer>443</integer>"));
        assert!(ews.contains("<key>ExternalHost</key><string>example.org</string>"));
        assert!(ews.contains("<key>ExternalPort</key><integer>443</integer>"));
        assert!(ews.contains("<key>ExternalSSL</key><true/>"));
    }

    #[test]
    fn mail_uses_implicit_tls_and_interactive_authentication_in_both_directions() {
        let xml = build_mobile_config(&settings(MAIL)).unwrap();
        assert!(xml.contains("<key>PayloadType</key><string>com.apple.mail.managed</string>"));
        assert!(xml.contains("<key>EmailAccountType</key><string>EmailTypeIMAP</string>"));
        for (side, host, port) in [
            ("Incoming", "imap.example.org", 993),
            ("Outgoing", "smtp.example.org", 465),
        ] {
            for field in [
                format!("HostName</key><string>{host}</string>"),
                format!("PortNumber</key><integer>{port}</integer>"),
                "UseSSL</key><true/>".to_owned(),
                "Username</key><string>Sam&amp;Co@Example.org</string>".to_owned(),
                "Authentication</key><string>EmailAuthPassword</string>".to_owned(),
            ] {
                assert!(xml.contains(&format!("<key>{side}MailServer{field}")));
            }
        }
    }

    #[test]
    fn escapes_text_once_without_injecting_keys() {
        for account in [EAS, EWS, MAIL] {
            let xml = build_mobile_config(&Settings {
                display_name: "Zoë </string><key>Extra</key> \"&amp;\" 'A'",
                email: "Sam&'Co@example.org",
                ..settings(account)
            })
            .unwrap();
            assert!(xml.contains(
                "Zoë &lt;/string&gt;&lt;key&gt;Extra&lt;/key&gt; &#34;&amp;amp;&#34; &#39;A&#39;"
            ));
            assert!(!xml.contains("<key>Extra</key>"));
            assert!(
                xml.contains("<key>EmailAddress</key><string>Sam&amp;&#39;Co@example.org</string>")
            );
            assert!(!xml.contains("Sam&'Co"));
        }
    }

    #[test]
    fn rejects_controls_instead_of_normalizing_or_replacing_them() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{fffe}', '\u{ffff}'])
        {
            let s = Settings {
                display_name: &format!("A{c}B"),
                ..settings(MAIL)
            };
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidDisplayName));
        }
        for display_name in ["", "   "] {
            let s = Settings {
                display_name,
                ..settings(EAS)
            };
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidDisplayName));
        }
    }

    #[test]
    fn refuses_ambiguous_mailboxes_and_unusable_identifiers() {
        for email in [
            "no-domain",
            "@example.org",
            "a@b@example.org",
            "a..b@example.org",
            "a@example.org\n",
            "a b@example.org",
            "a@host.local",
            "a@host.123",
            "a@-example.org",
            "a@example.org.",
            "a:b@example.org",
            &format!("{}@example.org", "a".repeat(65)),
        ] {
            let s = Settings {
                email,
                ..settings(MAIL)
            };
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidEmail));
        }
        for (profile_uuid, account_uuid) in [(0, 1), (1, 0), (1, 1)] {
            let s = Settings {
                profile_uuid,
                account_uuid,
                ..settings(EAS)
            };
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidUuid));
        }
    }

    #[test]
    fn refuses_downgrades_or_lossy_url_conversions() {
        for url in [
            "http://example.org/Microsoft-Server-ActiveSync",
            "https://example.org:80/Microsoft-Server-ActiveSync",
            "https://user@example.org/Microsoft-Server-ActiveSync",
            "https://example.org/Microsoft-Server-ActiveSync?q",
            "https://example.org/Microsoft-Server-ActiveSync#fragment",
            "https://example.org/Microsoft-Server-ActiveSync\r",
            "https://example.org/%4dicrosoft-Server-ActiveSync",
            "https://example.org/EWS/Exchange.asmx",
            "https://example.org/",
            "https://example.org.evil.example/Microsoft-Server-ActiveSync",
        ] {
            let s = settings(Account::ActiveSync { url });
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidEndpoint));
        }
        for url in [
            "http://example.org/EWS/Exchange.asmx",
            "https://example.org:8443/EWS/Exchange.asmx",
            "https://example.org/Microsoft-Server-ActiveSync",
            "https://example.org/EWS/Exchange.asmx?query",
        ] {
            let s = settings(Account::ExchangeWebServices { url });
            assert_eq!(build_mobile_config(&s), Err(Error::InvalidEndpoint));
        }
    }

    #[test]
    fn validates_both_mail_hosts_as_scoped_dns_names_only() {
        for bad in [
            "",
            "localhost",
            "notexample.org",
            "example.org.evil.example",
            "192.0.2.1",
            "[::1]",
            "mail..example.org",
            "mail\\example.org",
            "mail.example.org:143",
            "smtp.example.org:587",
            "user@example.org",
            "https://example.org",
            "imap\texample.org",
            "smtp.example.org/",
            "smtp.example.org&",
            &format!("{}.example.org", "a".repeat(64)),
        ] {
            for (imap_host, smtp_host) in [(bad, "example.org"), ("example.org", bad)] {
                let s = settings(Account::ImapSmtp {
                    imap_host,
                    smtp_host,
                });
                assert_eq!(build_mobile_config(&s), Err(Error::InvalidEndpoint));
            }
        }
    }

    #[test]
    fn bounds_inputs_before_escaping_and_fits_maximal_fields() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{}.org", "a".repeat(57));
        let email = format!("{}@{domain}", "&".repeat(64));
        assert_eq!(email.len(), 254);
        let host = format!("{label}.{domain}");
        assert_eq!(host.len(), MAX_HOST_BYTES);
        let s = Settings {
            display_name: &"'".repeat(MAX_DISPLAY_NAME_BYTES),
            email: &email,
            ..settings(Account::ImapSmtp {
                imap_host: &host,
                smtp_host: &host,
            })
        };
        assert!(build_mobile_config(&s).unwrap().len() <= MAX_PROFILE_BYTES);
        for large in [
            Settings {
                display_name: &"é".repeat(129),
                ..s
            },
            Settings {
                email: &format!("x{email}"),
                ..s
            },
            settings(Account::ActiveSync {
                url: &"x".repeat(MAX_URL_BYTES + 1),
            }),
            settings(Account::ImapSmtp {
                imap_host: &format!("x{host}"),
                smtp_host: "example.org",
            }),
        ] {
            assert_eq!(build_mobile_config(&large), Err(Error::TooLarge));
        }
    }
}
