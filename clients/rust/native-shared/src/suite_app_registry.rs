//! ARCH-048 Scheme B names and native suite item links (#1936, #1526).
//!
//! Registry membership identifies a destination only. The host must still
//! check the active account, enabled features and live access to the item.

#![forbid(unsafe_code)]

/// The lowercase link authority and the exact English binding name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Destination {
    pub id: &'static str,
    pub name: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteApp {
    pub destination: Destination,
    pub formal_zh: &'static str,
    pub short_zh: &'static str,
}

const fn product(
    id: &'static str,
    name: &'static str,
    formal_zh: &'static str,
    short_zh: &'static str,
) -> SuiteApp {
    SuiteApp {
        destination: Destination { id, name },
        formal_zh,
        short_zh,
    }
}

/// Frozen presentation order and labels shared with Webmail's suiteApps.
pub const SUITE_APPS: [SuiteApp; 10] = [
    product("mail", "MailSet", "合集邮件", "邮件"),
    product("word", "WordSet", "合集文档", "文档"),
    product("grid", "GridSet", "合集表格", "表格"),
    product("slide", "SlideSet", "合集演示", "演示"),
    product("pdf", "PdfSet", "合集 PDF", "PDF"),
    product("note", "NoteSet", "合集笔记", "笔记"),
    product("drive", "DriveSet", "合集云盘", "云盘"),
    product("meet", "MeetSet", "合集会议", "会议"),
    product("migrate", "MigrateSet", "合集迁移", "迁移"),
    product("flow", "FlowSet", "合集流程", "流程"),
];

/// Native bindings outside the ten products. Approvals retains its own
/// identity even though FlowSet uses the approvals capability in Webmail.
pub const ADDITIONAL_DESTINATIONS: [Destination; 3] = [
    Destination {
        id: "calendar",
        name: "Calendar",
    },
    Destination {
        id: "chat",
        name: "Chat",
    },
    Destination {
        id: "approvals",
        name: "Approvals",
    },
];

fn destinations() -> impl Iterator<Item = Destination> {
    SUITE_APPS
        .iter()
        .map(|app| app.destination)
        .chain(ADDITIONAL_DESTINATIONS)
}

/// Match only a registered English name, with exact case and no aliases.
pub fn lookup_by_name(name: &str) -> Option<Destination> {
    destinations().find(|destination| destination.name == name)
}

const SCHEME: &str = "setjoin://";
// Match the server's SuiteRef opaque item key contract.
const MAX_ITEM_ID_BYTES: usize = 128;
const MAX_LINK_BYTES: usize = SCHEME.len() + "approvals/".len() + MAX_ITEM_ID_BYTES;

/// A parsed target. Keep opaque identifiers out of diagnostic output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeepLink<'a> {
    pub destination: Destination,
    pub item_id: &'a str,
}

/// Validate the original `setjoin://<id>/<item-id>` bytes before URL normalization.
/// The single case-sensitive item ID permits only ASCII letters, digits, '-' and '_'.
/// No decoding, redirects, query parameters or fragments are supported.
pub fn validate_deep_link(raw: &str) -> Option<DeepLink<'_>> {
    if raw.len() > MAX_LINK_BYTES {
        return None;
    }
    let (id, item_id) = raw.strip_prefix(SCHEME)?.split_once('/')?;
    let destination = destinations().find(|destination| destination.id == id)?;
    if !(1..=MAX_ITEM_ID_BYTES).contains(&item_id.len())
        || !item_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    Some(DeepLink {
        destination,
        item_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_b_order_and_labels_are_frozen() {
        assert_eq!(
            SUITE_APPS.map(|app| (
                app.destination.id,
                app.destination.name,
                app.formal_zh,
                app.short_zh
            )),
            [
                ("mail", "MailSet", "合集邮件", "邮件"),
                ("word", "WordSet", "合集文档", "文档"),
                ("grid", "GridSet", "合集表格", "表格"),
                ("slide", "SlideSet", "合集演示", "演示"),
                ("pdf", "PdfSet", "合集 PDF", "PDF"),
                ("note", "NoteSet", "合集笔记", "笔记"),
                ("drive", "DriveSet", "合集云盘", "云盘"),
                ("meet", "MeetSet", "合集会议", "会议"),
                ("migrate", "MigrateSet", "合集迁移", "迁移"),
                ("flow", "FlowSet", "合集流程", "流程"),
            ]
        );
        assert_eq!(
            ADDITIONAL_DESTINATIONS.map(|dest| (dest.id, dest.name)),
            [
                ("calendar", "Calendar"),
                ("chat", "Chat"),
                ("approvals", "Approvals"),
            ]
        );
    }

    #[test]
    fn every_exact_name_and_link_resolves_to_the_same_destination() {
        for dest in destinations() {
            assert_eq!(lookup_by_name(dest.name), Some(dest));
            assert_eq!(lookup_by_name(dest.id), None);
            let raw = format!("setjoin://{}/Ab_9-z", dest.id);
            assert_eq!(
                validate_deep_link(&raw).map(|link| (link.destination, link.item_id)),
                Some((dest, "Ab_9-z"))
            );
            assert!(validate_deep_link(&format!("setjoin://{}/x", dest.name)).is_none());
        }
    }

    #[test]
    fn native_binding_names_never_gain_a_product_suffix() {
        for dest in ADDITIONAL_DESTINATIONS {
            assert_eq!(lookup_by_name(&format!("{}Set", dest.name)), None);
            assert!(validate_deep_link(&format!("setjoin://{}set/x", dest.id)).is_none());
        }
    }

    #[test]
    fn rejects_unknown_and_normalized_names() {
        for name in [
            "",
            "Mail",
            "mailset",
            "PDFSet",
            " Chat",
            "Calendar ",
            "Chat\n",
            "NoteSet\0",
            "DriveSet/Chat",
            "Ｃhat",
            "合集邮件",
            "Unknown",
        ] {
            assert_eq!(lookup_by_name(name), None);
        }
    }

    #[test]
    fn item_limits_are_lossless_and_independent_of_authority_length() {
        for id in ["pdf", "approvals"] {
            for key in ["1".to_owned(), "Z".repeat(128)] {
                let raw = format!("setjoin://{id}/{key}");
                assert_eq!(
                    validate_deep_link(&raw).map(|link| link.item_id),
                    Some(key.as_str())
                );
            }
            for length in [0, 129, 100_000] {
                let raw = format!("setjoin://{id}/{}", "A".repeat(length));
                assert!(validate_deep_link(&raw).is_none());
            }
        }
    }

    #[test]
    fn rejects_foreign_schemes_and_ambiguous_authorities() {
        for raw in [
            "",
            "mail/x",
            "/mail/x",
            "//mail/x",
            "http://mail/x",
            "https://mail/x",
            "file:///mail/x",
            "javascript:mail/x",
            "data:text/plain,mail/x",
            "SETJOIN://mail/x",
            " setjoin://mail/x",
            "setjoin:/mail/x",
            "setjoin:///x",
            "setjoin://mail",
            "setjoin://unknown/x",
            "setjoin://app/x",
            "setjoin://account/x",
            "setjoin://mail.example/x",
            "setjoin://mail./x",
            "setjoin://mail:443/x",
            "setjoin://@mail/x",
            "setjoin://mail@chat/x",
            "setjoin://%6dail/x",
            "setjoin://ma\til/x",
            "setjoin://ma\u{200b}il/x",
        ] {
            assert!(validate_deep_link(raw).is_none(), "{raw:?}");
        }
    }

    #[test]
    fn rejects_traversal_encoding_and_extra_url_components() {
        for path in [
            ".",
            "..",
            "../chat/x",
            "x/../y",
            "./x",
            "x/",
            "/x",
            "//chat/x",
            "a/b",
            r"..\x",
            r"a\b",
            "%2e%2E",
            "%252e%252e",
            "%2F",
            "a%5Cb",
            "%41",
            "%00",
            "x?next=https://example.org",
            "x#part",
            "https://example.org",
            "x;v=1",
            "x y",
            "x\n",
            "\0x",
            "x\u{202e}",
            "x\u{ff0f}y",
            "é",
        ] {
            let raw = format!("setjoin://drive/{path}");
            assert!(validate_deep_link(&raw).is_none(), "{path:?}");
        }
    }
}
