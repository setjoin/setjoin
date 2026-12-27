//! Single-store ActiveSync Search over WBXML. The caller authenticates the
//! viewer, authorizes mailbox collections and document links, and executes the
//! decoded query. A LinkId grants no access and must never trigger a blind fetch.
//!
//! Supply the viewer's current tenant and address book policy from trusted
//! server state. Apply both predicates and exclude hidden entries in directory
//! lookups. The encoder repeats these checks before counting or paging matches.
#![forbid(unsafe_code)]

use crate::wbxml::{self, Document, Element, Node};

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_QUERY_BYTES: usize = 1024;
pub const MAX_QUERY_DEPTH: usize = 8;
pub const MAX_QUERY_NODES: usize = 64;
pub const MAX_WINDOW: u32 = 100;
pub const MAX_FIELD_BYTES: usize = 2048;

// MS-ASWBXML (page, token). Page switches persist across element boundaries.
type Tag = (u8, u8);
const CLASS: Tag = (0, 0x10);
const COLLECTION_ID: Tag = (0, 0x12);
const SUBJECT: Tag = (2, 0x14);
const SEARCH: Tag = (15, 0x05);
const STORE: Tag = (15, 0x07);
const NAME: Tag = (15, 0x08);
const QUERY: Tag = (15, 0x09);
const OPTIONS: Tag = (15, 0x0a);
const RANGE: Tag = (15, 0x0b);
const STATUS: Tag = (15, 0x0c);
const RESPONSE: Tag = (15, 0x0d);
const RESULT: Tag = (15, 0x0e);
const PROPERTIES: Tag = (15, 0x0f);
const TOTAL: Tag = (15, 0x10);
const EQUAL_TO: Tag = (15, 0x11);
const VALUE: Tag = (15, 0x12);
const AND: Tag = (15, 0x17);
const OR: Tag = (15, 0x18);
const FREE_TEXT: Tag = (15, 0x19);
const LONG_ID: Tag = (15, 0x1b);
const GAL_DISPLAY_NAME: Tag = (16, 0x05);
const GAL_EMAIL_ADDRESS: Tag = (16, 0x0f);
const LINK_ID: Tag = (19, 0x05);
const DOCUMENT_DISPLAY_NAME: Tag = (19, 0x06);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Wbxml(wbxml::Error),
    RequestTooLarge,
    InvalidRequest,
    UnsupportedStore,
    InvalidRange,
    InvalidQuery,
    QueryTooLarge,
    QueryTooDeep,
    InvalidScope,
    InvalidResults,
    InvalidText,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GalScope {
    pub tenant_id: i64,
    pub abp_id: i64,
}

impl GalScope {
    fn valid(&self) -> bool {
        self.tenant_id > 0 && self.abp_id > 0
    }

    pub fn allows(self, entry: &GalEntry<'_>) -> bool {
        self.valid()
            && !entry.hidden
            && entry.tenant_id == self.tenant_id
            && entry.abp_id == self.abp_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchRange {
    pub start: u32,
    pub end: u32,
}

impl SearchRange {
    /// Both ends are inclusive and within 0..=99.
    pub fn parse(value: &str) -> Result<Self, Error> {
        fn index(s: &str) -> Result<u32, Error> {
            if !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                return Err(Error::InvalidRange);
            }
            s.parse().map_err(|_| Error::InvalidRange)
        }
        if value.len() > "99-99".len() {
            return Err(Error::InvalidRange);
        }
        let (start, end) = value.split_once('-').ok_or(Error::InvalidRange)?;
        let (start, end) = (index(start)?, index(end)?);
        if start > end || end >= MAX_WINDOW {
            return Err(Error::InvalidRange);
        }
        Ok(Self { start, end })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MailboxQuery<'a> {
    And(Vec<Self>),
    Or(Vec<Self>),
    Email,
    CollectionId(&'a str),
    FreeText(&'a str),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Query<'a> {
    Mailbox(MailboxQuery<'a>),
    Gal { scope: GalScope, text: &'a str },
    DocumentLibrary { link_id: &'a str },
}

/// Only decoding can bind a query and a validated range to a response.
#[derive(Debug, Eq, PartialEq)]
pub struct SearchRequest<'a> {
    query: Query<'a>,
    range: SearchRange,
}

fn children<'d, 'a>(node: &'d Node<'a>, expected: Tag) -> Result<&'d [Node<'a>], Error> {
    match node {
        Node::Element(e) if (e.page, e.tag) == expected => Ok(&e.children),
        _ => Err(Error::InvalidRequest),
    }
}

fn check_text(text: &str) -> Result<&str, Error> {
    if text.trim().is_empty() || text.contains(char::is_control) {
        return Err(Error::InvalidText);
    }
    Ok(text)
}

fn text<'a>(doc: &Document<'a>, nodes: &[Node<'a>]) -> Result<&'a str, Error> {
    match nodes {
        [Node::Text(s)] => check_text(s),
        [Node::TableString(offset)] => check_text(doc.table_string(*offset).map_err(Error::Wbxml)?),
        _ => Err(Error::InvalidRequest),
    }
}

// Charge resolved UTF-8 bytes across all branches, including repeated STR_Ts.
struct Budget {
    bytes: usize,
    nodes: usize,
}

impl Budget {
    fn term<'a>(&mut self, doc: &Document<'a>, nodes: &[Node<'a>]) -> Result<&'a str, Error> {
        let term = text(doc, nodes)?;
        self.bytes = self
            .bytes
            .checked_sub(term.len())
            .ok_or(Error::QueryTooLarge)?;
        Ok(term)
    }

    fn mailbox<'a>(
        &mut self,
        doc: &Document<'a>,
        node: &Node<'a>,
        remaining_depth: usize,
    ) -> Result<MailboxQuery<'a>, Error> {
        let depth = remaining_depth.checked_sub(1).ok_or(Error::QueryTooDeep)?;
        self.nodes = self.nodes.checked_sub(1).ok_or(Error::QueryTooLarge)?;
        let Node::Element(e) = node else {
            return Err(Error::InvalidQuery);
        };
        let tag = (e.page, e.tag);
        match tag {
            AND | OR => {
                if e.children.is_empty() {
                    return Err(Error::InvalidQuery);
                }
                if e.children.len() > self.nodes {
                    return Err(Error::QueryTooLarge);
                }
                let terms = e
                    .children
                    .iter()
                    .map(|child| self.mailbox(doc, child, depth))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(if tag == AND {
                    MailboxQuery::And(terms)
                } else {
                    MailboxQuery::Or(terms)
                })
            }
            CLASS if self.term(doc, &e.children)? == "Email" => Ok(MailboxQuery::Email),
            COLLECTION_ID => Ok(MailboxQuery::CollectionId(self.term(doc, &e.children)?)),
            FREE_TEXT => Ok(MailboxQuery::FreeText(self.term(doc, &e.children)?)),
            _ => Err(Error::InvalidQuery),
        }
    }
}

/// Decode one complete Search/Store with Name, Query and Options/Range.
/// GAL accepts plain text, Mailbox accepts an Email expression and
/// DocumentLibrary requires EqualTo over an empty LinkId and a Value.
pub fn decode(bytes: &[u8], viewer: Option<GalScope>) -> Result<SearchRequest<'_>, Error> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(Error::RequestTooLarge);
    }
    let doc = wbxml::decode(bytes).map_err(Error::Wbxml)?;
    if (doc.root.page, doc.root.tag) != SEARCH {
        return Err(Error::InvalidRequest);
    }
    let [store] = doc.root.children.as_slice() else {
        return Err(Error::InvalidRequest);
    };
    let [name, query, options] = children(store, STORE)? else {
        return Err(Error::InvalidRequest);
    };
    let name = text(&doc, children(name, NAME)?)?;
    let terms = children(query, QUERY)?;
    let [range] = children(options, OPTIONS)? else {
        return Err(Error::InvalidRange);
    };
    let range = SearchRange::parse(text(&doc, children(range, RANGE)?)?)?;
    let mut budget = Budget {
        bytes: MAX_QUERY_BYTES,
        nodes: MAX_QUERY_NODES,
    };
    let query = if name.eq_ignore_ascii_case("GAL") {
        let scope = viewer.filter(GalScope::valid).ok_or(Error::InvalidScope)?;
        Query::Gal {
            scope,
            text: budget.term(&doc, terms)?,
        }
    } else if name.eq_ignore_ascii_case("Mailbox") {
        let [expr] = terms else {
            return Err(Error::InvalidQuery);
        };
        Query::Mailbox(budget.mailbox(&doc, expr, MAX_QUERY_DEPTH)?)
    } else if name.eq_ignore_ascii_case("DocumentLibrary") {
        let [expr] = terms else {
            return Err(Error::InvalidQuery);
        };
        let [link, value] = children(expr, EQUAL_TO)? else {
            return Err(Error::InvalidQuery);
        };
        if !children(link, LINK_ID)?.is_empty() {
            return Err(Error::InvalidQuery);
        }
        Query::DocumentLibrary {
            link_id: budget.term(&doc, children(value, VALUE)?)?,
        }
    } else {
        return Err(Error::UnsupportedStore);
    };
    Ok(SearchRequest { query, range })
}

#[derive(Clone, Copy)]
pub struct GalEntry<'a> {
    pub tenant_id: i64,
    pub abp_id: i64,
    pub hidden: bool,
    pub display_name: &'a str,
    pub email_address: &'a str,
}

#[derive(Clone, Copy)]
pub struct MailboxEntry<'a> {
    pub collection_id: &'a str,
    pub long_id: &'a str,
    pub subject: &'a str,
}

#[derive(Clone, Copy)]
pub struct DocumentEntry<'a> {
    pub link_id: &'a str,
    pub display_name: &'a str,
}

/// Complete ordered matches, before pagination. Mailbox and document rows
/// must already be authorized. GAL metadata must come from the directory.
pub enum Matches<'a> {
    Gal(&'a [GalEntry<'a>]),
    Mailbox(&'a [MailboxEntry<'a>]),
    DocumentLibrary(&'a [DocumentEntry<'a>]),
}

fn node((page, tag): Tag, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}

fn value(tag: Tag, text: &str) -> Node<'_> {
    node(tag, vec![Node::Text(text)])
}

fn field(tag: Tag, text: &str) -> Result<Node<'_>, Error> {
    if text.len() > MAX_FIELD_BYTES {
        return Err(Error::InvalidResults);
    }
    if tag == SUBJECT && text.trim().is_empty() {
        return Ok(node(SUBJECT, vec![]));
    }
    Ok(value(tag, check_text(text)?))
}

impl<'a> SearchRequest<'a> {
    pub fn query(&self) -> &Query<'a> {
        &self.query
    }

    pub fn range(&self) -> SearchRange {
        self.range
    }

    /// No caller-provided totals, arbitrary properties or unscoped GAL results.
    pub fn encode_response(&self, matches: Matches<'_>) -> Result<Vec<u8>, Error> {
        match (&self.query, matches) {
            (Query::Gal { scope, .. }, Matches::Gal(entries)) => {
                let visible = entries.iter().filter(|entry| scope.allows(entry));
                self.page(visible, |entry| {
                    Ok(vec![node(
                        PROPERTIES,
                        vec![
                            field(GAL_DISPLAY_NAME, entry.display_name)?,
                            field(GAL_EMAIL_ADDRESS, entry.email_address)?,
                        ],
                    )])
                })
            }
            (Query::Mailbox(_), Matches::Mailbox(entries)) => self.page(entries.iter(), |entry| {
                let subject = field(SUBJECT, entry.subject)?;
                Ok(vec![
                    value(CLASS, "Email"),
                    field(LONG_ID, entry.long_id)?,
                    field(COLLECTION_ID, entry.collection_id)?,
                    node(PROPERTIES, vec![subject]),
                ])
            }),
            (Query::DocumentLibrary { .. }, Matches::DocumentLibrary(entries)) => {
                self.page(entries.iter(), |entry| {
                    Ok(vec![node(
                        PROPERTIES,
                        vec![
                            field(LINK_ID, entry.link_id)?,
                            field(DOCUMENT_DISPLAY_NAME, entry.display_name)?,
                        ],
                    )])
                })
            }
            _ => Err(Error::InvalidResults),
        }
    }

    fn page<'r, T>(
        &self,
        entries: impl Iterator<Item = T>,
        render: impl Fn(T) -> Result<Vec<Node<'r>>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let SearchRange { start, end } = self.range;
        let mut store = vec![value(STATUS, "1")];
        let mut total = 0_u32;
        let mut last = None;
        for entry in entries {
            if (start..=end).contains(&total) {
                store.push(node(RESULT, render(entry)?));
                last = Some(total);
            }
            total = total.checked_add(1).ok_or(Error::InvalidResults)?;
        }
        let range;
        if let Some(last) = last {
            range = format!("{start}-{last}");
            store.push(value(RANGE, &range));
        } else {
            store.push(node(RESULT, vec![]));
        }
        let total = total.to_string();
        store.push(value(TOTAL, &total));
        wbxml::encode(&Document {
            string_table: "",
            root: Element {
                page: SEARCH.0,
                tag: SEARCH.1,
                children: vec![value(STATUS, "1"), node(RESPONSE, vec![node(STORE, store)])],
            },
        })
        .map_err(Error::Wbxml)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEWER: GalScope = GalScope {
        tenant_id: 7,
        abp_id: 42,
    };
    const ADA: GalEntry<'static> = GalEntry {
        tenant_id: 7,
        abp_id: 42,
        hidden: false,
        display_name: "Ada",
        email_address: "ada@example.org",
    };

    fn request<'a>(
        table: &'a str,
        name: &'a str,
        terms: Vec<Node<'a>>,
        options: Vec<Node<'a>>,
    ) -> Vec<u8> {
        wbxml::encode(&Document {
            string_table: table,
            root: Element {
                page: 15,
                tag: 5,
                children: vec![node(
                    STORE,
                    vec![
                        value(NAME, name),
                        node(QUERY, terms),
                        node(OPTIONS, options),
                    ],
                )],
            },
        })
        .unwrap()
    }

    fn search<'a>(name: &'a str, term: Node<'a>, range: &'a str) -> Vec<u8> {
        request("", name, vec![term], vec![value(RANGE, range)])
    }

    fn assert_response(bytes: &[u8], mut fields: Vec<Node<'_>>) {
        fields.insert(0, value(STATUS, "1"));
        let doc = wbxml::decode(bytes).unwrap();
        assert_eq!(doc.string_table, "");
        assert_eq!(
            Node::Element(doc.root),
            node(
                SEARCH,
                vec![
                    value(STATUS, "1"),
                    node(RESPONSE, vec![node(STORE, fields)]),
                ]
            )
        );
    }

    #[test]
    fn gal_wire_fixture_requires_trusted_scope_and_complete_framing() {
        let wire = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-99\0\x01\x01\x01\x01";
        let req = decode(wire, Some(VIEWER)).unwrap();
        assert_eq!(
            req.query(),
            &Query::Gal {
                scope: VIEWER,
                text: "Ada"
            }
        );
        assert_eq!(req.range(), SearchRange { start: 0, end: 99 });
        for viewer in [
            None,
            Some(GalScope {
                tenant_id: 0,
                ..VIEWER
            }),
            Some(GalScope {
                abp_id: -1,
                ..VIEWER
            }),
        ] {
            assert_eq!(decode(wire, viewer), Err(Error::InvalidScope));
        }
        for len in 0..wire.len() {
            assert!(decode(&wire[..len], Some(VIEWER)).is_err());
        }
        let mut trailing = wire.to_vec();
        trailing.push(1);
        assert_eq!(
            decode(&trailing, Some(VIEWER)),
            Err(Error::Wbxml(wbxml::Error::TrailingData))
        );
        assert_eq!(
            decode(&[0; MAX_REQUEST_BYTES + 1], None),
            Err(Error::RequestTooLarge)
        );
    }

    #[test]
    fn range_is_mandatory_unique_and_bounded_for_every_store() {
        for range in [
            "",
            " ",
            "2",
            "-",
            "0-",
            "-1",
            "0-0-0",
            "01-02",
            "+0-1",
            "0-1 ",
            "2-1",
            "0-100",
            "1-100",
            "100-100",
            "0-4294967296",
            "0-\u{ff19}",
        ] {
            assert_eq!(
                SearchRange::parse(range),
                Err(Error::InvalidRange),
                "{range:?}"
            );
        }
        assert_eq!(
            SearchRange::parse("99-99"),
            Ok(SearchRange { start: 99, end: 99 })
        );
        for (name, term) in [
            ("GAL", Node::Text("A")),
            ("Mailbox", value(FREE_TEXT, "A")),
            (
                "DocumentLibrary",
                node(EQUAL_TO, vec![node(LINK_ID, vec![]), value(VALUE, "A")]),
            ),
        ] {
            for options in [
                vec![],
                vec![value(RANGE, "0-0"), value(RANGE, "0-0")],
                vec![value((0, RANGE.1), "0-0")],
                vec![value(RANGE, "0-100")],
            ] {
                let bytes = request("", name, vec![term.clone()], options);
                assert!(decode(&bytes, Some(VIEWER)).is_err());
            }
        }
    }

    #[test]
    fn invisible_rows_cannot_affect_data_range_count_or_errors() {
        let wire = search("GAL", Node::Text("Ada"), "1-9");
        let req = decode(&wire, Some(VIEWER)).unwrap();
        let second = GalEntry {
            display_name: "Ada <&>",
            email_address: "ada2@example.org",
            ..ADA
        };
        let foreign = GalEntry {
            tenant_id: 9,
            ..ADA
        };
        let other_policy = GalEntry { abp_id: 99, ..ADA };
        let hidden = GalEntry {
            hidden: true,
            display_name: "\0invalid",
            ..ADA
        };
        let encode = |rows: &[GalEntry<'_>]| req.encode_response(Matches::Gal(rows)).unwrap();
        let clean = encode(&[ADA, second]);
        assert_eq!(
            encode(&[foreign, ADA, hidden, other_policy, second, foreign]),
            clean
        );
        assert_response(
            &clean,
            vec![
                node(
                    RESULT,
                    vec![node(
                        PROPERTIES,
                        vec![
                            value((16, 5), "Ada <&>"),
                            value((16, 15), "ada2@example.org"),
                        ],
                    )],
                ),
                value(RANGE, "1-1"),
                value(TOTAL, "2"),
            ],
        );
        let empty = encode(&[hidden, foreign, other_policy]);
        assert_eq!(empty, encode(&[]));
        assert_response(&empty, vec![node(RESULT, vec![]), value(TOTAL, "0")]);
        assert_eq!(
            req.encode_response(Matches::Mailbox(&[])),
            Err(Error::InvalidResults)
        );
    }

    #[test]
    fn result_window_stops_at_100_without_truncating_visible_total() {
        let wire = search("GAL", Node::Text("Ada"), "0-99");
        let bytes = decode(&wire, Some(VIEWER))
            .unwrap()
            .encode_response(Matches::Gal(&[ADA; 101]))
            .unwrap();
        let mut fields = vec![
            node(
                RESULT,
                vec![node(
                    PROPERTIES,
                    vec![
                        value(GAL_DISPLAY_NAME, ADA.display_name),
                        value(GAL_EMAIL_ADDRESS, ADA.email_address),
                    ]
                )]
            );
            100
        ];
        fields.extend([value(RANGE, "0-99"), value(TOTAL, "101")]);
        assert_response(&bytes, fields);
    }

    #[test]
    fn mailbox_preserves_expression_and_encodes_email_properties() {
        let expr = node(
            AND,
            vec![
                value(CLASS, "Email"),
                value(COLLECTION_ID, "inbox"),
                node(
                    OR,
                    vec![value(FREE_TEXT, "alpha"), value(FREE_TEXT, "beta")],
                ),
            ],
        );
        let wire = search("MAILBOX", expr, "0-0");
        let req = decode(&wire, None).unwrap();
        use MailboxQuery::*;
        assert_eq!(
            req.query(),
            &Query::Mailbox(And(vec![
                Email,
                CollectionId("inbox"),
                Or(vec![FreeText("alpha"), FreeText("beta")])
            ]))
        );
        let entry = MailboxEntry {
            collection_id: "inbox",
            long_id: "a",
            subject: "alpha",
        };
        let bytes = req
            .encode_response(Matches::Mailbox(&[entry, entry]))
            .unwrap();
        assert_response(
            &bytes,
            vec![
                node(
                    RESULT,
                    vec![
                        value((0, 0x10), "Email"),
                        value((15, 0x1b), "a"),
                        value((0, 0x12), "inbox"),
                        node(PROPERTIES, vec![value((2, 0x14), "alpha")]),
                    ],
                ),
                value(RANGE, "0-0"),
                value(TOTAL, "2"),
            ],
        );
        let untitled = MailboxEntry {
            subject: "",
            ..entry
        };
        let empty = req.encode_response(Matches::Mailbox(&[untitled])).unwrap();
        for subject in ["   ", "\t \u{2003}"] {
            let blank = MailboxEntry { subject, ..entry };
            assert_eq!(
                req.encode_response(Matches::Mailbox(&[blank])).unwrap(),
                empty
            );
        }
        let oversized = MailboxEntry {
            subject: &" ".repeat(MAX_FIELD_BYTES + 1),
            ..entry
        };
        assert_eq!(
            req.encode_response(Matches::Mailbox(&[oversized])),
            Err(Error::InvalidResults)
        );
        let bad = MailboxEntry {
            subject: "alpha\r",
            ..entry
        };
        assert_eq!(
            req.encode_response(Matches::Mailbox(&[bad])),
            Err(Error::InvalidText)
        );
    }

    #[test]
    fn document_library_requires_link_id_comparison() {
        let link = "https://example.org/docs";
        let expr = node(EQUAL_TO, vec![node(LINK_ID, vec![]), value(VALUE, link)]);
        let wire = search("DocumentLibrary", expr, "0-1");
        let req = decode(&wire, None).unwrap();
        assert_eq!(req.query(), &Query::DocumentLibrary { link_id: link });
        let entry = DocumentEntry {
            link_id: link,
            display_name: "Docs",
        };
        let bytes = req
            .encode_response(Matches::DocumentLibrary(&[entry]))
            .unwrap();
        assert_response(
            &bytes,
            vec![
                node(
                    RESULT,
                    vec![node(
                        PROPERTIES,
                        vec![value((19, 5), link), value((19, 6), "Docs")],
                    )],
                ),
                value(RANGE, "0-0"),
                value(TOTAL, "1"),
            ],
        );
        for term in [
            Node::Text(link),
            value(FREE_TEXT, link),
            node(EQUAL_TO, vec![value(LINK_ID, "extra"), value(VALUE, link)]),
        ] {
            assert!(decode(&search("DocumentLibrary", term, "0-0"), None).is_err());
        }
    }

    #[test]
    fn query_limits_cover_all_branches_and_resolved_table_strings() {
        let mut expr = value(FREE_TEXT, "x");
        for _ in 1..MAX_QUERY_DEPTH {
            expr = node(AND, vec![expr]);
        }
        assert!(decode(&search("Mailbox", expr.clone(), "0-0"), None).is_ok());
        let deep = search("Mailbox", node(OR, vec![expr]), "0-0");
        assert_eq!(decode(&deep, None), Err(Error::QueryTooDeep));
        let wide = search(
            "Mailbox",
            node(OR, vec![value(FREE_TEXT, "x"); MAX_QUERY_NODES]),
            "0-0",
        );
        assert_eq!(decode(&wide, None), Err(Error::QueryTooLarge));

        let term = "\u{00e9}".repeat(MAX_QUERY_BYTES / 2);
        let wire = search("GAL", Node::Text(&term), "0-0");
        assert!(decode(&wire, Some(VIEWER)).is_ok());
        let table = format!("{term}\0");
        let reference = node(FREE_TEXT, vec![Node::TableString(0)]);
        let wire = request(
            &table,
            "Mailbox",
            vec![node(AND, vec![reference; 2])],
            vec![value(RANGE, "0-0")],
        );
        assert_eq!(decode(&wire, None), Err(Error::QueryTooLarge));
    }

    #[test]
    fn reject_unrecognized_stores_mixed_content_and_wrong_pages() {
        let wire = search("Directory", Node::Text("Ada"), "0-1");
        assert_eq!(decode(&wire, Some(VIEWER)), Err(Error::UnsupportedStore));
        for terms in [
            vec![],
            vec![Node::Opaque(b"Ada")],
            vec![value(FREE_TEXT, "Ada")],
            vec![Node::Text("Ada"), value(NAME, "other")],
        ] {
            let wire = request("", "GAL", terms, vec![value(RANGE, "0-1")]);
            assert!(decode(&wire, Some(VIEWER)).is_err());
        }
        for term in [
            node(AND, vec![]),
            value((16, FREE_TEXT.1), "A"),
            value(CLASS, "Unknown"),
        ] {
            assert!(decode(&search("Mailbox", term, "0-0"), None).is_err());
        }
    }

    #[test]
    fn invalid_text_fails_closed_in_requests_and_responses() {
        let wire = search("GAL", Node::Text("Ada"), "0-1");
        let req = decode(&wire, Some(VIEWER)).unwrap();
        for bad in ["", "  ", "a\n", "x\tb", "\r", "x\u{7f}", "\u{0085}x"] {
            let input = search("GAL", Node::Text(bad), "0-0");
            assert_eq!(decode(&input, Some(VIEWER)), Err(Error::InvalidText));
            let entry = GalEntry {
                display_name: bad,
                ..ADA
            };
            assert_eq!(
                req.encode_response(Matches::Gal(&[ADA, entry])),
                Err(Error::InvalidText)
            );
        }
        let oversized = "x".repeat(MAX_FIELD_BYTES + 1);
        for bad in ["a\0b", &oversized] {
            let entry = GalEntry {
                email_address: bad,
                ..ADA
            };
            assert!(req.encode_response(Matches::Gal(&[entry])).is_err());
        }
    }
}
