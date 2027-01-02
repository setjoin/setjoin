//! Single-store ActiveSync Search over WBXML. The caller authenticates the
//! viewer, authorizes mailbox collections and document links, and executes the
//! decoded query. A LinkId grants no access and must never trigger a blind fetch.
//!
//! Use the authenticated scope in every lookup. Bind terms as literals, never
//! regex or LIKE patterns. The encoder rechecks row ownership and directory
//! visibility before counting or paging matches.
#![forbid(unsafe_code)]

use crate::wbxml::{self, Document, Element, Node};

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_QUERY_BYTES: usize = 1024;
pub const MAX_QUERY_DEPTH: usize = 8;
pub const MAX_QUERY_NODES: usize = 64;
pub const MAX_QUERY_TERMS: usize = 32;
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
pub struct MailboxScope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
}

impl MailboxScope {
    fn validate(self) -> Result<Self, Error> {
        if self.tenant_id <= 0 || self.mailbox_id <= 0 {
            return Err(Error::InvalidScope);
        }
        Ok(self)
    }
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
    /// Zero-based, inclusive indices spanning at most MAX_WINDOW results.
    pub fn parse(value: &str) -> Result<Self, Error> {
        fn index(s: &str) -> Result<u32, Error> {
            if !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                return Err(Error::InvalidRange);
            }
            s.parse().map_err(|_| Error::InvalidRange)
        }
        if value.len() > "4294967295-4294967295".len() {
            return Err(Error::InvalidRange);
        }
        let (start, end) = value.split_once('-').ok_or(Error::InvalidRange)?;
        let (start, end) = (index(start)?, index(end)?);
        if start > end || end - start >= MAX_WINDOW {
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
    Mailbox {
        scope: MailboxScope,
        expression: MailboxQuery<'a>,
    },
    Gal {
        scope: GalScope,
        text: &'a str,
    },
    DocumentLibrary {
        scope: MailboxScope,
        link_id: &'a str,
    },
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
    terms: usize,
}

impl Budget {
    fn charged_text<'a>(
        &mut self,
        doc: &Document<'a>,
        nodes: &[Node<'a>],
    ) -> Result<&'a str, Error> {
        let term = text(doc, nodes)?;
        self.bytes = self
            .bytes
            .checked_sub(term.len())
            .ok_or(Error::QueryTooLarge)?;
        // A single FreeText or GAL value can contain many words. Charge
        // every occurrence, including repeats in sibling branches.
        self.terms = self
            .terms
            .checked_sub(term.split_whitespace().count())
            .ok_or(Error::QueryTooLarge)?;
        Ok(term)
    }

    fn term<'a>(&mut self, doc: &Document<'a>, nodes: &[Node<'a>]) -> Result<&'a str, Error> {
        let term = self.charged_text(doc, nodes)?;
        if term.contains([
            '*', '?', '%', '_', '\\', '[', ']', '(', ')', '{', '}', '^', '$', '|', '+',
        ]) || term.contains(['\u{2028}', '\u{2029}'])
            || term
                .split_whitespace()
                .any(|word| word.trim_matches('.').is_empty())
        {
            return Err(Error::InvalidQuery);
        }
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
            CLASS if self.charged_text(doc, &e.children)? == "Email" => Ok(MailboxQuery::Email),
            COLLECTION_ID => {
                let id = self.charged_text(doc, &e.children)?;
                if !crate::eas_sync::valid_id(id) {
                    return Err(Error::InvalidQuery);
                }
                Ok(MailboxQuery::CollectionId(id))
            }
            FREE_TEXT => Ok(MailboxQuery::FreeText(self.term(doc, &e.children)?)),
            _ => Err(Error::InvalidQuery),
        }
    }
}

/// Directory-only callers supply a live grant. None disables GAL and
/// possession of a directory grant never authorizes mailbox access.
pub fn decode(bytes: &[u8], viewer: Option<GalScope>) -> Result<SearchRequest<'_>, Error> {
    decode_store(bytes, None, viewer, None)
}

/// The owner and optional live GAL grant come from the authenticated session.
/// A missing grant disables GAL even when mailbox access is authorized.
pub fn decode_scoped(
    bytes: &[u8],
    owner: MailboxScope,
    viewer: Option<GalScope>,
) -> Result<SearchRequest<'_>, Error> {
    if viewer.is_some_and(|scope| scope.tenant_id != owner.tenant_id || !scope.valid()) {
        return Err(Error::InvalidScope);
    }
    decode_store(bytes, Some(owner.validate()?), viewer, None)
}

/// A mailbox or GAL grant alone never authorizes DocumentLibrary. Check the
/// decoded LinkId against the viewer's live document permissions before use.
pub fn decode_document(bytes: &[u8], owner: MailboxScope) -> Result<SearchRequest<'_>, Error> {
    decode_store(bytes, None, None, Some(owner.validate()?))
}

fn decode_store(
    bytes: &[u8],
    owner: Option<MailboxScope>,
    viewer: Option<GalScope>,
    document: Option<MailboxScope>,
) -> Result<SearchRequest<'_>, Error> {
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
        terms: MAX_QUERY_TERMS,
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
        Query::Mailbox {
            scope: owner.ok_or(Error::InvalidScope)?,
            expression: budget.mailbox(&doc, expr, MAX_QUERY_DEPTH)?,
        }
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
            scope: document.ok_or(Error::InvalidScope)?,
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
    pub scope: MailboxScope,
    pub collection_id: &'a str,
    pub long_id: &'a str,
    pub subject: &'a str,
}

#[derive(Clone, Copy)]
pub struct DocumentEntry<'a> {
    pub scope: MailboxScope,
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
    let text = check_text(text)?;
    if tag == COLLECTION_ID && !crate::eas_sync::valid_id(text) {
        return Err(Error::InvalidResults);
    }
    Ok(value(tag, text))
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
            (Query::Mailbox { scope, .. }, Matches::Mailbox(entries)) => self.page(
                entries.iter().filter(|entry| entry.scope == *scope),
                |entry| {
                    let subject = field(SUBJECT, entry.subject)?;
                    Ok(vec![
                        value(CLASS, "Email"),
                        field(LONG_ID, entry.long_id)?,
                        field(COLLECTION_ID, entry.collection_id)?,
                        node(PROPERTIES, vec![subject]),
                    ])
                },
            ),
            (Query::DocumentLibrary { scope, link_id }, Matches::DocumentLibrary(entries)) => {
                let visible = entries
                    .iter()
                    .filter(|entry| entry.scope == *scope && entry.link_id == *link_id);
                self.page(visible, |entry| {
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

    const OWNER: MailboxScope = MailboxScope {
        tenant_id: 7,
        mailbox_id: 11,
    };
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
            "100-200",
            "0-4294967295",
            "0-4294967296",
            "4294967295-4294967296",
            "4294967296-4294967296",
            "0-\u{ff19}",
        ] {
            assert_eq!(
                SearchRange::parse(range),
                Err(Error::InvalidRange),
                "{range:?}"
            );
        }
        for (range, start, end) in [
            ("99-99", 99, 99),
            ("1-100", 1, 100),
            ("100-100", 100, 100),
            ("4294967196-4294967295", u32::MAX - 99, u32::MAX),
        ] {
            assert_eq!(SearchRange::parse(range), Ok(SearchRange { start, end }));
        }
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
                let request = if name == "DocumentLibrary" {
                    decode_document(&bytes, OWNER)
                } else {
                    decode_scoped(&bytes, OWNER, Some(VIEWER))
                };
                assert!(request.is_err());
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
    fn gal_pages_past_the_first_window_without_truncating_visible_total() {
        let mut rows = [ADA; 151];
        rows[99].hidden = true;
        rows[101..121].fill(GalEntry {
            display_name: "Ada Lee",
            ..ADA
        });
        for (range, name, count) in [("0-99", "Ada", 100), ("100-119", "Ada Lee", 20)] {
            let wire = search("GAL", Node::Text("Ada"), range);
            let bytes = decode(&wire, Some(VIEWER))
                .unwrap()
                .encode_response(Matches::Gal(&rows))
                .unwrap();
            let result = node(
                RESULT,
                vec![node(
                    PROPERTIES,
                    vec![
                        value(GAL_DISPLAY_NAME, name),
                        value(GAL_EMAIL_ADDRESS, ADA.email_address),
                    ],
                )],
            );
            let mut fields = vec![result; count];
            fields.extend([value(RANGE, range), value(TOTAL, "150")]);
            assert_response(&bytes, fields);
        }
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
        let req = decode_scoped(&wire, OWNER, None).unwrap();
        use MailboxQuery::*;
        assert_eq!(
            req.query(),
            &Query::Mailbox {
                scope: OWNER,
                expression: And(vec![
                    Email,
                    CollectionId("inbox"),
                    Or(vec![FreeText("alpha"), FreeText("beta")])
                ])
            }
        );
        let entry = MailboxEntry {
            scope: OWNER,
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
    fn mailbox_collection_ids_preserve_sync_identifiers_verbatim() {
        let limit = "\u{00e9}".repeat(crate::eas_meeting_response::MAX_ID_BYTES / 2);
        for id in ["Sales_Q4", "folder:*?%[1]+", limit.as_str()] {
            let expr = node(
                AND,
                vec![value(COLLECTION_ID, id), value(FREE_TEXT, "review")],
            );
            let wire = search("Mailbox", expr, "0-0");
            assert_eq!(decode(&wire, Some(VIEWER)), Err(Error::InvalidScope));
            assert_eq!(
                decode_scoped(&wire, OWNER, None).unwrap().query(),
                &Query::Mailbox {
                    scope: OWNER,
                    expression: MailboxQuery::And(vec![
                        MailboxQuery::CollectionId(id),
                        MailboxQuery::FreeText("review"),
                    ]),
                }
            );
        }
        let over = format!("{limit}x");
        for (id, error) in [
            ("", Error::InvalidText),
            ("0", Error::InvalidQuery),
            (" leading", Error::InvalidQuery),
            ("trailing ", Error::InvalidQuery),
            ("a\u{2003}b", Error::InvalidQuery),
            ("a\tb", Error::InvalidText),
            ("a\u{7f}b", Error::InvalidText),
            (over.as_str(), Error::InvalidQuery),
        ] {
            let wire = search("Mailbox", value(COLLECTION_ID, id), "0-0");
            assert_eq!(decode_scoped(&wire, OWNER, None), Err(error), "{id:?}");
        }
    }

    #[test]
    fn mailbox_results_require_syncable_collection_ids() {
        let wire = search("Mailbox", value(FREE_TEXT, "review"), "0-0");
        let request = decode_scoped(&wire, OWNER, None).unwrap();
        let encode = |collection_id: &str| {
            request.encode_response(Matches::Mailbox(&[MailboxEntry {
                scope: OWNER,
                collection_id,
                long_id: "item",
                subject: "review",
            }]))
        };
        let limit = "x".repeat(crate::eas_meeting_response::MAX_ID_BYTES);
        assert!(encode(&limit).is_ok());
        for id in ["0", "a b", &format!("{limit}x")] {
            assert_eq!(encode(id), Err(Error::InvalidResults));
        }
    }

    #[test]
    fn repeated_collection_table_references_share_byte_and_term_limits_with_free_text() {
        // Each STR_T resolves to a 32-byte ID, excluding the first table byte.
        let id = "A_\u{00e9}".repeat(8);
        let table = format!("!{id}\0");
        let refs = vec![node(COLLECTION_ID, vec![Node::TableString(1)]); MAX_QUERY_TERMS - 1];
        let remaining = MAX_QUERY_BYTES - refs.len() * id.len();
        for (text, error) in [
            ("x".repeat(remaining), None),
            ("x".repeat(remaining + 1), Some(Error::QueryTooLarge)),
            ("two words".to_owned(), Some(Error::QueryTooLarge)),
        ] {
            let expr = node(AND, vec![node(OR, refs.clone()), value(FREE_TEXT, &text)]);
            let wire = request(&table, "Mailbox", vec![expr], vec![value(RANGE, "0-0")]);
            assert_eq!(decode_scoped(&wire, OWNER, None).err(), error);
        }
    }

    #[test]
    fn mailbox_scope_is_required_and_filters_before_validation_count_and_range() {
        let wire = search("Mailbox", value(FREE_TEXT, "alpha"), "1-9");
        for viewer in [None, Some(VIEWER)] {
            assert_eq!(decode(&wire, viewer), Err(Error::InvalidScope));
        }
        for scope in [
            MailboxScope {
                tenant_id: 0,
                ..OWNER
            },
            MailboxScope {
                mailbox_id: -1,
                ..OWNER
            },
        ] {
            assert_eq!(decode_scoped(&wire, scope, None), Err(Error::InvalidScope));
        }
        let req = decode_scoped(&wire, OWNER, None).unwrap();
        let entry = MailboxEntry {
            scope: OWNER,
            collection_id: "inbox",
            long_id: "a",
            subject: "first",
        };
        let second = MailboxEntry {
            long_id: "b",
            subject: "second",
            ..entry
        };
        let foreign = MailboxEntry {
            scope: MailboxScope {
                tenant_id: 8,
                ..OWNER
            },
            subject: "\0private",
            ..entry
        };
        let other = MailboxEntry {
            scope: MailboxScope {
                mailbox_id: 12,
                ..OWNER
            },
            ..foreign
        };
        let encode =
            |rows: &[MailboxEntry<'_>]| req.encode_response(Matches::Mailbox(rows)).unwrap();
        assert_eq!(
            encode(&[foreign, entry, other, second, foreign]),
            encode(&[entry, second])
        );
        assert_eq!(encode(&[foreign, other]), encode(&[]));
        assert_eq!(
            req.encode_response(Matches::Gal(&[ADA])),
            Err(Error::InvalidResults)
        );
        let gal = search("GAL", Node::Text("Ada"), "0-0");
        for grant in [
            None,
            Some(GalScope {
                tenant_id: 8,
                ..VIEWER
            }),
        ] {
            assert_eq!(decode_scoped(&gal, OWNER, grant), Err(Error::InvalidScope));
        }
        assert!(decode_scoped(&gal, OWNER, Some(VIEWER)).is_ok());
    }

    #[test]
    fn document_library_requires_link_id_comparison() {
        let link = "https://example.org/docs";
        let expr = node(EQUAL_TO, vec![node(LINK_ID, vec![]), value(VALUE, link)]);
        let wire = search("DocumentLibrary", expr, "0-1");
        assert_eq!(decode(&wire, Some(VIEWER)), Err(Error::InvalidScope));
        assert_eq!(
            decode_scoped(&wire, OWNER, Some(VIEWER)),
            Err(Error::InvalidScope)
        );
        let req = decode_document(&wire, OWNER).unwrap();
        assert_eq!(
            req.query(),
            &Query::DocumentLibrary {
                scope: OWNER,
                link_id: link
            }
        );
        let entry = DocumentEntry {
            scope: OWNER,
            link_id: link,
            display_name: "Docs",
        };
        let foreign = DocumentEntry {
            scope: MailboxScope {
                tenant_id: 77,
                ..OWNER
            },
            ..entry
        };
        let unrelated = DocumentEntry {
            link_id: "different",
            ..entry
        };
        let bytes = req
            .encode_response(Matches::DocumentLibrary(&[foreign, unrelated, entry]))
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
            assert!(decode_document(&search("DocumentLibrary", term, "0-0"), OWNER).is_err());
        }
    }

    #[test]
    fn query_limits_cover_all_branches_and_resolved_table_strings() {
        let mut expr = value(FREE_TEXT, "x");
        for _ in 1..MAX_QUERY_DEPTH {
            expr = node(AND, vec![expr]);
        }
        assert!(decode_scoped(&search("Mailbox", expr.clone(), "0-0"), OWNER, None).is_ok());
        let deep = search("Mailbox", node(OR, vec![expr]), "0-0");
        assert_eq!(decode_scoped(&deep, OWNER, None), Err(Error::QueryTooDeep));
        let wide = search(
            "Mailbox",
            node(OR, vec![value(FREE_TEXT, "x"); MAX_QUERY_NODES]),
            "0-0",
        );
        assert_eq!(decode_scoped(&wide, OWNER, None), Err(Error::QueryTooLarge));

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
        assert_eq!(decode_scoped(&wire, OWNER, None), Err(Error::QueryTooLarge));
    }

    #[test]
    fn term_budget_spans_words_branches_and_table_references() {
        for count in [MAX_QUERY_TERMS, MAX_QUERY_TERMS + 1] {
            let words = "x ".repeat(count);
            let gal = search("GAL", Node::Text(&words), "0-0");
            let refs = vec![node(FREE_TEXT, vec![Node::TableString(0)]); count];
            let mailbox = request(
                "x\0",
                "Mailbox",
                vec![node(OR, refs)],
                vec![value(RANGE, "0-0")],
            );
            for result in [
                decode(&gal, Some(VIEWER)),
                decode_scoped(&mailbox, OWNER, None),
            ] {
                assert_eq!(
                    result.err(),
                    (count > MAX_QUERY_TERMS).then_some(Error::QueryTooLarge)
                );
            }
        }
        let words = "one two ".repeat(MAX_QUERY_TERMS / 2);
        let expr = node(
            AND,
            vec![
                value(FREE_TEXT, &words),
                node(OR, vec![value(FREE_TEXT, "more")]),
            ],
        );
        let wire = search("Mailbox", expr, "0-0");
        assert_eq!(decode_scoped(&wire, OWNER, None), Err(Error::QueryTooLarge));
    }

    #[test]
    fn reject_patterns_and_multiple_stores_before_execution() {
        for pattern in [
            "*",
            "a?",
            "%",
            "_",
            "Sales_Q4",
            ".*",
            "(a+)+$",
            "[a-z]",
            "x{9}",
            "a|b",
            r"\d",
            "^a",
            "a\u{2028}b",
        ] {
            for wire in [
                search("Mailbox", value(FREE_TEXT, pattern), "0-0"),
                search("GAL", Node::Text(pattern), "0-0"),
            ] {
                assert_eq!(
                    decode_scoped(&wire, OWNER, Some(VIEWER)),
                    Err(Error::InvalidQuery)
                );
            }
        }
        let gal = search("GAL", Node::Text("Ada"), "0-0");
        let mail = search("Mailbox", value(FREE_TEXT, "Ada"), "0-0");
        let mut doc = wbxml::decode(&mail).unwrap();
        doc.root
            .children
            .extend(wbxml::decode(&gal).unwrap().root.children);
        let mixed = wbxml::encode(&doc).unwrap();
        assert_eq!(
            decode_scoped(&mixed, OWNER, Some(VIEWER)),
            Err(Error::InvalidRequest)
        );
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
            assert!(decode_scoped(&search("Mailbox", term, "0-0"), OWNER, None).is_err());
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
