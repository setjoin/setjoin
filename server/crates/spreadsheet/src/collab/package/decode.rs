use roxmltree::{Document, Node, ParsingOptions};

use super::*;

type Entries = BTreeMap<String, Vec<u8>>;

fn invalid() -> Error {
    Error::Invalid("invalid annotation, author or parent link".into())
}

fn document(bytes: &[u8]) -> Result<Document<'_>> {
    let xml = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            nodes_limit: 65_536,
            allow_dtd: false,
            ..Default::default()
        },
    )
    .map_err(|_| invalid())?;
    for node in doc.descendants().filter(Node::is_element) {
        limit(node.ancestors().take(7).count() > 6, "XML depth")?;
    }
    Ok(doc)
}

fn anchor(node: Node<'_, '_>) -> Result<CellAddr> {
    let at = node.attribute("ref").ok_or_else(invalid)?;
    limit(at.len() > 10, "anchor bytes")?;
    CellAddr::from_a1(at)
}

fn message(node: Node<'_, '_>, author: &str, date: &str, budget: &mut Budget) -> Result<Message> {
    let text = node
        .descendants()
        .find(Node::is_text)
        .and_then(|n| n.text())
        .ok_or_else(invalid)?;
    let msg = Message {
        author: author.to_owned(),
        timestamp: date.to_owned(),
        text: text.to_owned(),
    };
    budget.charge(&msg)?;
    Ok(msg)
}

fn decode_threads(
    data: &mut Annotations,
    doc: Document<'_>,
    people: &BTreeMap<&str, &str>,
    budget: &mut Budget,
) -> Result<()> {
    for node in doc.root_element().children().filter(Node::is_element) {
        let at = anchor(node)?;
        let author = people
            .get(node.attribute("personId").ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        let date = node
            .attribute("dT")
            .and_then(|dt| dt.strip_suffix("T00:00:00Z"))
            .ok_or_else(invalid)?;
        let msg = message(node, author, date, budget)?;
        if node.has_attribute("parentId") {
            let thread = data.threads.get_mut(&at).ok_or_else(invalid)?;
            limit(thread.replies.len() >= MAX_REPLIES, "reply count")?;
            thread.replies.push(msg);
        } else {
            let thread = ThreadedComment {
                root: msg,
                replies: Vec::new(),
                resolved: node.attribute("done") == Some("1"),
            };
            if data.threads.insert(at, thread).is_some() {
                return Err(invalid());
            }
            limit(data.threads.len() > MAX_THREADS, "thread count")?;
        }
    }
    Ok(())
}

fn decode_notes(data: &mut Annotations, doc: Document<'_>, budget: &mut Budget) -> Result<()> {
    let mut children = doc.root_element().children().filter(Node::is_element);
    let authors = children
        .next()
        .ok_or_else(invalid)?
        .children()
        .filter(Node::is_element)
        .map(|n| n.text().ok_or_else(invalid))
        .collect::<Result<Vec<_>>>()?;
    for node in children
        .next()
        .ok_or_else(invalid)?
        .children()
        .filter(Node::is_element)
    {
        let id = node
            .attribute("authorId")
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(invalid)?;
        let date = node
            .attribute(("urn:setjoin:notes:1", "date"))
            .ok_or_else(invalid)?;
        let body = message(node, authors.get(id).ok_or_else(invalid)?, date, budget)?;
        if data
            .notes
            .insert(anchor(node)?, LegacyNote { body })
            .is_some()
        {
            return Err(invalid());
        }
        limit(data.notes.len() > MAX_NOTES, "note count")?;
    }
    Ok(())
}

pub(crate) fn read(
    book: &mut Workbook,
    entries: &Entries,
    linked: &BTreeSet<String>,
) -> Result<()> {
    if linked.is_empty() {
        return Ok(());
    }
    let mut total = 0;
    for path in linked {
        let len = entries.get(path).ok_or_else(invalid)?.len();
        total += len;
        limit(len > MAX_PART || total > MAX_TOTAL, "XML bytes")?;
    }
    let get = |part: Part| {
        entries
            .get(&part.path())
            .map(|bytes| document(bytes))
            .transpose()
    };
    let people_doc = get(Part::People)?;
    let mut people = BTreeMap::new();
    if let Some(doc) = &people_doc {
        for node in doc.root_element().children().filter(Node::is_element) {
            let name = node.attribute("displayName").ok_or_else(invalid)?;
            people.insert(node.attribute("id").ok_or_else(invalid)?, name);
        }
    }
    for sheet in &mut book.sheets {
        let mut budget = Budget::default();
        if let Some(doc) = get(Part::Threads(sheet.sheet_id()))? {
            decode_threads(&mut sheet.annotations, doc, &people, &mut budget)?;
        }
        if let Some(doc) = get(Part::Notes(sheet.sheet_id()))? {
            decode_notes(&mut sheet.annotations, doc, &mut budget)?;
        }
    }

    let mut types: BTreeMap<_, _> = book
        .sheets()
        .iter()
        .flat_map(active)
        .chain(has_threads(book).then_some(Part::People))
        .map(|part| (format!("/{}", part.path()), part.mime()))
        .collect();
    let xml = entries
        .get(crate::xlsx::CONTENT_TYPES_PART)
        .ok_or_else(invalid)?;
    let doc = crate::xml::parse_xml(
        std::str::from_utf8(xml).map_err(|_| invalid())?,
        "annotation content types",
    )?;
    for node in doc.root_element().children().filter(Node::is_element) {
        if let Some(path) = node.attribute("PartName") {
            if linked.contains(path.trim_start_matches('/'))
                && (node.tag_name().name() != "Override"
                    || types.remove(path) != node.attribute("ContentType"))
            {
                return Err(invalid());
            }
        }
    }
    if !types.is_empty() {
        return Err(invalid());
    }
    // This also verifies IDs, reply order/parent, author references, VML,
    // namespaces and every unknown attribute/child before admitting an edit.
    let mut canonical = Vec::new();
    write(book, &mut canonical)?;
    if canonical.len() != linked.len()
        || canonical
            .iter()
            .any(|(path, bytes)| !linked.contains(path) || entries.get(path) != Some(bytes))
    {
        return Err(Error::Unsupported(
            "non-canonical annotation parts or links".into(),
        ));
    }
    Ok(())
}
