//! EX13-13 (#1561) and the HTTP wire Search contract. The host returns all
//! ordered matches for the selected collection. Ranges index that list.

use super::*;

const SALES: &str = "销售_Q4+%";

// Interleave folders and give every message the same subject. The display
// text and the lexical order of the opaque IDs cannot identify a page.
const ROWS: [MailboxEntry<'static>; 4] = [
    MailboxEntry {
        collection_id: SALES,
        long_id: "A:9+甲",
        ..HIT
    },
    HIT,
    MailboxEntry {
        collection_id: SALES,
        long_id: "a:9+甲",
        ..HIT
    },
    MailboxEntry {
        collection_id: SALES,
        long_id: "A:02/%",
        ..HIT
    },
];

struct Catalog;

impl MailboxSearch for Catalog {
    fn allows(&self, owner: Owner, collection: &str) -> bool {
        owner == OWNER && matches!(collection, SALES | "inbox" | "empty")
    }

    fn lookup(
        &self,
        owner: Owner,
        query: &MailboxQuery<'_>,
        limit: usize,
    ) -> Option<Vec<MailboxEntry<'_>>> {
        assert_eq!(owner, OWNER);
        assert_eq!(limit, 101);
        let MailboxQuery::And(terms) = query else {
            return None;
        };
        let [MailboxQuery::CollectionId(id), MailboxQuery::FreeText("review")] = &terms[..] else {
            return None;
        };
        Some(
            ROWS.iter()
                .copied()
                .filter(|row| row.collection_id == *id)
                .take(limit)
                .collect(),
        )
    }
}

fn node(page: u8, tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}

fn field(page: u8, tag: u8, value: &str) -> Node<'_> {
    node(page, tag, vec![Node::Text(value)])
}

#[tokio::test]
async fn folder_pages_preserve_message_ids_on_retry_and_report_the_actual_range() -> Result<()> {
    let mut device = active()?;
    for (folder, request, ids, returned, total) in [
        (SALES, "0-1", &["A:9+甲", "a:9+甲"][..], Some("0-1"), "3"),
        (SALES, "2-3", &["A:02/%"], Some("2-2"), "3"),
        ("inbox", "0-1", &["3:17"], Some("0-0"), "1"),
        (SALES, "2-3", &["A:02/%"], Some("2-2"), "3"),
        (SALES, "3-4", &[], None, "3"),
        ("empty", "0-1", &[], None, "0"),
    ] {
        let mut req = post(search_body(folder, "review", request));
        *req.uri_mut() = hyper::Uri::from_static("/Microsoft-Server-ActiveSync?Cmd=Search");
        req.extensions_mut()
            .insert::<Arc<dyn MailboxSearch>>(Arc::new(Catalog));
        let reply = ON
            .handle(req, Some(session(&mut device)), no_load, no_submit)
            .await;
        let bytes = document(reply).await?;
        let doc = wbxml::decode(&bytes).map_err(|_| BAD)?;

        // MS-ASWBXML pages 15 (Search), 0 (AirSync) and 2 (Email).
        let status = field(15, 0x0c, "1");
        let mut store = vec![status.clone()];
        for &id in ids {
            store.push(node(
                15,
                0x0e,
                vec![
                    field(0, 0x10, "Email"),
                    field(15, 0x1b, id),
                    field(0, 0x12, folder),
                    node(15, 0x0f, vec![field(2, 0x14, "Quarterly review")]),
                ],
            ));
        }
        if let Some(range) = returned {
            store.push(field(15, 0x0b, range));
        } else {
            store.push(node(15, 0x0e, vec![]));
        }
        store.push(field(15, 0x10, total));
        let response = node(15, 0x0d, vec![node(15, 0x07, store)]);
        assert_eq!(
            Node::Element(doc.root),
            node(15, 0x05, vec![status, response]),
            "{folder} {request}"
        );
    }
    Ok(())
}
