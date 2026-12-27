#![forbid(unsafe_code)]

use setjoin_notes::canonical::{NotesError, SEARCH_QUERY_MAX};
use setjoin_notes::canvas::{
    Access, Block, Canvas, CanvasError, Content, Hit, Layout, Link, Part, Rect, Source, Viewport,
    VisibleBlock,
};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

const PAGE: Source = Source::SharedCopy([8; 16]);
const OTHER_PAGE: Source = Source::PrivateOriginal([9; 16]);
// Identical UUIDs across namespaces must never share a grant.
const TEXT: Source = Source::PrivateOriginal([1; 16]);
const TABLE: Source = Source::SharedCopy([1; 16]);
const MAIL: Source = Source::EmailReference([1; 16]);
const IMAGE: Source = Source::SharedCopy([2; 16]);
const FILE: Source = Source::SharedCopy([3; 16]);

struct Viewer {
    pages: HashSet<Source>,
    items: HashMap<Source, Content>,
    lookups: Cell<usize>,
}

impl Access for Viewer {
    fn can_read_page(&self, page: Source) -> bool {
        self.pages.contains(&page)
    }

    fn resolve(&self, source: Source) -> Option<&Content> {
        self.lookups.set(self.lookups.get() + 1);
        self.items.get(&source)
    }
}

fn viewer() -> Viewer {
    Viewer {
        pages: HashSet::from([PAGE, OTHER_PAGE]),
        items: HashMap::from([
            (TEXT, Content::Text("Private draft".into())),
            (
                TABLE,
                Content::Table(vec![
                    vec!["Heading".into(), "Café".into()],
                    vec!["CAFÉ".into(), "shared draft".into()],
                ]),
            ),
            (MAIL, Content::Text("Email draft".into())),
            (
                IMAGE,
                Content::Image {
                    alt_text: "Café sign".into(),
                    recognized_text: Some("Cafe\u{301} opening hours".into()),
                },
            ),
            (
                FILE,
                Content::Printout(vec![
                    "Café".into(),
                    String::new(),
                    "CAFE\u{301}\nmenu".into(),
                ]),
            ),
        ]),
        lookups: Cell::new(0),
    }
}

fn block(id: u64, source: Source, x: i32, y: i32, link: Option<Link>) -> Block {
    Block {
        id,
        source,
        bounds: Rect {
            x,
            y,
            width: 100,
            height: 80,
        },
        layer: 0,
        link,
    }
}

fn layout() -> Layout {
    Layout {
        page: PAGE,
        viewport: Viewport::default(),
        blocks: vec![
            block(4, TABLE, 110, 0, Some(Link::Block(1))),
            block(5, TEXT, 0, 0, Some(Link::Page(OTHER_PAGE))),
            block(2, FILE, 0, 100, None),
            block(3, IMAGE, 110, 100, None),
            block(1, MAIL, 0, 200, None),
        ],
    }
}

fn ids(items: &[VisibleBlock<'_>]) -> Vec<u64> {
    items.iter().map(|item| item.block.id).collect()
}

#[test]
fn reopen_preserves_world_geometry_layers_view_and_links() -> Result<(), CanvasError> {
    let viewer = viewer();
    let mut canvas = Canvas::open(layout())?;
    assert_eq!(ids(&canvas.reading_order(&viewer)), [5, 4, 2, 3, 1]);
    let view = Viewport {
        zoom_percent: 125,
        pan_x: -20,
        pan_y: 45,
    };
    let before = canvas.snapshot();
    canvas.set_viewport(view)?;
    assert_eq!(canvas.snapshot().blocks, before.blocks);
    canvas.move_block(1, -40, 100)?;
    canvas.move_block(3, 0, 100)?;
    canvas.set_layer(3, -1)?;
    canvas.set_layer(2, 7)?;

    let mut saved = canvas.snapshot();
    saved.blocks.reverse();
    let reopened = Canvas::open(saved)?;
    assert_eq!(reopened.viewport(), view);
    assert_eq!(ids(&reopened.paint_order(&viewer)), [3, 1, 4, 5, 2]);
    let reading = reopened.reading_order(&viewer);
    assert_eq!(ids(&reading), [5, 4, 1, 2, 3]);
    assert_eq!(reading, reopened.export(&viewer));
    assert_eq!(reading[0].block.link, Some(Link::Page(OTHER_PAGE)));
    assert_eq!(reading[1].block.link, Some(Link::Block(1)));
    assert_eq!(reading[2].block, block(1, MAIL, -40, 100, None));
    assert_eq!(
        view.project(reading[2].block.bounds),
        Rect {
            x: -70.0,
            y: 170.0,
            width: 125.0,
            height: 100.0,
        }
    );
    assert_eq!(reading[3].block.layer, 7);
    assert_eq!(reading[4].block.layer, -1);
    Ok(())
}

#[test]
fn search_locates_cells_images_and_file_pages_without_merging_parts() {
    let canvas = Canvas::open(layout()).unwrap();
    let viewer = viewer();
    let hits = canvas.search("  cAFe\u{301}  ", &viewer).unwrap();
    assert_eq!(
        hits,
        [
            Hit {
                block_id: 4,
                source: TABLE,
                part: Part::Cell { row: 1, column: 2 },
            },
            Hit {
                block_id: 4,
                source: TABLE,
                part: Part::Cell { row: 2, column: 1 },
            },
            Hit {
                block_id: 2,
                source: FILE,
                part: Part::PrintoutPage(1),
            },
            Hit {
                block_id: 2,
                source: FILE,
                part: Part::PrintoutPage(3),
            },
            Hit {
                block_id: 3,
                source: IMAGE,
                part: Part::Image,
            },
        ]
    );
    for query in ["sign", "opening hours"] {
        assert_eq!(canvas.search(query, &viewer).unwrap(), [hits[4]]);
    }
    assert_eq!(canvas.search("café menu", &viewer).unwrap(), [hits[3]]);
    assert!(canvas.search("heading café", &viewer).unwrap().is_empty());
    assert!(canvas.search("café café", &viewer).unwrap().is_empty());
    assert_eq!(
        canvas.locate(2, &viewer).unwrap().content,
        &Content::Printout(vec![
            "Café".into(),
            String::new(),
            "CAFE\u{301}\nmenu".into()
        ])
    );
    assert!(canvas.locate(99, &viewer).is_none());
}

#[test]
fn locate_works_without_ocr_and_only_resolves_relevant_sources() {
    let canvas = Canvas::open(layout()).unwrap();
    let mut viewer = viewer();
    viewer.items.insert(
        IMAGE,
        Content::Image {
            alt_text: String::new(),
            recognized_text: None,
        },
    );
    viewer.items.remove(&MAIL);
    let image = canvas.locate(3, &viewer).unwrap();
    assert_eq!(image.block.source, IMAGE);
    assert_eq!(viewer.lookups.get(), 1);
    assert_eq!(canvas.locate(4, &viewer).unwrap().block.link, None);
    assert_eq!(viewer.lookups.get(), 3);
    assert!(canvas.locate(99, &viewer).is_none());
    assert_eq!(viewer.lookups.get(), 3);
}

#[test]
fn revocation_filters_content_and_link_metadata_on_every_operation() {
    let canvas = Canvas::open(layout()).unwrap();
    let mut viewer = viewer();
    assert_eq!(canvas.search("draft", &viewer).unwrap().len(), 3);
    assert_eq!(canvas.export(&viewer).len(), 5);
    viewer.items.remove(&MAIL);
    viewer.items.remove(&IMAGE);
    viewer.items.remove(&FILE);
    viewer.pages.remove(&OTHER_PAGE);

    let exported = canvas.export(&viewer);
    assert_eq!(ids(&exported), [5, 4]);
    assert!(exported.iter().all(|item| item.block.link.is_none()));
    assert_eq!(exported, canvas.reading_order(&viewer));
    assert_eq!(ids(&canvas.paint_order(&viewer)), [4, 5]);
    assert!(canvas.locate(1, &viewer).is_none());
    assert!(canvas.search("email", &viewer).unwrap().is_empty());
    assert!(canvas.search("menu", &viewer).unwrap().is_empty());
    assert!(canvas.search("sign", &viewer).unwrap().is_empty());

    // A filtered view must not destroy the link for another authorized reader.
    let reopened = Canvas::open(canvas.snapshot()).unwrap();
    viewer.items.insert(MAIL, Content::Text("Updated".into()));
    assert_eq!(
        reopened.locate(4, &viewer).unwrap().block.link,
        Some(Link::Block(1))
    );
    assert_eq!(reopened.search("updated", &viewer).unwrap()[0].source, MAIL);
    assert!(reopened.search("email", &viewer).unwrap().is_empty());
}

#[test]
fn same_uuid_grants_are_independent_and_never_fall_back() {
    let canvas = Canvas::open(layout()).unwrap();
    for (source, id) in [(TEXT, 5), (TABLE, 4), (MAIL, 1)] {
        let mut viewer = viewer();
        viewer.items.retain(|key, _| *key == source);
        viewer.pages.remove(&OTHER_PAGE);
        let exported = canvas.export(&viewer);
        assert_eq!(ids(&exported), [id]);
        assert_eq!(exported[0].block.source, source);
        assert_eq!(exported[0].block.link, None);
        assert_eq!(exported[0].content, &viewer.items[&source]);
        let hits = canvas.search("draft", &viewer).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].block_id, hits[0].source), (id, source));
    }
}

#[test]
fn denied_page_and_invalid_queries_do_not_resolve_items() {
    let canvas = Canvas::open(layout()).unwrap();
    let mut viewer = viewer();
    for query in [" ", "a\0b", &"x".repeat(SEARCH_QUERY_MAX + 1)] {
        assert_eq!(canvas.search(query, &viewer), Err(NotesError::InvalidQuery));
    }
    viewer.pages.remove(&PAGE);
    assert!(canvas.export(&viewer).is_empty());
    assert!(canvas.search("draft", &viewer).unwrap().is_empty());
    assert!(canvas.locate(4, &viewer).is_none());
    assert_eq!(viewer.lookups.get(), 0);
}

#[test]
fn invalid_snapshots_and_failed_edits_are_atomic() -> Result<(), CanvasError> {
    let mut bad = layout();
    bad.blocks.push(bad.blocks[0]);
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::DuplicateBlock));
    let mut bad = layout();
    bad.blocks[0].bounds.width = 0;
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::InvalidBounds));
    let mut bad = layout();
    bad.blocks[0].bounds.height = -1;
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::InvalidBounds));
    let mut bad = layout();
    bad.blocks[0].link = Some(Link::Block(99));
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::MissingBlock));
    let mut bad = layout();
    bad.blocks[0].link = Some(Link::Page(MAIL));
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::InvalidPage));
    let mut bad = layout();
    bad.page = MAIL;
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::InvalidPage));

    let mut canvas = Canvas::open(layout())?;
    let before = canvas.snapshot();
    let mut bad = layout();
    bad.viewport.zoom_percent = 0;
    assert_eq!(
        canvas.set_viewport(bad.viewport),
        Err(CanvasError::InvalidZoom)
    );
    assert_eq!(Canvas::open(bad).err(), Some(CanvasError::InvalidZoom));
    assert_eq!(canvas.move_block(99, 1, 2), Err(CanvasError::MissingBlock));
    assert_eq!(canvas.set_layer(99, 1), Err(CanvasError::MissingBlock));
    assert!(before == canvas.snapshot());
    Ok(())
}
