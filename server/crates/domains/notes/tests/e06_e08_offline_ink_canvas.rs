#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_notes::{
    canvas::{Block, Canvas, CanvasError, Layout, Link, Rect, Source, Viewport},
    conflict_merge_plan::{
        plan_merge, ConflictReason, MergeAction, OfflineEdit, PageFields, PageScope, PlannedPage,
        Provenance, StoredPage,
    },
    hierarchy_cycle_guard::{
        validate_hierarchy, validate_reparent, HierarchyError, Node, NodeKind, OwnerScope,
    },
    ink::{Drawing, EraseTarget, InkError, Point, Stroke, Tool},
    ink_stroke_model::{InkCanvas, InkColor, InkStroke, OwnerOnly},
    ink_undo_oplog::{Access, InkOpLog, LogError, Scope, StrokeId},
    page_merge::ConflictKind,
    recovery::{Grants, LiveAccess, PageId, PageKey, Policy, Protection, RecoveryError, Role},
};

fn document(first: &str, second: &str) -> Value {
    let paragraphs = [first, second]
        .map(|text| json!({"type":"paragraph","content":[{"type":"text","text":text}]}));
    json!({"type":"doc","content":paragraphs})
}

#[test]
fn reconnect_replans_the_same_draft_as_the_head_and_grants_change() {
    let scope = PageScope {
        tenant_id: 1,
        key: PageKey {
            owner: 2,
            section: [3; 16],
            page: PageId::SharedCopy([4; 16]),
        },
    };
    let grants = Grants::from([(5, Role::Editor)]);
    let mut live = LiveAccess {
        key: scope.key,
        actor: 5,
        grants: grants.clone(),
        protection: Protection::UnlockedFor(5),
        policy: Policy::Clear,
        readable_mail: Default::default(),
    };
    let original = document("Monday", "Morning").to_string();
    let draft = document("Tuesday", "Morning").to_string();
    let remote = document("Monday", "Evening").to_string();
    let competing = document("Friday", "Evening").to_string();
    let base = StoredPage {
        scope,
        revision: 6,
        grants: &grants,
        deleted: false,
        policy: Policy::Clear,
        fields: PageFields {
            title: "Meeting",
            content_json: original.as_bytes(),
            categories: &[],
            color: None,
        },
    };
    let local = OfflineEdit {
        scope,
        actor: 5,
        base_revision: 6,
        fields: PageFields {
            title: "Planning",
            content_json: draft.as_bytes(),
            ..base.fields
        },
    };
    let mut head = StoredPage {
        revision: 8,
        fields: PageFields {
            color: Some("blue"),
            content_json: remote.as_bytes(),
            ..base.fields
        },
        ..base
    };
    let plan = plan_merge(1, &live, base, local, head).unwrap();
    assert_eq!(
        plan.provenance,
        Provenance {
            source: scope,
            actor: 5,
            base_revision: 6,
            expected_head: 8
        }
    );
    assert_eq!(
        plan.action,
        MergeAction::Save(PlannedPage {
            title: "Planning".into(),
            content: document("Tuesday", "Evening"),
            categories: vec![],
            color: Some("blue".into()),
        })
    );

    head.revision = 9;
    head.fields.content_json = competing.as_bytes();
    let retry = plan_merge(1, &live, base, local, head).unwrap();
    assert_eq!(
        retry.provenance,
        Provenance {
            expected_head: 9,
            ..plan.provenance
        }
    );
    assert_eq!(
        retry.action,
        MergeAction::ConflictCopy {
            reason: ConflictReason::Body(ConflictKind::OverlappingEdit),
            local: PlannedPage {
                title: "Planning".into(),
                content: document("Tuesday", "Morning"),
                categories: vec![],
                color: None,
            },
        }
    );

    live.grants.insert(5, Role::Reader);
    assert_eq!(
        plan_merge(1, &live, base, local, head),
        Err(RecoveryError::Unavailable)
    );
}

#[test]
fn stale_move_below_a_new_descendant_would_close_a_cycle() {
    let scope = OwnerScope {
        tenant: 1,
        owner: 2,
    };
    let root = Node {
        id: [1; 16],
        scope,
        kind: NodeKind::Notebook { shared: false },
        parent: None,
        name: "Work",
        personal_tag_owner: None,
    };
    let group = Node {
        id: [2; 16],
        parent: Some(root.id),
        name: "Group",
        kind: NodeKind::SectionGroup,
        ..root
    };
    let child = Node {
        id: [3; 16],
        parent: Some(group.id),
        name: "Child",
        ..group
    };
    let mut destination = Node {
        id: [4; 16],
        name: "Destination",
        ..group
    };
    validate_reparent(
        scope,
        &[root, group, child, destination],
        group.id,
        destination.id,
    )
    .unwrap();

    destination.parent = Some(child.id);
    let current = [destination, child, root, group];
    validate_hierarchy(scope, &current).unwrap();
    for parent in [group.id, child.id, destination.id] {
        assert_eq!(
            validate_reparent(scope, &current, group.id, parent),
            Err(HierarchyError::Cycle)
        );
    }
    let cyclic = Node {
        parent: Some(destination.id),
        ..group
    };
    assert_eq!(
        validate_hierarchy(scope, &[root, cyclic, child, destination]),
        Err(HierarchyError::Cycle)
    );
}

#[test]
fn canvas_reopens_document_coordinates_and_forward_links_after_zoom() {
    let page = Source::PrivateOriginal([1; 16]);
    let mut block = Block {
        id: 1,
        source: page,
        bounds: Rect {
            x: 0,
            y: 0,
            width: 16,
            height: 8,
        },
        layer: 0,
        link: Some(Link::Block(2)),
    };
    let target = Block {
        id: 2,
        source: Source::SharedCopy([2; 16]),
        link: None,
        ..block
    };
    let viewport = Viewport {
        zoom_percent: 125,
        pan_x: 4,
        pan_y: -3,
    };
    let mut canvas = Canvas::open(Layout {
        page,
        viewport,
        blocks: vec![target, block],
    })
    .unwrap();
    canvas.move_block(1, -3, 5).unwrap();
    canvas.set_layer(1, -1).unwrap();
    assert_eq!(
        canvas.set_viewport(Viewport {
            zoom_percent: 0,
            ..viewport
        }),
        Err(CanvasError::InvalidZoom)
    );
    let reopened = Canvas::open(canvas.snapshot()).unwrap();
    block.bounds.x = -3;
    block.bounds.y = 5;
    block.layer = -1;
    assert_eq!(reopened.snapshot().blocks, [block, target]);
    assert_eq!(
        reopened.viewport().project(block.bounds),
        Rect {
            x: 0.25,
            y: 3.25,
            width: 20.0,
            height: 10.0
        }
    );
}

const PATH: [Point; 3] = [
    Point {
        x: -0.0,
        y: 3.5,
        pressure: 0.0,
    },
    Point {
        x: 16.0,
        y: 8.0,
        pressure: 1.0,
    },
    Point {
        x: 2.5,
        y: 0.0,
        pressure: 0.25,
    },
];

#[test]
fn capture_replay_and_exact_erase_preserve_samples_and_retire_the_id() {
    let stroke = Stroke {
        id: 9,
        sequence: 3,
        tool: Tool::Pencil,
        points: PATH.to_vec(),
    };
    let dot = Stroke {
        id: 1,
        sequence: 7,
        tool: Tool::Pen,
        points: vec![PATH[1]],
    };
    let mut drawing = Drawing::default();
    drawing.capture(stroke.clone()).unwrap();
    drawing.capture(dot.clone()).unwrap();
    assert_eq!(drawing.replay(), &[stroke.clone(), dot.clone()]);
    let mut reopened = Drawing::default();
    for captured in drawing.replay() {
        reopened.capture(captured.clone()).unwrap();
    }
    let bounds = setjoin_notes::ink::Bounds {
        min_x: 0.0,
        min_y: 0.0,
        max_x: 16.0,
        max_y: 8.0,
    };
    assert_eq!(
        reopened.erase(EraseTarget::ExactBounds(bounds)),
        Ok(stroke.clone())
    );
    assert_eq!(
        reopened.capture(Stroke {
            sequence: 8,
            ..stroke
        }),
        Err(InkError::DuplicateId)
    );
    assert_eq!(reopened.replay(), &[dot]);
}

const SCOPE: Scope = Scope {
    tenant_id: 1,
    owner_id: 2,
    page_id: [3; 16],
};
const ACCESS: Access = Access {
    tenant_id: SCOPE.tenant_id,
    actor_id: SCOPE.owner_id,
    page_id: SCOPE.page_id,
    ink_allowed: true,
};
const LINE: InkStroke<'static> = InkStroke {
    tool: Tool::Pencil,
    color: InkColor::Blue,
    width: 2.0,
    points: &PATH,
};
const MARK: InkStroke<'static> = InkStroke {
    tool: Tool::Highlighter,
    color: InkColor::Yellow,
    width: 8.0,
    points: &[PATH[1]],
};

fn log(replica: u64) -> InkOpLog {
    InkOpLog::new(SCOPE, replica, 16.0, 8.0).unwrap()
}

fn ids(log: &InkOpLog) -> Vec<StrokeId> {
    log.visible(ACCESS)
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

fn snapshot(strokes: &[InkStroke<'_>]) -> Vec<u8> {
    InkCanvas {
        scope: OwnerOnly,
        width: 16.0,
        height: 8.0,
        strokes,
    }
    .canonicalize()
    .unwrap()
    .canonical_bytes()
    .to_vec()
}

#[test]
fn redo_after_remote_draw_restores_original_paint_order_and_canonical_bytes() {
    let mut left = log(1);
    let mut right = log(2);
    let line = left.draw(ACCESS, LINE).unwrap();
    let mark = right.draw(ACCESS, MARK).unwrap();
    left.undo(ACCESS).unwrap();
    left.merge(ACCESS, &right).unwrap();
    assert_eq!(ids(&left), [mark]);
    assert_eq!(left.undo(ACCESS), Err(LogError::NothingToUndo));
    assert_eq!(left.redo(ACCESS).unwrap().counter, 3);
    right.merge(ACCESS, &left).unwrap();
    for replica in [&left, &right] {
        assert_eq!(ids(replica), [line, mark]);
        let visible = replica.visible(ACCESS).unwrap();
        assert_eq!(visible[0].1.points[0].x.to_bits(), 0);
        assert_eq!(
            snapshot(&[visible[0].1, visible[1].1]),
            snapshot(&[LINE, MARK])
        );
    }
}

#[test]
fn stale_delivery_cannot_resurrect_an_erasure_or_a_discarded_redo() {
    let mut writer = log(1);
    let mut peer = log(2);
    let line = writer.draw(ACCESS, LINE).unwrap();
    let erased = writer.erase(ACCESS, line).unwrap().unwrap();
    assert_eq!(writer.erase(ACCESS, line), Ok(None));
    assert_eq!(writer.undo(ACCESS).unwrap().counter, erased.counter + 1);
    peer.merge(ACCESS, &writer).unwrap();
    assert_eq!(ids(&peer), [line]);
    writer.redo(ACCESS).unwrap();
    assert!(ids(&writer).is_empty());
    writer.undo(ACCESS).unwrap();
    let mark = writer.draw(ACCESS, MARK).unwrap();
    writer.merge(ACCESS, &peer).unwrap();
    assert_eq!(writer.redo(ACCESS), Err(LogError::NothingToRedo));
    peer.merge(ACCESS, &writer).unwrap();
    assert_eq!(ids(&peer), [line, mark]);
}

#[test]
fn divergent_writer_rejects_the_whole_merge_including_unrelated_draws() {
    let mut local = log(2);
    let line = local.draw(ACCESS, LINE).unwrap();
    let mut fork = log(2);
    fork.draw(ACCESS, MARK).unwrap();
    let mut incoming = log(1);
    incoming.merge(ACCESS, &fork).unwrap();
    incoming.draw(ACCESS, LINE).unwrap();
    assert_eq!(
        local.merge(ACCESS, &incoming),
        Err(LogError::ReplicaConflict)
    );
    assert_eq!(ids(&local), [line]);
    assert_eq!(local.undo(ACCESS).unwrap().counter, 2);
    assert!(ids(&local).is_empty());
}
