use super::*;
use files::Collection::{Favorites, Recent, SharedByMe, SharedWithMe};
use setjoin_contracts::ids::VersionId;

fn actor(id: i64) -> ActorId {
    ActorId::new(id).unwrap()
}

fn binding() -> Binding {
    Binding {
        tenant_id: 7,
        space: SpaceId::new(11).unwrap(),
        owner: actor(13),
        actor: actor(13),
        generation: Generation(17),
        revision: 19,
    }
}

fn other_bindings() -> [Binding; 6] {
    let b = binding();
    [
        Binding { tenant_id: 8, ..b },
        Binding {
            space: SpaceId::new(12).unwrap(),
            ..b
        },
        Binding {
            owner: actor(14),
            ..b
        },
        Binding {
            actor: actor(14),
            ..b
        },
        Binding {
            generation: Generation(18),
            ..b
        },
        Binding { revision: 20, ..b },
    ]
}

fn guard_for(b: Binding, now: i64) -> Guard {
    Guard::bind(Some(b.tenant_id), b.actor, b.generation, b, now).unwrap()
}

fn guard() -> Guard {
    guard_for(binding(), 50)
}

#[test]
fn rejects_unverified_mismatched_or_zero_scope_and_clock() {
    let b = binding();
    for domain in [None, Some(8), Some(0)] {
        assert!(Guard::bind(domain, b.actor, b.generation, b, 0).is_err());
    }
    for id in [0, -1] {
        let bad = Binding { tenant_id: id, ..b };
        assert!(Guard::bind(Some(id), b.actor, b.generation, bad, 0).is_err());
        assert!(ActorId::new(id).is_err());
        assert!(SpaceId::new(id).is_err());
        assert!(NodeId::new(id).is_err());
        assert!(VersionId::new(id).is_err());
    }
    let bind = |scope, now| Guard::bind(Some(7), b.actor, b.generation, scope, now);
    assert!(bind(b, 0).is_ok());
    assert!(bind(b, -1).is_err());
    assert!(bind(
        Binding {
            actor: actor(9),
            ..b
        },
        0
    )
    .is_err());
    assert!(bind(
        Binding {
            generation: Generation(16),
            ..b
        },
        0
    )
    .is_err());
    assert!(bind(Binding { revision: 0, ..b }, 0).is_err());
    let zero = Binding {
        generation: Generation(0),
        ..b
    };
    assert!(Guard::bind(Some(7), b.actor, zero.generation, zero, 0).is_err());
}

const LINK: link::LinkRef = link::LinkRef {
    target: link::Target {
        tenant_id: 7,
        space_id: 11,
        node_id: 23,
        kind: link::Kind::File,
    },
    link_id: 29,
    generation: 31,
};
const OWNER: link::Principal = link::Principal {
    tenant_id: 7,
    identity: link::Identity::Member(13),
};
const MEMBER: link::Principal = link::Principal {
    tenant_id: 7,
    identity: link::Identity::Member(37),
};
const GUEST: link::Principal = link::Principal {
    tenant_id: 7,
    identity: link::Identity::External(37),
};
const OFFER: link::Offer<'static> = link::Offer {
    recipients: &[MEMBER, GUEST],
    terms: link::Terms {
        expires_at: Some(70),
        download: true,
    },
};
const MEMBER_GRANT: link::Grant = link::Grant {
    principal: MEMBER,
    source: link::Source::Link(LINK),
    terms: OFFER.terms,
};
const GUEST_GRANT: link::Grant = link::Grant {
    principal: GUEST,
    ..MEMBER_GRANT
};
const GRANTS: &[link::Grant] = &[MEMBER_GRANT, GUEST_GRANT];

fn acl(grants: &[link::Grant]) -> ResendAcl<'_> {
    ResendAcl {
        binding: binding(),
        current: LINK,
        grants,
        terms: OFFER.terms,
    }
}

fn existing() -> link::ShareLink {
    link::ShareLink::from_existing(LINK, OWNER, 40, OFFER, false).unwrap()
}

#[test]
fn every_recipient_needs_a_live_link_grant_and_failure_never_rotates() {
    let mut state = existing();
    assert_eq!(
        guard().resend(&mut state, LINK, OFFER, |_| None),
        Err(Denied)
    );
    assert_eq!(
        guard().resend(&mut state, LINK, OFFER, |_| Some(acl(&GRANTS[..1]))),
        Err(Denied)
    );
    for bad in [
        MEMBER_GRANT,
        link::Grant {
            source: link::Source::Direct(LINK.target),
            ..GUEST_GRANT
        },
        link::Grant {
            source: link::Source::Inherited(LINK.target),
            ..GUEST_GRANT
        },
        link::Grant {
            terms: link::Terms {
                expires_at: Some(50),
                download: true,
            },
            ..GUEST_GRANT
        },
        link::Grant {
            terms: link::Terms {
                expires_at: Some(69),
                download: true,
            },
            ..GUEST_GRANT
        },
        link::Grant {
            terms: link::Terms {
                download: false,
                ..OFFER.terms
            },
            ..GUEST_GRANT
        },
        link::Grant {
            principal: link::Principal {
                tenant_id: 8,
                ..GUEST
            },
            ..GUEST_GRANT
        },
    ] {
        let rows = [MEMBER_GRANT, bad];
        assert_eq!(
            guard().resend(&mut state, LINK, OFFER, |_| Some(acl(&rows))),
            Err(Denied)
        );
    }
    let next = guard()
        .resend(&mut state, LINK, OFFER, |expected| {
            assert_eq!(expected, LINK);
            Some(acl(GRANTS))
        })
        .unwrap();
    assert_eq!(
        next,
        link::LinkRef {
            generation: 32,
            ..LINK
        }
    );
    assert_eq!(
        guard().resend(&mut state, LINK, OFFER, |_| Some(acl(GRANTS))),
        Err(Denied)
    );
    // A new live link reference cannot make old recipient grants current.
    assert_eq!(
        guard().resend(&mut state, next, OFFER, |_| {
            Some(ResendAcl {
                current: next,
                ..acl(GRANTS)
            })
        }),
        Err(Denied)
    );
}

#[test]
fn live_grant_cannot_expand_stored_audience_or_wrap_link_generation() {
    let single = link::Offer {
        recipients: &[MEMBER],
        ..OFFER
    };
    let mut state = link::ShareLink::from_existing(LINK, OWNER, 40, single, false).unwrap();
    assert_eq!(
        guard().resend(&mut state, LINK, OFFER, |_| Some(acl(GRANTS))),
        Err(Denied)
    );
    let last = link::LinkRef {
        generation: u64::MAX,
        ..LINK
    };
    let rows = [link::Grant {
        source: link::Source::Link(last),
        ..MEMBER_GRANT
    }];
    let mut exhausted = link::ShareLink::from_existing(last, OWNER, 40, single, false).unwrap();
    assert_eq!(
        guard().resend(&mut exhausted, last, single, |_| {
            Some(ResendAcl {
                current: last,
                ..acl(&rows)
            })
        }),
        Err(Denied)
    );
}

#[test]
fn only_owner_can_narrow_within_live_ceiling_until_exclusive_expiry() {
    let mut state = existing();
    for binding in other_bindings() {
        assert_eq!(
            guard().resend(&mut state, LINK, OFFER, |_| {
                Some(ResendAcl {
                    binding,
                    ..acl(GRANTS)
                })
            }),
            Err(Denied)
        );
    }
    let reader = Binding {
        actor: actor(37),
        ..binding()
    };
    assert_eq!(
        guard_for(reader, 50).resend(&mut state, LINK, OFFER, |_| {
            Some(ResendAcl {
                binding: reader,
                ..acl(GRANTS)
            })
        }),
        Err(Denied)
    );
    for terms in [
        link::Terms {
            expires_at: Some(50),
            download: true,
        },
        link::Terms {
            expires_at: Some(69),
            download: true,
        },
        link::Terms {
            expires_at: None,
            download: false,
        },
    ] {
        assert_eq!(
            guard().resend(&mut state, LINK, OFFER, |_| {
                Some(ResendAcl {
                    terms,
                    ..acl(GRANTS)
                })
            }),
            Err(Denied)
        );
    }
    for end in [None, Some(50), Some(71)] {
        let offer = link::Offer {
            terms: link::Terms {
                expires_at: end,
                download: false,
            },
            ..OFFER
        };
        assert_eq!(
            guard().resend(&mut state, LINK, offer, |_| Some(acl(GRANTS))),
            Err(Denied)
        );
    }
    let narrow = link::Offer {
        recipients: &[MEMBER],
        terms: link::Terms {
            expires_at: Some(70),
            download: false,
        },
    };
    assert!(guard_for(binding(), 69)
        .resend(&mut state, LINK, narrow, |_| { Some(acl(&GRANTS[..1])) })
        .is_ok());
    assert_eq!(
        guard_for(binding(), 70).resend(&mut existing(), LINK, OFFER, |_| { Some(acl(GRANTS)) }),
        Err(Denied)
    );
}

#[test]
fn invalid_or_foreign_link_never_reaches_lookup_and_revocation_is_terminal() {
    let mut state = existing();
    for expected in [
        link::LinkRef { link_id: 0, ..LINK },
        link::LinkRef {
            generation: 0,
            ..LINK
        },
        link::LinkRef {
            target: link::Target {
                node_id: -1,
                ..LINK.target
            },
            ..LINK
        },
        link::LinkRef {
            target: link::Target {
                space_id: 12,
                ..LINK.target
            },
            ..LINK
        },
        link::LinkRef {
            target: link::Target {
                tenant_id: 8,
                ..LINK.target
            },
            ..LINK
        },
    ] {
        let mut called = false;
        assert_eq!(
            guard().resend(&mut state, expected, OFFER, |_| {
                called = true;
                None
            }),
            Err(Denied)
        );
        assert!(!called);
    }
    let mut revoked = link::ShareLink::from_existing(LINK, OWNER, 40, OFFER, true).unwrap();
    assert_eq!(
        guard().resend(&mut revoked, LINK, OFFER, |_| Some(acl(GRANTS))),
        Err(Denied)
    );
}

fn source(id: i64) -> media::Source {
    media::Source {
        tenant_id: 7,
        space: binding().space,
        node: NodeId::new(id).unwrap(),
        version: VersionId::new(id + 100).unwrap(),
    }
}

fn grant(id: i64) -> ReadGrant {
    ReadGrant {
        binding: binding(),
        source: source(id),
        expires_at: Some(51),
        access: files::Access::Metadata,
    }
}

fn file(id: i64) -> files::File<'static> {
    let s = source(id);
    files::File {
        scope: files::Scope {
            tenant_id: 7,
            actor: binding().actor,
            revision: 19,
        },
        key: files::FileKey {
            space: s.space,
            node: s.node,
        },
        version: s.version,
        parent: None,
        name: "synthetic",
        modified_at: 0,
        access: files::Access::MetadataAndPreview,
    }
}

fn reference(id: i64, collection: files::Collection, occurred_at: u64) -> files::Reference {
    files::Reference {
        scope: file(id).scope,
        key: file(id).key,
        collection,
        occurred_at,
    }
}

fn query(collection: files::Collection) -> files::Query<'static> {
    files::Query {
        view: files::View::List(collection),
        space: Some(binding().space),
        sort: files::Sort::Newest,
        limit: 1,
    }
}

#[test]
fn collections_count_and_page_only_readable_current_versions() {
    let mut items = [1, 2, 3, 4, 5, 6, 7].map(file);
    items[5].access = files::Access::Denied;
    let mut grants = [1, 2, 3, 4, 5, 6].map(grant);
    grants[2].access = files::Access::Denied;
    grants[3].expires_at = Some(50);
    grants[4].source.version = source(9).version;
    for collection in [Recent, SharedWithMe, SharedByMe, Favorites] {
        let mut refs = [1, 2, 3, 4, 5, 6, 7].map(|id| reference(id, collection, id as u64));
        let mut all = refs.to_vec();
        all.push(reference(1, collection, 3));
        let q = query(collection);
        let page = guard().page(&items, &all, &grants, q, None).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.nodes, [source(1).node]);
        assert_eq!(format!("{page:?}"), "Page([redacted])");
        assert!(page.next.is_some());
        let last = guard().page(&items, &all, &grants, q, page.next).unwrap();
        assert_eq!(last.nodes, [source(2).node]);
        assert!(last.next.is_none());

        refs[0].collection = if collection == Recent {
            Favorites
        } else {
            Recent
        };
        let search = files::Query {
            view: files::View::Search {
                text: "THET",
                within: Some(collection),
            },
            ..q
        };
        let found = guard().page(&items, &refs, &grants, search, None).unwrap();
        assert_eq!(found.nodes, [source(2).node]);
        assert_eq!(found.total, 1);
    }
}

#[test]
fn incoming_share_needs_live_access_even_for_identical_references() {
    let b = Binding {
        owner: actor(41),
        ..binding()
    };
    let grant = ReadGrant {
        binding: b,
        expires_at: None,
        ..grant(1)
    };
    let refs = [reference(1, SharedWithMe, 1)];
    let page = |rows: &[ReadGrant]| {
        guard_for(b, 50)
            .page(&[file(1)], &refs, rows, query(SharedWithMe), None)
            .unwrap()
    };
    assert_eq!(page(&[grant]).total, 1);
    assert_eq!(page(&[]).total, 0);
}

#[test]
fn wrong_scope_or_unbounded_search_aborts_even_with_no_visible_hits() {
    let q = query(Recent);
    for invalid in [
        files::Query { space: None, ..q },
        files::Query {
            space: Some(SpaceId::new(12).unwrap()),
            ..q
        },
        files::Query {
            view: files::View::Search {
                text: "x",
                within: None,
            },
            ..q
        },
        files::Query { limit: 0, ..q },
        files::Query {
            limit: files::MAX_PAGE + 1,
            ..q
        },
    ] {
        assert!(guard().page(&[], &[], &[], invalid, None).is_err());
    }
    let mut foreign = file(2);
    foreign.key.space = SpaceId::new(12).unwrap();
    let mut stale = file(2);
    stale.scope.revision -= 1;
    for bad in [foreign, stale] {
        assert!(guard().page(&[file(1), bad], &[], &[], q, None).is_err());
        let other = files::Reference {
            key: bad.key,
            scope: bad.scope,
            ..reference(2, Favorites, 1)
        };
        assert!(guard().page(&[], &[other], &[], q, None).is_err());
    }
}

#[test]
fn cursor_cannot_cross_owner_generation_or_collection() {
    let items = [file(1), file(2)];
    let refs = [reference(1, Recent, 2), reference(2, Recent, 1)];
    let grants = [grant(1), grant(2)];
    let q = query(Recent);
    let next = || guard().page(&items, &refs, &grants, q, None).unwrap().next;
    for b in other_bindings() {
        let live = grants.map(|grant| ReadGrant {
            binding: b,
            ..grant
        });
        assert!(guard_for(b, 50)
            .page(&items, &refs, &live, q, next())
            .is_err());
    }
    let favorites = refs.map(|r| files::Reference {
        collection: Favorites,
        ..r
    });
    assert!(guard()
        .page(&items, &favorites, &grants, query(Favorites), next())
        .is_err());
}

#[test]
fn malformed_or_duplicate_grants_never_return_a_partial_snapshot() {
    let check = |bad| {
        guard()
            .readable(&[grant(1), bad], media::MAX_ITEMS)
            .is_err()
    };
    for binding in other_bindings() {
        assert!(check(ReadGrant {
            binding,
            ..grant(2)
        }));
    }
    for source in [
        media::Source {
            tenant_id: 8,
            ..source(2)
        },
        media::Source {
            space: SpaceId::new(12).unwrap(),
            ..source(2)
        },
    ] {
        assert!(check(ReadGrant {
            source,
            access: files::Access::Denied,
            ..grant(2)
        }));
    }
    assert!(check(ReadGrant {
        expires_at: Some(0),
        ..grant(2)
    }));
    assert!(check(grant(1)));
    assert!(check(ReadGrant {
        access: files::Access::Denied,
        ..grant(1)
    }));
    assert!(guard().readable(&[grant(1)], 1).is_ok());
    assert!(guard().readable(&[grant(1)], 0).is_err());
}

fn media_item(id: i64, kind: media::Kind) -> media::Media<'static> {
    media::Media {
        source: source(id),
        kind,
        name: "synthetic",
        captured_at: None,
        imported_at: 0,
        preview_ready: true,
        recognition: media::Recognition::Unavailable,
    }
}

#[test]
fn only_current_readable_photos_and_scans_get_metadata_grants() {
    use media::Kind::{MultiPagePdf, Photo, Scan, Screenshot, Video};
    let items = [
        media_item(1, Photo),
        media_item(2, Scan),
        media_item(3, MultiPagePdf { pages: 2 }),
        media_item(4, Video),
        media_item(5, Screenshot),
        media_item(6, Photo),
        media_item(7, Scan),
        media_item(8, Photo),
        media_item(9, Scan),
    ];
    let mut rows = [1, 2, 3, 4, 5, 6, 7, 8].map(grant);
    rows[0].access = files::Access::MetadataAndPreview;
    rows[5].source.version = source(10).version;
    rows[6].access = files::Access::Denied;
    rows[7].expires_at = Some(50);
    let allowed = guard().media_grants(&items, &rows).unwrap();
    assert_eq!(
        allowed.keys().copied().collect::<Vec<_>>(),
        [1, 2, 3].map(source)
    );
    for access in allowed.values() {
        assert_eq!(access.actor, binding().actor);
        assert_eq!(access.generation, binding().generation);
        assert!(!access.preview && !access.process_original);
    }
    assert!(guard_for(binding(), 51)
        .media_grants(&items, &rows)
        .unwrap()
        .is_empty());
}

#[test]
fn foreign_media_aborts_before_filtering_even_for_unreadable_kinds() {
    let photo = media_item(1, media::Kind::Photo);
    for source in [
        media::Source {
            tenant_id: 8,
            ..source(1)
        },
        media::Source {
            space: SpaceId::new(12).unwrap(),
            ..source(1)
        },
    ] {
        let foreign = media::Media {
            source,
            ..media_item(2, media::Kind::Video)
        };
        assert!(guard()
            .media_grants(&[photo, foreign], &[grant(1)])
            .is_err());
    }
    assert!(guard()
        .media_grants(&vec![photo; media::MAX_ITEMS + 1], &[])
        .is_err());
}

fn hit(id: i64, timestamp: i64) -> media::Hit {
    media::Hit {
        original: source(id),
        timestamp,
        preview: None,
        searchable_ocr: false,
    }
}

#[test]
fn utc_midnight_floors_negative_seconds_and_preserves_ties_and_gaps() {
    assert!(group_days(&[]).is_empty());
    let days = group_days(&[
        hit(1, 253_402_300_799),
        hit(2, 86_400),
        hit(3, 86_399),
        hit(4, 0),
        hit(5, 0),
        hit(6, -1),
        hit(7, -86_400),
        hit(8, -86_401),
        hit(9, -62_135_596_800),
    ]);
    let keys: Vec<_> = days.iter().map(|day| day.days_since_epoch).collect();
    assert_eq!(keys, [2_932_896, 1, 0, -1, -2, -719_162]);
    assert_eq!(days[2].originals, [source(3), source(4), source(5)]);
    assert_eq!(days[3].originals, [source(6), source(7)]);
    assert_eq!(format!("{:?}", days[2]), "Day([redacted])");
}
