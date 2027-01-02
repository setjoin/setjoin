//! Drive F15 (#1004). Only member issuance uses the disposable database.
//! Media, live access decisions and scan outputs are supplied in memory.

use setjoin_authz::principals::UserPrincipal;
use setjoin_conformance::harness::request_tx;
use setjoin_contracts::ids::{ActorId, Generation, NodeId, SpaceId, VersionId};
use setjoin_drive::{
    photo_scan_index::{
        Capabilities, Error, Grant, Hit, Kind, Media, Processor, Query, Recognition, ScanResult,
        Scope, Source, MAX_ITEMS, MAX_NAME_BYTES, MAX_OCR_BYTES, MAX_PAGES, MAX_QUERY_BYTES,
    },
    recent_shared_favorites::Access,
    sharing_views_guard::{timeline, Binding, Day, Denied, ReadGrant},
};
use tokio::sync::OnceCell;

const LOCAL: Capabilities = Capabilities {
    preview: Processor::Local,
    screenshots: false,
    scan: Processor::Local,
    multi_page_pdf: true,
    ocr: Processor::Local,
};

fn window<'a>() -> Query<'a> {
    Query {
        from_inclusive: -1,
        until_exclusive: 86_400,
        contains: None,
        album: None,
    }
}

async fn issue_member() -> UserPrincipal {
    let app = std::env::var("DB_APP_DSN").expect("test app connection");
    let factory = request_tx(&app, 1).expect("open test request transactions");
    assert!(!factory.has_admin_worker_pool());
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect fixture owner");
    let driver = tokio::spawn(connection);
    let row = client
        .query_one(
            "WITH tenant AS (
                 INSERT INTO domains(name, is_local)
                 VALUES ('f15-' || gen_random_uuid()::text || '.test', true)
                 RETURNING id, name
             )
             INSERT INTO users(username, domain_id, email, display_name)
             SELECT 'member@' || name, id, 'member@' || name, 'Drive member' FROM tenant
             RETURNING id, domain_id, email",
            &[],
        )
        .await
        .expect("create isolated member");
    let actor = ActorId::new(row.get(0)).unwrap();
    let tenant: i64 = row.get(1);
    let result = factory.mint_capability_user(actor, row.get(2), "").await;

    // Clean up before checking issuance so an error cannot strand the fixture.
    let removed = client
        .execute(
            "WITH removed AS (
                 DELETE FROM users WHERE id = $1 AND domain_id = $2 RETURNING domain_id
             )
             DELETE FROM domains WHERE id = $2 AND id IN (SELECT domain_id FROM removed)",
            &[&actor.get(), &tenant],
        )
        .await;
    drop(client);
    driver.await.unwrap().unwrap();
    assert_eq!(removed.unwrap(), 1);
    let user = result.expect("issue verified member");
    assert_eq!(user.user(), actor);
    assert_eq!(user.domain_id(), Some(tenant));
    user
}

struct Library {
    user: UserPrincipal,
    binding: Binding,
    scope: Scope,
}

async fn library() -> &'static Library {
    static LIBRARY: OnceCell<Library> = OnceCell::const_new();
    LIBRARY
        .get_or_init(|| async {
            let user = issue_member().await;
            let binding = Binding {
                tenant_id: user.domain_id().unwrap(),
                space: SpaceId::new(17).unwrap(),
                owner: user.user(),
                actor: user.user(),
                generation: user.generation(),
                revision: 3,
            };
            let scope = Scope::new(&user, binding.tenant_id, binding.space).unwrap();
            Library {
                user,
                binding,
                scope,
            }
        })
        .await
}

impl Library {
    fn source(&self, id: i64) -> Source {
        Source {
            tenant_id: self.binding.tenant_id,
            space: self.binding.space,
            node: NodeId::new(id).unwrap(),
            version: VersionId::new(10_000 + id).unwrap(),
        }
    }

    fn photo<'a>(&self, id: i64, captured_at: Option<i64>) -> Media<'a> {
        Media {
            source: self.source(id),
            kind: Kind::Photo,
            name: "page.jpg",
            captured_at,
            imported_at: 40,
            preview_ready: true,
            recognition: Recognition::Unavailable,
        }
    }

    fn grant(&self, source: Source) -> Grant {
        Grant {
            actor: self.binding.actor,
            generation: self.binding.generation,
            source,
            preview: true,
            process_original: true,
        }
    }

    fn read(&self, source: Source) -> ReadGrant {
        ReadGrant {
            binding: self.binding,
            source,
            expires_at: None,
            access: Access::Metadata,
        }
    }
}

#[tokio::test]
async fn album_groups_current_photos_by_utc_day_and_rechecks_expiry() {
    let lib = library().await;
    let items = [
        lib.photo(3, None),
        lib.photo(2, Some(-1)),
        lib.photo(1, Some(40)),
        lib.photo(4, Some(0)),
        lib.photo(5, Some(86_400)),
        lib.photo(6, Some(-2)),
        lib.photo(7, Some(80)),
        lib.photo(8, Some(90)),
    ];
    let mut grants = items.map(|item| lib.read(item.source));
    grants[0].expires_at = Some(100);
    grants[6].source.version = lib.source(70).version;
    let album = [1, 2, 3, 4, 5, 6, 7].map(|id| lib.source(id));
    let query = Query {
        album: Some(&album),
        ..window()
    };
    let days = |now, acl: &[ReadGrant]| timeline(&lib.user, lib.binding, now, &items, acl, query);
    let expected = |ids: &[i64]| {
        [
            Day {
                days_since_epoch: 0,
                originals: ids.iter().map(|&id| lib.source(id)).collect(),
            },
            Day {
                days_since_epoch: -1,
                originals: vec![lib.source(2)],
            },
        ]
    };
    assert_eq!(days(99, &grants).unwrap(), expected(&[1, 3, 4]));
    assert_eq!(days(100, &grants).unwrap(), expected(&[1, 4]));
    assert_eq!(days(99, &grants[1..]).unwrap(), expected(&[1, 4]));
    grants[7].binding.revision -= 1;
    assert_eq!(days(99, &grants), Err(Denied));
}

#[tokio::test]
async fn selected_photos_require_fresh_original_access_before_scan() -> Result<(), Error> {
    let lib = library().await;
    let items = [lib.photo(1, Some(10)), lib.photo(2, Some(20))];
    let live = |source| Some(lib.grant(source));
    let hits = lib.scope.timeline(&items, window(), LOCAL, live)?;
    let pages: Vec<_> = hits.iter().map(|hit| hit.original).collect();
    assert_eq!(pages, [lib.source(2), lib.source(1)]);
    assert_eq!(hits[1].preview, Some(Kind::Photo));

    let last = lib.grant(pages[1]);
    for (decision, error) in [
        (None, Error::AccessDenied),
        (
            Some(Grant {
                process_original: false,
                ..last
            }),
            Error::AccessDenied,
        ),
        (
            Some(Grant {
                generation: Generation(last.generation.0 + 1),
                ..last
            }),
            Error::OutOfScope,
        ),
        (
            Some(Grant {
                source: pages[0],
                ..last
            }),
            Error::OutOfScope,
        ),
    ] {
        let lookup = |s| if s == pages[1] { decision } else { live(s) };
        assert_eq!(lib.scope.plan_scan(&pages, LOCAL, lookup), Err(error));
    }

    let plan = lib.scope.plan_scan(&pages, LOCAL, live)?;
    let pdf = Kind::MultiPagePdf { pages: 2 };
    assert_eq!(plan.derivative(), Some(pdf));
    assert!(plan.recognize());
    let result = plan.verify_output(Some(lib.source(3)))?;
    assert_eq!(result.originals, pages.as_slice());
    let source = result.derivative.unwrap();
    assert_eq!(source, lib.source(3));
    let scan = Media {
        source,
        kind: pdf,
        name: "receipt.pdf",
        recognition: Recognition::Ready {
            source,
            text: "Order\nA-42",
            confidence: 0.9,
        },
        ..lib.photo(3, None)
    };
    let search = Query {
        contains: Some("A-42"),
        ..window()
    };
    assert_eq!(
        lib.scope.timeline(&[scan], search, LOCAL, live)?,
        [Hit {
            original: source,
            timestamp: 40,
            preview: Some(pdf),
            searchable_ocr: true
        }]
    );
    let preview_only = |s| {
        Some(Grant {
            process_original: false,
            ..lib.grant(s)
        })
    };
    assert!(lib
        .scope
        .timeline(&[scan], search, LOCAL, preview_only)?
        .is_empty());
    let external = Capabilities {
        ocr: Processor::External,
        ..LOCAL
    };
    assert!(lib
        .scope
        .timeline(&[scan], search, external, live)?
        .is_empty());

    let shared = |query| {
        timeline(
            &lib.user,
            lib.binding,
            100,
            &[scan],
            &[lib.read(source)],
            query,
        )
    };
    assert!(shared(search).unwrap().is_empty());
    assert_eq!(
        shared(Query {
            contains: Some("receipt"),
            ..window()
        })
        .unwrap(),
        [Day {
            days_since_epoch: 0,
            originals: vec![source]
        }]
    );
    Ok(())
}

#[tokio::test]
async fn scan_page_limits_preserve_order_and_protect_the_last_original() -> Result<(), Error> {
    let lib = library().await;
    let live = |source| Some(lib.grant(source));
    let inputs: Vec<_> = (1_i64..)
        .take(MAX_PAGES + 1)
        .map(|id| lib.source(id))
        .collect();
    let mut pages = inputs[..MAX_PAGES].to_vec();
    pages.reverse();
    let output = inputs[MAX_PAGES];
    for invalid in [&inputs[..0], inputs.as_slice()] {
        assert_eq!(
            lib.scope.plan_scan(invalid, LOCAL, live),
            Err(Error::InvalidPages)
        );
    }
    assert_eq!(
        lib.scope.plan_scan(&[pages[0]; 2], LOCAL, live),
        Err(Error::DuplicateSource)
    );

    let single = lib.scope.plan_scan(&pages[..1], LOCAL, live)?;
    assert_eq!(single.derivative(), Some(Kind::Scan));
    assert!(single.recognize());
    let plan = lib.scope.plan_scan(&pages, LOCAL, live)?;
    assert_eq!(plan.originals(), pages.as_slice());
    assert_eq!(plan.derivative(), Some(Kind::MultiPagePdf { pages: 100 }));
    for derivative in [None, Some(output)] {
        assert_eq!(
            plan.verify_output(derivative)?,
            ScanResult {
                originals: &pages,
                derivative
            }
        );
    }
    let last = *pages.last().unwrap();
    for collision in [
        Source {
            node: last.node,
            ..output
        },
        Source {
            version: last.version,
            ..output
        },
    ] {
        assert_eq!(
            plan.verify_output(Some(collision)),
            Err(Error::OverwriteOriginal)
        );
    }
    let foreign = Source {
        tenant_id: output.tenant_id + 1,
        ..output
    };
    assert_eq!(plan.verify_output(Some(foreign)), Err(Error::OutOfScope));

    for caps in [
        Capabilities {
            scan: Processor::External,
            ..LOCAL
        },
        Capabilities {
            multi_page_pdf: false,
            ..LOCAL
        },
    ] {
        let fallback = lib.scope.plan_scan(&pages, caps, live)?;
        assert_eq!(fallback.derivative(), None);
        assert!(!fallback.recognize());
        assert_eq!(fallback.verify_output(None)?.originals, pages.as_slice());
        assert_eq!(
            fallback.verify_output(Some(output)),
            Err(Error::AccessDenied)
        );
    }
    Ok(())
}

#[tokio::test]
async fn snapshot_and_album_limits_apply_before_projection() -> Result<(), Error> {
    let lib = library().await;
    let items: Vec<_> = (1_i64..)
        .take(MAX_ITEMS + 1)
        .map(|id| lib.photo(id, None))
        .collect();
    let album: Vec<_> = items.iter().map(|item| item.source).collect();
    let project = |items: &[Media<'_>], album: &[Source]| {
        let query = Query {
            album: Some(album),
            ..window()
        };
        lib.scope
            .timeline(items, query, LOCAL, |s| Some(lib.grant(s)))
    };
    let full = &items[..MAX_ITEMS];
    let members = &album[..MAX_ITEMS];
    let hits = project(full, members)?;
    assert_eq!(hits.len(), 1_024);
    assert_eq!(
        hits.iter().map(|hit| hit.original).collect::<Vec<_>>(),
        members
    );
    assert_eq!(project(&items, members), Err(Error::TooManyItems));
    assert_eq!(project(full, &album), Err(Error::TooManyItems));
    assert_eq!(
        project(&[items[0]; 2], members),
        Err(Error::DuplicateSource)
    );
    assert_eq!(project(full, &[album[0]; 2]), Err(Error::DuplicateSource));
    let stale = Source {
        version: album[1].version,
        ..album[0]
    };
    assert!(project(full, &[stale])?.is_empty());
    Ok(())
}

#[tokio::test]
async fn invalid_final_document_rejects_the_entire_search_page() -> Result<(), Error> {
    let lib = library().await;
    let first = lib.photo(1, None);
    let source = lib.source(2);
    // Two-byte characters distinguish UTF-8 byte limits from character counts.
    let term = "é".repeat(MAX_QUERY_BYTES / 2);
    let text = "é".repeat(MAX_OCR_BYTES / 2);
    let name = "a".repeat(MAX_NAME_BYTES);
    let scan = Media {
        kind: Kind::MultiPagePdf { pages: MAX_PAGES },
        name: &name,
        recognition: Recognition::Ready {
            source,
            text: &text,
            confidence: 1.0,
        },
        ..lib.photo(2, Some(10))
    };
    let search = |item: Media<'_>, contains: Option<&str>| {
        let query = Query {
            contains,
            ..window()
        };
        lib.scope
            .timeline(&[first, item], query, LOCAL, |s| Some(lib.grant(s)))
    };
    assert_eq!(search(scan, None)?.len(), 2);
    assert_eq!(
        search(scan, Some(&term))?,
        [Hit {
            original: source,
            timestamp: 10,
            preview: Some(scan.kind),
            searchable_ocr: true
        }]
    );
    assert_eq!(
        search(scan, Some(&format!("{term}x"))),
        Err(Error::InvalidText)
    );
    let long_name = format!("{name}x");
    assert_eq!(
        search(
            Media {
                name: &long_name,
                ..scan
            },
            None
        ),
        Err(Error::InvalidText)
    );
    for pages in [0, 1, MAX_PAGES + 1] {
        let invalid = Media {
            kind: Kind::MultiPagePdf { pages },
            ..scan
        };
        assert_eq!(search(invalid, None), Err(Error::InvalidPages));
    }
    let stale = Source {
        version: first.source.version,
        ..source
    };
    let oversized = format!("{text}x");
    for (origin, content, confidence, error) in [
        (stale, text.as_str(), 1.0, Error::OutOfScope),
        (source, oversized.as_str(), 1.0, Error::InvalidText),
        (source, text.as_str(), f32::NAN, Error::InvalidRecognition),
    ] {
        let recognition = Recognition::Ready {
            source: origin,
            text: content,
            confidence,
        };
        assert_eq!(
            search(
                Media {
                    recognition,
                    ..scan
                },
                None
            ),
            Err(error)
        );
    }
    Ok(())
}
