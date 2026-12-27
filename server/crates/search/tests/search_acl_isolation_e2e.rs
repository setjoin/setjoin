#![forbid(unsafe_code)]

//! Candidate filtering and Exchange plan isolation. Live PostgreSQL grants
//! are checked separately by the reauthorization suite.

use setjoin_search::exchange_search_facade::{
    plan, Access, PlanError, RowScope, Scope, Surface, MAX_PREFIXES,
};
use setjoin_search::kql_exchange::{ParseError, Term, Text};
use setjoin_search::{
    CandidateQuery, DocCorpus, DocumentKey, IndexDocument, NormalizedQuery, QueryValidationError,
    ScopeHint, SearchConfig, SearchEdiscoveryPayload, SearchEngine, SearchError, SearchVisibility,
    TantivySearchEngine, MAX_CANDIDATE_LIMIT, MAX_QUERY_BYTES, MAX_QUERY_TERMS,
};

const MAIL: Surface = Surface::Indexed(DocCorpus::Mail);
const VIEWER: Scope<'static> = Scope {
    tenant_id: 7,
    abp_id: Some(11),
    access: Access::Personal {
        user_id: Some(23),
        mailbox_id: Some(41),
    },
};
const MESSAGE: RowScope = RowScope {
    surface: MAIL,
    tenant_id: 7,
    abp_id: Some(11),
    user_id: Some(23),
    mailbox_id: Some(41),
    visibility: SearchVisibility::Live,
};

#[test]
fn normalization_rejects_unsafe_terms_and_bounds_raw_utf8() {
    use QueryValidationError::*;

    let query = NormalizedQuery::parse(" \tInvoice\n  Q4 ").unwrap();
    assert_eq!(query.terms(), ["invoice", "q4"]);
    assert_eq!(
        query.query_hash(),
        NormalizedQuery::parse("invoice q4").unwrap().query_hash()
    );
    for (input, error) in [
        (" \t\n", Empty),
        ("invoice\0q4", ControlCharacter),
        ("invoice *q4", LeadingWildcard),
        ("invoice ?q4", LeadingWildcard),
        ("invoice /q.*/im", RegexNotAllowed),
    ] {
        assert_eq!(NormalizedQuery::parse(input), Err(error), "{input:?}");
    }

    let full = "é".repeat(MAX_QUERY_BYTES / 2);
    assert!(NormalizedQuery::parse(&full).is_ok());
    assert_eq!(
        NormalizedQuery::parse(&format!(" {full}")),
        Err(TooLong {
            bytes: MAX_QUERY_BYTES + 1,
            max: MAX_QUERY_BYTES,
        })
    );
    let terms = "x ".repeat(MAX_QUERY_TERMS);
    assert_eq!(
        NormalizedQuery::parse(&terms).unwrap().terms().len(),
        MAX_QUERY_TERMS
    );
    assert_eq!(
        NormalizedQuery::parse(&format!("{terms}x")),
        Err(TooManyTerms {
            terms: MAX_QUERY_TERMS + 1,
            max: MAX_QUERY_TERMS,
        })
    );
}

#[test]
fn kql_cannot_supply_scope_or_reset_prefix_budget_across_branches() {
    for field in ["tenant", "mailbox"] {
        let query = format!("invoice OR {field}:42");
        assert_eq!(
            plan(VIEWER, &[MAIL], &query).unwrap_err(),
            PlanError::InvalidKql(ParseError::UnknownField)
        );
    }
    let prefixes = ["inv*"; MAX_PREFIXES].join(" OR ");
    assert!(plan(VIEWER, &[MAIL], &prefixes).is_ok());
    assert_eq!(
        plan(
            VIEWER,
            &[MAIL],
            &format!("({prefixes}) AND NOT subject:pay*")
        )
        .unwrap_err(),
        PlanError::WildcardLimit
    );
}

#[tokio::test]
async fn tantivy_pages_exclude_other_mailboxes_and_held_mail() {
    let dir = tempfile::tempdir().unwrap();
    let engine = TantivySearchEngine::open_or_degraded(SearchConfig {
        tier2_enabled: true,
        index_dir: dir.path().to_owned(),
        query_timeout: std::time::Duration::from_secs(5),
        ..SearchConfig::default()
    });
    let mail = |mailbox_id, id, visibility| IndexDocument {
        key: DocumentKey::Mail {
            mailbox_id,
            id,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        },
        visibility,
        title: "Invoice".into(),
        body: None,
        headers: vec![],
        identifiers: vec![],
        sort_i64: id,
        sort_name: String::new(),
        crypto_sealed: false,
    };
    let docs = [
        mail(41, 1, SearchVisibility::Live),
        mail(42, 2, SearchVisibility::Live),
        mail(41, 3, SearchVisibility::ComplianceOnly),
        mail(41, 4, SearchVisibility::Live),
    ];
    engine.rebuild_epoch(&docs, 1, None).unwrap();
    let mut query = CandidateQuery {
        corpus: DocCorpus::Mail,
        scope_hint: ScopeHint::Mailbox(41),
        terms: NormalizedQuery::parse(" INVOICE ").unwrap(),
        visibility: SearchVisibility::Live,
        limit: 0,
        continuation: None,
        metadata_only: false,
        calculate_total: false,
    };
    assert_eq!(query.effective_limit(), 1);
    let first = engine.candidates(&query).await.unwrap();
    assert_eq!(first.keys.len(), 1);
    assert!(first.continuation.is_some());
    query.continuation = first.continuation;
    let second = engine.candidates(&query).await.unwrap();
    assert!(second.continuation.is_none());
    let mut keys = first.keys;
    keys.extend(second.keys);
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&docs[0].key) && keys.contains(&docs[3].key));

    query.visibility = SearchVisibility::ComplianceOnly;
    assert_eq!(
        engine.candidates(&query).await,
        Err(SearchError::InvalidCursor)
    );
    query.visibility = SearchVisibility::Live;
    query.scope_hint = ScopeHint::Mailbox(42);
    assert_eq!(
        engine.candidates(&query).await,
        Err(SearchError::InvalidCursor)
    );
    query.continuation = None;
    query.limit = u16::MAX;
    assert_eq!(query.effective_limit(), usize::from(MAX_CANDIDATE_LIMIT));
    assert_eq!(
        engine.candidates(&query).await.unwrap().keys,
        [docs[1].key.clone()]
    );
    query.scope_hint = ScopeHint::Mailbox(41);
    query.visibility = SearchVisibility::ComplianceOnly;
    assert_eq!(
        engine.candidates(&query).await.unwrap().keys,
        [docs[2].key.clone()]
    );
}

#[test]
fn personal_search_checks_every_scope_dimension_before_reading_content() {
    let search = plan(VIEWER, &[MAIL], "subject:invoice OR NOT isread:true").unwrap();
    let subject = "invoice";
    let matches = |term: &Term| match term {
        Term::Subject(Text::Word(word)) => Some(word == subject),
        Term::IsRead(expected) => Some(!expected),
        _ => None,
    };
    assert!(search.matches(MESSAGE, matches));
    for row in [
        RowScope {
            tenant_id: 8,
            ..MESSAGE
        },
        RowScope {
            mailbox_id: Some(42),
            ..MESSAGE
        },
        RowScope {
            mailbox_id: None,
            ..MESSAGE
        },
        RowScope {
            user_id: Some(24),
            ..MESSAGE
        },
        RowScope {
            user_id: None,
            ..MESSAGE
        },
        RowScope {
            abp_id: Some(12),
            ..MESSAGE
        },
        RowScope {
            abp_id: None,
            ..MESSAGE
        },
        RowScope {
            visibility: SearchVisibility::ComplianceOnly,
            ..MESSAGE
        },
        RowScope {
            surface: Surface::Contacts,
            ..MESSAGE
        },
    ] {
        assert!(!search.matches(row, |_| panic!("read denied row {row:?}")));
    }
    // Even a true first branch cannot compensate for missing read state.
    assert!(!search.matches(MESSAGE, |term| match term {
        Term::IsRead(_) => None,
        _ => matches(term),
    }));
}

#[test]
fn missing_mailbox_authority_rejects_the_whole_request() {
    let viewer = Scope {
        access: Access::Personal {
            user_id: Some(23),
            mailbox_id: None,
        },
        ..VIEWER
    };
    assert!(plan(viewer, &[Surface::Notes], "invoice").is_ok());
    assert_eq!(
        plan(viewer, &[Surface::Notes, MAIL], "invoice").unwrap_err(),
        PlanError::InvalidScope
    );
}

#[test]
fn discovery_job_requires_explicit_grants_and_preserves_tenant_boundary() {
    let job = SearchEdiscoveryPayload {
        search_id: 3,
        actor_id: 23,
    };
    let scope = |mailbox_ids| Scope {
        access: Access::AuthorizedEdiscovery {
            job: &job,
            mailbox_ids,
        },
        ..VIEWER
    };
    assert_eq!(
        plan(scope(&[]), &[MAIL], "invoice").unwrap_err(),
        PlanError::InvalidScope
    );
    let search = plan(scope(&[41, 42]), &[MAIL], "isread:true").unwrap();
    let held = RowScope {
        visibility: SearchVisibility::ComplianceOnly,
        ..MESSAGE
    };
    let read = |term: &Term| Some(matches!(term, Term::IsRead(true)));
    assert!(search.matches(held, read));
    assert!(search.matches(
        RowScope {
            mailbox_id: Some(42),
            ..held
        },
        read
    ));
    assert!(!search.matches(
        RowScope {
            mailbox_id: Some(43),
            ..held
        },
        read
    ));
    assert!(!search.matches(
        RowScope {
            tenant_id: 8,
            ..held
        },
        read
    ));
}
