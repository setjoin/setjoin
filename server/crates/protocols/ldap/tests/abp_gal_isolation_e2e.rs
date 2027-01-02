//! One fresh ABP binding per search, from decoded request to complete GAL projection.

use ldap3_proto::proto::{
    LdapDerefAliases, LdapFilter, LdapPartialAttribute, LdapResult, LdapResultCode,
    LdapSearchRequest, LdapSearchResultEntry, LdapSearchResultReference, LdapSearchScope,
};
use setjoin_ldap::{
    abp_filter::{AbpFilter, AddressBookPolicy, Entry, Membership, Recipient, View},
    abp_gal_filter::{AbpGalFilter, GalError, GalRevision, GalSnapshot},
    address_list_eval::{RecipientType, MAX_PAGE_SIZE},
    attr_redaction_acl::{AclError, ReadGrants, MAX_GROUPS},
    search_timeout_guard::{SearchPrincipal, MAX_SIZE_LIMIT, MAX_TIME_LIMIT_SECONDS},
    vlv_sort_plan::MAX_CANDIDATES,
};

const DOMAIN: &str = "dc=example,dc=test";
const PEOPLE: &str = "ou=People,dc=example,dc=test";
const READER: SearchPrincipal = SearchPrincipal {
    tenant_id: 12,
    user_id: 41,
};
const REVISION: GalRevision = GalRevision {
    reader_id: READER.user_id,
    mailbox_id: 82,
    assignment_generation: 4,
    policy_generation: 3,
    directory_generation: 9,
};
const POLICY: AddressBookPolicy = AddressBookPolicy {
    tenant_id: READER.tenant_id,
    id: 23,
    global_address_list_id: 31,
    room_list_id: 32,
    offline_address_book_id: 33,
};
const MAYA: Recipient<'static> = Recipient {
    tenant_id: POLICY.tenant_id,
    id: 1,
    abp_id: Some(POLICY.id),
    dn: "uid=maya,ou=People,dc=example,dc=test",
    kind: RecipientType::UserMailbox,
    hidden: false,
    membership: Membership {
        gal: Some(POLICY.global_address_list_id),
        room_list: None,
        oab: None,
    },
};
const TEAM: Recipient<'static> = Recipient {
    id: 2,
    dn: "cn=Design,ou=Groups,dc=example,dc=test",
    kind: RecipientType::DistributionGroup,
    ..MAYA
};

fn request() -> LdapSearchRequest {
    LdapSearchRequest {
        base: PEOPLE.into(),
        scope: LdapSearchScope::OneLevel,
        aliases: LdapDerefAliases::Never,
        sizelimit: 0,
        timelimit: 0,
        typesonly: false,
        filter: LdapFilter::Present("cn".into()),
        attrs: vec!["*".into()],
    }
}

fn attr(name: &str, value: &str) -> LdapPartialAttribute {
    LdapPartialAttribute {
        atype: name.into(),
        vals: vec![value.as_bytes().to_vec()],
    }
}

fn entry<'a>(recipient: Recipient<'a>, attributes: &'a [LdapPartialAttribute]) -> Entry<'a> {
    Entry {
        recipient,
        attributes,
        member_of: &[],
        grants: ReadGrants {
            cn: true,
            member_of: true,
            ..ReadGrants::default()
        },
    }
}

fn completion(code: LdapResultCode) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: String::new(),
        referral: vec![],
    }
}

fn snapshot<'a>(entries: &'a [Entry<'a>], done: &'a LdapResult) -> GalSnapshot<'a> {
    GalSnapshot {
        revision: REVISION,
        tenant_id: POLICY.tenant_id,
        abp_id: POLICY.id,
        gal_id: POLICY.global_address_list_id,
        entries,
        references: &[],
        done,
    }
}

fn bind(root: &str) -> Result<AbpGalFilter<'_>, GalError> {
    bind_at(root, REVISION)
}

fn bind_at(root: &str, revision: GalRevision) -> Result<AbpGalFilter<'_>, GalError> {
    let assigned = Some(POLICY.id);
    AbpGalFilter::new(Some(READER), assigned, POLICY, revision, DOMAIN, root)
}

fn search(
    query: &LdapSearchRequest,
    rows: &[Entry<'_>],
    limit: usize,
) -> Result<Vec<LdapSearchResultEntry>, GalError> {
    let done = completion(LdapResultCode::Success);
    bind(DOMAIN)?.search(query, snapshot(rows, &done), limit)
}

#[test]
fn oab_keeps_contacts_with_the_same_display_name_distinct() -> Result<(), AclError> {
    let open = || AbpFilter::new(Some(READER), Some(POLICY.id), POLICY, DOMAIN);
    let book = View::OfflineAddressBook {
        tenant_id: POLICY.tenant_id,
        abp_id: POLICY.id,
        book_id: POLICY.offline_address_book_id,
    };
    let west = Recipient {
        id: 9,
        dn: "uid=west,ou=Contacts,dc=example,dc=test",
        kind: RecipientType::MailContact,
        membership: Membership {
            oab: Some(POLICY.offline_address_book_id),
            ..MAYA.membership
        },
        ..MAYA
    };
    let east = Recipient {
        id: 3,
        dn: "uid=east,ou=Contacts,dc=example,dc=test",
        ..west
    };
    let name = "Éloïse 陈 & 李";
    let west_mail = "Eloise.West@example.test";
    let east_mail = "Eloise.East@example.test";
    let west_attrs = [attr("displayName", name), attr("mail", west_mail)];
    let east_attrs = [attr("displayName", name), attr("mail", east_mail)];
    let mut rows = [entry(west, &west_attrs), entry(east, &east_attrs)];
    for row in &mut rows {
        row.grants.mail = true;
        row.grants.display_name = true;
    }

    let query = LdapSearchRequest {
        base: "ou=Contacts,dc=example,dc=test".into(),
        filter: LdapFilter::Equality("displayName".into(), "éloïse 陈 & 李".into()),
        attrs: vec!["DISPLAYNAME".into(), "mail".into()],
        ..request()
    };
    let expected = [
        LdapSearchResultEntry {
            dn: west.dn.into(),
            attributes: vec![attr("mail", west_mail), attr("displayName", name)],
        },
        LdapSearchResultEntry {
            dn: east.dn.into(),
            attributes: vec![attr("mail", east_mail), attr("displayName", name)],
        },
    ];
    assert!(open()?.search(book, &query, &[], 2)?.is_empty());
    assert_eq!(open()?.search(book, &query, &rows, 1)?, &expected[..1]);
    assert_eq!(open()?.search(book, &query, &rows, 2)?, expected);

    // Updating one contact leaves the other discoverable under the original name.
    let renamed = "Éloïse 陈 & 李 (西)";
    let changed = [attr("displayName", renamed), attr("mail", west_mail)];
    rows[0].attributes = &changed;
    assert_eq!(open()?.search(book, &query, &rows, 2)?, &expected[1..]);
    let direct = LdapSearchRequest {
        base: west.dn.into(),
        scope: LdapSearchScope::Base,
        filter: LdapFilter::Present("mail".into()),
        ..query
    };
    assert_eq!(
        open()?.lookup_dn(book, &direct, &rows)?,
        Some(LdapSearchResultEntry {
            dn: west.dn.into(),
            attributes: vec![attr("mail", west_mail), attr("displayName", renamed)],
        })
    );
    Ok(())
}

#[test]
fn group_search_and_direct_lookup_follow_current_visibility_and_grants() -> Result<(), GalError> {
    let private = Recipient {
        id: 3,
        dn: "cn=Planning,ou=Groups,dc=example,dc=test",
        hidden: true,
        ..TEAM
    };
    let attrs = [
        attr("cn", "Maya"),
        attr("title", "Designer"),
        attr("memberOf", private.dn),
    ];
    let links = [private, TEAM];
    let mut rows = [entry(MAYA, &attrs)];
    rows[0].member_of = &links;
    let mut query = request();
    query.filter = LdapFilter::And(vec![
        LdapFilter::Equality("CN".into(), "maya".into()),
        LdapFilter::Equality("memberOf".into(), TEAM.dn.into()),
    ]);
    let expected = vec![LdapSearchResultEntry {
        dn: MAYA.dn.into(),
        attributes: vec![attr("cn", "Maya"), attr("memberOf", TEAM.dn)],
    }];
    let hits = search(&query, &rows, 1)?;
    assert_eq!(hits, expected);

    query.base.clone_from(&hits[0].dn);
    query.scope = LdapSearchScope::Base;
    assert_eq!(search(&query, &rows, 1)?, expected);
    query.filter = LdapFilter::Equality("memberOf".into(), private.dn.into());
    assert!(search(&query, &rows, 1)?.is_empty());

    rows[0].grants.member_of = false;
    query.filter = LdapFilter::Not(Box::new(LdapFilter::Equality(
        "memberOf".into(),
        private.dn.into(),
    )));
    assert!(search(&query, &rows, 1)?.is_empty());
    query.filter = LdapFilter::Present("cn".into());
    assert_eq!(
        search(&query, &rows, 1)?,
        [LdapSearchResultEntry {
            dn: MAYA.dn.into(),
            attributes: vec![attr("cn", "Maya")],
        }]
    );
    rows[0].recipient.membership.gal = None;
    assert!(search(&query, &rows, 1)?.is_empty());
    Ok(())
}

#[test]
fn same_list_ids_cannot_replay_a_previous_read_after_visibility_changes() -> Result<(), GalError> {
    let attrs = [attr("cn", "Maya")];
    let rows = [entry(MAYA, &attrs)];
    let done = completion(LdapResultCode::Success);
    let direct = LdapSearchRequest {
        base: MAYA.dn.into(),
        scope: LdapSearchScope::Base,
        ..request()
    };
    for query in [request(), direct] {
        assert_eq!(
            search(&query, &rows, 1)?,
            [LdapSearchResultEntry {
                dn: MAYA.dn.into(),
                attributes: vec![attr("cn", "Maya")],
            }]
        );
        for revision in [
            GalRevision {
                reader_id: READER.user_id + 1,
                ..REVISION
            },
            GalRevision {
                mailbox_id: REVISION.mailbox_id + 1,
                ..REVISION
            },
            GalRevision {
                assignment_generation: REVISION.assignment_generation - 1,
                ..REVISION
            },
            GalRevision {
                policy_generation: REVISION.policy_generation - 1,
                ..REVISION
            },
        ] {
            let stale = GalSnapshot {
                revision,
                ..snapshot(&rows, &done)
            };
            assert_eq!(
                bind(DOMAIN)?.search(&query, stale, 1),
                Err(GalError::InvalidScope)
            );
        }
        let hidden = Recipient {
            hidden: true,
            ..MAYA
        };
        let revoked = Recipient {
            membership: Membership::default(),
            ..MAYA
        };
        for (change, recipient) in [(1, hidden), (2, revoked)] {
            let revision = GalRevision {
                directory_generation: REVISION.directory_generation + change,
                ..REVISION
            };
            assert_eq!(
                bind_at(DOMAIN, revision)?.search(&query, snapshot(&rows, &done), 1),
                Err(GalError::InvalidScope)
            );
            let current = [entry(recipient, &attrs)];
            let source = GalSnapshot {
                revision,
                ..snapshot(&current, &done)
            };
            assert_eq!(
                bind_at(DOMAIN, revision)?.search(&query, source, 1),
                Ok(vec![])
            );
        }
    }
    Ok(())
}

#[test]
fn revoked_binding_and_stale_snapshot_take_precedence_over_expired_reads() -> Result<(), GalError> {
    let attrs = [attr("cn", "Maya")];
    let rows = [entry(MAYA, &attrs)];
    let mut query = request();
    assert_eq!(search(&query, &rows, 1)?[0].dn, MAYA.dn);

    // The source reports deadline expiry. The filter itself owns no clock.
    let expired = completion(LdapResultCode::TimeLimitExceeded);
    let run = |reader, assignment, source| {
        AbpGalFilter::new(reader, assignment, POLICY, REVISION, DOMAIN, DOMAIN)?
            .search(&query, source, 1)
    };
    for (reader, assignment) in [
        (Some(READER), None),
        (None, Some(POLICY.id)),
        (Some(READER), Some(POLICY.id + 1)),
    ] {
        assert_eq!(
            run(reader, assignment, snapshot(&rows, &expired)),
            Err(GalError::InvalidScope)
        );
    }
    let references = [LdapSearchResultReference {
        uris: vec!["ldaps://directory.example.test".into()],
    }];
    let referred = || GalSnapshot {
        references: &references,
        ..snapshot(&rows, &expired)
    };
    for source in [
        GalSnapshot {
            revision: GalRevision {
                policy_generation: REVISION.policy_generation - 1,
                ..REVISION
            },
            ..referred()
        },
        GalSnapshot {
            tenant_id: POLICY.tenant_id + 1,
            ..referred()
        },
        GalSnapshot {
            abp_id: POLICY.id + 1,
            ..referred()
        },
        GalSnapshot {
            gal_id: POLICY.global_address_list_id + 1,
            ..referred()
        },
    ] {
        assert_eq!(
            run(Some(READER), Some(POLICY.id), source),
            Err(GalError::InvalidScope)
        );
    }
    assert_eq!(
        run(Some(READER), Some(POLICY.id), referred()),
        Err(GalError::Referral)
    );
    assert_eq!(
        run(Some(READER), Some(POLICY.id), snapshot(&rows, &expired)),
        Err(GalError::Incomplete)
    );

    query.sizelimit = -1;
    assert_eq!(
        bind(DOMAIN)?.search(&query, snapshot(&rows, &expired), 1),
        Err(GalError::Incomplete)
    );
    assert_eq!(search(&query, &rows, 1), Err(GalError::InvalidRequest));
    Ok(())
}

#[test]
fn a_valid_first_hit_cannot_mask_foreign_rows_links_or_bases() -> Result<(), GalError> {
    let attrs = [attr("cn", "Maya")];
    let group_attrs = [attr("cn", "Design")];
    let done = completion(LdapResultCode::Success);
    let mut query = request();
    query.base = MAYA.dn.into();
    query.scope = LdapSearchScope::Base;
    let mut rows = [entry(MAYA, &attrs), entry(TEAM, &group_attrs)];
    assert_eq!(search(&query, &rows, 1)?[0].dn, MAYA.dn);

    for foreign in [
        Recipient {
            tenant_id: READER.tenant_id + 1,
            ..TEAM
        },
        Recipient {
            abp_id: Some(POLICY.id + 1),
            ..TEAM
        },
        Recipient {
            membership: Membership {
                gal: Some(POLICY.room_list_id),
                ..TEAM.membership
            },
            ..TEAM
        },
    ] {
        rows[1].recipient = foreign;
        assert_eq!(search(&query, &rows, 1), Err(GalError::InvalidScope));
        let links = [foreign];
        let mut linked = entry(MAYA, &attrs);
        linked.member_of = &links;
        linked.grants.member_of = false;
        assert_eq!(search(&query, &[linked], 1), Err(GalError::InvalidScope));
    }

    let local = &rows[..1];
    assert_eq!(
        bind(PEOPLE)?.search(&query, snapshot(local, &done), 1)?[0].dn,
        MAYA.dn
    );
    for base in [TEAM.dn, DOMAIN, "ou=People,dc=other,dc=test"] {
        query.base = base.into();
        assert_eq!(
            bind(PEOPLE)?.search(&query, snapshot(local, &done), 1),
            Err(GalError::InvalidScope)
        );
    }
    query.filter = LdapFilter::And(vec![]);
    assert_eq!(search(&query, local, 1), Err(GalError::InvalidRequest));
    Ok(())
}

#[test]
fn exact_page_preserves_order_and_one_late_match_fails_the_read() -> Result<(), GalError> {
    let attrs = [attr("cn", "Staff")];
    let dns: Vec<_> = (0..MAX_PAGE_SIZE + 2)
        .rev()
        .map(|n| format!("uid=staff{n},{PEOPLE}"))
        .collect();
    let mut rows: Vec<_> = dns
        .iter()
        .zip(1_i64..)
        .map(|(dn, id)| entry(Recipient { dn, id, ..MAYA }, &attrs))
        .collect();
    rows[0].recipient.hidden = true;
    rows[MAX_PAGE_SIZE + 1].recipient.membership.gal = None;
    let mut query = request();
    let hits = search(&query, &rows, MAX_PAGE_SIZE)?;
    assert_eq!(hits.len(), MAX_PAGE_SIZE);
    for (hit, dn) in hits.iter().zip(&dns[1..=MAX_PAGE_SIZE]) {
        assert_eq!(&hit.dn, dn);
    }
    query.sizelimit = MAX_SIZE_LIMIT;
    query.timelimit = MAX_TIME_LIMIT_SECONDS;
    assert_eq!(search(&query, &rows, MAX_PAGE_SIZE)?, hits);
    assert_eq!(
        search(&query, &rows, MAX_PAGE_SIZE - 1),
        Err(GalError::SizeLimitExceeded)
    );
    query.sizelimit -= 1;
    assert_eq!(
        search(&query, &rows, MAX_PAGE_SIZE),
        Err(GalError::SizeLimitExceeded)
    );

    query.sizelimit = 0;
    rows[MAX_PAGE_SIZE + 1].recipient.membership = MAYA.membership;
    assert_eq!(
        search(&query, &rows, MAX_PAGE_SIZE),
        Err(GalError::SizeLimitExceeded)
    );
    let partial = completion(LdapResultCode::SizeLimitExceeded);
    assert_eq!(
        bind(DOMAIN)?.search(&query, snapshot(&rows, &partial), MAX_PAGE_SIZE),
        Err(GalError::Incomplete)
    );
    Ok(())
}

#[test]
fn group_values_are_complete_and_deterministic_across_link_orders() -> Result<(), GalError> {
    let attrs = [attr("cn", "Maya")];
    let dns: Vec<_> = (0..=MAX_GROUPS)
        .map(|n| format!("cn=Team{n:03},ou=Groups,{DOMAIN}"))
        .collect();
    let mut links: Vec<_> = dns
        .iter()
        .zip(2_i64..)
        .map(|(dn, id)| Recipient { dn, id, ..TEAM })
        .collect();
    let mut query = request();
    query.attrs = vec!["memberOf".into()];
    let run = |groups: &[Recipient<'_>]| {
        let mut row = entry(MAYA, &attrs);
        row.member_of = groups;
        search(&query, &[row], 1)
    };
    let hits = run(&links[..MAX_GROUPS])?;
    assert_eq!(
        hits[0].attributes,
        [LdapPartialAttribute {
            atype: "memberOf".into(),
            vals: dns[..MAX_GROUPS]
                .iter()
                .map(|dn| dn.as_bytes().to_vec())
                .collect(),
        }]
    );
    links[..MAX_GROUPS].reverse();
    assert_eq!(run(&links[..MAX_GROUPS])?, hits);
    assert_eq!(run(&links), Err(GalError::InvalidEntry));
    Ok(())
}

#[test]
fn hidden_candidates_and_linked_identities_share_the_snapshot_budget() -> Result<(), GalError> {
    let attrs = [attr("cn", "Staff")];
    let dns: Vec<_> = (0..MAX_CANDIDATES)
        .map(|n| format!("uid=staff{n},{PEOPLE}"))
        .collect();
    let mut rows: Vec<_> = dns
        .iter()
        .zip(3_i64..)
        .map(|(dn, id)| {
            entry(
                Recipient {
                    dn,
                    id,
                    hidden: true,
                    ..MAYA
                },
                &attrs,
            )
        })
        .collect();
    let query = request();
    rows[0].recipient.hidden = false;
    assert_eq!(search(&query, &rows, 1)?[0].dn, dns[0]);
    rows[0].member_of = &[TEAM];
    assert_eq!(search(&query, &rows, 1), Err(GalError::InvalidEntry));
    rows[0].member_of = &[];
    rows.push(entry(MAYA, &attrs));
    assert_eq!(search(&query, &rows, 1), Err(GalError::InvalidEntry));
    Ok(())
}

#[test]
fn invalid_limits_are_rejected_even_for_an_empty_directory() -> Result<(), GalError> {
    let mut query = request();
    assert!(search(&query, &[], 1)?.is_empty());
    for limit in [0, MAX_PAGE_SIZE + 1, usize::MAX] {
        assert_eq!(search(&query, &[], limit), Err(GalError::InvalidRequest));
    }
    for (size, time) in [
        (i32::MIN, 0),
        (MAX_SIZE_LIMIT + 1, 0),
        (i32::MAX, 0),
        (0, -1),
        (0, MAX_TIME_LIMIT_SECONDS + 1),
        (0, i32::MAX),
    ] {
        query.sizelimit = size;
        query.timelimit = time;
        assert_eq!(search(&query, &[], 1), Err(GalError::InvalidRequest));
    }
    Ok(())
}
