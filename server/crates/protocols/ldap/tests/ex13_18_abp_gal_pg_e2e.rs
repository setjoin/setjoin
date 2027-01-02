//! EX13-18 (#1566). V028 owns the viewer assignment. The LDAP adapters consume
//! that resolution and independent directory membership fixtures before paging.

use futures_util::FutureExt;
use ldap3_proto::proto::{
    LdapDerefAliases, LdapFilter, LdapPartialAttribute, LdapResult, LdapResultCode,
    LdapSearchRequest, LdapSearchResultEntry, LdapSearchScope,
};
use setjoin_conformance::harness::Db;
use setjoin_ldap::{
    abp_directory_engine::{AbpDirectoryEngine, Scope, TenantRow},
    abp_filter::{AbpFilter, AddressBookPolicy, Entry, Membership, Recipient, View},
    abp_gal_filter::{AbpGalFilter, GalError, GalRevision, GalSnapshot},
    address_list_eval::RecipientType,
    anr_resolver::{AnrEntry, AnrMatch, MatchRank},
    attr_redaction_acl::ReadGrants,
    search_timeout_guard::SearchPrincipal,
};
use std::panic::AssertUnwindSafe;

const DOMAIN: &str = "dc=example,dc=test";
const PEOPLE: &str = "ou=People,dc=example,dc=test";

#[derive(Clone, Copy)]
struct Person {
    id: i64,
    abp: i64,
    gal: i64,
    dn: &'static str,
    mail: &'static str,
}

const NORTH: Person = Person {
    id: 1,
    abp: 11,
    gal: 101,
    dn: "uid=alex,ou=People,dc=example,dc=test",
    mail: "alex@example.test",
};
const SOUTH: Person = Person {
    id: 2,
    abp: 12,
    gal: 102,
    dn: "uid=alexis,ou=People,dc=example,dc=test",
    mail: "alexis@example.test",
};

impl Person {
    fn recipient(self, tenant_id: i64) -> Recipient<'static> {
        Recipient {
            tenant_id,
            id: self.id,
            abp_id: Some(self.abp),
            dn: self.dn,
            kind: RecipientType::UserMailbox,
            hidden: false,
            membership: Membership {
                gal: Some(self.gal),
                room_list: None,
                oab: Some(104),
            },
        }
    }
}

fn request(base: &str, scope: LdapSearchScope) -> LdapSearchRequest {
    LdapSearchRequest {
        base: base.into(),
        scope,
        aliases: LdapDerefAliases::Never,
        sizelimit: 0,
        timelimit: 0,
        typesonly: false,
        filter: LdapFilter::Present("mail".into()),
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
            mail: true,
            member_of: true,
            ..ReadGrants::default()
        },
    }
}

fn check_directory(
    reader: SearchPrincipal,
    policy: AddressBookPolicy,
    visible: Person,
    other: Person,
) {
    let filter = AbpFilter::new(Some(reader), Some(policy.id), policy, DOMAIN).unwrap();
    let denied = [attr("mail", other.mail)];
    let allowed = [attr("mail", visible.mail)];
    let rows = [
        entry(other.recipient(reader.tenant_id), &denied),
        entry(visible.recipient(reader.tenant_id), &allowed),
    ];
    let expected = LdapSearchResultEntry {
        dn: visible.dn.into(),
        attributes: vec![attr("mail", visible.mail)],
    };
    // Both policies publish the same book. Neither the book ID nor a one-row
    // limit can make the first (out-of-segment) candidate visible.
    for view in [
        View::Gal,
        View::OfflineAddressBook {
            tenant_id: reader.tenant_id,
            abp_id: policy.id,
            book_id: policy.offline_address_book_id,
        },
    ] {
        let mut query = request(PEOPLE, LdapSearchScope::OneLevel);
        for cap in [1, 10] {
            assert_eq!(
                filter.search(view, &query, &rows, cap).unwrap(),
                std::slice::from_ref(&expected)
            );
        }
        let direct = request(visible.dn, LdapSearchScope::Base);
        assert_eq!(
            filter.lookup_dn(view, &direct, &rows).unwrap().as_ref(),
            Some(&expected)
        );
        let excluded = request(other.dn, LdapSearchScope::Base);
        assert_eq!(filter.lookup_dn(view, &excluded, &rows), Ok(None));
        query.filter = LdapFilter::Equality("mail".into(), visible.mail.into());
        assert_eq!(
            filter.search(view, &query, &rows, 10).unwrap(),
            std::slice::from_ref(&expected)
        );
        query.filter = LdapFilter::Equality("mail".into(), other.mail.into());
        assert_eq!(filter.search(view, &query, &rows, 10), Ok(vec![]));
    }

    // An exact match in North cannot outrank a visible South prefix.
    let segment = policy.id.to_string();
    let engine = AbpDirectoryEngine::new(Scope {
        tenant_id: reader.tenant_id,
        abp_segment: Some(&segment),
    })
    .unwrap();
    let north = NORTH.abp.to_string();
    let south = SOUTH.abp.to_string();
    let names = [(NORTH, &north, "alex"), (SOUTH, &south, "alexis")].map(|(person, abp, alias)| {
        TenantRow {
            tenant_id: reader.tenant_id,
            row: AnrEntry {
                dn: person.dn,
                segment: Some(abp),
                hidden: false,
                display_name: "",
                cn: "",
                given_name: "",
                sn: "",
                mail: person.mail,
                proxy_addresses: &[],
                alias,
            },
        }
    });
    assert_eq!(
        engine.resolve_anr("alex", &names, 1).unwrap(),
        [AnrMatch {
            dn: visible.dn,
            rank: if visible.id == NORTH.id {
                MatchRank::Exact
            } else {
                MatchRank::Prefix
            },
        }]
    );
    assert_eq!(
        engine.resolve_anr(visible.mail, &names, 1).unwrap(),
        [AnrMatch {
            dn: visible.dn,
            rank: MatchRank::Exact
        }]
    );
    assert_eq!(engine.resolve_anr(other.mail, &names, 1), Ok(vec![]));
}

#[test]
fn invisible_recipients_and_group_links_are_indistinguishable_from_absence() {
    let reader = SearchPrincipal {
        tenant_id: 7,
        user_id: 42,
    };
    let policy = AddressBookPolicy {
        tenant_id: reader.tenant_id,
        id: NORTH.abp,
        global_address_list_id: NORTH.gal,
        room_list_id: 103,
        offline_address_book_id: 104,
    };
    let filter = AbpFilter::new(Some(reader), Some(policy.id), policy, DOMAIN).unwrap();
    let person = NORTH.recipient(reader.tenant_id);
    let target = Recipient {
        id: 3,
        kind: RecipientType::DistributionGroup,
        dn: "cn=Team,ou=Groups,dc=example,dc=test",
        ..person
    };
    let mail = [attr("mail", "team@example.test")];
    let direct = request(target.dn, LdapSearchScope::Base);
    let mut by_group = request(PEOPLE, LdapSearchScope::OneLevel);
    by_group.filter = LdapFilter::Equality("memberOf".into(), target.dn.into());
    let raw = [attr("mail", NORTH.mail), attr("memberOf", target.dn)];
    let lookup = |group| filter.lookup_dn(View::Gal, &direct, &[entry(group, &mail)]);
    let search = |query: &LdapSearchRequest, links: &[Recipient<'_>]| {
        let mut row = entry(person, &raw);
        row.member_of = links;
        filter.search(View::Gal, query, &[row], 10)
    };
    assert_eq!(lookup(target).unwrap().unwrap().dn, target.dn);
    assert_eq!(search(&by_group, &[target]).unwrap()[0].attributes, raw);
    let missing = filter.lookup_dn(View::Gal, &direct, &[]);
    assert_eq!(missing, Ok(None));
    let all = request(PEOPLE, LdapSearchScope::OneLevel);
    let without_links = search(&all, &[]).unwrap();
    assert_eq!(without_links[0].attributes, [attr("mail", NORTH.mail)]);
    let mut types = request(PEOPLE, LdapSearchScope::OneLevel);
    types.typesonly = true;
    types.attrs = vec!["memberOf".into()];
    assert_eq!(search(&types, &[target]).unwrap()[0].attributes.len(), 1);
    let mut negated = request(PEOPLE, LdapSearchScope::OneLevel);
    negated.filter = LdapFilter::Not(Box::new(LdapFilter::Present("memberOf".into())));
    assert_eq!(search(&negated, &[target]), Ok(vec![]));
    for blocked in [
        Recipient {
            hidden: true,
            ..target
        },
        Recipient {
            tenant_id: 8,
            ..target
        },
        Recipient {
            abp_id: Some(SOUTH.abp),
            ..target
        },
        Recipient {
            abp_id: None,
            ..target
        },
        Recipient {
            membership: Membership::default(),
            ..target
        },
        Recipient {
            membership: SOUTH.recipient(reader.tenant_id).membership,
            ..target
        },
    ] {
        assert_eq!(lookup(blocked), missing);
        assert_eq!(search(&by_group, &[blocked]), Ok(vec![]));
        assert_eq!(search(&all, &[blocked]).unwrap(), without_links);
        assert_eq!(search(&types, &[blocked]), search(&types, &[]));
        assert_eq!(search(&negated, &[blocked]).unwrap(), without_links);
    }
}

#[derive(Clone, Copy)]
struct Account {
    user: i64,
    mailbox: i64,
}

struct Fixture {
    tenant: i64,
    role: i64,
    admin: Account,
    reader: Account,
    peer: Account,
}

impl Fixture {
    async fn seed(db: &Db) -> Self {
        let mut owner = db.connect().await.unwrap();
        let tx = owner.transaction().await.unwrap();
        let tenant: i64 = tx
            .query_one(
                "INSERT INTO public.domains(name)
                 VALUES ('abp-' || gen_random_uuid()::text || '.test') RETURNING id",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        let account = async |label: &str| {
            let row = tx
                .query_one(
                    "WITH u AS (
                        INSERT INTO public.users(id,username,domain_id,email,display_name)
                        SELECT nextval('public.mk_account_user_seq'), $2::text || '-' || d.id,
                               d.id, $2 || '@' || d.name, $2 FROM public.domains d WHERE d.id=$1
                        RETURNING id,domain_id,email,display_name
                     )
                     INSERT INTO public.mailboxes(id,user_id,domain_id,email,display_name,is_primary)
                     SELECT nextval('public.mk_account_mb_seq'),id,domain_id,email,display_name,true
                     FROM u RETURNING user_id,id",
                    &[&tenant, &label],
                )
                .await
                .unwrap();
            let account = Account {
                user: row.get(0),
                mailbox: row.get(1),
            };
            assert_ne!(account.user, account.mailbox);
            account
        };
        let admin = account("admin").await;
        let reader = account("reader").await;
        let peer = account("peer").await;
        let role: i64 = tx
            .query_one(
                "INSERT INTO public.admin_role_groups(name,permissions)
                 SELECT name,ARRAY['identity.write'] FROM public.domains WHERE id=$1 RETURNING id",
                &[&tenant],
            )
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "INSERT INTO public.admin_role_assignments(user_id,role_group_id,granted_by)
             VALUES ($1,$2,$3)",
            &[&admin.user, &role, &reader.user],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.address_book_lists(tenant_id,list_id,kind,enabled) VALUES
             ($1,101,'GlobalAddressList',true), ($1,102,'GlobalAddressList',true),
             ($1,103,'RoomList',true), ($1,104,'OfflineAddressBook',true),
             ($1,105,'AddressList',true)",
            &[&tenant],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        Self {
            tenant,
            role,
            admin,
            reader,
            peer,
        }
    }

    async fn cleanup(&self, db: &Db) {
        let mut owner = db.connect().await.unwrap();
        let tx = owner.transaction().await.unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
            &[&self.admin.user, &self.role],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.admin_role_groups WHERE id=$1",
            &[&self.role],
        )
        .await
        .unwrap();
        // Leave the append-only admin audit intact.
        tx.execute(
            "DELETE FROM public.notify_intents WHERE channel='exchange:' || $1::bigint::text",
            &[&self.tenant],
        )
        .await
        .unwrap();
        for account in [self.reader, self.peer, self.admin] {
            // The mailbox FK cascades its assignment, including a revoked tombstone.
            tx.execute(
                "DELETE FROM public.mailboxes WHERE id=$1 AND user_id=$2 AND domain_id=$3",
                &[&account.mailbox, &account.user, &self.tenant],
            )
            .await
            .unwrap();
            tx.execute(
                "DELETE FROM public.users WHERE id=$1 AND domain_id=$2",
                &[&account.user, &self.tenant],
            )
            .await
            .unwrap();
        }
        for sql in [
            "DELETE FROM public.address_book_policies WHERE tenant_id=$1",
            "DELETE FROM public.address_book_lists WHERE tenant_id=$1",
            "DELETE FROM public.domains WHERE id=$1",
        ] {
            tx.execute(sql, &[&self.tenant]).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
}

// Every command runs with transaction-local context on a constrained app connection.
const CONTEXT: &str = "SELECT set_config('app.current_tenant_id',$1::bigint::text,true),
            set_config('app.current_user_id',$2::bigint::text,true),
            set_config('app.current_mailbox_id',$3::bigint::text,true)
     FROM pg_roles WHERE rolname=current_user AND current_user='setjoin_app'
     AND session_user=current_user AND NOT (rolsuper OR rolbypassrls)";
const ASSIGN: &str = "SELECT public.address_book_policy_assign($1,$2,$3)";
const RESOLVE: &str =
    "SELECT (policy).tenant_id, (policy).policy_id, (policy).global_address_list_id,
            (policy).room_list_id, (policy).offline_address_book_id,
            (policy).generation, assignment_generation FROM public.address_book_policy_resolve($1)";

// Unlike the mixed directory above, a completed GAL read has a single source
// binding. Preserve it when the same reader moves to a different policy.
fn read_snapshot(
    reader: SearchPrincipal,
    policy: AddressBookPolicy,
    current: GalRevision,
    source: GalRevision,
    person: Person,
) -> Result<Vec<LdapSearchResultEntry>, GalError> {
    let attrs = [attr("mail", person.mail)];
    let entries = [entry(person.recipient(reader.tenant_id), &attrs)];
    let done = LdapResult {
        code: LdapResultCode::Success,
        matcheddn: String::new(),
        message: String::new(),
        referral: vec![],
    };
    let snapshot = GalSnapshot {
        revision: source,
        tenant_id: reader.tenant_id,
        abp_id: person.abp,
        gal_id: person.gal,
        entries: &entries,
        references: &[],
        done: &done,
    };
    AbpGalFilter::new(
        Some(reader),
        Some(policy.id),
        policy,
        current,
        DOMAIN,
        DOMAIN,
    )?
    .search(&request(person.dn, LdapSearchScope::Base), snapshot, 1)
}

async fn exercise_assignments(db: &Db, fx: &Fixture) {
    let mut writer = db.connect_command().await.unwrap();
    let mut observer = db.connect_command().await.unwrap();
    let tx = writer.transaction().await.unwrap();
    tx.query_one(CONTEXT, &[&fx.tenant, &fx.admin.user, &fx.admin.mailbox])
        .await
        .unwrap();
    for (person, name) in [(NORTH, "North"), (SOUTH, "South")] {
        let row = tx
            .query_one(
                "SELECT public.address_book_policy_apply(
                    $1,0,$2,$3,103,104,ARRAY[105]::bigint[],true)",
                &[&person.abp, &name, &person.gal],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 1);
    }
    tx.commit().await.unwrap();

    let mut assign = async |account: Account, generation: i64, policy: Option<i64>| {
        let tx = writer.transaction().await.unwrap();
        tx.query_one(CONTEXT, &[&fx.tenant, &fx.admin.user, &account.mailbox])
            .await
            .unwrap();
        let result = tx
            .query_one(ASSIGN, &[&account.mailbox, &generation, &policy])
            .await;
        match result {
            Ok(row) => {
                tx.commit().await.unwrap();
                Ok(row.get::<_, i64>(0))
            }
            Err(error) => {
                tx.rollback().await.unwrap();
                Err(error.code().unwrap().code().to_owned())
            }
        }
    };
    let mut observe = async |account: Account, generation: i64, visible: Person, other, stale| {
        // Resolution takes row locks. Hold these through projection, then allow the next write.
        let tx = observer.transaction().await.unwrap();
        tx.query_one(CONTEXT, &[&fx.tenant, &account.user, &account.mailbox])
            .await
            .unwrap();
        let row = tx.query_one(RESOLVE, &[&account.mailbox]).await.unwrap();
        let policy = AddressBookPolicy {
            tenant_id: row.get(0),
            id: row.get(1),
            global_address_list_id: row.get(2),
            room_list_id: row.get(3),
            offline_address_book_id: row.get(4),
        };
        assert_eq!(policy.tenant_id, fx.tenant);
        assert_eq!(policy.id, visible.abp);
        assert_eq!(policy.global_address_list_id, visible.gal);
        let revision = GalRevision {
            reader_id: account.user,
            mailbox_id: account.mailbox,
            policy_generation: row.get(5),
            assignment_generation: row.get(6),
            // The independent NORTH and SOUTH membership fixtures never change.
            directory_generation: 7,
        };
        assert_eq!(revision.policy_generation, 1);
        assert_eq!(revision.assignment_generation, generation);
        let reader = SearchPrincipal {
            tenant_id: fx.tenant,
            user_id: account.user,
        };
        check_directory(reader, policy, visible, other);
        assert_eq!(
            read_snapshot(reader, policy, revision, revision, visible).unwrap(),
            [LdapSearchResultEntry {
                dn: visible.dn.into(),
                attributes: vec![attr("mail", visible.mail)],
            }]
        );
        assert_eq!(
            read_snapshot(reader, policy, revision, revision, other),
            Err(GalError::InvalidScope)
        );
        if let Some(previous) = stale {
            assert_eq!(
                read_snapshot(reader, policy, revision, previous, visible),
                Err(GalError::InvalidScope)
            );
        }
        tx.commit().await.unwrap();
        (policy, revision)
    };

    assert_eq!(assign(fx.reader, 0, Some(NORTH.abp)).await, Ok(1));
    assert_eq!(assign(fx.peer, 0, Some(SOUTH.abp)).await, Ok(1));
    observe(fx.reader, 1, NORTH, SOUTH, None).await;
    observe(fx.peer, 1, SOUTH, NORTH, None).await;
    assert_eq!(assign(fx.reader, 1, Some(SOUTH.abp)).await, Ok(2));
    assert_eq!(
        assign(fx.reader, 1, Some(NORTH.abp)).await,
        Err("40001".into())
    );
    let (current, previous) = observe(fx.reader, 2, SOUTH, NORTH, None).await;
    observe(fx.peer, 1, SOUTH, NORTH, None).await;

    assert_eq!(assign(fx.reader, 2, None).await, Ok(3));
    observe(fx.peer, 1, SOUTH, NORTH, None).await;
    let mut revoked = db.connect_command().await.unwrap();
    let tx = revoked.transaction().await.unwrap();
    tx.query_one(CONTEXT, &[&fx.tenant, &fx.reader.user, &fx.reader.mailbox])
        .await
        .unwrap();
    let error = tx
        .query_one(RESOLVE, &[&fx.reader.mailbox])
        .await
        .unwrap_err();
    assert_eq!(error.code().unwrap().code(), "42501");
    tx.rollback().await.unwrap();
    let reader = SearchPrincipal {
        tenant_id: fx.tenant,
        user_id: fx.reader.user,
    };
    assert_eq!(
        AbpGalFilter::new(Some(reader), None, current, previous, DOMAIN, DOMAIN).err(),
        Some(GalError::InvalidScope)
    );

    // Restoring the very same policy must not revive a pre-revocation read.
    assert_eq!(assign(fx.reader, 3, Some(SOUTH.abp)).await, Ok(4));
    observe(fx.reader, 4, SOUTH, NORTH, Some(previous)).await;
}

#[tokio::test]
async fn committed_reassignment_converges_across_gal_dn_oab_and_name_resolution() {
    let db = Db::for_case("ex13-18-abp-gal").expect("LDAP ABP tests require disposable PostgreSQL");
    assert!(db.app.is_some(), "DB_APP_DSN is required");
    let fixture = Fixture::seed(&db).await;
    let result = AssertUnwindSafe(exercise_assignments(&db, &fixture))
        .catch_unwind()
        .await;
    fixture.cleanup(&db).await;
    if let Err(failure) = result {
        std::panic::resume_unwind(failure);
    }
}
