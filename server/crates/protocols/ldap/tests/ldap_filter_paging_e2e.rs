#![forbid(unsafe_code)]

use ldap3_proto::proto::{
    LdapDerefAliases, LdapFilter, LdapPartialAttribute, LdapSearchRequest, LdapSearchScope,
};
use setjoin_ldap::{
    abp_directory_engine::{AbpDirectoryEngine, GalEntry, Scope, TenantRow},
    attr_filter_depth_guard::{validate_filter, FilterError},
    gal_filter::{self, GalObject, GalSearchError, MAX_DEPTH},
    ldap_bind_dn_syntax_guard as bind,
    paged_cookie_guard::{CookieBinding, CookieError, CookieSigner, PagedCookieGuard},
};
use tokio_rustls::rustls::crypto::{
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256, tls13::OkmBlock,
};

#[test]
fn filter_text_requires_one_root_and_valid_literal_escapes() {
    assert_eq!(validate_filter(r"(cn=Ada\29\28mail=\2a\29)"), Ok(()));
    for (filter, error) in [
        ("(cn=Ada)(mail=*)", FilterError::InvalidSyntax),
        (r"(cn=Ada\00)", FilterError::InvalidText),
        (r"(cn=Ada\2)", FilterError::InvalidEscape),
        ("(|(mail=*)(cn;binary=*))", FilterError::ForbiddenAttribute),
    ] {
        assert_eq!(validate_filter(filter), Err(error));
    }

    let decoded = LdapFilter::Or(vec![
        LdapFilter::Present("mail".into()),
        LdapFilter::Equality("cn".into(), "Ada)(mail=*)".into()),
    ]);
    assert_eq!(
        gal_filter::validate_filter(&decoded),
        Err(GalSearchError::InvalidAssertion)
    );
}

#[test]
fn text_and_decoded_filters_count_the_leaf_toward_depth() {
    let mut text = "(mail=*)".to_owned();
    let mut tree = LdapFilter::Present("mail".into());
    for _ in 1..MAX_DEPTH {
        text = format!("(!{text})");
        tree = LdapFilter::Not(Box::new(tree));
    }
    assert_eq!(validate_filter(&text), Ok(()));
    assert_eq!(gal_filter::validate_filter(&tree), Ok(()));
    assert_eq!(
        validate_filter(&format!("(!{text})")),
        Err(FilterError::TooDeep)
    );
    assert_eq!(
        gal_filter::validate_filter(&LdapFilter::Not(Box::new(tree))),
        Err(GalSearchError::TooDeep)
    );
}

// Use the crate's existing AWS-LC provider for HMAC-SHA256.
struct PagingKey(OkmBlock);

impl CookieSigner for PagingKey {
    fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
        let provider = TLS13_AES_128_GCM_SHA256.tls13()?.hkdf_provider;
        provider
            .hmac_sign(&self.0, message)
            .as_ref()
            .try_into()
            .ok()
    }

    fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
        let Some(expected) = self.sign(message) else {
            return false;
        };
        expected
            .iter()
            .zip(tag)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
    }
}

#[test]
fn continuation_is_bound_single_use_and_expires_at_the_original_deadline() {
    let key = PagingKey(OkmBlock::new(&[7; 32]));
    let scope = CookieBinding {
        tenant_id: 1,
        abp_segment: "Sales",
        viewer_id: 42,
        filter_digest: [3; 32],
        page_size: 10,
    };
    let mut pages = PagedCookieGuard::new([1; 16], scope, 100, 10).unwrap();
    let first = pages.issue(&key, 101).unwrap();
    let mut extended = first.to_vec();
    extended.push(0);
    for malformed in [&first[..0], &first[..47], &extended] {
        assert_eq!(
            pages.validate_and_consume(&key, scope, malformed, 102),
            Err(CookieError::InvalidCookie)
        );
    }
    for index in 0..first.len() {
        let mut changed = first;
        changed[index] ^= 1;
        assert_eq!(
            pages.validate_and_consume(&key, scope, &changed, 102),
            Err(CookieError::InvalidCookie)
        );
    }
    for other in [
        CookieBinding {
            tenant_id: 2,
            ..scope
        },
        CookieBinding {
            viewer_id: 43,
            ..scope
        },
        CookieBinding {
            abp_segment: "sales",
            ..scope
        },
        CookieBinding {
            filter_digest: [4; 32],
            ..scope
        },
        CookieBinding {
            page_size: 11,
            ..scope
        },
    ] {
        assert_eq!(
            pages.validate_and_consume(&key, other, &first, 103),
            Err(CookieError::InvalidCookie)
        );
    }
    assert_eq!(pages.validate_and_consume(&key, scope, &first, 104), Ok(1));
    let second = pages.issue(&key, 105).unwrap();
    assert_eq!(
        pages.validate_and_consume(&key, scope, &first, 106),
        Err(CookieError::InvalidCookie)
    );
    assert_eq!(pages.validate_and_consume(&key, scope, &second, 109), Ok(2));
    let last = pages.issue(&key, 109).unwrap();
    assert_eq!(
        pages.validate_and_consume(&key, scope, &last, 110),
        Err(CookieError::Expired)
    );
}

fn object(
    tenant_id: i64,
    segment: &'static str,
    dn: &'static str,
) -> TenantRow<GalObject<'static>> {
    TenantRow {
        tenant_id,
        row: GalObject {
            dn,
            segment: Some(segment),
            hidden: false,
        },
    }
}

#[test]
fn abp_scopes_entries_and_group_membership_before_matching_and_paging() {
    let directory = AbpDirectoryEngine::new(Scope {
        tenant_id: 1,
        abp_segment: Some("Sales"),
    })
    .unwrap();
    let groups = [
        object(2, "Sales", "cn=Foreign,dc=example,dc=org"),
        object(1, "sales", "cn=Other,dc=example,dc=com"),
        object(1, "Sales", "cn=Local,dc=example,dc=com"),
    ];
    // Raw membership values cannot establish visibility.
    let attributes = [LdapPartialAttribute {
        atype: "memberOf".into(),
        vals: vec![groups[0].row.dn.as_bytes().to_vec()],
    }];
    let entries = [
        object(2, "Sales", "cn=Eve,dc=example,dc=org"),
        object(1, "sales", "cn=Bob,dc=example,dc=com"),
        object(1, "Sales", "cn=Ada,dc=example,dc=com"),
    ]
    .map(|object| GalEntry {
        object,
        attributes: &attributes,
        member_of: &groups,
    });
    let mut request = LdapSearchRequest {
        base: String::new(),
        scope: LdapSearchScope::Subtree,
        aliases: LdapDerefAliases::Never,
        sizelimit: 1,
        timelimit: 0,
        typesonly: false,
        filter: LdapFilter::Present("memberOf".into()),
        attrs: vec!["memberOf".into()],
    };
    let results = directory.search_gal(&request, &entries, 10).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].dn, entries[2].object.row.dn);
    assert_eq!(results[0].attributes.len(), 1);
    assert_eq!(results[0].attributes[0].atype, "memberOf");
    assert_eq!(
        results[0].attributes[0].vals,
        vec![groups[2].row.dn.as_bytes().to_vec()]
    );

    for (index, group) in groups.iter().enumerate() {
        request.filter = LdapFilter::Equality("memberOf".into(), group.row.dn.into());
        let matches = directory.search_gal(&request, &entries, 10).unwrap();
        assert_eq!(matches.len(), usize::from(index == 2));
    }
}

#[test]
fn simple_bind_policy_refuses_anonymous_and_unauthenticated_requests() {
    let binding = bind::Binding {
        tenant_id: 1,
        conn_id: 2,
        generation: 1,
    };
    let policy = bind::Policy {
        base_dn: "dc=example,dc=com",
        allow_anonymous: false,
        max_dn_bytes: bind::MAX_DN_BYTES,
        max_rdn_depth: bind::MAX_RDNS,
        max_avas_per_rdn: bind::MAX_AVAS_PER_RDN,
    };
    let live = bind::Live {
        binding,
        state: bind::State::Active,
        policy,
    };
    let mut guard = bind::LdapBindDnSyntaxGuard::new(binding).unwrap();
    let named = "cn=Ada,dc=example,dc=com";
    for (dn, password_len, expected) in [
        ("", 0, Err(bind::Denied::AnonymousDenied)),
        ("", 8, Err(bind::Denied::AnonymousDenied)),
        (named, 0, Err(bind::Denied::MissingPassword)),
        (named, 8, Ok(bind::Admission::Named)),
    ] {
        let request = bind::SimpleBind { dn, password_len };
        assert_eq!(guard.admit(live, request, 1), expected);
    }
}
