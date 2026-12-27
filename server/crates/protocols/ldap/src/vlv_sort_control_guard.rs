//! Direct-user admission for GAL VLV byOffset with RFC 2891 sorting.
//! Share one guard per configured tenant. Reauthorize the search and supply
//! fresh index and read grants on every window. The directory still owns row
//! visibility. Keep the returned permit through planning and response write.
//! The planner limits apply to the entire request, including the target
//! entry. Only indexed and readable displayName, cn and mail are sortable.
#![forbid(unsafe_code)]

use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::attr_redaction_acl::ReadGrants;
use crate::control_allowlist::RequestControl;
use crate::paged_cookie_guard::CookieSigner;
use crate::sort_key_allowlist::SortIndexes;
use crate::vlv_cursor_cap::Epochs;
use crate::vlv_sort_plan::Scope;
use crate::vlv_window_cap_guard::{AdmittedWindow, BoundSearch, LdapResultCode, VlvWindowCapGuard};
use setjoin_authz::principals::UserPrincipal;
use LdapResultCode::InsufficentAccessRights;

/// Trusted search evidence. Generate a new random ID on each successful bind.
/// Advance directory_epoch on any directory ACL, ABP or schema change.
/// Digest the validated base DN, scope, filter, projection and other invariant
/// parameters together on the server. Only window position and size may move.
#[derive(Clone, Copy)]
pub struct Search<'a> {
    pub viewer: Scope<'a>,
    pub bind_id: [u8; 16],
    pub directory_epoch: u64,
    pub query_digest: [u8; 32],
    pub indexes: SortIndexes,
    pub grants: ReadGrants,
}

#[derive(Clone, Copy)]
struct Actor {
    id: i64,
    domain: Option<i64>,
    generation: u64,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    fn require_direct_user(self, tenant_id: i64) -> Result<(), LdapResultCode> {
        if self.domain != Some(tenant_id)
            || self.id <= 0
            || self.generation == 0
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(InsufficentAccessRights);
        }
        Ok(())
    }
}

/// Construct in the host with hmac 0.12 and sha2 0.10. Pass a dedicated
/// random `&[u8; 32]` key. The shared VLV signer uses verify_slice on the
/// full HMAC. Reject a zero digest or tag even if the provider would accept it.
#[macro_export]
macro_rules! vlv_sort_control_guard {
    ($tenant:expr, $max_concurrent:expr, $key:expr) => {{
        $crate::vlv_hmac_sha256!($key).and_then(|signer| {
            $crate::vlv_sort_control_guard::VlvSortControlGuard::new(
                $tenant,
                $max_concurrent,
                signer,
                |digest| {
                    use ::sha2::{digest::CtOutput, Sha256};
                    CtOutput::<Sha256>::new((*digest).into()) == CtOutput::new([0; 32].into())
                },
            )
        })
    }};
}

type IsZero = fn(&[u8; 32]) -> bool;

struct CheckedSigner<S> {
    signer: S,
    is_zero: IsZero,
}

impl<S: CookieSigner> CookieSigner for CheckedSigner<S> {
    fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
        self.signer.sign(message).filter(|tag| !(self.is_zero)(tag))
    }

    fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
        !(self.is_zero)(tag) && self.signer.verify(message, tag)
    }
}

pub struct VlvSortControlGuard<S> {
    tenant_id: i64,
    windows: VlvWindowCapGuard<CheckedSigner<S>>,
    is_zero: IsZero,
}

impl<S: CookieSigner> VlvSortControlGuard<S> {
    /// For trusted providers only. Use `vlv_sort_control_guard!` for RustCrypto.
    /// The predicate must compare the entire digest to zero in constant time.
    pub fn new(
        tenant_id: i64,
        max_concurrent: usize,
        signer: S,
        is_zero: IsZero,
    ) -> Result<Self, LdapResultCode> {
        // Fail closed on a misconfigured provider before issuing any cursors.
        if !is_zero(&[0; 32]) {
            return Err(LdapResultCode::Unavailable);
        }
        let checked = CheckedSigner { signer, is_zero };
        Ok(Self {
            tenant_id,
            windows: VlvWindowCapGuard::new(tenant_id, max_concurrent, checked)?,
            is_zero,
        })
    }

    /// Supply the current sealed principal, complete controls and trusted
    /// monotonic seconds. Absence of contextID alone starts a new search.
    pub fn admit(
        &self,
        user: Option<&UserPrincipal>,
        search: Search<'_>,
        controls: &[RequestControl<'_>],
        now: i64,
    ) -> Result<AdmittedWindow, LdapResultCode> {
        let user = user.ok_or(InsufficentAccessRights)?;
        let actor = Actor {
            id: user.user().get(),
            domain: user.domain_id(),
            generation: user.generation().0,
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        };
        self.admit_actor(actor, search, controls, now)
    }

    fn admit_actor(
        &self,
        actor: Actor,
        search: Search<'_>,
        controls: &[RequestControl<'_>],
        now: i64,
    ) -> Result<AdmittedWindow, LdapResultCode> {
        actor.require_direct_user(self.tenant_id)?;
        let segment = search.viewer.abp_segment.ok_or(InsufficentAccessRights)?;
        if search.viewer.tenant_id != self.tenant_id
            || segment.len() > MAX_LITERAL_BYTES
            || segment.chars().any(invisible)
            || (self.is_zero)(&search.query_digest)
        {
            return Err(InsufficentAccessRights);
        }
        // The existing VLV MAC has two independent fixed-width epoch fields.
        // Use the sealed authority generation and the directory revision.
        // It also authenticates tenant, actor, bind, segment, query, ordered
        // keys and directions, and retains the original issue time on reuse.
        let bound = BoundSearch {
            viewer: search.viewer,
            principal_id: actor.id,
            bind_id: search.bind_id,
            epochs: Epochs {
                acl: actor.generation,
                schema: search.directory_epoch,
            },
            search_digest: search.query_digest,
            indexes: search.indexes,
            grants: search.grants,
        };
        // The shared guard checks the inclusive span before acquiring its
        // tenant sort permit. Only indexed, readable planner keys survive.
        self.windows.admit(Some(bound), controls, now)
    }
}

fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_allowlist::{SERVER_SIDE_SORT_OID, VLV_OID};
    use crate::sort_key_allowlist::MAX_CONCURRENT_SORTS;
    use crate::vlv_sort_plan::{Target, MAX_WINDOW};
    use std::cell::RefCell;
    use LdapResultCode::{
        AdminLimitExceeded, Busy, ProtocolError, Unavailable, VirtualListViewError,
    };

    const USER: Actor = Actor {
        id: 11,
        domain: Some(7),
        generation: 3,
        guest: false,
        impersonated: false,
        agent: false,
    };
    const SEARCH: Search<'static> = Search {
        viewer: Scope {
            tenant_id: 7,
            abp_segment: Some("West"),
        },
        bind_id: [4; 16],
        directory_epoch: 5,
        query_digest: [6; 32],
        indexes: SortIndexes {
            display_name: true,
            cn: true,
            mail: true,
        },
        grants: ReadGrants {
            display_name: true,
            cn: true,
            mail: true,
            department: true,
            member_of: true,
            office: true,
            proxy_addresses: true,
            title: true,
        },
    };

    // Remember the exact authenticated bytes so the tests can change one
    // binding at a time. No signing key or directory data is needed.
    #[derive(Default)]
    struct Recorder(RefCell<Option<Vec<u8>>>);

    impl CookieSigner for &Recorder {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            self.0.replace(Some(message.to_vec()));
            Some([9; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            tag == &[9; 32] && self.0.borrow().as_deref() == Some(message)
        }
    }

    fn zero(tag: &[u8; 32]) -> bool {
        tag == &[0; 32]
    }

    fn guard(recorder: &Recorder) -> VlvSortControlGuard<&Recorder> {
        VlvSortControlGuard::new(7, 1, recorder, zero).unwrap()
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut result = vec![tag, u8::try_from(value.len()).unwrap()];
        result.extend_from_slice(value);
        result
    }

    fn sort(names: &[&str]) -> Vec<u8> {
        let mut keys = Vec::new();
        for name in names {
            keys.extend(tlv(0x30, &tlv(4, name.as_bytes())));
        }
        tlv(0x30, &keys)
    }

    fn integer(n: i32) -> Vec<u8> {
        let bytes = n.to_be_bytes();
        let mut value = bytes.as_slice();
        while let [0, 0..=127, ..] = value {
            value = &value[1..];
        }
        tlv(2, value)
    }

    fn window(before: i32, after: i32, offset: i32, id: Option<&[u8]>) -> Vec<u8> {
        let target = tlv(0xa0, &[integer(offset), integer(0)].concat());
        let mut fields = [integer(before), integer(after), target].concat();
        if let Some(id) = id {
            fields.extend(tlv(4, id));
        }
        tlv(0x30, &fields)
    }

    fn pair<'a>(sort: &'a [u8], vlv: &'a [u8]) -> [RequestControl<'a>; 2] {
        [(SERVER_SIDE_SORT_OID, sort), (VLV_OID, vlv)].map(|(oid, value)| RequestControl {
            oid,
            value: Some(value),
            criticality: true,
        })
    }

    #[test]
    fn only_a_direct_live_user_in_the_routed_tenant_can_reach_controls() {
        let recorder = Recorder::default();
        for (tenant, slots) in [(0, 1), (7, 0), (7, MAX_CONCURRENT_SORTS + 1)] {
            assert_eq!(
                VlvSortControlGuard::new(tenant, slots, &recorder, zero).err(),
                Some(Unavailable)
            );
        }
        let guard = guard(&recorder);
        assert_eq!(
            guard.admit(None, SEARCH, &[], -1).err(),
            Some(InsufficentAccessRights)
        );
        for actor in [
            Actor { id: 0, ..USER },
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                guest: true,
                ..USER
            },
            Actor {
                impersonated: true,
                ..USER
            },
            Actor {
                agent: true,
                ..USER
            },
        ] {
            assert_eq!(
                guard.admit_actor(actor, SEARCH, &[], -1).err(),
                Some(InsufficentAccessRights)
            );
        }
        for search in [
            Search {
                viewer: Scope {
                    tenant_id: 8,
                    ..SEARCH.viewer
                },
                ..SEARCH
            },
            Search {
                directory_epoch: 0,
                ..SEARCH
            },
            Search {
                bind_id: [0; 16],
                ..SEARCH
            },
            Search {
                query_digest: [0; 32],
                ..SEARCH
            },
        ] {
            assert_eq!(
                guard.admit_actor(USER, search, &[], -1).err(),
                Some(InsufficentAccessRights)
            );
        }
        for marker in [
            '\0',
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{202e}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let segment = format!("W{marker}est");
            let mut search = SEARCH;
            search.viewer.abp_segment = Some(&segment);
            assert_eq!(
                guard.admit_actor(USER, search, &[], 0).err(),
                Some(InsufficentAccessRights)
            );
        }
        assert!(recorder.0.borrow().is_none());
    }

    #[test]
    fn closed_index_and_read_allowlist_rejects_the_entire_list_without_echoing_names() {
        let recorder = Recorder::default();
        let guard = guard(&recorder);
        let first = window(0, 0, 1, None);
        for name in [
            "userPassword",
            "unicodePwd",
            "modifyTimestamp",
            "entryUUID",
            "department",
            "memberOf",
            "unknown",
            "cn;binary",
            "2.5.4.3",
        ] {
            let keys = sort(&["mail", name]);
            let controls = pair(&keys, &first);
            let error = guard.admit_actor(USER, SEARCH, &controls, 0).err().unwrap();
            assert_eq!(format!("{error:?}"), "InsufficentAccessRights");
        }
        let rule = tlv(
            0x30,
            &tlv(0x30, &[tlv(4, b"cn"), tlv(0x80, b"2.5.13.3")].concat()),
        );
        for keys in [
            sort(&[]),
            sort(&["cn", "CN"]),
            sort(&["cn", "mail", "displayName", "cn"]),
            rule,
        ] {
            assert_eq!(
                guard
                    .admit_actor(USER, SEARCH, &pair(&keys, &first), 0)
                    .err(),
                Some(ProtocolError)
            );
        }
        assert!(recorder.0.borrow().is_none());
    }

    #[test]
    fn inclusive_budget_never_shrinks_at_an_edge_and_tenant_permits_are_held() {
        let recorder = Recorder::default();
        let guard = guard(&recorder);
        let keys = sort(&["cn", "MAIL", "displayName"]);
        let cap = i32::try_from(MAX_WINDOW).unwrap();
        for (before, after) in [(cap, 0), (1, cap - 1), (0, cap), (i32::MAX, i32::MAX)] {
            let value = window(before, after, 1, None);
            assert_eq!(
                guard
                    .admit_actor(USER, SEARCH, &pair(&keys, &value), 0)
                    .err(),
                Some(AdminLimitExceeded)
            );
        }
        let value = window(1, cap - 2, 1, None);
        let controls = pair(&keys, &value);
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.admit_actor(USER, SEARCH, &controls, now).err(),
                Some(Unavailable)
            );
        }
        assert!(recorder.0.borrow().is_none());
        let admitted = guard.admit_actor(USER, SEARCH, &controls, 0).unwrap();
        assert_eq!(admitted.window().sort_keys.len(), 3);
        assert_eq!(admitted.window().before_count, 1);
        assert_eq!(admitted.window().after_count, MAX_WINDOW - 2);
        assert_eq!(
            guard.admit_actor(USER, SEARCH, &controls, 0).err(),
            Some(Busy)
        );
        drop(admitted);
        assert!(guard.admit_actor(USER, SEARCH, &controls, 0).is_ok());
    }

    #[test]
    fn navigation_rechecks_live_rights_and_binds_actor_generation_and_query() {
        let recorder = Recorder::default();
        let guard = guard(&recorder);
        let keys = sort(&["cn", "mail"]);
        let id = guard
            .admit_actor(USER, SEARCH, &pair(&keys, &window(0, 0, 1, None)), 1)
            .unwrap()
            .context_id;
        let next = window(2, 3, 4, Some(&id));
        let controls = pair(&keys, &next);
        for actor in [
            Actor { id: 12, ..USER },
            Actor {
                generation: 4,
                ..USER
            },
        ] {
            assert_eq!(
                guard.admit_actor(actor, SEARCH, &controls, 2).err(),
                Some(VirtualListViewError)
            );
        }
        for search in [
            Search {
                bind_id: [1; 16],
                ..SEARCH
            },
            Search {
                directory_epoch: 6,
                ..SEARCH
            },
            Search {
                query_digest: [7; 32],
                ..SEARCH
            },
            Search {
                viewer: Scope {
                    abp_segment: Some("west"),
                    ..SEARCH.viewer
                },
                ..SEARCH
            },
        ] {
            assert_eq!(
                guard.admit_actor(USER, search, &controls, 2).err(),
                Some(VirtualListViewError)
            );
        }
        let mut unindexed = SEARCH;
        unindexed.indexes.mail = false;
        let mut unreadable = SEARCH;
        unreadable.grants.cn = false;
        for search in [unindexed, unreadable] {
            assert_eq!(
                guard.admit_actor(USER, search, &controls, 2).err(),
                Some(InsufficentAccessRights)
            );
        }
        let reverse = b"\x30\x11\x30\x07\x04\x02cn\x81\x01\xff\x30\x06\x04\x04mail";
        for changed in [sort(&["mail", "cn"]), sort(&["cn"]), reverse.to_vec()] {
            assert_eq!(
                guard
                    .admit_actor(USER, SEARCH, &pair(&changed, &next), 2)
                    .err(),
                Some(VirtualListViewError)
            );
        }
        let valid = guard
            .admit_actor(USER, SEARCH, &pair(&sort(&["CN", "Mail"]), &next), 2)
            .unwrap();
        assert!(matches!(valid.window().target, Target::Offset(4)));
        assert_eq!(valid.context_id, id);
    }

    #[test]
    fn zero_or_malformed_context_never_starts_or_resumes_a_search() {
        struct Broken;
        impl CookieSigner for Broken {
            fn sign(&self, _: &[u8]) -> Option<[u8; 32]> {
                Some([0; 32])
            }
            fn verify(&self, _: &[u8], _: &[u8; 32]) -> bool {
                panic!("zero tag reached provider")
            }
        }
        assert_eq!(
            VlvSortControlGuard::new(7, 1, Broken, |_| false).err(),
            Some(Unavailable)
        );
        let guard = VlvSortControlGuard::new(7, 1, Broken, zero).unwrap();
        let keys = sort(&["cn"]);
        let zero_tag = [&1i64.to_be_bytes()[..], &[0; 32]].concat();
        for id in [&[][..], &[0; 39], &[0; 40], &[0; 41], &zero_tag] {
            let value = window(0, 0, 1, Some(id));
            assert_eq!(
                guard
                    .admit_actor(USER, SEARCH, &pair(&keys, &value), 1)
                    .err(),
                Some(VirtualListViewError)
            );
        }
        let first = window(0, 0, 1, None);
        assert_eq!(
            guard
                .admit_actor(USER, SEARCH, &pair(&keys, &first), 1)
                .err(),
            Some(Unavailable)
        );
    }
}
