//! Admission for GAL VLV byOffset searches. Share one guard per tenant.
//! Contexts are stateless and reusable for navigation until a fixed deadline.
//! Reauthorize the search on every request and run the planner only over the
//! complete visible result. A context never grants directory access.
#![forbid(unsafe_code)]

use crate::address_list_eval::MAX_LITERAL_BYTES;
use crate::attr_redaction_acl::ReadGrants;
use crate::control_allowlist::{
    validate_controls, ControlScope, GalControl, RequestControl, SortKey, VlvTarget, MAX_OID_BYTES,
};
use crate::paged_cookie_guard::{CookieSigner, MAX_TTL_SECONDS};
use crate::sort_key_allowlist::{SortError, SortIndexes, SortPermit, TenantSortGuard};
use crate::vlv_cursor_cap::Epochs;
use crate::vlv_sort_plan::{Scope, Target, VlvRequest, MAX_CANDIDATES, MAX_SORT_KEYS, MAX_WINDOW};
pub use ldap3_proto::proto::LdapResultCode;
use LdapResultCode::{
    AdminLimitExceeded, Busy, InsufficentAccessRights, ProtocolError, Unavailable,
    VirtualListViewError,
};

const DOMAIN: &[u8] = b"setjoin/ldap/vlv/byOffset/v1\0";
pub type ContextId = [u8; 40];

/// Build a CookieSigner from a dedicated random VLV key of type `&[u8; 32]`.
/// Expand in the host, which owns the RustCrypto hmac and sha2 dependencies.
#[macro_export]
macro_rules! vlv_hmac_sha256 {
    ($key:expr) => {{
        use ::hmac::{Hmac, Mac};
        use ::sha2::{digest::CtOutput, Sha256};
        struct Signer(Hmac<Sha256>);
        impl $crate::paged_cookie_guard::CookieSigner for Signer {
            fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
                let mut mac = self.0.clone();
                mac.update(message);
                Some(mac.finalize().into_bytes().into())
            }

            fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
                let mut mac = self.0.clone();
                mac.update(message);
                mac.verify_slice(tag).is_ok()
            }
        }
        let key: &[u8; 32] = $key;
        let error = $crate::vlv_window_cap_guard::LdapResultCode::Unavailable;
        if CtOutput::<Sha256>::new((*key).into()) == CtOutput::new([0; 32].into()) {
            Err(error)
        } else {
            Hmac::<Sha256>::new_from_slice(key)
                .map(Signer)
                .map_err(|_| error)
        }
    }};
}

/// Supply only for a live authenticated GAL member. Resolve all fields on
/// the server. Use a fresh random bind ID on every Bind and digest the base,
/// scope, filter, projection and other invariant search parameters together.
#[derive(Clone, Copy)]
pub struct BoundSearch<'a> {
    pub viewer: Scope<'a>,
    pub principal_id: i64,
    pub bind_id: [u8; 16],
    pub epochs: Epochs,
    pub search_digest: [u8; 32],
    pub indexes: SortIndexes,
    pub grants: ReadGrants,
}

impl BoundSearch<'_> {
    fn authorized(&self, tenant_id: i64) -> bool {
        self.viewer.tenant_id == tenant_id
            && self.principal_id > 0
            && self.bind_id != [0; 16]
            && self.epochs.acl != 0
            && self.epochs.schema != 0
            && self.search_digest != [0; 32]
            && self.viewer.abp_segment.is_some_and(valid_segment)
    }
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LITERAL_BYTES
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '*' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
}

/// Hold through the sort and response write to retain the tenant permit.
#[must_use]
pub struct AdmittedWindow {
    sort: SortPermit,
    offset: usize,
    before_count: usize,
    after_count: usize,
    pub context_id: ContextId,
}

impl AdmittedWindow {
    pub fn window(&self) -> VlvRequest<'_> {
        VlvRequest {
            sort_keys: self.sort.keys(),
            target: Target::Offset(self.offset),
            before_count: self.before_count,
            after_count: self.after_count,
        }
    }
}

pub struct VlvWindowCapGuard<S> {
    tenant_id: i64,
    sorts: TenantSortGuard,
    signer: S,
}

impl<S: CookieSigner> VlvWindowCapGuard<S> {
    /// Use a dedicated HMAC-SHA256 signer with full constant-time verification.
    pub fn new(tenant_id: i64, max_concurrent: usize, signer: S) -> Result<Self, LdapResultCode> {
        Ok(Self {
            tenant_id,
            sorts: TenantSortGuard::new(tenant_id, max_concurrent).map_err(|_| Unavailable)?,
            signer,
        })
    }

    /// Pass the complete controls list and trusted monotonic seconds. The
    /// decoder rejects negative integers, duplicate controls and mixed paging.
    pub fn admit(
        &self,
        principal: Option<BoundSearch<'_>>,
        controls: &[RequestControl<'_>],
        now: i64,
    ) -> Result<AdmittedWindow, LdapResultCode> {
        let search = principal
            .filter(|p| p.authorized(self.tenant_id))
            .ok_or(InsufficentAccessRights)?;
        let ttl = i64::try_from(MAX_TTL_SECONDS).map_err(|_| Unavailable)?;
        if now < 0 || now.checked_add(ttl).is_none() {
            return Err(Unavailable);
        }
        let mut sort = None;
        let mut vlv = None;
        for control in validate_controls(controls, ControlScope::User)? {
            match control.control {
                GalControl::ServerSideSort(keys) => sort = Some(keys),
                GalControl::VirtualListView {
                    before_count,
                    after_count,
                    target:
                        VlvTarget::ByOffset {
                            offset,
                            content_count,
                        },
                    context_id,
                } => vlv = Some((offset, content_count, before_count, after_count, context_id)),
                _ => return Err(ProtocolError),
            }
        }
        let keys = sort.ok_or(ProtocolError)?;
        let (offset, estimate, before, after, context) = vlv.ok_or(ProtocolError)?;
        let count = |n: u32| usize::try_from(n).map_err(|_| AdminLimitExceeded);
        let (offset, estimate) = (count(offset)?, count(estimate)?);
        let (before_count, after_count) = (count(before)?, count(after)?);
        // Charge the inclusive span even at either edge. A zero estimate
        // means unknown. Never use the estimate to allocate or size a result.
        if !(1..=MAX_CANDIDATES).contains(&offset)
            || estimate > MAX_CANDIDATES
            || before_count >= MAX_WINDOW
            || after_count >= MAX_WINDOW
            || before_count
                .checked_add(1)
                .and_then(|n| n.checked_add(after_count))
                .is_none_or(|n| n > MAX_WINDOW)
        {
            return Err(AdminLimitExceeded);
        }
        if estimate != 0 && offset > estimate {
            return Err(VirtualListViewError);
        }
        let sort = self
            .sorts
            .admit(search.viewer, search.indexes, search.grants, &keys)
            .map_err(|error| match error {
                SortError::TenantBusy => Busy,
                SortError::AllocationFailed | SortError::InvalidConfiguration => Unavailable,
                SortError::AttributeDenied | SortError::InvalidScope => InsufficentAccessRights,
                _ => ProtocolError,
            })?;
        let context_id = self.context(&search, &keys, context, now, ttl)?;
        Ok(AdmittedWindow {
            sort,
            offset,
            before_count,
            after_count,
            context_id,
        })
    }

    fn context(
        &self,
        search: &BoundSearch<'_>,
        keys: &[SortKey<'_>],
        context: Option<&[u8]>,
        now: i64,
        ttl: i64,
    ) -> Result<ContextId, LdapResultCode> {
        // Only absence starts a context. Never re-sign a continuation.
        let mut id = match context {
            Some(bytes) => ContextId::try_from(bytes).map_err(|_| VirtualListViewError)?,
            None => [0; 40],
        };
        let (time, tail) = id.split_first_chunk_mut::<8>().ok_or(Unavailable)?;
        let tag: &mut [u8; 32] = tail.try_into().map_err(|_| Unavailable)?;
        if context.is_some() {
            let issued = i64::from_be_bytes(*time);
            if issued < 0
                || issued > now
                || issued.checked_add(ttl).is_none_or(|end| now >= end)
                || !self.signer.verify(&mac_input(search, keys, issued)?, tag)
            {
                return Err(VirtualListViewError);
            }
        } else {
            *time = now.to_be_bytes();
            *tag = self
                .signer
                .sign(&mac_input(search, keys, now)?)
                .ok_or(Unavailable)?;
        }
        Ok(id)
    }
}

// Fixed-width fields, then ordered, NUL-terminated ASCII attribute names
// with a direction byte each, then the case-sensitive segment. The sort
// permit has already excluded explicit ordering rules and unknown fields.
fn mac_input(
    search: &BoundSearch<'_>,
    keys: &[SortKey<'_>],
    issued: i64,
) -> Result<Vec<u8>, LdapResultCode> {
    let segment = search.viewer.abp_segment.ok_or(InsufficentAccessRights)?;
    let mut message = Vec::new();
    message
        .try_reserve_exact(
            DOMAIN.len()
                + 8 * 5
                + 16
                + 32
                + 1
                + MAX_SORT_KEYS * (MAX_OID_BYTES + 2)
                + MAX_LITERAL_BYTES,
        )
        .map_err(|_| Unavailable)?;
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&issued.to_be_bytes());
    message.extend_from_slice(&search.viewer.tenant_id.to_be_bytes());
    message.extend_from_slice(&search.principal_id.to_be_bytes());
    message.extend_from_slice(&search.bind_id);
    message.extend_from_slice(&search.epochs.acl.to_be_bytes());
    message.extend_from_slice(&search.epochs.schema.to_be_bytes());
    message.extend_from_slice(&search.search_digest);
    message.push(u8::try_from(keys.len()).map_err(|_| ProtocolError)?);
    for key in keys {
        message.extend(key.attribute.bytes().map(|b| b.to_ascii_lowercase()));
        message.extend([0, u8::from(key.reverse)]);
    }
    message.extend_from_slice(segment.as_bytes());
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_allowlist::{PAGED_RESULTS_OID, SERVER_SIDE_SORT_OID, VLV_OID};
    use std::cell::RefCell;

    const SORT: &[u8] = b"\x30\x06\x30\x04\x04\x02cn";
    const REVERSE: &[u8] = b"\x30\x09\x30\x07\x04\x02cn\x81\x01\xff";
    const FIRST: &[u8] = b"\x30\x0e\x02\x01\x00\x02\x01\x00\xa0\x06\x02\x01\x01\x02\x01\x00";
    const SEARCH: BoundSearch<'static> = BoundSearch {
        viewer: Scope {
            tenant_id: 1,
            abp_segment: Some("West"),
        },
        principal_id: 11,
        bind_id: [1; 16],
        epochs: Epochs { acl: 2, schema: 3 },
        search_digest: [4; 32],
        indexes: SortIndexes {
            cn: true,
            mail: true,
            display_name: false,
        },
        grants: ReadGrants {
            cn: true,
            mail: true,
            display_name: false,
            proxy_addresses: false,
            department: false,
            office: false,
            title: false,
            member_of: false,
        },
    };

    // Record exact inputs to test the binding independently of the host MAC.
    #[derive(Default)]
    struct Recorder(RefCell<Vec<Vec<u8>>>);

    impl CookieSigner for &Recorder {
        fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
            let mut inputs = self.0.borrow_mut();
            let tag = u8::try_from(inputs.len()).ok()?;
            inputs.push(message.to_vec());
            Some([tag; 32])
        }

        fn verify(&self, message: &[u8], tag: &[u8; 32]) -> bool {
            tag == &[tag[0]; 32]
                && self
                    .0
                    .borrow()
                    .get(usize::from(tag[0]))
                    .is_some_and(|v| v == message)
        }
    }

    fn control<'a>(oid: &'static str, value: &'a [u8]) -> RequestControl<'a> {
        RequestControl {
            oid,
            value: Some(value),
            criticality: false,
        }
    }

    fn controls<'a>(sort: &'a [u8], vlv: &'a [u8]) -> [RequestControl<'a>; 2] {
        [control(SERVER_SIDE_SORT_OID, sort), control(VLV_OID, vlv)]
    }

    fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag, u8::try_from(bytes.len()).unwrap()];
        encoded.extend_from_slice(bytes);
        encoded
    }

    fn integer(n: i32) -> Vec<u8> {
        let bytes = n.to_be_bytes();
        let mut value = bytes.as_slice();
        while let [0, 0..=127, ..] = value {
            value = &value[1..];
        }
        tlv(2, value)
    }

    fn window(offset: i32, estimate: i32, before: i32, after: i32, id: Option<&[u8]>) -> Vec<u8> {
        let target = tlv(0xa0, &[integer(offset), integer(estimate)].concat());
        let mut fields = [integer(before), integer(after), target].concat();
        if let Some(bytes) = id {
            fields.extend(tlv(4, bytes));
        }
        tlv(0x30, &fields)
    }

    #[test]
    fn scope_precedes_clock_and_control_errors() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        for principal in [
            None,
            Some(BoundSearch {
                principal_id: 0,
                ..SEARCH
            }),
            Some(BoundSearch {
                viewer: Scope {
                    tenant_id: 2,
                    ..SEARCH.viewer
                },
                ..SEARCH
            }),
            Some(BoundSearch {
                bind_id: [0; 16],
                ..SEARCH
            }),
            Some(BoundSearch {
                search_digest: [0; 32],
                ..SEARCH
            }),
            Some(BoundSearch {
                epochs: Epochs { acl: 0, schema: 1 },
                ..SEARCH
            }),
        ] {
            assert_eq!(
                guard.admit(principal, &[], -1).err(),
                Some(InsufficentAccessRights)
            );
        }
        for segment in [
            None,
            Some(""),
            Some("*"),
            Some(" West"),
            Some("W\test"),
            Some("W\u{034f}est"),
            Some("W\u{00ad}est"),
            Some("W\u{180e}est"),
            Some("W\u{200b}est"),
            Some("W\u{202e}est"),
            Some("W\u{feff}est"),
            Some("W\u{e0062}est"),
        ] {
            let mut search = SEARCH;
            search.viewer.abp_segment = segment;
            assert_eq!(
                guard.admit(Some(search), &[], 0).err(),
                Some(InsufficentAccessRights)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.admit(Some(SEARCH), &controls(SORT, FIRST), now).err(),
                Some(Unavailable)
            );
        }
        assert!(signer.0.borrow().is_empty());
    }

    #[test]
    fn exactly_one_permitted_sort_and_offset_control_are_required() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let [sort, vlv] = controls(SORT, FIRST);
        let page = control(PAGED_RESULTS_OID, b"\x30\x05\x02\x01\x01\x04\x00");
        let assertion = control(VLV_OID, b"\x30\x09\x02\x01\x00\x02\x01\x00\x81\x01x");
        for bad in [
            &[vlv][..],
            &[sort],
            &[sort, sort, vlv],
            &[vlv, sort, vlv],
            &[sort, vlv, page],
            &[sort, assertion],
            &[control(SERVER_SIDE_SORT_OID, b"\x30\x00"), vlv],
        ] {
            assert_eq!(guard.admit(Some(SEARCH), bad, 0).err(), Some(ProtocolError));
        }
        let mut denied = SEARCH;
        denied.grants.cn = false;
        assert_eq!(
            guard.admit(Some(denied), &[sort, vlv], 0).err(),
            Some(InsufficentAccessRights)
        );
        assert!(signer.0.borrow().is_empty());
    }

    #[test]
    fn only_bounded_inclusive_windows_reach_the_signer() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let max = i32::try_from(MAX_CANDIDATES).unwrap();
        let span = i32::try_from(MAX_WINDOW).unwrap();
        for (offset, estimate, before, after, error) in [
            (0, 0, 0, 0, ProtocolError),
            (1, -1, 0, 0, ProtocolError),
            (1, 0, -1, 0, ProtocolError),
            (1, 0, 0, -1, ProtocolError),
            (max + 1, 0, 0, 0, AdminLimitExceeded),
            (1, max + 1, 0, 0, AdminLimitExceeded),
            (2, 1, 0, 0, VirtualListViewError),
            (1, 0, span, 0, AdminLimitExceeded),
            (1, 0, 0, span, AdminLimitExceeded),
            (1, 1, 1, span - 1, AdminLimitExceeded),
            (1, 0, i32::MAX, i32::MAX, AdminLimitExceeded),
        ] {
            let value = window(offset, estimate, before, after, None);
            assert_eq!(
                guard.admit(Some(SEARCH), &controls(SORT, &value), 0).err(),
                Some(error)
            );
        }
        assert!(signer.0.borrow().is_empty());
        let value = window(max, max, span - 1, 0, None);
        let [sort, vlv] = controls(SORT, &value);
        let admitted = guard.admit(Some(SEARCH), &[vlv, sort], 0).unwrap();
        assert!(matches!(
            admitted.window().target,
            Target::Offset(MAX_CANDIDATES)
        ));
        assert_eq!(admitted.window().before_count, MAX_WINDOW - 1);
    }

    #[test]
    fn navigation_keeps_the_original_deadline_and_rechecks_sort_access() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let id = guard
            .admit(Some(SEARCH), &controls(SORT, FIRST), 5)
            .unwrap()
            .context_id;
        let next = window(3, 12, 2, 4, Some(&id));
        let request = controls(SORT, &next);
        let deadline = 5 + i64::try_from(MAX_TTL_SECONDS).unwrap();
        for now in [4, deadline] {
            assert_eq!(
                guard.admit(Some(SEARCH), &request, now).err(),
                Some(VirtualListViewError)
            );
        }
        let mut revoked = SEARCH;
        revoked.indexes.cn = false;
        assert_eq!(
            guard.admit(Some(revoked), &request, 6).err(),
            Some(InsufficentAccessRights)
        );
        let moved = guard.admit(Some(SEARCH), &request, deadline - 1).unwrap();
        assert_eq!(moved.context_id, id);
        assert_eq!(moved.window().after_count, 4);
        assert_eq!(signer.0.borrow().len(), 1);
    }

    #[test]
    fn bad_contexts_never_restart_or_cross_search_boundaries() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let id = guard
            .admit(Some(SEARCH), &controls(SORT, FIRST), 5)
            .unwrap()
            .context_id;
        let mut altered = id;
        altered[39] ^= 1;
        let mut retimed = id;
        retimed[7] ^= 1;
        for bad in [&[][..], &[0; 39], &[0; 41], &altered, &retimed] {
            let value = window(1, 0, 0, 0, Some(bad));
            assert_eq!(
                guard.admit(Some(SEARCH), &controls(SORT, &value), 6).err(),
                Some(VirtualListViewError)
            );
        }
        let next = window(1, 0, 0, 0, Some(&id));
        let request = controls(SORT, &next);
        for changed in [
            BoundSearch {
                principal_id: 12,
                ..SEARCH
            },
            BoundSearch {
                viewer: Scope {
                    abp_segment: Some("west"),
                    ..SEARCH.viewer
                },
                ..SEARCH
            },
            BoundSearch {
                epochs: Epochs {
                    acl: 4,
                    ..SEARCH.epochs
                },
                ..SEARCH
            },
            BoundSearch {
                epochs: Epochs {
                    schema: 4,
                    ..SEARCH.epochs
                },
                ..SEARCH
            },
            BoundSearch {
                search_digest: [5; 32],
                ..SEARCH
            },
            BoundSearch {
                bind_id: [2; 16],
                ..SEARCH
            },
        ] {
            assert_eq!(
                guard.admit(Some(changed), &request, 6).err(),
                Some(VirtualListViewError)
            );
        }
        assert_eq!(
            guard
                .admit(Some(SEARCH), &controls(REVERSE, &next), 6)
                .err(),
            Some(VirtualListViewError)
        );
        let other = VlvWindowCapGuard::new(2, 1, &signer).unwrap();
        let mut foreign = SEARCH;
        foreign.viewer.tenant_id = 2;
        assert_eq!(
            other.admit(Some(foreign), &request, 6).err(),
            Some(VirtualListViewError)
        );
        assert_eq!(signer.0.borrow().len(), 1);
    }

    #[test]
    fn context_preserves_key_order_and_normalizes_ascii_attribute_case() {
        let signer = Recorder::default();
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let ordered = b"\x30\x0e\x30\x04\x04\x02cn\x30\x06\x04\x04mail";
        let upper = b"\x30\x0e\x30\x04\x04\x02CN\x30\x06\x04\x04MAIL";
        let swapped = b"\x30\x0e\x30\x06\x04\x04mail\x30\x04\x04\x02cn";
        let id = guard
            .admit(Some(SEARCH), &controls(ordered, FIRST), 0)
            .unwrap()
            .context_id;
        let next = window(2, 0, 0, 0, Some(&id));
        assert!(guard
            .admit(Some(SEARCH), &controls(upper, &next), 1)
            .is_ok());
        for keys in [&swapped[..], SORT] {
            assert_eq!(
                guard.admit(Some(SEARCH), &controls(keys, &next), 1).err(),
                Some(VirtualListViewError)
            );
        }
    }

    #[test]
    fn signing_failure_never_exposes_a_window_or_leaks_a_permit() {
        let signer = Recorder::default();
        // The recorder cannot issue a tag after exhausting its one-byte index.
        signer.0.borrow_mut().resize(256, Vec::new());
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let request = controls(SORT, FIRST);
        assert_eq!(
            guard.admit(Some(SEARCH), &request, 0).err(),
            Some(Unavailable)
        );
        signer.0.borrow_mut().clear();
        assert!(guard.admit(Some(SEARCH), &request, 1).is_ok());
    }

    #[test]
    fn tenant_capacity_is_independent_and_released_on_drop() {
        let signer = Recorder::default();
        for (tenant, limit) in [(0, 1), (1, 0), (1, usize::MAX)] {
            assert!(matches!(
                VlvWindowCapGuard::new(tenant, limit, &signer),
                Err(Unavailable)
            ));
        }
        let guard = VlvWindowCapGuard::new(1, 1, &signer).unwrap();
        let other = VlvWindowCapGuard::new(2, 1, &signer).unwrap();
        let request = controls(SORT, FIRST);
        let held = guard.admit(Some(SEARCH), &request, 0).unwrap();
        assert_eq!(guard.admit(Some(SEARCH), &request, 0).err(), Some(Busy));
        let mut second = SEARCH;
        second.viewer.tenant_id = 2;
        assert!(other.admit(Some(second), &request, 0).is_ok());
        drop(held);
        assert!(guard.admit(Some(SEARCH), &request, 1).is_ok());
        assert_eq!(signer.0.borrow().len(), 3);
    }
}
