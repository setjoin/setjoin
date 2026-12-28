//! ActiveSync Search admission for one enrollment and owner mailbox. Serialize
//! admission and execution with access changes. Replay committed device fences
//! before serving requests after restart. The host owns provisioning and must
//! restrict all collection lookups to this mailbox and GAL rows to the admitted
//! tenant and address book. Never log the wire request or results.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::eas_wbxml_depth_guard;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::eas_search::{self as wire, GalScope, MailboxQuery, Query, SearchRequest};
use setjoin_http_wire::eas_sync::RemoteWipe;

// Same Unix second ceiling as mail Sync (9999-12-31T23:59:59Z).
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Positive inclusive ceilings. A leaf alone has depth one. Charge resolved
/// UTF-8 bytes across all FreeText leaves, including repeated table references.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_depth: usize,
    pub max_free_text_bytes: usize,
    pub max_results: u32,
    /// None disables GAL. Require a matching live grant in the owner's tenant.
    pub permitted_gal: Option<GalScope>,
}

/// Fresh server evidence. Keep construction infallible so even a refused
/// principal can accompany a terminal device event.
pub struct Access {
    device: Device,
    tenant_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    mailbox_id: MailboxId,
    direct_owner: bool,
    gal: Option<GalScope>,
}

impl Access {
    /// Resolve the viewer's GAL grant independently of the request and policy.
    pub fn for_user(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        device: Device,
        gal: Option<GalScope>,
    ) -> Self {
        Self {
            device,
            tenant_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            mailbox_id: mailbox.mailbox(),
            direct_owner: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().is_owner(),
            gal,
        }
    }

    fn require_direct_user(&self, binding: Binding, mailbox_id: MailboxId) -> Result<(), Denial> {
        if !self.direct_owner
            || self.tenant_id != Some(binding.tenant_id)
            || self.user.0 != binding.enrollment.owner
            || self.user.1 == Generation(0)
            || self.user != self.mailbox_actor
            || self.mailbox_id != mailbox_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Only fixed codes may be logged. No identities, terms or results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    WipeFenced,
    Quarantined,
    Revoked,
    DeviceNotAllowed,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidRequest,
    TooDeep,
    TextTooLong,
    InvalidRange,
}

/// Use the very same decoded request for lookup and response encoding.
#[must_use]
pub struct Plan<'a> {
    mailbox_id: MailboxId,
    request: SearchRequest<'a>,
}

impl<'a> Plan<'a> {
    pub fn mailbox_id(&self) -> MailboxId {
        self.mailbox_id
    }

    pub fn request(&self) -> &SearchRequest<'a> {
        &self.request
    }
}

impl std::fmt::Debug for Plan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Plan([redacted])")
    }
}

pub struct Guard {
    binding: Binding,
    mailbox_id: MailboxId,
    closed: Option<Denial>,
    last_admitted: i64,
}

impl Guard {
    pub fn new(binding: Binding, mailbox_id: MailboxId) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            mailbox_id,
            closed: None,
            last_admitted: 0,
        })
    }

    /// Feed committed changes to every guard for this enrollment, including
    /// when no principal is available. The first terminal reason is permanent.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match (device.remote_wipe, device.state) {
            (RemoteWipe::Pending | RemoteWipe::Acked | RemoteWipe::Wiped, _)
            | (
                _,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_)),
            ) => Denial::WipeFenced,
            (_, Some(State::Quarantined)) => Denial::Quarantined,
            (_, Some(State::Revoked)) => Denial::Revoked,
            (RemoteWipe::None, Some(State::Allowed)) => return Ok(()),
            (_, Some(State::Blocked) | None) => return Err(Denial::DeviceNotAllowed),
        };
        self.closed = Some(reason);
        Err(reason)
    }

    /// Supply nondecreasing server Unix seconds. Only successful admissions
    /// advance the clock. Apply the Search body cap while reading the stream.
    pub fn admit<'a>(
        &mut self,
        access: Access,
        policy: Policy,
        bytes: &'a [u8],
        now: i64,
    ) -> Result<Plan<'a>, Denial> {
        self.observe(access.device)?;
        access.require_direct_user(self.binding, self.mailbox_id)?;
        if !(self.last_admitted..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=wire::MAX_QUERY_DEPTH).contains(&policy.max_depth)
            || !(1..=wire::MAX_QUERY_BYTES).contains(&policy.max_free_text_bytes)
            || !(1..=wire::MAX_WINDOW).contains(&policy.max_results)
            || policy
                .permitted_gal
                .is_some_and(|s| s.tenant_id <= 0 || s.abp_id <= 0)
        {
            return Err(Denial::InvalidPolicy);
        }
        if bytes.len() > wire::MAX_REQUEST_BYTES || eas_wbxml_depth_guard::admit(bytes).is_err() {
            return Err(Denial::InvalidRequest);
        }
        let viewer = access.gal.filter(|s| Some(*s) == policy.permitted_gal);
        let owner = wire::MailboxScope {
            tenant_id: self.binding.tenant_id,
            mailbox_id: self.mailbox_id.get(),
        };
        let request = wire::decode_scoped(bytes, owner, viewer).map_err(|error| match error {
            wire::Error::InvalidScope | wire::Error::UnsupportedStore => Denial::Forbidden,
            wire::Error::InvalidRange => Denial::InvalidRange,
            wire::Error::QueryTooDeep => Denial::TooDeep,
            _ => Denial::InvalidRequest,
        })?;
        let range = request.range();
        let count = range
            .end
            .checked_sub(range.start)
            .and_then(|span| span.checked_add(1))
            .ok_or(Denial::InvalidRange)?;
        if count > policy.max_results {
            return Err(Denial::InvalidRange);
        }

        let mut remaining = policy.max_free_text_bytes;
        match request.query() {
            Query::Mailbox { expression, .. } => {
                check_mailbox(expression, policy.max_depth, &mut remaining)?
            }
            Query::Gal { text, .. } => charge(text, &mut remaining)?,
            Query::DocumentLibrary { .. } => return Err(Denial::Forbidden),
        }
        self.last_admitted = now;
        Ok(Plan {
            mailbox_id: self.mailbox_id,
            request,
        })
    }
}

// The wire decoder bounds nodes, total resolved bytes and recursion before
// this walk. Depth is per path, while sibling branches share one text budget.
fn check_mailbox(
    query: &MailboxQuery<'_>,
    depth: usize,
    remaining: &mut usize,
) -> Result<(), Denial> {
    let next = depth.checked_sub(1).ok_or(Denial::TooDeep)?;
    match query {
        MailboxQuery::And(children) | MailboxQuery::Or(children) => {
            for child in children {
                check_mailbox(child, next, remaining)?;
            }
            Ok(())
        }
        MailboxQuery::FreeText(text) => charge(text, remaining),
        MailboxQuery::CollectionId(id) => check_line(id),
        MailboxQuery::Email => Ok(()),
    }
}

fn charge(text: &str, remaining: &mut usize) -> Result<(), Denial> {
    *remaining = remaining
        .checked_sub(text.len())
        .ok_or(Denial::TextTooLong)?;
    check_line(text)
}

// The decoder already rejects empty and whitespace-only values. Exclude
// format controls, invisible fillers, variation selectors and line breaks.
fn check_line(text: &str) -> Result<(), Denial> {
    if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                    | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                    | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Denial::InvalidRequest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_http_wire::wbxml::{self, Document, Element, Node};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_depth: 3,
        max_free_text_bytes: 6,
        max_results: 3,
        permitted_gal: None,
    };
    const LOCAL: GalScope = GalScope {
        tenant_id: 1,
        abp_id: 8,
    };

    fn access() -> Access {
        let owner = ActorId::new(2).unwrap();
        Access {
            device: Device {
                binding: Binding {
                    tenant_id: 1,
                    enrollment: Enrollment::new(owner, 3, 4).unwrap(),
                },
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            tenant_id: Some(1),
            user: (owner, Generation(5)),
            mailbox_actor: (owner, Generation(5)),
            mailbox_id: MailboxId::new(6).unwrap(),
            direct_owner: true,
            gal: None,
        }
    }

    fn guard() -> Guard {
        let a = access();
        Guard::new(a.device.binding, a.mailbox_id).unwrap()
    }

    fn tag(page: u8, tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
        Node::Element(Element {
            page,
            tag,
            children,
        })
    }

    fn free(text: &str) -> Node<'_> {
        tag(15, 0x19, vec![Node::Text(text)])
    }

    fn search(store: &str, query: Node<'_>, range: &str) -> Vec<u8> {
        wbxml::encode(&Document {
            string_table: "猫\0",
            root: Element {
                page: 15,
                tag: 5,
                children: vec![tag(
                    15,
                    7,
                    vec![
                        tag(15, 8, vec![Node::Text(store)]),
                        tag(15, 9, vec![query]),
                        tag(15, 10, vec![tag(15, 11, vec![Node::Text(range)])]),
                    ],
                )],
            },
        })
        .unwrap()
    }

    #[test]
    fn only_matching_enrollment_can_set_or_read_the_first_stop() {
        let mut guard = guard();
        let mut foreign = access().device;
        foreign.state = Some(State::Revoked);
        let owner = foreign.binding.enrollment.owner;
        for (tenant_id, actor, id, generation) in [
            (2, owner, 3, 4),
            (1, ActorId::new(12).unwrap(), 3, 4),
            (1, owner, 13, 4),
            (1, owner, 3, 14),
        ] {
            foreign.binding = Binding {
                tenant_id,
                enrollment: Enrollment::new(actor, id, generation).unwrap(),
            };
            assert_eq!(guard.observe(foreign), Err(Denial::BindingMismatch));
        }
        assert_eq!(guard.observe(access().device), Ok(()));
        let mut matching = access().device;
        matching.state = Some(State::Quarantined);
        assert_eq!(guard.observe(matching), Err(Denial::Quarantined));
        assert_eq!(guard.observe(foreign), Err(Denial::BindingMismatch));
        matching.remote_wipe = RemoteWipe::Wiped;
        assert_eq!(guard.observe(matching), Err(Denial::Quarantined));
    }

    #[test]
    fn terminal_facts_survive_bad_auth_clock_policy_and_wire_data() {
        use Denial::{Quarantined, Revoked, WipeFenced};
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Revoked),
            (Some(State::Quarantined), RemoteWipe::None, Quarantined),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                WipeFenced,
            ),
            (None, RemoteWipe::Pending, WipeFenced),
            (Some(State::Blocked), RemoteWipe::Acked, WipeFenced),
            (Some(State::Allowed), RemoteWipe::Wiped, WipeFenced),
        ] {
            let mut guard = guard();
            let mut live = access();
            live.device.state = state;
            live.device.remote_wipe = remote_wipe;
            live.direct_owner = false;
            let invalid = Policy {
                tenant_id: 9,
                max_depth: 0,
                ..POLICY
            };
            assert_eq!(guard.admit(live, invalid, &[], -1).err(), Some(reason));
            for later in [
                None,
                Some(State::Blocked),
                Some(State::Revoked),
                Some(State::Allowed),
            ] {
                let mut fresh = access();
                fresh.device.state = later;
                assert_eq!(
                    guard.admit(fresh, POLICY, &[], i64::MAX).err(),
                    Some(reason)
                );
            }
            let bytes = search("Mailbox", free("a"), "0-0");
            assert_eq!(guard.admit(access(), POLICY, &bytes, 1).err(), Some(reason));
        }
    }

    #[test]
    fn require_direct_owner_same_tenant_mailbox_and_nonzero_generation() {
        let mut guard = guard();
        let bytes = search("Mailbox", free("a"), "0-0");
        let other = ActorId::new(7).unwrap();
        let mut zero = access();
        zero.user.1 = Generation(0);
        zero.mailbox_actor.1 = Generation(0);
        for bad in [
            Access {
                direct_owner: false,
                ..access()
            },
            Access {
                tenant_id: None,
                ..access()
            },
            Access {
                tenant_id: Some(2),
                ..access()
            },
            Access {
                mailbox_id: MailboxId::new(7).unwrap(),
                ..access()
            },
            Access {
                mailbox_actor: (other, Generation(5)),
                ..access()
            },
            Access {
                user: (other, Generation(5)),
                mailbox_actor: (other, Generation(5)),
                ..access()
            },
            Access {
                mailbox_actor: (access().user.0, Generation(6)),
                ..access()
            },
            zero,
        ] {
            assert_eq!(
                guard.admit(bad, POLICY, &bytes, 100).err(),
                Some(Denial::Forbidden)
            );
        }
        for state in [None, Some(State::Blocked)] {
            let mut denied = access();
            denied.device.state = state;
            assert_eq!(
                guard.admit(denied, POLICY, &bytes, 100).err(),
                Some(Denial::DeviceNotAllowed)
            );
        }
        assert!(guard.admit(access(), POLICY, &bytes, 0).is_ok());
    }

    #[test]
    fn invalid_ceilings_and_clocks_never_advance_time() {
        let mut guard = guard();
        let bytes = search("Mailbox", free("a"), "0-0");
        for bad in [
            Policy {
                tenant_id: 2,
                ..POLICY
            },
            Policy {
                max_depth: 0,
                ..POLICY
            },
            Policy {
                max_depth: wire::MAX_QUERY_DEPTH + 1,
                ..POLICY
            },
            Policy {
                max_free_text_bytes: 0,
                ..POLICY
            },
            Policy {
                max_free_text_bytes: wire::MAX_QUERY_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_results: 0,
                ..POLICY
            },
            Policy {
                max_results: wire::MAX_WINDOW + 1,
                ..POLICY
            },
            Policy {
                permitted_gal: Some(GalScope { abp_id: 0, ..LOCAL }),
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(access(), bad, &bytes, 100).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.admit(access(), POLICY, &bytes, now).err(),
                Some(Denial::InvalidClock)
            );
        }
        assert!(guard.admit(access(), POLICY, &bytes, 1).is_ok());
        assert_eq!(
            guard.admit(access(), POLICY, &bytes, 0).err(),
            Some(Denial::InvalidClock)
        );
    }

    #[test]
    fn depth_is_per_path_and_text_is_charged_across_branches() {
        let mut guard = guard();
        let reference = tag(15, 0x19, vec![Node::TableString(0)]);
        let branch = tag(15, 0x18, vec![reference; 2]);
        let expr = tag(
            15,
            0x17,
            vec![
                tag(0, 0x10, vec![Node::Text("Email")]),
                tag(0, 0x12, vec![Node::Text("inbox")]),
                branch,
            ],
        );
        let bytes = search("Mailbox", expr.clone(), "1-3");
        assert!(guard.admit(access(), POLICY, &bytes, 0).is_ok());
        let tighter = Policy {
            max_free_text_bytes: 5,
            ..POLICY
        };
        assert_eq!(
            guard.admit(access(), tighter, &bytes, 1).err(),
            Some(Denial::TextTooLong)
        );
        let deep = search("Mailbox", tag(15, 0x18, vec![free("a"), expr]), "0-0");
        assert_eq!(
            guard.admit(access(), POLICY, &deep, 1).err(),
            Some(Denial::TooDeep)
        );
        let long = search("Mailbox", free("猫猫a"), "0-0");
        assert_eq!(
            guard.admit(access(), POLICY, &long, 1).err(),
            Some(Denial::TextTooLong)
        );
        assert_eq!(guard.last_admitted, 0);
    }

    #[test]
    fn wire_ceilings_are_inclusive_and_depth_counts_the_leaf() {
        let mut guard = guard();
        let policy = Policy {
            max_depth: wire::MAX_QUERY_DEPTH,
            max_free_text_bytes: wire::MAX_QUERY_BYTES,
            max_results: wire::MAX_WINDOW,
            ..POLICY
        };
        let text = "x".repeat(wire::MAX_QUERY_BYTES);
        let mut root = free(&text);
        for _ in 1..wire::MAX_QUERY_DEPTH {
            root = tag(15, 0x17, vec![root]);
        }
        let bytes = search("Mailbox", root.clone(), "0-99");
        assert!(guard.admit(access(), policy, &bytes, 0).is_ok());
        let deeper = search("Mailbox", tag(15, 0x18, vec![root]), "0-0");
        assert_eq!(
            guard.admit(access(), policy, &deeper, 0).err(),
            Some(Denial::TooDeep)
        );
        let too_wide = tag(15, 0x18, vec![free("a"); wire::MAX_QUERY_NODES]);
        let bytes = search("Mailbox", too_wide, "0-0");
        assert_eq!(
            guard.admit(access(), policy, &bytes, 0).err(),
            Some(Denial::InvalidRequest)
        );
    }

    #[test]
    fn count_is_inclusive_and_never_clipped() {
        let mut guard = guard();
        for (range, start, end) in [
            ("0-0", 0, 0),
            ("97-99", 97, 99),
            ("99-100", 99, 100),
            ("100-100", 100, 100),
        ] {
            let bytes = search("Mailbox", free("a"), range);
            let plan = guard.admit(access(), POLICY, &bytes, 0).unwrap();
            assert_eq!(plan.mailbox_id(), access().mailbox_id);
            assert!(
                matches!(plan.request().query(), Query::Mailbox { scope, .. }
                if scope.tenant_id == POLICY.tenant_id && scope.mailbox_id == plan.mailbox_id().get())
            );
            assert_eq!(plan.request().range(), wire::SearchRange { start, end });
        }
        for range in ["0-3", "96-99", "3-2", "100-200", "0-4294967295", "01-1"] {
            let bytes = search("Mailbox", free("a"), range);
            assert_eq!(
                guard.admit(access(), POLICY, &bytes, 1).err(),
                Some(Denial::InvalidRange)
            );
        }
    }

    #[test]
    fn gal_requires_exact_policy_and_independent_live_grant() {
        let mut guard = guard();
        let bytes = search("GAL", Node::Text("猫猫"), "0-2");
        let foreign = GalScope {
            tenant_id: 2,
            ..LOCAL
        };
        let policy = Policy {
            permitted_gal: Some(LOCAL),
            ..POLICY
        };
        let viewer = |gal| Access {
            gal: Some(gal),
            ..access()
        };
        for (live, limits) in [
            (access(), policy),
            (viewer(LOCAL), POLICY),
            (viewer(foreign), policy),
            (viewer(GalScope { abp_id: 9, ..LOCAL }), policy),
        ] {
            assert_eq!(
                guard.admit(live, limits, &bytes, 0).err(),
                Some(Denial::Forbidden)
            );
        }
        let limits = Policy {
            permitted_gal: Some(foreign),
            ..POLICY
        };
        assert_eq!(
            guard.admit(viewer(foreign), limits, &bytes, 0).err(),
            Some(Denial::Forbidden)
        );
        let plan = guard.admit(viewer(LOCAL), policy, &bytes, 0).unwrap();
        assert!(matches!(plan.request().query(), Query::Gal { scope, .. } if *scope == LOCAL));
        let long = search("GAL", Node::Text("猫猫a"), "0-0");
        assert_eq!(
            guard.admit(viewer(LOCAL), policy, &long, 0).err(),
            Some(Denial::TextTooLong)
        );
    }

    #[test]
    fn reject_format_controls_and_fillers_in_each_single_line_field() {
        let mut guard = guard();
        let policy = Policy {
            permitted_gal: Some(LOCAL),
            ..POLICY
        };
        for c in [
            '\t',
            '\r',
            '\n',
            '\u{0085}',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let text = format!("a{c}b");
            for bytes in [
                search("Mailbox", free(&text), "0-0"),
                search("Mailbox", tag(0, 0x12, vec![Node::Text(&text)]), "0-0"),
                search("GAL", Node::Text(&text), "0-0"),
            ] {
                let live = Access {
                    gal: Some(LOCAL),
                    ..access()
                };
                assert_eq!(
                    guard.admit(live, policy, &bytes, 0).err(),
                    Some(Denial::InvalidRequest)
                );
            }
        }
    }

    #[test]
    fn malformed_or_unsupported_requests_fail_and_diagnostics_are_fixed() {
        let mut guard = guard();
        let doc = tag(
            15,
            0x11,
            vec![tag(19, 5, vec![]), tag(15, 0x12, vec![Node::Text("link")])],
        );
        let bytes = search("DocumentLibrary", doc, "0-0");
        assert_eq!(
            guard.admit(access(), POLICY, &bytes, 1).err(),
            Some(Denial::Forbidden)
        );
        let mut bytes = search("Mailbox", free("private subject user@example.org"), "0-0");
        let policy = Policy {
            max_free_text_bytes: wire::MAX_QUERY_BYTES,
            ..POLICY
        };
        let plan = guard.admit(access(), policy, &bytes, 1).unwrap();
        assert_eq!(format!("{plan:?}"), "Plan([redacted])");
        let denied = guard.admit(access(), POLICY, &bytes, 2).unwrap_err();
        assert_eq!(format!("{denied:?}"), "TextTooLong");
        bytes.pop();
        assert_eq!(
            guard.admit(access(), policy, &bytes, 2).err(),
            Some(Denial::InvalidRequest)
        );
        bytes.resize(wire::MAX_REQUEST_BYTES + 1, 0);
        assert_eq!(
            guard.admit(access(), policy, &bytes, 2).err(),
            Some(Denial::InvalidRequest)
        );
    }
}
