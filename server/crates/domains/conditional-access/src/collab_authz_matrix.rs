//! G01 (#1005). Stage 0 design review only. No runtime authority or observations.
//!
//! Each entry selects one specific operation from the corresponding group in
//! §3 of docs/design/2026-12-23-internal-collaboration-permission-isolation-acceptance.md.
//! A target assumes all other prerequisites (including separate approvals) hold.
//! No target constitutes permission to perform the operation.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    Teams,
    SkypeForBusiness,
}

impl Reference {
    pub const fn decision_issue(self) -> u16 {
        match self {
            Self::Teams => 957,
            Self::SkypeForBusiness => 954,
        }
    }
}

/// Positive identifiers label a synthetic organization and fixture set only.
/// The two reference products share targets but require separate reviews.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub fixture_id: i64,
    pub reference: Reference,
}

/// §2.2 and §4. C1 is an existing channel or source conversation, M1 its
/// meeting, S2 an unrelated ordinary space. Only the stated grants exist.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Scenario {
    /// S-OWN owns C1 and hosts M1.
    Owner,
    /// S-ADM manages C1. Its appointment path remains open (E-08).
    ChannelAdmin,
    /// S-MEM has joined C1, participates in M1 and has a read ACL on S2.
    FirstJoin,
    /// S-MEM lost C1 and derived M1 access. S2 remains independently granted.
    Removed,
    /// S-REJ has a fresh C1 membership only.
    Rejoined,
    /// S-MEM left M1 normally after attending and retains C1 and S2.
    LeftMeeting,
    /// S-OUT holds a forwarded link only.
    Outsider,
    /// S-INV has a live, separate invitation to M1 only.
    Invitee,
    /// S-INV after admission to M1, before any recording consent.
    InvitedParticipant,
    InvitationRevoked,
    /// S-ATT attended and left M1 with an approved recording available.
    PastAttendee,
    AttendeeBanned,
    /// S-ACL has a direct read grant on one S2 node.
    DirectAcl,
    /// S-MEM lost only the S2 ACL and still participates in C1 and M1.
    AclRevoked,
    /// S-GST is outside the internal pilot.
    Guest,
    /// S-COMP has chat.compliance_view and chat.ediscovery.
    ComplianceAdmin,
    /// S-DRV has drive.view.
    DriveAdmin,
    AdminRevoked,
    /// S-OFF is disabled or expired.
    Disabled,
}

use Scenario::*;

const SCENARIOS: [Scenario; 19] = [
    Owner,
    ChannelAdmin,
    FirstJoin,
    Removed,
    Rejoined,
    LeftMeeting,
    Outsider,
    Invitee,
    InvitedParticipant,
    InvitationRevoked,
    PastAttendee,
    AttendeeBanned,
    DirectAcl,
    AclRevoked,
    Guest,
    ComplianceAdmin,
    DriveAdmin,
    AdminRevoked,
    Disabled,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    Http,
    Realtime,
    Search,
    File,
    Media,
    Admin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Allow,
    Deny,
    /// Unresolved design. Never treat as an allow.
    Unknown,
}

/// Static findings in §5. Independent in-memory models do not establish
/// that the corresponding live routes enforce their invariants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Pending,
    History,
    Invitation,
    Team,
    Presence,
    Eviction,
    Entitlement,
    IndependentGrant,
    Appointment,
}

impl Finding {
    pub const fn basis(self) -> &'static str {
        match self {
            Self::Pending => "Verify the cited §3 implementation and approvals independently.",
            Self::History => "E-01 chat_member_add.sql sets the history floor only for guests.",
            Self::Invitation => "E-02 meeting_join.sql is org-open. G09 models DM admission separately.",
            Self::Team => "E-03 G05 models team and private subsets in memory. Route mapping pending.",
            Self::Presence => "E-04 Chat presence alone cannot establish manual DND over calendar busy.",
            Self::Eviction => "E-05 chat_member_remove.sql signals channel and space loss. Confirm M1 eviction and retry.",
            Self::Entitlement => "E-06 Confirm consistent per-user entitlement across ChannelRoute and Drive.",
            Self::IndependentGrant => "E-07 Verify independent grant scope. Meet admin registry reads across tenants.",
            Self::Appointment => "E-08 chat_member_add.sql adds members. Admin appointment path pending.",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Details {
    pub id: &'static str,
    pub surface: Surface,
    pub authority: &'static str,
    /// Intended effect on success or required containment on revocation.
    pub effect: &'static str,
    pub finding: Finding,
}

// Keep every operation, source, effect and policy together. The only entry
// identifiers accepted by the verifier are these closed enum variants.
macro_rules! catalog {
    ($($surface:ident { $(
        $id:literal $entry:ident $rule:ident $finding:ident $authority:literal => $effect:literal;
    )+ })+) => {
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub enum Entry {
            $($($entry,)+)+
        }

        const ENTRIES: [Entry; 62] = [$($(Entry::$entry,)+)+];

        impl Entry {
            pub const fn details(self) -> Details {
                match self {
                    $($(Self::$entry => Details {
                        id: $id,
                        surface: Surface::$surface,
                        authority: $authority,
                        effect: $effect,
                        finding: Finding::$finding,
                    },)+)+
                }
            }

            fn rule(self) -> Rule {
                match self {
                    $($(Self::$entry => Rule::$rule,)+)+
                }
            }
        }
    };
}

catalog! {
    Http {
        "C-01" BrowsePublic Directory Team "Internal roster and public visibility"
            => "Discover public channels without granting history or private access";
        "C-02" EditChannel Manager Team "Current C1 owner or admin"
            => "Audit channel settings without expanding the private subset";
        "C-03" JoinPublic Directory Entitlement "Active internal user and unarchived public channel"
            => "Create membership once with one audit and wakeup. Reject private self-join";
        "C-04" AddMember Manager Appointment "Locked owner or admin role and private subset"
            => "Add a member only. No implicit admin promotion";
        "C-05" RemoveMember Manager Eviction "C1 management over an ordinary member"
            => "Revoke derived scopes and confirm media eviction. Preserve the last owner and S2";
        "C-06" ReadMessages History History "C1 membership, retention, join floor and deletion"
            => "Apply the same boundary to threads, quotes, pins, saves and offline recovery";
        "C-07" PostMessage Member Entitlement "C1 membership and can_post"
            => "Commit message, audit, index and wakeup once";
        "C-08" MarkRead Member Entitlement "C1 membership and chat entitlement"
            => "Advance read watermark without widening access";
        "C-09" CreatePrivateChat Directory Pending "Internal participants and block policy"
            => "Create a DM for the exact participant set without exposing other conversations";
        "C-10" Federate Excluded Pending "Separate federation approval and connector"
            => "No external delivery";
        "M-01" ReadMeeting Metadata Invitation "M1 participant or independent invitation"
            => "Reveal meeting metadata only";
        "M-02" StartHuddle Member Entitlement "C1 membership and Meet entitlement"
            => "Create a scoped meeting without opening it to the organization";
        "M-03" JoinMeeting Admission Invitation "Original participants or explicit M1 invitation, no ban"
            => "Admit to M1 only. A forwarded link never grants access";
        "M-04" KickParticipant Host Eviction "Live host authority over M1"
            => "Ban, invalidate room access and confirm eviction. Preserve existing C1 membership";
        "M-05" AdmitFromLobby Host Invitation "Host and eligible pending request"
            => "Admit the named requester once without granting C1";
        "M-06" AssignBreakout Host Pending "Host and eligible M1 participant"
            => "Move to the assigned room and invalidate old media access";
        "M-07" SubmitWebhook Excluded Pending "Signed LiveKit service event only"
            => "No human submission. Attendance facts cannot authorize entry";
        "M-08" LeaveMeeting Live Eviction "Current M1 session and reconciled departure"
            => "End media without deleting existing C1 rights";
        "D-01" ReadBoundTree Member Entitlement "C1-derived space role and read_metadata"
            => "List permitted nodes only";
        "D-02" ModifyBoundAttachment Excluded Pending "Immutable chat binding"
            => "No independent mutation of bound content";
        "D-03" AddBoundAcl Excluded IndependentGrant "Chat-bound space membership"
            => "Reject direct ACLs on the bound space";
        "D-04" LaunchOffice Excluded Pending "Separate Office launch grant and switches"
            => "No Office launch or export";
    }
    Realtime {
        "R-01" SubscribeChannel Member Eviction "Live C1 scope, entitlement and revocation log"
            => "Recheck WS and SSE on revocation and detach stale subscriptions";
        "R-02" ReceiveDriveAlarm Registry IndependentGrant "Verified administrative drive.view"
            => "Route alarms only within approved scope";
        "R-03" ReceiveTyping Member Eviction "Live channel subscription and membership"
            => "Stop ephemeral events on removal";
        "R-04" ViewPresence Unresolved Presence "Contact visibility and status policy"
            => "Prefer manual DND over busy. Never disclose meeting details";
        "R-05" ReceiveChatWakeup Member Eviction "C1 membership and recipient entitlement"
            => "Send content-free hints only";
        "R-06" ReceiveMeetingWakeup Live Eviction "Current participant and role filter"
            => "Stop M1 events when participation ends";
        "R-07" SignalRtc Live Eviction "Current M1 grant and single-room token"
            => "Terminate revoked media immediately without waiting for token expiry";
        "R-08" ReplayChanges History History "C1 join floor and retained cursor"
            => "Reject old cursors on re-entry and resync invalid watermarks";
        "R-09" WatchBoundNode Member Eviction "Node metadata grant and active watch"
            => "Recheck before delivery and suppress invalidated watches";
    }
    Search {
        "S-01" SearchChat History History "Live C1 membership, join floor and deletion"
            => "Filter hits and parent threads at query time";
        "S-02" SearchOrdinaryNode Acl IndependentGrant "Direct S2 read_metadata grant"
            => "Return only the granted S2 node";
        "S-03" SearchDiscovery Compliance IndependentGrant "Signed admin and current scoped chat.ediscovery"
            => "Audit the search without granting member access";
        "S-04" SearchIndex History History "Actor-scoped recheck against authoritative C1 rows"
            => "Suppress deleted and revoked hits even on a stale index";
        "S-05" ReadSummary History History "Same C1 boundaries as message reads"
            => "Filter snippets, counts and summaries";
        "S-06" SearchAsAgent Excluded Pending "Independent Agent access door and scopes"
            => "No agent search by delegation from membership";
    }
    File {
        "F-01" DownloadAttachment History History "Drive download capability, visible C1 message and join floor"
            => "Apply identical access to GET and HEAD";
        "F-02" PreviewAttachment History History "Live attachment visibility and preview manifest access"
            => "Recheck before serving preview bytes and deduplicate audit";
        "F-03" UploadOrdinaryVersion Excluded Pending "Node write grant, upload claim and version lock"
            => "Read-only S2 grants cannot commit versions";
        "F-04" ReadAttachment History History "C1 member, undeleted parent and immutable binding"
            => "Hide old, deleted and detached files";
        "F-05" ReadRecording Attendance IndependentGrant "Confirmed non-banned attendance and recording consent"
            => "Keep approved archive access after departure without granting C1";
        "F-06" ReadOrdinaryNode Acl IndependentGrant "Direct S2 node read ACL"
            => "Survive C1 removal only while the S2 grant remains";
        "F-07" ExportFile Excluded Pending "Independent single-use export grant"
            => "No export from membership or read access alone";
        "F-08" TrashBoundFile Excluded Pending "Immutable binding and retention rules"
            => "Prevent direct deletion or restoration of bound content";
    }
    Media {
        "V-01" ObtainRoomToken Admission Invitation "M1 admission and server-selected identity and room"
            => "Issue room-bound user token for at most 60 seconds without recorder rights";
        "V-02" EvictParticipant Host Eviction "Committed kick and explicit SFU confirmation"
            => "Report failed eviction and require reconciliation before claiming success";
        "V-03" StartPresentation Host Pending "Host role, document access and current generation"
            => "Fence prior presenters. Window sharing requires separate review";
        "V-04" StartRecording Host Pending "Host, consent, no guest, recording policy and Egress"
            => "Commit before one Egress start and require explicit stop";
        "V-05" StartCaptions Host Pending "Host and approved caption policy"
            => "Constrain ASR seat and stop explicitly";
        "V-06" IssueCaptureLease Host Pending "Host, device owner and capture policy"
            => "Bind lease to tenant, meeting and device";
        "V-07" ReadSemanticReplay Attendance IndependentGrant "Authorized attendee and complete retained package"
            => "Limit replay to the approved recording";
        "V-08" MoveBreakoutMedia Host Eviction "Live host and assigned M1 room"
            => "Evict from old room and reissue scoped token";
        "V-09" RouteCall Excluded Pending "External specialist system only"
            => "No dialing, real numbers, emergency routing or hardware takeover";
    }
    Admin {
        "A-01" ReadChannelAudit Compliance IndependentGrant "Signed admin and current scoped chat.compliance_view"
            => "Audit access and log console.denied on refusal";
        "A-02" ReadDiscovery Compliance IndependentGrant "Signed admin and current chat.ediscovery"
            => "Limit case reads to scope. Retention cannot restore member history";
        "A-03" ReadRecordingRegistry Registry IndependentGrant "Signed admin, drive.view and tenant limitation"
            => "Audit scoped metadata only. Block cross-tenant disclosure";
        "A-04" SearchOrgContent Excluded Pending "Separate organization-wide compliance permission"
            => "No organization-wide search from a channel grant";
        "A-05" ManageSharing Excluded IndependentGrant "Separate sharing.manage proof"
            => "No sharing changes from read grants";
        "A-06" ChangeFeature Excluded Pending "Separate system.config and release approval"
            => "Keep deployment switches unchanged";
        "A-07" ManagePeer Excluded Pending "Federation admin and external approval"
            => "No external connections";
        "A-08" EnableAgent Excluded Pending "Independent Agent administration"
            => "No integration enablement";
    }
}

enum Rule {
    Directory,
    Manager,
    Member,
    History,
    Metadata,
    Admission,
    Live,
    Host,
    Attendance,
    Acl,
    Compliance,
    Registry,
    Unresolved,
    Excluded,
}

impl Rule {
    fn targets(self, case: Scenario) -> (Target, Option<Target>) {
        use Target::{Allow, Deny, Unknown};
        let internal = !matches!(case, Disabled | Guest);
        let member = matches!(
            case,
            Owner | ChannelAdmin | FirstJoin | Rejoined | LeftMeeting | AclRevoked
        );
        let live = matches!(case, Owner | FirstJoin | AclRevoked | InvitedParticipant);
        let eligible = live || matches!(case, Invitee | LeftMeeting);
        let allowed = match self {
            Self::Directory => internal,
            Self::Manager => matches!(case, Owner | ChannelAdmin),
            Self::Member => member,
            Self::History => {
                let prior = if member && case != Rejoined {
                    Allow
                } else {
                    Deny
                };
                return (if member { Allow } else { Deny }, Some(prior));
            }
            Self::Metadata => eligible || case == PastAttendee,
            Self::Admission => eligible,
            Self::Live => live,
            Self::Host => case == Owner,
            Self::Attendance => matches!(case, Owner | PastAttendee | LeftMeeting),
            Self::Acl => matches!(case, DirectAcl | FirstJoin | Removed | LeftMeeting),
            Self::Compliance => case == ComplianceAdmin,
            Self::Registry => case == DriveAdmin,
            Self::Unresolved if internal => return (Unknown, None),
            Self::Unresolved | Self::Excluded => false,
        };
        (if allowed { Allow } else { Deny }, None)
    }
}

/// One proposed expectation. No actual outcome or approval can be submitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    pub scope: Scope,
    pub scenario: Scenario,
    pub entry: Entry,
    pub target: Target,
    /// Only for history-bearing operations. Covers previously authorized,
    /// retained material from before the current admission, never deleted data.
    pub prior_history: Option<Target>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    ScopeMismatch,
    WrongRowCount,
    Duplicate,
    TargetMismatch,
}

/// Review material from §§7–8. Every item is pending and both the actual
/// result and the measured difference for every row are NOT RUN.
#[derive(Debug)]
pub struct Checklist {
    scope: Scope,
}

impl Checklist {
    pub const COMPARISON: &'static str = "NOT RUN. No observed results or measured differences.";
    pub const ISOLATION: [&'static str; 3] = [
        "Synthetic tenant, least-privilege fixtures and deterministic data only. No production copies.",
        "Separate disposable services, storage, credentials and profiles. Block outbound traffic.",
        "Record build, flag and network boundaries, resource inventory and cleanup receipts.",
    ];
    pub const EVIDENCE: [&'static str; 3] = [
        "Bind scope, version, flags, fixture digest, role, action, expectation, result, failure and delta.",
        "Keep secret-free receipts separate from audit under reviewer-only access. Publish redacted findings only.",
        "Sign retention, expiry, withdrawal and disposal responsibilities. Reject stale or mismatched evidence.",
    ];
    pub const THRESHOLDS: [&'static str; 3] = [
        "Require 100% evidence traceability, >=90% changed-line and >=95% critical-path coverage.",
        "Proposed maxima are zero unauthorized successes, history leaks and duplicate effects.",
        "Revocation latency, recovery, capacity and retention limits await sign-off. No SLA claim.",
    ];
    pub const STOP_LINES: [&'static str; 5] = [
        "Stop on identity or scope mismatch, failed isolation, production contact or unapproved egress.",
        "Stop on residual access, unconfirmed eviction, lost independent grants or history disclosure.",
        "Stop if the server cannot limit scope or any capability, license or data handling lacks approval.",
        "Stop on missing, failed, skipped, flaky or unverifiable evidence. Screenshots and mocks cannot qualify.",
        "Preserve evidence and the source system. Require independent review, recheck and written clearance.",
    ];
    pub const PENDING_SIGN_OFF: [&'static str; 6] = [
        "Product reviews history, meeting scope, team roles, presence and admin appointment (D-01–04, D-10).",
        "Security reviews revocation, app entitlements, independent rights and stop lines (D-05–07).",
        "Privacy and legal sign off on retention, disposal, client, reference tenant and sidecar licenses.",
        "Engineering documents isolation, capacity, latency and recovery limits (D-08).",
        "Independent QA verifies evidence provenance, failure boundaries and both product comparisons.",
        "Project owner separately approves evidence, pilot, files, media, recording and external scope (D-09).",
    ];

    pub fn plan(scope: Scope) -> Result<Self, Error> {
        if scope.tenant_id <= 0 || scope.fixture_id <= 0 {
            return Err(Error::InvalidScope);
        }
        Ok(Self { scope })
    }

    fn row(&self, scenario: Scenario, entry: Entry) -> Row {
        let (target, prior_history) = entry.rule().targets(scenario);
        Row {
            scope: self.scope,
            scenario,
            entry,
            target,
            prior_history,
        }
    }

    /// Stable order, bounded by the two fixed inventories. No caller-supplied
    /// strings, account data, measurements or feature flags enter the plan.
    pub fn rows(&self) -> impl Iterator<Item = Row> + '_ {
        SCENARIOS.into_iter().flat_map(move |scenario| {
            ENTRIES
                .into_iter()
                .map(move |entry| self.row(scenario, entry))
        })
    }

    /// Check a complete draft against this independently selected scope.
    /// Success means static agreement only. Order is irrelevant.
    pub fn verify(&self, draft: &[Row]) -> Result<(), Error> {
        if SCENARIOS.len().checked_mul(ENTRIES.len()) != Some(draft.len()) {
            return Err(Error::WrongRowCount);
        }
        let mut seen = BTreeSet::new();
        for row in draft {
            if row.scope != self.scope {
                return Err(Error::ScopeMismatch);
            }
            if !seen.insert((row.scenario, row.entry)) {
                return Err(Error::Duplicate);
            }
            if *row != self.row(row.scenario, row.entry) {
                return Err(Error::TargetMismatch);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Entry::*;
    use Target::{Allow, Deny, Unknown};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        fixture_id: 7,
        reference: Reference::Teams,
    };

    fn plan() -> Checklist {
        Checklist::plan(SCOPE).unwrap()
    }

    #[test]
    fn design_inventory_is_complete_and_bounded_for_each_reference() {
        use Surface::*;
        let groups = [
            ("C", 10, Http),
            ("M", 8, Http),
            ("D", 4, Http),
            ("R", 9, Realtime),
            ("S", 6, Search),
            ("F", 8, File),
            ("V", 9, Media),
            ("A", 8, Admin),
        ];
        let mut ids = BTreeSet::new();
        let mut findings = BTreeSet::new();
        for entry in ENTRIES {
            let details = entry.details();
            assert!(ids.insert(details.id));
            findings.insert(details.finding.basis());
            for text in [details.authority, details.effect, details.finding.basis()] {
                assert!((1..=128).contains(&text.len()));
            }
        }
        for (prefix, count, surface) in groups {
            for number in 1..=count {
                let id = format!("{prefix}-{number:02}");
                assert!(
                    ENTRIES.iter().any(|entry| {
                        let details = entry.details();
                        details.id == id && details.surface == surface
                    }),
                    "{id}"
                );
            }
        }
        for n in 1..=8 {
            let id = format!("E-{n:02} ");
            assert!(findings.iter().any(|basis| basis.starts_with(id.as_str())));
        }
        for (reference, issue) in [(Reference::Teams, 957), (Reference::SkypeForBusiness, 954)] {
            assert_eq!(reference.decision_issue(), issue);
            let checklist = Checklist::plan(Scope { reference, ..SCOPE }).unwrap();
            let mut rows: Vec<_> = checklist.rows().collect();
            assert_eq!(rows.len(), 1178);
            assert_eq!(
                rows.iter()
                    .map(|r| r.scenario)
                    .collect::<BTreeSet<_>>()
                    .len(),
                19
            );
            rows.reverse();
            assert_eq!(checklist.verify(&rows), Ok(()));
            assert!(Checklist::COMPARISON.starts_with("NOT RUN"));
        }
    }

    #[test]
    fn first_admission_and_reentry_differ_across_every_history_path() {
        let checklist = plan();
        for entry in [
            ReadMessages,
            ReplayChanges,
            SearchChat,
            SearchIndex,
            ReadSummary,
            DownloadAttachment,
            PreviewAttachment,
            ReadAttachment,
        ] {
            for (case, current, old) in [
                (FirstJoin, Allow, Allow),
                (Removed, Deny, Deny),
                (Rejoined, Allow, Deny),
            ] {
                let row = checklist.row(case, entry);
                assert_eq!(
                    (row.target, row.prior_history),
                    (current, Some(old)),
                    "{row:?}"
                );
            }
        }
        for entry in [
            PostMessage,
            SubscribeChannel,
            ReceiveTyping,
            ReceiveChatWakeup,
            WatchBoundNode,
        ] {
            assert_eq!(checklist.row(Removed, entry).target, Deny);
            assert_eq!(checklist.row(Rejoined, entry).target, Allow);
        }
        assert_eq!(checklist.row(Rejoined, SignalRtc).target, Deny);
    }

    #[test]
    fn meeting_rights_follow_invitation_participation_and_departure_separately() {
        let checklist = plan();
        for case in [Outsider, Removed, InvitationRevoked, AttendeeBanned] {
            for entry in [
                JoinMeeting,
                ObtainRoomToken,
                SignalRtc,
                ReceiveMeetingWakeup,
                ReadRecording,
            ] {
                assert_eq!(
                    checklist.row(case, entry).target,
                    Deny,
                    "{case:?} {entry:?}"
                );
            }
        }
        assert_eq!(checklist.row(Invitee, JoinMeeting).target, Allow);
        for entry in [SignalRtc, ReceiveMeetingWakeup, LeaveMeeting] {
            assert_eq!(checklist.row(Invitee, entry).target, Deny);
            assert_eq!(checklist.row(InvitedParticipant, entry).target, Allow);
            assert_eq!(checklist.row(LeftMeeting, entry).target, Deny);
        }
        assert_eq!(checklist.row(LeftMeeting, ReadMessages).target, Allow);
        assert_eq!(checklist.row(LeftMeeting, JoinMeeting).target, Allow);
        assert_eq!(
            checklist.row(InvitedParticipant, ReadRecording).target,
            Deny
        );
        assert_eq!(checklist.row(PastAttendee, ReadRecording).target, Allow);
        assert_eq!(checklist.row(PastAttendee, ReadMeeting).target, Allow);
        assert_eq!(checklist.row(PastAttendee, JoinMeeting).target, Deny);
    }

    #[test]
    fn independent_grants_neither_expand_nor_depend_on_channel_access() {
        let checklist = plan();
        for case in [
            Invitee,
            InvitedParticipant,
            PastAttendee,
            DirectAcl,
            ComplianceAdmin,
            DriveAdmin,
        ] {
            for entry in [
                ReadMessages,
                SearchChat,
                DownloadAttachment,
                SubscribeChannel,
            ] {
                assert_eq!(
                    checklist.row(case, entry).target,
                    Deny,
                    "{case:?} {entry:?}"
                );
            }
        }
        for entry in [ReadOrdinaryNode, SearchOrdinaryNode] {
            for case in [FirstJoin, Removed, DirectAcl] {
                assert_eq!(checklist.row(case, entry).target, Allow);
            }
            assert_eq!(checklist.row(AclRevoked, entry).target, Deny);
        }
        assert_eq!(checklist.row(AclRevoked, ReadMessages).target, Allow);
        assert_eq!(checklist.row(AclRevoked, SignalRtc).target, Allow);
        assert_eq!(
            checklist.row(ComplianceAdmin, SearchDiscovery).target,
            Allow
        );
        assert_eq!(
            checklist.row(ComplianceAdmin, ReadRecordingRegistry).target,
            Deny
        );
        assert_eq!(
            checklist.row(DriveAdmin, ReadRecordingRegistry).target,
            Allow
        );
        assert_eq!(checklist.row(DriveAdmin, ReadRecording).target, Deny);
        assert_eq!(
            checklist.row(AdminRevoked, ReadRecordingRegistry).target,
            Deny
        );
        assert_eq!(checklist.row(AdminRevoked, SearchDiscovery).target, Deny);
    }

    #[test]
    fn discovery_management_and_exclusions_do_not_confer_other_powers() {
        let checklist = plan();
        assert_eq!(checklist.row(Outsider, BrowsePublic).target, Allow);
        assert_eq!(checklist.row(Outsider, ReadMessages).target, Deny);
        assert_eq!(checklist.row(ChannelAdmin, AddMember).target, Allow);
        assert_eq!(checklist.row(FirstJoin, AddMember).target, Deny);
        assert_eq!(checklist.row(ChannelAdmin, KickParticipant).target, Deny);
        assert_eq!(checklist.row(Owner, KickParticipant).target, Allow);
        assert_eq!(checklist.row(Owner, ViewPresence).target, Unknown);
        for row in checklist.rows() {
            if matches!(row.scenario, Guest | Disabled)
                || matches!(
                    row.entry,
                    ChangeFeature | ManagePeer | RouteCall | Federate | EnableAgent
                )
            {
                assert_eq!(row.target, Deny, "{row:?}");
            }
        }
    }

    #[test]
    fn reject_invalid_scope_and_any_foreign_row() {
        for bad in [0, -1, i64::MIN] {
            for scope in [
                Scope {
                    tenant_id: bad,
                    ..SCOPE
                },
                Scope {
                    fixture_id: bad,
                    ..SCOPE
                },
            ] {
                assert_eq!(Checklist::plan(scope).unwrap_err(), Error::InvalidScope);
            }
        }
        let checklist = plan();
        let mut rows: Vec<_> = checklist.rows().collect();
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                fixture_id: 8,
                ..SCOPE
            },
            Scope {
                reference: Reference::SkypeForBusiness,
                ..SCOPE
            },
        ] {
            rows.last_mut().unwrap().scope = scope;
            assert_eq!(checklist.verify(&rows), Err(Error::ScopeMismatch));
        }
    }

    #[test]
    fn reject_missing_duplicate_extra_or_rewritten_design_cells() {
        let checklist = plan();
        let mut rows: Vec<_> = checklist.rows().collect();
        let last = rows.pop().unwrap();
        assert_eq!(checklist.verify(&rows), Err(Error::WrongRowCount));
        rows.push(*rows.first().unwrap());
        assert_eq!(checklist.verify(&rows), Err(Error::Duplicate));
        rows.push(last);
        assert_eq!(checklist.verify(&rows), Err(Error::WrongRowCount));

        for (scenario, entry, target, prior_history) in [
            (Rejoined, SearchChat, Allow, Some(Allow)),
            (Removed, ReadMessages, Allow, Some(Deny)),
            (Owner, ViewPresence, Allow, None),
            (FirstJoin, DownloadAttachment, Allow, None),
        ] {
            let mut draft: Vec<_> = checklist.rows().collect();
            let row = draft
                .iter_mut()
                .find(|r| r.scenario == scenario && r.entry == entry)
                .unwrap();
            row.target = target;
            row.prior_history = prior_history;
            assert_eq!(checklist.verify(&draft), Err(Error::TargetMismatch));
        }
    }
}
