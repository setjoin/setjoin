//! Owner-only Smart Rules review (#768). Supply complete server-side evidence
//! from one snapshot, never request-provided identities, reports or URLs.
//! No database writes, rule execution or unsubscribe requests occur here.

use std::collections::BTreeSet;
use std::time::Duration;

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_edge_contract::generated::RuleReplayInput;

use crate::hygiene::{self, review, Delivery, Dismissals, ManualEvent, Subject, MAX_ROWS};
pub use review::{Decision, ScopedReplay, Snapshot, VerifiedOneClick};

/// The row's own provenance, checked before projecting to mailbox-only evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scoped<T> {
    pub snapshot: Snapshot,
    pub value: T,
}

/// Persist the confirmed key independently of the evaluation revision and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dismissal<'a> {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub mailbox: MailboxId,
    pub subject: Subject<'a>,
}

impl Snapshot {
    fn dismissal<'m>(self, subject: Subject<'m>) -> Dismissal<'m> {
        Dismissal {
            tenant_id: self.tenant_id,
            owner: self.owner,
            mailbox: self.mailbox,
            subject,
        }
    }
}

#[derive(Clone, Copy)]
struct Session {
    tenant: Option<i64>,
    user: (ActorId, Generation),
    actor: (ActorId, Generation),
    mailbox: MailboxId,
    direct_owner: bool,
}

#[derive(PartialEq, Eq)]
pub struct Review<'a> {
    snapshot: Snapshot,
    generation: Generation,
    dismissals: Dismissals<'a>,
}

impl<'a> Review<'a> {
    /// Use fresh principals for the primary mailbox at evaluation and confirmation.
    /// Revision must cover all evidence, including protections and dismissals.
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        snapshot: Snapshot,
        dismissals: &[Dismissal<'a>],
    ) -> Option<Self> {
        let session = Session {
            tenant: user.domain_id(),
            user: (user.user(), user.generation()),
            actor: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            direct_owner: mailbox.authority().is_owner()
                && !user.is_guest()
                && user.impersonator().is_none()
                && mailbox.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.agent_grant_id().is_none(),
        };
        Self::load(session, snapshot, dismissals)
    }

    fn load(session: Session, snapshot: Snapshot, keys: &[Dismissal<'a>]) -> Option<Self> {
        if !session.direct_owner
            || snapshot.tenant_id <= 0
            || snapshot.revision == 0
            || session.tenant != Some(snapshot.tenant_id)
            || session.user.0 != snapshot.owner
            || session.user.1 == Generation(0)
            || session.actor != session.user
            || session.mailbox != snapshot.mailbox
            || keys.len() > MAX_ROWS
        {
            return None;
        }
        let mut dismissals = Dismissals::new();
        for key in keys {
            if *key != snapshot.dismissal(key.subject) {
                return None;
            }
            dismissals.insert((snapshot.mailbox, key.subject));
        }
        Some(Self {
            snapshot,
            generation: session.user.1,
            dismissals,
        })
    }

    fn rows<T: Copy>(&self, rows: &[Scoped<T>]) -> Option<Vec<T>> {
        if rows.len() > MAX_ROWS || rows.iter().any(|row| row.snapshot != self.snapshot) {
            return None;
        }
        Some(rows.iter().map(|row| row.value).collect())
    }

    /// The latest manual filing counts once even when also present in history.
    /// Only a shared List-ID or address can trigger the ordered probes.
    pub fn triage<'m>(
        &self,
        trigger: Scoped<ManualEvent<'m>>,
        history: &[Scoped<ManualEvent<'m>>],
    ) -> Option<Triage<'_, 'm>> {
        if trigger.snapshot != self.snapshot
            || trigger.value.message.mailbox != self.snapshot.mailbox
        {
            return None;
        }
        let history = self.rows(history)?;
        let probes = hygiene::triage(
            self.snapshot.as_of,
            trigger.value,
            &history,
            &self.dismissals,
        )?;
        Some(Triage {
            review: self,
            trigger: trigger.value,
            history,
            probes,
        })
    }

    /// Supply ordinary mail as well as bulk and list deliveries. Engagement
    /// with a sender on another thread also excludes that sender's lists.
    pub fn cleanup<'m>(&self, rows: &[Scoped<Delivery<'m>>]) -> Option<Cleanup<'_, 'm>> {
        let deliveries = self.rows(rows)?;
        let mut subjects = hygiene::low_engagement(
            self.snapshot.mailbox,
            self.snapshot.as_of,
            &deliveries,
            &self.dismissals,
        );
        if subjects.is_empty() {
            return None;
        }
        let recent = || {
            deliveries.iter().filter(|row| {
                self.snapshot
                    .as_of
                    .duration_since(row.message.received_at)
                    .is_ok_and(|age| age <= Duration::from_secs(30 * 86_400))
            })
        };
        let excluded: BTreeSet<_> = recent()
            .filter(|row| {
                row.opened || row.read || row.replied || row.safe_sender || row.contact || row.vip
            })
            .map(|row| row.message.from_addr)
            .collect();
        let blocked_lists: BTreeSet<_> = recent()
            .filter(|row| excluded.contains(row.message.from_addr))
            .filter_map(|row| row.message.list_id)
            .collect();
        subjects.retain(|key| !matches!(key, Subject::ListId(id) if blocked_lists.contains(id)));
        if subjects.is_empty() {
            return None;
        }
        Some(Cleanup {
            review: self,
            deliveries,
            subjects,
        })
    }

    /// Consume a server-held offer with the owner's explicit choice. The
    /// planner rechecks the snapshot and rejects actions absent from the offer.
    pub fn confirm<'m>(
        &self,
        suggestion: Suggestion<'_, 'm>,
        decision: Decision,
    ) -> Option<Plan<'m>> {
        // A changed grant generation or reloaded opt-out invalidates even
        // an offer whose evidence revision has not yet advanced.
        if self != suggestion.review {
            return None;
        }
        let plan = suggestion.offer.confirm(self.snapshot, decision)?;
        let action = match plan.action {
            review::Action::CreateRule(rule) => match rule.actions.as_slice() {
                [action] if action.r#type == "archive" => Action::AutoArchiveRule(rule),
                [action] if matches!(action.r#type.as_str(), "move_to" | "categorize") => {
                    Action::FilingRule(rule)
                }
                _ => return None,
            },
            review::Action::Bundle => Action::Bundle,
            review::Action::Unsubscribe(proof) => Action::Rfc8058Unsubscribe(proof),
            review::Action::DontSuggestAgain => {
                Action::Dismiss(self.snapshot.dismissal(plan.subject))
            }
        };
        Some(Plan {
            snapshot: self.snapshot,
            subject: plan.subject,
            action,
        })
    }
}

/// Pending probes are not an offer. Keep the evidence fixed while replay runs.
pub struct Triage<'r, 'm> {
    review: &'r Review<'r>,
    trigger: ManualEvent<'m>,
    history: Vec<ManualEvent<'m>>,
    probes: hygiene::Probes,
}

impl<'r, 'm> Triage<'r, 'm> {
    pub fn probes(&self) -> Scoped<&[RuleReplayInput]> {
        Scoped {
            snapshot: self.review.snapshot,
            value: self.probes.inputs(),
        }
    }

    /// Validate the entire ordered prefix, including any reports after the
    /// first nonempty, zero-HURT hit. Missing or failed probes cannot be skipped.
    pub fn suggestion(&self, reports: &[ScopedReplay<'_>]) -> Option<Suggestion<'r, 'm>> {
        let offer = self.review.snapshot.triage_offer(
            self.trigger,
            &self.history,
            &self.review.dismissals,
            reports,
        )?;
        Some(Suggestion {
            review: self.review,
            offer,
        })
    }
}

pub struct Cleanup<'r, 'm> {
    review: &'r Review<'r>,
    deliveries: Vec<Delivery<'m>>,
    subjects: Vec<Subject<'m>>,
}

impl<'r, 'm> Cleanup<'r, 'm> {
    pub fn candidates(&self) -> impl Iterator<Item = Scoped<Subject<'m>>> + '_ {
        let snapshot = self.review.snapshot;
        self.subjects
            .iter()
            .map(move |&value| Scoped { snapshot, value })
    }

    fn selected(&self, key: Scoped<Subject<'_>>) -> Option<Subject<'m>> {
        if key.snapshot != self.review.snapshot {
            return None;
        }
        self.subjects.iter().copied().find(|s| *s == key.value)
    }

    pub fn archive_probe(&self, key: Scoped<Subject<'_>>) -> Option<Scoped<RuleReplayInput>> {
        Some(Scoped {
            snapshot: self.review.snapshot,
            value: review::archive_probe(self.selected(key)?)?,
        })
    }

    /// Archive requires a successful replay. Unsubscribe requires independent
    /// RFC 8058 verification for a recent delivery in this exact group.
    pub fn suggestion(
        &self,
        key: Scoped<Subject<'_>>,
        archive: Option<ScopedReplay<'_>>,
        one_click: Option<VerifiedOneClick>,
    ) -> Option<Suggestion<'r, 'm>> {
        let offer = self.review.snapshot.cleanup_offer(
            self.selected(key)?,
            &self.deliveries,
            &self.review.dismissals,
            archive,
            one_click,
        )?;
        Some(Suggestion {
            review: self.review,
            offer,
        })
    }
}

/// No editable action, destination or delivery identifier comes from the client.
pub struct Suggestion<'r, 'm> {
    review: &'r Review<'r>,
    offer: review::Offer<'m>,
}

impl<'m> Suggestion<'_, 'm> {
    pub fn preview(&self) -> Scoped<&review::Offer<'m>> {
        Scoped {
            snapshot: self.review.snapshot,
            value: &self.offer,
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Plan<'m> {
    pub snapshot: Snapshot,
    pub subject: Subject<'m>,
    pub action: Action<'m>,
}

#[derive(Debug, PartialEq)]
pub enum Action<'m> {
    AutoArchiveRule(RuleReplayInput),
    /// Preserve move and tag destinations exactly as replayed.
    FilingRule(RuleReplayInput),
    Bundle,
    Rfc8058Unsubscribe(VerifiedOneClick),
    Dismiss(Dismissal<'m>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hygiene::{Message, Organization, Replay};
    use setjoin_contracts::ids::MessageId;
    use setjoin_edge_contract::generated::{
        ProtectedRuleMatch, RuleConditionGroup, RuleConditionLeaf, RuleConditionNode,
        RuleConditionOperator, RuleProtectionReason, RuleReplayMatch, RuleReplayResult,
    };
    use std::time::SystemTime;

    const DAY: Duration = Duration::from_secs(86_400);
    const TICK: Duration = Duration::from_micros(1);
    const LIST: &str = "daily.example.org";
    const FROM: &str = "daily@example.org";

    fn snapshot() -> Snapshot {
        Snapshot {
            tenant_id: 11,
            owner: ActorId::new(22).unwrap(),
            mailbox: MailboxId::new(33).unwrap(),
            revision: 7,
            as_of: SystemTime::UNIX_EPOCH + DAY * 40,
        }
    }

    fn session(s: Snapshot) -> Session {
        Session {
            tenant: Some(s.tenant_id),
            user: (s.owner, Generation(3)),
            actor: (s.owner, Generation(3)),
            mailbox: s.mailbox,
            direct_owner: true,
        }
    }

    fn review() -> Review<'static> {
        Review::load(session(snapshot()), snapshot(), &[]).unwrap()
    }

    fn scoped<T>(value: T) -> Scoped<T> {
        Scoped {
            snapshot: snapshot(),
            value,
        }
    }

    fn message(id: i64) -> Message<'static> {
        Message {
            mailbox: snapshot().mailbox,
            id: MessageId::new(id).unwrap(),
            received_at: snapshot().as_of - DAY * 20,
            list_id: Some(LIST),
            from_addr: FROM,
        }
    }

    fn event(id: i64) -> Scoped<ManualEvent<'static>> {
        scoped(ManualEvent {
            message: message(id),
            at: snapshot().as_of,
            action: Organization::Archive,
        })
    }

    fn delivery(id: i64) -> Scoped<Delivery<'static>> {
        scoped(Delivery {
            message: message(id),
            bulk: true,
            opened: false,
            read: false,
            replied: false,
            safe_sender: false,
            contact: false,
            vip: false,
        })
    }

    fn result(hurt: bool) -> RuleReplayResult {
        let hit = RuleReplayMatch {
            message_id: 1,
            from_addr: FROM.into(),
            subject: String::new(),
            received_at: "1970-01-21T00:00:00.000000Z".into(),
        };
        let mut hurt_matches = Vec::new();
        if hurt {
            hurt_matches.push(ProtectedRuleMatch {
                message_id: hit.message_id,
                from_addr: hit.from_addr.clone(),
                subject: hit.subject.clone(),
                received_at: hit.received_at.clone(),
                reasons: vec![RuleProtectionReason::Trusted],
            });
        }
        RuleReplayResult {
            total_scanned: 10,
            match_count: 1,
            sample_matches: vec![hit],
            hurt_count: i32::from(hurt),
            hurt_matches,
            suggested_exception: hurt.then(|| RuleConditionGroup {
                operator: Some(RuleConditionOperator::NOT),
                conditions: vec![RuleConditionNode::RuleConditionLeaf(RuleConditionLeaf {
                    field: "protected".into(),
                    op: "is_true".into(),
                    value: None,
                })],
            }),
        }
    }

    fn replay<'a>(input: &'a RuleReplayInput, result: &'a RuleReplayResult) -> ScopedReplay<'a> {
        ScopedReplay {
            snapshot: snapshot(),
            report: Replay {
                mailbox: snapshot().mailbox,
                as_of: snapshot().as_of,
                days: 90,
                input,
                result,
            },
        }
    }

    #[test]
    fn triage_counts_distinct_same_destination_filings_through_day_fourteen() {
        let review = review();
        for action in [
            Organization::Archive,
            Organization::Tag("Keep"),
            Organization::MoveTo("Orders"),
        ] {
            let [mut first, second, trigger] = [1, 2, 3].map(|id| {
                let mut row = event(id);
                row.value.action = action;
                row
            });
            first.value.at -= DAY * 14;
            assert!(review.triage(trigger, &[first]).is_none());
            assert!(review.triage(trigger, &[first, trigger, first]).is_none());
            let pending = review.triage(trigger, &[second, first, trigger]).unwrap();
            let probes = pending.probes();
            assert_eq!(probes.snapshot, snapshot());
            let input = &probes.value[0];
            let hit = result(false);
            let offer = pending.suggestion(&[replay(input, &hit)]).unwrap();
            let plan = review.confirm(offer, Decision::CreateRule).unwrap();
            assert_eq!(plan.snapshot, snapshot());
            let expected = if action == Organization::Archive {
                Action::AutoArchiveRule(input.clone())
            } else {
                Action::FilingRule(input.clone())
            };
            assert_eq!(plan.action, expected);
            first.value.at -= TICK;
            assert!(review.triage(trigger, &[first, second]).is_none());
            first.value.at = snapshot().as_of;
            first.value.action = Organization::Tag("Other");
            assert!(review.triage(trigger, &[first, second]).is_none());
        }
    }

    #[test]
    fn domain_alone_never_triggers_and_sender_can_trigger_without_a_list() {
        let review = review();
        let mut rows = [1, 2, 3].map(event);
        rows[0].value.message.from_addr = "one@example.org";
        rows[1].value.message.from_addr = "two@example.org";
        assert!(review.triage(rows[2], &rows).is_some());
        rows[2].value.message.list_id = None;
        assert!(review.triage(rows[2], &rows).is_none());
        for row in &mut rows {
            row.value.message.from_addr = FROM;
        }
        let pending = review.triage(rows[2], &rows).unwrap();
        let inputs = pending.probes().value;
        assert_eq!(inputs.len(), 2);
        let hit = result(false);
        let offer = pending.suggestion(&[replay(&inputs[0], &hit)]).unwrap();
        assert_eq!(offer.preview().value.subject(), Subject::FromAddr(FROM));
    }

    #[test]
    fn only_first_zero_hurt_hit_in_a_valid_ordered_prefix_can_be_offered() {
        let review = review();
        let pending = review.triage(event(3), &[event(1), event(2)]).unwrap();
        let inputs = pending.probes().value;
        let safe = result(false);
        let hurt = result(true);
        let keys = [
            Subject::ListId(LIST),
            Subject::FromAddr(FROM),
            Subject::SenderDomain("example.org"),
        ];
        assert_eq!(inputs.len(), 3);
        for (index, key) in keys.into_iter().enumerate() {
            let reports = inputs
                .iter()
                .enumerate()
                .map(|(i, input)| replay(input, if i < index { &hurt } else { &safe }))
                .collect::<Vec<_>>();
            let offer = pending.suggestion(&reports).unwrap();
            assert_eq!(offer.preview().snapshot, snapshot());
            assert_eq!(offer.preview().value.subject(), key);
            assert_eq!(offer.preview().value.rule(), Some(&inputs[index]));
            let plan = review.confirm(offer, Decision::DontSuggestAgain).unwrap();
            assert_eq!(plan.action, Action::Dismiss(snapshot().dismissal(key)));
        }
        let all_hurt = inputs.iter().map(|i| replay(i, &hurt)).collect::<Vec<_>>();
        assert!(pending.suggestion(&all_hurt).is_none());
        assert!(pending.suggestion(&all_hurt[..1]).is_none());
        assert!(pending.suggestion(&[]).is_none());
        assert!(pending.suggestion(&[replay(&inputs[1], &safe)]).is_none());
        let mut short = replay(&inputs[0], &safe);
        short.report.days = 89;
        assert!(pending
            .suggestion(&[short, replay(&inputs[1], &safe)])
            .is_none());
        let mut incomplete = result(false);
        incomplete.sample_matches.clear();
        let first = replay(&inputs[0], &safe);
        let bad = replay(&inputs[1], &incomplete);
        assert!(pending.suggestion(&[first, bad]).is_none());
        incomplete.match_count = 0;
        let miss = replay(&inputs[0], &incomplete);
        assert!(pending.suggestion(&[miss]).is_none());
        for choice in [Decision::Decline, Decision::Bundle, Decision::Unsubscribe] {
            let offer = pending.suggestion(&[first]).unwrap();
            assert_eq!(review.confirm(offer, choice), None);
        }
    }

    #[test]
    fn cleanup_counts_five_unique_list_or_bulk_deliveries_through_day_thirty() {
        let review = review();
        let mut rows = [1, 2, 3, 4, 5].map(delivery);
        assert!(review.cleanup(&rows[..4]).is_none());
        rows[4] = rows[3];
        assert!(review.cleanup(&rows).is_none());
        rows[4] = delivery(5);
        rows[4].value.message.received_at -= DAY * 10;
        let candidates = |rows: &[Scoped<Delivery<'static>>]| {
            review
                .cleanup(rows)
                .unwrap()
                .candidates()
                .collect::<Vec<_>>()
        };
        let list = scoped(Subject::ListId(LIST));
        let sender = scoped(Subject::FromAddr(FROM));
        assert_eq!(candidates(&rows), [list, sender]);
        rows[4].value.message.received_at -= TICK;
        assert!(review.cleanup(&rows).is_none());
        rows[4].value.message.received_at += TICK;
        for row in &mut rows {
            row.value.bulk = false;
        }
        assert_eq!(candidates(&rows), [list]);
        for row in &mut rows {
            row.value.message.list_id = None;
        }
        assert!(review.cleanup(&rows).is_none());
        for row in &mut rows {
            row.value.bulk = true;
        }
        assert_eq!(candidates(&rows), [sender]);
    }

    #[test]
    fn one_signal_even_on_ordinary_mail_vetoes_sender_and_list_in_either_order() {
        let review = review();
        let mut base = delivery(6).value;
        base.bulk = false;
        base.message.list_id = None;
        for veto in [
            Delivery {
                opened: true,
                ..base
            },
            Delivery { read: true, ..base },
            Delivery {
                replied: true,
                ..base
            },
            Delivery {
                safe_sender: true,
                ..base
            },
            Delivery {
                contact: true,
                ..base
            },
            Delivery { vip: true, ..base },
        ] {
            let mut rows = [1, 2, 3, 4, 5, 6].map(delivery);
            rows[5] = scoped(veto);
            assert!(review.cleanup(&rows).is_none());
            rows.reverse();
            assert!(review.cleanup(&rows).is_none());
            rows[0].value.message.received_at = snapshot().as_of - DAY * 30 - TICK;
            assert!(review.cleanup(&rows).is_some());
        }
    }

    #[test]
    fn protected_sender_blocks_a_shared_list_but_leaves_other_senders_eligible() {
        let review = review();
        let mut rows = [1, 2, 3, 4, 5, 6, 7].map(delivery);
        rows[5].value.message.from_addr = "vip@example.org";
        let ordinary = &mut rows[6].value;
        ordinary.message.from_addr = "vip@example.org";
        ordinary.message.list_id = None;
        ordinary.message.received_at = snapshot().as_of - DAY * 30;
        ordinary.bulk = false;
        ordinary.vip = true;

        let list = scoped(Subject::ListId(LIST));
        let sender = scoped(Subject::FromAddr(FROM));
        let cleanup = review.cleanup(&rows).unwrap();
        assert_eq!(cleanup.candidates().collect::<Vec<_>>(), [sender]);
        assert!(cleanup.archive_probe(list).is_none());
        assert!(cleanup.archive_probe(sender).is_some());

        rows[6].value.message.received_at -= TICK;
        let cleanup = review.cleanup(&rows).unwrap();
        assert_eq!(cleanup.candidates().collect::<Vec<_>>(), [list, sender]);
    }

    #[test]
    fn cleanup_requires_explicit_choice_and_exact_archive_or_one_click_evidence() {
        let review = review();
        let rows = [1, 2, 3, 4, 5].map(delivery);
        let cleanup = review.cleanup(&rows).unwrap();
        let key = scoped(Subject::FromAddr(FROM));
        let plain = || cleanup.suggestion(key, None, None).unwrap();
        for choice in [
            Decision::Decline,
            Decision::CreateRule,
            Decision::Unsubscribe,
        ] {
            assert_eq!(review.confirm(plain(), choice), None);
        }
        let bundle = review.confirm(plain(), Decision::Bundle).unwrap();
        assert_eq!(bundle.action, Action::Bundle);
        assert_eq!(bundle.subject, key.value);
        let archive = cleanup.archive_probe(key).unwrap();
        assert_eq!(archive.snapshot, snapshot());
        let hurt = result(true);
        let safe = result(false);
        let bad = replay(&archive.value, &hurt);
        assert!(cleanup.suggestion(key, Some(bad), None).is_none());
        let report = replay(&archive.value, &safe);
        let list = scoped(Subject::ListId(LIST));
        assert!(cleanup.suggestion(list, Some(report), None).is_none());
        let offer = cleanup.suggestion(key, Some(report), None).unwrap();
        let plan = review.confirm(offer, Decision::CreateRule).unwrap();
        assert_eq!(plan.action, Action::AutoArchiveRule(archive.value));
        let proof = VerifiedOneClick {
            snapshot: snapshot(),
            message_id: message(2).id,
            received_at: message(2).received_at,
        };
        let wrong = VerifiedOneClick {
            message_id: message(6).id,
            ..proof
        };
        assert!(cleanup.suggestion(key, None, Some(wrong)).is_none());
        let offer = cleanup.suggestion(key, None, Some(proof)).unwrap();
        let plan = review.confirm(offer, Decision::Unsubscribe).unwrap();
        assert_eq!(plan.action, Action::Rfc8058Unsubscribe(proof));
    }

    #[test]
    fn confirmed_sender_dismissal_survives_reload_and_list_change() {
        let current = review();
        let mut rows = [1, 2, 3, 4, 5].map(delivery);
        let cleanup = current.cleanup(&rows).unwrap();
        let subject = Subject::FromAddr(FROM);
        let offer = cleanup.suggestion(scoped(subject), None, None).unwrap();
        let plan = current.confirm(offer, Decision::DontSuggestAgain).unwrap();
        let key = snapshot().dismissal(subject);
        assert_eq!(plan.action, Action::Dismiss(key));
        let next = Snapshot {
            revision: 8,
            as_of: snapshot().as_of + DAY,
            ..snapshot()
        };
        let reloaded = Review::load(session(next), next, &[key]).unwrap();
        for row in &mut rows {
            row.snapshot = next;
            row.value.message.list_id = Some("weekly.example.org");
        }
        assert!(reloaded.cleanup(&rows).is_none());
        let mut events = [1, 2, 3].map(event);
        for row in &mut events {
            row.snapshot = next;
        }
        assert!(reloaded.triage(events[2], &events).is_none());
        for row in &mut rows {
            row.value.message.from_addr = "other@example.org";
        }
        assert!(reloaded.cleanup(&rows).is_some());
    }

    #[test]
    fn confirmation_rechecks_dismissals_and_generation_even_at_the_same_revision() {
        let original = review();
        let s = snapshot();
        let cleanup = original.cleanup(&[1, 2, 3, 4, 5].map(delivery)).unwrap();
        let sender = Subject::FromAddr(FROM);
        let renewed = Session {
            user: (s.owner, Generation(4)),
            actor: (s.owner, Generation(4)),
            ..session(s)
        };
        for current in [
            Review::load(renewed, s, &[]).unwrap(),
            Review::load(session(s), s, &[s.dismissal(sender)]).unwrap(),
        ] {
            let offer = cleanup.suggestion(scoped(sender), None, None).unwrap();
            assert_eq!(current.confirm(offer, Decision::Bundle), None);
        }
    }

    #[test]
    fn reject_unauthorized_or_inconsistent_principals_before_evaluation() {
        let s = snapshot();
        let valid = session(s);
        let other = ActorId::new(44).unwrap();
        for invalid in [
            Session {
                tenant: None,
                ..valid
            },
            Session {
                tenant: Some(99),
                ..valid
            },
            Session {
                direct_owner: false,
                ..valid
            },
            Session {
                mailbox: MailboxId::new(44).unwrap(),
                ..valid
            },
            Session {
                actor: (other, Generation(3)),
                ..valid
            },
            Session {
                actor: (s.owner, Generation(4)),
                ..valid
            },
            Session {
                user: (other, Generation(3)),
                actor: (other, Generation(3)),
                ..valid
            },
            Session {
                user: (s.owner, Generation(0)),
                actor: (s.owner, Generation(0)),
                ..valid
            },
        ] {
            assert!(Review::load(invalid, s, &[]).is_none());
        }
        for invalid in [
            Snapshot { tenant_id: 0, ..s },
            Snapshot { revision: 0, ..s },
        ] {
            assert!(Review::load(session(invalid), invalid, &[]).is_none());
        }
    }

    #[test]
    fn foreign_or_stale_rows_reports_choices_and_confirmations_fail_closed() {
        let current = review();
        let s = snapshot();
        let trigger = event(3);
        let older = [event(1), event(2)];
        let pending = current.triage(trigger, &older).unwrap();
        let inputs = pending.probes().value;
        let safe = result(false);
        let first = replay(&inputs[0], &safe);
        let rows = [1, 2, 3, 4, 5].map(delivery);
        let cleanup = current.cleanup(&rows).unwrap();
        let key = scoped(Subject::FromAddr(FROM));
        let archive = cleanup.archive_probe(key).unwrap();
        for other in [
            Snapshot { tenant_id: 55, ..s },
            Snapshot {
                owner: ActorId::new(55).unwrap(),
                ..s
            },
            Snapshot {
                mailbox: MailboxId::new(55).unwrap(),
                ..s
            },
            Snapshot { revision: 8, ..s },
            Snapshot {
                as_of: s.as_of + TICK,
                ..s
            },
        ] {
            let mut foreign = event(4);
            foreign.snapshot = other;
            assert!(current.triage(foreign, &older).is_none());
            assert!(current
                .triage(trigger, &[older[0], older[1], foreign])
                .is_none());
            let mut mixed = rows.to_vec();
            mixed.push(Scoped {
                snapshot: other,
                ..delivery(6)
            });
            assert!(current.cleanup(&mixed).is_none());
            let mut later = replay(&inputs[1], &safe);
            later.snapshot = other;
            assert!(pending.suggestion(&[first, later]).is_none());
            let mut report = replay(&archive.value, &safe);
            report.snapshot = other;
            assert!(cleanup.suggestion(key, Some(report), None).is_none());
            let proof = VerifiedOneClick {
                snapshot: other,
                message_id: message(1).id,
                received_at: message(1).received_at,
            };
            assert!(cleanup.suggestion(key, None, Some(proof)).is_none());
            let foreign_key = Scoped {
                snapshot: other,
                ..key
            };
            assert!(cleanup.archive_probe(foreign_key).is_none());
            assert!(cleanup.suggestion(foreign_key, None, None).is_none());
            let changed = Review::load(session(other), other, &[]).unwrap();
            let offer = pending.suggestion(&[first]).unwrap();
            assert_eq!(changed.confirm(offer, Decision::CreateRule), None);
            let offer = cleanup.suggestion(key, None, None).unwrap();
            assert_eq!(changed.confirm(offer, Decision::DontSuggestAgain), None);
            if other.dismissal(key.value) != s.dismissal(key.value) {
                let persisted = [other.dismissal(key.value)];
                assert!(Review::load(session(s), s, &persisted).is_none());
            }
        }
    }

    #[test]
    fn malformed_or_oversized_evidence_never_yields_a_partial_offer() {
        let review = review();
        let mut history = [1, 2, 3].map(event);
        history[0].value.at += TICK;
        assert!(review.triage(history[2], &history).is_none());
        let mut rows = [1, 2, 3, 4, 5, 6].map(delivery);
        rows[5].value.message.mailbox = MailboxId::new(99).unwrap();
        assert!(review.cleanup(&rows).is_none());
        rows[5] = delivery(6);
        rows[5].value.message.received_at = snapshot().as_of + TICK;
        assert!(review.cleanup(&rows).is_none());
        let mut over = vec![delivery(1); MAX_ROWS + 1];
        over[..5].copy_from_slice(&rows[..5]);
        assert!(review.cleanup(&over).is_none());
        let s = snapshot();
        let bad = s.dismissal(Subject::FromAddr("invalid"));
        let invalid = Review::load(session(s), s, &[bad]).unwrap();
        assert!(invalid.cleanup(&rows[..5]).is_none());
        assert!(invalid.triage(event(3), &[event(1), event(2)]).is_none());
    }
}
