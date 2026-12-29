import { SvelteMap } from 'svelte/reactivity';
import type { UserRule } from '$lib/api/rules';
import {
	diagnoseRuleHealth, type RuleHealthRule, type RuleHealthScope, type RuleHealthSnapshot
} from '$lib/rules/ruleHealthDiagnostics';
import {
	confirmHygieneChoice, suggestTriageNoiseCleanup, type HygieneSuggestion, type TriageNoiseInput
} from '$lib/rules/triageNoiseCleanup';

type ReviewChoice = Exclude<HygieneSuggestion['choices'][number], 'never-suggest'>;
type Target = Readonly<{ kind: 'move' | 'tag'; id: string; name: string }>;
type CleanupPlan = Readonly<{
	scope: RuleHealthScope;
	revision: string;
	id: string;
	choice: 'bundle' | 'unsubscribe';
}>;

// Optional, client-side route data. The authenticated provider owns the grant
// independently of the evidence. Neither is available from rules-list alone.
export interface RuleReviewSource {
	readonly access: {
		readonly enabled: boolean;
		readonly tenantId: string;
		readonly authGeneration: number;
		readonly discoveryRevision: number;
	};
	readonly snapshot: RuleHealthSnapshot & {
		readonly hygiene?: TriageNoiseInput;
		/** Mailbox-local names resolved at the same revision as the replays. */
		readonly targets?: readonly Target[];
	};
	/** Hand off to an authorized workflow. Never follow a URL from a message. */
	readonly openCleanup?: (plan: CleanupPlan) => boolean;
}

interface Viewer {
	userId: number;
	mailboxId: string;
	authGeneration: number;
	discoveryRevision: number;
}

function sameScope(a: RuleHealthScope, b: RuleHealthScope): boolean {
	return a?.tenantId === b.tenantId && a.userId === b.userId && a.mailboxId === b.mailboxId;
}

// move_to and categorize take names. Never guess one from an opaque target ID.
function draftAction(item: HygieneSuggestion, targets: readonly Target[] = []) {
	if (item.kind === 'cleanup' || item.action.kind === 'archive') return { type: 'archive', param: '' };
	const { kind, targetId } = item.action;
	const matches = targets.filter(target => target.kind === kind && target.id === targetId);
	if (matches.length !== 1 || !matches[0].name?.trim()) return null;
	return { type: kind === 'move' ? 'move_to' : 'categorize', param: matches[0].name };
}

function suggestionRows(input: TriageNoiseInput, targets?: readonly Target[]) {
	return suggestTriageNoiseCleanup(input).flatMap(item => {
		const action = draftAction(item, targets);
		if (!action) return [];
		const choices = item.choices.filter((choice): choice is ReviewChoice => choice !== 'never-suggest');
		return [{ id: item.id, kind: item.kind, subject: item.subject, messageCount: item.messageCount, action, choices }];
	});
}

function healthRows(snapshot: RuleHealthSnapshot, stored: readonly UserRule[]) {
	if (snapshot.diagnosticsEnabled !== true) return [];
	const current = new SvelteMap(stored.map(rule => [rule.id, rule] as const));
	const evidence = new SvelteMap<number, RuleHealthRule>();
	for (const row of snapshot.rules) {
		const rule = current.get(row.id);
		if (!rule || rule.runOn === 'client' ||
			row.priority !== rule.priority || row.enabled !== rule.enabled ||
			row.stopProcessing !== rule.stopProcessing || !Array.isArray(row.matchClasses)) return [];
		evidence.set(row.id, row);
	}
	// An enabled rule added since the snapshot can change which rules run.
	if (stored.some(rule => rule.enabled && rule.runOn !== 'client' && !evidence.has(rule.id))) return [];
	return diagnoseRuleHealth(snapshot, 'review').flatMap(finding => {
		const { ruleId, kind, relatedRuleIds } = finding;
		if (kind !== 'high-regret' && kind !== 'dead' && kind !== 'shadowed') return [];
		const row = evidence.get(ruleId);
		return [{
			kind, rule: current.get(ruleId)!, blockers: relatedRuleIds.map(id => current.get(id)!),
			history: row?.history, attribution: row?.attribution
		}];
	});
}

export function ruleReview(source: RuleReviewSource | undefined, viewer: Viewer | null, rules: readonly UserRule[]) {
	const grant = source?.access;
	const snapshot = source?.snapshot;
	if (!viewer || !snapshot?.scope || grant?.enabled !== true ||
		!Number.isSafeInteger(viewer.userId) || viewer.userId <= 0 || !viewer.mailboxId?.trim() ||
		typeof grant.tenantId !== 'string' || !grant.tenantId.trim() ||
		typeof snapshot.revision !== 'string' || !snapshot.revision.trim() ||
		!Number.isSafeInteger(grant.authGeneration) || grant.authGeneration !== viewer.authGeneration ||
		!Number.isSafeInteger(grant.discoveryRevision) || grant.discoveryRevision !== viewer.discoveryRevision ||
		!sameScope(snapshot.scope, {
			tenantId: grant.tenantId, userId: String(viewer.userId), mailboxId: viewer.mailboxId
		}) || rules.some(rule => rule.isTransportRule !== false || String(rule.mailboxId) !== viewer.mailboxId)) {
		return null;
	}
	const { hygiene } = snapshot;
	try {
		if (!Array.isArray(snapshot.rules) || snapshot.rules.some(row => !sameScope(row.scope, snapshot.scope)) ||
			snapshot.dismissals?.some(row => !sameScope(row.scope, snapshot.scope))) return null;
		if (hygiene && (hygiene.mailboxId !== viewer.mailboxId ||
			hygiene.events.some(event => event.mailboxId !== viewer.mailboxId) ||
			hygiene.messages.some(message => message.mailboxId !== viewer.mailboxId) ||
			hygiene.suppressed?.some(subject => subject.mailboxId !== viewer.mailboxId) ||
			hygiene.replays.some(replay => replay.subject.mailboxId !== viewer.mailboxId))) return null;
		const suggestions = hygiene ? suggestionRows(hygiene, snapshot.targets) : [];
		return {
			snapshot,
			openCleanup: source?.openCleanup,
			triage: suggestions.filter(item => item.kind === 'triage'),
			cleanup: suggestions.filter(item => item.kind === 'cleanup'),
			health: healthRows(snapshot, rules)
		};
	} catch {
		// The shared planners expect complete, typed evidence. A partial snapshot
		// cannot safely supply a fallback, even for a broader sender predicate.
		return null;
	}
}

export type RuleReview = NonNullable<ReturnType<typeof ruleReview>>;
export interface Selection {
	readonly review: RuleReview;
	readonly item: RuleReview['triage'][number] | RuleReview['cleanup'][number];
	readonly choice: ReviewChoice;
}

/** A confirmed rule choice is still only a draft. Recheck the exact subject,
 * action and replay, including any veto received while the dialog was open. */
export function reviewDecision(current: RuleReview | null, pending: Selection, confirmed: boolean) {
	if (!current || pending.review !== current || confirmed !== true) return null;
	const { item, choice } = pending;
	const { scope, revision, hygiene } = current.snapshot;
	if (!hygiene || !current[item.kind].includes(item) || !item.choices.includes(choice)) return null;
	const result = confirmHygieneChoice(hygiene, { id: item.id, choice, confirmed });
	if (!result || result.suggestion.messageCount !== item.messageCount) return null;
	const { id, subject } = result.suggestion;
	if (choice === 'dismiss') return { kind: 'dismiss', id } as const;
	if (choice === 'bundle' || choice === 'unsubscribe') {
		if (!current.openCleanup) return null;
		return { kind: 'handoff', plan: { scope, revision, id, choice } } as const;
	}
	const action = draftAction(result.suggestion, current.snapshot.targets);
	if (!action || action.type !== item.action.type || action.param !== item.action.param) return null;
	return {
		kind: 'draft' as const,
		condition: { field: subject.field, op: 'equals', value: subject.value },
		action
	};
}
