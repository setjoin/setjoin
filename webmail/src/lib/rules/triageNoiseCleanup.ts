import { SvelteMap, SvelteSet } from 'svelte/reactivity';

// Stage 0 only. All observations, including replay and RFC 8058 eligibility,
// are synthetic facts for one user. No rule writer or mail transport lives here.
type Field = 'list_id' | 'from_addr' | 'sender_domain';

export interface SuggestionSubject {
	readonly mailboxId: string;
	readonly field: Field;
	readonly value: string;
}

export type OrganizeAction =
	| { readonly kind: 'archive' }
	| { readonly kind: 'move' | 'tag'; readonly targetId: string };

interface Message {
	readonly mailboxId: string;
	readonly messageId: string;
	/** Bare address and normalized RFC 2919 token, never raw headers. */
	readonly fromAddr: string;
	readonly listId: string | null;
}

export interface TriageEvent extends Message {
	readonly atMs: number;
	readonly manual: boolean;
	readonly action: OrganizeAction;
}

export interface ReplayEvidence {
	readonly subject: SuggestionSubject;
	readonly action: OrganizeAction;
	readonly asOfMs: number;
	readonly windowDays: number;
	readonly readOnly: boolean;
	readonly complete: boolean;
	readonly matchCount: number;
	readonly hurtCount: number;
}

export interface NoiseMessage extends Message {
	readonly receivedAtMs: number;
	readonly bulk: boolean;
	readonly opened: boolean;
	readonly read: boolean;
	readonly replied: boolean;
	readonly safeSender: boolean;
	readonly personalContact: boolean;
	readonly vip: boolean;
	/** Eligibility verified upstream for this subscription. No URL is accepted. */
	readonly rfc8058: boolean;
}

export interface TriageNoiseInput {
	readonly enabled?: boolean;
	readonly mailboxId: string;
	readonly nowMs: number;
	readonly events: readonly TriageEvent[];
	readonly replays: readonly ReplayEvidence[];
	readonly messages: readonly NoiseMessage[];
	/** Caller combines session dismissals and saved "don't suggest again" subjects. */
	readonly suppressed?: readonly SuggestionSubject[];
}

type Choice = 'create-rule' | 'auto-archive-rule' | 'bundle' | 'unsubscribe' | 'dismiss' | 'never-suggest';

interface Proposal {
	readonly id: string;
	readonly subject: SuggestionSubject;
	readonly messageCount: number;
	readonly choices: readonly Choice[];
}

export type HygieneSuggestion = Proposal & (
	| { readonly kind: 'triage'; readonly action: OrganizeAction; readonly hurtCount: 0 }
	| { readonly kind: 'cleanup'; readonly archiveRule: typeof ARCHIVE_RULE }
);

const DAY = 86_400_000;
const PROBE_ORDER = ['list_id', 'from_addr', 'sender_domain'] as const;
// Undo applies to the archive proposal only. An external unsubscribe cannot be undone here.
const ARCHIVE_RULE = Object.freeze({
	action: 'archive',
	undo: 'disable-rule-and-restore-prior-location',
} as const);
const TRIAGE = Object.freeze(['create-rule', 'dismiss', 'never-suggest'] as const);
const CLEANUP = Object.freeze(['auto-archive-rule', 'bundle', 'dismiss', 'never-suggest'] as const);
const WITH_UNSUBSCRIBE = Object.freeze([
	'auto-archive-rule', 'bundle', 'unsubscribe', 'dismiss', 'never-suggest',
] as const);

function inWindow(time: number, now: number, days: number): boolean {
	return Number.isSafeInteger(time) && time >= 0 && time <= now && now - time <= days * DAY;
}

function validId(id: string): boolean {
	return id.length > 0 && id === id.trim();
}

function subjectFor(message: Message, field: Field): SuggestionSubject | undefined {
	const address = message.fromAddr.trim().toLowerCase();
	const list = message.listId?.trim().toLowerCase();
	if (field === 'list_id') {
		if (!list || /[\s<>]/.test(list)) return undefined;
		return Object.freeze({ mailboxId: message.mailboxId, field, value: list });
	}
	if (!/^[^@\s<>]+@[^@\s<>]+$/.test(address)) return undefined;
	const value = field === 'from_addr' ? address : address.slice(address.indexOf('@') + 1);
	return Object.freeze({ mailboxId: message.mailboxId, field, value });
}

function subjectKey(subject: SuggestionSubject): string {
	return JSON.stringify([subject.mailboxId, subject.field, subject.value.trim().toLowerCase()]);
}

function actionCopy(action: OrganizeAction): OrganizeAction | undefined {
	if (action.kind === 'archive') return Object.freeze({ kind: 'archive' });
	if ((action.kind === 'move' || action.kind === 'tag') && validId(action.targetId)) {
		return Object.freeze({ kind: action.kind, targetId: action.targetId });
	}
	return undefined;
}

function ruleKey(subject: SuggestionSubject, action: OrganizeAction): string {
	const target = action.kind === 'archive' ? null : action.targetId;
	return JSON.stringify([subjectKey(subject), action.kind, target]);
}

// A positive match count identifies a clear replay. A veto survives later reports.
type ReplayIndex = ReadonlyMap<string, number | false>;

function safeReplays(input: TriageNoiseInput): ReplayIndex {
	const safe = new SvelteMap<string, number | false>();
	for (const replay of input.replays) {
		if (replay.subject.mailboxId !== input.mailboxId || replay.asOfMs !== input.nowMs ||
			replay.windowDays !== 90) continue;
		const key = ruleKey(replay.subject, replay.action);
		const previous = safe.get(key);
		const clear = replay.readOnly === true && replay.complete === true &&
			Number.isSafeInteger(replay.matchCount) && replay.matchCount > 0 && replay.matchCount <= 1000 &&
			replay.hurtCount === 0 &&
			(previous === undefined || previous === replay.matchCount);
		safe.set(key, clear ? replay.matchCount : false);
	}
	return safe;
}

interface Candidate {
	readonly subject: SuggestionSubject;
	readonly action: OrganizeAction;
	readonly ids: Set<string>;
	readonly domains: Set<string | undefined>;
}

function triage(input: TriageNoiseInput, suppressed: ReadonlySet<string>, safe: ReplayIndex): HygieneSuggestion[] {
	const groups = new SvelteMap<string, Candidate>();
	const blocked = new SvelteSet<string>();
	// Build all three indexes, but a domain alone cannot trigger a probe.
	for (const event of input.events) {
		if (event.mailboxId !== input.mailboxId || event.manual !== true ||
			!validId(event.messageId) || !inWindow(event.atMs, input.nowMs, 14)) continue;
		const action = actionCopy(event.action);
		if (!action) continue;
		const domain = subjectFor(event, 'sender_domain');
		const domainKey = domain && ruleKey(domain, action);
		const evidence = JSON.stringify([action, event.messageId]);
		for (const subject of [subjectFor(event, 'list_id'), subjectFor(event, 'from_addr'), domain]) {
			if (!subject) continue;
			const key = ruleKey(subject, action);
			if (suppressed.has(subjectKey(subject))) blocked.add(evidence);
			const group: Candidate = groups.get(key) ?? {
				subject, action, ids: new SvelteSet<string>(), domains: new SvelteSet<string | undefined>()
			};
			group.ids.add(evidence);
			group.domains.add(domainKey);
			groups.set(key, group);
		}
	}

	const results: HygieneSuggestion[] = [];
	const eligibleDomains = new SvelteSet<string>();
	for (const field of PROBE_ORDER) {
		for (const [key, { subject, action, ids, domains }] of groups) {
			if (subject.field !== field || ids.size < 3) continue;
			if (Array.from(ids).some(id => blocked.has(id))) continue;
			if (field === 'sender_domain') {
				if (!eligibleDomains.has(key)) continue;
			} else if (domains.size === 1) {
				// Only widen a qualifying group if it shares a single domain.
				for (const domain of domains) if (domain) eligibleDomains.add(domain);
			}
			if (!safe.get(key)) continue;
			// Do not offer a broader rule for evidence already covered by a narrower one.
			for (const id of ids) blocked.add(id);
			results.push(Object.freeze({
				id: key, kind: 'triage', subject, action, messageCount: ids.size, hurtCount: 0, choices: TRIAGE,
			}));
		}
	}
	return results;
}

function cleanup(input: TriageNoiseInput, suppressed: ReadonlySet<string>, safe: ReplayIndex): HygieneSuggestion[] {
	type Group = { readonly subject: SuggestionSubject; readonly rows: NoiseMessage[] };
	const groups = new SvelteMap<string, Group>();
	for (const message of input.messages) {
		if (message.mailboxId !== input.mailboxId || !validId(message.messageId) ||
			!inWindow(message.receivedAtMs, input.nowMs, 30)) continue;
		for (const field of ['list_id', 'from_addr'] as const) {
			const subject = subjectFor(message, field);
			if (!subject) continue;
			const key = subjectKey(subject);
			const group: Group = groups.get(key) ?? { subject, rows: [] };
			group.rows.push(message);
			groups.set(key, group);
		}
	}
	const results: HygieneSuggestion[] = [];
	for (const [id, { subject, rows }] of groups) {
		if (suppressed.has(id) || !safe.get(ruleKey(subject, { kind: 'archive' }))) continue;
		if (rows.some(row => {
			const domain = subjectFor(row, 'sender_domain');
			return domain && suppressed.has(subjectKey(domain));
		})) continue;
		// Never widen a list to an address or hide personal mail from a mixed sender.
		if (subject.field === 'from_addr' && rows.some(row => row.bulk !== true || row.listId !== null)) continue;
		// Inspect every observation, even duplicates, before counting unique messages.
		if (rows.some(row => row.opened !== false || row.read !== false || row.replied !== false ||
			row.safeSender !== false || row.personalContact !== false || row.vip !== false)) continue;
		const messageCount = new SvelteSet(rows.map(row => row.messageId)).size;
		if (messageCount < 5) continue;
		const choices = rows.every(row => row.rfc8058 === true) ? WITH_UNSUBSCRIBE : CLEANUP;
		results.push(Object.freeze({
			id, kind: 'cleanup', subject, messageCount, choices, archiveRule: ARCHIVE_RULE,
		}));
	}
	return results;
}

export function suggestTriageNoiseCleanup(input: TriageNoiseInput): readonly HygieneSuggestion[] {
	if (input.enabled !== true || !validId(input.mailboxId) ||
		!Number.isSafeInteger(input.nowMs) || input.nowMs < 0) return Object.freeze([]);
	const suppressed = new SvelteSet(input.suppressed?.map(subjectKey));
	const safe = safeReplays(input);
	const suggestions = [...triage(input, suppressed, safe), ...cleanup(input, suppressed, safe)];
	return Object.freeze(suggestions.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/** Recheck the current snapshot. A confirmed intent still performs no writes. */
export function confirmHygieneChoice(
	input: TriageNoiseInput,
	request: { readonly id: string; readonly choice: Choice; readonly confirmed: boolean },
): Readonly<{ suggestion: HygieneSuggestion; choice: Choice }> | undefined {
	if (request.confirmed !== true) return undefined;
	const suggestion = suggestTriageNoiseCleanup(input).find(item => item.id === request.id);
	if (!suggestion?.choices.includes(request.choice)) return undefined;
	return Object.freeze({ suggestion, choice: request.choice });
}
