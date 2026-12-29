import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import type { UserRule } from '$lib/api/rules';
import {
	confirmRuleHealthAction, diagnoseRuleHealth, type RuleHealthDismissal, type RuleHealthRule
} from '$lib/rules/ruleHealthDiagnostics';
import type { ReplayEvidence, SuggestionSubject, TriageNoiseInput } from '$lib/rules/triageNoiseCleanup';
import { authenticated, authGeneration, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession } from '$lib/stores/session';
import { clearToasts } from '$lib/components/ui';
import { reviewDecision, ruleReview, type RuleReviewSource } from './hygiene';
import RulesPage from './+page.svelte';

const api = vi.hoisted(() => ({
	listRules: vi.fn(), replayRule: vi.fn(), createRule: vi.fn(),
	updateRule: vi.fn(), deleteRule: vi.fn(), applyRuleRetro: vi.fn()
}));
vi.mock('$lib/api/rules', () => api);
vi.mock('$app/navigation', () => ({ beforeNavigate: vi.fn(), goto: vi.fn() }));
vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable({ url: new URL('https://example.test/settings/rules') }) };
});

const nowMs = Date.parse('2026-05-01T00:00:00Z');
const day = 86_400_000;
const mailboxId = '501';
const scope = { mailboxId, tenantId: 'a', userId: '7' };
const viewer = { mailboxId, userId: 7, authGeneration: 2, discoveryRevision: 3 };
const sender = { mailboxId, fromAddr: 'news@example.test', listId: 'news.example.test' };
const action = { kind: 'archive' } as const;
const events = ['a', 'b', 'c'].map(messageId => ({
	...sender, messageId, action, manual: true, atMs: nowMs - 14 * day
}));
const messages = ['1', '2', '3', '4', '5'].map(messageId => ({
	...sender, messageId, receivedAtMs: nowMs - 30 * day, bulk: false, read: false,
	opened: false, replied: false, safeSender: false, personalContact: false, vip: false, rfc8058: true
}));

function replay(field: SuggestionSubject['field'], hurtCount = 0): ReplayEvidence {
	const value = field === 'list_id' ? sender.listId : field === 'from_addr' ? sender.fromAddr : 'example.test';
	return {
		subject: { mailboxId, field, value }, action, asOfMs: nowMs, readOnly: true,
		complete: true, windowDays: 90, matchCount: 5, hurtCount
	};
}

function source(changes: Partial<TriageNoiseInput> = {}, rules: RuleHealthRule[] = []): RuleReviewSource {
	return {
		access: { enabled: true, tenantId: 'a', authGeneration: 2, discoveryRevision: 3 },
		snapshot: {
			scope, revision: 'v1', diagnosticsEnabled: true, rules,
			hygiene: { enabled: true, mailboxId, nowMs, events, messages, replays: [replay('list_id')], ...changes }
		}
	};
}

function evidence(id: number, changes: Partial<RuleHealthRule> = {}): RuleHealthRule {
	return { scope, id, priority: id, enabled: true, stopProcessing: false, matchClasses: [], ...changes };
}

function healthSource(
	revision: string, priority: number, dismissals: readonly RuleHealthDismissal[] = [], matches = 30
): RuleReviewSource {
	const input = source({}, [
		evidence(3, { priority: 30, matchClasses: ['direct'], attribution: { rescues: 3, matches } }),
		evidence(2, { priority, matchClasses: ['list'], history: { enabledDays: 60, matches: 0 } }),
		evidence(1, { priority: 10, matchClasses: ['list'], stopProcessing: true })
	]);
	return { ...input, snapshot: { ...input.snapshot, revision, dismissals } };
}

function stored({ id, enabled, priority, stopProcessing }: RuleHealthRule): UserRule {
	return {
		id, enabled, priority, stopProcessing, mailboxId: 501, name: `Rule ${id}`, runOn: 'server',
		conditions: [], actions: [{ type: 'archive' }], isTransportRule: false,
		createdAt: '2025-01-01', updatedAt: '2026-01-01'
	};
}

describe('personal rule review', () => {
	it('requires a complete zero-HURT replay for the preferred field, independently of input order', () => {
		const fields = (...replays: ReplayEvidence[]) => ruleReview(source({ replays }), viewer, [])?.triage
			.map(item => item.subject.field);
		const domain = replay('sender_domain');
		const address = replay('from_addr');
		expect(fields(domain, address, replay('list_id'))).toEqual(['list_id']);
		expect(fields(domain, address, replay('list_id', 1))).toEqual(['from_addr']);
		expect(fields(domain, replay('from_addr', 1), replay('list_id', 1))).toEqual(['sender_domain']);
		expect(fields(replay('list_id', 1), replay('from_addr', 1), replay('sender_domain', 1))).toEqual([]);
		expect(fields({ ...domain, complete: false })).toEqual([]);
		expect(fields({ ...address, matchCount: 0 })).toEqual([]);
		expect(fields(replay('list_id', NaN))).toEqual([]);
		expect(fields()).toEqual([]);
		expect(ruleReview(source({ events: events.slice(1) }), viewer, [])?.triage).toEqual([]);
	});

	it('counts five distinct list or bulk messages through exactly 30 days and vetoes the entire group', () => {
		const cleanup = (rows: TriageNoiseInput['messages']) => ruleReview(source({
			messages: rows, replays: [replay('list_id'), replay('from_addr')]
		}), viewer, [])?.cleanup;
		const four = messages.slice(1);
		expect(cleanup(messages)).toMatchObject([{ messageCount: 5, subject: { field: 'list_id' } }]);
		expect(cleanup(four)).toEqual([]);
		expect(cleanup([...four, four[0]])).toEqual([]);
		expect(cleanup([...four, { ...messages[0], receivedAtMs: nowMs - 30 * day - 1 }])).toEqual([]);
		const unlisted = messages.map(row => ({ ...row, listId: null }));
		expect(cleanup(unlisted)).toEqual([]);
		expect(cleanup(unlisted.map(row => ({ ...row, bulk: true })))).toMatchObject([{ subject: { field: 'from_addr' } }]);
		for (const flag of ['opened', 'read', 'replied', 'safeSender', 'personalContact', 'vip']) {
			expect(cleanup([...messages, { ...messages[0], [flag]: true }])).toEqual([]);
		}
	});

	it.each(['move', 'tag'] as const)('resolves the exact %s target before proposing a draft', kind => {
		const target = { kind, id: '42', name: 'Reading' };
		const organize = { kind, targetId: target.id };
		const input = source({
			events: events.map(row => ({ ...row, action: organize })),
			replays: [{ ...replay('list_id'), action: organize }]
		});
		expect(ruleReview(input, viewer, [])?.triage).toEqual([]);
		const review = ruleReview({
			...input, snapshot: { ...input.snapshot, targets: [target] }
		}, viewer, [])!;
		expect(reviewDecision(review, { review, item: review.triage[0], choice: 'create-rule' }, true))
			.toMatchObject({ kind: 'draft', action: { type: kind === 'move' ? 'move_to' : 'categorize', param: 'Reading' } });
	});

	it('shows 3/30 but not 2/20 or 3/31, 60 days without matches, and only fully blocked rules', () => {
		const rows = [
			evidence(1, { attribution: { rescues: 2, matches: 20 } }),
			evidence(2, { attribution: { rescues: 3, matches: 31 } }),
			evidence(3, { attribution: { rescues: 3, matches: 30 } }),
			evidence(4, { history: { enabledDays: 59, matches: 0 } }),
			evidence(5, { history: { enabledDays: 60, matches: 1 } }),
			evidence(6, { history: { enabledDays: 60, matches: 0 } }),
			evidence(9, { matchClasses: ['list'] }),
			evidence(8, { matchClasses: ['list', 'personal'] }),
			evidence(7, { stopProcessing: true, matchClasses: ['list'] })
		];
		const rules = rows.map(stored);
		expect(ruleReview(source({}, rows), viewer, rules)?.health).toMatchObject([
			{ kind: 'high-regret', rule: { id: 3 } },
			{ kind: 'dead', rule: { id: 6 } },
			{ kind: 'shadowed', rule: { id: 9 }, blockers: [{ id: 7 }] }
		]);
		expect(ruleReview(source({}, rows), viewer, rules.slice(0, -1))?.health).toEqual([]);
	});

	it('requires strict priority and dismisses all findings for one rule', () => {
		const review = (input: RuleReviewSource) => ruleReview(input, viewer, input.snapshot.rules.map(stored));
		const dead = { kind: 'dead', rule: { id: 2 }, blockers: [] };
		const shadowed = { kind: 'shadowed', rule: { id: 2 }, blockers: [{ id: 1 }] };
		const regret = { kind: 'high-regret', rule: { id: 3 }, blockers: [] };
		expect(review(healthSource('v1', 10))?.health).toMatchObject([dead, regret]);

		const input = healthSource('v2', 20);
		expect(review(input)?.health).toMatchObject([dead, shadowed, regret]);
		const finding = diagnoseRuleHealth(input.snapshot).find(item => item.ruleId === 2 && item.kind === 'dead');
		if (!finding) throw new Error('Expected Rule 2 to be dead');
		const selection = { finding, action: 'dismiss' } as const;
		expect(confirmRuleHealthAction(input.snapshot, { ...selection, confirmed: false })).toBeNull();
		const intent = confirmRuleHealthAction(input.snapshot, { ...selection, confirmed: true });
		if (intent?.action !== 'dismiss') throw new Error('Expected a dismissal');
		const { dismissal } = intent;
		expect(dismissal).toStrictEqual({ scope, ruleId: 2 });
		expect(review(healthSource('v3', 20, [dismissal]))?.health).toMatchObject([regret]);
		expect(review(healthSource('v4', 20, [dismissal], 31))?.health).toEqual([]);
		const foreign = { ...dismissal, scope: { ...scope, mailboxId: '502' } };
		expect(review(healthSource('v5', 20, [foreign]))).toBeNull();
		expect(review(healthSource('v6', 20))?.health).toMatchObject([dead, shadowed, regret]);
	});

	it('withholds health findings when the snapshot omits an enabled server or hybrid rule', () => {
		const row = evidence(2, { history: { enabledDays: 60, matches: 0 }, matchClasses: ['list'] });
		const earlier = stored(evidence(1, { stopProcessing: true, matchClasses: ['list'] }));
		const health = (extra: UserRule) => ruleReview(source({}, [row]), viewer, [extra, stored(row)])?.health;
		expect(health(earlier)).toEqual([]);
		expect(health({ ...earlier, runOn: 'both' })).toEqual([]);
		expect(health({ ...earlier, runOn: 'client' })).toMatchObject([{ kind: 'dead' }]);
		expect(health({ ...earlier, enabled: false })).toMatchObject([{ kind: 'dead' }]);
	});

	it('denies missing, revoked, stale or foreign evidence and cross-mailbox lists', () => {
		const input = source();
		expect(ruleReview(undefined, viewer, [])).toBeNull();
		expect(ruleReview(input, null, [])).toBeNull();
		for (const change of [{ enabled: false }, { tenantId: 'b' }, { authGeneration: 3 }, { discoveryRevision: 4 }]) {
			expect(ruleReview({ ...input, access: { ...input.access, ...change } }, viewer, [])).toBeNull();
		}
		expect(ruleReview(input, { ...viewer, userId: 8 }, [])).toBeNull();
		const foreign = evidence(1, { scope: { ...scope, tenantId: 'b' } });
		expect(ruleReview(source({}, [foreign]), viewer, [stored(foreign)])).toBeNull();
		expect(ruleReview(input, viewer, [{ ...stored(evidence(1)), mailboxId: 502 }])).toBeNull();
		expect(ruleReview(source({ mailboxId: '502' }), viewer, [])).toBeNull();
		expect(ruleReview(source({ messages: [{ ...messages[0], mailboxId: '502' }] }), viewer, [])).toBeNull();
	});

	it('rejects cancelled, swapped, unsupported and unverified choices', () => {
		const input = source({ messages: messages.map(row => ({ ...row, rfc8058: false })) });
		const current = ruleReview({ ...input, openCleanup: () => true }, viewer, [])!;
		const selection = { review: current, item: current.cleanup[0], choice: 'auto-archive-rule' } as const;
		expect(reviewDecision(current, selection, false)).toBeNull();
		expect(reviewDecision(ruleReview(input, viewer, []), selection, true)).toBeNull();
		expect(reviewDecision(null, selection, true)).toBeNull();
		expect(reviewDecision(current, { ...selection, choice: 'unsubscribe' }, true)).toBeNull();
		expect(reviewDecision(current, { ...selection, choice: 'create-rule' }, true)).toBeNull();
		expect(reviewDecision(current, selection, true)).toEqual({
			kind: 'draft', condition: { field: 'list_id', op: 'equals', value: sender.listId },
			action: { type: 'archive', param: '' }
		});
	});
});

const clearReplay = {
	totalScanned: 5, matchCount: 5, hurtCount: 0, sampleMatches: [], hurtMatches: [], suggestedException: null
};

function openPage(input = source(), apps = { mail: true }) {
	const email = 'member@example.test';
	authenticated.set(true);
	user.set({ userId: 7, email, isAdmin: false, hasMailbox: true, accountType: 'member' });
	jmapSession.set({
		username: email, state: 's', apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		accounts: { [mailboxId]: { name: email, isPersonal: true, accountCapabilities: {} } },
		primaryAccounts: { 'urn:ietf:params:jmap:mail': mailboxId }, capabilities: {},
		effectiveCapabilities: { apps, features: {} }
	});
	const openCleanup = vi.fn<NonNullable<RuleReviewSource['openCleanup']>>(() => true);
	const ruleReview: RuleReviewSource = {
		...input, openCleanup,
		access: { ...input.access, authGeneration: get(authGeneration), discoveryRevision: get(discoveryRevision) }
	};
	api.listRules.mockResolvedValue(input.snapshot.rules.map(stored));
	api.replayRule.mockResolvedValue(clearReplay);
	const { rerender } = render(RulesPage, { props: { data: { ruleReview } } });
	return { openCleanup, rerender, ruleReview };
}

function noWrites() {
	expect(api.createRule).not.toHaveBeenCalled();
	expect(api.updateRule).not.toHaveBeenCalled();
	expect(api.deleteRule).not.toHaveBeenCalled();
	expect(api.applyRuleRetro).not.toHaveBeenCalled();
}

async function choose(section: string, name: string) {
	const region = await screen.findByRole('region', { name: section });
	await fireEvent.click(within(region).getByRole('button', { name }));
	return within(await screen.findByRole('dialog'));
}

describe('rule review confirmations', () => {
	afterEach(() => {
		// Unmount before clearing the account can trigger another list request.
		cleanup();
		user.set(null);
		authenticated.set(false);
		jmapSession.set(null);
		clearToasts();
		vi.resetAllMocks();
	});

	it('blocks edits and suggestions after an invalid list response until Retry succeeds', async () => {
		api.listRules.mockResolvedValueOnce(undefined);
		openPage();
		expect(await screen.findByRole('alert')).toHaveTextContent(/load your rules/i);
		expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
		expect(screen.queryByText(/No rules yet/)).toBeNull();
		expect(screen.queryByRole('region', { name: 'Suggested rules' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		expect(await screen.findByRole('region', { name: 'Suggested rules' })).toBeVisible();
		expect(screen.getByRole('button', { name: 'New rule' })).toBeEnabled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(api.listRules).toHaveBeenCalledTimes(2);
		noWrites();
	});

	it.each([
		['inherited', Object.create({ mail: true })],
		['array', Object.assign([], { mail: true })]
	] as const)('hides suggestions for an %s mail grant', async (_, apps) => {
		openPage(source(), apps);
		await screen.findByText(/No rules yet/);
		expect(screen.queryByRole('region', { name: 'Suggested rules' })).toBeNull();
		expect(screen.queryByRole('region', { name: 'Noise cleanup' })).toBeNull();
		noWrites();
	});

	const dead = ['Rule 2', 'Dead · No matches in 60 days'];
	const shadowed = ['Rule 2', 'Shadowed · Earlier rules stop processing all matching messages.', 'Rule 1'];
	const regret = ['Rule 3', 'High regret · 3 rescues in 30 matches'];
	it.each([
		{ scenario: 'a priority tie', input: healthSource('v1', 10), expected: [dead, regret] },
		{ scenario: 'a higher-priority stop', input: healthSource('v2', 20), expected: [dead, shadowed, regret] },
		{ scenario: 'a reloaded dismissal', input: healthSource('v3', 20, [{ scope, ruleId: 2 }]), expected: [regret] }
	])('shows read-only Rule health evidence for $scenario', async ({ input, expected }) => {
		const { openCleanup } = openPage(input);
		const region = await screen.findByRole('region', { name: 'Rule health' });
		expect(region).toBeVisible();
		const items = within(region).getAllByRole('listitem');
		expect(items).toHaveLength(expected.length);
		items.forEach((item, index) => {
			for (const text of expected[index]) expect(item).toHaveTextContent(text);
		});
		expect(openCleanup).not.toHaveBeenCalled();
		expect(api.replayRule).not.toHaveBeenCalled();
		noWrites();
	});

	it('shows diagnostic evidence without edits and dismisses only the selected suggestion after confirmation', async () => {
		const { openCleanup } = openPage(source({}, [evidence(1, { history: { enabledDays: 60, matches: 0 } })]));
		expect(await screen.findByRole('region', { name: 'Rule health' })).toHaveTextContent('No matches in 60 days');
		const cancel = await choose('Suggested rules', 'Dismiss');
		await fireEvent.click(cancel.getByRole('button', { name: 'Cancel' }));
		const dismiss = await choose('Suggested rules', 'Dismiss');
		await fireEvent.click(dismiss.getByRole('button', { name: 'Confirm' }));
		expect(screen.queryByRole('region', { name: 'Suggested rules' })).toBeNull();
		expect(screen.getByRole('region', { name: 'Noise cleanup' })).toBeVisible();
		expect(openCleanup).not.toHaveBeenCalled();
		expect(api.replayRule).not.toHaveBeenCalled();
		noWrites();
	});

	it.each(['Bundle', 'Unsubscribe'])('hands off %s only once after confirmation', async name => {
		const { openCleanup } = openPage();
		const cancel = await choose('Noise cleanup', name);
		await fireEvent.click(cancel.getByRole('button', { name: 'Cancel' }));
		const dialog = await choose('Noise cleanup', name);
		expect(openCleanup).not.toHaveBeenCalled();
		const confirm = dialog.getByRole('button', { name: 'Confirm' });
		confirm.click();
		confirm.click();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(openCleanup).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			scope, revision: 'v1', choice: name.toLowerCase()
		}));
		noWrites();
	});

	it('does not consume a rejected handoff and retires open confirmations when discovery is revoked', async () => {
		const { openCleanup } = openPage();
		openCleanup.mockReturnValueOnce(false);
		const dialog = await choose('Noise cleanup', 'Bundle');
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
		expect(screen.getByRole('alert')).toHaveTextContent(/refresh your rules/i);
		const next = await choose('Noise cleanup', 'Unsubscribe');
		const confirm = next.getByRole('button', { name: 'Confirm' });
		jmapSession.set(null);
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		confirm.click();
		expect(openCleanup).toHaveBeenCalledTimes(1);
		expect(screen.queryByRole('region', { name: 'Noise cleanup' })).toBeNull();
		noWrites();
	});

	it('opens an exact draft and saves only after a fresh clear replay and explicit Save', async () => {
		openPage();
		const dialog = await choose('Suggested rules', 'Review rule');
		noWrites();
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
		const save = screen.getByRole('button', { name: 'Save rule' });
		await waitFor(() => expect(save).toBeEnabled());
		const program = {
			conditions: [{ field: 'list_id', op: 'equals', value: sender.listId }], actions: [{ type: 'archive' }]
		};
		expect(api.replayRule).toHaveBeenCalledWith(program, expect.any(AbortSignal));
		noWrites();
		const name = `Archive · ${sender.listId}`;
		api.createRule.mockResolvedValueOnce(1);
		api.listRules.mockResolvedValueOnce([{ ...stored(evidence(1, { priority: 0 })), ...program, name }]);
		await fireEvent.click(save);
		expect(api.createRule).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ ...program, name }));
		expect(await screen.findByRole('switch', { name })).toBeChecked();
		expect(screen.queryByRole('region', { name: 'Suggested rules' })).toBeNull();
	});

	it('keeps a suggested draft across route data updates until its source is removed', async () => {
		const { rerender, ruleReview } = openPage();
		const dialog = await choose('Suggested rules', 'Review rule');
		await rerender({ data: { ruleReview } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Edited name' } });
		await rerender({ data: { ruleReview } });
		expect(screen.getByLabelText('Name')).toHaveValue('Edited name');
		await rerender({ data: {} });
		expect(screen.queryByRole('button', { name: 'Save rule' })).toBeNull();
		noWrites();
	});

	it('withdraws a suggested draft when the authenticated session changes', async () => {
		openPage();
		const dialog = await choose('Suggested rules', 'Review rule');
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
		const save = screen.getByRole('button', { name: 'Save rule' });
		await waitFor(() => expect(save).toBeEnabled());
		authenticated.set(false);
		await waitFor(() => expect(screen.queryByRole('button', { name: 'Save rule' })).toBeNull());
		expect(screen.queryByRole('region', { name: 'Suggested rules' })).toBeNull();
		noWrites();
	});

	it('blocks Auto-archive on replay failure, protected matches and a cancelled draft', async () => {
		openPage();
		api.replayRule.mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce({
			...clearReplay, hurtCount: 1,
			suggestedException: { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] }
		});
		const dialog = await choose('Noise cleanup', 'Auto-archive');
		await fireEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
		const save = screen.getByRole('button', { name: 'Save rule' });
		await screen.findByText(/preview unavailable/i);
		expect(save).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: /retry/i }));
		await screen.findByText(/1 protected message would be hidden/i);
		expect(save).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(screen.getByRole('region', { name: 'Noise cleanup' })).toBeVisible();
		noWrites();
	});
});
