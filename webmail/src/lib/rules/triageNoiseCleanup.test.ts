import { describe, expect, it } from 'vitest';
import {
	confirmHygieneChoice,
	suggestTriageNoiseCleanup,
	type NoiseMessage,
	type OrganizeAction,
	type ReplayEvidence,
	type SuggestionSubject,
	type TriageEvent,
	type TriageNoiseInput,
} from './triageNoiseCleanup';

const nowMs = Date.parse('2024-06-15T12:00:00Z');
const day = 86_400_000;
const mailboxId = 'mailbox-a';
const sender = { mailboxId, listId: 'news.example.org', fromAddr: 'weekly@example.org' };
const list: SuggestionSubject = { mailboxId, field: 'list_id', value: sender.listId };
const address: SuggestionSubject = { mailboxId, field: 'from_addr', value: sender.fromAddr };
const domain: SuggestionSubject = { mailboxId, field: 'sender_domain', value: 'example.org' };
const archive = { kind: 'archive' } as const;
const move = { kind: 'move', targetId: 'reading' } as const;
const tag = { kind: 'tag', targetId: 'weekly' } as const;

function event(messageId: string, changes: Partial<TriageEvent> = {}): TriageEvent {
	return { ...sender, messageId, atMs: nowMs, manual: true, action: archive, ...changes };
}

function replay(subject: SuggestionSubject, changes: Partial<ReplayEvidence> = {}): ReplayEvidence {
	return {
		subject, action: archive, asOfMs: nowMs, windowDays: 90, readOnly: true, complete: true,
		matchCount: 5, hurtCount: 0, ...changes,
	};
}

function message(messageId: string, changes: Partial<NoiseMessage> = {}): NoiseMessage {
	return {
		...sender, messageId, receivedAtMs: nowMs, bulk: false, opened: false, read: false,
		replied: false, safeSender: false, personalContact: false, vip: false, rfc8058: false,
		...changes,
	};
}

const events = [event('a'), event('b'), event('c')];
const messages = ['1', '2', '3', '4', '5'].map(id => message(id));
const replays = [replay(domain), replay(address), replay(list)];
const fixture: TriageNoiseInput = { mailboxId, nowMs, events, replays, messages };

function suggestions(changes: Partial<TriageNoiseInput> = {}) {
	return suggestTriageNoiseCleanup({ ...fixture, enabled: true, ...changes });
}

describe('SR4 manual triage', () => {
	function probe(changes: Partial<TriageNoiseInput> = {}) {
		return suggestions({ messages: [], ...changes });
	}

	it('counts distinct manual messages through the inclusive 14-day boundary', () => {
		const two = [event('a'), event('b')];
		const cutoff = nowMs - 14 * day;
		expect(probe({ events: two })).toEqual([]);
		for (const third of [
			event('b'), event(' '), event('c', { manual: false }), event('c', { mailboxId: 'other' }),
			event('c', { atMs: cutoff - 1 }), event('c', { atMs: nowMs + 1 }), event('c', { atMs: NaN }),
		]) {
			expect(probe({ events: [...two, third] })).toEqual([]);
		}
		const third = event('c', { atMs: cutoff, fromAddr: 'other@example.net', listId: ' NEWS.Example.ORG ' });
		expect(probe({ events: [...two, third, third] })).toMatchObject([
			{ kind: 'triage', subject: list, messageCount: 3, hurtCount: 0, action: archive },
		]);
	});

	it('requires the same action and target, including on the replay', () => {
		for (const action of [move, tag] satisfies readonly OrganizeAction[]) {
			const rows = events.map(row => ({ ...row, action }));
			const other = { ...action, targetId: 'other' };
			const exact = [replay(list, { action })];
			expect(probe({ events: rows, replays: exact })).toMatchObject([{ action }]);
			expect(probe({ events: rows, replays: [replay(list, { action: other })] })).toEqual([]);
			expect(probe({ events: rows })).toEqual([]);
			for (const last of [other, archive]) {
				expect(probe({
					events: [...rows.slice(0, 2), event('c', { action: last })], replays: exact,
				})).toEqual([]);
			}
		}
	});

	it('prefers a list, then an exact address, then a domain with its own zero-HURT replay', () => {
		const hurtList = replay(list, { hurtCount: 1 });
		const hurtSender = replay(address, { hurtCount: 2 });
		expect(probe()).toMatchObject([{ subject: list }]);
		expect(probe({ replays: [hurtList, replay(domain), replay(address)] })).toMatchObject([
			{ subject: address },
		]);
		expect(probe({ replays: [hurtList, hurtSender, replay(domain)] })).toMatchObject([
			{ subject: domain },
		]);
		expect(probe({ replays: [hurtList, hurtSender, replay(domain, { hurtCount: 1 })] })).toEqual([]);
	});

	it('can trigger by address across lists, never by domain alone', () => {
		const rows = events.map(row => ({ ...row, listId: null, fromAddr: 'Weekly@EXAMPLE.ORG' }));
		expect(probe({ events: rows })).toMatchObject([{ subject: address }]);
		const unrelated = rows.map(row => ({ ...row, fromAddr: row.messageId + '@example.org' }));
		expect(probe({ events: unrelated })).toEqual([]);
	});
});

describe('SR4 replay requirements', () => {
	const clear = replay(list);
	const hurt = replay(list, { hurtCount: 1 });
	const incomplete = replay(list, { complete: false });
	const differentCount = replay(list, { matchCount: 6 });

	it('rejects counts above the replay scan limit at suggestion and confirmation', () => {
		const input = { ...fixture, enabled: true, replays: [replay(list, { matchCount: 1000 })] };
		const proposals = suggestTriageNoiseCleanup(input);
		expect(proposals.map(item => item.kind).sort()).toEqual(['cleanup', 'triage']);
		const oversized = { ...input, replays: [replay(list, { matchCount: 1001 })] };
		expect(suggestTriageNoiseCleanup(oversized)).toEqual([]);
		for (const { id, kind } of proposals) {
			const choice = kind === 'triage' ? 'create-rule' : 'auto-archive-rule';
			const request = { id, choice, confirmed: true } as const;
			expect(confirmHygieneChoice(input, request)?.choice).toBe(choice);
			expect(confirmHygieneChoice(oversized, request)).toBeUndefined();
		}
	});

	it('requires a clear replay for both proposals and rechecks archive on confirmation', () => {
		const input = { ...fixture, enabled: true, replays: [clear] };
		const cleanup = suggestTriageNoiseCleanup(input).find(item => item.kind === 'cleanup');
		if (!cleanup) throw new Error('Expected a cleanup proposal');
		const request = { id: cleanup.id, choice: 'auto-archive-rule', confirmed: true } as const;
		expect(confirmHygieneChoice(input, request)?.choice).toBe('auto-archive-rule');
		for (const reports of [
			[], [replay(list, { asOfMs: nowMs - 1 })], [replay(list, { windowDays: 89 })],
			[replay({ ...list, mailboxId: 'other' })], [replay(list, { action: move })],
			[replay(list, { hurtCount: NaN })], [replay(list, { hurtCount: -1 })],
			[replay(list, { matchCount: 0 })], [replay(list, { matchCount: 1.5 })],
			[replay(list, { readOnly: false })], [incomplete], [hurt],
			[clear, hurt], [hurt, clear], [clear, incomplete], [incomplete, clear],
			[clear, differentCount], [differentCount, clear],
		]) {
			const current = { ...input, replays: reports };
			expect(suggestTriageNoiseCleanup(current)).toEqual([]);
			expect(confirmHygieneChoice(current, request)).toBeUndefined();
		}
	});
});

describe('SR4 low-engagement cleanup', () => {
	function cleanup(rows: readonly NoiseMessage[]) {
		return suggestions({ events: [], messages: rows });
	}

	it('requires the exact cleanup subject even when broader archive replays are clear', () => {
		const bulk = messages.map(row => ({ ...row, listId: null, bulk: true }));
		expect(suggestions({ events: [], replays: [replay(address), replay(domain)] })).toEqual([]);
		expect(suggestions({ events: [], messages: bulk, replays: [replay(domain)] })).toEqual([]);
	});

	it('honors sender domain opt-outs for bulk addresses and entire mixed-domain lists', () => {
		const bulk = messages.map(row => ({ ...row, listId: null, bulk: true }));
		const mixed = [...messages, message('6', { fromAddr: 'guest@example.net' })];
		for (const rows of [bulk, messages, mixed]) {
			const input = { events: [], messages: rows };
			expect(suggestions({ ...input, suppressed: [{ ...domain, mailboxId: 'other' }] })).toHaveLength(1);
			expect(suggestions({ ...input, suppressed: [domain] })).toEqual([]);
		}
		const guest = { ...domain, value: 'EXAMPLE.NET' };
		expect(suggestions({ events: [], messages: mixed, suppressed: [guest] })).toEqual([]);
	});

	it('needs five distinct in-scope messages through the inclusive 30-day boundary', () => {
		const four = messages.slice(0, 4);
		const cutoff = nowMs - 30 * day;
		expect(cleanup(four)).toEqual([]);
		for (const fifth of [
			message('4'), message('5', { receivedAtMs: cutoff - 1 }), message('5', { receivedAtMs: nowMs + 1 }),
			message('5', { mailboxId: 'other' }), message('5', { listId: 'other.example.org' }),
		]) {
			expect(cleanup([...four, fifth])).toEqual([]);
		}
		const fifth = message('5', { receivedAtMs: cutoff, fromAddr: 'guest@example.net' });
		const old = message('6', { receivedAtMs: cutoff - 1, read: true });
		expect(cleanup([...four, fifth, fifth, old])).toMatchObject([
			{ kind: 'cleanup', subject: list, messageCount: 5 },
		]);
	});

	it('vetoes the entire group on one engagement or protected sender, even on duplicate observations', () => {
		for (const flag of ['opened', 'read', 'replied', 'safeSender', 'personalContact', 'vip'] as const) {
			const veto = message('1', { [flag]: true });
			expect(cleanup([...messages, veto])).toEqual([]);
			expect(cleanup([veto, ...messages])).toEqual([]);
			expect(cleanup([...messages, message('6', { fromAddr: 'guest@example.net', [flag]: true })])).toEqual([]);
		}
	});

	it('only groups unlisted mail by exact bulk address and avoids mixed personal mail', () => {
		const unlisted = messages.map(row => ({ ...row, listId: null }));
		expect(cleanup(unlisted)).toEqual([]);
		const bulk = unlisted.map(row => ({ ...row, bulk: true }));
		expect(cleanup(bulk)).toMatchObject([{ subject: address }]);
		expect(cleanup([...bulk, message('6', { listId: null })])).toEqual([]);
		expect(cleanup([...bulk, message('6', { listId: null, bulk: true, vip: true })])).toEqual([]);
		expect(cleanup(messages.map(row => ({ ...row, bulk: true })))).toMatchObject([{ subject: list }]);
	});
});

describe('SR4 explicit decisions', () => {
	it('defaults off and returns deterministic frozen snapshots without freezing inputs', () => {
		expect(suggestTriageNoiseCleanup(fixture)).toEqual([]);
		expect(suggestions({ enabled: false })).toEqual([]);
		expect(suggestions({ nowMs: NaN })).toEqual([]);
		const results = suggestions();
		expect(results).toHaveLength(2);
		expect(suggestions({
			events: [...events].reverse(), messages: [...messages].reverse(), replays: [...replays].reverse(),
		})).toStrictEqual(results);
		expect(Object.isFrozen(results)).toBe(true);
		for (const item of results) {
			expect(Object.isFrozen(item)).toBe(true);
			expect(Object.isFrozen(item.subject)).toBe(true);
			expect(Object.isFrozen(item.choices)).toBe(true);
			if (item.kind === 'triage') {
				expect(Object.isFrozen(item.action)).toBe(true);
				expect(item.choices).toEqual(['create-rule', 'dismiss', 'never-suggest']);
			} else {
				expect(Object.isFrozen(item.archiveRule)).toBe(true);
				expect(item.archiveRule).toEqual({
					action: 'archive', undo: 'disable-rule-and-restore-prior-location',
				});
				expect(item.choices).toEqual(['auto-archive-rule', 'bundle', 'dismiss', 'never-suggest']);
			}
		}
		expect(Object.isFrozen(archive)).toBe(false);
	});

	it('rechecks the chosen proposal, confirmation and RFC 8058 eligibility', () => {
		const input = { ...fixture, enabled: true, messages: messages.map(row => ({ ...row, rfc8058: true })) };
		const results = suggestTriageNoiseCleanup(input);
		const cleanup = results.find(item => item.kind === 'cleanup');
		const triage = results.find(item => item.kind === 'triage');
		if (!cleanup || !triage) throw new Error('Expected both proposals');
		expect(cleanup.choices).toEqual(['auto-archive-rule', 'bundle', 'unsubscribe', 'dismiss', 'never-suggest']);
		for (const choice of cleanup.choices) {
			const request = { id: cleanup.id, choice, confirmed: true };
			expect(confirmHygieneChoice(input, { ...request, confirmed: false })).toBeUndefined();
			const intent = confirmHygieneChoice(input, request);
			expect(intent).toStrictEqual({ suggestion: cleanup, choice });
			expect(Object.isFrozen(intent)).toBe(true);
		}
		const unsubscribe = { id: cleanup.id, choice: 'unsubscribe', confirmed: true } as const;
		expect(confirmHygieneChoice({ ...input, messages: [...input.messages, message('6')] }, unsubscribe)).toBeUndefined();
		expect(confirmHygieneChoice(input, { ...unsubscribe, id: triage.id })).toBeUndefined();
		const create = { id: triage.id, choice: 'create-rule', confirmed: true } as const;
		expect(confirmHygieneChoice(input, create)?.choice).toBe('create-rule');
		expect(confirmHygieneChoice(input, { ...create, confirmed: false })).toBeUndefined();
		expect(confirmHygieneChoice({ ...input, replays: [] }, create)).toBeUndefined();
		expect(confirmHygieneChoice({ ...input, enabled: false }, create)).toBeUndefined();
	});

	it('honors supplied dismissals and opt-outs without widening a dismissed list to a sender', () => {
		for (const item of suggestions()) {
			for (const choice of ['dismiss', 'never-suggest'] as const) {
				const request = { id: item.id, choice, confirmed: true };
				const intent = confirmHygieneChoice({ ...fixture, enabled: true }, request);
				if (!intent) throw new Error('Expected a confirmed decision');
				expect(suggestions({ suppressed: [intent.suggestion.subject] })).toEqual([]);
			}
		}
		expect(suggestions({ suppressed: [{ ...list, mailboxId: 'other' }] })).toHaveLength(2);
	});
});
