import { describe, expect, it } from 'vitest';
import {
	changeReview, confirmedDomain, defaultMessageBytes, dlpResult, dmarcPoll, dmarcSummary,
	dmarcTrend, dnsInput, domainForm, entryList, finishDns, finishReport, metric, policyEntry,
	ruleSwitches, spamTraining, startDns, startReport, tlsReview, webmail21Enabled
} from './webmail21DeliveryStats';

function verified<T>(data: T) {
	return { state: 'verified', data } as const;
}

const domain = 'alpha.test';
const checks = [
	{ type: 'MX', name: domain, status: 'pass' },
	{ type: 'SPF', name: domain, status: 'pass' },
	{ type: 'DMARC', name: '_dmarc.alpha.test', status: 'pass' }
] as const;
const health = { action: 'verify', domain, allPass: true, checks } as const;

describe('W21 T50 · DNS and delivery policy', () => {
	it('requires explicit boolean grants for delivery operations and polling', () => {
		const denied = 'false' as unknown as boolean;
		const initial = dnsInput(domain, null);
		expect(startDns(initial, 'verify', denied)).toBe(initial);
		const policy = verified({ enforce_domains: [], skip_domains: [] });
		expect(policyEntry(domain, 'skip', policy, denied)).toMatchObject({ state: 'restricted', problem: 'unavailable' });
		const change = { action: 'delete-domain', target: domain, impact: 'Stop delivery' } as const;
		expect(changeReview(change, { state: 'confirm' }, denied).state).toBe('blocked');
		expect(tlsReview(verified('v1'), denied, null, null).canSave).toBe(false);
		expect(dmarcPoll(denied)).toEqual([]);
	});

	it('keeps the stage off and blocks restricted, invalid and competing actions', () => {
		expect(webmail21Enabled).toBe(false);
		const initial = dnsInput(' Alpha.Test ', null);
		expect(startDns(initial, 'verify', false)).toBe(initial);
		expect(startDns(dnsInput('bad', null), 'generate', true).status).toBe('idle');
		const pending = startDns(initial, 'generate', true);
		expect(pending).toMatchObject({ action: 'generate', status: 'busy', domain });
		expect(startDns(pending, 'verify', true)).toBe(pending);
		expect(finishDns(pending, pending, health)).toBe(pending);
		expect(finishDns(pending, pending, { action: 'generate', domain, records: new Array<string>(1) }))
			.toMatchObject({ status: 'failed', error: 'missing-records' });
		const generated = finishDns(pending, pending, {
			action: 'generate', domain, records: ['alpha.test IN MX 10 mail.alpha.test.']
		});
		expect(generated).toMatchObject({ status: 'generated', domain, checks: null });
		expect(Object.isFrozen(generated.records)).toBe(true);
		expect(startDns(generated, 'verify', true)).toMatchObject({ action: 'verify', status: 'busy' });
	});

	it('clears results on edit and ignores late replies including a return to the same domain', () => {
		const first = startDns(dnsInput(domain, null), 'verify', true);
		const other = dnsInput('beta.test', null);
		expect(other).toMatchObject({ records: null, checks: null, status: 'idle' });
		expect(finishDns(other, first, health)).toBe(other);
		const latest = startDns(dnsInput(domain, null), 'verify', true);
		expect(finishDns(latest, first, health)).toBe(latest);
		const failed = finishDns(latest, latest, { ...health, domain: 'beta.test' });
		expect(failed).toMatchObject({ domain, status: 'failed', error: 'domain-mismatch', checks: null });
		const retry = startDns(failed, 'verify', true);
		const result = finishDns(retry, retry, health);
		expect(result).toMatchObject({ domain, status: 'passed', error: null });
		expect(finishDns(result, first, { action: 'verify', error: 'timeout' })).toBe(result);
		expect(Object.isFrozen(result.checks?.[0])).toBe(true);
	});

	it('requires scoped MX, SPF, DMARC and the active DKIM selector alongside allPass', () => {
		const ticket = startDns(dnsInput(domain, null), 'verify', true);
		for (const rows of [
			null, [], new Array<typeof checks[number]>(1), checks.slice(1), [...checks, checks[0]],
			[{ ...checks[0], name: 'beta.test' }, checks[1], checks[2]],
			[checks[0], { ...checks[1], status: 'warn' }, checks[2]],
			[checks[0], checks[1], { ...checks[2], status: 'fail' }]
		]) {
			expect(finishDns(ticket, ticket, { ...health, checks: rows }).status).toBe('unverified');
		}
		expect(finishDns(ticket, ticket, { ...health, allPass: false }).status).toBe('unverified');
		const signed = startDns(dnsInput(domain, 'key1'), 'verify', true);
		expect(finishDns(signed, signed, health).status).toBe('unverified');
		const dkim = { type: 'DKIM', name: 'key1._domainkey.alpha.test', status: 'pass' };
		expect(finishDns(signed, signed, { ...health, checks: [...checks, dkim] }).status).toBe('passed');
	});

	it('preserves the draft and locates normalized entries on either policy list', () => {
		const read = verified({ enforce_domains: ['beta.test', domain], skip_domains: ['gamma.test'] });
		const input = ' ALPHA.test. ';
		expect(policyEntry(input, 'skip', read, true)).toMatchObject({
			input, problem: 'conflict', location: { source: 'enforce', index: 1 }
		});
		expect(policyEntry(input, 'enforce', read, true).problem).toBe('duplicate');
		expect(policyEntry('gamma.test', 'enforce', read, true).location).toEqual({ source: 'skip', index: 0 });
		expect(policyEntry(input, 'skip', { state: 'failed' }, true)).toMatchObject({
			input, state: 'failed', retry: true, problem: 'unavailable'
		});
		expect(policyEntry(input, 'skip', read, false).state).toBe('restricted');
		expect(policyEntry('new.test', 'skip', read, true).problem).toBeNull();
		const incomplete = verified({ ...read.data, skip_domains: new Array<string>(1) });
		expect(policyEntry('new.test', 'skip', incomplete, true))
			.toMatchObject({ state: 'unverified', retry: true, problem: 'unavailable' });
	});

	it('keeps field errors local and confirms only the same domain, ID and exact byte count', () => {
		const row = { id: 8, name: domain, maxMessageBytes: defaultMessageBytes };
		const incomplete = domainForm(domain, '52428800', new Array<typeof row>(1), null);
		expect(confirmedDomain(incomplete, row.id, verified(row))).toBe(false);
		expect(domainForm(' ', '', [], null)).toMatchObject({
			nameProblem: 'required', sizeProblem: 'required', bytes: null, sizeInput: ''
		});
		expect(domainForm('-bad.test', '1', [], null).nameProblem).toBe('invalid');
		expect(domainForm(' Alpha.TEST ', '1', [row], null)).toMatchObject({
			input: ' Alpha.TEST ', duplicateId: 8, nameProblem: 'duplicate'
		});
		for (const size of ['0', '-1', '1.5', '1e6', '9007199254740992']) {
			expect(domainForm(domain, size, [], null)).toMatchObject({ sizeProblem: 'invalid', bytes: null });
		}
		const edit = domainForm(domain, '52428800', [row], 8);
		expect(edit).toMatchObject({ nameProblem: null, sizeLabel: '52,428,800 bytes (50 MiB)' });
		expect(confirmedDomain(edit, 8, verified(row))).toBe(true);
		expect(confirmedDomain(edit, 8, verified({ ...row, maxMessageBytes: 0 }))).toBe(false);
		expect(confirmedDomain(edit, 8, verified({ ...row, id: 7 }))).toBe(false);
		expect(confirmedDomain(edit, 8, { state: 'failed' })).toBe(false);
	});

	it('requires a positive safe domain ID even when the saved and read IDs match', () => {
		const create = domainForm(domain, '1', [], null);
		for (const id of [0, -1, 1.5, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			const row = { id, name: domain, maxMessageBytes: 1 };
			expect(confirmedDomain(create, id, verified(row))).toBe(false);
			expect(confirmedDomain(domainForm(domain, '1', [row], id), id, verified(row))).toBe(false);
		}
		const id = Number.MAX_SAFE_INTEGER;
		expect(confirmedDomain(create, id, verified({ id, name: domain, maxMessageBytes: 1 }))).toBe(true);
	});
});

const day = { date: '2024-06-15', received: 10, sent: 0, bounced: 0 };
const report = {
	period: '7', daily: [day], totalReceived: 10, totalSent: 0, totalBounced: 0,
	topSenders: [], topRecipients: [{ email: 'test@alpha.test', count: 10 }], ruleTriggers: []
};

describe('W21 T51 · verified delivery statistics', () => {
	it('never substitutes zero for missing, invalid or unverified counts', () => {
		for (const state of ['loading', 'failed', 'restricted', 'unverified'] as const) {
			expect(metric({ state })).toEqual({ state, value: null, text: '—' });
		}
		for (const invalid of [null, undefined, '', '0', false, -1, 0.5, NaN, Infinity, 2 ** 53]) {
			expect(metric(verified(invalid))).toEqual({ state: 'unverified', value: null, text: '—' });
		}
		expect(metric(verified(0))).toEqual({ state: 'verified', value: 0, text: '0' });
	});

	it('orders multi-day categories once for the chart and text, including an explicit zero day', () => {
		const ticket = startReport(7);
		const daily = [
			{ date: '2024-06-16', received: 0, sent: 0, bounced: 0 },
			day, { date: '2024-06-14', received: 3, sent: 2, bounced: 1 }
		];
		const { data } = finishReport(ticket, ticket, verified({
			...report, daily, totalReceived: 13, totalSent: 2, totalBounced: 1
		}));
		if (!data) throw new Error('Expected a verified report');
		expect(data.daily.legend).toEqual(['received', 'sent', 'bounced']);
		expect(data.daily.rows.map((row) => row.date)).toEqual(['2024-06-14', '2024-06-15', '2024-06-16']);
		expect(data.daily.rows.map((row) => row.cells.map((cell) => cell.text))).toEqual([
			['3', '2', '1'], ['10', '0', '0'], ['0', '0', '0']
		]);
		expect(daily[0]?.date).toBe('2024-06-16');
		expect(Object.isFrozen(data.daily.rows)).toBe(true);
		expect(Object.isFrozen(data.daily.rows[0]?.cells[0])).toBe(true);
		expect(Object.isFrozen(data.topRecipients[0])).toBe(true);
	});

	it('distinguishes ten received, missing values, empty series and invalid dates', () => {
		const ticket = startReport(7);
		const single = finishReport(ticket, ticket, verified(report));
		expect(single.data?.daily.rows[0]?.cells.map(({ category, value }) => [category, value]))
			.toEqual([['received', 10], ['sent', 0], ['bounced', 0]]);
		expect(single.data?.spamCount.value).toBeNull();
		const missing = finishReport(ticket, ticket, verified({ ...report, daily: [{ date: day.date }] }));
		expect(missing.data?.daily.rows[0]?.cells.map((cell) => cell.value)).toEqual([null, null, null]);
		expect(finishReport(ticket, ticket, verified({ ...report, daily: [] })).data?.daily.rows).toEqual([]);
		const topRecipients = new Array<typeof report.topRecipients[number]>(1);
		expect(finishReport(ticket, ticket, verified({ ...report, topRecipients })).state).toBe('unverified');
		for (const daily of [new Array<typeof day>(1), [day, day], [{ ...day, date: '2024-02-31' }]]) {
			expect(finishReport(ticket, ticket, verified({ ...report, daily })).state).toBe('unverified');
		}
	});

	it('keeps malformed daily and DMARC series distinct from verified empty lists', () => {
		const ticket = startReport(7);
		for (const value of ['', {}, undefined]) {
			const daily = value as unknown as readonly never[];
			expect(finishReport(ticket, ticket, verified({ ...report, daily })))
				.toMatchObject({ state: 'unverified', data: null, retry: true });
			expect(dmarcTrend(verified(daily))).toMatchObject({ state: 'unverified', data: null, retry: true });
		}
	});

	it('withholds contradictory totals without fabricating replacements or discarding valid categories', () => {
		const ticket = startReport(7);
		const result = finishReport(ticket, ticket, verified({ ...report, totalReceived: 0 }));
		expect(result.data?.totalReceived).toEqual({ state: 'unverified', value: null, text: '—' });
		expect(result.data?.daily.rows[0]?.cells[0]?.value).toBe(10);
		expect(result.data?.totalSent.value).toBe(0);
	});

	it('withholds a daily sum above the safe integer limit but accepts the exact limit', () => {
		const ticket = startReport(7);
		const max = Number.MAX_SAFE_INTEGER;
		const daily = [
			{ ...day, received: max, sent: max - 1 },
			{ date: '2024-06-16', received: 1, sent: 1, bounced: 0 }
		];
		const { data } = finishReport(ticket, ticket, verified({
			...report, daily, totalReceived: max, totalSent: max
		}));
		expect(data?.totalReceived).toEqual({ state: 'unverified', value: null, text: '—' });
		expect(data?.totalSent).toEqual({ state: 'verified', value: max, text: String(max) });
	});

	it('fences rankings, totals and daily rows together across switches, failure and retry', () => {
		const old = startReport(7);
		const next = startReport(30);
		expect(finishReport(next, old, verified(report))).toBe(next);
		expect(finishReport(next, next, verified(report))).toMatchObject({ state: 'unverified', data: null });
		const failed = finishReport(next, next, { state: 'failed' });
		expect(failed).toMatchObject({ days: 30, retry: true, data: null });
		expect(finishReport(failed, old, verified(report))).toBe(failed);
		const retry = startReport(failed.days);
		const batch = verified({ ...report, period: '30' });
		expect(finishReport(retry, next, batch)).toBe(retry);
		expect(finishReport(retry, retry, batch)).toMatchObject({
			days: 30, state: 'ready', data: { topRecipients: [{ count: { value: 10 } }] }
		});
	});

	it('projects each DMARC read independently and polls all three sections together', () => {
		expect(dmarcSummary({ state: 'loading' }).data).toBeNull();
		expect(dmarcTrend({ state: 'failed' })).toMatchObject({ data: null, retry: true });
		expect(entryList(verified(null)).state).toBe('empty');
		expect(entryList(verified(new Array<string>(1))).state).toBe('unverified');
		expect(dmarcTrend(verified(null)).state).toBe('empty');
		expect(dmarcPoll(true)).toEqual(['live', 'trend', 'failures']);
		for (const fail of [0, 2]) {
			const summary = dmarcSummary(verified({ pass: 4, fail, none: 0 }));
			const trend = dmarcTrend(verified([{ date: day.date, pass: 4, fail, none: 0 }]));
			const failures = entryList(verified(fail ? ['f1', 'f2'] : []));
			expect(summary.data?.fail.value).toBe(fail);
			expect(summary.data?.temperror.value).toBeNull();
			expect(trend.data?.rows[0]?.cells[1]).toMatchObject({ category: 'fail', value: fail });
			expect(failures.data?.length).toBe(fail);
		}
		expect(dmarcPoll(false)).toEqual([]);
	});
});

describe('W21 T58 · reviewable changes', () => {
	it('names each switch and preserves the original list when a removal is cancelled', () => {
		const rules = [
			{ kind: 'rule', name: 'Route invoices', enabled: true },
			{ kind: 'pattern', name: 'Invoice ID', enabled: false }
		] as const;
		const snapshot = ruleSwitches(rules);
		expect(snapshot).toEqual(rules);
		expect(Object.isFrozen(snapshot[1])).toBe(true);
		for (const rule of rules) {
			const change = {
				action: rule.kind === 'rule' ? 'delete-rule' : 'remove-pattern',
				target: rule.name, impact: 'Stops checking future mail'
			} as const;
			expect(changeReview(change, { state: 'confirm' }, true)).toMatchObject({
				...change, canCancel: true
			});
			expect(changeReview(change, { state: 'cancelled' }, true)).toMatchObject({
				state: 'cancelled', needsReadback: false
			});
		}
		expect(rules).toEqual(snapshot);
	});

	it('only reports zero matches after a complete test of this input revision', () => {
		const run = { revision: 'sample-1', matches: 0, unchecked: 0 };
		expect(dlpResult('sample-1', null)).toEqual({ state: 'untested', matches: null });
		expect(dlpResult('sample-1', run)).toEqual({ state: 'no-match', matches: 0 });
		expect(dlpResult('sample-1', { ...run, matches: 3 })).toEqual({ state: 'matched', matches: 3 });
		expect(dlpResult('sample-1', { ...run, unchecked: 1 })).toEqual({ state: 'partial', matches: null });
		expect(dlpResult('sample-1', { ...run, matches: null }).state).toBe('partial');
		expect(dlpResult('sample-2', run)).toEqual({ state: 'untested', matches: null });
	});

	it('requires a successful read for empty training and trust lists', () => {
		for (const state of ['loading', 'failed', 'restricted', 'unverified'] as const) {
			expect(spamTraining({ state })).toMatchObject({ state, data: null });
			expect(entryList({ state })).toMatchObject({ state, data: null });
		}
		expect(entryList({ state: 'failed' }).retry).toBe(true);
		expect(entryList(verified([])).state).toBe('empty');
		const empty = { enabled: false, total_models: 0, total_samples: 0, min_samples: 50 };
		expect(spamTraining(verified(empty)).state).toBe('empty');
		expect(spamTraining(verified({ ...empty, total_samples: null })).state).toBe('unverified');
		expect(spamTraining(verified({ ...empty, total_models: 2, total_samples: 25 }))).toEqual({
			state: 'ready', retry: false, data: { enabled: false, models: 2, samples: 25, minimumSamples: 50 }
		});
	});

	it('keeps rejected changes in context and calls for readback after an interruption', () => {
		for (const action of [
			'delete-domain', 'delete-anchor', 'reset-model', 'disable-model', 'enable-model'
		] as const) {
			const change = { action, target: 'target-1', impact: 'Changes delivery policy' };
			expect(changeReview(change, { state: 'confirm' }, false).state).toBe('blocked');
			expect(changeReview(change, { state: 'rejected', reason: 'denied' }, true)).toMatchObject({
				...change, reason: 'denied', canCancel: true, retry: true
			});
			expect(changeReview(change, { state: 'interrupted', reason: 'timeout' }, true)).toMatchObject({
				...change, reason: 'timeout', canCancel: true, retry: false, needsReadback: true
			});
			expect(changeReview(change, { state: 'succeeded' }, true).needsReadback).toBe(true);
		}
	});

	it('requires a loaded TLS configuration and keeps restart guidance until served evidence matches', () => {
		expect(tlsReview({ state: 'loading' }, true, null, null).canSave).toBe(false);
		expect(tlsReview(verified(''), true, null, null).canSave).toBe(false);
		expect(tlsReview(verified('v1'), false, null, null).canSave).toBe(false);
		expect(tlsReview(verified('v1'), true, null, null).canSave).toBe(true);
		expect(tlsReview({ state: 'failed' }, true, 'v2', null)).toMatchObject({
			canSave: false, retry: true, pendingRestart: true, verify: 'check-served-certificate-after-restart'
		});
		expect(tlsReview(verified('v2'), true, 'v2', 'v1').pendingRestart).toBe(true);
		expect(tlsReview(verified('v2'), true, 'v2', 'v2').pendingRestart).toBe(false);
	});
});
