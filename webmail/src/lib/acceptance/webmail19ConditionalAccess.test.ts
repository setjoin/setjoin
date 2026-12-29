import { describe, expect, it } from 'vitest';
import {
	coverageDestination, deviceLookup, deviceRevocation, finishSimulation, promotionReview,
	queueCount, resourceReceipt, reviewRiskBatch, riskDisposition, riskRetrySelection,
	simulationPrefill, simulationSnapshot, templateState, webmail19, whyLookup
} from './webmail19ConditionalAccess';

const updated_at = '2024-06-15T12:00:00Z';
const targets = [11, 12, 13, 14, 15].map(user_id => ({ user_id, level: 'high', updated_at }));
const checks = targets.map(row => ({ ...row, permitted: true, verifiedIncomplete: true }));

function batch(statuses: readonly (number | null)[]) {
	const plan = reviewRiskBatch(targets, true);
	if (!plan) throw new Error('Expected a reviewable fixture');
	return riskDisposition(plan, statuses.map((status, i) => ({ user_id: targets[i].user_id, status })));
}

describe('W19 T40 — risk reset receipts', () => {
	it('stays offline and rejects empty, duplicate, unauthorized or invalid selections', () => {
		expect(webmail19).toEqual({ enabled: false, liveWrites: false, verification: 'pending' });
		expect(Object.isFrozen(webmail19)).toBe(true);
		expect(reviewRiskBatch([], true)).toBeNull();
		expect(reviewRiskBatch([...targets, targets[0]], true)).toBeNull();
		const incomplete = [...targets];
		incomplete.length += 1;
		expect(reviewRiskBatch(incomplete, true)).toBeNull();
		expect(reviewRiskBatch(targets, false)).toBeNull();
		expect(reviewRiskBatch([{ ...targets[0], user_id: 0 }], true)).toBeNull();
		expect(reviewRiskBatch([{ ...targets[0], updated_at: '2024-02-30T12:00:00Z' }], true)).toBeNull();
		expect(reviewRiskBatch([{ ...targets[0], level: 'none' }], true)).toBeNull();
	});

	it.each([401, 403])('keeps earlier receipts on HTTP %i and stops before the next user', status => {
		const run = batch([204, 409, null, status, 204]);
		expect(run.accessLost).toBe(true);
		expect(run.receipts.map(r => [r.user_id, r.kind, r.status])).toEqual([
			[11, 'success', 204], [12, 'failed', 409], [13, 'unknown', null],
			[14, 'denied', status], [15, 'skipped', null]
		]);
		expect(run.succeeded).toEqual([11]);
		expect(run.failed).toEqual([12, 14]);
		expect(run.unconfirmed).toEqual([13, 15]);
		expect(riskRetrySelection(run, checks)).toEqual([]);
		expect(Object.isFrozen(run.receipts)).toBe(true);
		expect(run.receipts.every(row => Object.isFrozen(row))).toBe(true);
	});

	it('requires fresh verification after a filter change and never reselects successes or missing users', () => {
		expect(batch([409.5]).receipts[0].kind).toBe('unknown');
		const run = batch([204, 409, 504, 404, 200]);
		const incomplete = [checks[1]];
		incomplete.length = 2;
		expect(riskRetrySelection(run, incomplete)).toEqual([]);
		expect(run.unconfirmed).toEqual([13, 15]);
		expect(riskRetrySelection(run, null)).toEqual([]);
		expect(riskRetrySelection(run, [
			checks[0], checks[1], { ...checks[2], verifiedIncomplete: false }, checks[3],
			{ ...checks[4], permitted: false }, { ...checks[1], user_id: 16 }
		])).toEqual([12]);
		expect(riskRetrySelection(run, [checks[2], checks[4]])).toEqual([13, 15]);
		expect(riskRetrySelection(run, [
			{ ...checks[1], updated_at: '2024-06-16T12:00:00Z' },
			{ ...checks[2], level: 'none' }, checks[4], checks[4]
		])).toEqual([]);
	});

	it('retries skipped users only with unique, current evidence after an interrupted batch', () => {
		const run = batch([204]);
		expect(run.accessLost).toBe(false);
		expect(run.receipts.slice(1).every(row => row.kind === 'skipped')).toBe(true);
		const retry = riskRetrySelection(run, [checks[4], checks[0], checks[1]]);
		expect(retry).toEqual([12, 15]);
		expect(Object.isFrozen(retry)).toBe(true);
		expect(riskRetrySelection(run, null)).toEqual([]);
		expect(riskRetrySelection(run, [checks[1], checks[1]])).toEqual([]);
		expect(riskRetrySelection(run, [
			{ ...checks[1], permitted: false }, { ...checks[2], verifiedIncomplete: false },
			{ ...checks[3], updated_at: '2024-06-16T12:00:00Z' }, { ...checks[4], level: 'medium' }
		])).toEqual([]);
	});

	it.each([401, 403])('retires the batch even when HTTP %i arrives out of order', status => {
		const plan = reviewRiskBatch(targets, true);
		if (!plan) throw new Error('Missing selection');
		const run = riskDisposition(plan, [{ user_id: 12, status }]);
		expect(run.receipts.every(row => row.kind === 'skipped')).toBe(true);
		expect(run.accessLost).toBe(true);
		expect(riskRetrySelection(run, checks)).toEqual([]);
	});

	it('snapshots reviewed targets and refuses to assign an out-of-order reply to another user', () => {
		const selected = targets.map(row => ({ ...row }));
		const plan = reviewRiskBatch(selected, true);
		if (!plan) throw new Error('Missing selection');
		selected[0].user_id = 99;
		expect(plan.targets[0].user_id).toBe(11);
		expect(Object.isFrozen(plan.targets[0])).toBe(true);
		const run = riskDisposition(plan, [{ user_id: 12, status: 204 }]);
		expect(run.succeeded).toEqual([]);
		expect(run.unconfirmed).toEqual([11, 12, 13, 14, 15]);
	});
});

describe('T40 — device lookup and waiting queue', () => {
	const device = { id: 1, user_id: 11, enroll_state: 'enrolled' };
	const other = { ...device, id: 2, user_id: 12 };
	const waiting = [device, other];

	it('only concludes zero after the current lookup succeeds', () => {
		expect(deviceLookup('', null, [])).toBe('initial');
		expect(deviceLookup('11', null, [])).toBe('unsubmitted');
		expect(deviceLookup('12', '11', [])).toBe('unsubmitted');
		expect(deviceLookup('11', '11', 'loading')).toBe('loading');
		expect(deviceLookup('11', '11', 'failed')).toBe('failed');
		for (const result of ['empty', 'results']) {
			expect(deviceLookup('11', '11', result as unknown as typeof device[])).toBe('failed');
		}
		expect(deviceLookup('11', '11', [other])).toBe('failed');
		expect(deviceLookup('11', '11', [{ ...device, user_id: '11' as unknown as number }])).toBe('failed');
		expect(deviceLookup('11', '11', new Array<typeof device>(1))).toBe('failed');
		expect(deviceLookup('11', '11', [{ ...device, id: Number.MAX_SAFE_INTEGER + 1 }])).toBe('failed');
		const overflow = String(Number.MAX_SAFE_INTEGER + 1);
		expect(deviceLookup(overflow, overflow, [])).toBe('failed');
		expect(deviceLookup(overflow, overflow, [{ ...device, user_id: Number(overflow) }])).toBe('failed');
		expect(deviceLookup('11', '11', [])).toBe('empty');
		expect(deviceLookup('11', '11', [device])).toBe('results');
	});

	it('updates both lists only for the actual revocation receipt', () => {
		const receipt = { device_id: 1, state: 'revoked' };
		const done = deviceRevocation(device, [device], waiting, 200, receipt);
		expect(done.byUser).toEqual([{ ...device, enroll_state: 'revoked' }]);
		expect(done.waiting).toEqual([other]);
		for (const user_id of [0, Number.MAX_SAFE_INTEGER + 1]) {
			const invalid = { ...device, user_id };
			expect(deviceRevocation(invalid, [invalid], [invalid], 200, receipt))
				.toMatchObject({ confirmed: false, byUser: [invalid], waiting: [invalid] });
		}
		expect(Object.isFrozen(done.byUser[0])).toBe(true);
		for (const failed of [
			deviceRevocation(device, [device], waiting, 409, receipt),
			deviceRevocation(device, [device], waiting, 200, { ...receipt, device_id: 2 }),
			deviceRevocation(device, [device], waiting, 200, { ...receipt, state: 'approved' })
		]) {
			expect(failed).toMatchObject({ deviceId: 1, confirmed: false, byUser: [device], waiting });
		}
	});

	it('keeps the matching count separate from the queue total', () => {
		expect(queueCount(8, 100, false).queueTotal).toBe(8);
		expect(queueCount(8, 100, false, 20)).toEqual({ matches: 8, possiblyTruncated: true, queueTotal: 20 });
		expect(queueCount(8, 100, true, 20)).toEqual({ matches: 8, possiblyTruncated: false, queueTotal: 20 });
		for (const total of [7, Number.MAX_SAFE_INTEGER + 1]) {
			expect(queueCount(8, 100, false, total)).toMatchObject({ possiblyTruncated: true, queueTotal: null });
		}
		expect(queueCount(8, 100, true)).toEqual({ matches: 8, possiblyTruncated: false, queueTotal: null });
		expect(queueCount(100, 100, false)).toEqual({ matches: 100, possiblyTruncated: true, queueTotal: null });
		expect(queueCount(100, 100, true, 201).queueTotal).toBe(201);
		expect(queueCount(0, 0, false, 0)).toEqual({ matches: 0, possiblyTruncated: false, queueTotal: 0 });
	});

	it.each([-1, 0.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'withholds the queue total for invalid matches or limit %s', invalid => {
			const count = queueCount(invalid, 100, false);
			expect(count).toEqual({ matches: null, possiblyTruncated: true, queueTotal: null });
			expect(Object.isFrozen(count)).toBe(true);
			expect(queueCount(8, invalid, false, 20)).toEqual({
				matches: 8, possiblyTruncated: true, queueTotal: null
			});
		}
	);
});

describe('T41 — policy impact and lockout', () => {
	const check = {
		actorId: 11, policyName: 'Office', currentPreview: true, canWrite: true, remainingAdmins: 1
	};
	const zero = {
		window: '7d', self_locked_out: false, would_block_users: 0, would_block_admins: 0,
		blocked_users: [], admin_users: [], shown: 0, total: 0
	};
	const admin = { id: 12, address: 'admin@example.test' };
	const impact = {
		...zero, code: 'policy_impact', would_block_users: 1, would_block_admins: 1,
		blocked_users: [{ ...admin, is_admin: true }], admin_users: [admin], shown: 1, total: 1
	};
	const confirmed = { ...check, acknowledged: true, typedName: 'Office' };

	it('requires a current, complete, internally consistent service preview', () => {
		expect(promotionReview(check, 200, zero)).toBe('reviewed');
		expect(promotionReview({ ...check, canWrite: false }, 200, zero)).toBe('restricted');
		expect(promotionReview({ ...check, currentPreview: false }, 200, zero)).toBe('incomplete');
		expect(promotionReview(check, 503, zero)).toBe('incomplete');
		expect(promotionReview(check, 200, impact)).toBe('incomplete');
		for (const body of [
			null, { status: 409 }, { ...impact, code: 'conflict' }, { ...impact, window: '30d' },
			{ ...impact, self_locked_out: undefined }, { ...impact, would_block_users: -1 },
			{ ...impact, admin_users: [] }, { ...impact, shown: 0 }, { ...impact, blocked_users: [null] }
		]) expect(promotionReview(confirmed, 409, body)).toBe('incomplete');
	});

	it('requires the same address for an admin shown in both impact lists', () => {
		const other = { id: 13, address: 'other@example.test' };
		expect(promotionReview(confirmed, 409, {
			...impact, admin_users: [{ ...admin, address: other.address }]
		})).toBe('incomplete');
		expect(promotionReview(confirmed, 409, {
			...impact, would_block_users: 2, total: 2, blocked_users: [{ ...other, is_admin: false }]
		})).toBe('reviewed');
	});

	it('cannot acknowledge away self-lockout or missing remaining-admin evidence', () => {
		for (const remainingAdmins of [null, 0, -1, 0.5, Number.NaN]) {
			expect(promotionReview({ ...confirmed, remainingAdmins }, 200, zero)).toBe('lockout');
		}
		expect(promotionReview(confirmed, 409, { ...impact, self_locked_out: true })).toBe('lockout');
		expect(promotionReview({ ...confirmed, actorId: 12 }, 409, impact)).toBe('lockout');
	});

	it('requires acknowledgement and the exact policy name for admin impact', () => {
		expect(promotionReview(check, 409, impact)).toBe('acknowledge');
		expect(promotionReview({ ...confirmed, typedName: 'office' }, 409, impact)).toBe('type-name');
		expect(promotionReview(confirmed, 409, impact)).toBe('reviewed');
		expect(webmail19.liveWrites).toBe(false);
	});
});

describe('T41 — diagnostics, templates and recovery', () => {
	const target = { id: 7, name: 'Office' };
	const trashed = { ...target, deleted_at: updated_at };

	it('opens a disabled draft or the chosen side of a shadowed pair', () => {
		const gap = { kind: 'client_type', detail: 'browser', severity: 'danger' } as const;
		expect(coverageDestination(gap, [], true)).toEqual({
			view: 'draft', source: 'coverage', state: 'off', gap_kind: 'client_type',
			gap_value: 'browser', severity: 'danger'
		});
		expect(coverageDestination(gap, [], false).view).toBe('diagnostics');
		const pair = { policy_id: 7, shadowed_by_id: 9 };
		expect(coverageDestination({ ...pair, kind: 'covering' }, [7, 9], true)).toEqual({ view: 'edit', id: 9 });
		expect(coverageDestination({ ...pair, kind: 'covered' }, [7, 9], true)).toEqual({ view: 'edit', id: 7 });
		expect(coverageDestination({ ...pair, kind: 'covered' }, [9], true).view).toBe('diagnostics');
		expect(templateState([], true)).toEqual({ phase: 'empty', manualCreate: true });
		expect(templateState([], false).manualCreate).toBe(false);
		expect(templateState(null, true)).toEqual({ phase: 'retry', manualCreate: false });
		expect(templateState('' as unknown as readonly unknown[], true)).toEqual({ phase: 'retry', manualCreate: false });
		expect(templateState(new Array<never>(1), true)).toEqual({ phase: 'retry', manualCreate: false });
	});

	it.each(['   ', '__no_policies__', ' \t__no_policies__\n'])('keeps gap %j in diagnostics', detail => {
		const gap = { kind: 'scope', detail, severity: 'warning' } as const;
		expect(coverageDestination(gap, [], true)).toEqual({ view: 'diagnostics' });
	});

	it('uses the reread policy state after 204 and the location receipt ID after 200', () => {
		const policy = resourceReceipt('restore-policy', trashed, { status: 204 }, [
			{ ...target, state: 'report_only' }, { ...trashed, id: 8 }
		]);
		expect(policy).toMatchObject({ phase: 'restored', name: 'Office', id: 7, state: 'report_only' });
		expect(resourceReceipt('restore-policy', trashed, { status: 204 }, [
			{ ...target, state: 'unknown' as 'off' }
		]).phase).toBe('unconfirmed');
		expect(resourceReceipt('restore-policy', trashed, { status: 204 }, [
			{ ...target, state: 'off' }, { ...target, id: 8 }, { ...trashed, id: 8 }
		]).phase).toBe('unconfirmed');
		expect(resourceReceipt('restore-policy', trashed, { status: 204 }, [trashed]).phase).toBe('unconfirmed');
		const reply = { status: 200, body: { id: 7 } };
		expect(resourceReceipt('restore-location', trashed, reply, [target])).toMatchObject({
			phase: 'restored', name: 'Office', id: 7
		});
		expect(resourceReceipt('restore-location', trashed, reply, [{ ...target, id: 8 }]).phase).toBe('unconfirmed');
		expect(resourceReceipt('delete-location', target, { status: 204 }, [trashed]).phase).toBe('deleted');
		const malformed = [{ ...trashed, deleted_at: 'invalid' }];
		expect(resourceReceipt('delete-location', target, { status: 204 }, malformed).phase).toBe('unconfirmed');
		expect(resourceReceipt('restore-location', trashed, reply, [{ ...target, deleted_at: '' }]).phase)
			.toBe('unconfirmed');
	});

	it('requires representable resource IDs before confirming restoration or absence', () => {
		const reply = { status: 204 };
		for (const id of [NaN, 0, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			const row = { ...target, id };
			expect(resourceReceipt('restore-policy', { ...trashed, id }, reply, [{ ...row, state: 'off' }]).phase)
				.toBe('unconfirmed');
			expect(resourceReceipt('delete-terms', row, reply, []).phase).toBe('unconfirmed');
			expect(resourceReceipt('delete-terms', target, reply, [row]).phase).toBe('refresh-failed');
		}
		expect(resourceReceipt('delete-terms', { ...target, id: Number.MAX_SAFE_INTEGER }, reply, []).phase)
			.toBe('deleted');
	});

	it('keeps delete failures in place and distinguishes a retained strength from a failed reload', () => {
		const reply = { status: 204, confirmation: 'DELETE' };
		expect(resourceReceipt('delete-strength', target, { status: 204 }, []).phase).toBe('confirm');
		expect(resourceReceipt('delete-strength', target, reply, [target]).phase).toBe('retained');
		expect(resourceReceipt('delete-strength', target, reply, new Array<typeof target>(1)).phase)
			.toBe('refresh-failed');
		expect(resourceReceipt('delete-strength', target, reply, null)).toMatchObject({
			phase: 'refresh-failed', committed: true
		});
		for (const action of ['delete-terms', 'delete-strength', 'delete-location'] as const) {
			expect(resourceReceipt(action, target, { ...reply, status: 409, reason: 'in use' }, null))
				.toMatchObject({ phase: 'failed', id: 7, name: 'Office', reason: 'in use', dialogOpen: true });
		}
	});
});

const skipped = {
	policy_id: 8, name: 'Scope', priority: 20, scope: 'user', outcome: 'skipped', first_failed: 'scope:user'
};
const applied = { policy_id: 7, name: 'Office', priority: 10, scope: 'global', outcome: 'applied' };
const evaluated = [skipped, applied];
const event = {
	id: 31, occurred_at: updated_at, user_id: 11, correlation_id: 'case-1', decision: 'block',
	matched_policy_id: 7, report_only: false, would_decision: null, evaluated,
	client_type: 'browser', protocol: 'https', source_ip: null, country: '', device_fp: 'synthetic'
};
const lookupReply = { status: 200, body: { found: true, rows: [event], user_id: 0 } };
const correlation = { correlation_id: 'case-1' };

describe('T42 — why-lookup and sign-in prefill', () => {
	it('retries the exact correlation without requiring a user and keeps service evidence', () => {
		const failed = whyLookup({ correlation_id: ' case-1 ' }, { status: 503 });
		expect(failed.phase).toBe('error');
		expect(failed.query).toEqual({ user: '', correlation_id: 'case-1', since: '7d' });
		const retry = whyLookup(failed.query, lookupReply);
		expect(retry).toEqual(whyLookup(correlation, lookupReply));
		if (retry.phase !== 'results') throw new Error('Missing sign-in evidence');
		expect(retry.records[0]).toMatchObject({ id: 31, matched_policy_id: 7, decision: 'block' });
		expect(retry.records[0].trace[1]).toMatchObject({ policy_name: 'Office', matched: true });
		expect(Object.isFrozen(retry.records[0].trace[1])).toBe(true);
	});

	it('honors user, correlation and window together and rejects mismatched or malformed replies', () => {
		const query = { ...correlation, user: 'staff@example.test', since: '30d' };
		const reply = { status: 200, body: { ...lookupReply.body, user_id: 11 } };
		expect(whyLookup(query, reply)).toMatchObject({ phase: 'results', query, atLimit: true });
		const rows = [{ ...event, occurred_at: '2024-06-15T12:00:00' }];
		expect(whyLookup(query, { ...reply, body: { ...reply.body, rows } }).phase).toBe('error');
		expect(whyLookup({ user: '11', since: '24h' }, reply).phase).toBe('results');
		expect(whyLookup({ ...query, user: '12' }, reply).phase).toBe('error');
		expect(whyLookup({ ...query, correlation_id: 'case-2' }, reply).phase).toBe('error');
		expect(whyLookup({ ...query, since: '31d' }, reply).phase).toBe('unsupported');
		expect(whyLookup({}, reply).phase).toBe('unsupported');
		expect(whyLookup(query, { status: 404 }).phase).toBe('user-not-found');
		expect(whyLookup(query, { status: 200, body: { found: true } }).phase).toBe('error');
	});

	it('does not present unknown report-only status as an enforced decision', () => {
		for (const report_only of [undefined, null, 'true', 1]) {
			const body = { ...lookupReply.body, rows: [{ ...event, report_only }] };
			const lookup = whyLookup(correlation, { status: 200, body });
			expect(lookup.phase).toBe('error');
			expect(simulationPrefill(lookup).phase).toBe('error');
		}
	});

	it('separates loading, no record and failure and seeds only fields the simulator imports', () => {
		const empty = whyLookup(correlation, { status: 200, body: { ...lookupReply.body, rows: [] } });
		expect(empty.phase).toBe('empty');
		expect(simulationPrefill(empty).phase).toBe('not-found');
		expect(simulationPrefill(whyLookup(correlation)).phase).toBe('loading');
		expect(simulationPrefill(whyLookup(correlation, { status: 403 })).phase).toBe('error');
		const result = whyLookup(correlation, lookupReply);
		expect(simulationPrefill(result, 32).phase).toBe('not-found');
		expect(simulationPrefill(result, 31)).toEqual({
			phase: 'ready', imported: ['user_id', 'client_type', 'protocol'],
			input: { from_signin: 31, user_id: 11, client_type: 'browser', protocol: 'https' }
		});
	});
});

describe('T42 — simulator evidence', () => {
	const input = { user_id: 11, client_type: 'browser', country: 'DE' };
	const request = simulationSnapshot(input, 'loading');
	const response = { status: 200, body: { matched_policy: 7, decision: 'block', evaluated } };

	it('keeps the service order, failure detail, matched policy and decision', () => {
		const result = finishSimulation(request, request, response);
		if (result.phase !== 'matched') throw new Error('Missing matched policy');
		expect(result).toMatchObject({ input, decision: 'block', matchedPolicyId: 7, matchedPolicyName: 'Office' });
		expect(result.trace.map(step => step.policy_id)).toEqual([8, 7]);
		expect(result.trace[0]).toMatchObject({ first_failed_key: 'scope', first_failed_detail: 'user' });
		expect(Object.isFrozen(result.input)).toBe(true);
		expect(Object.isFrozen(result.trace)).toBe(true);
		expect(Object.isFrozen(result.trace[0])).toBe(true);
	});

	it('keeps report-only findings separate from enforced decisions and missing evidence', () => {
		const none = { matched_policy: null, decision: 'applied', evaluated: [skipped] };
		const project = (body: unknown) => finishSimulation(request, request, { status: 200, body });
		expect(project(none).phase).toBe('no-match');
		expect(project({ ...none, evaluated: [skipped, { ...applied, outcome: 'would_block' }] }))
			.toMatchObject({ phase: 'report-only', decision: 'applied', reportOnly: { policyId: 7, decision: 'block' } });
		expect(project({ ...none, decision: 'allow' }).phase).toBe('incomplete');
		expect(project({ ...none, evaluated: [null] }).phase).toBe('incomplete');
		expect(project({ ...response.body, matched_policy: 99 }).phase).toBe('incomplete');
		expect(project({ ...response.body, evaluated: [] }).phase).toBe('incomplete');
		expect(finishSimulation(request, request, { status: 503 }).phase).toBe('error');
	});

	it('drops late results after edits, reverts and newer runs with identical inputs', () => {
		const edited = simulationSnapshot({ ...input, country: 'CN' }, 'edited');
		expect(edited).not.toHaveProperty('decision');
		expect(finishSimulation(edited, request, response)).toBe(edited);
		const reverted = simulationSnapshot(input, 'loading');
		expect(finishSimulation(reverted, request, response)).toBe(reverted);
		const rerun = simulationSnapshot(edited.input, 'loading');
		const result = finishSimulation(rerun, rerun, response);
		expect(result).toMatchObject({ phase: 'matched', input: { country: 'CN' } });
		expect(finishSimulation(result, request, { status: 503 })).toBe(result);
	});
});
