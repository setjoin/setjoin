import { describe, expect, it } from 'vitest';
import {
	brandingView, clusterView, decide, deploymentView, displayTime, emptyRuns, fleetView,
	healthView, hostingView, preview, receiveRuns, restoreView, reviewSelection, runView, versionView,
	type Health, type Observation, type ReadState, type RecoverySet, type RestoreDrill
} from './webmail22HealthBackup';

const context = { locale: 'zh-CN', timeZone: 'Asia/Shanghai' } as const;
const first = '2024-06-15T17:00:00Z';
const later = '2024-06-15T17:00:25Z';

function read<T>(value: T, state: ReadState = 'ready'): Observation<T> {
	return { state, checkedAt: later, last: { at: first, value } };
}

describe('T28 and T64 – independent status and version observations', () => {
	it('keeps exact time for assistive tools and displays the requested local day', () => {
		const iso = '2024-06-15T19:00:00.123456+02:00';
		const local = displayTime(iso, context);
		expect(displayTime([iso] as unknown as string, context)).toBeNull();
		expect(local?.dateTime).toBe(iso);
		expect(local?.text).toContain('16');
		const pacific = { locale: 'en-US', timeZone: 'America/Los_Angeles' };
		expect(displayTime(iso, pacific)?.text).toContain('Jun 15, 2024');
		expect(displayTime(iso, { ...context, locale: 'de-DE' })?.text).not.toBe(local?.text);
		for (const invalid of ['2024-06-15', '2024-02-30T12:00:00Z', '2024-06-15T12:00:00', null]) {
			expect(displayTime(invalid, context)).toBeNull();
		}
	});

	const health: Health = {
		status: 'ok', checks: { queue: { status: 'ok', value: 0 }, database: { status: 'ok', value: 2 } }
	};

	it('ties tone to the verdict, preserving zero, missing categories and valid error reports', () => {
		const view = healthView(read(health), context);
		expect(view).toMatchObject({ status: 'healthy', tone: 'success', retry: false });
		expect(view.checks.map(check => check.value)).toEqual([2, null, 0, null]);
		expect(Object.isFrozen(view.checks)).toBe(true);
		expect(view.checks.every(check => Object.isFrozen(check))).toBe(true);
		expect(healthView(read({ ...health, status: 'warn' }), context))
			.toMatchObject({ status: 'degraded', tone: 'warning' });
		expect(healthView(read({ ...health, status: 'error' }), context))
			.toMatchObject({ status: 'error', tone: 'danger', retry: false });
		expect(healthView(read({ ...health, checks: { quarantine: { status: 'error' } } }), context).status)
			.toBe('error');
		expect(healthView(read({ status: 'unrecognized', checks: {} }), context))
			.toMatchObject({ status: 'unknown', tone: 'neutral' });
	});

	it('distinguishes pending, interrupted and denied reads without manufacturing current health', () => {
		expect(healthView({ state: 'loading', last: null, checkedAt: first }, context).status).toBe('unknown');
		expect(healthView(read(health, 'loading'), context)).toMatchObject({ status: 'stale', retry: false });
		expect(healthView(read(health, 'failed'), context)).toMatchObject({
			status: 'failed', tone: 'danger', retry: true, stale: true, lastStatus: 'healthy',
			dataAt: { dateTime: first }, checkedAt: { dateTime: later }
		});
		const denied = healthView(read(health, 'restricted'), context);
		expect(denied).toMatchObject({ status: 'restricted', dataAt: null, retry: false });
		expect(denied.checks.every(check => check.value === null)).toBe(true);
	});

	it('shows separate platform counts and offsets beyond 50, with independent retries', () => {
		const summary = {
			total_devices: 53, by_platform: [
				{ platform: 'desktop', count: 43 }, { platform: 'mobile', count: 10 },
				{ platform: 'other' }
			]
		};
		const page = { offset: 0, deviceIds: Array.from({ length: 50 }, (_, i) => i + 1) };
		const firstPage = fleetView(read(summary), read(page), context);
		expect(firstPage.summary.platforms.map(row => row.count)).toEqual([43, 10, null]);
		expect(firstPage.summary).toMatchObject({ total: 53, dataAt: { dateTime: first } });
		const by_platform = new Array<typeof summary.by_platform[number]>(1);
		expect(fleetView(read({ ...summary, by_platform }), read(page), context).summary)
			.toMatchObject({ state: 'failed', retry: true, platforms: [] });
		expect(firstPage.devices).toMatchObject({ first: 1, last: 50, nextOffset: 50 });
		for (const deviceIds of [new Array<number>(50), [Number.MAX_SAFE_INTEGER + 1]]) {
			expect(fleetView(read(summary), read({ ...page, deviceIds }), context).devices)
				.toMatchObject({ state: 'failed', retry: true, ids: [], first: null, last: null, nextOffset: null });
		}
		const overflow = { ...page, offset: Number.MAX_SAFE_INTEGER - 49 };
		expect(fleetView(read(summary), read(overflow), context).devices)
			.toMatchObject({ first: null, last: null, nextOffset: null });
		const tail = fleetView(read(summary, 'failed'), read({ offset: 50, deviceIds: [51, 52, 53] }), context);
		expect(tail.summary.retry).toBe(true);
		expect(tail.devices).toMatchObject({ first: 51, last: 53, nextOffset: null, retry: false });
		const failed = fleetView(read(summary), read(page, 'failed'), context);
		expect(failed.summary.retry).toBe(false);
		expect(failed.devices).toMatchObject({ retry: true, nextOffset: 50 });
		for (const total_devices of [0, null]) {
			expect(fleetView(read({ total_devices, by_platform: [] }), read({ offset: 0, deviceIds: [] }), context)
				.summary.total).toBe(total_devices);
		}
	});

	it('keeps an old version during retry and never infers missing configuration', () => {
		const advisory = { status: 'current', publishedAt: first, expiresAt: later, latestVersion: '2.0' } as const;
		const version = { version: '2.0', advisory };
		for (const invalid of [{ expiresAt: '' }, { publishedAt: '' }]) {
			expect(versionView(read({ ...version, advisory: { ...advisory, ...invalid } }), context).status)
				.toBe('unknown');
		}
		expect(versionView(read(version), context)).toMatchObject({
			status: 'stale', published: { dateTime: first }, expires: { dateTime: later }, readOnly: true
		});
		expect(versionView(read(version, 'failed'), context)).toMatchObject({
			version: '2.0', retry: true, stale: true, checkedAt: { dateTime: later }, dataAt: { dateTime: first }
		});
		expect(versionView(read({ ...version, advisory: { ...advisory, status: 'unknown' as const } }), context)
			.status).toBe('unknown');
	});
});

const scan = { kind: 'scan', id: 12, status: 'running', totalScanned: 4 } as const;
const older = { ...scan, id: 9, status: 'completed' } as const;
const backup = { kind: 'backup', id: 16, status: 'running', created_at: first, blob_total_size: 0 } as const;

describe('T59 and T64 – run receipts', () => {
	it('keeps the active scan through history changes, disconnect, late reads and reconnect', () => {
		const initial = receiveRuns(emptyRuns('scan'), 1, first, {
			type: 'list', rows: [scan, older, { ...older, id: 10 }]
		});
		for (const selected of [9, 10, null]) {
			const view = runView(initial, selected, true, context);
			expect(view).toMatchObject({ pollId: 12, canStart: false, current: { scanned: 4, indeterminate: true } });
			expect(view.selected?.id ?? null).toBe(selected);
		}
		const lost = receiveRuns(initial, 3, later, { type: 'poll-failed' });
		expect(runView(lost, 9, true, context)).toMatchObject({
			interrupted: true, recheck: true, pollId: 12, current: { updated: { dateTime: first } }
		});
		expect(receiveRuns(lost, 2, first, { type: 'list', rows: [] })).toBe(lost);
		expect(receiveRuns(lost, 4, later, { type: 'poll', row: older })).toBe(lost);
		const resumed = receiveRuns(lost, 5, later, { type: 'poll', row: { ...scan, totalScanned: 15 } });
		expect(runView(resumed, null, true, context)).toMatchObject({
			interrupted: false, pollId: 12, current: { scanned: 15, updated: { dateTime: later } }
		});
		for (const status of ['completed', 'failed'] as const) {
			const final = receiveRuns(resumed, 6, later, { type: 'poll', row: { ...scan, status, totalScanned: 20 } });
			const view = runView(final, 12, true, context);
			expect(view).toMatchObject({ pollId: null, canStart: true, selected: { status, scanned: 20 } });
			expect(view.selected).toBe(view.history.find(row => row.id === 12));
		}
	});

	it('keeps a newer malformed poll from letting an older completion release the start lock', () => {
		const running = receiveRuns(emptyRuns('scan'), 1, first, { type: 'list', rows: [scan] });
		const completed = { type: 'poll', row: { ...scan, status: 'completed' } } as const;
		for (const event of [{ type: 'poll', row: scan }, { type: 'poll-failed' }] as const) {
			const interrupted = receiveRuns(running, 3, '2024-06-15T17:00:25', event);
			expect(runView(interrupted, null, true, context)).toMatchObject({
				pollId: scan.id, interrupted: true, recheck: true, canStart: false
			});
			expect(receiveRuns(interrupted, 2, later, completed)).toBe(interrupted);
			expect(runView(receiveRuns(interrupted, 4, later, completed), null, true, context).canStart).toBe(true);
		}
	});

	it('keeps the tracked run locked after a poll without a usable run ID', () => {
		const initial = emptyRuns('scan');
		const running = receiveRuns(initial, 1, first, { type: 'list', rows: [scan] });
		for (const row of [null as unknown as typeof scan, { ...scan, id: 0 }]) {
			const poll = { type: 'poll', row } as const;
			expect(receiveRuns(initial, 3, later, poll)).toBe(initial);
			for (const at of [later, 'invalid']) {
				const interrupted = receiveRuns(running, 3, at, poll);
				expect(runView(interrupted, null, true, context)).toMatchObject({
					pollId: scan.id, interrupted: true, recheck: true, canStart: false
				});
				expect(receiveRuns(interrupted, 2, later, { type: 'poll', row: { ...scan, status: 'completed' } }))
					.toBe(interrupted);
			}
		}
	});

	it('does not treat an unknown backup status as a terminal result', () => {
		const running = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [backup] });
		const row = { ...backup, status: 'unknown' } as unknown as typeof backup;
		for (const event of [{ type: 'list', rows: [row] }, { type: 'poll', row }] as const) {
			const next = receiveRuns(running, 2, later, event);
			expect(runView(next, null, true, context)).toMatchObject({
				pollId: backup.id, current: { status: 'running' }, recheck: true, canStart: false
			});
		}
	});

	it('keeps cluster retries independent and requires a successful empty list', () => {
		const initial = emptyRuns('scan');
		const failed = receiveRuns(initial, 1, first, { type: 'list-failed' });
		expect(clusterView(read('online'), context).retry).toBe(false);
		expect(runView(failed, null, true, context)).toMatchObject({ recheck: true, empty: false });
		const loaded = receiveRuns(failed, 2, later, { type: 'list', rows: [] });
		expect(clusterView(read('online', 'failed'), context)).toMatchObject({ retry: true, lastStatus: 'online' });
		expect(runView(loaded, null, false, context)).toMatchObject({ empty: true, canStart: false });
		const multiple = receiveRuns(loaded, 3, later, { type: 'list', rows: [scan, { ...scan, id: 13 }] });
		expect(runView(multiple, null, true, context)).toMatchObject({ recheck: true, canStart: false, pollId: null });
		const denied = receiveRuns(multiple, 4, later, { type: 'restricted' });
		expect(runView(denied, 12, true, context)).toMatchObject({ history: [], selected: null, empty: false });
	});

	it('hides restricted runs without letting invalid sequences block later reads', () => {
		const loaded = receiveRuns(emptyRuns('scan'), 2, first, { type: 'list', rows: [scan] });
		for (const sequence of [NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, 2.5]) {
			const denied = receiveRuns(loaded, sequence, later, { type: 'restricted' });
			expect(denied).toMatchObject({ state: 'restricted', sequence: 2, rows: [], trackedId: null });
			expect(receiveRuns(denied, 2, first, { type: 'list', rows: [scan] })).toBe(denied);
			expect(receiveRuns(denied, 3, later, { type: 'list', rows: [scan] }))
				.toMatchObject({ state: 'ready', trackedId: 12 });
		}
	});

	it('blocks starts after a newer list arrives without an explicit time zone', () => {
		const ready = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [] });
		const failed = receiveRuns(ready, 3, '2024-06-15T17:00:25', { type: 'list', rows: [backup] });
		expect(runView(failed, null, true, context)).toMatchObject({ state: 'failed', canStart: false, recheck: true });
		expect(receiveRuns(failed, 2, later, { type: 'list', rows: [] })).toBe(failed);
		const denied = receiveRuns(failed, 4, later, { type: 'restricted' });
		expect(receiveRuns(denied, 5, 'invalid', { type: 'list', rows: [] })).toBe(denied);
	});

	it('requires a fresh list after an accepted start with an invalid sequence', () => {
		const ready = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [] });
		const accepted = { type: 'accepted', id: backup.id } as const;
		expect(receiveRuns(ready, 1, later, accepted)).toBe(ready);
		for (const sequence of [0, NaN, Infinity, 2.5, Number.MAX_SAFE_INTEGER + 1]) {
			const unknown = receiveRuns(ready, sequence, later, accepted);
			expect(runView(unknown, null, true, context)).toMatchObject({
				start: 'unconfirmed', canStart: false, pollId: null, recheck: true
			});
			expect(receiveRuns(unknown, 1, first, { type: 'list', rows: [] })).toBe(unknown);
			const fresh = receiveRuns(unknown, 2, later, { type: 'list', rows: [backup] });
			expect(runView(fresh, null, true, context)).toMatchObject({ pollId: backup.id, canStart: false });
		}
	});

	it('keeps an accepted start locked when its timestamp is invalid', () => {
		const ready = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [] });
		for (const id of [null, backup.id]) {
			const unknown = receiveRuns(ready, 2, '2024-02-30T12:00:00Z', { type: 'accepted', id });
			expect(runView(unknown, null, true, context)).toMatchObject({
				start: 'unconfirmed', canStart: false, pollId: null, recheck: true
			});
			expect(receiveRuns(unknown, 2, later, { type: 'list', rows: [] })).toBe(unknown);
			const fresh = receiveRuns(unknown, 3, later, { type: 'list', rows: [backup] });
			expect(runView(fresh, null, true, context)).toMatchObject({ pollId: backup.id, canStart: false });
		}
	});

	it('releases an unconfirmed start only after a fresh matching list succeeds', () => {
		const ready = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [] });
		const unknown = receiveRuns(ready, 2, first, { type: 'accepted', id: null });
		expect(runView(unknown, null, true, context)).toMatchObject({
			start: 'unconfirmed', busy: true, canStart: false, pollId: null, recheck: true
		});
		expect(receiveRuns(unknown, 1, first, { type: 'list', rows: [] })).toBe(unknown);
		for (const event of [{ type: 'start-failed' }, { type: 'accepted', id: 7 }] as const) {
			const duplicate = receiveRuns(unknown, 3, later, event);
			expect(duplicate).toBe(unknown);
			expect(runView(duplicate, null, true, context).canStart).toBe(false);
		}
		const failed = receiveRuns(unknown, 3, later, { type: 'list-failed' });
		expect(failed.start).toBe('unconfirmed');
		const mismatched = receiveRuns(failed, 4, later, { type: 'list', rows: [scan] });
		expect(mismatched.start).toBe('unconfirmed');
		const malformed = receiveRuns(mismatched, 5, later, { type: 'list', rows: '' as unknown as typeof backup[] });
		expect(runView(malformed, null, true, context)).toMatchObject({
			state: 'failed', start: 'unconfirmed', canStart: false, recheck: true
		});
		const incomplete = [{ ...backup, status: 'completed' } as const];
		incomplete.length = 2;
		expect(receiveRuns(mismatched, 5, later, { type: 'list', rows: incomplete }))
			.toMatchObject({ state: 'failed', start: 'unconfirmed' });
		for (const rows of [[], [{ ...backup, status: 'completed' }]] as const) {
			const refreshed = receiveRuns(mismatched, 5, later, { type: 'list', rows });
			expect(runView(refreshed, null, true, context)).toMatchObject({
				start: 'idle', busy: false, canStart: true, recheck: false, empty: rows.length === 0
			});
		}
	});

	it('releases failed starts and waits for the accepted backup id beyond 15 seconds', () => {
		const initial = emptyRuns('backup');
		expect(runView(initial, null, true, context)).toMatchObject({ state: 'loading', empty: false });
		const ready = receiveRuns(initial, 1, first, { type: 'list', rows: [] });
		const rejected = receiveRuns(ready, 2, first, { type: 'start-failed' });
		expect(runView(rejected, null, true, context)).toMatchObject({ busy: false, canStart: true, start: 'failed' });
		const accepted = receiveRuns(rejected, 3, first, { type: 'accepted', id: 16 });
		const running = receiveRuns(accepted, 4, later, { type: 'list', rows: [backup] });
		const failed = receiveRuns(running, 5, later, { type: 'list-failed' });
		expect(runView(failed, null, true, context)).toMatchObject({
			busy: true, recheck: true, pollId: 16, current: { status: 'running' }
		});
		const missing = receiveRuns(failed, 6, later, { type: 'list', rows: [] });
		expect(runView(missing, null, true, context)).toMatchObject({ busy: true, empty: false, pollId: 16 });
		const completed = receiveRuns(missing, 7, later, { type: 'list', rows: [{ ...backup, status: 'completed' }] });
		expect(runView(completed, null, true, context)).toMatchObject({ busy: false, canStart: true });
	});
});

describe('isolated restore evidence', () => {
	const set: RecoverySet = {
		recoverySetId: 'fixture-set', installationId: 'source', verified: true,
		createdAt: '2024-03-01T00:00:00Z', expiresAt: '2024-07-01T00:00:00Z'
	};
	const proof: RestoreDrill = {
		recoverySetId: set.recoverySetId, targetId: 'isolated', proofId: 'fixture-proof',
		status: 'completed', provedAt: first, checks: {
			isolated: true, schema: true, login: true, mail: true, blob: true,
			protectedConfig: true, productionEndpointsAbsent: true
		}
	};

	it('requires an eligible set and matching isolated proof with all checks', () => {
		expect(restoreView(set, null, later, context).status).toBe('unverified');
		expect(restoreView({ ...set, verified: 'false' as unknown as boolean }, proof, later, context).status)
			.toBe('ineligible');
		for (const changes of [{ verified: false }, { expiresAt: later }, { createdAt: 'invalid' }]) {
			expect(restoreView({ ...set, ...changes }, proof, later, context).status).toBe('ineligible');
		}
		const invalid: readonly Partial<RestoreDrill>[] = [
			{ targetId: 'SOURCE' }, { recoverySetId: 'other' }, { proofId: '' }, { checks: {} },
			{ checks: { ...proof.checks, blob: false } }, { provedAt: '2024-06-16T00:00:00Z' },
			{ provedAt: '2024-02-01T00:00:00Z' }
		];
		for (const changes of invalid) {
			expect(restoreView(set, { ...proof, ...changes }, later, context))
				.toMatchObject({ status: 'unverified', drillPassed: false });
		}
		for (const status of ['running', 'failed'] as const) {
			expect(restoreView(set, { ...proof, status }, later, context)).toMatchObject({ status, drillPassed: false });
		}
	});

	it('warns only beyond 90 days and never enables a live restore', () => {
		const boundary = { ...proof, provedAt: '2024-03-17T17:00:00Z' };
		const next = '2024-06-15T19:00:00.000000001+02:00';
		expect(restoreView(set, { ...proof, provedAt: next }, first, context).status).toBe('unverified');
		expect(restoreView(set, boundary, next, context).status).toBe('stale');
		expect(restoreView(set, { ...boundary, provedAt: '2024-03-17T17:00:00.000001Z' }, next, context)
			.status).toBe('passed');
		expect(restoreView(set, boundary, first, context))
			.toMatchObject({ status: 'passed', drillPassed: true, liveRestoreEnabled: false });
		expect(restoreView(set, boundary, later, context))
			.toMatchObject({ status: 'stale', drillPassed: false, proved: { dateTime: boundary.provedAt } });
	});
});

describe('T61 – hosting history and deployment receipts', () => {
	const options = { mounted: true, canUpgrade: true, cancel: 'none' } as const;
	const job = { status: '', steps: null };

	it('requires explicit permissions and mount state for backup and deployment controls', () => {
		const denied = 'false' as unknown as boolean;
		const loaded = receiveRuns(emptyRuns('backup'), 1, first, { type: 'list', rows: [] });
		expect(runView(loaded, null, denied, context).canStart).toBe(false);
		expect(hostingView('installed', null, denied).officeLink).toBeNull();
		expect(deploymentView(read(job), context, { ...options, canUpgrade: denied }).mayStart).toBe(false);
		const detached = { ...options, mounted: denied };
		expect(deploymentView(read(job), context, detached).mayStart).toBe(false);
		expect(deploymentView(read({ ...job, status: 'deploying' }), context, detached).poll).toBe(false);
	});

	it('keeps retired hosting disabled and separates empty, interrupted and unconfirmed jobs', () => {
		expect(hostingView('installed', 'review', false)).toMatchObject({
			runtime: 'unconfirmed', managedInstallEnabled: false, officeLink: null
		});
		expect(hostingView('failed', 'review', true).officeLink).toBe('/admin/office');
		for (const status of ['', 'config']) {
			expect(deploymentView(read({ ...job, status }), context, options))
				.toMatchObject({ phase: 'empty', mayStart: true });
		}
		expect(deploymentView(read(job), context, { ...options, canUpgrade: false }).mayStart).toBe(false);
		for (const state of ['loading', 'failed', 'unavailable', 'stale', 'restricted'] as const) {
			expect(deploymentView(read(job, state), context, options)).toMatchObject({ state, mayStart: false });
		}
		expect(deploymentView(read({ ...job, status: 'resumed' }), context, options))
			.toMatchObject({ next: 'recovery', poll: false, mayStart: false });
		expect(deploymentView(read({ ...job, status: 'unexpected' }), context, options))
			.toMatchObject({ phase: 'unknown', next: 'retry', mayStart: false });
	});

	it('resumes polling on entry through rejected or lost cancellation until a terminal receipt', () => {
		for (const status of ['deploying', 'verifying']) {
			const active = read({ ...job, status });
			expect(deploymentView(active, context, { ...options, mounted: false }).poll).toBe(false);
			for (const cancel of ['none', 'lost', 'rejected'] as const) {
				expect(deploymentView(active, context, { ...options, cancel }))
					.toMatchObject({ cancel, poll: true, mayStart: false });
			}
		}
		const step = { name: 'verify', status: 'failed', error: 'fixture failure' };
		expect(deploymentView(read({ status: 'done', steps: new Array<typeof step>(1) }), context, options))
			.toMatchObject({ next: 'retry', retry: true, mayStart: false, steps: [] });
		expect(deploymentView(read({ status: 'failed', steps: [step] }), context, options))
			.toMatchObject({ next: 'recovery', poll: false, failedStep: step });
		expect(deploymentView(read({ status: 'failed', steps: null }), context, options).failedStep).toBeNull();
		expect(deploymentView(read({ status: 'done', steps: null }), context, options).poll).toBe(false);
	});

	it('rejects missing and duplicate hosts and reviews three explicit roles before confirmation', () => {
		const review = (hosts: readonly string[]) => reviewSelection({ kind: 'deploy', hosts }, true);
		expect(review(['a', ' ', 'c']).kind).toBe('missing-host');
		const hosts = ['a', 'b'];
		hosts.length = 3;
		expect(review(hosts).kind).toBe('missing-host');
		expect(decide(preview(review(hosts)), 'confirm').mockSubmissions).toBe(0);
		expect(review(['a', ' A ', 'c']).kind).toBe('duplicate-host');
		const selection = review(['a', 'b', 'c']);
		if (selection.kind !== 'deploy') throw new Error('Expected deployment review');
		expect(selection.nodes).toEqual([
			{ host: 'a', role: 'primary' }, { host: 'b', role: 'standby' }, { host: 'c', role: 'standby' }
		]);
		const initial = preview(selection);
		const exhausted = { ...initial, mockSubmissions: Number.MAX_SAFE_INTEGER };
		expect(decide(exhausted, 'confirm')).toBe(exhausted);
		expect(decide(initial, 'cancel').mockSubmissions).toBe(0);
		expect(decide(decide(initial, 'confirm'), 'accepted'))
			.toMatchObject({ state: 'accepted', mockSubmissions: 1 });
	});
});

describe('T64 – synthetic reviews and branding', () => {
	it('counts only explicit, single-flight import submissions and preserves partial results', () => {
		const file = { kind: 'import', name: 'fixture.json', target: 'lab', scope: 'settings', valid: true } as const;
		const denied = 'false' as unknown as boolean;
		for (const blocked of [reviewSelection(file, denied), reviewSelection({ ...file, valid: denied }, true)]) {
			expect(decide(preview(blocked), 'confirm').mockSubmissions).toBe(0);
		}
		const upload = { ...file, payload: 'fixture contents' };
		expect(reviewSelection(upload, true)).toEqual(file);
		const invalid = reviewSelection({ ...file, valid: false }, true);
		expect(invalid.kind).toBe('invalid-file');
		expect(decide(preview(invalid), 'confirm').mockSubmissions).toBe(0);
		expect(decide(preview(reviewSelection(file, false)), 'confirm').mockSubmissions).toBe(0);
		const selected = preview(reviewSelection(file, true));
		expect(selected).toMatchObject({ review: file, state: 'review', mockSubmissions: 0 });
		expect(decide(decide(selected, 'cancel'), 'confirm').mockSubmissions).toBe(0);
		const pending = decide(selected, 'confirm');
		expect(decide(pending, 'confirm')).toBe(pending);
		expect(decide(pending, null as unknown as Parameters<typeof decide>[1]).state).toBe('failed');
		const failed = decide(pending, 'failed');
		expect(failed).toMatchObject({ state: 'failed', review: file });
		expect(decide(pending, { imported: 2, skipped: 1 }))
			.toMatchObject({ state: 'partial', imported: 2, skipped: 1 });
		expect(decide(decide(failed, 'confirm'), { imported: 3, skipped: 0 }))
			.toMatchObject({ state: 'completed', imported: 3, skipped: 0, mockSubmissions: 2 });
	});

	it('retains the distinct backup record on unsupported deletion', () => {
		const list = receiveRuns(emptyRuns('backup'), 1, later, {
			type: 'list', rows: [{ ...backup, status: 'completed' }]
		});
		const record = runView(list, 16, true, context).selected;
		const selected = preview(reviewSelection({ kind: 'delete', record }, true));
		expect(decide(selected, 'cancel').mockSubmissions).toBe(0);
		expect(decide(decide(selected, 'confirm'), 'failed')).toMatchObject({
			state: 'failed', review: { kind: 'delete', id: 16, created: { dateTime: first }, bytes: 0 }
		});
		expect(Object.isFrozen(list.rows[0]?.row)).toBe(true);
	});

	it('keeps the draft after failure and displays only the confirmed branding on success', () => {
		const draft = { name: 'Draft', logo: 'fixture' };
		expect(brandingView(draft, null)).toMatchObject({ ...draft, saved: false, retry: true });
		expect(brandingView(draft, { ...draft, name: 'Confirmed' }))
			.toMatchObject({ name: 'Confirmed', saved: true, retry: false });
	});
});
