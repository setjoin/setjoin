import { describe, expect, it, vi } from 'vitest';
import {
	createMigrationAdmin,
	isSupportedImapTlsMode,
	normalizeImapTlsMode,
	parseStartReceipt,
	validateJobsPayload,
	type JobRow,
	type MigrationAdminDeps,
} from './migrationAdmin.svelte';

function job(id: number, overrides: Partial<JobRow> = {}): JobRow {
	return {
		id,
		user_id: 100 + id,
		source_type: 'imap',
		status: 'pending',
		conflict_strategy: 'merge',
		progress: {},
		error_log: [],
		started_at: null,
		completed_at: null,
		created_at: '2026-12-23T00:00:00Z',
		...overrides,
	};
}

function response(body: unknown, status = 200): Response {
	return {
		ok: status >= 200 && status < 300,
		status,
		headers: new Headers(),
		json: async () => body,
		text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
	} as unknown as Response;
}

function brokenJsonResponse(): Response {
	return {
		ok: true,
		status: 200,
		headers: new Headers(),
		json: async () => {
			throw new SyntaxError('Unexpected token in JSON');
		},
		text: async () => '',
	} as unknown as Response;
}

function deferred<T>() {
	let resolve!: (value: T | PromiseLike<T>) => void;
	let reject!: (reason?: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
}

async function flush() {
	await Promise.resolve();
	await Promise.resolve();
	await new Promise((resolve) => setTimeout(resolve, 0));
}

function statusError(status: number, message = `Request failed (${status})`) {
	return Object.assign(new Error(message), { status });
}

const sourceConfigs: Record<string, Record<string, unknown>> = {
	imap: { host: 'imap.source.test', port: 993, tls_mode: 'tls' },
	ews: {
		serverURL: 'https://exchange.test/EWS/Exchange.asmx',
		username: 'CORP\\svc',
		password: '',
		authMode: 'impersonation',
		insecureSkipVerify: false,
	},
	m365: { client_id: 'client-id', client_secret: '', tenant_id: 'tenant-id', cloud: 'global' },
};

function makeHarness() {
	let now = 1_000;
	const mocks = {
		getSourceConfig: vi.fn(async (key: string): Promise<unknown> => sourceConfigs[key] ?? null),
		saveImap: vi.fn(async () => {}),
		saveEws: vi.fn(async () => {}),
		saveM365: vi.fn(async () => {}),
		deleteSource: vi.fn(async (_key: string) => {}),
		readJobs: vi.fn(async (_request: { signal: AbortSignal }) => response([])),
		startMigration: vi.fn(async (_payload: Record<string, unknown>, _signal: AbortSignal) =>
			response({ ids: ['101'], status: 'pending' }, 201)
		),
		now: () => now,
		onCredentialsCleared: vi.fn(),
		onAcceptedAll: vi.fn(),
	};
	const admin = createMigrationAdmin(mocks as unknown as MigrationAdminDeps);
	return {
		admin,
		mocks,
		setNow(value: number) {
			now = value;
		},
		tick() {
			now += 1_000;
		},
	};
}

function addTargets(admin: ReturnType<typeof createMigrationAdmin>, count: number) {
	for (let i = 1; i <= count; i += 1) {
		admin.addTarget({ sourceEmail: `source${i}@test`, targetEmail: `target${i}@test`, password: `fixture-${i}` });
	}
}

describe('T54 pure receipt validation', () => {
	it('accepts a complete job list and rejects malformed shapes', () => {
		const good = job(1, { error_log: ['failed once'], started_at: '2026-12-23T00:00:00Z' });
		expect(validateJobsPayload([good])).toEqual([good]);
		expect(validateJobsPayload([])).toEqual([]);

		const invalid: unknown[] = [
			null,
			{},
			'[]',
			[null],
			[{ ...good, id: 0 }],
			[{ ...good, id: -1 }],
			[{ ...good, id: 1.5 }],
			[{ ...good, id: '1' }],
			[{ ...good, user_id: 0 }],
			[{ ...good, source_type: '' }],
			[{ ...good, source_type: 7 }],
			[{ ...good, status: '' }],
			[{ ...good, conflict_strategy: null }],
			[{ ...good, progress: null }],
			[{ ...good, progress: [] }],
			[{ ...good, error_log: 'nope' }],
			[{ ...good, error_log: ['ok', 4] }],
			[{ ...good, started_at: 'not-a-date' }],
			[{ ...good, started_at: '2026-04-31T00:00:00Z' }],
			[{ ...good, completed_at: '2026-12-23T24:00:00Z' }],
			[{ ...good, completed_at: 5 }],
			[{ ...good, created_at: '1' }],
			[{ ...good, created_at: 'not-a-date' }],
			[{ ...good, created_at: null }],
			[good, { ...good }],
		];
		for (const payload of invalid) expect(validateJobsPayload(payload)).toBeNull();
	});

	it('accepts only a pending receipt with unique positive ids', () => {
		expect(parseStartReceipt({ status: 'pending', ids: ['11', '12'] })).toEqual({ ids: ['11', '12'] });
		expect(parseStartReceipt({ status: 'pending', ids: [11, 12] })).toEqual({ ids: ['11', '12'] });
		for (const payload of [
			null,
			{ status: 'pending', ids: [] },
			{ status: 'completed', ids: ['11'] },
			{ ids: ['11'] },
			{ status: 'pending', ids: ['0'] },
			{ status: 'pending', ids: ['01'] },
			{ status: 'pending', ids: ['-1'] },
			{ status: 'pending', ids: [1.5] },
			{ status: 'pending', ids: ['11', '11'] },
			{ status: 'pending', ids: '11' },
		]) {
			expect(parseStartReceipt(payload)).toBeNull();
		}
	});
});

describe('T54 jobs read state', () => {
	it('R1: a first-read network error is unread (not empty), and polling stays quiet until Retry', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		mocks.readJobs.mockResolvedValueOnce(response([]));

		admin.init();
		await flush();

		expect(admin.jobsPhase).toBe('error');
		expect(admin.jobsErrorKind).toBe('network');
		expect(admin.jobs).toEqual([]);
		expect(admin.jobsLastSuccessAt).toBeNull();
		expect(admin.unavailableError).toBeNull();
		expect(admin.jobsBusy).toBe(false);

		const calls = mocks.readJobs.mock.calls.length;
		await admin.pollJobs();
		expect(mocks.readJobs).toHaveBeenCalledTimes(calls);

		await admin.retryJobs();
		expect(admin.jobsPhase).toBe('empty');
		expect(admin.jobsLastSuccessAt).toBe(1_000);
		expect(admin.jobsErrorKind).toBeNull();
	});

	it('R1: a first-read 500 is a read error; 404 and 503 stay unavailable states', async () => {
		const fiveHundred = makeHarness();
		fiveHundred.mocks.readJobs.mockRejectedValueOnce(statusError(500));
		await fiveHundred.admin.refreshJobs();
		expect(fiveHundred.admin.jobsPhase).toBe('error');
		expect(fiveHundred.admin.jobsErrorKind).toBe('server');

		for (const status of [404, 503]) {
			const { admin, mocks } = makeHarness();
			mocks.readJobs.mockResolvedValueOnce(response({}, status));
			await admin.refreshJobs();
			expect(admin.jobsPhase).toBe('unavailable');
			expect(admin.unavailableError).not.toBeNull();
			expect(admin.jobs).toEqual([]);
			expect(admin.jobsLastSuccessAt).toBeNull();
		}
	});

	it('R2: a refresh failure keeps old rows and the last success time, marks stale, and Retry replaces', async () => {
		const { admin, mocks, tick } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1), job(2)]));
		await admin.refreshJobs();
		expect(admin.jobsPhase).toBe('ready');
		expect(admin.jobs.map((row) => row.id)).toEqual([1, 2]);
		expect(admin.jobsLastSuccessAt).toBe(1_000);

		tick();
		mocks.readJobs.mockRejectedValueOnce(statusError(500));
		await admin.refreshJobs();
		expect(admin.jobsPhase).toBe('stale');
		expect(admin.jobsErrorKind).toBe('server');
		expect(admin.jobs.map((row) => row.id)).toEqual([1, 2]);
		expect(admin.jobsLastSuccessAt).toBe(1_000);

		const calls = mocks.readJobs.mock.calls.length;
		await admin.pollJobs();
		expect(mocks.readJobs).toHaveBeenCalledTimes(calls);

		mocks.readJobs.mockResolvedValueOnce(response([job(3)]));
		await admin.retryJobs();
		expect(admin.jobsPhase).toBe('ready');
		expect(admin.jobs.map((row) => row.id)).toEqual([3]);
		expect(admin.jobsLastSuccessAt).toBe(2_000);
	});

	it('R2: a refresh failure after a confirmed empty list is stale, never empty', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([]));
		await admin.refreshJobs();
		expect(admin.jobsPhase).toBe('empty');

		mocks.readJobs.mockRejectedValueOnce(new TypeError('offline'));
		await admin.refreshJobs();
		expect(admin.jobsPhase).toBe('stale');
		expect(admin.jobsErrorKind).toBe('network');
		expect(admin.jobs).toEqual([]);
		expect(admin.jobsLastSuccessAt).toBe(1_000);
	});

	it('R2: overlapping refreshes abort the older read; polling skips in-flight; a late old response cannot overwrite', async () => {
		const { admin, mocks, tick } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1)]));
		await admin.refreshJobs();

		const first = deferred<Response>();
		const second = deferred<Response>();
		let firstSignal: AbortSignal | undefined;
		mocks.readJobs.mockImplementationOnce((request: { signal: AbortSignal }) => {
			firstSignal = request.signal;
			return first.promise;
		});
		mocks.readJobs.mockImplementationOnce(() => second.promise);

		const p1 = admin.refreshJobs();
		await flush();
		expect(firstSignal?.aborted).toBe(false);
		expect(admin.jobsBusy).toBe(true);

		// A polling tick while a read is in flight must not issue another GET.
		expect(await admin.pollJobs()).toBe('ignored');
		expect(mocks.readJobs).toHaveBeenCalledTimes(2);

		tick();
		const p2 = admin.refreshJobs();
		await flush();
		expect(firstSignal?.aborted).toBe(true);

		second.resolve(response([job(2)]));
		await p2;
		expect(admin.jobs.map((row) => row.id)).toEqual([2]);
		expect(admin.jobsPhase).toBe('ready');
		expect(admin.jobsLastSuccessAt).toBe(2_000);

		first.resolve(response([job(99)]));
		await p1;
		expect(admin.jobs.map((row) => row.id)).toEqual([2]);
		expect(admin.jobsPhase).toBe('ready');
		expect(admin.jobsLastSuccessAt).toBe(2_000);
	});

	it('R3: bad JSON, non-arrays, duplicate ids and bad fields are read failures; old rows are kept', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1), job(2)]));
		await admin.refreshJobs();
		const good = [...admin.jobs];

		const malformed: Array<() => Response> = [
			() => brokenJsonResponse(),
			() => response({ jobs: [] }),
			() => response([job(1), job(1)]),
			() => response([{ ...job(3), progress: null }]),
			() => response([{ ...job(3), error_log: ['ok', 7] }]),
		];
		for (const make of malformed) {
			mocks.readJobs.mockResolvedValueOnce(make());
			await admin.refreshJobs();
			expect(admin.jobsPhase).toBe('stale');
			expect(admin.jobsErrorKind).toBe('malformed');
			expect(admin.jobs).toEqual(good);
			expect(admin.jobsLastSuccessAt).toBe(1_000);
		}

		mocks.readJobs.mockResolvedValueOnce(response([job(4)]));
		await admin.retryJobs();
		expect(admin.jobs.map((row) => row.id)).toEqual([4]);

		// A first read that is malformed is an unread error, never an empty list.
		const fresh = makeHarness();
		fresh.mocks.readJobs.mockResolvedValueOnce(response([{ ...job(1), id: 0 }]));
		await fresh.admin.refreshJobs();
		expect(fresh.admin.jobsPhase).toBe('error');
		expect(fresh.admin.jobsErrorKind).toBe('malformed');
		expect(fresh.admin.unavailableError).toBeNull();
	});

	it('R2: a 404/503 after a successful read becomes stale with rows kept, not a page-level unavailable state', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1)]));
		await admin.refreshJobs();
		for (const status of [404, 503]) {
			mocks.readJobs.mockResolvedValueOnce(response({}, status));
			await admin.refreshJobs();
			expect(admin.jobsPhase).toBe('stale');
			expect(admin.jobs.map((row) => row.id)).toEqual([1]);
			expect(admin.jobsLastSuccessAt).toBe(1_000);
			expect(admin.unavailableError).toBeNull();
		}
	});
});

describe('T54 source reads and save receipts', () => {
	it('interprets a read for its captured source; a late old-tab response never leaks into the current source', async () => {
		const { admin, mocks } = makeHarness();
		const imapLoad = deferred<unknown>();
		mocks.getSourceConfig.mockImplementation(async (key: string): Promise<unknown> => {
			if (key === 'imap') return imapLoad.promise;
			return sourceConfigs[key] ?? null;
		});

		admin.init();
		await flush();
		admin.switchSource('ews');
		await flush();
		expect(admin.sourceKey).toBe('ews');
		expect(admin.forms.ews.url).toBe('https://exchange.test/EWS/Exchange.asmx');
		expect(admin.forms.ews.domain).toBe('CORP');
		expect(admin.forms.ews.user).toBe('svc');
		expect(admin.forms.ews.password).toBe('');

		imapLoad.resolve(sourceConfigs.imap);
		await flush();
		// The old IMAP response was discarded by source epoch, and the EWS draft
		// was never touched by it.
		expect(admin.sourceKey).toBe('ews');
		expect(admin.forms.ews.url).toBe('https://exchange.test/EWS/Exchange.asmx');
		expect(admin.forms.imap.host).toBe('');
	});

	it('treats a 404 as confirmed-not-configured and a failed read as an error that keeps the draft', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce(null);
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('empty');
		expect(admin.forms.imap.host).toBe('');

		admin.forms.imap.host = 'typed.by.admin';
		mocks.getSourceConfig.mockRejectedValueOnce(statusError(503));
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('error');
		expect(admin.forms.imap.host).toBe('typed.by.admin');

		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'saved.test', port: 143, tls_mode: 'none' });
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('loaded');
		expect(admin.forms.imap.host).toBe('saved.test');
		expect(admin.forms.imap.port).toBe(143);
		expect(admin.forms.imap.tlsMode).toBe('none');
	});

	it('loads tls, legacy ssl, starttls, and none as distinct TLS modes', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.tls.test', port: 993, tls_mode: 'tls' });
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('loaded');
		expect(admin.forms.imap.host).toBe('imap.tls.test');
		expect(admin.forms.imap.tlsMode).toBe('tls');

		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.legacy.test', port: 993, tls_mode: 'ssl' });
		await admin.loadSource('imap');
		expect(admin.forms.imap.host).toBe('imap.legacy.test');
		expect(admin.forms.imap.tlsMode).toBe('tls');

		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.starttls.test', port: 143, tls_mode: 'starttls' });
		await admin.loadSource('imap');
		expect(admin.forms.imap.host).toBe('imap.starttls.test');
		expect(admin.forms.imap.tlsMode).toBe('starttls');
		expect(admin.imapTlsModeValid).toBe(true);

		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.plain.test', port: 143, tls_mode: 'none' });
		await admin.loadSource('imap');
		expect(admin.forms.imap.host).toBe('imap.plain.test');
		expect(admin.forms.imap.tlsMode).toBe('none');
		expect(admin.imapTlsModeValid).toBe(true);
	});

	it('normalizes legacy ssl and empty modes while failing closed for unknown non-empty values', () => {
		expect(normalizeImapTlsMode('tls')).toBe('tls');
		expect(normalizeImapTlsMode('ssl')).toBe('tls');
		expect(normalizeImapTlsMode('starttls')).toBe('starttls');
		expect(normalizeImapTlsMode('none')).toBe('none');
		expect(normalizeImapTlsMode('')).toBe('tls');
		expect(normalizeImapTlsMode(undefined)).toBe('tls');
		expect(normalizeImapTlsMode('future_tls')).toBe('future_tls');
		expect(isSupportedImapTlsMode('tls')).toBe(true);
		expect(isSupportedImapTlsMode('starttls')).toBe(true);
		expect(isSupportedImapTlsMode('none')).toBe(true);
		expect(isSupportedImapTlsMode('future_tls')).toBe(false);
	});

	it('preserves starttls on save and start instead of downgrading to plaintext', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.starttls.test', port: 143, tls_mode: 'starttls' });
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('loaded');

		await admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenCalledWith({
			host: 'imap.starttls.test',
			port: 143,
			tls_mode: 'starttls',
		});

		addTargets(admin, 1);
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledWith(
			expect.objectContaining({
				source_type: 'imap',
				imap_host: 'imap.starttls.test',
				imap_port: 143,
				imap_ssl: true,
				tls_mode: 'starttls',
			}),
			expect.any(AbortSignal),
		);
	});

	it('starts a loaded starttls source encrypted instead of sending imap_ssl false', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.starttls.test', port: 143, tls_mode: 'starttls' });
		await admin.loadSource('imap');
		addTargets(admin, 1);
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		const payload = mocks.startMigration.mock.calls[0][0];
		expect(payload.imap_ssl).toBe(true);
		expect(payload.tls_mode).toBe('starttls');
	});

	it('fails closed on an unknown saved tls_mode, preserving it and blocking save/start without plaintext', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.future.test', port: 143, tls_mode: 'future_tls' });
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('loaded');

		addTargets(admin, 1);
		await admin.saveSource('imap');
		expect(mocks.saveImap).not.toHaveBeenCalled();
		expect(admin.receiptFor('imap').phase).toBe('rejected');
		expect(admin.receiptFor('imap').errorKey).toBe('source.imap_tls_mode_unsupported');
		expect(admin.forms.imap.tlsMode).toBe('future_tls');
		expect(admin.imapTlsModeValid).toBe(false);
		expect(admin.canStart).toBe(false);

		await admin.startMigration();
		expect(mocks.startMigration).not.toHaveBeenCalled();
	});

	it('does not coerce an array into an explicit plaintext IMAP mode', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.source.test', port: 143, tls_mode: ['none'] });
		await admin.loadSource('imap');
		addTargets(admin, 1);
		expect(admin.imapTlsModeValid).toBe(false);
		expect(admin.canStart).toBe(false);
		await admin.saveSource('imap');
		await admin.startMigration();
		expect(mocks.saveImap).not.toHaveBeenCalled();
		expect(mocks.startMigration).not.toHaveBeenCalled();
	});

	it('saves and starts tls with canonical tls and only sends none when none is selected', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ host: 'imap.tls.test', port: 993, tls_mode: 'tls' });
		await admin.loadSource('imap');
		await admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenLastCalledWith({
			host: 'imap.tls.test',
			port: 993,
			tls_mode: 'tls',
		});
		addTargets(admin, 1);
		await admin.startMigration();
		expect(mocks.startMigration.mock.calls[0][0]).toMatchObject({
			imap_ssl: true,
			tls_mode: 'tls',
		});

		admin.forms.imap.tlsMode = 'none';
		await admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenLastCalledWith({
			host: 'imap.tls.test',
			port: 993,
			tls_mode: 'none',
		});
		addTargets(admin, 1);
		await admin.startMigration();
		expect(mocks.startMigration.mock.calls[1][0]).toMatchObject({
			imap_ssl: false,
			tls_mode: 'none',
		});
	});

	it('invalidates credentials on IMAP endpoint edits and reloads, including edits reverted before Start', async () => {
		const { admin, mocks } = makeHarness();
		await admin.loadSource();
		addTargets(admin, 1);
		await admin.loadSource();
		expect(admin.canStart).toBe(true);
		for (const change of [
			() => { admin.forms.imap.host = 'other.test'; },
			() => { admin.forms.imap.port = 143; },
			() => { admin.forms.imap.tlsMode = 'none'; },
			() => admin.loadSource(),
		]) {
			mocks.onCredentialsCleared.mockClear();
			await change();
			expect(mocks.onCredentialsCleared).toHaveBeenCalled();
			expect(admin.targets).toEqual([{ sourceEmail: 'source1@test', targetEmail: 'target1@test' }]);
			expect(admin.canStart).toBe(false);
			await admin.startMigration();
			expect(mocks.startMigration).not.toHaveBeenCalled();
			admin.targets[0].password = 'replacement';
		}
		admin.forms.imap.host = 'other.test';
		admin.forms.imap.host = 'imap.source.test';
		expect(admin.canStart).toBe(false);
	});

	it.each(['future_mode', '', undefined, null, 1])('rejects unsupported saved EWS auth mode %s', async authMode => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValueOnce({ ...sourceConfigs.ews, authMode });
		admin.switchSource('ews');
		await flush();
		expect(admin.sourceRead.phase).toBe('error');
		expect(admin.forms.authMode).toBeNull();
		admin.forms.ews.password = 'service';
		addTargets(admin, 1);
		expect(admin.canStart).toBe(false);
		await admin.saveSource();
		await admin.startMigration();
		expect(mocks.saveEws).not.toHaveBeenCalled();
		expect(mocks.startMigration).not.toHaveBeenCalled();
	});

	it('clears unsupported EWS auth even when the draft changed during the read', async () => {
		const { admin, mocks } = makeHarness();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		admin.switchSource('ews');
		admin.forms.ews.url = 'https://draft.test/EWS/Exchange.asmx';
		admin.forms.ews.password = 'service';
		addTargets(admin, 1);
		pending.resolve({ ...sourceConfigs.ews, authMode: 'future_mode' });
		await flush();

		expect(admin.sourceRead.errorKey).toBe('source.read_invalid');
		expect(admin.forms.ews.url).toBe('https://draft.test/EWS/Exchange.asmx');
		expect(admin.forms.ews.password).toBe('service');
		expect(admin.forms.authMode).toBeNull();
		expect(admin.canStart).toBe(false);
		await admin.saveSource();
		expect(mocks.saveEws).not.toHaveBeenCalled();
	});

	it('serializes EWS writes and blocks Start until the latest save succeeds', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('ews');
		await flush();
		const first = deferred<void>();
		const latest = deferred<void>();
		mocks.saveEws.mockReturnValueOnce(first.promise).mockReturnValueOnce(latest.promise);
		admin.forms.ews.password = 'service';
		admin.setAuthMode('per_user');
		const saveA = admin.saveSource();
		admin.setAuthMode('impersonation');
		addTargets(admin, 1);
		const saveB = admin.saveSource();
		expect(mocks.saveEws).toHaveBeenCalledTimes(1);
		expect(admin.canStart).toBe(false);

		first.resolve();
		await saveA;
		await flush();
		expect(mocks.saveEws).toHaveBeenNthCalledWith(2, expect.objectContaining({ authMode: 'impersonation' }));
		expect(admin.receiptFor('ews').phase).toBe('saving');
		expect(admin.canStart).toBe(false);
		await admin.startMigration();
		expect(mocks.startMigration).not.toHaveBeenCalled();

		latest.resolve();
		await saveB;
		expect(admin.receiptFor('ews').phase).toBe('saved');
		expect(admin.canStart).toBe(true);
	});

	it('does not confirm Start from a GET overlapping a failed EWS save', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('ews');
		await flush();
		admin.forms.ews.password = 'service';
		addTargets(admin, 1);
		const pending = deferred<void>();
		mocks.saveEws.mockReturnValueOnce(pending.promise);
		const save = admin.saveSource();
		const read = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(read.promise);
		const reload = admin.loadSource();
		pending.reject(statusError(503));
		await save;
		read.resolve(sourceConfigs.ews);
		await reload;
		expect(admin.canStart).toBe(false);
		await admin.loadSource();
		expect(admin.canStart).toBe(true);
	});

	it('requires the saved EWS mode and URL, including while a different draft is being saved', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('ews');
		await flush();
		admin.setAuthMode('per_user');
		addTargets(admin, 1);
		expect(admin.canStart).toBe(false);
		await admin.startMigration();
		admin.forms.ews.password = 'service';
		const saving = deferred<void>();
		mocks.saveEws.mockReturnValueOnce(saving.promise);
		const save = admin.saveSource();
		admin.setAuthMode('impersonation');
		await admin.startMigration();
		saving.resolve();
		await save;
		expect(admin.canStart).toBe(false);
		await admin.startMigration();
		expect(mocks.startMigration).not.toHaveBeenCalled();

		admin.setAuthMode('per_user');
		admin.targets[0].password = 'replacement';
		expect(admin.canStart).toBe(true);
		admin.forms.ews.url = 'https://other.test/EWS/Exchange.asmx';
		expect(admin.forms.ews.password).toBe('');
		expect(admin.targets[0].password).toBeUndefined();
		admin.targets[0].password = 'other';
		await admin.startMigration();
		expect(mocks.startMigration).not.toHaveBeenCalled();
	});

	it('does not overwrite input edited while a source read was in flight', async () => {
		const { admin, mocks } = makeHarness();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		const load = admin.loadSource('imap');
		await flush();
		admin.forms.imap.host = 'typed.while.loading';
		pending.resolve(sourceConfigs.imap);
		await load;
		expect(admin.forms.imap.host).toBe('typed.while.loading');
		expect(admin.sourceRead.phase).toBe('loaded');
	});

	it('S1: a delayed save is single-flight, shows no Saved before 2xx, and stays in its source slot', async () => {
		const { admin, mocks } = makeHarness();
		admin.forms.imap.host = 'imap.new.test';
		const pending = deferred<void>();
		mocks.saveImap.mockReturnValueOnce(pending.promise);

		const save = admin.saveSource('imap');
		// Repeated clicks for the same revision must not produce a second request.
		void admin.saveSource('imap');
		void admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenCalledTimes(1);
		expect(admin.receiptFor('imap').phase).toBe('saving');
		expect(admin.receiptFor('ews').phase).toBe('idle');

		await flush();
		expect(admin.receiptFor('imap').phase).toBe('saving');

		pending.resolve();
		await save;
		expect(admin.receiptFor('imap').phase).toBe('saved');
		expect(admin.receiptFor('imap').status).toBe(200);
		expect(admin.receiptFor('ews').phase).toBe('idle');

		// Editing one field revokes the Saved receipt for that revision.
		admin.forms.imap.host = 'imap.other.test';
		expect(admin.receiptFor('imap').phase).toBe('idle');
	});

	it('keeps M365 edits made during a save out of the post-save reload', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('m365');
		await flush();
		admin.forms.m365.clientSecret = 'fixture';
		const pending = deferred<void>();
		mocks.saveM365.mockReturnValueOnce(pending.promise);
		const save = admin.saveSource('m365');
		expect(admin.receiptFor('m365').phase).toBe('saving');
		admin.forms.m365.clientId = 'next-client';
		pending.resolve();
		await save;
		await flush();
		expect(admin.forms.m365.clientId).toBe('next-client');
		expect(admin.receiptFor('m365').phase).toBe('idle');
		expect(mocks.getSourceConfig).toHaveBeenCalledTimes(1);
	});

	it('S1: EWS and M365 save with their own payloads and keep Saved per source', async () => {
		const { admin, mocks } = makeHarness();
		admin.forms.ews.url = 'https://exchange.test/EWS/Exchange.asmx';
		admin.forms.ews.domain = 'CORP';
		admin.forms.ews.user = 'svc';
		admin.forms.ews.password = 'svc-pass';
		mocks.getSourceConfig.mockResolvedValueOnce(sourceConfigs.imap);
		await admin.saveSource('ews');
		expect(mocks.saveEws).toHaveBeenCalledWith({
			serverURL: 'https://exchange.test/EWS/Exchange.asmx',
			username: 'CORP\\svc',
			password: 'svc-pass',
			authMode: 'impersonation',
			insecureSkipVerify: false,
		});
		expect(admin.receiptFor('ews').phase).toBe('saved');
		expect(admin.receiptFor('imap').phase).toBe('idle');

		admin.switchSource('m365');
		await flush();
		admin.forms.m365.clientId = 'client-id';
		admin.forms.m365.clientSecret = 'client-secret';
		mocks.getSourceConfig.mockResolvedValueOnce({
			client_id: 'client-id',
			client_secret: '',
			tenant_id: 'tenant-after-consent',
			cloud: 'global',
		});
		await admin.saveSource('m365');
		await flush();
		expect(mocks.saveM365).toHaveBeenCalledWith({
			client_id: 'client-id',
			client_secret: 'client-secret',
			cloud: 'global',
		});
		expect(admin.receiptFor('m365').phase).toBe('saved');
		expect(admin.forms.m365.tenantId).toBe('tenant-after-consent');
	});

	it('S2: rejected saves keep safe input, never expose backend text or secrets, and a corrected retry succeeds', async () => {
		const { admin, mocks } = makeHarness();
		mocks.saveImap.mockRejectedValueOnce(statusError(400, 'Request failed (400): invalid password super-secret-backend-text'));
		admin.forms.imap.host = 'imap.rejected.test';
		await admin.saveSource('imap');
		expect(admin.receiptFor('imap').phase).toBe('rejected');
		expect(admin.receiptFor('imap').errorKey).toBe('source.rejected');
		expect(admin.receiptFor('imap').status).toBe(400);
		expect(admin.forms.imap.host).toBe('imap.rejected.test');
		const receiptJson = JSON.stringify(admin.receiptFor('imap'));
		expect(receiptJson).not.toContain('super-secret-backend-text');
		expect(receiptJson).not.toContain('invalid password');

		admin.forms.imap.host = 'imap.fixed.test';
		mocks.saveImap.mockResolvedValueOnce(undefined);
		await admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenLastCalledWith({
			host: 'imap.fixed.test',
			port: 993,
			tls_mode: 'tls',
		});
		expect(admin.receiptFor('imap').phase).toBe('saved');
	});

	it('S2: EWS blank password is rejected locally without a request and keeps safe fields for retry', async () => {
		const { admin, mocks } = makeHarness();
		admin.forms.ews.url = 'https://exchange.test/EWS/Exchange.asmx';
		admin.forms.ews.domain = 'CORP';
		admin.forms.ews.user = 'svc';
		admin.forms.ews.password = '   ';
		await admin.saveSource('ews');
		expect(mocks.saveEws).not.toHaveBeenCalled();
		expect(admin.receiptFor('ews').phase).toBe('rejected');
		expect(admin.receiptFor('ews').errorKey).toBe('source.ews_password_required');
		expect(admin.forms.ews.url).toBe('https://exchange.test/EWS/Exchange.asmx');
		expect(admin.forms.ews.domain).toBe('CORP');
		expect(admin.forms.ews.user).toBe('svc');

		admin.forms.ews.password = 'svc-pass';
		mocks.saveEws.mockResolvedValueOnce(undefined);
		await admin.saveSource('ews');
		expect(mocks.saveEws).toHaveBeenCalledTimes(1);
		expect(admin.receiptFor('ews').phase).toBe('saved');
	});

	it('S2: every source maps a 400 to rejected, keeps its inputs, and never puts secrets or backend text in the receipt', async () => {
		for (const key of ['imap', 'ews', 'm365'] as const) {
			const { admin, mocks } = makeHarness();
			let secret = '';
			if (key === 'imap') {
				admin.forms.imap.host = 'imap.rejected.test';
				mocks.saveImap.mockRejectedValueOnce(statusError(400, 'Request failed (400): invalid password imap-backend-secret'));
			} else if (key === 'ews') {
				admin.forms.ews.url = 'https://exchange.test/EWS/Exchange.asmx';
				admin.forms.ews.domain = 'CORP';
				admin.forms.ews.user = 'svc';
				admin.forms.ews.password = 'svc-secret';
				secret = 'svc-secret';
				mocks.saveEws.mockRejectedValueOnce(statusError(400, 'Request failed (400): invalid password ews-backend-secret'));
			} else {
				admin.forms.m365.clientId = 'client-id';
				admin.forms.m365.clientSecret = 'm365-secret';
				secret = 'm365-secret';
				mocks.saveM365.mockRejectedValueOnce(statusError(400, 'Request failed (400): invalid client m365-backend-secret'));
			}
			await admin.saveSource(key);
			expect(admin.receiptFor(key).phase).toBe('rejected');
			expect(admin.receiptFor(key).errorKey).toBe('source.rejected');
			expect(admin.receiptFor(key).status).toBe(400);
			const receiptJson = JSON.stringify(admin.receiptFor(key));
			expect(receiptJson).not.toContain('backend-secret');
			if (secret) expect(receiptJson).not.toContain(secret);
			if (key === 'imap') expect(admin.forms.imap.host).toBe('imap.rejected.test');
			if (key === 'ews') expect(admin.forms.ews.password).toBe('svc-secret');
			if (key === 'm365') expect(admin.forms.m365.clientSecret).toBe('m365-secret');
		}
	});

	it('S3: network, timeout and 5xx saves are unconfirmed, never Saved, and keep inputs for every source', async () => {
		const failures: Array<{ error: unknown; status: number | null }> = [
			{ error: new TypeError('Failed to fetch'), status: null },
			{ error: new Error('Request timed out'), status: null },
			{ error: statusError(503), status: 503 },
			{ error: statusError(500), status: 500 },
		];
		for (const key of ['imap', 'ews', 'm365'] as const) {
			for (const failure of failures) {
				const { admin, mocks } = makeHarness();
				if (key === 'imap') {
					admin.forms.imap.host = 'imap.unconfirmed.test';
					mocks.saveImap.mockRejectedValueOnce(failure.error);
				} else if (key === 'ews') {
					admin.forms.ews.url = 'https://exchange.test/EWS/Exchange.asmx';
					admin.forms.ews.domain = 'CORP';
					admin.forms.ews.user = 'svc';
					admin.forms.ews.password = 'svc-secret';
					mocks.saveEws.mockRejectedValueOnce(failure.error);
				} else {
					admin.forms.m365.clientId = 'client-id';
					admin.forms.m365.clientSecret = 'm365-secret';
					mocks.saveM365.mockRejectedValueOnce(failure.error);
				}
				await admin.saveSource(key);
				expect(admin.receiptFor(key).phase).toBe('unconfirmed');
				expect(admin.receiptFor(key).errorKey).toBe('source.unconfirmed');
				expect(admin.receiptFor(key).status).toBe(failure.status);
				const receiptJson = JSON.stringify(admin.receiptFor(key));
				expect(receiptJson).not.toContain('svc-secret');
				expect(receiptJson).not.toContain('m365-secret');
				if (key === 'imap') expect(admin.forms.imap.host).toBe('imap.unconfirmed.test');
				if (key === 'ews') expect(admin.forms.ews.password).toBe('svc-secret');
				if (key === 'm365') expect(admin.forms.m365.clientSecret).toBe('m365-secret');
			}
		}
	});

	it('S3: switching source while a save is in flight leaves the old receipt in its own slot; returning shows it', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValue(null);
		admin.forms.imap.host = 'imap.old.test';
		const pending = deferred<void>();
		mocks.saveImap.mockReturnValueOnce(pending.promise);
		const save = admin.saveSource('imap');
		await flush();
		admin.switchSource('ews');
		await flush();
		expect(admin.sourceKey).toBe('ews');
		expect(admin.receiptFor('ews').phase).toBe('idle');

		pending.reject(new TypeError('connection lost'));
		await save;
		expect(admin.receiptFor('ews').phase).toBe('idle');
		expect(admin.receiptFor('imap').phase).toBe('unconfirmed');

		admin.switchSource('imap');
		await flush();
		expect(admin.sourceKey).toBe('imap');
		expect(admin.forms.imap.host).toBe('imap.old.test');
		expect(admin.receiptFor('imap').phase).toBe('unconfirmed');
	});

	it('S3: a new revision supersedes an older in-flight save; late old success or failure cannot overwrite it', async () => {
		const { admin, mocks } = makeHarness();
		admin.forms.imap.host = 'imap.one.test';
		const first = deferred<void>();
		const second = deferred<void>();
		mocks.saveImap.mockImplementationOnce(() => first.promise);
		mocks.saveImap.mockImplementationOnce(() => second.promise);

		const p1 = admin.saveSource('imap');
		await flush();
		admin.forms.imap.host = 'imap.two.test';
		expect(admin.receiptFor('imap').phase).toBe('idle');
		const p2 = admin.saveSource('imap');
		expect(mocks.saveImap).toHaveBeenCalledTimes(2);
		expect(mocks.saveImap).toHaveBeenNthCalledWith(1, {
			host: 'imap.one.test',
			port: 993,
			tls_mode: 'tls',
		});
		expect(mocks.saveImap).toHaveBeenNthCalledWith(2, {
			host: 'imap.two.test',
			port: 993,
			tls_mode: 'tls',
		});

		second.resolve();
		await p2;
		expect(admin.receiptFor('imap').phase).toBe('saved');
		first.resolve();
		await p1;
		expect(admin.receiptFor('imap').phase).toBe('saved');
		expect(admin.receiptFor('imap').status).toBe(200);

		// A late rejection for a superseded revision is also ignored.
		admin.forms.imap.host = 'imap.three.test';
		const third = deferred<void>();
		const fourth = deferred<void>();
		mocks.saveImap.mockImplementationOnce(() => third.promise);
		mocks.saveImap.mockImplementationOnce(() => fourth.promise);
		const p3 = admin.saveSource('imap');
		await flush();
		admin.forms.imap.host = 'imap.four.test';
		const p4 = admin.saveSource('imap');
		fourth.resolve();
		await p4;
		expect(admin.receiptFor('imap').phase).toBe('saved');
		third.reject(statusError(400));
		await p3;
		expect(admin.receiptFor('imap').phase).toBe('saved');
		expect(admin.receiptFor('imap').status).toBe(200);
	});
});

describe('T54 M365 disconnect and recheck', () => {
	function connected() {
		const harness = makeHarness();
		harness.admin.forms.m365.tenantId = 'tenant-1';
		harness.admin.forms.m365.clientId = 'client-id';
		harness.admin.forms.m365.clientSecret = 'client-secret';
		return harness;
	}

	it('D1: DELETE failure keeps Connected/tenant and the response is never optimistic', async () => {
		const { admin, mocks } = connected();
		const pending = deferred<void>();
		mocks.deleteSource.mockReturnValueOnce(pending.promise);
		const run = admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('disconnecting');
		expect(admin.disconnectBusy).toBe(true);
		expect(admin.m365Connected).toBe(true);
		expect(admin.forms.m365.tenantId).toBe('tenant-1');

		pending.reject(statusError(500));
		await run;
		expect(admin.disconnect.phase).toBe('unconfirmed');
		expect(admin.disconnect.errorKey).toBe('disconnect.unconfirmed');
		expect(admin.m365Connected).toBe(true);
		expect(admin.forms.m365.tenantId).toBe('tenant-1');
		expect(admin.forms.m365.clientId).toBe('client-id');
		expect(admin.forms.m365.clientSecret).toBe('client-secret');

		// A 4xx denial is a rejected disconnect, still without clearing.
		mocks.deleteSource.mockRejectedValueOnce(statusError(400));
		await admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('failed');
		expect(admin.disconnect.errorKey).toBe('disconnect.rejected');
		expect(admin.m365Connected).toBe(true);
	});

	it('D1: Recheck keeps a present connection, keeps state on read failure, and clears only on 404', async () => {
		const { admin, mocks } = connected();
		mocks.deleteSource.mockRejectedValueOnce(statusError(503));
		await admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('unconfirmed');

		mocks.getSourceConfig.mockResolvedValueOnce({
			client_id: 'client-id',
			client_secret: '',
			tenant_id: 'tenant-1',
			cloud: 'global',
		});
		await admin.recheckM365();
		expect(admin.disconnect.phase).toBe('still_connected');
		expect(admin.m365Connected).toBe(true);
		expect(admin.forms.m365.tenantId).toBe('tenant-1');

		mocks.getSourceConfig.mockRejectedValueOnce(new TypeError('offline'));
		await admin.recheckM365();
		expect(admin.disconnect.phase).toBe('failed');
		expect(admin.disconnect.errorKey).toBe('disconnect.recheck_failed');
		expect(admin.m365Connected).toBe(true);
		expect(admin.forms.m365.tenantId).toBe('tenant-1');

		mocks.getSourceConfig.mockResolvedValueOnce(null);
		await admin.recheckM365();
		expect(admin.disconnect.phase).toBe('disconnected');
		expect(admin.m365Connected).toBe(false);
		expect(admin.forms.m365.tenantId).toBe('');
		expect(admin.forms.m365.clientId).toBe('');
		expect(admin.forms.m365.clientSecret).toBe('');
	});

	async function failedDisconnect() {
		const { admin, mocks } = makeHarness();
		admin.switchSource('m365');
		await flush();
		mocks.deleteSource.mockRejectedValueOnce(statusError(503));
		await admin.disconnectM365();
		return { admin, mocks };
	}

	it('keeps edits made while a disconnect recheck waits for a 404', async () => {
		const { admin, mocks } = await failedDisconnect();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		const recheck = admin.recheckM365();
		admin.forms.m365.clientId = 'next-client';
		pending.resolve(null);
		await recheck;

		expect(admin.forms.m365.clientId).toBe('next-client');
		expect(admin.disconnect).toMatchObject({ phase: 'failed', errorKey: 'disconnect.recheck_failed' });
		expect(admin.disconnectBusy).toBe(false);
		await admin.recheckM365();
		expect(admin.disconnect.phase).toBe('still_connected');
	});

	it('ignores an older recheck even if a newer M365 read confirms the same draft', async () => {
		const { admin, mocks } = await failedDisconnect();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		const recheck = admin.recheckM365();
		admin.switchSource('imap');
		admin.switchSource('m365');
		await flush();
		expect(admin.sourceRead.phase).toBe('loaded');

		pending.resolve({ ...sourceConfigs.m365, tenant_id: 'older-tenant' });
		await recheck;
		expect(admin.forms.m365.tenantId).toBe('tenant-id');
		expect(admin.disconnect.phase).toBe('failed');
	});

	it('retires a pending M365 tab read when a newer recheck confirms the connection', async () => {
		const { admin, mocks } = await failedDisconnect();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		const load = admin.loadSource();
		await admin.recheckM365();
		pending.resolve({ ...sourceConfigs.m365, tenant_id: 'older-tenant' });
		await load;

		expect(admin.forms.m365.tenantId).toBe('tenant-id');
		expect(admin.disconnect.phase).toBe('still_connected');
		expect(admin.sourceRead.phase).not.toBe('loading');
	});

	it('cannot confirm a disconnect from a recheck overlapping a save of the same draft', async () => {
		const { admin, mocks } = await failedDisconnect();
		admin.forms.m365.clientSecret = 'fixture';
		const pending = deferred<unknown>();
		const saving = deferred<void>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		mocks.saveM365.mockReturnValueOnce(saving.promise);
		const recheck = admin.recheckM365();
		const save = admin.saveSource();
		pending.resolve(null);
		await recheck;
		expect(admin.disconnect.phase).toBe('failed');
		expect(admin.forms.m365.tenantId).toBe('tenant-id');
		expect(admin.saveReceipt.phase).toBe('saving');

		mocks.getSourceConfig.mockClear();
		await admin.recheckM365();
		expect(mocks.getSourceConfig).not.toHaveBeenCalled();
		saving.resolve();
		await save;
		await flush();
		expect(admin.saveReceipt.phase).toBe('saved');
		expect(admin.m365Connected).toBe(true);
	});

	it('D1: retry DELETE clears only after the 2xx arrives', async () => {
		const { admin, mocks } = connected();
		mocks.deleteSource.mockRejectedValueOnce(new TypeError('network down'));
		await admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('unconfirmed');
		expect(admin.m365Connected).toBe(true);

		const retry = deferred<void>();
		mocks.deleteSource.mockReturnValueOnce(retry.promise);
		const run = admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('disconnecting');
		expect(admin.m365Connected).toBe(true);
		retry.resolve();
		await run;
		expect(admin.disconnect.phase).toBe('disconnected');
		expect(admin.m365Connected).toBe(false);
		expect(admin.forms.m365.tenantId).toBe('');
	});

	it('D2: a late M365 cloud recheck preserves credentials entered after switching to IMAP', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('m365');
		await flush();
		mocks.deleteSource.mockRejectedValueOnce(statusError(503));
		await admin.disconnectM365();
		const pending = deferred<unknown>();
		mocks.getSourceConfig.mockReturnValueOnce(pending.promise);
		const recheck = admin.recheckM365();
		admin.switchSource('imap');
		await flush();
		addTargets(admin, 1);
		mocks.onCredentialsCleared.mockClear();

		pending.resolve({ ...sourceConfigs.m365, cloud: 'china' });
		await recheck;
		expect(admin.forms.m365.cloud).toBe('china');
		expect(admin.sourceKey).toBe('imap');
		expect(mocks.onCredentialsCleared).not.toHaveBeenCalled();
		expect(admin.canStart).toBe(true);
	});

	it('D2: a disconnect settled while on another tab stays in the M365 slot and never touches that tab', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValue(null);
		admin.forms.imap.host = 'imap.keep.test';
		admin.forms.m365.tenantId = 'tenant-1';
		admin.forms.m365.clientId = 'client-id';
		admin.forms.m365.clientSecret = 'client-secret';

		const pending = deferred<void>();
		mocks.deleteSource.mockReturnValueOnce(pending.promise);
		const run = admin.disconnectM365();
		await flush();
		admin.switchSource('imap');
		await flush();
		expect(admin.sourceKey).toBe('imap');

		pending.reject(statusError(503));
		await run;
		// The current tab (IMAP) is untouched; M365 retains its last confirmed state.
		expect(admin.forms.imap.host).toBe('imap.keep.test');
		expect(admin.forms.m365.tenantId).toBe('tenant-1');
		expect(admin.m365Connected).toBe(true);
		expect(admin.disconnect.phase).toBe('unconfirmed');

		admin.switchSource('m365');
		await flush();
		expect(admin.disconnect.phase).toBe('unconfirmed');
		expect(admin.m365Connected).toBe(true);

		// A late success clears only M365 state, while another source is selected.
		admin.switchSource('imap');
		await flush();
		const retry = deferred<void>();
		mocks.deleteSource.mockReturnValueOnce(retry.promise);
		const second = admin.disconnectM365();
		await flush();
		admin.switchSource('ews');
		await flush();
		retry.resolve();
		await second;
		expect(admin.sourceKey).toBe('ews');
		expect(admin.forms.imap.host).toBe('imap.keep.test');
		expect(admin.forms.m365.tenantId).toBe('');
		expect(admin.m365Connected).toBe(false);
		expect(admin.disconnect.phase).toBe('disconnected');
	});
});

describe('T54 start command state machine', () => {
	it('never forwards an IMAP password to another source', async () => {
		const { admin, mocks } = makeHarness();
		admin.addTarget({ sourceEmail: 'one@test', targetEmail: 'two@test', password: 'fixture-only' });
		admin.switchSource('m365');
		mocks.startMigration.mockResolvedValueOnce(response({}, 400));
		await admin.startMigration();
		expect(mocks.startMigration.mock.calls[0][0]).toMatchObject({
			source_type: 'm365',
			targets: [{ source_email: 'one@test', target_email: 'two@test', password: '' }],
		});
		admin.switchSource('imap');
		expect(admin.canStart).toBe(false);
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
	});

	it('St1: double submit sends one POST; full 201 reports accepted ids, clears the list, and survives a failed jobs refresh', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1)]));
		await admin.refreshJobs();
		admin.forms.imap.host = 'imap.start.test';
		addTargets(admin, 3);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);

		const first = admin.startMigration();
		const second = admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		expect(admin.start.phase).toBe('submitting');
		expect(admin.canStart).toBe(false);
		expect(mocks.startMigration.mock.calls[0][0]).toMatchObject({
			source_type: 'imap',
			imap_host: 'imap.start.test',
			imap_port: 993,
			imap_ssl: true,
			targets: [
				{ source_email: 'source1@test', target_email: 'target1@test', password: 'fixture-1' },
				{ source_email: 'source2@test', target_email: 'target2@test', password: 'fixture-2' },
				{ source_email: 'source3@test', target_email: 'target3@test', password: 'fixture-3' },
			],
		});

		// The jobs refresh after acceptance fails: the receipt must remain.
		mocks.readJobs.mockRejectedValueOnce(statusError(500));
		pending.resolve(response({ status: 'pending', ids: ['11', '12', '13'] }, 201));
		await Promise.all([first, second]);

		expect(admin.lastAccepted).toEqual({ ids: ['11', '12', '13'], expected: 3, partial: false });
		expect(admin.start.phase).toBe('accepted');
		expect(admin.targets).toEqual([]);
		expect(mocks.onAcceptedAll).toHaveBeenCalledTimes(1);
		expect(admin.jobsPhase).toBe('stale');
		expect(admin.jobs).toEqual([job(1)]);
		expect(admin.lastAccepted).toEqual({ ids: ['11', '12', '13'], expected: 3, partial: false });
	});

	it('St2: a 400/409 rejection keeps the whole list, does not auto-retry, and an explicit retry can succeed', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 2);
		mocks.startMigration.mockRejectedValueOnce(statusError(400));
		await admin.startMigration();
		expect(admin.start.phase).toBe('rejected');
		expect(admin.start.errorKey).toBe('start.rejected');
		expect(admin.start.status).toBe(400);
		expect(admin.targets).toHaveLength(2);
		expect(admin.lastAccepted).toBeNull();
		expect(admin.canStart).toBe(true);
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		await flush();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);

		mocks.startMigration.mockRejectedValueOnce(statusError(409));
		await admin.startMigration();
		expect(admin.start.phase).toBe('rejected');
		expect(admin.start.status).toBe(409);
		expect(admin.targets).toHaveLength(2);

		mocks.startMigration.mockResolvedValueOnce(response({ status: 'pending', ids: ['21', '22'] }, 201));
		await admin.startMigration();
		expect(admin.start.phase).toBe('accepted');
		expect(admin.lastAccepted).toEqual({ ids: ['21', '22'], expected: 2, partial: false });
		expect(admin.targets).toEqual([]);
		expect(mocks.onAcceptedAll).toHaveBeenCalledTimes(1);
	});

	it('St3: an interrupted start is unconfirmed, blocks Start until confirmed, and Check tasks only GETs', async () => {
		const { admin, mocks } = makeHarness();
		mocks.readJobs.mockResolvedValueOnce(response([job(1)]));
		await admin.refreshJobs();
		addTargets(admin, 2);
		mocks.startMigration.mockRejectedValueOnce(new TypeError('Failed to fetch'));
		await admin.startMigration();
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.start.errorKey).toBe('start.unconfirmed');
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(2);
		expect(admin.canStart).toBe(false);
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		await flush();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);

		// Without explicit confirmation a second Start cannot fire.
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);

		// Editing the list does not silently drop the confirmation gate.
		admin.removeTarget(1);
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.canStart).toBe(false);
		expect(admin.targets).toHaveLength(1);

		const beforeChecks = mocks.readJobs.mock.calls.length;
		mocks.readJobs.mockResolvedValueOnce(response([job(1), job(22)]));
		await admin.checkTasks();
		expect(mocks.readJobs.mock.calls.length).toBe(beforeChecks + 1);
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.start.checked).toBe(true);
		expect(admin.start.foundIds).toEqual(['22']);
		expect(admin.jobs.map((row) => row.id)).toEqual([1, 22]);
		expect(admin.canStart).toBe(false);

		admin.setRetryArmed(true);
		expect(admin.canStart).toBe(true);
		mocks.startMigration.mockResolvedValueOnce(response({ status: 'pending', ids: ['31'] }, 201));
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(2);
		expect(admin.start.phase).toBe('accepted');
		expect(admin.lastAccepted).toEqual({ ids: ['31'], expected: 1, partial: false });
		expect(admin.targets).toEqual([]);
	});

	it('St3: a 503 or a malformed 2xx receipt is unconfirmed and never clears the list', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 1);

		mocks.startMigration.mockRejectedValueOnce(statusError(503));
		await admin.startMigration();
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.start.status).toBe(503);
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(1);

		admin.setRetryArmed(true);
		mocks.startMigration.mockResolvedValueOnce(response({ started: 1 }, 201));
		await admin.startMigration();
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.start.errorKey).toBe('start.receipt_invalid');
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(1);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
	});

	it.each([
		{ status: 200, ids: ['11'] },
		{ status: 202, ids: ['11'] },
		{ status: 201, ids: ['11', '12'] },
	])('St3: keeps one target unconfirmed for HTTP $status with ids $ids', async ({ status, ids }) => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 1);
		mocks.startMigration.mockResolvedValueOnce(response({ status: 'pending', ids }, status));
		await admin.startMigration();
		expect(admin.start).toMatchObject({ phase: 'unconfirmed', errorKey: 'start.receipt_invalid' });
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(1);
		expect(admin.canStart).toBe(false);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
	});

	it('St3: a task check started before a retry cannot reconcile that retry', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 1);
		mocks.startMigration.mockRejectedValue(statusError(503));
		await admin.startMigration();
		const pending = deferred<Response>();
		mocks.readJobs.mockReturnValueOnce(pending.promise);
		const firstCheck = admin.checkTasks();
		admin.setRetryArmed(true);
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(2);
		pending.resolve(response([job(77)]));
		await firstCheck;
		expect(admin.start).toMatchObject({ phase: 'unconfirmed', checked: false, checkFailed: false, foundIds: [] });
		mocks.readJobs.mockResolvedValueOnce(response([job(78)]));
		await admin.checkTasks();
		expect(admin.start).toMatchObject({ checked: true, foundIds: ['78'] });
	});

	it('St3: Check tasks reports a failed read without sending a POST, and an explicit confirmation still gates retry', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 1);
		mocks.startMigration.mockRejectedValueOnce(new Error('Request timed out'));
		await admin.startMigration();
		expect(admin.start.phase).toBe('unconfirmed');

		mocks.readJobs.mockRejectedValueOnce(new TypeError('still offline'));
		await admin.checkTasks();
		expect(admin.start.checked).toBe(false);
		expect(admin.start.checkFailed).toBe(true);
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		expect(admin.canStart).toBe(false);

		admin.setRetryArmed(true);
		expect(admin.canStart).toBe(true);
		admin.setRetryArmed(false);
		expect(admin.canStart).toBe(false);
	});

	it('St4: a partial 201 keeps the whole list and receipt, and another start needs explicit confirmation', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 3);
		mocks.startMigration.mockResolvedValueOnce(response({ status: 'pending', ids: ['11', '12'] }, 201));
		await admin.startMigration();
		expect(admin.lastAccepted).toEqual({ ids: ['11', '12'], expected: 3, partial: true });
		expect(admin.start.phase).toBe('partial');
		expect(admin.targets).toHaveLength(3);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		expect(admin.retryGate).toBe('partial');
		expect(admin.canStart).toBe(false);

		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);

		admin.setRetryArmed(true);
		expect(admin.canStart).toBe(true);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const retry = admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(2);
		// The accepted receipt is still visible while the confirmed retry waits.
		expect(admin.lastAccepted).toEqual({ ids: ['11', '12'], expected: 3, partial: true });
		expect(admin.targets).toHaveLength(3);

		pending.resolve(response({ status: 'pending', ids: ['11', '12', '13'] }, 201));
		await retry;
		expect(admin.lastAccepted).toEqual({ ids: ['11', '12', '13'], expected: 3, partial: false });
		expect(admin.start.phase).toBe('accepted');
		expect(admin.targets).toEqual([]);
		expect(mocks.onAcceptedAll).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ kind: 'returned', gate: 'partial' },
		{ kind: 'thrown', gate: 'partial' },
		{ kind: 'thrown', gate: 'unconfirmed' },
	])('requires fresh confirmation after a $kind rejection of a $gate retry', async ({ kind, gate }) => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 2);
		mocks.startMigration.mockResolvedValueOnce(response({ status: 'pending', ids: ['11'] }, gate === 'partial' ? 201 : 202));
		await admin.startMigration();
		expect(admin.retryGate).toBe(gate);
		admin.setRetryArmed(true);
		if (kind === 'returned') mocks.startMigration.mockResolvedValueOnce(response({}, 409));
		else mocks.startMigration.mockRejectedValueOnce(statusError(409));
		await admin.startMigration();

		expect(admin.start.phase).toBe('rejected');
		expect(admin.lastAccepted).toEqual(gate === 'partial' ? { ids: ['11'], expected: 2, partial: true } : null);
		expect(admin.retryGate).toBe(gate);
		expect(admin.retryArmed).toBe(false);
		expect(admin.canStart).toBe(false);
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ status: 202, ids: ['11', '12'] },
		{ status: 201, ids: ['11', '11'] },
		{ status: 201, ids: ['11'] },
	])('blocks replay after a target edit and late HTTP $status with ids $ids', async ({ status, ids }) => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 2);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const run = admin.startMigration();
		admin.removeTarget(1);
		pending.resolve(response({ status: 'pending', ids }, status));
		await run;

		expect(admin.start).toMatchObject({ phase: 'unconfirmed', expected: 2 });
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(1);
		expect(admin.retryGate).toBe('unconfirmed');
		expect(admin.canStart).toBe(false);
		expect(mocks.readJobs).toHaveBeenCalledOnce();
		await admin.startMigration();
		expect(mocks.startMigration).toHaveBeenCalledOnce();
	});

	it('St5: editing the target list while Start waits discards the late 201 receipt and keeps the new list', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 2);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const run = admin.startMigration();
		await flush();
		admin.removeTarget(0);
		expect(admin.targets).toHaveLength(1);

		pending.resolve(response({ status: 'pending', ids: ['11', '12'] }, 201));
		await run;
		expect(admin.lastAccepted).toBeNull();
		expect(admin.start.phase).toBe('idle');
		expect(admin.targets).toHaveLength(1);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
		// The accepted work is still made visible by a GET refresh.
		expect(mocks.readJobs.mock.calls.length).toBeGreaterThan(0);
	});

	it('St5: switching source while Start waits isolates the late response and does not clear the list', async () => {
		const { admin, mocks } = makeHarness();
		mocks.getSourceConfig.mockResolvedValue(null);
		addTargets(admin, 2);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const run = admin.startMigration();
		await flush();
		admin.switchSource('ews');
		await flush();

		pending.resolve(response({ status: 'pending', ids: ['11', '12'] }, 201));
		await run;
		expect(admin.sourceKey).toBe('ews');
		expect(admin.lastAccepted).toBeNull();
		expect(admin.start.phase).toBe('idle');
		expect(admin.targets).toHaveLength(2);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
	});

	it('St5: a tenant-only M365 reload retires a pending Start receipt without clearing targets', async () => {
		const { admin, mocks } = makeHarness();
		admin.switchSource('m365');
		await flush();
		admin.addTarget({ sourceEmail: 'source@test', targetEmail: 'target@test' });
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const run = admin.startMigration();
		mocks.getSourceConfig.mockResolvedValueOnce({ ...sourceConfigs.m365, tenant_id: 'next-tenant' });
		await admin.loadSource();
		expect(admin.forms.m365.tenantId).toBe('next-tenant');

		pending.resolve(response({ status: 'pending', ids: ['11'] }, 201));
		await run;
		expect(admin.start.phase).toBe('idle');
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(1);
		expect(mocks.onAcceptedAll).not.toHaveBeenCalled();
		expect(mocks.readJobs).toHaveBeenCalledOnce();
	});

	it('St5: changing source settings while Start waits discards a late rejection and does not bind its receipt to the new draft', async () => {
		const { admin, mocks } = makeHarness();
		addTargets(admin, 2);
		const pending = deferred<Response>();
		mocks.startMigration.mockReturnValueOnce(pending.promise);
		const run = admin.startMigration();
		await flush();
		admin.forms.imap.host = 'imap.changed.test';

		pending.reject(statusError(400));
		await run;
		expect(admin.start.phase).toBe('idle');
		expect(admin.start.errorKey).toBeNull();
		expect(admin.lastAccepted).toBeNull();
		expect(admin.targets).toHaveLength(2);
		expect(admin.canStart).toBe(false);
		expect(mocks.startMigration).toHaveBeenCalledTimes(1);
	});

	it('treats external/transport AbortError as recoverable instead of wedging busy states', async () => {
		const { admin, mocks } = makeHarness();
		const abortErr = () => Object.assign(new Error('timeout'), { name: 'AbortError' });

		mocks.getSourceConfig.mockRejectedValueOnce(abortErr());
		await admin.loadSource('imap');
		expect(admin.sourceRead.phase).toBe('error');

		admin.forms.imap.host = 'imap.abort.test';
		mocks.saveImap.mockRejectedValueOnce(abortErr());
		await admin.saveSource('imap');
		expect(admin.receiptFor('imap').phase).toBe('unconfirmed');

		mocks.deleteSource.mockRejectedValueOnce(abortErr());
		await admin.disconnectM365();
		expect(admin.disconnect.phase).toBe('unconfirmed');
		expect(admin.disconnectBusy).toBe(false);

		mocks.getSourceConfig.mockRejectedValueOnce(abortErr());
		await admin.recheckM365();
		expect(admin.disconnect.phase).toBe('failed');
		expect(admin.disconnectBusy).toBe(false);

		addTargets(admin, 1);
		mocks.startMigration.mockRejectedValueOnce(abortErr());
		await admin.startMigration();
		expect(admin.start.phase).toBe('unconfirmed');
		expect(admin.retryGate).toBe('unconfirmed');

		mocks.readJobs.mockRejectedValueOnce(abortErr());
		expect(await admin.refreshJobs()).not.toBe('ignored');
		expect(admin.jobsPhase).toBe('error');
	});

	it('fences context edits during res.json() and keeps unconfirmed gate for non-4xx failures', async () => {
		// (a) Target edit during res.json() on OK response: discards receipt and refreshes jobs
		{
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			const jsonCtrl = deferred<unknown>();
			mocks.startMigration.mockResolvedValueOnce({ ok: true, status: 201, json: () => jsonCtrl.promise } as Response);
			const run = admin.startMigration();
			await flush();
			admin.addTarget({ sourceEmail: 'extra@test', targetEmail: 'extra@test' });
			jsonCtrl.resolve({ status: 'pending', ids: ['77'] });
			await run;
			expect(admin.start.phase).toBe('idle');
			expect(admin.lastAccepted).toBeNull();
			expect(admin.targets).toHaveLength(2);
			expect(mocks.readJobs).toHaveBeenCalledTimes(1);
		}
		// (b) Target edit + thrown 503: keeps unconfirmed gate and refreshes jobs
		{
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			const pending = deferred<Response>();
			mocks.startMigration.mockReturnValueOnce(pending.promise);
			const run = admin.startMigration();
			await flush();
			admin.addTarget({ sourceEmail: 'extra@test', targetEmail: 'extra@test' });
			pending.reject(statusError(503));
			await run;
			expect(admin.start.phase).toBe('unconfirmed');
			expect(admin.retryGate).toBe('unconfirmed');
			expect(mocks.readJobs).toHaveBeenCalledTimes(1);
		}
		// (c) Target edit + thrown 400: discards cleanly
		{
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			const pending = deferred<Response>();
			mocks.startMigration.mockReturnValueOnce(pending.promise);
			const run = admin.startMigration();
			await flush();
			admin.addTarget({ sourceEmail: 'extra@test', targetEmail: 'extra@test' });
			pending.reject(statusError(400));
			await run;
			expect(admin.start.phase).toBe('idle');
			expect(admin.retryGate).toBe('none');
		}
		// (d) Target edit during res.json() on returned 502: keeps unconfirmed gate and refreshes jobs
		{
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			const jsonCtrl = deferred<unknown>();
			mocks.startMigration.mockResolvedValueOnce({ ok: false, status: 502, json: () => jsonCtrl.promise } as Response);
			const run = admin.startMigration();
			await flush();
			admin.addTarget({ sourceEmail: 'extra@test', targetEmail: 'extra@test' });
			jsonCtrl.resolve({});
			await run;
			expect(admin.start.phase).toBe('unconfirmed');
			expect(admin.retryGate).toBe('unconfirmed');
			expect(mocks.readJobs).toHaveBeenCalledTimes(1);
		}
	});

	it('classifies context-matching non-OK Responses and 408/429 failures accurately', async () => {
		for (const status of [400, 409]) {
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			mocks.startMigration.mockResolvedValueOnce({ ok: false, status, json: async () => ({}) } as Response);
			await admin.startMigration();
			expect(admin.start.phase).toBe('rejected');
			expect(admin.start.errorKey).toBe('start.rejected');
			expect(admin.retryGate).toBe('none');
		}
		for (const status of [502, 503, 408, 429]) {
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			mocks.startMigration.mockResolvedValueOnce({ ok: false, status, json: async () => ({}) } as Response);
			await admin.startMigration();
			expect(admin.start.phase).toBe('unconfirmed');
			expect(admin.start.errorKey).toBe('start.unconfirmed');
			expect(admin.retryGate).toBe('unconfirmed');
		}
		for (const status of [408, 429]) {
			const { admin, mocks } = makeHarness();
			addTargets(admin, 1);
			mocks.startMigration.mockRejectedValueOnce(statusError(status));
			await admin.startMigration();
			expect(admin.start.phase).toBe('unconfirmed');
			expect(admin.start.errorKey).toBe('start.unconfirmed');
			expect(admin.retryGate).toBe('unconfirmed');
		}
	});
});
