import { describe, expect, it } from 'vitest';
import { MAIL_SCHEMA_VERSION } from '$lib/offline/migrations';
import {
	auditConsumerParity, auditE5CrossedNetworkAttachment, auditE5GroupAnnouncer, auditE5NeverUnknown, auditE5SaveAllPartial,
	auditE5TransferTerminals, auditTransferLifecycle, createContractBridge,
} from './backgroundWorkHarness';

it('requires a result for a committed read even when the projection is idle', () => {
	const projected = { kind: 'idle' } as const;
	expect(auditConsumerParity([
		{ readKind: 'unknown', projected },
		{ readKind: 'committed', resultState: 'complete', projected },
	]).ok).toBe(true);
	expect(auditConsumerParity([{ readKind: 'committed', projected }])).toMatchObject({
		ok: false, cause: expect.stringContaining('projection-disagreement-0'),
	});
});

it('rejects a Save All summary reporting partial progress as complete despite a passing flag', () => {
	const summary = { total: 2, completed: 1, failed: 1, cancelled: 0, expired: 0, allComplete: false, indeterminate: true };
	const valid = { summary, partialNotSuccess: true, unknownSizesIndeterminate: true };
	expect(auditE5SaveAllPartial(valid).ok).toBe(true);
	for (const change of [
		{},
		{ failed: 0 },
		{ completed: 2 },
		{ completed: 2, failed: 0, cancelled: 1 },
		{ completed: 2, failed: 0, expired: 1 },
	]) {
		expect(auditE5SaveAllPartial({ ...valid, summary: { ...summary, ...change, allComplete: true } })).toMatchObject({
			ok: false, cause: expect.stringContaining('partial-reported-success'),
		});
	}
});

it('rejects impossible Save All counts even when the success flags agree', () => {
	const summary = { total: 2, completed: 1, failed: 0, cancelled: 0, expired: 0, allComplete: false, indeterminate: true };
	const audit = { partialNotSuccess: true, unknownSizesIndeterminate: true };
	expect(auditE5SaveAllPartial({ ...audit, summary }).ok).toBe(true);
	for (const change of [
		{ total: Infinity, completed: Infinity, allComplete: true },
		{ completed: 3 },
		{ failed: 1, cancelled: 1 },
		{ failed: -1 },
		{ cancelled: 0.5 },
		{ expired: NaN },
	]) {
		expect(auditE5SaveAllPartial({ ...audit, summary: { ...summary, ...change } })).toMatchObject({
			ok: false, cause: expect.stringContaining('invalid-count'),
		});
	}
});

it('requires distinct nonblank freshness labels after trimming', () => {
	const valid = { neverSyncedKey: 'never', unknownKey: 'unknown', unknownProjectedIdle: true, committedPairsAgree: true };
	expect(auditE5NeverUnknown(valid).ok).toBe(true);
	for (const unknownKey of [' ', ' never\t']) {
		expect(auditE5NeverUnknown({ ...valid, unknownKey })).toMatchObject({
			ok: false, cause: expect.stringContaining('freshness-keys-collapsed'),
		});
	}
});

describe('transfer terminal audit', () => {
	const valid = {
		expiredKey: 'expired',
		unavailableKey: 'unavailable',
		verificationFailedKey: 'verificationFailed',
		expiredOffersAuthorizedRestart: true,
		unavailableOffersNoRetry: true,
		verificationFailedOffersNoOpenSave: true,
		pauseReasonKeyCount: 2,
		pauseReasonKeyDistinct: true,
	};

	it('requires distinct nonblank labels even when the available actions are correct', () => {
		expect(auditE5TransferTerminals(valid).ok).toBe(true);
		expect(auditE5TransferTerminals({ ...valid, expiredKey: ' expired ' }).ok).toBe(true);
		for (const change of [
			{ expiredKey: valid.unavailableKey },
			{ verificationFailedKey: valid.expiredKey },
			{ unavailableKey: valid.verificationFailedKey },
			{ expiredKey: ' unavailable\t' },
			{ unavailableKey: ' failed', verificationFailedKey: 'failed ' },
			{ verificationFailedKey: ' ' },
		]) {
			expect(auditE5TransferTerminals({ ...valid, ...change })).toMatchObject({
				ok: false, cause: expect.stringContaining('terminal-keys-invalid'),
			});
		}
	});

	it.each([-1, 0, 1.5, NaN, Infinity])('rejects an invalid pause reason count %s', (pauseReasonKeyCount) => {
		expect(auditE5TransferTerminals({ ...valid, pauseReasonKeyCount })).toMatchObject({
			ok: false, cause: expect.stringContaining('pause-reasons-collapsed'),
		});
	});
});

it('rejects duplicate announcements even for a single changed child and rejects invalid counts', () => {
	const valid = { announcementCount: 1, changedChildren: 1, intraBandChunkAnnounced: false, phaseChangeAnnounced: true };
	expect(auditE5GroupAnnouncer(valid).ok).toBe(true);
	expect(auditE5GroupAnnouncer({ ...valid, announcementCount: 2 })).toMatchObject({
		ok: false, cause: expect.stringContaining('burst-announcements'),
	});
	for (const count of [-1, 0.5, NaN, Infinity]) {
		expect(auditE5GroupAnnouncer({ ...valid, announcementCount: count }).ok).toBe(false);
		expect(auditE5GroupAnnouncer({ ...valid, changedChildren: count }).ok).toBe(false);
	}
});

it('requires a whole count of at least four explained network and attachment combinations', () => {
	const valid = { combinationsExplained: 4, promisedTotalDisablement: false, scopedControlsKeptSeparate: true };
	expect(auditE5CrossedNetworkAttachment(valid).ok).toBe(true);
	for (const combinationsExplained of [3, 4.5, NaN, Infinity]) {
		expect(auditE5CrossedNetworkAttachment({ ...valid, combinationsExplained })).toMatchObject({
			ok: false, cause: expect.stringContaining('positive-oracle-missing'),
		});
	}
});

it.each(['HTTP', 'HtTpS'])('rejects a persisted transfer URL with scheme %s without copying it into the receipt', (scheme) => {
	const url = scheme + '://mail.example.net/transfer';
	const verdict = auditTransferLifecycle({
		outcomes: [],
		persistedTexts: [JSON.stringify({ url })],
		redirectRejectedWithoutFollow: true,
		restartRemintedUnderCurrentAuthorization: true,
		accountChangePurgedWithoutReuse: true,
		revocationCleanupPausedAdmission: true,
		confirmedPurgedHiddenPreservedStaleIgnored: true,
		criticalScopesBalanced: true,
	});
	expect(verdict.ok).toBe(false);
	expect(verdict.cause).toContain('prohibited-bearer-or-url-retained');
	expect(JSON.stringify(verdict)).not.toContain(url);
});

const sql = 'INSERT INTO meta_mail (key, value) VALUES (?, ?)';
const page = { sql, params: ['page', 'é'] };
const cursor = { sql, params: ['cursor', 'next'] };
const budget = { maxStatements: 2, maxParamBytes: 1024 };

describe('native contract bridge', () => {
	it('counts aggregate UTF-8 bytes, admitting the exact limit only', async () => {
		const bridge = createContractBridge();
		const batch = [page, cursor];
		const bytes = new TextEncoder().encode(batch.map(s => s.sql + JSON.stringify(s.params)).join('')).length;
		await expect(bridge.transactionBatch!('mail', batch, { ...budget, maxParamBytes: bytes - 1 }))
			.rejects.toThrow('too-many-bytes');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
		expect(bridge.log).toEqual([{ entry: 'transactionBatch', appKey: 'mail', disposition: 'refused', reason: 'too-many-bytes' }]);
		await expect(bridge.transactionBatch!('mail', batch, { ...budget, maxParamBytes: bytes })).resolves.toBe(2);
		expect(bridge.table('mail', 'meta_mail')).toEqual([{ key: 'page', value: 'é' }, { key: 'cursor', value: 'next' }]);
	});

	it('commits only the parameters counted against the byte budget', async () => {
		const bridge = createContractBridge();
		let reads = 0;
		const batch: (typeof page)[] = [{
			sql,
			get params() {
				batch.push(page);
				return ++reads === 1 ? cursor.params : ['cursor', 'x'.repeat(budget.maxParamBytes)];
			},
		}];
		await expect(bridge.transactionBatch!('mail', batch, { ...budget, maxStatements: 1 })).resolves.toBe(1);
		expect(bridge.table('mail', 'meta_mail')).toEqual([{ key: 'cursor', value: 'next' }]);
	});

	it('refuses a batch emptied while reading the budget', async () => {
		const bridge = createContractBridge();
		const batch = [page];
		const limits = {
			maxStatements: 1,
			get maxParamBytes() {
				batch.length = 0;
				return budget.maxParamBytes;
			},
		};
		await expect(bridge.transactionBatch!('mail', batch, limits)).rejects.toThrow('empty-batch');
		expect(bridge.log).toEqual([{ entry: 'transactionBatch', appKey: 'mail', disposition: 'refused', reason: 'empty-batch' }]);
	});

	it('refuses an over-limit copy before committing any statement', async () => {
		const bridge = createContractBridge();
		const batch = Object.assign([page], { slice: () => [page, cursor] });
		await expect(bridge.transactionBatch!('mail', batch, { ...budget, maxStatements: 1 })).rejects.toThrow('too-many-statements');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it('keeps the original byte limit while reading parameters', async () => {
		const bridge = createContractBridge();
		const limits = { ...budget, maxParamBytes: 1 };
		const statement = {
			sql,
			get params() {
				limits.maxParamBytes = budget.maxParamBytes;
				return page.params;
			},
		};
		await expect(bridge.transactionBatch!('mail', [statement], limits)).rejects.toThrow('too-many-bytes');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it.each([null, {}, { toJSON: () => [] }])('refuses malformed parameters before applying any statement (%j)', async (params) => {
		const bridge = createContractBridge();
		const malformed = { sql: 'INSERT INTO other (value) VALUES (?)', params: params as unknown as unknown[] };
		await expect(bridge.transactionBatch!('mail', [page, malformed], budget)).rejects.toThrow('invalid-params');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it.each([NaN, Infinity, 1.5])('rejects invalid limits %s before mutation', async (limit) => {
		const bridge = createContractBridge();
		await expect(bridge.transactionBatch!('mail', [page], { ...budget, maxStatements: limit })).rejects.toThrow('invalid-budget');
		await expect(bridge.transactionBatch!('mail', [page], { ...budget, maxParamBytes: limit })).rejects.toThrow('invalid-budget');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it.each(['ANALYZE', 'REINDEX', 'INVALID'])('refuses %s before committing a preceding write', async (statement) => {
		const bridge = createContractBridge();
		await expect(bridge.transactionBatch!('mail', [page, { sql: statement }], budget)).rejects.toThrow('forbidden-keyword');
		expect(bridge.log).toEqual([{ entry: 'transactionBatch', appKey: 'mail', disposition: 'refused', reason: 'forbidden-keyword' }]);
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it('refuses writes through the query entry point', async () => {
		const bridge = createContractBridge();
		await expect(bridge.query('mail', sql, page.params)).rejects.toThrow('forbidden-keyword');
		expect(bridge.log).toEqual([{ entry: 'query', appKey: 'mail', disposition: 'refused', reason: 'forbidden-keyword' }]);
	});

	it('refuses schema changes before the first write and requires managed mail migration', async () => {
		const bridge = createContractBridge();
		const ddl = 'CREATE TABLE IF NOT EXISTS extra (id INTEGER)';
		await expect(bridge.transactionBatch!('mail', [page, { sql: ddl }], budget)).rejects.toThrow('schema-ddl');
		await expect(bridge.exec('mail', ddl)).rejects.toThrow('schema-ddl');
		await expect(bridge.query('mail', ddl)).rejects.toThrow('schema-ddl');
		await expect(bridge.execSchemaInit!('mail', ddl)).rejects.toThrow('managed-store');
		expect(bridge.log.map(entry => entry.disposition)).toEqual(['refused', 'refused', 'refused', 'refused']);
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
		expect(bridge.table('mail', '__ddl')).toEqual([]);
	});

	it('never applies the bundled mail migration to an authorized drive store', async () => {
		const bridge = createContractBridge({ authorizedAppKeys: ['mail', 'drive'] });
		await expect(bridge.migrateStore!('drive', MAIL_SCHEMA_VERSION)).rejects.toThrow('unmanaged-store');
		expect(bridge.table('drive', 'meta_mail')).toEqual([]);
		expect(bridge.table('drive', '__ddl')).toEqual([]);
	});

	it.each([
		[' ; ', 'empty-statement'],
		['; PRAGMA user_version', 'forbidden-keyword'],
		['; INVALID', 'forbidden-keyword'],
		['; ABORT', 'transaction-control'],
	])('refuses invalid drive initialization before applying DDL or consuming the one shot (%s)', async (suffix, reason) => {
		const bridge = createContractBridge({ authorizedAppKeys: ['drive'] });
		const ddl = 'CREATE TABLE IF NOT EXISTS extra (id INTEGER)';
		await bridge.open('drive');
		const batch = reason === 'empty-statement' ? suffix : ddl + suffix;
		await expect(bridge.execSchemaInit!('drive', batch)).rejects.toThrow(reason);
		expect(bridge.log).toEqual([{ entry: 'execSchemaInit', appKey: 'drive', disposition: 'refused', reason }]);
		expect(bridge.table('drive', '__ddl')).toEqual([]);
		await expect(bridge.execSchemaInit!('drive', ddl)).resolves.toBe(0);
		expect(bridge.table('drive', '__ddl')).toEqual([{ name: 'extra', sql: ddl }]);
	});

	it('allows one schema initialization per drive store even after a wipe and reopen', async () => {
		const bridge = createContractBridge({ authorizedAppKeys: ['drive'] });
		const ddl = 'CREATE TABLE IF NOT EXISTS extra (id INTEGER)';
		await bridge.open('drive');
		await bridge.execSchemaInit!('drive', ddl);
		await expect(bridge.execSchemaInit!('drive', ddl)).rejects.toThrow('one-shot-consumed');
		await bridge.wipe('drive');
		await bridge.open('drive');
		await expect(bridge.execSchemaInit!('drive', ddl)).resolves.toBe(0);
		expect(bridge.table('drive', '__ddl')).toEqual([{ name: 'extra', sql: ddl }]);
	});

	it('records a crash without an admission or a partial page', async () => {
		const bridge = createContractBridge({ fault: { crashBatchAtStatement: 1 } });
		await expect(bridge.transactionBatch!('mail', [page, cursor], budget)).rejects.toThrow('crashed before commit');
		expect(bridge.log).toEqual([{ entry: 'transactionBatch', appKey: 'mail', disposition: 'crashed', statementCount: 2 }]);
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it('binds exec parameters and returns detached query rows', async () => {
		const bridge = createContractBridge();
		await bridge.exec('mail', sql, cursor.params);
		const rows = await bridge.query('mail', 'SELECT * FROM meta_mail WHERE key = ?', ['cursor']);
		expect(rows).toEqual([{ key: 'cursor', value: 'next' }]);
		rows[0].value = 'changed';
		expect(bridge.table('mail', 'meta_mail')).toEqual([{ key: 'cursor', value: 'next' }]);
	});
});
