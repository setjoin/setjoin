import { describe, expect, it } from 'vitest';
import { createContractBridge } from './backgroundWorkHarness';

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

	it('refuses malformed parameters before applying any statement', async () => {
		const bridge = createContractBridge();
		const malformed = { sql: 'INSERT INTO other (value) VALUES (?)', params: {} as unknown[] };
		await expect(bridge.transactionBatch!('mail', [page, malformed], budget)).rejects.toThrow('invalid-params');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it.each([NaN, Infinity, 1.5])('rejects invalid limits %s before mutation', async (limit) => {
		const bridge = createContractBridge();
		await expect(bridge.transactionBatch!('mail', [page], { ...budget, maxStatements: limit })).rejects.toThrow('invalid-budget');
		await expect(bridge.transactionBatch!('mail', [page], { ...budget, maxParamBytes: limit })).rejects.toThrow('invalid-budget');
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
	});

	it('refuses schema changes before the first write and requires managed mail migration', async () => {
		const bridge = createContractBridge();
		const ddl = 'CREATE TABLE IF NOT EXISTS extra (id INTEGER)';
		await expect(bridge.transactionBatch!('mail', [page, { sql: ddl }], budget)).rejects.toThrow('schema-ddl');
		await expect(bridge.execSchemaInit!('mail', ddl)).rejects.toThrow('managed-store');
		expect(bridge.log.map(entry => entry.disposition)).toEqual(['refused', 'refused']);
		expect(bridge.table('mail', 'meta_mail')).toEqual([]);
		expect(bridge.table('mail', '__ddl')).toEqual([]);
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
