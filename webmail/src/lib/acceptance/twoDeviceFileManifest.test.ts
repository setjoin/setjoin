// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	compareTwoDeviceFileManifests as compare,
	type FileManifest,
	type FileManifestEntry,
	type WindowsFileManifest,
} from './twoDeviceFileManifest';

const original = {
	fileId: 'report', path: 'Docs/report.txt', sizeBytes: 12, sha256: 'a'.repeat(64),
	deleted: false, conflictOf: null, restoreHistory: ['v2', 'v4'],
} as const satisfies FileManifestEntry;
const copy = {
	...original, fileId: 'copy', path: 'Docs/report (conflict win-b 2024-06-15).txt',
	conflictOf: original.fileId, sha256: 'b'.repeat(64),
};
const tombstone = {
	...original, deleted: true, sizeBytes: null, sha256: null,
} as const satisfies FileManifestEntry;
const gateway: FileManifest = {
	runId: 'offline-2024-06-15', accountId: 'synthetic', spaceId: 'isolated', buildId: 'gateway-3',
	unexpectedDeletion: false, files: [original],
};
const a: WindowsFileManifest = {
	...gateway, deviceId: 'win-a', buildId: 'client-7', unconfirmedQueueLoss: false,
};
const b: WindowsFileManifest = { ...a, deviceId: 'win-b' };

describe('F07 synthetic Windows file inventories', () => {
	it('matches Windows path keys and hex case independent of order, keeping conflict copies visible', () => {
		const variant = { ...original, path: 'DOCS\\report.TXT', sha256: original.sha256.toUpperCase() };
		const result = compare(
			{ ...a, files: [original, copy] },
			{ ...b, files: [copy, variant] },
			{ ...gateway, files: [copy, original] },
		);
		expect(result).toMatchObject({
			comparison: 'matching', labStatus: 'pending', gatewayMissing: false, stops: [],
			files: [
				{ fileId: 'copy', conflictCopy: true, differences: [], missingFrom: [] },
				{ fileId: 'report', conflictCopy: false, differences: [], deviceB: variant },
			],
		});
	});

	it('stops before returning file data when either device inventory is absent', () => {
		const missing = null as unknown as WindowsFileManifest;
		for (const result of [compare(missing, b, gateway), compare(a, missing, gateway)]) {
			expect(result).toMatchObject({ comparison: 'stopped', stops: ['invalid-manifest'], files: [] });
		}
	});

	it('keeps an absent gateway distinct from a supplied empty inventory', () => {
		expect(compare(a, b)).toMatchObject({
			comparison: 'incomplete', gatewayMissing: true, labStatus: 'pending',
			files: [{ gateway: null, missingFrom: [] }],
		});
		expect(compare(a, b, { ...gateway, files: [] })).toMatchObject({
			comparison: 'different', gatewayMissing: false, files: [{ missingFrom: ['gateway'] }],
		});
		expect(compare({ ...a, files: [] }, { ...b, files: [] }, { ...gateway, files: [] }))
			.toMatchObject({ comparison: 'incomplete', labStatus: 'pending' });
	});

	it('compares both clients and gateway by identity after rename and concurrent edits', () => {
		const renamed = { ...original, path: 'Docs/final.txt', sizeBytes: 0 };
		const edited = { ...original, sha256: 'c'.repeat(64), restoreHistory: ['v4', 'v2'] };
		const result = compare(a, { ...b, files: [renamed] }, { ...gateway, files: [edited] });
		expect(result).toMatchObject({
			comparison: 'different', labStatus: 'pending',
			files: [{
				deviceA: original, deviceB: renamed, gateway: edited, missingFrom: [],
				differences: ['path', 'sizeBytes', 'sha256', 'restoreHistory'],
			}],
		});
	});

	it('detects equal-size changes even when both devices agree', () => {
		const changed = { ...original, sha256: 'd'.repeat(64) };
		expect(compare(a, b, { ...gateway, files: [changed] }).files[0].differences).toEqual(['sha256']);
	});

	it('reports missing copies on either side and compares explicit conflict parent IDs', () => {
		const local = { ...original, fileId: 'local', path: 'new.txt' };
		const result = compare(
			{ ...a, files: [copy, local] }, b,
			{ ...gateway, files: [original, { ...copy, conflictOf: null }] },
		);
		expect(result.files).toMatchObject([
			{ fileId: 'copy', missingFrom: ['deviceB'], differences: ['conflictOf'], conflictCopy: true },
			{ fileId: 'local', missingFrom: ['deviceB', 'gateway'], differences: [] },
			{ fileId: 'report', missingFrom: ['deviceA'], differences: [] },
		]);
	});

	it('flags a replacement at the same path even with identical bytes and no gateway', () => {
		const result = compare(a, { ...b, files: [{ ...original, fileId: 'replacement' }] });
		expect(result.comparison).toBe('different');
		expect(result.files).toMatchObject([
			{ fileId: 'replacement', missingFrom: ['deviceA'], differences: ['identity'] },
			{ fileId: 'report', missingFrom: ['deviceB'], differences: ['identity'] },
		]);
	});

	it('stops on deletion divergence and preserves the observations for review', () => {
		expect(compare(a, { ...b, files: [tombstone] }, gateway)).toMatchObject({
			comparison: 'stopped', stops: ['deletion-mismatch'], labStatus: 'pending',
			files: [{ differences: ['deleted'], missingFrom: [], deviceB: tombstone }],
		});
	});

	it('allows a new identity to reuse an agreed tombstone path', () => {
		const files = [tombstone, { ...original, fileId: 'replacement' }];
		expect(compare({ ...a, files }, { ...b, files }, { ...gateway, files }).comparison).toBe('matching');
	});

	it.each([
		{ change: { accountId: 'other' }, reason: 'scope-mismatch' },
		{ change: { spaceId: 'other' }, reason: 'scope-mismatch' },
		{ change: { runId: 'other' }, reason: 'scope-mismatch' },
		{ change: { deviceId: a.deviceId }, reason: 'same-device' },
		{ change: { buildId: 'client-8' }, reason: 'build-mismatch' },
		{ change: { unexpectedDeletion: true }, reason: 'unexpected-deletion' },
		{ change: { unconfirmedQueueLoss: true }, reason: 'unconfirmed-queue-loss' },
	])('stops before returning file data for $change', ({ change, reason }) => {
		expect(compare(a, { ...b, ...change }, gateway)).toMatchObject({
			comparison: 'stopped', stops: [reason], files: [], labStatus: 'pending',
		});
	});

	it('also fences the gateway account', () => {
		expect(compare(a, b, { ...gateway, accountId: 'other' })).toMatchObject({
			comparison: 'stopped', stops: ['scope-mismatch'], files: [],
		});
	});

	it('rejects duplicate IDs and Windows path collisions without overwriting evidence', () => {
		const duplicate = { ...original, path: 'other.txt' };
		const collision = { ...copy, path: 'docs\\REPORT.txt' };
		expect(compare({ ...a, files: [original, duplicate] }, b).stops).toEqual(['duplicate-id']);
		expect(compare(a, b, { ...gateway, files: [original, collision] }).stops).toEqual(['duplicate-path']);
	});

	it.each(['ancestor first', 'descendant first'])('rejects a live file used as a directory (%s)', order => {
		const ancestor = { ...original, fileId: 'ancestor', path: 'Team/Docs' };
		const descendant = { ...original, path: 'team\\DOCS\\archive/report.txt' };
		const files = order === 'ancestor first' ? [ancestor, descendant] : [descendant, ancestor];
		expect(compare({ ...a, files }, { ...b, files }, { ...gateway, files })).toMatchObject({
			comparison: 'stopped', stops: ['duplicate-path'], files: [], labStatus: 'pending',
		});
	});

	it('allows a tombstoned ancestor and a live file sharing only a text prefix', () => {
		const files = [
			original,
			{ ...tombstone, fileId: 'former', path: 'DOCS' },
			{ ...original, fileId: 'prefix', path: 'Doc' },
		];
		expect(compare({ ...a, files }, { ...b, files }, { ...gateway, files }).comparison).toBe('matching');
	});

	it('checks file ancestors separately in each inventory', () => {
		const ancestor = { ...original, fileId: 'ancestor', path: 'DOCS' };
		expect(compare(a, b, { ...gateway, files: [ancestor] })).toMatchObject({
			comparison: 'different', stops: [],
		});
		expect(compare(a, b, { ...gateway, files: [ancestor, original] })).toMatchObject({
			comparison: 'stopped', stops: ['duplicate-path'], files: [],
		});
	});

	it.each([
		{ path: '../outside' }, { path: 'C:\\outside' }, { path: '\\\\server\\share' },
		{ path: 'Docs//file' }, { path: 'Docs/NUL.txt' }, { path: 'name.' }, { path: 'bad\nname' },
		{ sizeBytes: -1 }, { sizeBytes: 0.5 }, { sizeBytes: Number.MAX_SAFE_INTEGER + 1 },
		{ sha256: 'f'.repeat(63) }, { sha256: 'z'.repeat(64) },
		{ fileId: '' }, { conflictOf: original.fileId }, { restoreHistory: [''] },
	])('rejects malformed evidence %o', (change) => {
		expect(compare(a, { ...b, files: [{ ...original, ...change }] }, gateway)).toMatchObject({
			comparison: 'stopped', stops: ['invalid-manifest'], files: [],
		});
	});

	it('freezes the entire report without retaining or freezing caller-owned objects', () => {
		const entry = { ...original, path: 'Docs/report.txt', restoreHistory: ['v2', 'v4'] };
		const result = compare({ ...a, files: [entry] }, b, gateway);
		const row = result.files[0];
		entry.path = 'later.txt';
		entry.restoreHistory.reverse();
		expect(row.deviceA).toEqual(original);
		for (const value of [
			result, result.stops, result.files, row, row.differences, row.missingFrom,
			row.deviceA, row.deviceA?.restoreHistory, row.deviceB, row.gateway,
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
