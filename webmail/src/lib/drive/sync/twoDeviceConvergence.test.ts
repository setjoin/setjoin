import { describe, expect, it } from 'vitest';
import {
	canonicalManifest,
	simulateTwoDevices,
	verifyTwoDeviceConvergence,
	type DeviceFile,
	type DeviceStep,
} from './twoDeviceConvergence.js';

const report: DeviceFile = {
	nodeId: 1, relPath: 'Docs/Report.docx', version: 1, tombstone: false,
	contentSha256: 'a'.repeat(64), size: 7,
};
const a = { contentSha256: 'b'.repeat(64), size: 8 };
const b = { contentSha256: 'c'.repeat(64), size: 9 };
const editA = { device: 'A', op: 'edit', nodeId: 1, ...a } as const;
const editB = { device: 'B', op: 'edit', nodeId: 1, ...b } as const;
const syncA = { device: 'A', op: 'sync' } as const;
const syncB = { device: 'B', op: 'sync' } as const;
const race = [editA, editB, syncA, syncB, syncA] as const;
const head = { ...report, ...a, version: 2 };
const copy = {
	...report, ...b, version: 3, conflict: true,
	relPath: 'Docs/Report (conflict Device B 2026-01-01).docx',
};

describe('canonical Windows manifests', () => {
	it('folds both separators and case, sorts paths and leaves inputs intact', () => {
		const other = { ...report, nodeId: 2, relPath: 'A.txt' };
		const pair = simulateTwoDevices([report, other], []);
		expect(pair.A.files.map(row => row.relPath)).toEqual(['a.txt', 'docs/report.docx']);
		expect(verifyTwoDeviceConvergence(pair, [
			other, { ...report, relPath: 'DOCS\\report.DOCX', contentSha256: 'A'.repeat(64) },
		])).toEqual([]);
		expect(report.relPath).toBe('Docs/Report.docx');
	});

	it.each([
		'CON', 'prn.docx', 'folder/NuL.txt', 'AUX /file', 'com1', 'LPT2.txt',
		'dir./file', 'dir\\file ', 'file.', 'a//b', '../file', 'a\\..\\b',
		'/absolute', 'D:\\file', '\\\\share\\file', 'file:stream', '',
	])('refuses unsafe path %j', relPath => {
		expect(() => canonicalManifest([{ ...report, relPath }])).toThrow(/Windows/);
	});

	it('refuses two files at one Windows path, including an offline move', () => {
		const other = { ...report, nodeId: 2, relPath: 'docs\\report.docx' };
		expect(() => canonicalManifest([report, other])).toThrow(/collision/);
		expect(() => simulateTwoDevices([report, { ...other, relPath: 'other' }], [
			{ device: 'B', op: 'move', nodeId: 2, relPath: other.relPath },
		])).toThrow(/collision/);
		expect(() => canonicalManifest([report, { ...other, relPath: 'DOCS' }])).toThrow(/blocks/);
	});

	it.each([{ contentSha256: 'g'.repeat(64) }, { contentSha256: 'abc' }, { size: -1 },
		{ size: 0.5 }, { version: 0 }, { version: Number.MAX_SAFE_INTEGER + 1 }])(
		'refuses malformed observations %j', patch => {
			expect(() => canonicalManifest([{ ...report, ...patch }])).toThrow(/metadata/);
		},
	);

	it.each(['contentSha256', 'size', 'version', 'tombstone'] as const)(
		'detects independent %s drift', field => {
			const pair = simulateTwoDevices([report], []);
			const changed = { ...head, tombstone: true };
			pair.B = { ...pair.B, files: [{ ...report, [field]: changed[field] }] };
			expect(verifyTwoDeviceConvergence(pair, [report])).toEqual([`B: docs/report.docx ${field}`]);
		},
	);
});

describe('two-device replay', () => {
	it.each([[syncA, syncB], [syncB, syncA]])(
		'combines an offline rename and move with a remote edit, first sync %j', (first, second) => {
			const steps: DeviceStep[] = [
				{ device: 'B', op: 'move', nodeId: 1, relPath: 'Docs/Final.docx' },
				{ device: 'B', op: 'move', nodeId: 1, relPath: 'Archive\\Final.docx' },
				editA, first, second, first,
			];
			const pair = simulateTwoDevices([report], steps);
			expect(verifyTwoDeviceConvergence(pair, [{ ...head, relPath: 'archive/final.docx' }])).toEqual([]);
			expect(simulateTwoDevices([report], [...steps, syncA, syncB])).toEqual(pair);
		},
	);

	it('preserves both versions on both devices and detects shared loss', () => {
		const pair = simulateTwoDevices([report], race);
		expect(verifyTwoDeviceConvergence(pair, [head, copy])).toEqual([]);
		expect(verifyTwoDeviceConvergence(simulateTwoDevices([head], []), [head, copy])).toEqual([
			'A: missing conflict docs/report (conflict device b 2026-01-01).docx',
			'B: missing conflict docs/report (conflict device b 2026-01-01).docx',
		]);
		expect(verifyTwoDeviceConvergence(pair, [head, { ...copy, ...a }])).toContain(
			'A: docs/report (conflict device b 2026-01-01).docx contentSha256',
		);
	});

	it('deduplicates sibling names without overwriting an existing file', () => {
		const occupied = { ...report, nodeId: 2, relPath: copy.relPath.toUpperCase() };
		const pair = simulateTwoDevices([report, occupied], race);
		expect(verifyTwoDeviceConvergence(pair, [
			head, occupied, { ...copy, relPath: copy.relPath.replace('.docx', ' -2.docx') },
		])).toEqual([]);
	});

	it('coalesces identical concurrent content', () => {
		const pair = simulateTwoDevices([report], [editA, { ...editB, ...a }, syncB, syncA]);
		expect(verifyTwoDeviceConvergence(pair, [head])).toEqual([]);
	});

	it('distinguishes a pending delete, a stale peer and a propagated tombstone', () => {
		const remove = { device: 'A', op: 'delete', nodeId: 1 } as const;
		const target = [{ ...report, tombstone: true, version: 2 }];
		expect(verifyTwoDeviceConvergence(simulateTwoDevices([report], [remove]), target))
			.toContain('A: pending changes');
		expect(verifyTwoDeviceConvergence(simulateTwoDevices([report], [remove, syncA]), target))
			.toContain('B: docs/report.docx tombstone');
		expect(verifyTwoDeviceConvergence(simulateTwoDevices([report], [remove, syncA, syncB]), target))
			.toEqual([]);
	});

	it('coalesces deletes after a conflict without reusing its version', () => {
		const pair = simulateTwoDevices([report], [
			...race, { device: 'A', op: 'delete', nodeId: 1 },
			{ device: 'B', op: 'delete', nodeId: 1 }, syncB, syncA,
		]);
		expect(verifyTwoDeviceConvergence(pair, [
			{ ...head, version: 4, tombstone: true }, copy,
		])).toEqual([]);
	});

	it('refuses to silently drop an offline edit racing deletion', () => {
		expect(() => simulateTwoDevices([report], [
			editB, { device: 'A', op: 'delete', nodeId: 1 }, syncA, syncB,
		])).toThrow(/Concurrent deletion/);
	});

	it('requires both devices to wipe heads, conflicts, tombstones and queued edits', () => {
		const deleted = { ...report, nodeId: 2, relPath: 'old', tombstone: true };
		const steps: DeviceStep[] = [...race, editB, { op: 'revoke' }, syncA];
		const partial = simulateTwoDevices([report, deleted], steps);
		expect(verifyTwoDeviceConvergence(partial, 'revoked')).toEqual([
			'B: access state', 'B: pending changes',
			'B: unexpected docs/report (conflict device b 2026-01-01).docx',
			'B: unexpected docs/report.docx', 'B: unexpected old',
		]);
		const wiped = simulateTwoDevices([report, deleted], [...steps, syncB, syncA]);
		expect(verifyTwoDeviceConvergence(wiped, 'revoked')).toEqual([]);
		expect(verifyTwoDeviceConvergence(simulateTwoDevices([], []), 'revoked'))
			.toEqual(['A: access state', 'B: access state']);
	});
});
