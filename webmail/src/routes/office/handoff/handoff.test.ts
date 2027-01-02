import { describe, expect, it } from 'vitest';
import { copy } from './copy';
import {
	confirmedRestore, historyFor, keyboardAction, parseFileId, readableFile, restoreOutcome,
	selectRestore, type FileMeta, type Version
} from './handoff';

const head: Version = {
	id: 8, sha256: 'a'.repeat(64), branchId: null, createdAt: '2026-03-12T10:05:00Z',
	deleteProtected: false, effectiveDeleteProtected: false, legalHoldActive: false, wormActive: false
};
const source = { ...head, id: 2, sha256: 'b'.repeat(64) };
const file: FileMeta = {
	nodeId: 47, spaceId: 4, name: 'Plan.docx', kind: 'file', deletedAt: null, traverseOnly: false,
	capabilities: ['read_metadata', 'download', 'modify_content'], headVersionId: head.id,
	contentSha256: head.sha256, contentType: null
};

function snapshot(meta: Partial<FileMeta> = {}, rows: Version[] = [head, source]) {
	const data = historyFor({ ...file, ...meta }, rows);
	if (!data) throw new Error('Invalid history fixture');
	return data;
}

describe('Drive file scope and format', () => {
	it('accepts exactly one positive decimal safe integer', () => {
		expect(parseFileId(['47'])).toBe(47);
		for (const values of [[], ['47', '47'], [''], [' 47'], ['047'], ['1e2'], ['-1'], ['0'], ['9007199254740992']]) {
			expect(parseFileId(values)).toBeNull();
		}
	});

	it('refuses ambiguous, missing, deleted, inaccessible and wrong-file responses', () => {
		expect(readableFile(47, [file])).toBe(file);
		expect(readableFile(47, [])).toBeNull();
		expect(readableFile(47, [file, file])).toBeNull();
		const invalid: Partial<FileMeta>[] = [
			{ nodeId: 48 }, { spaceId: 0 }, { kind: 'folder' }, { deletedAt: head.createdAt },
			{ traverseOnly: true }, { capabilities: ['modify_content'] }, { name: ' ' }
		];
		for (const change of invalid) expect(readableFile(47, [{ ...file, ...change }])).toBeNull();
	});

	it.each([
		['plan.DOCX', 'wordprocessingml.document', 'word'],
		['plan.Q1.xlsx', 'spreadsheetml.sheet', 'excel'],
		['plan.Pptx', 'presentationml.presentation', 'powerpoint']
	])('opens %s only at the corresponding local destination', (name, mime, route) => {
		const data = snapshot({ name, contentType: 'application/vnd.openxmlformats-officedocument.' + mime });
		expect(data.destination).toBe('/office/' + route + '?fileId=47');
		expect(data.writable).toBe(true);
	});

	it('refuses macro formats, misleading names and conflicting MIME evidence', () => {
		for (const name of ['Plan.docm', 'report.xlsm', 'talk.pptm', 'report.xlsx.exe', 'file.pptx ', '.docx', 'docx']) {
			expect(snapshot({ name })).toMatchObject({ destination: null, format: null, writable: false });
		}
		expect(snapshot({ contentType: 'application/pdf' }).destination).toBeNull();
		expect(snapshot({}, [{ ...head, contentType: 'text/plain' }]).destination).toBeNull();
		expect(snapshot({ contentType: 'application/octet-stream' }).destination).toBe('/office/word?fileId=47');
	});

	it('separates metadata access, read-only preview and write access', () => {
		const limited = snapshot({ capabilities: ['read_metadata', 'modify_content'] });
		expect(limited.destination).toBeNull();
		expect(selectRestore(limited, 2)).toBeNull();
		const reader = snapshot({ capabilities: ['read_metadata', 'download'] });
		expect(reader.destination).toBe('/office/word?fileId=47');
		expect(selectRestore(reader, 2)).toBeNull();
		for (const flag of ['deleteProtected', 'effectiveDeleteProtected', 'legalHoldActive', 'wormActive']) {
			expect(snapshot({}, [{ ...head, [flag]: true }]).writable).toBe(false);
		}
	});

	it('requires a unique, digest-matched main head and valid history rows', () => {
		const branch = { ...head, id: 22, branchId: 9 };
		expect(snapshot({}, [branch, head, source]).head).toBe(head);
		for (const rows of [
			[], [source], [head, source, source], [{ ...head, branchId: 1 }],
			[head, { ...source, id: 0 }], [head, { ...source, createdAt: 'invalid' }],
			[head, { ...source, sha256: 'g'.repeat(64) }], [head, { ...source, sha256: 'a'.repeat(63) }]
		]) expect(historyFor(file, rows)).toBeNull();
		expect(historyFor({ ...file, contentSha256: source.sha256 }, [head])).toBeNull();
	});
});

describe('restore as a new version', () => {
	const data = snapshot();
	const selection = selectRestore(data, source.id);
	if (!selection) throw new Error('Missing restore fixture');
	const pin = selection;

	it('rejects current, absent and incompatible versions', () => {
		expect(selectRestore(data, head.id)).toBeNull();
		expect(selectRestore(data, 99)).toBeNull();
		const wrong = snapshot({}, [head, { ...source, contentType: 'application/pdf' }]);
		expect(selectRestore(wrong, 2)).toBeNull();
	});

	it('requires an exact full SHA-256 for the chosen source', () => {
		for (const input of ['', source.sha256.slice(1), source.sha256.toUpperCase(), ' ' + source.sha256,
			source.sha256 + '\n', head.sha256, source.sha256.slice(0, -1) + 'c']) {
			expect(confirmedRestore(data, pin, input)).toBeNull();
		}
		expect(confirmedRestore(data, pin, source.sha256)).toStrictEqual({ id: 47, versionId: 2, baseVersionId: 8 });
	});

	it('invalidates confirmation on changed identity, head, source, protection or grants', () => {
		for (const fresh of [
			snapshot({ nodeId: 48 }), snapshot({ name: 'Moved.docx' }), snapshot({ spaceId: 11 }),
			snapshot({ headVersionId: 9 }, [{ ...head, id: 9 }, source]),
			snapshot({ contentSha256: 'c'.repeat(64) }, [{ ...head, sha256: 'c'.repeat(64) }, source]),
			snapshot({}, [head]), snapshot({}, [head, { ...source, sha256: 'c'.repeat(64) }]),
			snapshot({}, [{ ...head, wormActive: true }, source]), snapshot({ capabilities: ['read_metadata', 'download'] })
		]) expect(confirmedRestore(fresh, pin, source.sha256)).toBeNull();
	});

	it.each([15, 99])('cannot verify a branch or missing receipt head %i on conflict or replay', headVersionId => {
		const branch = { ...head, id: 15, branchId: 7 };
		const saved = { ...source, id: 12 };
		const receipt = { versionId: 12, headVersionId, branchId: null, conflict: false, wormPending: false };
		const main = snapshot({ headVersionId: saved.id, contentSha256: saved.sha256 }, [branch, saved, head, source]);
		expect(restoreOutcome(data, main, pin, { ...receipt, replayed: true })).toBe('uncertain');
		const branched = snapshot({}, [head, branch, { ...saved, branchId: 4 }, source]);
		const conflict = { ...receipt, branchId: 4, conflict: true };
		expect(restoreOutcome(data, branched, pin, conflict)).toBe('uncertain');
		expect(restoreOutcome(data, branched, pin, { ...conflict, replayed: true })).toBe('uncertain');
	});

	it('distinguishes verified success, replay and conflict from ambiguous receipts', () => {
		const saved = { ...source, id: 12 };
		const refreshed = snapshot({ headVersionId: 12, contentSha256: saved.sha256 }, [saved, head, source]);
		const receipt = { versionId: 12, headVersionId: 12, branchId: null, wormPending: false, conflict: false };
		expect(restoreOutcome(data, refreshed, pin, receipt)).toBe('restored');
		expect(restoreOutcome(data, refreshed, pin, { ...receipt, replayed: true })).toBe('replayed');
		const advanced = snapshot({ headVersionId: 16 }, [{ ...head, id: 16 }, saved, head, source]);
		expect(restoreOutcome(data, advanced, pin, { ...receipt, replayed: true })).toBe('replayed');
		const branched = snapshot({}, [{ ...saved, branchId: 4 }, head, source]);
		const conflict = { ...receipt, headVersionId: 8, branchId: 4, conflict: true };
		expect(restoreOutcome(data, branched, pin, conflict)).toBe('conflict');
		expect(restoreOutcome(data, branched, pin, { ...conflict, replayed: true })).toBe('conflictReplay');
		expect(restoreOutcome(data, data, pin, receipt)).toBe('uncertain');
		expect(restoreOutcome(data, branched, pin, receipt)).toBe('uncertain');
		expect(restoreOutcome(data, refreshed, pin, { ...receipt, headVersionId: 8 })).toBe('uncertain');
		expect(restoreOutcome(data, refreshed, { ...pin, digest: head.sha256 }, receipt)).toBe('uncertain');
	});

	it('requires an explicit replay for a version already listed before restore', () => {
		const saved = { ...source, id: 5 };
		const before = snapshot({}, [head, saved, source]);
		const after = snapshot({ headVersionId: saved.id, contentSha256: saved.sha256 }, [head, saved, source]);
		const receipt = { versionId: saved.id, headVersionId: saved.id, branchId: null, wormPending: false, conflict: false };
		expect(restoreOutcome(before, after, pin, receipt)).toBe('uncertain');
		expect(restoreOutcome(before, after, pin, { ...receipt, replayed: true })).toBe('replayed');
		const branched = snapshot({}, [head, { ...saved, branchId: 4 }, source]);
		const conflict = { ...receipt, headVersionId: head.id, branchId: 4, conflict: true };
		expect(restoreOutcome(branched, branched, pin, conflict)).toBe('uncertain');
		expect(restoreOutcome(branched, branched, pin, { ...conflict, replayed: true })).toBe('conflictReplay');
	});
});

describe('editor keyboard access', () => {
	const key = {
		key: 'O', altKey: true, shiftKey: true, ctrlKey: false, metaKey: false,
		defaultPrevented: false, repeat: false, isComposing: false
	};
	const state = { trapped: false, typing: false, editor: true };

	it('moves focus only for the advertised shortcuts and available destinations', () => {
		expect(keyboardAction(key, state)).toBe('editor');
		expect(keyboardAction({ ...key, key: 'v' }, { ...state, editor: false })).toBe('history');
		expect(keyboardAction(key, { ...state, editor: false })).toBeNull();
		expect(keyboardAction(key, { ...state, typing: true })).toBeNull();
		for (const change of [{ altKey: false }, { shiftKey: false }, { ctrlKey: true }, { metaKey: true },
			{ repeat: true }, { defaultPrevented: true }, { isComposing: true }, { key: 'Enter' }]) {
			expect(keyboardAction({ ...key, ...change }, state)).toBeNull();
		}
	});

	it('leaves Tab, reverse Tab, Escape and shortcuts to the topmost trap', () => {
		const trap = { ...state, trapped: true };
		for (const pressed of ['Tab', 'Escape', 'O', 'V']) {
			expect(keyboardAction({ ...key, key: pressed }, trap)).toBe('delegate');
		}
		expect(keyboardAction({ ...key, key: 'Tab', altKey: false, shiftKey: false }, trap)).toBe('delegate');
	});
});

it('keeps all local messages complete with formal forms of address', () => {
	for (const labels of [copy.zh, copy.de]) {
		expect(Object.keys(labels).sort()).toEqual(Object.keys(copy.en).sort());
		expect(Object.values(labels).every(text => text.trim().length > 0)).toBe(true);
	}
	expect(copy.zh.readOnly).toContain('您');
	expect(copy.de.digest).toContain('Sie');
});
