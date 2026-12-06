// @vitest-environment node
import { describe, it, expect } from 'vitest';
import { boundedConflictSiblingName, branchSiblingName, conflictSiblingName, dedupeName, MAX_NODE_NAME_CHARS, parseOwnConflictSuffix, splitExt, isIgnoredName } from './names.js';

describe('G4 naming', () => {
	it('splits extension conservatively', () => {
		expect(splitExt('a.txt')).toEqual(['a', '.txt']);
		expect(splitExt('archive.tar.gz')).toEqual(['archive.tar', '.gz']);
		expect(splitExt('README')).toEqual(['README', '']);
		expect(splitExt('.gitignore')).toEqual(['.gitignore', '']); // leading-dot = no ext
	});
	it('builds the locked conflict-sibling pattern', () => {
		expect(conflictSiblingName('Report.xlsx', 'bobs-laptop', '2026-07-09')).toBe(
			'Report (conflict bobs-laptop 2026-07-09).xlsx'
		);
	});
	it('dedupes with " -2"/" -3" BEFORE the extension, case-insensitively', () => {
		const taken = new Set(['report.xlsx', 'report -2.xlsx']); // lowercase = CI store
		const exists = (n: string) => taken.has(n.toLowerCase());
		expect(dedupeName('Report.xlsx', exists)).toBe('Report -3.xlsx');
		expect(dedupeName('Fresh.xlsx', exists)).toBe('Fresh.xlsx');
	});
	it('dedupes the conflict name itself on repeat conflicts', () => {
		const exists = (n: string) => n.toLowerCase() === 'r (conflict d 2026-07-09).txt'.toLowerCase();
		expect(dedupeName(conflictSiblingName('R.txt', 'd', '2026-07-09'), exists)).toBe(
			'R (conflict d 2026-07-09) -2.txt'
		);
	});
	it('builds the P4 branch-sibling pattern, G4-deduped case-insensitively (Task 17)', () => {
		expect(branchSiblingName('Report.xlsx', 'budget-redo')).toBe('Report (branch budget-redo).xlsx');
		const taken = new Set(['report (branch budget-redo).xlsx']);
		const exists = (n: string) => taken.has(n.toLowerCase());
		expect(dedupeName(branchSiblingName('Report.xlsx', 'budget-redo'), exists)).toBe(
			'Report (branch budget-redo) -2.xlsx'
		);
	});
	it('matches the LOCKED ignore set case-insensitively', () => {
		for (const n of ['x.tmp', 'X.TMP', '~$budget.docx', '.DS_Store', '.setjoin-tmp-a1b2', '.SETJOIN-TMP-Z']) {
			expect(isIgnoredName(n)).toBe(true);
		}
		for (const n of ['tmp.doc', 'a~$b.docx', 'DS_Store', 'setjoin-tmp']) {
			expect(isIgnoredName(n)).toBe(false);
		}
	});
	it('bounds conflict-sibling names to MAX_NODE_NAME_CHARS including dedupe reserve and Unicode code points', () => {
		const longAscii = `${'a'.repeat(251)}.txt`;
		const bounded = boundedConflictSiblingName(longAscii, 'bobs-laptop', '2026-07-09', MAX_NODE_NAME_CHARS, 5);
		expect(Array.from(bounded).length).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS - 5);
		expect(bounded.endsWith('.txt')).toBe(true);
		expect(bounded).toBe(bounded.trim());
		const deduped = dedupeName(bounded, (n) => !n.includes(' -20'));
		expect(Array.from(deduped).length).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS);

		const longUnicode = '文'.repeat(255);
		const boundedUni = boundedConflictSiblingName(longUnicode, 'laptop', '2026-07-09', MAX_NODE_NAME_CHARS, 5);
		expect(Array.from(boundedUni).length).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS - 5);
		expect(Buffer.byteLength(boundedUni, 'utf8')).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS - 5);
		expect(boundedUni).toBe(boundedUni.trim());

		// 245 UTF-8 bytes (< 255 code points) must still shrink to <= 255 UTF-8 bytes for ext4/APFS.
		const multiByte245 = `${'报'.repeat(40)}${'告'.repeat(40)}.docx`;
		const boundedBytes = boundedConflictSiblingName(multiByte245, 'bobs-laptop', '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		expect(Buffer.byteLength(boundedBytes, 'utf8')).toBeLessThanOrEqual(MAX_NODE_NAME_CHARS - 8);
		expect(boundedBytes.endsWith('.docx')).toBe(true);
	});
	it('parseOwnConflictSuffix strips own device conflict suffixes without stripping other devices or empty stems', () => {
		expect(parseOwnConflictSuffix('report (conflict bobs-laptop 2026-07-09).txt', 'bobs-laptop')).toEqual({
			baseName: 'report.txt',
			rawBase: 'report',
			ext: '.txt',
			dateYmd: '2026-07-09',
			ordinal: 1,
		});
		expect(parseOwnConflictSuffix('archive.tar (conflict dev.host 2026-07-09) -3.gz', 'dev.host')).toEqual({
			baseName: 'archive.tar.gz',
			rawBase: 'archive.tar',
			ext: '.gz',
			dateYmd: '2026-07-09',
			ordinal: 3,
		});
		expect(parseOwnConflictSuffix('report (conflict dev.host 2026-07-09)', 'dev.host')).toEqual({
			baseName: 'report',
			rawBase: 'report',
			ext: '',
			dateYmd: '2026-07-09',
			ordinal: 1,
		});
		expect(parseOwnConflictSuffix('report (conflict dev.host 2026-07-09) -2', 'dev.host')).toEqual({
			baseName: 'report',
			rawBase: 'report',
			ext: '',
			dateYmd: '2026-07-09',
			ordinal: 2,
		});
		const longDevice = 'long-device-label-'.repeat(20);
		const truncatedName = boundedConflictSiblingName('report.txt', longDevice, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		expect(parseOwnConflictSuffix(truncatedName, longDevice)).toEqual({
			baseName: 'report.txt',
			rawBase: 'report',
			ext: '.txt',
			dateYmd: '2026-07-09',
			ordinal: 1,
		});
		expect(splitExt('report.v(1')).toEqual(['report.v(1', '']);
		expect(parseOwnConflictSuffix('report.v(1 (conflict dev.host 2026-07-09)', 'dev.host')).toEqual({
			baseName: 'report.v(1',
			rawBase: 'report.v(1',
			ext: '',
			dateYmd: '2026-07-09',
			ordinal: 1,
		});
		expect(dedupeName('report.v(1 (conflict dev.host 2026-07-09)', (n) => n.toLowerCase() === 'report.v(1 (conflict dev.host 2026-07-09)')).toBe(
			'report.v(1 (conflict dev.host 2026-07-09) -2'
		);
		expect(parseOwnConflictSuffix('report (conflict lap 2026-07-09).txt', 'laptop-work')).toBeNull();
		expect(parseOwnConflictSuffix('report (conflict lap 2026-07-09).txt', 'lap' + 'x'.repeat(300))).toBeNull();
		const longUniBase = '文'.repeat(255);
		const longDeviceUni = 'lap' + 'x'.repeat(300);
		const truncatedUni = boundedConflictSiblingName(longUniBase, longDeviceUni, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		expect(parseOwnConflictSuffix(truncatedUni, longDeviceUni)?.dateYmd).toBe('2026-07-09');
		const parenDotBase = `a.${'x'.repeat(30)}(`;
		const label300 = 'l'.repeat(300);
		const genParenDot = boundedConflictSiblingName(parenDotBase, label300, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		const parsedParenDot = parseOwnConflictSuffix(genParenDot, label300);
		expect(parsedParenDot).not.toBeNull();
		expect(parsedParenDot?.ext).toBe('');
		expect(parsedParenDot?.ordinal).toBe(1);
		const sigmaBase = 'a'.repeat(40);
		const sigmaLabel = `${'a'.repeat(190)}\u03A3${'a'.repeat(150)}`;
		const genSigma = boundedConflictSiblingName(sigmaBase, sigmaLabel, '2026-07-09', MAX_NODE_NAME_CHARS, 8);
		const parsedSigma = parseOwnConflictSuffix(genSigma, sigmaLabel);
		expect(parsedSigma).not.toBeNull();
		expect(parsedSigma?.dateYmd).toBe('2026-07-09');
		expect(parsedSigma?.ordinal).toBe(1);
		expect(parseOwnConflictSuffix('report (conflict other-pc 2026-07-09).txt', 'bobs-laptop')).toBeNull();
		expect(parseOwnConflictSuffix(' (conflict bobs-laptop 2026-07-09).txt', 'bobs-laptop')).toBeNull();
	});
});
