// @vitest-environment node
// Synthetic unit tests for the Windows sync-root selection/preflight policy
// (#1000). No filesystem, network or production state is touched: every
// observation is an explicitly constructed snapshot.
import { describe, expect, it } from 'vitest';
import {
	ROOT_MARKER_FILE_NAME,
	ROOT_MARKER_SCHEMA,
	canonicalStableId,
	createRootMarker,
	detectForeignSyncMarkers,
	isReservedRootEntryName,
	isSafeWindowsSegment,
	isWindowsVolumeRoot,
	normalizeServerOrigin,
	normalizeWindowsPath,
	parseRootMarker,
	preflightRootSelection,
	rootBindingKey,
	rootDirectoryName,
	serializeRootMarker,
	suggestRootPath,
	windowsPathKey,
	windowsPathRelation,
	type KnownRoot,
	type LocalTargetObservation,
	type NodeSnapshot,
	type RootBinding,
	type RootMarker,
	type RootSelectionRequest,
	type SpaceSnapshot,
} from './rootSelection.js';

const ORIGIN = 'https://drive.example.test';
const ACCOUNT = '41';
const SPACE = '7';
const MANAGER = 'device-manager-a';
const TARGET = 'C:\\Users\\ada\\SetjoinSync\\Space7';
const DIR_CAPS = ['traverse', 'list_children', 'read_metadata'];
const FILE_CAPS = ['read_metadata', 'download'];
const VALID_SHA = 'a'.repeat(64);
const BUDGET_A_SHA = '1'.repeat(64);
const BUDGET_B_SHA = '2'.repeat(64);

function shaFor(nodeId: number): string {
	return nodeId.toString(16).padStart(64, '0');
}

function makeSpace(overrides: Partial<SpaceSnapshot> = {}): SpaceSnapshot {
	return {
		id: SPACE,
		name: 'Finance',
		classification: 'regular',
		rootCapabilities: [...DIR_CAPS, 'download'],
		...overrides,
	};
}

function makeBinding(opts: { origin?: string; accountId?: string; spaceId?: string } = {}): RootBinding {
	const spaceId = opts.spaceId ?? SPACE;
	return {
		serverOrigin: opts.origin ?? ORIGIN,
		accountId: opts.accountId ?? ACCOUNT,
		spaceId,
		rootObject: { kind: 'space', id: spaceId },
	};
}

function makeMarker(binding: RootBinding = makeBinding(), managerId = MANAGER): RootMarker {
	const marker = createRootMarker(binding, managerId);
	if (marker === null) throw new Error('test helper: binding/manager must be canonical');
	return marker;
}

function folder(nodeId: number, name: string, parentId: number | null = null, overrides: Partial<NodeSnapshot> = {}): NodeSnapshot {
	return {
		nodeId,
		spaceId: SPACE,
		parentId,
		kind: 'folder',
		name,
		deletedAt: null,
		headVersionId: null,
		contentSha256: null,
		sizeBytes: null,
		capabilities: [...DIR_CAPS],
		traverseOnly: false,
		...overrides,
	};
}

function file(nodeId: number, name: string, parentId: number | null = null, overrides: Partial<NodeSnapshot> = {}): NodeSnapshot {
	return {
		nodeId,
		spaceId: SPACE,
		parentId,
		kind: 'file',
		name,
		deletedAt: null,
		headVersionId: nodeId * 10,
		contentSha256: shaFor(nodeId),
		sizeBytes: 100,
		capabilities: [...FILE_CAPS],
		traverseOnly: false,
		...overrides,
	};
}

function makeTarget(overrides: Partial<LocalTargetObservation> = {}): LocalTargetObservation {
	return {
		path: TARGET,
		canonicalPath: TARGET,
		kind: 'missing',
		entryNames: [],
		rootMarker: { state: 'absent' },
		reparsePoint: false,
		...overrides,
	};
}

function makeDirectory(entryNames: string[], overrides: Partial<LocalTargetObservation> = {}): LocalTargetObservation {
	return { ...makeTarget({ kind: 'directory', entryNames }), ...overrides };
}

function makeRequest(overrides: Partial<RootSelectionRequest> = {}): RootSelectionRequest {
	return {
		managerId: MANAGER,
		serverOrigin: ORIGIN,
		accountId: ACCOUNT,
		space: makeSpace(),
		nodes: [],
		target: makeTarget(),
		capacity: { freeBytes: 1_000_000 },
		knownRoots: [],
		otherSyncRoots: [],
		protectedPaths: [],
		...overrides,
	};
}

function codes(decision: ReturnType<typeof preflightRootSelection>): string[] {
	return decision.blockers.map((b) => b.code);
}

function deepFreeze<T>(value: T): T {
	if (value !== null && typeof value === 'object') {
		for (const child of Object.values(value as unknown as Record<string, unknown>)) deepFreeze(child);
		Object.freeze(value);
	}
	return value;
}

describe('root identity binding', () => {
	it('canonicalizes server origins and rejects non-origin values', () => {
		expect(normalizeServerOrigin('HTTPS://Drive.Example.Test:443/')).toBe('https://drive.example.test');
		expect(normalizeServerOrigin('http://localhost:8080')).toBe('http://localhost:8080');
		expect(normalizeServerOrigin('https://drive.example.test')).toBe('https://drive.example.test');
		expect(normalizeServerOrigin('https://drive.example.test/api')).toBeNull();
		expect(normalizeServerOrigin('https://user:pass@drive.example.test')).toBeNull();
		expect(normalizeServerOrigin('ftp://drive.example.test')).toBeNull();
		expect(normalizeServerOrigin('drive.example.test')).toBeNull();
		expect(normalizeServerOrigin(' https://drive.example.test')).toBeNull();
		// WHATWG URL silently strips these raw delimiters/control characters;
		// reject them before parsing so invalid text cannot canonicalize.
		expect(normalizeServerOrigin('https://host?')).toBeNull();
		expect(normalizeServerOrigin('https://host#')).toBeNull();
		expect(normalizeServerOrigin('https://@host')).toBeNull();
		expect(normalizeServerOrigin('https://ho\tst')).toBeNull();
		for (const control of ['\t', '\n', '\r', '\u0000', '\u001f', '\u007f']) {
			expect(normalizeServerOrigin(`https://ho${control}st`), `control ${control.charCodeAt(0)}`).toBeNull();
		}
	});

	it('canonicalizes stable ids without accepting ambiguous forms', () => {
		expect(canonicalStableId(7)).toBe('7');
		expect(canonicalStableId('7')).toBe('7');
		expect(canonicalStableId('acct-abc')).toBe('acct-abc');
		expect(canonicalStableId(' 7')).toBeNull();
		expect(canonicalStableId('07')).toBeNull();
		expect(canonicalStableId('')).toBeNull();
		expect(canonicalStableId(0)).toBeNull();
		expect(canonicalStableId(-3)).toBeNull();
		expect(canonicalStableId(1.5)).toBeNull();
	});

	it('binds same-named spaces by stable id and isolates each identity axis', () => {
		const baseline = makeBinding();
		const spaceTen = makeBinding({ spaceId: '10' });
		const spaceEleven = makeBinding({ spaceId: '11' });
		expect(rootBindingKey(spaceTen)).not.toBe(rootBindingKey(spaceEleven));
		expect(rootDirectoryName(spaceTen)).not.toBe(rootDirectoryName(spaceEleven));
		expect(suggestRootPath('C:\\Users\\ada\\Setjoin', spaceTen)).not.toBe(
			suggestRootPath('C:\\Users\\ada\\Setjoin', spaceEleven),
		);

		const otherOrigin = makeBinding({ origin: 'https://other.example.test' });
		const otherAccount = makeBinding({ accountId: '42' });
		expect(new Set([spaceTen, otherOrigin, otherAccount].map(rootBindingKey)).size).toBe(3);
		expect(new Set([spaceTen, otherOrigin, otherAccount].map(rootDirectoryName)).size).toBe(3);

		// Isolated single-axis checks: hold every other identity field at the
		// baseline so omitting one field from derivation cannot be masked by
		// another field changing at the same time.
		const originOnly = makeBinding({ origin: 'https://other.example.test' });
		expect(originOnly).toEqual({ ...baseline, serverOrigin: 'https://other.example.test' });
		expect(rootBindingKey(originOnly)).not.toBe(rootBindingKey(baseline));
		expect(rootDirectoryName(originOnly)).not.toBe(rootDirectoryName(baseline));
		expect(suggestRootPath('C:\\Users\\ada\\Setjoin', originOnly)).not.toBe(
			suggestRootPath('C:\\Users\\ada\\Setjoin', baseline),
		);

		const accountOnly = makeBinding({ accountId: '42' });
		expect(accountOnly).toEqual({ ...baseline, accountId: '42' });
		expect(rootBindingKey(accountOnly)).not.toBe(rootBindingKey(baseline));
		expect(rootDirectoryName(accountOnly)).not.toBe(rootDirectoryName(baseline));
		expect(suggestRootPath('C:\\Users\\ada\\Setjoin', accountOnly)).not.toBe(
			suggestRootPath('C:\\Users\\ada\\Setjoin', baseline),
		);

		const spaceOnly = makeBinding({ spaceId: '10' });
		expect(spaceOnly).toEqual({ ...baseline, spaceId: '10', rootObject: { kind: 'space', id: '10' } });
		expect(rootBindingKey(spaceOnly)).not.toBe(rootBindingKey(baseline));
		expect(rootDirectoryName(spaceOnly)).not.toBe(rootDirectoryName(baseline));
		expect(suggestRootPath('C:\\Users\\ada\\Setjoin', spaceOnly)).not.toBe(
			suggestRootPath('C:\\Users\\ada\\Setjoin', baseline),
		);
	});

	it('derives a stable, name-independent directory name and suggested path', () => {
		const binding = makeBinding();
		expect(rootBindingKey(binding)).toBe(rootBindingKey(makeBinding()));
		expect(rootDirectoryName(binding)).toMatch(/^setjoin-root-[0-9a-f]{16}$/);
		expect(rootDirectoryName(binding)).toBe(rootDirectoryName(makeBinding()));
		expect(suggestRootPath('C:\\Base\\', binding)).toBe(`C:\\Base\\${rootDirectoryName(binding)}`);
		expect(suggestRootPath('relative', binding)).toBeNull();
	});

	it('round-trips the marker and rejects unsupported/ambiguous markers', () => {
		const binding = makeBinding();
		const marker = makeMarker(binding);
		expect(marker).toEqual({ schema: ROOT_MARKER_SCHEMA, managerId: MANAGER, binding });
		expect(parseRootMarker(JSON.parse(serializeRootMarker(marker)))).toEqual({ ok: true, marker });

		expect(parseRootMarker(null).ok).toBe(false);
		expect(parseRootMarker({ ...marker, schema: 'setjoin.sync-root/2' }).ok).toBe(false);
		expect(parseRootMarker({ ...marker, managerId: ' device ' }).ok).toBe(false);
		expect(
			parseRootMarker({ ...marker, binding: { ...binding, rootObject: { kind: 'space', id: '99' } } }).ok,
		).toBe(false);
		expect(parseRootMarker({ ...marker, binding: { ...binding, serverOrigin: 'https://drive.example.test/api' } }).ok).toBe(false);
		expect(createRootMarker({ ...binding, accountId: ' acct ' }, MANAGER)).toBeNull();
		expect(createRootMarker(binding, 'bad manager')).toBeNull();
	});
});

describe('Windows path normalization', () => {
	it('canonicalizes separators, drive case, dot segments, trailing slash, long prefix and UNC', () => {
		expect(normalizeWindowsPath('c:/Users/Ada/./Setjoin/../Setjoin Sync/')).toBe('C:\\Users\\Ada\\Setjoin Sync');
		expect(normalizeWindowsPath('\\\\?\\C:\\Users\\Ada\\Setjoin Sync\\')).toBe('C:\\Users\\Ada\\Setjoin Sync');
		expect(normalizeWindowsPath('\\\\?\\UNC\\fileserver\\share\\Docs\\')).toBe('\\\\fileserver\\share\\Docs');
		expect(normalizeWindowsPath('C:\\')).toBe('C:\\');
		expect(normalizeWindowsPath('\\\\server\\share')).toBe('\\\\server\\share');
		expect(windowsPathKey('C:\\Users\\ADA\\Setjoin')).toBe(windowsPathKey('c:/users/ada/setjoin/'));
		expect(windowsPathKey('relative')).toBeNull();
	});

	it('rejects relative, drive-relative, rooted, device, ADS, reserved and ambiguous names', () => {
		const invalid = [
			'',
			'Setjoin',
			'.\\Setjoin',
			'..\\Setjoin',
			'\\Setjoin',
			'C:Setjoin',
			'\\\\.\\PhysicalDrive0',
			'\\\\?\\Volume{123}\\x',
			'C:\\Users\\ada\\bad:name',
			'C:\\Users\\ada\\CON',
			'C:\\Users\\ada\\CON.txt',
			'C:\\Users\\ada\\trailing.',
			'C:\\Users\\ada\\trailing ',
			'C:\\..\\x',
			'C:\\Users\\ada\\bad<name',
		];
		for (const candidate of invalid) expect(normalizeWindowsPath(candidate), candidate).toBeNull();

		expect(isSafeWindowsSegment('Report.txt')).toBe(true);
		expect(isSafeWindowsSegment('CON')).toBe(false);
		expect(isSafeWindowsSegment('a/b')).toBe(false);
		expect(isSafeWindowsSegment('..')).toBe(false);
	});

	it('bounds containment: sibling prefix is not nesting; case and aliases are the same path', () => {
		expect(windowsPathRelation('C:\\Users\\ada\\Sync', 'C:\\Users\\ada\\Sync\\Child')).toBe('first-contains-second');
		expect(windowsPathRelation('C:\\Users\\ada\\Sync', 'C:\\Users\\ada\\Sync2')).toBe('disjoint');
		expect(windowsPathRelation('c:/users/ada/SYNC/', 'C:\\Users\\ada\\Sync')).toBe('same');
		expect(windowsPathRelation('C:\\Users\\ada\\Sync', 'C:\\Users\\ada\\Sync\\Sub\\..\\Child')).toBe(
			'first-contains-second',
		);
		expect(windowsPathRelation('C:\\Users\\ada\\Sync', 'D:\\Users\\ada\\Sync')).toBe('disjoint');
		expect(windowsPathRelation('C:\\', 'C:\\Users')).toBe('first-contains-second');
		expect(windowsPathRelation('\\\\srv\\share', '\\\\srv\\share\\a')).toBe('first-contains-second');
		expect(windowsPathRelation('\\\\srv\\share', '\\\\srv\\share2')).toBe('disjoint');
		expect(windowsPathRelation('relative', 'C:\\x')).toBe('invalid');
	});

	it('treats ß/ss and other multi-code-point folds as distinct paths and fails closed on mismatch', () => {
		expect(windowsPathKey('C:\\Straße')).not.toBe(windowsPathKey('C:\\Strasse'));
		expect(windowsPathRelation('C:\\Straße', 'C:\\Strasse')).toBe('disjoint');
		expect(windowsPathRelation('C:\\Straße', 'c:\\straße')).toBe('same');
		expect(windowsPathRelation('C:\\STRASSE', 'c:/strasse/')).toBe('same');
		// Turkic dotted I must not expand into `i` + combining dot (or collapse to `i`).
		expect(windowsPathKey('C:\\İ')).not.toBe(windowsPathKey('C:\\i'));
		expect(windowsPathRelation('C:\\İ', 'C:\\i')).toBe('disjoint');

		const forward = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'ok.txt', null, { sizeBytes: 5 })],
				target: makeTarget({ path: 'C:\\Users\\ada\\Straße', canonicalPath: 'C:\\Users\\ada\\Strasse' }),
			}),
		);
		expect(forward.ok).toBe(false);
		expect(codes(forward)).toContain('target-path-unresolved');
		expect(forward.downloads).toEqual([]);
		expect(forward.marker).toBeNull();
		expect(forward.existingDataPreserved).toBe(true);

		const reverse = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'ok.txt', null, { sizeBytes: 5 })],
				target: makeTarget({ path: 'C:\\Users\\ada\\Strasse', canonicalPath: 'C:\\Users\\ada\\Straße' }),
			}),
		);
		expect(reverse.ok).toBe(false);
		expect(codes(reverse)).toContain('target-path-unresolved');

		// Directory-overlap checks keep the aliases distinct as well.
		expect(windowsPathRelation('C:\\Straße\\Sync', 'C:\\Strasse\\Sync')).toBe('disjoint');
		const protectedDistinct = preflightRootSelection(
			makeRequest({
				target: makeTarget({ path: 'C:\\Strasse\\Sync', canonicalPath: 'C:\\Strasse\\Sync' }),
				protectedPaths: ['C:\\Straße'],
			}),
		);
		expect(codes(protectedDistinct)).not.toContain('protected-path');

		const exact = preflightRootSelection(
			makeRequest({
				target: makeTarget({ path: 'C:\\Users\\ada\\Straße', canonicalPath: 'C:\\Users\\ada\\Straße' }),
			}),
		);
		expect(exact.ok).toBe(true);
	});

	it('recognizes volume roots and foreign sync markers conservatively', () => {
		expect(isWindowsVolumeRoot('C:\\')).toBe(true);
		expect(isWindowsVolumeRoot('\\\\srv\\share')).toBe(true);
		expect(isWindowsVolumeRoot('C:\\Users')).toBe(false);

		expect(detectForeignSyncMarkers(['.dropbox', 'Documents', '.STFOLDER', 'notes.txt'])).toEqual([
			{ name: '.dropbox', manager: 'Dropbox' },
			{ name: '.STFOLDER', manager: 'Syncthing' },
		]);
		expect(detectForeignSyncMarkers(['desktop.ini', ROOT_MARKER_FILE_NAME])).toEqual([]);
	});
});

describe('preflight — approved scope and disk requirement', () => {
	it('approves a fresh target and pins the exact stable objects/versions it counted', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'plan.txt', null, { sizeBytes: 120, headVersionId: 5, contentSha256: VALID_SHA })],
			}),
		);

		expect(decision.ok).toBe(true);
		expect(decision.blockers).toEqual([]);
		expect(decision.binding).toEqual(makeBinding());
		expect(decision.targetPath).toBe(TARGET);
		expect(decision.suggestedDirectoryName).toBe(rootDirectoryName(makeBinding()));
		expect(decision.marker).toEqual({
			schema: ROOT_MARKER_SCHEMA,
			managerId: MANAGER,
			binding: makeBinding(),
		});
		expect(decision.downloads).toEqual([
			{ nodeId: 1, spaceId: SPACE, relPath: 'plan.txt', headVersionId: 5, contentSha256: VALID_SHA, bytes: 120 },
		]);
		expect(decision.storage).toEqual({
			requiredBytes: 120,
			fileCount: 1,
			freeBytes: 1_000_000,
			shortfallBytes: 0,
			affectedFiles: [],
		});
		expect(decision.excluded).toEqual([]);
		expect(decision.existingDataPreserved).toBe(true);
	});

	it('allows an empty space when the root itself confirms download', () => {
		const decision = preflightRootSelection(makeRequest({ nodes: [], capacity: { freeBytes: 0 } }));
		expect(decision.ok).toBe(true);
		expect(decision.storage.requiredBytes).toBe(0);
		expect(decision.downloads).toEqual([]);
	});

	it('does not count restricted, unconfirmed, deleted or contentless files in the byte requirement', () => {
		const nodes = [
			file(1, 'confirmed.txt', null, { sizeBytes: 10 }),
			file(2, 'preview-only.txt', null, { sizeBytes: 500, capabilities: ['read_metadata', 'preview'] }),
			file(3, 'no-caps.txt', null, { sizeBytes: 600, capabilities: undefined }),
			file(4, 'traverse-only.txt', null, { sizeBytes: 700, capabilities: ['traverse'], traverseOnly: true }),
			file(5, 'deleted.txt', null, { sizeBytes: 800, deletedAt: '2026-12-23T00:00:00Z' }),
			file(6, 'empty.txt', null, { sizeBytes: 0, headVersionId: null, contentSha256: null }),
			file(7, 'confirmed-2.txt', null, { sizeBytes: 20 }),
		];
		const decision = preflightRootSelection(makeRequest({ nodes }));

		expect(decision.ok).toBe(true);
		// Path order: `confirmed-2.txt` sorts before `confirmed.txt` ('-' < '.').
		expect(decision.downloads.map((d) => d.nodeId)).toEqual([7, 1]);
		expect(decision.storage).toMatchObject({ requiredBytes: 30, fileCount: 2, shortfallBytes: 0 });
		// Excluded ledger is sorted by relPath: deleted, empty, no-caps, preview-only, traverse-only.
		expect(decision.excluded.map((e) => [e.nodeId, e.reason])).toEqual([
			[5, 'deleted'],
			[6, 'no-content'],
			[3, 'capabilities-unconfirmed'],
			[2, 'download-not-granted'],
			[4, 'traverse-only'],
		]);
	});

	it('requires an explicit download grant at the root or on a file', () => {
		const noGrant = preflightRootSelection(
			makeRequest({ nodes: [], space: makeSpace({ rootCapabilities: [...DIR_CAPS] }) }),
		);
		expect(noGrant.ok).toBe(false);
		expect(codes(noGrant)).toContain('download-not-confirmed');
		expect(noGrant.downloads).toEqual([]);
		expect(noGrant.marker).toBeNull();

		const subtreeGrant = preflightRootSelection(
			makeRequest({
				space: makeSpace({ rootCapabilities: [...DIR_CAPS] }),
				nodes: [file(1, 'granted.txt', null, { sizeBytes: 12 })],
			}),
		);
		expect(subtreeGrant.ok).toBe(true);
		expect(subtreeGrant.downloads.map((d) => d.nodeId)).toEqual([1]);

		const rootGrantWithRestrictedTree = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'secret.txt', null, { sizeBytes: 500, capabilities: ['read_metadata', 'preview'] })],
			}),
		);
		expect(rootGrantWithRestrictedTree.ok).toBe(true);
		expect(rootGrantWithRestrictedTree.downloads).toEqual([]);
		expect(rootGrantWithRestrictedTree.excluded.map((e) => e.reason)).toEqual(['download-not-granted']);
	});

	it('refuses non-regular spaces and unconfirmed root capabilities', () => {
		for (const classification of ['secure', 'gxp']) {
			const decision = preflightRootSelection(makeRequest({ space: makeSpace({ classification }) }));
			expect(decision.ok).toBe(false);
			expect(codes(decision)).toContain('space-not-regular');
		}
		const unconfirmed = preflightRootSelection(
			makeRequest({ space: makeSpace({ rootCapabilities: undefined }), nodes: [file(1, 'a.txt')] }),
		);
		expect(unconfirmed.ok).toBe(false);
		expect(codes(unconfirmed)).toContain('root-capabilities-unconfirmed');
		expect(unconfirmed.downloads).toEqual([]);
	});

	it('never downloads through a traverse-only or unconfirmed ancestor', () => {
		const nodes = [
			folder(10, 'Hidden', null, { capabilities: ['traverse'], traverseOnly: true }),
			file(11, 'leak.txt', 10, { sizeBytes: 50 }),
			folder(20, 'Unknown', null, { capabilities: undefined }),
			file(21, 'leak2.txt', 20, { sizeBytes: 60 }),
			file(22, 'fine.txt', null, { sizeBytes: 5 }),
		];
		const decision = preflightRootSelection(makeRequest({ nodes, capacity: { freeBytes: 100 } }));

		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('ancestor-unconfirmed');
		expect(decision.downloads).toEqual([]);
		expect(decision.storage).toMatchObject({ requiredBytes: 5, fileCount: 1 });
		expect(decision.excluded.filter((e) => e.reason === 'ancestor-unconfirmed').map((e) => e.nodeId)).toEqual([11, 21]);
	});

	it('rejects snapshot rows from another space and malformed content metadata', () => {
		const foreign = preflightRootSelection(
			makeRequest({ nodes: [file(1, 'x.txt', null, { spaceId: '8', sizeBytes: 1 })] }),
		);
		expect(foreign.ok).toBe(false);
		expect(codes(foreign)).toContain('snapshot-integrity');
		expect(foreign.downloads).toEqual([]);

		const missingSize = preflightRootSelection(
			makeRequest({ nodes: [file(1, 'x.txt', null, { sizeBytes: null })] }),
		);
		expect(missingSize.ok).toBe(false);
		expect(codes(missingSize)).toContain('size-unconfirmed');
		expect(missingSize.excluded.map((e) => [e.nodeId, e.reason])).toEqual([[1, 'size-unconfirmed']]);
		expect(missingSize.downloads).toEqual([]);
	});

	it('treats only null/omitted version and hash with zero sizeBytes as no-content', () => {
		const omitted = file(6, 'empty.txt', null, { sizeBytes: 0 });
		delete omitted.headVersionId;
		delete omitted.contentSha256;
		const cases: Array<{ label: string; node: NodeSnapshot }> = [
			{
				label: 'null version and hash',
				node: file(6, 'empty.txt', null, { sizeBytes: 0, headVersionId: null, contentSha256: null }),
			},
			{
				label: 'undefined version and hash',
				node: file(6, 'empty.txt', null, { sizeBytes: 0, headVersionId: undefined, contentSha256: undefined }),
			},
			{ label: 'omitted version and hash', node: omitted },
		];
		for (const { label, node } of cases) {
			const decision = preflightRootSelection(makeRequest({ nodes: [node] }));
			expect(decision.ok, label).toBe(true);
			expect(decision.blockers, label).toEqual([]);
			expect(decision.downloads, label).toEqual([]);
			expect(decision.marker, label).not.toBeNull();
			expect(decision.storage, label).toMatchObject({ requiredBytes: 0, fileCount: 0 });
			expect(decision.excluded, label).toEqual([
				{ nodeId: 6, name: 'empty.txt', relPath: 'empty.txt', bytes: 0, reason: 'no-content' },
			]);
		}
	});

	it('fails closed on partial, contradictory or malformed content identity', () => {
		const omitted = (fields: Array<keyof NodeSnapshot>, overrides: Partial<NodeSnapshot> = {}): NodeSnapshot => {
			const node = file(1, 'case.txt', null, overrides);
			for (const field of fields) delete node[field];
			return node;
		};
		const cases: Array<{ label: string; node: NodeSnapshot }> = [
			// Partial identity: one of version/hash present while the other is missing.
			{
				label: 'version present, hash null',
				node: file(1, 'case.txt', null, { headVersionId: 5, contentSha256: null, sizeBytes: 10 }),
			},
			{
				label: 'version present, hash omitted',
				node: omitted(['contentSha256'], { headVersionId: 5, sizeBytes: 10 }),
			},
			{
				label: 'version null, hash present',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: VALID_SHA, sizeBytes: 10 }),
			},
			{
				label: 'version omitted, hash present',
				node: omitted(['headVersionId'], { contentSha256: VALID_SHA, sizeBytes: 0 }),
			},
			{
				label: 'version present, hash null, zero size',
				node: file(1, 'case.txt', null, { headVersionId: 5, contentSha256: null, sizeBytes: 0 }),
			},
			{
				label: 'version null, hash present, zero size',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: VALID_SHA, sizeBytes: 0 }),
			},
			// Contradictory: no version/hash metadata but bytes are claimed or size is unknown.
			{
				label: 'null version/hash, positive size',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: null, sizeBytes: 10 }),
			},
			{
				label: 'omitted version/hash, positive size',
				node: omitted(['headVersionId', 'contentSha256'], { sizeBytes: 10 }),
			},
			{
				label: 'null version/hash, null size',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: null, sizeBytes: null }),
			},
			{
				label: 'null version/hash, omitted size',
				node: omitted(['sizeBytes'], { headVersionId: null, contentSha256: null }),
			},
			{
				label: 'null version/hash, negative size',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: null, sizeBytes: -1 }),
			},
			{
				label: 'null version/hash, wrong-type size',
				node: file(1, 'case.txt', null, {
					headVersionId: null,
					contentSha256: null,
					sizeBytes: '0' as unknown as number,
				}),
			},
			// Malformed values alongside a missing field (previously fail-open no-content).
			{
				label: 'invalid version, null hash',
				node: file(1, 'case.txt', null, { headVersionId: 0, contentSha256: null, sizeBytes: 10 }),
			},
			{
				label: 'wrong-type version, null hash',
				node: file(1, 'case.txt', null, {
					headVersionId: '5' as unknown as number,
					contentSha256: null,
					sizeBytes: 10,
				}),
			},
			{
				label: 'invalid version, omitted hash',
				node: omitted(['contentSha256'], { headVersionId: 0, sizeBytes: 10 }),
			},
			{
				label: 'wrong-type version, omitted hash',
				node: omitted(['contentSha256'], {
					headVersionId: {} as unknown as number,
					sizeBytes: 10,
				}),
			},
			{
				label: 'wrong-type hash, null version',
				node: file(1, 'case.txt', null, {
					headVersionId: null,
					contentSha256: 42 as unknown as string,
					sizeBytes: 10,
				}),
			},
			{
				label: 'wrong-type hash, omitted version',
				node: omitted(['headVersionId'], {
					contentSha256: 42 as unknown as string,
					sizeBytes: 10,
				}),
			},
			{
				label: 'empty hash, null version',
				node: file(1, 'case.txt', null, { headVersionId: null, contentSha256: '', sizeBytes: 10 }),
			},
			// Malformed values with both fields present.
			{
				label: 'invalid version, valid hash',
				node: file(1, 'case.txt', null, { headVersionId: 1.5, contentSha256: VALID_SHA, sizeBytes: 10 }),
			},
			{
				label: 'valid version, empty hash',
				node: file(1, 'case.txt', null, { headVersionId: 5, contentSha256: '', sizeBytes: 10 }),
			},
			{
				label: 'valid version, wrong-type hash',
				node: file(1, 'case.txt', null, {
					headVersionId: 5,
					contentSha256: {} as unknown as string,
					sizeBytes: 10,
				}),
			},
		];
		for (const { label, node } of cases) {
			const decision = preflightRootSelection(makeRequest({ nodes: [node] }));
			expect(decision.ok, label).toBe(false);
			expect(codes(decision), label).toEqual(['snapshot-integrity']);
			expect(decision.downloads, label).toEqual([]);
			expect(decision.marker, label).toBeNull();
			expect(decision.excluded.map((e) => [e.nodeId, e.reason]), label).toEqual([[1, 'content-unconfirmed']]);
		}
	});

	it('requires contentSha256 to be an exact 64-character hexadecimal digest', () => {
		const valid = '0123456789abcdef'.repeat(4);
		expect(valid).toHaveLength(64);

		for (const accepted of [valid, valid.toUpperCase()]) {
			const decision = preflightRootSelection(
				makeRequest({ nodes: [file(1, 'ok.txt', null, { contentSha256: accepted })] }),
			);
			expect(decision.ok, accepted).toBe(true);
			expect(decision.downloads.map((d) => d.contentSha256), accepted).toEqual([accepted]);
		}

		const rejected = [
			'   ',
			'deadbeef',
			'g'.repeat(64),
			` ${'a'.repeat(64)}`,
			`${'a'.repeat(64)} `,
			'a'.repeat(63),
			'a'.repeat(65),
			`0x${'a'.repeat(62)}`,
			`sha256:${'a'.repeat(64)}`,
			`${'a'.repeat(32)} ${'a'.repeat(31)}`,
			`${'a'.repeat(63)}\n`,
		];
		for (const bad of rejected) {
			const decision = preflightRootSelection(
				makeRequest({ nodes: [file(1, 'bad.txt', null, { contentSha256: bad })] }),
			);
			expect(decision.ok, JSON.stringify(bad)).toBe(false);
			expect(codes(decision), JSON.stringify(bad)).toContain('snapshot-integrity');
			expect(decision.downloads, JSON.stringify(bad)).toEqual([]);
			expect(decision.marker, JSON.stringify(bad)).toBeNull();
			expect(decision.excluded.map((e) => [e.nodeId, e.reason]), JSON.stringify(bad)).toEqual([
				[1, 'content-unconfirmed'],
			]);
		}
	});
});

describe('preflight — capacity shortfall', () => {
	it('charges only included heads without an exact resident object and version', () => {
		const request = makeRequest({ nodes: [file(1, 'kept'), file(2, 'other')] });
		const [prior] = preflightRootSelection(request).downloads;
		const local = { excludes: ['other'], resident: new Map([[1, prior]]) };
		request.capacity.freeBytes = 0;
		const resumed = preflightRootSelection(request, local);
		expect(resumed.downloads).toEqual([prior]);
		expect(resumed.storage.requiredBytes).toBe(0);
		local.resident.set(1, { ...prior, headVersionId: 9 });
		const changed = preflightRootSelection(request, local);
		expect(changed.ok).toBe(false);
		expect(changed.storage.affectedFiles).toEqual([{ nodeId: 1, relPath: 'kept', bytes: 100 }]);
	});

	it('passes when free bytes equal the requirement and lists nothing as affected', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'a.bin', null, { sizeBytes: 100 }), file(2, 'b.bin', null, { sizeBytes: 250 })],
				capacity: { freeBytes: 350 },
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.storage).toMatchObject({ requiredBytes: 350, shortfallBytes: 0, affectedFiles: [] });
		expect(decision.downloads).toHaveLength(2);
	});

	it('blocks on a shortfall and lists the uncovered files in stable path order', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'zeta.bin', null, { sizeBytes: 100 }),
					file(2, 'alpha.bin', null, { sizeBytes: 250 }),
					file(3, 'middle.bin', null, { sizeBytes: 60 }),
				],
				capacity: { freeBytes: 150 },
			}),
		);

		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('capacity-shortfall');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.storage.requiredBytes).toBe(410);
		expect(decision.storage.fileCount).toBe(3);
		expect(decision.storage.freeBytes).toBe(150);
		expect(decision.storage.shortfallBytes).toBe(260);
		expect(decision.storage.affectedFiles).toEqual([
			{ nodeId: 2, relPath: 'alpha.bin', bytes: 250 },
			{ nodeId: 1, relPath: 'zeta.bin', bytes: 100 },
		]);
	});

	it('handles a zero-byte budget and refuses an unknown or invalid free-space probe', () => {
		const zeroFits = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'empty.txt', null, { sizeBytes: 0 })],
				capacity: { freeBytes: 0 },
			}),
		);
		expect(zeroFits.ok).toBe(true);

		const zeroShortfall = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'one.txt', null, { sizeBytes: 1 }), file(2, 'two.txt', null, { sizeBytes: 2 })],
				capacity: { freeBytes: 0 },
			}),
		);
		expect(zeroShortfall.ok).toBe(false);
		expect(zeroShortfall.storage.shortfallBytes).toBe(3);
		expect(zeroShortfall.storage.affectedFiles.map((f) => f.relPath)).toEqual(['one.txt', 'two.txt']);

		for (const freeBytes of [null, -1, 1.5, Number.NaN]) {
			const unknown = preflightRootSelection(
				makeRequest({ nodes: [file(1, 'a.txt', null, { sizeBytes: 5 })], capacity: { freeBytes } }),
			);
			expect(unknown.ok, String(freeBytes)).toBe(false);
			expect(codes(unknown)).toContain('capacity-unknown');
			expect(unknown.storage.freeBytes).toBeNull();
			expect(unknown.storage.shortfallBytes).toBeNull();
			expect(unknown.storage.affectedFiles).toEqual([]);
			expect(unknown.downloads).toEqual([]);
		}
	});

	it('does not count folder rows or restricted files toward required bytes', () => {
		const nodes = [
			folder(10, 'Docs', null, { sizeBytes: 9_999 }),
			file(11, 'a.txt', 10, { sizeBytes: 40 }),
			file(12, 'secret.txt', 10, { sizeBytes: 9_999, capabilities: ['read_metadata'] }),
		];
		const decision = preflightRootSelection(makeRequest({ nodes, capacity: { freeBytes: 40 } }));
		expect(decision.ok).toBe(true);
		expect(decision.storage).toMatchObject({ requiredBytes: 40, fileCount: 1, shortfallBytes: 0 });
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['Docs/a.txt']);
	});
});

describe('preflight — target, markers and nesting', () => {
	it('accepts an empty unmarked directory and resumes a directory whose marker matches', () => {
		const empty = preflightRootSelection(makeRequest({ target: makeDirectory([]) }));
		expect(empty.ok).toBe(true);
		expect(empty.marker).not.toBeNull();

		const resumed = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'a.txt', null, { sizeBytes: 5 })],
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'a.txt'], {
					rootMarker: { state: 'present', value: makeMarker() },
				}),
			}),
		);
		expect(resumed.ok).toBe(true);
		expect(resumed.downloads.map((d) => d.nodeId)).toEqual([1]);
	});

	it('refuses a non-empty directory with no marker instead of adopting its data', () => {
		const decision = preflightRootSelection(
			makeRequest({ target: makeDirectory(['old.txt', 'photos'], { rootMarker: { state: 'absent' } }) }),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('target-not-empty');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.existingDataPreserved).toBe(true);
	});

	it('refuses a directory bound to another identity, even for a same-named space/account', () => {
		const cases = [
			makeMarker(makeBinding({ spaceId: '8' })), // same name, different stable space
			makeMarker(makeBinding({ origin: 'https://other.example.test' })), // different service origin
			makeMarker(makeBinding({ accountId: '42' })), // different account
		];
		for (const existing of cases) {
			const decision = preflightRootSelection(
				makeRequest({
					target: makeDirectory([ROOT_MARKER_FILE_NAME, 'keep.txt'], {
						rootMarker: { state: 'present', value: existing },
					}),
				}),
			);
			expect(decision.ok).toBe(false);
			expect(codes(decision)).toContain('root-bound-to-other-identity');
			expect(decision.downloads).toEqual([]);
			expect(decision.marker).toBeNull();
			expect(decision.existingDataPreserved).toBe(true);
		}
	});

	it('refuses a directory managed by another sync manager and any malformed/unreadable marker', () => {
		const otherManager = preflightRootSelection(
			makeRequest({
				target: makeDirectory([ROOT_MARKER_FILE_NAME], {
					rootMarker: { state: 'present', value: makeMarker(makeBinding(), 'device-manager-b') },
				}),
			}),
		);
		expect(otherManager.ok).toBe(false);
		expect(codes(otherManager)).toContain('root-managed-by-other-manager');

		for (const rootMarker of [
			{ state: 'present' as const, value: { schema: 'nope', managerId: MANAGER } },
			{ state: 'unreadable' as const },
		]) {
			const decision = preflightRootSelection(makeRequest({ target: makeDirectory([ROOT_MARKER_FILE_NAME], { rootMarker }) }));
			expect(decision.ok).toBe(false);
			expect(codes(decision)).toContain('root-marker-invalid');
			expect(decision.downloads).toEqual([]);
		}

		const unreportedMarker = preflightRootSelection(
			makeRequest({ target: makeDirectory([ROOT_MARKER_FILE_NAME], { rootMarker: { state: 'absent' } }) }),
		);
		expect(unreportedMarker.ok).toBe(false);
		expect(codes(unreportedMarker)).toContain('root-marker-invalid');
	});

	it('refuses directories carrying another sync manager marker or overlapping another root', () => {
		for (const marker of ['.dropbox', '.onedrive', '.stfolder', '.sync']) {
			const decision = preflightRootSelection(makeRequest({ target: makeDirectory([marker, 'keep.txt']) }));
			expect(decision.ok, marker).toBe(false);
			expect(codes(decision), marker).toContain('other-sync-manager');
			expect(decision.downloads).toEqual([]);
		}

		// desktop.ini alone is an ordinary Windows folder marker, not proof of sync.
		const desktopIniOnly = preflightRootSelection(makeRequest({ target: makeDirectory(['desktop.ini']) }));
		expect(codes(desktopIniOnly)).not.toContain('other-sync-manager');
		expect(codes(desktopIniOnly)).toContain('target-not-empty');

		const insideOtherRoot = preflightRootSelection(
			makeRequest({
				target: makeTarget({ path: 'C:\\Users\\ada\\OneDrive\\Setjoin', canonicalPath: 'C:\\Users\\ada\\OneDrive\\Setjoin' }),
				otherSyncRoots: ['C:\\Users\\ada\\OneDrive'],
			}),
		);
		expect(insideOtherRoot.ok).toBe(false);
		expect(codes(insideOtherRoot)).toContain('other-sync-manager');

		const containsOtherRoot = preflightRootSelection(
			makeRequest({ target: makeDirectory([]), otherSyncRoots: ['C:\\Users\\ada\\SetjoinSync\\Space7\\Dropbox'] }),
		);
		expect(containsOtherRoot.ok).toBe(false);
		expect(codes(containsOtherRoot)).toContain('other-sync-manager');

		const siblingBoundary = preflightRootSelection(
			makeRequest({ otherSyncRoots: ['C:\\Users\\ada\\OneDrive2'] }),
		);
		expect(codes(siblingBoundary)).not.toContain('other-sync-manager');
	});

	it('refuses a target nested inside, or containing, an already-known sync root', () => {
		const known: KnownRoot = { managerId: MANAGER, binding: makeBinding(), path: 'C:\\Users\\ada\\SetjoinSync' };
		const insideKnown = preflightRootSelection(makeRequest({ knownRoots: [known] }));
		expect(insideKnown.ok).toBe(false);
		expect(codes(insideKnown)).toContain('nested-root');
		expect(insideKnown.downloads).toEqual([]);

		const knownChild: KnownRoot = {
			managerId: MANAGER,
			binding: makeBinding(),
			path: 'c:/users/ADA/setjoinsync/space7/child',
		};
		const containsKnown = preflightRootSelection(makeRequest({ knownRoots: [knownChild] }));
		expect(containsKnown.ok).toBe(false);
		expect(codes(containsKnown)).toContain('nested-root');

		const siblingKnown: KnownRoot = {
			managerId: MANAGER,
			binding: makeBinding(),
			path: 'C:\\Users\\ada\\SetjoinSync2\\Space7',
		};
		const sibling = preflightRootSelection(makeRequest({ knownRoots: [siblingKnown] }));
		expect(codes(sibling)).not.toContain('nested-root');
		expect(sibling.ok).toBe(true);
	});

	it('checks known roots at the same path for identity and manager conflicts', () => {
		const samePathOtherBinding = preflightRootSelection(
			makeRequest({
				knownRoots: [{ managerId: MANAGER, binding: makeBinding({ spaceId: '8' }), path: TARGET }],
			}),
		);
		expect(samePathOtherBinding.ok).toBe(false);
		expect(codes(samePathOtherBinding)).toContain('root-bound-to-other-identity');

		const samePathOtherManager = preflightRootSelection(
			makeRequest({
				knownRoots: [{ managerId: 'device-manager-b', binding: makeBinding(), path: TARGET }],
			}),
		);
		expect(samePathOtherManager.ok).toBe(false);
		expect(codes(samePathOtherManager)).toContain('root-managed-by-other-manager');

		const sameRootSameManager = preflightRootSelection(
			makeRequest({
				knownRoots: [{ managerId: MANAGER, binding: makeBinding(), path: TARGET }],
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'a.txt'], {
					rootMarker: { state: 'present', value: makeMarker() },
				}),
			}),
		);
		expect(sameRootSameManager.ok).toBe(true);
	});

	it('does not report a redundant manager conflict for an invalid caller managerId', () => {
		const decision = preflightRootSelection(
			makeRequest({
				managerId: ' invalid manager ',
				knownRoots: [{ managerId: MANAGER, binding: makeBinding(), path: TARGET }],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('invalid-manager-id');
		expect(codes(decision)).not.toContain('root-managed-by-other-manager');
	});

	it('refuses volume roots, protected locations, reparse points and unresolved paths', () => {
		const volumeRoot = preflightRootSelection(
			makeRequest({ target: makeTarget({ path: 'C:\\', canonicalPath: 'C:\\' }) }),
		);
		expect(codes(volumeRoot)).toContain('target-volume-root');

		const uncRoot = preflightRootSelection(
			makeRequest({
				target: makeTarget({ path: '\\\\fileserver\\share', canonicalPath: '\\\\fileserver\\share' }),
				capacity: { freeBytes: 100 },
			}),
		);
		expect(codes(uncRoot)).toContain('target-volume-root');

		const protectedTarget = preflightRootSelection(
			makeRequest({
				target: makeTarget({
					path: 'C:\\Windows\\System32\\Setjoin',
					canonicalPath: 'C:\\Windows\\System32\\Setjoin',
				}),
				protectedPaths: ['C:\\Windows'],
			}),
		);
		expect(codes(protectedTarget)).toContain('protected-path');

		const protectedPrefixSibling = preflightRootSelection(
			makeRequest({
				target: makeTarget({
					path: 'C:\\WindowsSync\\Setjoin',
					canonicalPath: 'C:\\WindowsSync\\Setjoin',
				}),
				protectedPaths: ['C:\\Windows'],
			}),
		);
		expect(codes(protectedPrefixSibling)).not.toContain('protected-path');

		const reparse = preflightRootSelection(makeRequest({ target: makeTarget({ reparsePoint: true }) }));
		expect(codes(reparse)).toContain('target-reparse-point');

		const unresolved = preflightRootSelection(
			makeRequest({ target: makeTarget({ canonicalPath: null, kind: 'directory', entryNames: [] }) }),
		);
		expect(codes(unresolved)).toContain('target-path-unresolved');
		expect(unresolved.targetPath).toBeNull();

		const invalid = preflightRootSelection(
			makeRequest({ target: makeTarget({ path: 'relative\\path', canonicalPath: 'relative\\path' }) }),
		);
		expect(codes(invalid)).toContain('target-path-invalid');

		const aFile = preflightRootSelection(
			makeRequest({ target: makeTarget({ kind: 'file', entryNames: undefined, rootMarker: { state: 'absent' } }) }),
		);
		expect(codes(aFile)).toContain('target-not-directory');

		const unobservedEntries = preflightRootSelection(
			makeRequest({ target: makeTarget({ kind: 'directory', entryNames: undefined, rootMarker: { state: 'absent' } }) }),
		);
		expect(codes(unobservedEntries)).toContain('target-contents-unconfirmed');
	});

	it('fails closed unless reparsePoint is explicitly observed as false', () => {
		const trueDecision = preflightRootSelection(makeRequest({ target: makeTarget({ reparsePoint: true }) }));
		expect(trueDecision.ok).toBe(false);
		expect(codes(trueDecision)).toContain('target-reparse-point');
		expect(trueDecision.downloads).toEqual([]);
		expect(trueDecision.marker).toBeNull();

		// Malformed non-boolean observations must never be read as "not a reparse point".
		const malformed: unknown[] = [1, 0, 'true', 'false', {}, [], Number.NaN];
		for (const reparsePoint of malformed) {
			const decision = preflightRootSelection(
				makeRequest({
					nodes: [file(1, 'ok.txt', null, { sizeBytes: 5 })],
					target: makeTarget({ reparsePoint: reparsePoint as boolean }),
				}),
			);
			expect(decision.ok, JSON.stringify(reparsePoint)).toBe(false);
			expect(codes(decision), JSON.stringify(reparsePoint)).toContain('target-reparse-point');
			expect(decision.downloads, JSON.stringify(reparsePoint)).toEqual([]);
			expect(decision.marker, JSON.stringify(reparsePoint)).toBeNull();
			expect(decision.existingDataPreserved, JSON.stringify(reparsePoint)).toBe(true);
		}

		// An omitted/null reparse observation is unconfirmed, not implicitly false.
		const omittedTarget: Partial<LocalTargetObservation> = { ...makeTarget() };
		delete omittedTarget.reparsePoint;
		for (const target of [
			omittedTarget as LocalTargetObservation,
			makeTarget({ reparsePoint: undefined }),
			makeTarget({ reparsePoint: null as unknown as boolean }),
		]) {
			const decision = preflightRootSelection(
				makeRequest({ nodes: [file(1, 'ok.txt', null, { sizeBytes: 5 })], target }),
			);
			expect(decision.ok, JSON.stringify(target.reparsePoint ?? 'omitted')).toBe(false);
			expect(codes(decision), JSON.stringify(target.reparsePoint ?? 'omitted')).toContain('target-path-unresolved');
			expect(decision.downloads).toEqual([]);
			expect(decision.marker).toBeNull();
		}
	});

	it('fails closed when path and canonicalPath contradict each other with reparsePoint false', () => {
		const contradictions = [
			{ path: 'C:\\Users\\ada\\A', canonicalPath: 'C:\\Users\\ada\\B' },
			{ path: 'C:\\Users\\ada\\A', canonicalPath: 'D:\\Users\\ada\\A' },
		];
		for (const { path, canonicalPath } of contradictions) {
			const decision = preflightRootSelection(
				makeRequest({
					nodes: [file(1, 'ok.txt', null, { sizeBytes: 5 })],
					target: makeTarget({ path, canonicalPath, reparsePoint: false }),
				}),
			);
			expect(decision.ok, `${path} vs ${canonicalPath}`).toBe(false);
			expect(codes(decision), `${path} vs ${canonicalPath}`).toContain('target-path-unresolved');
			expect(decision.downloads).toEqual([]);
			expect(decision.marker).toBeNull();
			expect(decision.existingDataPreserved).toBe(true);
		}
	});

	it('accepts equivalent path and canonicalPath representations', () => {
		const representations: [string, string][] = [
			['\\\\?\\C:\\Users\\ada\\SetjoinSync\\Space7', 'c:/Users/ada/SetjoinSync/Space7/'],
			['C:\\USERS\\ADA\\setjoinsync\\space7\\.', '\\\\?\\c:\\Users\\ada\\SetjoinSync\\Space7'],
			['C:\\Users\\ada\\SetjoinSync\\..\\SetjoinSync\\Space7', 'C:\\Users\\ada\\SetjoinSync\\Space7\\'],
			['C:/Users/ada/./SetjoinSync/Space7/', '\\\\?\\C:\\Users\\ada\\SetjoinSync\\Space7'],
		];
		for (const [path, canonicalPath] of representations) {
			const decision = preflightRootSelection(
				makeRequest({ nodes: [], target: makeTarget({ path, canonicalPath }) }),
			);
			expect(decision.ok, `${path} vs ${canonicalPath}`).toBe(true);
			expect(codes(decision), `${path} vs ${canonicalPath}`).not.toContain('target-path-unresolved');
			expect(decision.targetPath, `${path} vs ${canonicalPath}`).toBe(TARGET);
		}
	});

	it('rejects malformed registry/policy path entries instead of ignoring them', () => {
		const invalidKnown = preflightRootSelection(
			makeRequest({ knownRoots: [{ managerId: MANAGER, binding: makeBinding(), path: 'relative\\root' }] }),
		);
		expect(codes(invalidKnown)).toContain('root-registry-invalid');

		const invalidOther = preflightRootSelection(makeRequest({ otherSyncRoots: ['relative\\other'] }));
		expect(codes(invalidOther)).toContain('root-registry-invalid');

		const invalidProtected = preflightRootSelection(makeRequest({ protectedPaths: ['relative\\protected'] }));
		expect(codes(invalidProtected)).toContain('root-registry-invalid');
	});
});

describe('preflight — remote path collisions and unsafe names', () => {
	it('blocks case-insensitive file collisions instead of letting one overwrite the other', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'Report.txt', null, { sizeBytes: 10 }),
					file(2, 'report.txt', null, { sizeBytes: 20 }),
				],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('name-collision');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.storage.requiredBytes).toBe(30);
		expect(decision.blockers.find((b) => b.code === 'name-collision')?.nodeIds).toEqual([1, 2]);
	});

	it('blocks colliding folder names, including a file/folder name clash', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					folder(10, 'Docs'),
					file(11, 'a.txt', 10, { sizeBytes: 10 }),
					folder(20, 'docs'),
					file(21, 'b.txt', 20, { sizeBytes: 10 }),
					file(12, 'DOCS', null, { sizeBytes: 1 }),
				],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('name-collision');
		expect(decision.downloads).toEqual([]);
		expect(decision.blockers.find((b) => b.code === 'name-collision')?.nodeIds).toEqual([10, 12, 20]);
	});

	it('keeps same-named files in different folders as distinct stable objects', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					folder(10, 'A'),
					file(11, 'report.txt', 10, { sizeBytes: 1 }),
					folder(20, 'B'),
					file(21, 'report.txt', 20, { sizeBytes: 2 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => [d.nodeId, d.relPath])).toEqual([
			[11, 'A/report.txt'],
			[21, 'B/report.txt'],
		]);
	});

	it('excludes files whose Windows path cannot be materialized, while syncing safe files', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'safe.txt', null, { sizeBytes: 5 }),
					file(2, 'bad:name.txt', null, { sizeBytes: 50 }),
					file(3, 'CON', null, { sizeBytes: 50 }),
					file(4, 'trailing.', null, { sizeBytes: 50 }),
					folder(10, 'bad/name'),
					file(11, 'child.txt', 10, { sizeBytes: 50 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.nodeId)).toEqual([1]);
		expect(decision.storage.requiredBytes).toBe(5);
		expect(decision.storage.fileCount).toBe(1);
		expect(
			decision.excluded
				.filter((e) => e.reason === 'unsafe-local-name')
				.map((e) => e.nodeId)
				.sort((a, b) => a - b),
		).toEqual([2, 3, 4, 11]);
	});
});

describe('failure boundaries and policy composition', () => {
	it('does not treat inherited object keys as foreign sync markers', () => {
		expect(detectForeignSyncMarkers(['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'])).toEqual([]);
		expect(detectForeignSyncMarkers(['.STFOLDER', 'constructor'])).toEqual([
			{ name: '.STFOLDER', manager: 'Syncthing' },
		]);

		const inherited = preflightRootSelection(makeRequest({ target: makeDirectory(['constructor', 'notes.txt']) }));
		expect(codes(inherited)).not.toContain('other-sync-manager');
		expect(codes(inherited)).toContain('target-not-empty');
	});

	it('rejects an unrecognized root-marker observation instead of accepting existing data', () => {
		const malformed: unknown[] = [{ state: 'unknown' }, {}, { state: 'present' }, 'absent', 7];
		for (const rootMarker of malformed) {
			for (const entries of [[], ['keep.txt'], [ROOT_MARKER_FILE_NAME, 'keep.txt']]) {
				const decision = preflightRootSelection(
					makeRequest({
						target: makeDirectory(entries, {
							rootMarker: rootMarker as LocalTargetObservation['rootMarker'],
						}),
					}),
				);
				expect(decision.ok, JSON.stringify({ rootMarker, entries })).toBe(false);
				expect(codes(decision), JSON.stringify(rootMarker)).toContain('root-marker-invalid');
				expect(decision.downloads).toEqual([]);
				expect(decision.marker).toBeNull();
				expect(decision.existingDataPreserved).toBe(true);
			}
		}
	});

	it('refuses malformed traverseOnly flags instead of inferring permission from them', () => {
		const direct = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'leak.txt', null, { sizeBytes: 10, traverseOnly: 'true' as unknown as boolean })],
			}),
		);
		expect(direct.ok).toBe(false);
		expect(codes(direct)).toContain('snapshot-integrity');
		expect(direct.downloads).toEqual([]);

		const ancestor = preflightRootSelection(
			makeRequest({
				nodes: [
					folder(10, 'Hidden', null, { traverseOnly: 1 as unknown as boolean }),
					file(11, 'leak.txt', 10, { sizeBytes: 10 }),
				],
			}),
		);
		expect(ancestor.ok).toBe(false);
		expect(codes(ancestor)).toContain('snapshot-integrity');
		expect(ancestor.downloads).toEqual([]);
		expect(ancestor.storage).toMatchObject({ requiredBytes: 0, fileCount: 0 });
	});

	it('fails closed when parentId is omitted, undefined or not a valid node id', () => {
		const omitted: Partial<NodeSnapshot> = file(1, 'omitted.txt', null, { sizeBytes: 11 });
		delete omitted.parentId;
		const nodes: NodeSnapshot[] = [
			omitted as NodeSnapshot,
			file(2, 'undefined.txt', null, { sizeBytes: 12, parentId: undefined as unknown as null }),
			file(3, 'zero.txt', 0 as unknown as null, { sizeBytes: 13 }),
			file(4, 'fractional.txt', 1.5 as unknown as null, { sizeBytes: 14 }),
			file(5, 'string-id.txt', '10' as unknown as null, { sizeBytes: 15 }),
		];
		const decision = preflightRootSelection(makeRequest({ nodes }));

		expect(decision.ok).toBe(false);
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.storage).toMatchObject({ requiredBytes: 0, fileCount: 0 });
		expect(
			[...decision.excluded].sort((a, b) => a.nodeId - b.nodeId).map((e) => [e.nodeId, e.relPath, e.reason]),
		).toEqual([
			[1, null, 'ancestor-unconfirmed'],
			[2, null, 'ancestor-unconfirmed'],
			[3, null, 'ancestor-unconfirmed'],
			[4, null, 'ancestor-unconfirmed'],
			[5, null, 'ancestor-unconfirmed'],
		]);
		const integrityBlockers = decision.blockers.filter((b) => b.code === 'snapshot-integrity');
		expect(integrityBlockers).toHaveLength(5);
		for (const blocker of integrityBlockers) {
			expect(blocker.detail).toContain('parentId');
		}
	});

	it('reports an unconfirmed total instead of a zero shortfall when byte sums overflow', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'huge-a.bin', null, { sizeBytes: Number.MAX_SAFE_INTEGER }),
					file(2, 'huge-b.bin', null, { sizeBytes: 1 }),
				],
				capacity: { freeBytes: Number.MAX_SAFE_INTEGER },
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('size-unconfirmed');
		expect(codes(decision)).not.toContain('capacity-shortfall');
		expect(decision.storage.freeBytes).toBe(Number.MAX_SAFE_INTEGER);
		expect(decision.storage.shortfallBytes).toBeNull();
		expect(decision.storage.affectedFiles).toEqual([]);
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
	});

	it('never throws for a missing or non-object request', () => {
		for (const bad of [null, undefined, 'request', 7] as unknown[]) {
			const decision = preflightRootSelection(bad as RootSelectionRequest);
			expect(decision.ok, String(bad)).toBe(false);
			expect(decision.downloads).toEqual([]);
			expect(decision.marker).toBeNull();
			expect(decision.existingDataPreserved).toBe(true);
			expect(codes(decision)).toEqual(
				expect.arrayContaining([
					'invalid-manager-id',
					'invalid-server-origin',
					'invalid-identity',
					'space-not-regular',
					'root-capabilities-unconfirmed',
					'capacity-unknown',
					'target-path-invalid',
				]),
			);
		}
	});

	it('refuses a target reported missing while the probe lists existing entries', () => {
		const decision = preflightRootSelection(
			makeRequest({ target: makeTarget({ kind: 'missing', entryNames: ['old.txt'] }) }),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('target-contents-unconfirmed');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.existingDataPreserved).toBe(true);
	});

	it('refuses a marker whose contents were observed but which the directory listing omits', () => {
		for (const entries of [[], ['keep.txt']]) {
			const decision = preflightRootSelection(
				makeRequest({
					target: makeDirectory(entries, { rootMarker: { state: 'present', value: makeMarker() } }),
				}),
			);
			expect(decision.ok, JSON.stringify(entries)).toBe(false);
			expect(codes(decision)).toContain('root-marker-invalid');
			expect(decision.downloads).toEqual([]);
			expect(decision.marker).toBeNull();
		}
	});

	it('never materializes Setjoin or foreign sync control names at any path depth from remote content', () => {
		expect(isReservedRootEntryName(ROOT_MARKER_FILE_NAME.toUpperCase())).toBe(true);
		expect(isReservedRootEntryName('.OneDrive')).toBe(true);
		expect(isReservedRootEntryName('constructor')).toBe(false);
		expect(isReservedRootEntryName('Docs')).toBe(false);

		const nodes = [
			file(1, '.dropbox', null, { sizeBytes: 10 }),
			file(2, '.ONEDRIVE', null, { sizeBytes: 20 }),
			file(3, ROOT_MARKER_FILE_NAME, null, { sizeBytes: 30 }),
			folder(10, 'Docs'),
			file(11, '.stfolder', 10, { sizeBytes: 40 }),
			folder(12, '.stfolder', 10),
			file(13, 'x.txt', 12, { sizeBytes: 45 }),
			folder(14, '.dropbox', 10),
			file(15, 'y.txt', 14, { sizeBytes: 55 }),
			file(16, '.dropbox', 10, { sizeBytes: 41 }),
			file(17, 'inner.txt', 10, { sizeBytes: 50 }),
			file(4, 'ok.txt', null, { sizeBytes: 60 }),
		];
		const decision = preflightRootSelection(makeRequest({ nodes }));
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['Docs/inner.txt', 'ok.txt']);
		expect(decision.storage).toMatchObject({ requiredBytes: 110, fileCount: 2, shortfallBytes: 0 });
		expect(decision.excluded).toEqual([
			{ nodeId: 2, name: '.ONEDRIVE', relPath: '.ONEDRIVE', bytes: 20, reason: 'reserved-local-name' },
			{ nodeId: 1, name: '.dropbox', relPath: '.dropbox', bytes: 10, reason: 'reserved-local-name' },
			{
				nodeId: 3,
				name: ROOT_MARKER_FILE_NAME,
				relPath: ROOT_MARKER_FILE_NAME,
				bytes: 30,
				reason: 'reserved-local-name',
			},
			{ nodeId: 16, name: '.dropbox', relPath: 'Docs/.dropbox', bytes: 41, reason: 'reserved-local-name' },
			{ nodeId: 15, name: 'y.txt', relPath: 'Docs/.dropbox/y.txt', bytes: 55, reason: 'reserved-local-name' },
			{ nodeId: 11, name: '.stfolder', relPath: 'Docs/.stfolder', bytes: 40, reason: 'reserved-local-name' },
			{ nodeId: 13, name: 'x.txt', relPath: 'Docs/.stfolder/x.txt', bytes: 45, reason: 'reserved-local-name' },
		]);

		// Applying the decision (marker + allowed top-level entries) must leave a
		// root that passes this same preflight again — no self-poisoning marker.
		const topLevel = [ROOT_MARKER_FILE_NAME];
		for (const download of decision.downloads) {
			const segment = download.relPath.split('/')[0];
			if (segment && !topLevel.includes(segment)) topLevel.push(segment);
		}
		const resumed = preflightRootSelection(
			makeRequest({
				nodes,
				target: makeDirectory(topLevel, {
					rootMarker: { state: 'present', value: decision.marker as RootMarker },
				}),
			}),
		);
		expect(resumed.ok).toBe(true);
		expect(resumed.downloads).toEqual(decision.downloads);
		expect(codes(resumed)).not.toContain('other-sync-manager');
	});

	it('excludes DOS 8.3 short-name aliases of reserved control names at any path depth', () => {
		const aliases = ['SETJOI~1.JSO', 'setjoi~1.jso', 'ONEDRI~1', 'DROPBO~1', 'STFOLD~1', 'STIGNO~1'];
		for (const alias of aliases) {
			expect(isSafeWindowsSegment(alias), alias).toBe(false);
			expect(isReservedRootEntryName(alias), alias).toBe(true);
		}
		expect(isSafeWindowsSegment('notes~draft.txt')).toBe(true);
		expect(isReservedRootEntryName('notes~draft.txt')).toBe(false);

		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'SETJOI~1.JSO', null, { sizeBytes: 10 }),
					file(2, 'setjoi~1.jso', null, { sizeBytes: 11 }),
					file(3, 'ONEDRI~1', null, { sizeBytes: 12 }),
					file(4, 'DROPBO~1', null, { sizeBytes: 13 }),
					file(5, 'STFOLD~1', null, { sizeBytes: 14 }),
					file(6, 'STIGNO~1', null, { sizeBytes: 15 }),
					folder(10, 'Docs'),
					file(11, 'SETJOI~1.JSO', 10, { sizeBytes: 16 }),
					file(12, 'notes~draft.txt', 10, { sizeBytes: 17 }),
					file(13, 'keep.txt', null, { sizeBytes: 5 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['Docs/notes~draft.txt', 'keep.txt']);
		expect(decision.storage).toMatchObject({ requiredBytes: 22, fileCount: 2, shortfallBytes: 0 });
		expect(decision.excluded.map((e) => e.nodeId).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 11]);
		for (const excluded of decision.excluded) {
			expect(['unsafe-local-name', 'reserved-local-name'], excluded.relPath ?? '').toContain(excluded.reason);
		}
		expect(decision.excluded.find((e) => e.nodeId === 11)?.relPath).toBe('Docs/SETJOI~1.JSO');
	});

	it('excludes a child file inside a root-level reserved folder from remote content', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					folder(10, '.dropbox'),
					file(11, 'child.txt', 10, { sizeBytes: 7 }),
					file(12, 'keep.txt', null, { sizeBytes: 3 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['keep.txt']);
		expect(decision.storage).toMatchObject({ requiredBytes: 3, fileCount: 1, shortfallBytes: 0 });
		expect(decision.excluded).toEqual([
			{
				nodeId: 11,
				name: 'child.txt',
				relPath: '.dropbox/child.txt',
				bytes: 7,
				reason: 'reserved-local-name',
			},
		]);
	});

	it('keeps display labels, origin casing and Windows path aliases out of the binding', () => {
		const canonical = makeBinding();
		const marker = makeMarker(canonical);
		const decision = preflightRootSelection(
			makeRequest({
				serverOrigin: 'HTTPS://Drive.Example.Test:443/',
				accountId: 41,
				accountLabel: 'Ada (renamed)',
				space: makeSpace({ name: 'Renamed Finance' }),
				nodes: [file(1, 'a.txt', null, { sizeBytes: 5 })],
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'a.txt'], {
					path: '\\\\?\\C:\\Users\\ada\\SetjoinSync\\Space7',
					canonicalPath: 'c:/Users/ada/SetjoinSync/Space7/',
					rootMarker: { state: 'present', value: marker },
				}),
				knownRoots: [{ managerId: MANAGER, binding: canonical, path: 'c:/users/ada/SETJOINSYNC/space7/' }],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.binding).toEqual(canonical);
		expect(decision.targetPath).toBe(TARGET);
		expect(decision.suggestedDirectoryName).toBe(rootDirectoryName(canonical));
		expect(decision.marker).toEqual(marker);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['a.txt']);
	});

	it('is deterministic and does not mutate a frozen request', () => {
		const request = deepFreeze(
			makeRequest({
				nodes: [
					folder(10, 'Docs'),
					file(11, 'a.txt', 10, { sizeBytes: 12 }),
					file(12, 'b.txt', null, { sizeBytes: 5 }),
				],
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'Docs'], {
					rootMarker: { state: 'present', value: makeMarker() },
				}),
				knownRoots: [{ managerId: MANAGER, binding: makeBinding(), path: TARGET }],
				capacity: { freeBytes: 100 },
			}),
		);
		const first = preflightRootSelection(request);
		const second = preflightRootSelection(request);
		expect(first).toEqual(second);
		expect(first.ok).toBe(true);
		expect(first.downloads.map((d) => d.relPath)).toEqual(['Docs/a.txt', 'b.txt']);
		expect(request.target.entryNames).toEqual([ROOT_MARKER_FILE_NAME, 'Docs']);
	});

	it('composes independent refusals in one decision and still reports byte and exclusion ledgers', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'good.txt', null, { sizeBytes: 100 }),
					file(2, 'Report.txt', null, { sizeBytes: 10 }),
					file(3, 'report.txt', null, { sizeBytes: 20 }),
					file(4, 'restricted.txt', null, { sizeBytes: 5000, capabilities: ['read_metadata', 'preview'] }),
					file(5, 'deleted.txt', null, { sizeBytes: 700, deletedAt: '2026-12-23T00:00:00Z' }),
					file(6, 'bad:name.txt', null, { sizeBytes: 40 }),
					file(7, 'orphan.txt', 999, { sizeBytes: 30 }),
					folder(20, 'Unknown', null, { capabilities: undefined }),
					file(21, 'no-meta.txt', 20, { sizeBytes: 25 }),
				],
				capacity: { freeBytes: 100 },
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'keep.txt', '.dropbox'], {
					rootMarker: { state: 'present', value: makeMarker(makeBinding({ spaceId: '8' })) },
				}),
				knownRoots: [{ managerId: MANAGER, binding: makeBinding(), path: 'C:\\Users\\ada\\SetjoinSync' }],
				otherSyncRoots: ['C:\\Users\\ada\\SetjoinSync\\Space7'],
				protectedPaths: ['C:\\Users\\ada'],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.existingDataPreserved).toBe(true);
		expect(decision.storage).toEqual({
			requiredBytes: 130,
			fileCount: 3,
			freeBytes: 100,
			shortfallBytes: 30,
			affectedFiles: [{ nodeId: 1, relPath: 'good.txt', bytes: 100 }],
		});
		expect(codes(decision)).toEqual(
			expect.arrayContaining([
				'ancestor-unconfirmed',
				'capacity-shortfall',
				'name-collision',
				'nested-root',
				'other-sync-manager',
				'protected-path',
				'root-bound-to-other-identity',
				'snapshot-integrity',
			]),
		);
		expect(decision.excluded.map((e) => [e.nodeId, e.reason])).toEqual([
			[21, 'ancestor-unconfirmed'],
			[6, 'unsafe-local-name'],
			[5, 'deleted'],
			[7, 'ancestor-unconfirmed'],
			[4, 'download-not-granted'],
		]);
	});

	it('enforces Windows segment length and reserved device-name boundaries on remote content', () => {
		const longSafe = 'a'.repeat(255);
		const longUnsafe = 'a'.repeat(256);
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, longSafe, null, { sizeBytes: 1 }),
					file(2, longUnsafe, null, { sizeBytes: 1 }),
					file(3, 'com1.txt', null, { sizeBytes: 1 }),
					file(4, 'lpt1', null, { sizeBytes: 1 }),
					file(5, 'conin$', null, { sizeBytes: 1 }),
					file(6, 'com0', null, { sizeBytes: 1 }),
					file(7, 'lpt10', null, { sizeBytes: 1 }),
					file(8, 'console.txt', null, { sizeBytes: 1 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual([longSafe, 'com0', 'console.txt', 'lpt10']);
		expect(decision.storage).toMatchObject({ requiredBytes: 4, fileCount: 4 });
		expect(decision.excluded.map((e) => [e.relPath, e.reason])).toEqual([
			[longUnsafe, 'unsafe-local-name'],
			['com1.txt', 'unsafe-local-name'],
			['conin$', 'unsafe-local-name'],
			['lpt1', 'unsafe-local-name'],
		]);
	});

	it('rejects reserved Windows device names padded with spaces before the extension', () => {
		expect(isSafeWindowsSegment('CON .txt')).toBe(false);
		expect(isSafeWindowsSegment('NUL .dat')).toBe(false);
		expect(isSafeWindowsSegment('COM1 .log')).toBe(false);
		expect(isSafeWindowsSegment('report .txt')).toBe(true);

		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'keep.txt', null, { sizeBytes: 5 }),
					file(2, 'CON .txt', null, { sizeBytes: 10 }),
					file(3, 'NUL .dat', null, { sizeBytes: 10 }),
					file(4, 'COM1 .log', null, { sizeBytes: 10 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['keep.txt']);
		expect(decision.storage).toMatchObject({ requiredBytes: 5, fileCount: 1 });
		expect(decision.excluded.map((e) => [e.relPath, e.reason])).toEqual([
			['COM1 .log', 'unsafe-local-name'],
			['CON .txt', 'unsafe-local-name'],
			['NUL .dat', 'unsafe-local-name'],
		]);
	});

	it('supports unknown future capability tokens without inferring download from them', () => {
		const emptyCaps = preflightRootSelection(makeRequest({ space: makeSpace({ rootCapabilities: [] }) }));
		expect(codes(emptyCaps)).toContain('download-not-confirmed');

		const unknownRootCap = preflightRootSelection(
			makeRequest({ space: makeSpace({ rootCapabilities: ['DOWNLOAD'] }), nodes: [] }),
		);
		expect(codes(unknownRootCap)).toContain('download-not-confirmed');

		const explicit = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'future.txt', null, {
						capabilities: ['read_metadata', 'download', 'future_capability'],
					}),
				],
			}),
		);
		expect(explicit.ok).toBe(true);
		expect(explicit.downloads.map((d) => d.nodeId)).toEqual([1]);
	});

	it('reports malformed registry and snapshot entries without throwing', () => {
		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					null,
					7,
					{
						nodeId: 1,
						spaceId: '7',
						parentId: null,
						kind: 'file',
						name: 'ok.txt',
						capabilities: ['download'],
						sizeBytes: 1,
						headVersionId: 1,
						contentSha256: VALID_SHA,
					},
				] as unknown as NodeSnapshot[],
				knownRoots: [null, { managerId: MANAGER, binding: makeBinding(), path: 42 }] as unknown as KnownRoot[],
				otherSyncRoots: [null, 17] as unknown as string[],
				protectedPaths: [false] as unknown as string[],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('snapshot-integrity');
		expect(codes(decision)).toContain('root-registry-invalid');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();

		const wrongArrays = preflightRootSelection(
			makeRequest({
				nodes: 'nope' as unknown as NodeSnapshot[],
				knownRoots: {} as unknown as KnownRoot[],
				otherSyncRoots: 'C:\\x' as unknown as string[],
				protectedPaths: 5 as unknown as string[],
			}),
		);
		expect(wrongArrays.ok).toBe(false);
		expect(codes(wrongArrays)).toEqual(
			expect.arrayContaining(['snapshot-integrity', 'root-registry-invalid']),
		);
	});

	it('never invokes JSON.stringify hooks when formatting untrusted blocker diagnostics', () => {
		const circular: Record<string, unknown> = {};
		circular.self = circular;
		const throwingToJSON = {
			toJSON(): never {
				throw new Error('toJSON must not be invoked');
			},
			toString(): never {
				throw new Error('toString must not be invoked');
			},
		};

		const invalidIdentity = preflightRootSelection(
			makeRequest({
				serverOrigin: circular as unknown as string,
				space: makeSpace({ classification: throwingToJSON as unknown as string }),
			}),
		);
		expect(invalidIdentity.ok).toBe(false);
		expect(invalidIdentity.downloads).toEqual([]);
		expect(invalidIdentity.marker).toBeNull();
		const identityDetails = invalidIdentity.blockers.map((b) => b.detail).join('\n');
		expect(identityDetails).toContain('server origin is not a bare http(s) origin: <redacted>');
		expect(identityDetails).toContain(
			'only regular (plaintext) internal spaces can be mirrored; got <object>',
		);

		const invalidTarget = preflightRootSelection(
			makeRequest({
				target: makeTarget({
					path: 1n as unknown as string,
					canonicalPath: circular as unknown as string,
				}),
			}),
		);
		expect(invalidTarget.ok).toBe(false);
		const targetDetails = invalidTarget.blockers.map((b) => b.detail).join('\n');
		expect(targetDetails).toContain('selected target is not an absolute Windows path: 1');
		expect(targetDetails).toContain('resolved target is not an absolute Windows path: <object>');

		const invalidRegistry = preflightRootSelection(
			makeRequest({
				nodes: [
					{ ...file(1, 'kind.txt'), kind: circular as unknown as 'file' },
					{ ...file(2, 'space.txt'), spaceId: throwingToJSON as unknown as string },
					{
						...file(3, 'content.txt'),
						headVersionId: circular as unknown as number,
						contentSha256: null,
						sizeBytes: 10,
					},
				] as unknown as NodeSnapshot[],
				protectedPaths: [throwingToJSON] as unknown as string[],
				knownRoots: [
					{ managerId: MANAGER, binding: makeBinding(), path: circular } as unknown as KnownRoot,
				],
				otherSyncRoots: [2n] as unknown as string[],
			}),
		);
		expect(invalidRegistry.ok).toBe(false);
		expect(invalidRegistry.downloads).toEqual([]);
		expect(invalidRegistry.marker).toBeNull();
		const registryDetails = invalidRegistry.blockers.map((b) => b.detail).join('\n');
		expect(registryDetails).toContain('has invalid kind <object>');
		expect(registryDetails).toContain('belongs to space <object>');
		expect(registryDetails).toContain(
			'has incomplete or contradictory content identity: headVersionId=<object> contentSha256=null sizeBytes=10',
		);
		expect(registryDetails).toContain('protected path is not a valid Windows path: <object>');
		expect(registryDetails).toContain('known root entry is malformed: <object>');
		expect(registryDetails).toContain('other sync root is not a valid Windows path: 2');
	});

	it('redacts invalid serverOrigin values from blocker diagnostics', () => {
		for (const invalidOrigin of [
			'https://user:secret@example.com?token=abc',
			'https://user:secret@example.com',
			'https://example.com?token=abc',
			'https://example.com#secret',
		]) {
			const decision = preflightRootSelection(makeRequest({ serverOrigin: invalidOrigin }));
			expect(decision.ok, invalidOrigin).toBe(false);
			expect(codes(decision), invalidOrigin).toContain('invalid-server-origin');
			const details = decision.blockers.map((b) => b.detail).join('\n');
			expect(details, invalidOrigin).toContain('<redacted>');
			expect(details, invalidOrigin).not.toContain('secret');
			expect(details, invalidOrigin).not.toContain('token=abc');
			expect(details, invalidOrigin).not.toContain(invalidOrigin);
			expect(details, invalidOrigin).not.toContain('example.com');
		}
	});
});

describe('acceptance walkthrough — same-named spaces, permissions, capacity and conflicts', () => {
	it('walks an isolated selection through two same-named spaces without mixing roots or data', () => {
		const financeA = makeSpace({ id: '7', name: 'Finance' });
		const financeB = makeSpace({ id: '8', name: 'Finance' });
		const rootA = makeBinding({ spaceId: '7' });
		const rootB = makeBinding({ spaceId: '8' });
		expect(rootDirectoryName(rootA)).not.toBe(rootDirectoryName(rootB));
		const targetA = suggestRootPath('C:\\Users\\ada\\SetjoinSync', rootA) as string;
		const targetB = suggestRootPath('C:\\Users\\ada\\SetjoinSync', rootB) as string;
		expect(targetA).not.toBe(targetB);

		const sharedNodes = [
			file(101, 'Budget.xlsx', null, { sizeBytes: 1000, headVersionId: 900, contentSha256: BUDGET_A_SHA }),
			file(102, 'Restricted.xlsx', null, { sizeBytes: 5000, capabilities: ['read_metadata', 'preview'] }),
		];
		const spaceBNodes = [
			file(201, 'Budget.xlsx', null, {
				spaceId: rootB.spaceId,
				sizeBytes: 1000,
				headVersionId: 901,
				contentSha256: BUDGET_B_SHA,
			}),
			file(202, 'Restricted.xlsx', null, {
				spaceId: rootB.spaceId,
				sizeBytes: 5000,
				capabilities: ['read_metadata', 'preview'],
			}),
		];

		// Space 7 fits (1200 free > 1000 needed); restricted content is excluded.
		const selectedA = preflightRootSelection(
			makeRequest({
				space: financeA,
				nodes: sharedNodes,
				target: makeTarget({ path: targetA, canonicalPath: targetA }),
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(selectedA.ok).toBe(true);
		expect(selectedA.binding).toEqual(rootA);
		expect(selectedA.downloads).toEqual([
			{
				nodeId: 101,
				spaceId: '7',
				relPath: 'Budget.xlsx',
				headVersionId: 900,
				contentSha256: BUDGET_A_SHA,
				bytes: 1000,
			},
		]);
		expect(selectedA.excluded.map((e) => [e.nodeId, e.reason])).toEqual([[102, 'download-not-granted']]);
		expect(selectedA.storage).toMatchObject({ requiredBytes: 1000, shortfallBytes: 0, affectedFiles: [] });
		const writtenMarker = selectedA.marker as RootMarker;
		expect(writtenMarker.binding).toEqual(rootA);

		// The same directory now holds A's marker + bytes. Selecting same-named
		// space 8 there must not adopt or overwrite it.
		const wrongIdentity = preflightRootSelection(
			makeRequest({
				space: financeB,
				nodes: spaceBNodes,
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'Budget.xlsx'], {
					path: targetA,
					canonicalPath: targetA,
					rootMarker: { state: 'present', value: writtenMarker },
				}),
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(wrongIdentity.ok).toBe(false);
		expect(codes(wrongIdentity)).toContain('root-bound-to-other-identity');
		expect(codes(wrongIdentity)).not.toContain('snapshot-integrity');
		expect(wrongIdentity.downloads).toEqual([]);
		expect(wrongIdentity.marker).toBeNull();
		expect(wrongIdentity.existingDataPreserved).toBe(true);

		// Space 8 with its own matching snapshot nodes selects into its own
		// derived root alongside the already-registered space 7 root.
		const knownRootA: KnownRoot = { managerId: MANAGER, binding: rootA, path: targetA };
		const selectedB = preflightRootSelection(
			makeRequest({
				space: financeB,
				nodes: spaceBNodes,
				target: makeTarget({ path: targetB, canonicalPath: targetB }),
				knownRoots: [knownRootA],
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(selectedB.ok).toBe(true);
		expect(selectedB.binding).toEqual(rootB);
		expect(selectedB.targetPath).toBe(targetB);
		expect(selectedB.suggestedDirectoryName).toBe(rootDirectoryName(rootB));
		expect(selectedB.suggestedDirectoryName).not.toBe(selectedA.suggestedDirectoryName);
		expect(rootDirectoryName(rootB)).not.toBe(rootDirectoryName(rootA));
		expect(selectedB.downloads).toEqual([
			{
				nodeId: 201,
				spaceId: '8',
				relPath: 'Budget.xlsx',
				headVersionId: 901,
				contentSha256: BUDGET_B_SHA,
				bytes: 1000,
			},
		]);
		expect(selectedB.excluded.map((e) => [e.nodeId, e.reason])).toEqual([[202, 'download-not-granted']]);
		expect(selectedB.storage).toMatchObject({ requiredBytes: 1000, shortfallBytes: 0, affectedFiles: [] });
		const writtenMarkerB = selectedB.marker as RootMarker;
		expect(writtenMarkerB.binding).toEqual(rootB);
		expect(rootBindingKey(writtenMarkerB.binding)).not.toBe(rootBindingKey(writtenMarker.binding));

		const knownRoots: KnownRoot[] = [
			knownRootA,
			{ managerId: MANAGER, binding: rootB, path: targetB },
		];
		const knownRootsBefore = JSON.stringify(knownRoots);

		// A conflicting selection against both registered roots is refused and
		// leaves both registrations untouched.
		const conflictingBoth = preflightRootSelection(
			makeRequest({
				space: financeB,
				nodes: spaceBNodes,
				target: makeDirectory([ROOT_MARKER_FILE_NAME, 'Budget.xlsx'], {
					path: targetA,
					canonicalPath: targetA,
					rootMarker: { state: 'present', value: writtenMarker },
				}),
				knownRoots,
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(conflictingBoth.ok).toBe(false);
		expect(codes(conflictingBoth)).toContain('root-bound-to-other-identity');
		expect(conflictingBoth.existingDataPreserved).toBe(true);
		expect(conflictingBoth.marker).toBeNull();
		expect(conflictingBoth.downloads).toEqual([]);

		// A nested selection inside B's root is refused while both roots stay
		// registered.
		const nestedTargetB = `${targetB}\\Invoices`;
		const nestedB = preflightRootSelection(
			makeRequest({
				space: financeB,
				nodes: spaceBNodes,
				target: makeTarget({ path: nestedTargetB, canonicalPath: nestedTargetB }),
				knownRoots,
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(nestedB.ok).toBe(false);
		expect(codes(nestedB)).toContain('nested-root');
		expect(nestedB.existingDataPreserved).toBe(true);
		expect(nestedB.marker).toBeNull();
		expect(nestedB.downloads).toEqual([]);

		expect(JSON.stringify(knownRoots)).toBe(knownRootsBefore);
		expect(knownRoots.map((entry) => [entry.binding, entry.path])).toEqual([
			[rootA, targetA],
			[rootB, targetB],
		]);

		// A child/sibling directory inside A's selected root is nested and refused.
		const nestedTarget = `${targetA}\\Invoices`;
		const nested = preflightRootSelection(
			makeRequest({
				space: financeA,
				nodes: sharedNodes,
				target: makeTarget({ path: nestedTarget, canonicalPath: nestedTarget }),
				knownRoots: [{ managerId: MANAGER, binding: rootA, path: targetA }],
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(nested.ok).toBe(false);
		expect(codes(nested)).toContain('nested-root');

		// A shortfall names the affected file and starts nothing.
		const tooSmall = preflightRootSelection(
			makeRequest({
				space: financeA,
				nodes: sharedNodes,
				target: makeTarget({ path: targetA, canonicalPath: targetA }),
				capacity: { freeBytes: 900 },
			}),
		);
		expect(tooSmall.ok).toBe(false);
		expect(codes(tooSmall)).toContain('capacity-shortfall');
		expect(tooSmall.storage.shortfallBytes).toBe(100);
		expect(tooSmall.storage.affectedFiles).toEqual([{ nodeId: 101, relPath: 'Budget.xlsx', bytes: 1000 }]);
		expect(tooSmall.downloads).toEqual([]);

		// Space 7 in a directory owned by another sync provider is refused.
		const ownedByOneDrive = preflightRootSelection(
			makeRequest({
				space: financeA,
				nodes: sharedNodes,
				target: makeDirectory(['.onedrive', 'Budget.xlsx'], {
					path: targetA,
					canonicalPath: targetA,
				}),
				capacity: { freeBytes: 1200 },
			}),
		);
		expect(ownedByOneDrive.ok).toBe(false);
		expect(codes(ownedByOneDrive)).toContain('other-sync-manager');
		expect(ownedByOneDrive.existingDataPreserved).toBe(true);
	});
});

describe('Astra Stage-2 hardening regressions', () => {
	it('rejects explicit null traverseOnly on files and ancestors instead of granting download', () => {
		const direct = preflightRootSelection(
			makeRequest({
				nodes: [file(1, 'leak.txt', null, { sizeBytes: 10, traverseOnly: null as unknown as boolean })],
			}),
		);
		expect(direct.ok).toBe(false);
		expect(codes(direct)).toContain('snapshot-integrity');
		expect(direct.downloads).toEqual([]);
		expect(direct.marker).toBeNull();
		expect(direct.storage).toMatchObject({ requiredBytes: 0, fileCount: 0 });

		const ancestor = preflightRootSelection(
			makeRequest({
				nodes: [
					folder(10, 'Hidden', null, { traverseOnly: null as unknown as boolean }),
					file(11, 'leak.txt', 10, { sizeBytes: 10 }),
				],
			}),
		);
		expect(ancestor.ok).toBe(false);
		expect(codes(ancestor)).toContain('snapshot-integrity');
		expect(ancestor.downloads).toEqual([]);
		expect(ancestor.marker).toBeNull();
		expect(ancestor.storage).toMatchObject({ requiredBytes: 0, fileCount: 0 });
	});

	it('requires an explicit nodes array instead of treating missing visibility evidence as empty', () => {
		const withoutNodes: Partial<RootSelectionRequest> = { ...makeRequest() };
		delete withoutNodes.nodes;
		const cases: Array<[string, unknown]> = [
			['omitted', withoutNodes],
			['undefined', makeRequest({ nodes: undefined as unknown as NodeSnapshot[] })],
			['null', makeRequest({ nodes: null as unknown as NodeSnapshot[] })],
		];
		for (const [label, request] of cases) {
			const decision = preflightRootSelection(request as RootSelectionRequest);
			expect(decision.ok, label).toBe(false);
			expect(codes(decision), label).toContain('snapshot-integrity');
			expect(decision.downloads, label).toEqual([]);
			expect(decision.marker, label).toBeNull();
			expect(decision.storage, label).toMatchObject({ requiredBytes: 0, fileCount: 0 });
			expect(decision.existingDataPreserved, label).toBe(true);
		}
	});

	it('folds Greek final sigma so Windows-equivalent paths collide case-insensitively', () => {
		expect(windowsPathKey('C:\\ΟΣ')).toBe(windowsPathKey('c:\\οσ'));
		expect(windowsPathKey('C:\\ΌΣ')).toBe(windowsPathKey('c:\\όσ'));
		expect(windowsPathRelation('C:\\ΟΣ', 'C:\\οσ')).toBe('same');

		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'ΟΣ', null, { sizeBytes: 10 }),
					file(2, 'οσ', null, { sizeBytes: 20 }),
				],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(codes(decision)).toContain('name-collision');
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.storage.requiredBytes).toBe(30);
		expect(decision.blockers.find((b) => b.code === 'name-collision')?.nodeIds).toEqual([1, 2]);

		const accented = preflightRootSelection(
			makeRequest({
				nodes: [
					file(3, 'ΌΣ', null, { sizeBytes: 1 }),
					file(4, 'όσ', null, { sizeBytes: 1 }),
				],
			}),
		);
		expect(accented.ok).toBe(false);
		expect(codes(accented)).toContain('name-collision');
		expect(accented.downloads).toEqual([]);
		expect(accented.blockers.find((b) => b.code === 'name-collision')?.nodeIds).toEqual([3, 4]);
	});

	it('rejects reserved Windows device names with superscript digits', () => {
		for (const name of ['COM¹', 'COM².txt', 'COM³', 'LPT¹', 'LPT².txt', 'LPT³', 'COM¹ .txt', 'lpt² .log']) {
			expect(isSafeWindowsSegment(name), name).toBe(false);
		}
		expect(isSafeWindowsSegment('COM0')).toBe(true);
		expect(isSafeWindowsSegment('LPT10')).toBe(true);

		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					file(1, 'keep.txt', null, { sizeBytes: 5 }),
					file(2, 'COM¹.txt', null, { sizeBytes: 10 }),
					file(3, 'LPT²', null, { sizeBytes: 10 }),
					file(4, 'com³.log', null, { sizeBytes: 10 }),
				],
			}),
		);
		expect(decision.ok).toBe(true);
		expect(decision.downloads.map((d) => d.relPath)).toEqual(['keep.txt']);
		expect(decision.storage).toMatchObject({ requiredBytes: 5, fileCount: 1 });
		expect(decision.excluded.map((e) => [e.relPath, e.reason])).toEqual([
			['COM¹.txt', 'unsafe-local-name'],
			['LPT²', 'unsafe-local-name'],
			['com³.log', 'unsafe-local-name'],
		]);
	});

	it('never throws for object nodeIds or null-prototype node rows', () => {
		const nullProtoRow = Object.create(null) as Record<string, unknown>;
		nullProtoRow.spaceId = SPACE;
		nullProtoRow.parentId = null;
		nullProtoRow.kind = 'file';
		nullProtoRow.name = 'ghost.txt';

		const decision = preflightRootSelection(
			makeRequest({
				nodes: [
					{ nodeId: { toString: null }, spaceId: SPACE, parentId: null, kind: 'file', name: 'poison.txt' },
					nullProtoRow,
					file(9, 'ok.txt', null, { sizeBytes: 5 }),
				] as unknown as NodeSnapshot[],
			}),
		);
		expect(decision.ok).toBe(false);
		expect(decision.downloads).toEqual([]);
		expect(decision.marker).toBeNull();
		expect(decision.excluded).toEqual([]);
		expect(decision.storage).toMatchObject({ requiredBytes: 5, fileCount: 1 });
		const integrityBlockers = decision.blockers.filter((b) => b.code === 'snapshot-integrity');
		expect(integrityBlockers).toHaveLength(2);
		for (const blocker of integrityBlockers) {
			expect(blocker.detail).toContain('nodeId');
		}
	});
});
