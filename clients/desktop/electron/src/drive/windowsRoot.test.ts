import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, win32 } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ROOT_MARKER_FILE_NAME } from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import { WindowsRoots, type RootDialogs } from './windowsRoot.js';

// Map a single synthetic Windows volume onto real disposable directories
// so the registry and exclusive writes run on Linux CI too.
let volume: string;
function local(file: string) {
	if (!file.startsWith('Z:\\') || file.includes('..')) throw new Error('outside fixture');
	return join(volume, ...file.slice(3).split('\\'));
}
vi.mock('node:fs/promises', () => ({
	realpath: async (file: string) => file,
	lstat: (file: string) => fs.lstat(local(file)),
	readdir: (file: string) => fs.readdir(local(file)),
	readFile: (file: string) => fs.readFile(local(file), 'utf8'),
	writeFile: vi.fn((file: string, body: string, options: { flag: string; flush?: boolean }) => fs.writeFile(local(file), body, options)),
	link: vi.fn((from: string, to: string) => fs.link(local(from), local(to))),
	rename: vi.fn((from: string, to: string) => fs.rename(local(from), local(to))),
	rm: (file: string) => fs.rm(local(file), { force: true }),
	statfs: async () => ({ bavail: 5n, bsize: 1n }),
}));

const root = 'Z:\\local';
const profile = 'Z:\\profile';
const marker = win32.join(root, ROOT_MARKER_FILE_NAME);
beforeEach(async () => {
	volume = await fs.mkdtemp(join(tmpdir(), 'sj-f01-'));
	await fs.mkdir(local(root));
	await fs.mkdir(local(profile));
});
afterEach(async () => {
	await fs.rm(volume, { recursive: true, force: true });
});

function fixture() {
	const dialogs = {
		choose: vi.fn(async () => root),
		review: vi.fn<RootDialogs['review']>().mockResolvedValue(true),
		failed: vi.fn(async () => {}),
	};
	const providers: string[] = [];
	const roots = new WindowsRoots(profile, dialogs, async () => providers);
	const plan = { headVersionId: 42, contentSha256: 'a'.repeat(64), size: 4 };
	const file = {
		nodeId: 2, spaceId: 7, name: 'allowed.txt', kind: 'file' as const, parentId: null,
		deletedAt: null, headVersionId: 42, contentSha256: plan.contentSha256,
		sizeBytes: 4, capabilities: ['read_metadata', 'download'], contentType: null,
	};
	const restricted = { ...file, nodeId: 3, name: 'restricted.txt', capabilities: ['read_metadata'] };
	const input = {
		serverOrigin: 'https://drive.example.test', accountId: 11,
		space: { id: 7, name: 'Team', classification: 'regular' },
		currentSpace: async () => ({ id: 7, name: 'Team', classification: 'regular' }),
		http: {
			visibilitySnapshot: async (_space: number, after: string) => ({
				epoch: '8', nodes: after === '0' ? [file] : after === '2' ? [restricted] : [],
				hasMore: after === '0', nextAfter: after === '0' ? '2' : '3', rootCapabilities: ['download'],
			}),
		},
		current: () => true, excludes: () => [], resident: async () => new Map(),
	};
	const select = () => roots.select(input, async () => false);
	return { dialogs, providers, file, restricted, plan, input, select };
}

it('pins the full binding, excludes restricted rows and checks the exact head before writing', async () => {
	const { select, dialogs, file, restricted, plan, input } = fixture();
	const session = await select();
	expect(session?.root).toBe(root);
	expect(dialogs.review.mock.calls[0][1].storage.requiredBytes).toBe(4);
	const stored = JSON.parse(await fs.readFile(local(marker), 'utf8'));
	expect(stored.binding).toEqual({
		serverOrigin: input.serverOrigin, accountId: '11', spaceId: '7', rootObject: { kind: 'space', id: '7' },
	});
	await session!.refresh();
	expect(session!.includes(file, file.name)).toBe(true);
	expect(session!.includes(restricted, restricted.name)).toBe(false);
	expect(session!.downloadRevoked?.(restricted.nodeId)).toBe(true);
	await session!.check(2, file.name, plan);
	await expect(session!.check(3, restricted.name, plan)).rejects.toThrow();
	await expect(session!.check(2, file.name, { ...plan, headVersionId: 43 })).rejects.toThrow();
	input.space.name = 'Renamed';
	expect((await select())?.root).toBe(root);
	expect(dialogs.choose).toHaveBeenCalledTimes(1);
	input.accountId++;
	expect(await select()).toBeNull();
	input.accountId--;
	input.serverOrigin = 'https://second.example.test';
	expect(await select()).toBeNull();
	await fs.unlink(local(marker));
	await expect(session!.check(2, file.name, plan)).rejects.toThrow();
});

it('blocks a previously approved head when the space becomes secure', async () => {
	const { select, input, file, plan } = fixture();
	const session = await select();
	await session!.refresh();
	expect(session!.includes(file, file.name)).toBe(true);
	input.currentSpace = async () => ({ ...input.space, classification: 'secure' });
	await expect(session!.check(2, file.name, plan)).rejects.toThrow('Plaintext sync unavailable');
	await expect(session!.refresh()).rejects.toThrow('Plaintext sync unavailable');
	expect(() => session!.includes(file, file.name)).toThrow();
});

it('preserves a competing marker created after the last directory check', async () => {
	const { select } = fixture();
	const { link } = await import('node:fs/promises');
	vi.mocked(link).mockImplementationOnce(async (from, to) => {
		await fs.writeFile(local(marker), 'foreign');
		await fs.link(local(String(from)), local(String(to)));
	});
	expect(await select()).toBeNull();
	expect(await fs.readFile(local(marker), 'utf8')).toBe('foreign');
	expect(await fs.readdir(local(root))).toEqual([ROOT_MARKER_FILE_NAME]);
	expect(await fs.readdir(local(profile))).toEqual([]);
});

it('rolls back the first marker and permits retry after a failed registry rename', async () => {
	const { select } = fixture();
	const { rename } = await import('node:fs/promises');
	vi.mocked(rename).mockRejectedValueOnce(new Error('Registry unavailable'));
	expect(await select()).toBeNull();
	expect(await fs.readdir(local(root))).toEqual([]);
	expect(await fs.readdir(local(profile))).toEqual([]);
	expect((await select())?.root).toBe(root);
});

it('removes a partially written temporary marker and permits retry', async () => {
	const { select } = fixture();
	const { writeFile } = await import('node:fs/promises');
	let staged = '';
	vi.mocked(writeFile).mockImplementationOnce((file, data, options) => fs.writeFile(local(String(file)), data, options))
		.mockImplementationOnce(async (file) => {
			staged = String(file);
			await fs.writeFile(local(staged), '{');
			throw new Error('Disk full');
		});
	expect(await select()).toBeNull();
	expect(staged.startsWith(marker + '.')).toBe(true);
	expect(writeFile).toHaveBeenCalledWith(staged, expect.any(String), { flag: 'wx', flush: true });
	expect(await fs.readdir(local(root))).toEqual([]);
	expect(await fs.readdir(local(profile))).toEqual([]);
	expect((await select())?.root).toBe(root);
});

it('resolves only verified stopped roots for the matching account', async () => {
	const { select, input, providers } = fixture();
	await select();
	const restarted = new WindowsRoots(profile, {
		choose: async () => undefined, review: async () => false, failed: async () => {},
	}, async () => providers);
	const lookup = () => restarted.revokedRoots(input.serverOrigin, input.accountId, () => true);
	expect(await lookup()).toEqual([{ spaceId: 7, root }]);
	await expect(restarted.revokedRoots(input.serverOrigin, 12, () => true)).rejects.toThrow();
	providers.push(root);
	expect(await lookup()).toEqual([]);
	providers.length = 0;
	await fs.unlink(local(marker));
	expect(await lookup()).toEqual([]);
});

it('reopens a registered root for cleanup while blocking oversized downloads', async () => {
	const { select, dialogs, file, restricted } = fixture();
	await select();
	file.sizeBytes = 6;
	dialogs.review.mockImplementationOnce(async (_, decision) => decision.ok);
	const reopened = await select();
	expect(reopened?.capacityShortfall).toBe(true);
	await reopened!.refresh();
	expect(reopened!.downloadRevoked?.(restricted.nodeId)).toBe(true);
	expect(() => reopened!.includes(file, file.name)).toThrow('Insufficient space');
	expect(dialogs.choose).toHaveBeenCalledTimes(1);
});

it('reports a revoked Office download on reopen before the first sync pass', async () => {
	const { select, file, restricted } = fixture();
	file.name = 'report.docx';
	expect((await select())?.root).toBe(root);
	file.capabilities = ['read_metadata'];
	restricted.capabilities = ['read_metadata', 'download'];
	const reopened = await select();
	expect(reopened?.downloadRevoked?.(file.nodeId)).toBe(true);
	expect(reopened?.downloadRevoked?.(restricted.nodeId)).toBe(false);
});

it('allows cleanup on shortfall but refuses the oversized head', async () => {
	const { select, file, restricted, plan } = fixture();
	const session = await select();
	file.sizeBytes = 6;
	await session!.refresh();
	expect(session!.capacityShortfall).toBe(true);
	expect(session!.includes(restricted, restricted.name)).toBe(false);
	expect(() => session!.includes(file, file.name)).toThrow('Insufficient space');
	await expect(session!.check(2, file.name, plan)).rejects.toThrow();
});

it('lists shortfall files, rejects shell overlaps and never adopts existing data', async () => {
	const { select, dialogs, file, providers } = fixture();
	file.sizeBytes = 6;
	expect(await select()).toBeNull();
	expect(dialogs.review.mock.calls[0][1].storage.affectedFiles).toEqual([
		{ nodeId: 2, relPath: file.name, bytes: 6 },
	]);
	file.sizeBytes = 4;
	providers.push(root + '\\child');
	expect(await select()).toBeNull();
	providers[0] = 'Z:\\';
	expect(await select()).toBeNull();
	providers.length = 0;
	await fs.writeFile(local(root + '\\original'), 'untouched');
	expect(await select()).toBeNull();
	expect(await fs.readdir(local(root))).toEqual(['original']);
	expect(await fs.readFile(local(root + '\\original'), 'utf8')).toBe('untouched');
	expect(await fs.readdir(local(profile))).toEqual([]);
});

it('rechecks grants and directory contents after the user confirms', async () => {
	const { select, file, dialogs } = fixture();
	dialogs.review.mockImplementationOnce(async () => {
		file.capabilities = [];
		return true;
	});
	expect(await select()).toBeNull();
	expect(await fs.readdir(local(root))).toEqual([]);
	file.capabilities = ['download'];
	dialogs.review.mockImplementationOnce(async () => {
		await fs.writeFile(local(marker), 'foreign');
		return true;
	});
	expect(await select()).toBeNull();
	expect(await fs.readFile(local(marker), 'utf8')).toBe('foreign');
});
