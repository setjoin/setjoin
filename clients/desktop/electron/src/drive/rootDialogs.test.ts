import type { MessageBoxOptions } from 'electron';
import { afterEach, expect, it, vi } from 'vitest';
import { preflightRootSelection } from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
import { rootDialogs } from './rootDialogs.js';

const showMessageBox = vi.hoisted(() => vi.fn<(options: MessageBoxOptions) => Promise<{ response: number }>>());
vi.mock('electron', () => ({ dialog: { showMessageBox } }));
afterEach(() => { showMessageBox.mockReset(); });

const space = { id: 7, name: 'Docs & 预算', classification: 'regular', rootCapabilities: ['download'] };
const path = 'C:\\Sync\\Docs';

function preflight(freeBytes: number, entryNames: string[]) {
	return preflightRootSelection({
		managerId: 'desktop', serverOrigin: 'https://drive.example.test', accountId: 41, space,
		target: { path, canonicalPath: path, kind: 'directory', reparsePoint: false, entryNames },
		capacity: { freeBytes },
		nodes: [
			{
				nodeId: 1, spaceId: 7, parentId: null, kind: 'file', name: '预算.xlsx',
				capabilities: ['download'], headVersionId: 1, contentSha256: 'a'.repeat(64), sizeBytes: 12000,
			},
			{
				nodeId: 2, spaceId: 7, parentId: null, kind: 'file', name: 'Résumé.txt',
				capabilities: ['read_metadata'],
			},
		],
	});
}

it.each([
	{
		locale: 'en', bytes: '12,000 B', excluded: 'No download permission', cancel: 'Cancel',
		shortfall: 'Not enough disk space for all files.',
		occupied: 'This folder contains files or folders. Choose an empty folder.',
		warning: 'Downloaded plaintext copies cannot be recalled remotely.',
	},
	{
		locale: 'de', bytes: '12.000 B', excluded: 'Keine Downloadberechtigung', cancel: 'Abbrechen',
		shortfall: 'Der Speicherplatz reicht nicht für alle Dateien.',
		occupied: 'Dieser Ordner ist nicht leer. Einen leeren Ordner wählen.',
		warning: 'Heruntergeladene Klartextkopien können nicht zurückgerufen werden.',
	},
	{
		locale: 'zh', bytes: '12,000 B', excluded: '无下载权限', cancel: '取消',
		shortfall: '磁盘空间不足，无法容纳所有文件。',
		occupied: '此文件夹非空，请选择空文件夹。',
		warning: '已下载的明文副本无法远程收回。',
	},
] as const)('explains folder blockers and file exclusions on review and retry ($locale)', async (copy) => {
	const dialogs = rootDialogs(copy.locale);
	showMessageBox.mockResolvedValueOnce({ response: 0 }).mockResolvedValueOnce({ response: 1 });
	const blocked = preflight(1000, ['notes.txt']);
	expect(await dialogs.review(space, blocked)).toBe(false);
	const [first] = showMessageBox.mock.calls[0];
	expect(first).toMatchObject({
		type: 'warning', message: 'Docs & 预算 (#7)', buttons: [copy.cancel], defaultId: 0, cancelId: 0,
	});
	expect(first.detail).toContain(path);
	expect(first.detail).toContain('预算.xlsx  ' + copy.bytes);
	expect(first.detail).toContain('Résumé.txt (' + copy.excluded + ')');
	expect(first.detail).toContain(copy.shortfall);
	expect(first.detail).toContain(copy.occupied);
	expect(first.detail).not.toContain('download-not-granted');
	for (const blocker of blocked.blockers) {
		expect(first.detail).not.toContain(blocker.code);
		expect(first.detail).not.toContain(blocker.detail);
	}

	expect(await dialogs.review(space, preflight(12000, []))).toBe(true);
	const [retry] = showMessageBox.mock.calls[1];
	expect(retry.type).toBe('question');
	expect(retry.buttons).toHaveLength(2);
	expect(retry.detail).toContain(copy.warning);
	expect(retry.detail).toContain('Résumé.txt (' + copy.excluded + ')');
	expect(retry.detail).not.toContain(copy.shortfall);
	expect(retry.detail).not.toContain(copy.occupied);
});
