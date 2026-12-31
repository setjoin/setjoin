import { describe, it, expect, vi, beforeEach } from 'vitest';

// Mock electron so ipc.ts can register without a real main process. We capture
// the wrapped handler ipcMain.handle receives so we can drive it with fake
// events (good/bad sender origin).
const handlers = new Map<string, (event: unknown, ...args: unknown[]) => unknown>();
vi.mock('electron', () => ({
	ipcMain: {
		removeHandler: (channel: string) => handlers.delete(channel),
		handle: (channel: string, fn: (event: unknown, ...args: unknown[]) => unknown) => {
			handlers.set(channel, fn);
		},
	},
}));

import {
	registerHandler,
	registerHandlers,
	bindIpcSender,
	ipcSenderSignal,
	registeredChannelList,
	disposeIpc,
} from './ipc';

const APP_ORIGIN = 'file:///app/build/index.html';
function windowEvent(url = APP_ORIGIN) {
	const senderFrame = { url, detached: false };
	const sender = { mainFrame: senderFrame, isDestroyed: () => false, getURL: () => senderFrame.url };
	return { sender, senderFrame };
}
let current: ReturnType<typeof windowEvent>;
let retire: () => void;

beforeEach(() => {
	disposeIpc();
	current = windowEvent();
	retire = bindIpcSender(current.sender, APP_ORIGIN);
});

describe('registerHandler (the single origin-gated wrapper)', () => {
	it('passes args through for an allowed sender origin', async () => {
		const handler = vi.fn(() => 'ok');
		registerHandler('secure_store_get', handler);
		expect(await handlers.get('secure_store_get')!(current, 'key')).toBe('ok');
		expect(handler).toHaveBeenCalledExactlyOnceWith('key');
	});

	it('checks live window and frame identity before arguments or effects', async () => {
		const handler = vi.fn();
		registerHandler('vault_open', handler);
		const invoke = handlers.get('vault_open')!;
		for (const event of [
			{}, windowEvent(), { ...current, senderFrame: null },
			{ ...current, senderFrame: { ...current.senderFrame } },
			{ ...current, sender: windowEvent().sender },
		]) {
			await expect(invoke(event, 'extra')).rejects.toThrow(/rejected sender origin/);
		}
		for (const url of ['', APP_ORIGIN + '.bak', 'https://other.example']) {
			current.senderFrame.url = url;
			await expect(invoke(current)).rejects.toThrow(/rejected sender origin/);
		}
		current.senderFrame.url = APP_ORIGIN;
		current.senderFrame.detached = true;
		await expect(invoke(current)).rejects.toThrow(/rejected sender origin/);
		current.senderFrame.detached = false;
		current.sender.isDestroyed = () => true;
		await expect(invoke(current)).rejects.toThrow(/rejected sender origin/);
		expect(handler).not.toHaveBeenCalled();
	});

	it('retires pending replies and ignores a stale close after rebinding', async () => {
		registerHandler('vault_open', async () => true);
		const invoke = handlers.get('vault_open')!;
		const pending = invoke(current);
		const previous = ipcSenderSignal();
		const next = windowEvent();
		const close = bindIpcSender(next.sender, APP_ORIGIN);
		retire();
		expect(previous.aborted).toBe(true);
		expect(ipcSenderSignal().aborted).toBe(false);
		await expect(pending).rejects.toThrow(/sender retired/);
		await expect(invoke(current)).rejects.toThrow(/rejected sender origin/);
		await expect(invoke(next)).resolves.toBe(true);
		close();
		expect(() => ipcSenderSignal()).toThrow(/sender retired/);
		await expect(invoke(next)).rejects.toThrow(/rejected sender origin/);
	});

	it('forwards handler failures only to the initiating document', async () => {
		const failure = new Error('operation failed');
		registerHandler('vault_open', async () => { throw failure; });
		const invoke = handlers.get('vault_open')!;
		await expect(invoke(current)).rejects.toBe(failure);
		const pending = invoke(current);
		bindIpcSender(current.sender, APP_ORIGIN);
		await expect(pending).rejects.toThrow(/^ipc: sender retired$/);
	});

	it('rejects malformed IPC before native, picker or mirror calls', async () => {
		const handler = vi.fn();
		const cases: [string, ...unknown[]][] = [
			['vault_open', undefined], ['vault_generate_totp', 1], ['secure_store_set', 'k'],
			['secure_store_get', ['k']], ['open_external', ['https://example.org']],
			['pick_file', 'chosen.txt'], ['notify', 'title', {}], ['db_wipe', 'other'],
			['db_query', 'mail', 'SELECT 1', {}], ['db_migrate_store', 'mail', '3'],
			['device_proof', '1a', '2'], ['drive_mirror_set_paused', 'false'],
			['drive_mirror_open_root', '1'], ['drive_mirror_open_office', 1, 2, 'other'],
			['drive_mirror_wakeup_state', true, null], ['drive_import_file', ['chosen.txt']],
			['drive_push_chunk', 'https://example.org', 'renderer', 'a'.repeat(64)],
			['drive_delete_chunks', Array(1)],
			['drive_mirror_configure', { serverOrigin: 'https://example.org',
				spaces: [{ spaceId: 1, excludes: [], root: 'chosen' }] }],
			['meet_local_stop', { meetingId: 1, recordingId: '../other' }],
		];
		for (const [channel, ...args] of cases) {
			registerHandler(channel, handler);
			await expect(handlers.get(channel)!(current, ...args)).rejects.toThrow(/invalid arguments/);
		}
		expect(handler).not.toHaveBeenCalled();
	});

	it('requires an explicit selection flag on the existing token handoff', async () => {
		const handler = vi.fn();
		registerHandler('drive_mirror_refresh_token', handler);
		const refresh = handlers.get('drive_mirror_refresh_token')!;
		const expiry = '2099-01-01T00:00:00Z';
		await refresh(current, 'fresh', expiry, true);
		await refresh(current, 'startup', expiry, false);
		for (const invalid of ['true', 1, null, undefined]) {
			await expect(refresh(current, 'fresh', expiry, invalid)).rejects.toThrow(/invalid arguments/);
		}
		expect(handler).toHaveBeenCalledTimes(2);
	});

	it('admits an optional nonnegative selection revision only on configuration', async () => {
		const handler = vi.fn();
		registerHandler('drive_mirror_configure', handler);
		const configure = handlers.get('drive_mirror_configure')!;
		const cfg = { serverOrigin: 'https://example.org', spaces: [] };
		await configure(current, cfg);
		await configure(current, { ...cfg, expectedRevision: 0 });
		for (const expectedRevision of [-1, '0', null, 1.5]) {
			await expect(configure(current, { ...cfg, expectedRevision })).rejects.toThrow(/invalid arguments/);
		}
		expect(handler).toHaveBeenCalledTimes(2);
	});

	it('throws on a duplicate channel (no silent second registration)', () => {
		registerHandler('vault_open', () => 1);
		expect(() => registerHandler('vault_open', () => 2)).toThrow(/duplicate IPC channel/);
		expect(() => registerHandler('constructor', vi.fn())).toThrow(/missing channel schema/);
		expect(() => registerHandler('shell', vi.fn())).toThrow(/missing channel schema/);
	});

	it('removes exactly the owned handlers on shutdown, even on repeated disposal', () => {
		handlers.set('unrelated', vi.fn());
		registerHandlers({ vault_open: () => 1, vault_list_totp: () => [] });
		expect(registeredChannelList().sort()).toEqual(['vault_list_totp', 'vault_open']);
		disposeIpc();
		disposeIpc();
		expect(registeredChannelList()).toEqual([]);
		expect([...handlers.keys()]).toEqual(['unrelated']);
	});
});
