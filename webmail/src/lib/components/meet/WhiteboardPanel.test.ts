// Panel tests mock the lazy adapter by default. Readiness tests use the real
// adapter and control when React supplies the Excalidraw API, without a canvas.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen, waitFor, fireEvent } from '@testing-library/svelte/svelte5';
import { chatStore } from '$lib/chat/store.svelte';
import { toasts, clearToasts } from '$lib/components/ui';
import type { MeetRoom } from '$lib/meet/room.svelte';
import type { MountWhiteboardOptions, MountedWhiteboardHandle } from '$lib/meet/whiteboard';

interface BoardProps {
	excalidrawAPI(api: unknown): void;
	onChange(elements: unknown[]): void;
	renderTopRightUI(): { props: { onClick(): void } } | null;
}

const renderRoot = vi.fn<(node: { props: BoardProps }) => void>();
const exportToBlob = vi.fn();
vi.mock('react-dom/client', () => ({
	createRoot: () => ({ render: renderRoot, unmount: vi.fn() }),
}));
vi.mock('@excalidraw/excalidraw', () => ({
	Excalidraw: () => null,
	CaptureUpdateAction: { NEVER: 'never' },
	reconcileElements: (local: unknown[], remote: unknown[]) => [...local, ...remote],
	exportToBlob: (...args: unknown[]) => exportToBlob(...args),
}));

const mountWhiteboardMock = vi.fn();
const wireRoomSyncMock = vi.fn();

vi.mock('$lib/meet/whiteboard', () => ({
	mountWhiteboard: (...args: unknown[]) => mountWhiteboardMock(...args),
	wireRoomSync: (...args: unknown[]) => wireRoomSyncMock(...args),
}));

import WhiteboardPanel from './WhiteboardPanel.svelte';

function fakeHandle(): MountedWhiteboardHandle {
	return {
		applyRemote: vi.fn(),
		getSceneElements: vi.fn(() => []),
		setTheme: vi.fn(),
		setExport: vi.fn(),
		unmount: vi.fn(),
	};
}

function fakeRoom(): MeetRoom {
	return { sendWhiteboard: vi.fn(), onWhiteboard: vi.fn(), onWhiteboardRequest: vi.fn() } as unknown as MeetRoom;
}

beforeEach(() => {
	renderRoot.mockReset();
	exportToBlob.mockReset();
	mountWhiteboardMock.mockReset();
	wireRoomSyncMock.mockReset();
	mountWhiteboardMock.mockReturnValue(fakeHandle());
	chatStore.activeChannelId = null;
	chatStore.openChannel = vi.fn().mockImplementation(async (id: number) => { chatStore.activeChannelId = id; });
	chatStore.addAttachments = vi.fn().mockReturnValue([Promise.resolve()]);
	chatStore.send = vi.fn().mockResolvedValue(undefined);
	clearToasts();
});

describe('WhiteboardPanel — lazy load (DN5)', () => {
	it('never statically imports $lib/meet/whiteboard (source guard for the lazy-chunk contract)', () => {
		const src = readFileSync(join(process.cwd(), 'src/lib/components/meet/WhiteboardPanel.svelte'), 'utf-8');
		// A `import type {...}` is erased at compile time (zero runtime cost,
		// doesn't defeat lazy-loading) — only a VALUE import would eagerly
		// pull the ~1MB gz React+Excalidraw chunk into the main bundle.
		expect(src).not.toMatch(/^\s*import\s+(?!type\b)[^;]*from\s+['"]\$lib\/meet\/whiteboard['"]/m);
		expect(src).toMatch(/import\(\s*['"]\$lib\/meet\/whiteboard['"]\s*\)/);
	});

	it('shows the loading state immediately, then mounts once the dynamic import resolves', async () => {
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: null, onClose: vi.fn() });
		expect(screen.getByText('Loading whiteboard…')).toBeInTheDocument();
		expect(mountWhiteboardMock).not.toHaveBeenCalled();
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		await waitFor(() => expect(screen.queryByText('Loading whiteboard…')).toBeNull());
	});
});

describe('WhiteboardPanel — mount wiring', () => {
	it('mounts with the given theme and wires onChange to room.sendWhiteboard', async () => {
		const room = fakeRoom();
		render(WhiteboardPanel, { room, theme: 'dark', chatChannelId: null, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		expect(opts.theme).toBe('dark');
		opts.onChange(['delta']);
		expect(room.sendWhiteboard).toHaveBeenCalledWith(['delta']);
	});

	it('retires the old canvas and its callbacks when the room changes', async () => {
		const first = fakeRoom();
		const second = fakeRoom();
		const oldHandle = fakeHandle();
		const newHandle = fakeHandle();
		vi.mocked(oldHandle.getSceneElements).mockReturnValue(['private stroke']);
		mountWhiteboardMock.mockReturnValueOnce(oldHandle).mockReturnValueOnce(newHandle);
		const { rerender, unmount } = render(WhiteboardPanel, {
			room: first, theme: 'light', chatChannelId: 42, onClose: vi.fn(),
		});
		await waitFor(() => expect(wireRoomSyncMock).toHaveBeenCalledWith(first, oldHandle));
		const old = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		await rerender({ room: second });
		await waitFor(() => expect(wireRoomSyncMock).toHaveBeenCalledWith(second, newHandle));
		expect(oldHandle.unmount).toHaveBeenCalledOnce();
		expect(newHandle.applyRemote).not.toHaveBeenCalled();
		expect(first.onWhiteboard).toHaveBeenCalledWith(null);
		expect(first.onWhiteboardRequest).toHaveBeenCalledWith(null);
		old.onChange(['old']);
		old.onFull?.();
		expect(toasts).toHaveLength(0);
		expect(first.sendWhiteboard).not.toHaveBeenCalled();
		expect(second.sendWhiteboard).not.toHaveBeenCalled();
		const current = mountWhiteboardMock.mock.calls[1][1] as MountWhiteboardOptions;
		current.onChange(['new']);
		unmount();
		current.onChange(['late']);
		current.onExport?.(new Blob(['png'], { type: 'image/png' }));
		expect(chatStore.openChannel).not.toHaveBeenCalled();
		expect(second.sendWhiteboard).toHaveBeenCalledExactlyOnceWith(['new']);
	});

	it('hides the export callback entirely when there is no bridged chat channel', async () => {
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: null, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		expect(opts.onExport).toBeUndefined();
	});

	it('wires the handle into wireRoomSync(room, handle) once mounted', async () => {
		const room = fakeRoom();
		const handle = fakeHandle();
		mountWhiteboardMock.mockReturnValue(handle);
		render(WhiteboardPanel, { room, theme: 'light', chatChannelId: null, onClose: vi.fn() });
		await waitFor(() => expect(wireRoomSyncMock).toHaveBeenCalledWith(room, handle));
	});

	it('an over-cap report (onFull) toasts meet.wb.full', async () => {
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: null, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		opts.onFull?.();
		expect(toasts.some((tst) => tst.message === 'Whiteboard is full (element limit reached)')).toBe(true);
	});
});

describe('WhiteboardPanel — asynchronous Excalidraw API', () => {
	function realAdapter() {
		return vi.importActual<typeof import('$lib/meet/whiteboard')>('$lib/meet/whiteboard');
	}

	function fakeApi() {
		let scene: unknown[] = [];
		return {
			getSceneElements: () => scene,
			getSceneElementsIncludingDeleted: () => scene,
			getAppState: () => ({}),
			getFiles: () => ({}),
			updateScene: vi.fn(({ elements }: { elements: unknown[] }) => { scene = elements; }),
		};
	}

	it('flushes a saved scene and early delta once after API readiness across a late chat grant', async () => {
		const { mountWhiteboard } = await realAdapter();
		mountWhiteboardMock.mockImplementationOnce(mountWhiteboard);
		const room = fakeRoom();
		const { rerender } = render(WhiteboardPanel, {
			room, theme: 'light', chatChannelId: null, onClose: vi.fn(),
		});
		await waitFor(() => expect(wireRoomSyncMock).toHaveBeenCalledOnce());
		const handle = wireRoomSyncMock.mock.calls[0][1] as MountedWhiteboardHandle;
		const api = fakeApi();
		const savedScene = [{ id: 'stroke', version: 1 }];
		const delta = { id: 'second', version: 1 };
		handle.applyRemote(savedScene);
		handle.applyRemote([null, {}, delta]);
		expect(renderRoot.mock.calls[0][0].props.renderTopRightUI()).toBeNull();
		await rerender({ chatChannelId: 42 });
		expect(mountWhiteboardMock).toHaveBeenCalledOnce();
		expect(wireRoomSyncMock).toHaveBeenCalledOnce();
		expect(api.updateScene).not.toHaveBeenCalled();

		const { props } = renderRoot.mock.calls[1][0];
		props.excalidrawAPI(api);
		props.excalidrawAPI(api);
		expect(api.updateScene).toHaveBeenCalledTimes(2);
		expect(api.updateScene).toHaveBeenNthCalledWith(1, { elements: savedScene, captureUpdate: 'never' });
		expect(handle.getSceneElements()).toEqual([...savedScene, delta]);
		props.onChange(api.getSceneElements());
		expect(room.sendWhiteboard).not.toHaveBeenCalled();

		exportToBlob.mockResolvedValueOnce(new Blob(['png'], { type: 'image/png' }));
		props.renderTopRightUI()?.props.onClick();
		expect(exportToBlob).toHaveBeenCalledWith(expect.objectContaining({ elements: [...savedScene, delta] }));
		await waitFor(() => expect(chatStore.send).toHaveBeenCalledExactlyOnceWith('', null));
		expect(chatStore.openChannel).toHaveBeenCalledExactlyOnceWith(42);
		expect(chatStore.addAttachments).toHaveBeenCalledExactlyOnceWith(42, null, [expect.any(File)]);

		await rerender({ chatChannelId: null });
		expect(renderRoot.mock.calls[2][0].props.renderTopRightUI()).toBeNull();
		expect(handle.getSceneElements()).toEqual([...savedScene, delta]);
		expect(mountWhiteboardMock).toHaveBeenCalledOnce();
	});

	it('discards a pending scene when the board closes before API readiness', async () => {
		const { mountWhiteboard } = await realAdapter();
		const handle = mountWhiteboard(document.createElement('div'), { theme: 'light', onChange: vi.fn() });
		handle.applyRemote([{ id: 'private', version: 1 }]);
		handle.unmount();
		const api = fakeApi();
		renderRoot.mock.calls[0][0].props.excalidrawAPI(api);
		expect(api.updateScene).not.toHaveBeenCalled();
	});

	it('discards a PNG still rendering when the export grant changes', async () => {
		const { mountWhiteboard } = await realAdapter();
		const old = vi.fn();
		const next = vi.fn();
		const png = Promise.withResolvers<Blob>();
		exportToBlob.mockReturnValueOnce(png.promise);
		const handle = mountWhiteboard(document.createElement('div'), { theme: 'light', onChange: vi.fn(), onExport: old });
		const { props } = renderRoot.mock.calls[0][0];
		props.excalidrawAPI(fakeApi());
		props.renderTopRightUI()?.props.onClick();
		expect(exportToBlob).toHaveBeenCalledOnce();
		handle.setExport(next);
		png.resolve(new Blob(['png'], { type: 'image/png' }));
		await png.promise;
		expect(old).not.toHaveBeenCalled();
		expect(next).not.toHaveBeenCalled();
		handle.unmount();
	});
});

describe('WhiteboardPanel — export to chat (A2 rail)', () => {
	it('rejects a retired callback and exports only to the replacement chat channel', async () => {
		const handle = fakeHandle();
		mountWhiteboardMock.mockReturnValue(handle);
		const { rerender } = render(WhiteboardPanel, {
			room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn(),
		});
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledOnce());
		const old = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		await rerender({ chatChannelId: 43 });
		expect(mountWhiteboardMock).toHaveBeenCalledOnce();
		expect(handle.setExport).toHaveBeenCalledExactlyOnceWith(expect.any(Function));
		const blob = new Blob(['png'], { type: 'image/png' });
		old.onExport?.(blob);
		expect(chatStore.openChannel).not.toHaveBeenCalled();
		expect(chatStore.addAttachments).not.toHaveBeenCalled();
		const [onExport] = vi.mocked(handle.setExport).mock.calls[0];
		onExport?.(blob);
		await waitFor(() => expect(chatStore.send).toHaveBeenCalledExactlyOnceWith('', null));
		expect(chatStore.openChannel).toHaveBeenCalledExactlyOnceWith(43);
		expect(chatStore.addAttachments).toHaveBeenCalledExactlyOnceWith(43, null, [expect.any(File)]);
	});

	it('does not upload when the panel closes during channel selection', async () => {
		const opened = Promise.withResolvers<void>();
		chatStore.openChannel = vi.fn().mockReturnValue(opened.promise);
		const { unmount } = render(WhiteboardPanel, {
			room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn(),
		});
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledOnce());
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		opts.onExport?.(new Blob(['png'], { type: 'image/png' }));
		expect(chatStore.openChannel).toHaveBeenCalledExactlyOnceWith(42);
		unmount();
		chatStore.activeChannelId = 42;
		opened.resolve();
		await opened.promise;
		expect(chatStore.addAttachments).not.toHaveBeenCalled();
	});

	it.each(['unmount', 'revocation', 'regrant', 'channel switch', 'bridge change'])('retires a pending export on %s', async (change) => {
		chatStore.activeChannelId = 42;
		const upload = Promise.withResolvers<void>();
		chatStore.addAttachments = vi.fn().mockReturnValue([upload.promise]);
		const { unmount, rerender } = render(WhiteboardPanel, {
			room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn(),
		});
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledOnce());
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		const blob = new Blob(['png'], { type: 'image/png' });
		opts.onExport?.(blob);
		opts.onExport?.(blob);
		expect(chatStore.addAttachments).toHaveBeenCalledOnce();
		if (change === 'unmount') unmount();
		else if (change === 'channel switch') chatStore.activeChannelId = 43;
		else if (change === 'bridge change') await rerender({ chatChannelId: 43 });
		else {
			await rerender({ chatChannelId: null });
			if (change === 'regrant') await rerender({ chatChannelId: 42 });
		}
		upload.resolve();
		await upload.promise;
		await Promise.resolve();
		expect(chatStore.send).not.toHaveBeenCalled();
	});

	it('allows a regranted export while the retired upload is pending and keeps the new upload locked', async () => {
		const handle = fakeHandle();
		mountWhiteboardMock.mockReturnValue(handle);
		chatStore.activeChannelId = 42;
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		chatStore.addAttachments = vi.fn().mockReturnValueOnce([old.promise]).mockReturnValue([current.promise]);
		const { rerender } = render(WhiteboardPanel, {
			room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn(),
		});
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledOnce());
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		const blob = new Blob(['png'], { type: 'image/png' });
		opts.onExport?.(blob);
		expect(chatStore.addAttachments).toHaveBeenCalledOnce();
		await rerender({ chatChannelId: null });
		expect(handle.setExport).toHaveBeenCalledExactlyOnceWith(undefined);
		await rerender({ chatChannelId: 42 });
		expect(mountWhiteboardMock).toHaveBeenCalledOnce();
		expect(handle.setExport).toHaveBeenNthCalledWith(2, expect.any(Function));
		opts.onExport?.(blob);
		expect(chatStore.addAttachments).toHaveBeenCalledOnce();
		const [regranted] = vi.mocked(handle.setExport).mock.calls[1];
		regranted?.(blob);
		expect(chatStore.addAttachments).toHaveBeenCalledTimes(2);
		old.resolve();
		await old.promise;
		await Promise.resolve();
		expect(chatStore.send).not.toHaveBeenCalled();
		regranted?.(blob);
		expect(chatStore.addAttachments).toHaveBeenCalledTimes(2);
		current.resolve();
		await waitFor(() => expect(chatStore.send).toHaveBeenCalledExactlyOnceWith('', null));
	});

	it.each(['rejected', 'missing'])('does not send after a %s upload and allows retry', async (failure) => {
		chatStore.activeChannelId = 42;
		chatStore.addAttachments = vi.fn()
			.mockImplementationOnce(() => failure === 'missing' ? [] : [Promise.reject(new Error('offline'))])
			.mockReturnValue([Promise.resolve()]);
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledOnce());
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		const blob = new Blob(['png'], { type: 'image/png' });
		opts.onExport?.(blob);
		await waitFor(() => expect(toasts).toHaveLength(1));
		expect(chatStore.send).not.toHaveBeenCalled();
		opts.onExport?.(blob);
		await waitFor(() => expect(chatStore.send).toHaveBeenCalledExactlyOnceWith('', null));
	});

	it('"Export to chat" uploads the PNG through chatStore.addAttachments then sends an attachment-only message', async () => {
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		expect(opts.onExport).toBeInstanceOf(Function);
		const blob = new Blob(['png'], { type: 'image/png' });
		opts.onExport?.(blob);
		await waitFor(() => expect(chatStore.send).toHaveBeenCalledWith('', null));
		expect(chatStore.openChannel).toHaveBeenCalledWith(42);
		expect(chatStore.addAttachments).toHaveBeenCalledWith(
			42,
			null,
			expect.arrayContaining([expect.objectContaining({ type: 'image/png' })]),
		);
	});

	it('does not re-open an already-active channel', async () => {
		chatStore.activeChannelId = 42;
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: 42, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		const opts = mountWhiteboardMock.mock.calls[0][1] as MountWhiteboardOptions;
		opts.onExport?.(new Blob(['png'], { type: 'image/png' }));
		await waitFor(() => expect(chatStore.send).toHaveBeenCalled());
		expect(chatStore.openChannel).not.toHaveBeenCalled();
	});
});

describe('WhiteboardPanel — close + teardown', () => {
	it('the close button calls onClose', async () => {
		const onClose = vi.fn();
		render(WhiteboardPanel, { room: fakeRoom(), theme: 'light', chatChannelId: null, onClose });
		await fireEvent.click(screen.getByLabelText('Close'));
		expect(onClose).toHaveBeenCalled();
	});

	it('unmounting the component unmounts the whiteboard handle', async () => {
		const handle = fakeHandle();
		mountWhiteboardMock.mockReturnValue(handle);
		const { unmount } = render(WhiteboardPanel, {
			room: fakeRoom(),
			theme: 'light',
			chatChannelId: null,
			onClose: vi.fn(),
		});
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		unmount();
		expect(handle.unmount).toHaveBeenCalled();
	});

	// B3 retro fix (design finding #9-nit): without this, an incoming wb/wb_req
	// frame after unmount would call into the now-dead Excalidraw handle.
	it('unregisters room.onWhiteboard/onWhiteboardRequest on unmount (retro fix)', async () => {
		const room = fakeRoom();
		const { unmount } = render(WhiteboardPanel, { room, theme: 'light', chatChannelId: null, onClose: vi.fn() });
		await waitFor(() => expect(mountWhiteboardMock).toHaveBeenCalledTimes(1));
		unmount();
		expect(room.onWhiteboard).toHaveBeenCalledWith(null);
		expect(room.onWhiteboardRequest).toHaveBeenCalledWith(null);
	});
});
