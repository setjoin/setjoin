import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import type { DriveNode, DriveVersion } from '$lib/drive/api';
import type { StoreMessage } from '$lib/chat/store.svelte';
import { setLocale } from '$lib/i18n';

const crashState = vi.hoisted(() => ({
	secureViewerThrows: false,
	compareViewThrows: false,
	inAppCurrent: null as { version: unknown; source: { kind: 'online' } } | null,
	inAppClose: vi.fn(),
	listSpaces: vi.fn(),
	tree: vi.fn(),
	listVersions: vi.fn(),
	changes: vi.fn(),
	listWatches: vi.fn(),
	listBranches: vi.fn(),
	getNodesMeta: vi.fn(),
}));

vi.mock('$lib/components/drive/SecureViewer.svelte', () => ({
	default: (_anchor: unknown) => {
		if (crashState.secureViewerThrows) {
			throw new Error('SecureViewer render crash');
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', 'secure-viewer-ok');
		el.textContent = 'Viewer OK';
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

vi.mock('$lib/components/drive/CompareView.svelte', () => ({
	default: (_anchor: unknown) => {
		if (crashState.compareViewThrows) {
			throw new Error('CompareView render crash');
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', 'compare-view-ok');
		el.textContent = 'Compare OK';
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

vi.mock('$lib/drive/opener.svelte', () => ({
	inAppRenderer: {
		get current() {
			return crashState.inAppCurrent;
		},
		open: vi.fn(),
		close: () => crashState.inAppClose(),
	},
}));

vi.mock('$lib/drive/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/drive/api')>('$lib/drive/api');
	return {
		...actual,
		listSpaces: (...a: unknown[]) => crashState.listSpaces(...a),
		tree: (...a: unknown[]) => crashState.tree(...a),
		listVersions: (...a: unknown[]) => crashState.listVersions(...a),
		changes: (...a: unknown[]) => crashState.changes(...a),
		listBranches: (...a: unknown[]) => crashState.listBranches(...a),
		getNodesMeta: (...a: unknown[]) => crashState.getNodesMeta(...a),
	};
});

vi.mock('$lib/drive/watches.svelte', () => ({
	driveWatches: {
		load: crashState.listWatches,
		watch: vi.fn(),
		unwatch: vi.fn(),
		toggle: vi.fn(),
		isWatched: () => false,
		list: () => [],
	},
}));

vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));

import DriveApp from './DriveApp.svelte';
import VersionDrawer from './VersionDrawer.svelte';
import MessageAttachments from '$lib/components/chat/MessageAttachments.svelte';
import { jmapSession } from '$lib/stores/session';
import { user } from '$lib/stores/auth';

beforeEach(() => {
	setLocale('en');
	crashState.secureViewerThrows = false;
	crashState.compareViewThrows = false;
	crashState.inAppCurrent = null;
	crashState.inAppClose.mockReset();
	crashState.listSpaces.mockResolvedValue([
		{
			id: 7,
			name: 'Product',
			isPersonal: false,
			classification: 'regular',
			role: 'manager',
			usedBytes: 100,
			quotaBytes: 1000,
			changeSeq: 1,
			rootCapabilities: ['traverse', 'list_children', 'read_metadata', 'preview', 'download'],
		},
	]);
	crashState.tree.mockResolvedValue([
		{
			id: 12,
			spaceId: 7,
			parentId: null,
			kind: 'file',
			name: 'Spec.pdf',
			size: 1024,
			headVersionId: 21,
			branchCount: 1,
			lock: null,
			capabilities: ['read_metadata', 'preview', 'download'],
			traverseOnly: false,
		},
	]);
	crashState.listVersions.mockResolvedValue([]);
	crashState.changes.mockResolvedValue({ changed: [], newState: 1 });
	crashState.listWatches.mockResolvedValue(undefined);
	crashState.listBranches.mockResolvedValue([]);
	crashState.getNodesMeta.mockResolvedValue([{ nodeId: 5, headVersionId: 9, deletedAt: null }]);
});

afterEach(() => {
	setLocale('en');
	crashState.secureViewerThrows = false;
	crashState.compareViewThrows = false;
	crashState.inAppCurrent = null;
	jmapSession.set(null);
	user.set(null);
});

describe('Drive & Chat viewer <svelte:boundary> containment', () => {
	it('contains SecureViewer crash in DriveApp while keeping DriveApp intact and recovering on Retry', async () => {
		crashState.secureViewerThrows = true;
		crashState.inAppCurrent = {
			version: {
				versionId: 21,
				name: 'Spec.pdf',
				contentType: 'application/pdf',
				size: 1024,
				previewStatus: 'ready',
				classification: 'regular',
			},
			source: { kind: 'online' },
		};

		render(DriveApp);
		await waitFor(() => {
			expect(screen.getByText('Unable to display preview')).toBeInTheDocument();
		});
		expect(screen.getByText('Spec.pdf')).toBeInTheDocument();

		crashState.secureViewerThrows = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId('secure-viewer-ok')).toBeInTheDocument();
		});
	});

	it('contains SecureViewer crash in chat MessageAttachments while keeping attachment row intact', async () => {
		crashState.secureViewerThrows = true;
		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: {
				apps: { chat: true },
				features: { assist: false, bundles: false },
				guest: { allowDownload: false },
			},
		} as never);
		user.set({ email: 'guest@partner.example', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		const message = {
			messageId: 1,
			channelId: 1,
			seq: 1,
			authorId: 99,
			authorExternal: false,
			authorRemoved: false,
			parentMessageId: null,
			msgType: 'text',
			broadcast: null,
			body: 'hi',
			editedAt: null,
			deletedAt: null,
			createdAt: '2026-07-11T00:00:00Z',
			reactions: [],
			mentionsMe: false,
			replyCount: 0,
			lastReplyAt: null,
			status: 'sent',
			attachments: [
				{
					id: 1,
					fileNodeId: 5,
					filename: 'brief.docx',
					contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
					sizeBytes: 2048,
				},
			],
		} as unknown as StoreMessage;

		render(MessageAttachments, { message });
		await waitFor(() => expect(screen.getByLabelText('Preview attachment')).toBeInTheDocument());
		await fireEvent.click(screen.getByLabelText('Preview attachment'));

		await waitFor(() => {
			expect(screen.getByText('Unable to display preview')).toBeInTheDocument();
		});
		expect(document.querySelector('.mrow__file-name')?.textContent).toBe('brief.docx');

		crashState.secureViewerThrows = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId('secure-viewer-ok')).toBeInTheDocument();
		});
	});

	it('contains CompareView crash in VersionDrawer while keeping drawer intact and recovering on Retry', async () => {
		crashState.compareViewThrows = true;
		const node: DriveNode = {
			id: 5,
			parentId: null,
			kind: 'file',
			name: 'report.txt',
			branchCount: 1,
			lock: null,
			headVersionId: 20,
		};
		const versions: DriveVersion[] = [
			{
				id: 21,
				parentVersionId: null,
				conflictOf: null,
				sha256: 'y',
				size: 2048,
				contentType: 'text/plain',
				author: 1,
				createdAt: '2026-07-10T01:00:00Z',
				note: 'v2',
				previewStatus: 'ready',
				branchId: null,
				labels: [],
			},
			{
				id: 20,
				parentVersionId: null,
				conflictOf: null,
				sha256: 'x',
				size: 1024,
				contentType: 'text/plain',
				author: 1,
				createdAt: '2026-07-09T01:00:00Z',
				note: 'v1',
				previewStatus: 'ready',
				branchId: null,
				labels: [],
			},
		];

		render(VersionDrawer, {
			node,
			versions,
			loading: false,
			classification: 'regular',
			canWrite: false,
			onClose: vi.fn(),
			onRestoreAsNew: vi.fn(),
			onUploadNewVersion: vi.fn(),
			onView: vi.fn(),
		});

		await waitFor(() => expect(crashState.listBranches).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: 'Compare' }));

		await waitFor(() => {
			expect(screen.getByText('Unable to display preview')).toBeInTheDocument();
		});

		crashState.compareViewThrows = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId('compare-view-ok')).toBeInTheDocument();
		});
	});
});
