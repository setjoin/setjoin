/**
 * Offline status and transfers follow cache availability. Browser administrators
 * can inspect device policy without activating their own offline cache.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render } from '@testing-library/svelte';
import { tick } from 'svelte';

// Mock isOfflineAvailable so the offline singleton's nativeAvailable = true
// (mirrors OfflineStatus.test.ts; avoids window.setjoinNative setup).
vi.mock('$lib/offline/store', () => ({
	isOfflineAvailable: vi.fn().mockReturnValue(true),
	getStore: vi.fn().mockReturnValue(null),
	MAIL_APP_KEY: 'mail',
}));
vi.mock('$lib/offline/sync', () => ({ requestSync: vi.fn() }));
vi.mock('$lib/offline/reconcile', () => ({
	listSyncIssues: vi.fn().mockResolvedValue([]),
	resolveId: vi.fn(),
}));
vi.mock('$lib/offline/leader', () => ({ withSyncOwnership: vi.fn() }));
vi.mock('$lib/jmap/client', async (importOriginal) => {
	// The settings page's import graph needs the real module (recovery offers,
	// auth-context reset); only the query functions are stubbed.
	const actual = await importOriginal<Record<string, unknown>>();
	return { ...actual, emailQuery: vi.fn(), emailGet: vi.fn() };
});

import OfflineStatus from '$lib/components/OfflineStatus.svelte';
import MessageCard from '$lib/components/mail/MessageCard.svelte';
import SettingsPage from '../../routes/settings/+page.svelte';
import OfflinePolicyEditor from '$lib/admin/offline/OfflinePolicyEditor.svelte';
import { createPolicyInstance } from '$lib/admin/offline/policyOperations';
import { offline } from '$lib/offline/state.svelte';
import { cacheActivity } from '$lib/offline/cacheActivity.svelte';
import { e5ui } from '$lib/offline/e5ui.svelte';
import type { Email } from '$lib/types/jmap';
import type { OfflineCaps } from '$lib/offline/caps';

beforeEach(() => {
	offline.featureEnabled = false;
	offline.capsAllowed = false;
	offline.workOffline = false;
	offline.syncPhase = 'idle';
	offline.syncIssueCount = 0;
	offline.autoMergedCount = 0;
	offline.setLockState('unlocked');
	offline.liveMessage = '';
	offline.liveParams = undefined;
	e5ui.__resetForTests();
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
		ok: false, status: 404, json: async () => ({}), text: async () => '',
	}));
	vi.stubGlobal('localStorage', {
		getItem: vi.fn().mockReturnValue(null),
		setItem: vi.fn(),
		removeItem: vi.fn(),
	});
});

afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
	e5ui.__resetForTests();
});

const approvedCaps = (o: Partial<OfflineCaps> = {}): OfflineCaps => ({
	allowed: true, approvalState: 'approved', maxOfflineDays: 7,
	wipeOnLogout: 'admin_default', requireApproval: false, ...o,
});

function activateE5(): void {
	e5ui.setCacheActive(true);
}

function makeEmailWithAttachments(): Email {
	return {
		id: 'e-att',
		threadId: 't1',
		mailboxIds: { mb1: true },
		from: [{ name: 'Sender', email: 'sender@example.com' }],
		to: [{ name: 'Me', email: 'me@setjoin.local' }],
		subject: 'Files',
		preview: '',
		bodyText: 'see attached',
		receivedAt: '2026-09-01T10:00:00Z',
		keywords: { $seen: true },
		attachments: [
			{ blobId: 'b1', name: 'a.zip', type: 'application/zip', size: 100, disposition: 'attachment' },
			{ blobId: 'b2', name: 'b.pdf', type: 'application/pdf', size: 200, disposition: 'attachment' },
		],
	} as unknown as Email;
}

describe('Offline cache availability', () => {
	it('OfflineStatus: no E5 status row and no E5 announcer even when offline controls are active', () => {
		offline.featureEnabled = true;
		offline.capsAllowed = true;
		const { queryByTestId, getByTestId } = render(OfflineStatus);
		expect(queryByTestId('e5-status')).toBeNull();
		expect(queryByTestId('e5-live')).toBeNull();
		// Baseline preserved: the existing toggle is still there.
		expect(getByTestId('work-offline-toggle')).toBeTruthy();
	});

	it('OfflineStatus: the E5 row appears only when the program is active on top of the offline gate', async () => {
		offline.featureEnabled = true;
		offline.capsAllowed = true;
		e5ui.setStatusAxes({ freshness: 'neverSynced', cached: false, blockingIssue: 'none', networkCost: 'unmetered' });
		const { queryByTestId, getByTestId } = render(OfflineStatus);
		expect(queryByTestId('e5-status')).toBeNull(); // no active cache
		activateE5();
		await tick();
		expect(getByTestId('e5-status')).toBeTruthy();

		// Cache teardown and re-registration must reach an already mounted view.
		cacheActivity.active = false;
		await tick();
		expect(queryByTestId('e5-status')).toBeNull();
		expect(getByTestId('work-offline-toggle')).toBeTruthy();
		cacheActivity.active = true;
		await tick();
		expect(getByTestId('e5-status')).toBeTruthy();
		e5ui.__resetForTests();
		await tick();
		expect(cacheActivity.active).toBe(false);
		expect(queryByTestId('e5-status')).toBeNull();
		expect(getByTestId('work-offline-toggle')).toBeTruthy();
	});

	it('MessageCard: default state keeps the plain anchors and the ZIP save-all; no transfer rows', () => {
		const noop = () => {};
		const { queryByTestId, getByLabelText } = render(MessageCard, {
			email: makeEmailWithAttachments(),
			expanded: true,
			onToggle: noop,
			accountId: 'acc',
			onReply: noop,
			onForward: noop,
		});
		expect(queryByTestId('e5-transfer-row')).toBeNull();
		expect(queryByTestId('e5-saveall-group')).toBeNull();
		expect(queryByTestId('e5-saveall-start')).toBeNull();
		// Baseline preserved: plain download anchor for the zip, inline preview
		// chip for the pdf, and the ZIP save-all link.
		expect(getByLabelText('Download a.zip')).toBeTruthy();
		expect(getByLabelText('Preview b.pdf')).toBeTruthy();
	});

	it('MessageCard: with the program active and capability proven, a durable row replaces the anchor', async () => {
		const noop = () => {};
		activateE5();
		e5ui.durableTransferAvailable = true;
		const actions: Array<{ key: string; action: string }> = [];
		e5ui.transferActionHandler = (key, action) => actions.push({ key, action });
		const email = makeEmailWithAttachments();
		const { getByTestId, getByLabelText, findByTestId } = render(MessageCard, {
			email,
			expanded: true,
			onToggle: noop,
			accountId: 'acc',
			onReply: noop,
			onForward: noop,
		});
		// No rows until the durable controller registers one.
		expect(getByLabelText('Download a.zip')).toBeTruthy();
		e5ui.setTransferRow('acc:b1', { state: 'transferring', committedBytes: 40, totalBytes: 100 });
		expect(await findByTestId('e5-transfer-row')).toBeTruthy();
		expect(getByTestId('e5-transfer-state').textContent).toMatch(/downloading/i);
		// The OTHER attachment without a row keeps its native path (no invention).
		expect(getByLabelText('Preview b.pdf')).toBeTruthy();
		// Save all is a grouped job with resumable children (not ZIP).
		expect(getByTestId('e5-saveall-start')).toBeTruthy();
	});

	it('settings page: no E5 preferences block in the default state; the pre-E5 window input remains', async () => {
		vi.stubGlobal('fetch', vi.fn(async (url: string) => url === '/api/settings/view'
			? Response.json({ offlineWindow: '30d' })
			: new Response(null, { status: 404 })));
		const { queryByTestId, findByLabelText } = render(SettingsPage, {
			__offlineCaps: approvedCaps(),
			__bridgePresent: true,
		} as never);
		expect(queryByTestId('e5-network-prefs')).toBeNull();
		expect(queryByTestId('e5-effective-window')).toBeNull();
		expect(queryByTestId('e5-crossed-explanation')).toBeNull();
		// Baseline preserved: the editable window field still renders when OFF.
		expect(await findByLabelText('Preferred offline window')).toHaveValue('30d');
	});

	it('does not expose a policy preview without the console instance', () => {
		const { queryByTestId } = render(OfflinePolicyEditor, { policies: [], loading: false, error: '' });
		expect(queryByTestId('e5-admin-preview')).toBeNull();
	});

	it('admin preview is available on the web without an active native cache', () => {
		const instance = createPolicyInstance(() => true, () => undefined, () => undefined);
		const { getByTestId } = render(OfflinePolicyEditor, { policies: [], loading: false, error: '', instance });
		expect(getByTestId('e5-admin-preview')).toBeTruthy();
	});
});
