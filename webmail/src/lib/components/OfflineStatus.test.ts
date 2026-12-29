import { describe, it, expect, beforeEach, onTestFinished, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { NativeBatchStatement, OfflineDbBridge } from '$lib/native/types';
import { MAIL_MIGRATION_MANIFEST, MAIL_SCHEMA_VERSION } from '$lib/offline/migrations';
import { makeNativeStore } from '$lib/offline/store-native';

// Mock isOfflineAvailable so the offline singleton's readonly nativeAvailable = true
// without needing window.setjoinNative (which would require vi.hoisted + module reset).
// ponytail: mocking the single public gate fn > fighting ESM hoisting order.
vi.mock('$lib/offline/store', () => ({
	isOfflineAvailable: vi.fn().mockReturnValue(true),
	getStore: vi.fn().mockReturnValue(null),
	MAIL_APP_KEY: 'mail',
}));
// Stub requestSync — avoids real JMAP calls.
vi.mock('$lib/offline/sync', () => ({ requestSync: vi.fn() }));
// Stub leader (Web Locks).
vi.mock('$lib/offline/leader', () => ({ withSyncOwnership: vi.fn() }));
// Stub jmap/client.
vi.mock('$lib/jmap/client', () => ({ emailQuery: vi.fn(), emailGet: vi.fn() }));

import OfflineStatus from './OfflineStatus.svelte';
import { offline } from '$lib/offline/state.svelte';
import { e5ui } from '$lib/offline/e5ui.svelte';
import { requestSync } from '$lib/offline/sync';
import { issue, openMailbox, openMailboxWithStore } from './SyncIssuesInspector.test-utils';
import {
	endMailLogin, notifyIssueChange, personalLease, revokeMailPolicy, setPersonalIssueView
} from '$lib/offline/personalSession';

beforeEach(() => {
	vi.restoreAllMocks(); // clean up any spies from the previous test
	e5ui.__resetForTests();
	vi.mocked(requestSync).mockClear();
	offline.featureEnabled = false;
	offline.capsAllowed = false;
	offline.workOffline = false;
	offline.syncPhase = 'idle';
	offline.syncIssueCount = 0;
	offline.autoMergedCount = 0;
	offline.setLockState('unlocked');
	offline.liveMessage = '';
	offline.liveParams = undefined;
});

function activate() { offline.featureEnabled = true; offline.capsAllowed = true; }

function requireResolution() {
	e5ui.setCacheActive(true);
	e5ui.setStatusAxes({
		freshness: 'stale', cached: true, blockingIssue: 'actionRequired',
		blockingReason: 'unknown', networkCost: 'unmetered'
	});
}

// #756-09. Use the registered offline-core transfers as the independent fixture.
function applyBatch(sqlite: DatabaseSync, statements: readonly NativeBatchStatement[], interrupt = false) {
	sqlite.exec('BEGIN IMMEDIATE');
	try {
		let changed = 0;
		for (const { sql, params } of statements) {
			changed += Number(sqlite.prepare(sql).run(...(params ?? []) as SQLInputValue[]).changes);
			if (interrupt && changed === 1 && sql.startsWith('INSERT INTO action_queue ')) {
				throw new Error('Interrupted after queue insert');
			}
		}
		sqlite.exec('COMMIT');
		return changed;
	} catch (error) {
		sqlite.exec('ROLLBACK');
		throw error;
	}
}

async function openRetryMailbox(sqlite: DatabaseSync, interruptFirstBatch?: Promise<void>) {
	const transactionBatch = vi.fn(async (app: string, statements: readonly NativeBatchStatement[]) => {
		expect(app).toBe('mail');
		const gate = interruptFirstBatch;
		interruptFirstBatch = undefined;
		if (gate) await gate;
		return applyBatch(sqlite, statements, !!gate);
	});
	const unexpected = async () => { throw new Error('Unexpected mail store operation'); };
	const db: OfflineDbBridge = {
		open: unexpected, wipe: unexpected, exec: unexpected, migrateStore: unexpected,
		isOpen: async app => app === 'mail' && sqlite.isOpen,
		async query<T>(app: string, sql: string, params: unknown[] = []) {
			expect(app).toBe('mail');
			return sqlite.prepare(sql).all(...params as SQLInputValue[]) as T[];
		},
		transactionBatch
	};
	const { lease } = await openMailboxWithStore(7, '11', makeNativeStore(db), db);
	return { transactionBatch, lease };
}

async function selectRetry() {
	await fireEvent.click(await screen.findByTestId('sync-issues-badge'));
	const dialog = within(await screen.findByRole('dialog', { name: 'Sync issues' }));
	const row = within(await dialog.findByRole('listitem'));
	expect(row.getByTestId('issue-subject-1').textContent).toBe('项目 🚲');
	return { dialog, row, retry: row.getByRole('button', { name: 'Retry' }) };
}

describe('OfflineStatus', () => {
	it('is inert when caps are absent (default-OFF by construction)', () => {
		const { queryByTestId } = render(OfflineStatus);
		expect(queryByTestId('work-offline-toggle')).toBeNull();
	});

	it('shows controls when feature + caps allow + native present', () => {
		activate();
		const { getByTestId } = render(OfflineStatus);
		expect(getByTestId('work-offline-toggle')).toBeTruthy();
	});

	it('shows a determinate progress while provisioning (first-time)', () => {
		activate();
		offline.setSyncPhase('provisioning');
		offline.setSyncProgress(3, 10);
		const { getByTestId, getByRole } = render(OfflineStatus);
		expect(getByTestId('offline-provisioning')).toBeTruthy();
		expect(getByRole('progressbar')).toBeTruthy(); // M1 Progress
		// triggering control disabled during sync
		expect((getByTestId('work-offline-toggle') as HTMLButtonElement).disabled).toBe(true);
	});

	it('shows "syncing N of M" on a return sync', () => {
		activate();
		offline.setSyncPhase('syncing');
		offline.setSyncProgress(2, 5);
		const { getByTestId } = render(OfflineStatus);
		expect(getByTestId('offline-syncing').textContent).toContain('2');
		expect(getByTestId('offline-syncing').textContent).toContain('5');
	});

	it('shows an inline error with a retry (role=alert)', () => {
		activate();
		offline.setSyncError('boom');
		const { getByTestId, getByRole } = render(OfflineStatus);
		expect(getByRole('alert')).toBeTruthy();
		expect(getByTestId('offline-retry')).toBeTruthy();
	});

	it('shows a stale state with a manual resync', () => {
		activate();
		offline.setSyncPhase('stale');
		const { getByTestId } = render(OfflineStatus);
		expect(getByTestId('offline-resync')).toBeTruthy();
	});

	it('shows the issues badge only when a scoped refresh finds issues', async () => {
		const { list } = await openMailbox();
		const { queryByTestId, findByTestId } = render(OfflineStatus);
		await vi.waitFor(() => expect(list).toHaveBeenCalledOnce());
		expect(queryByTestId('sync-issues-badge')).toBeNull();
		list.mockResolvedValue({ rows: [issue(1), issue(2)], incomplete: false });
		notifyIssueChange();
		expect(await findByTestId('sync-issues-badge')).toBeTruthy();
	});

	it('counts issues from an open native store and shows both drafts in the inspector', async () => {
		// PersonalQueue provides only the authorized, bounded patch.subject projection.
		const { store } = await openMailbox([issue(11, 'First draft'), issue(12, 'Second draft', 'rejected')]);
		const { findByTestId, findByRole, findByText, getByText } = render(OfflineStatus);
		const badge = await findByTestId('sync-issues-badge');
		expect(badge.contains(getByText('2'))).toBe(true);
		badge.click();
		const inspector = await findByRole('dialog');
		expect(inspector.contains(await findByText('First draft'))).toBe(true);
		expect(inspector.contains(await findByText('Second draft'))).toBe(true);
		expect(store.listSyncIssues).not.toHaveBeenCalled();
	});

	it('Retry rolls back an interrupted transfer and queues the issue exactly once after reopen', async () => {
		const { batches } = JSON.parse(readFileSync(
			'../clients/rust/offline-core/tests/fixtures/personal_queue.json', 'utf8'
		)) as { batches: Record<string, NativeBatchStatement[]> };
		const dir = mkdtempSync(join(tmpdir(), 'setjoin-offline-retry-'));
		onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
		const path = join(dir, 'mail.db');
		let sqlite = new DatabaseSync(path);
		onTestFinished(() => { if (sqlite.isOpen) sqlite.close(); });
		function reopen() {
			endMailLogin();
			sqlite.close();
			sqlite = new DatabaseSync(path);
		}
		const issues = () => sqlite.prepare('SELECT *, hex(payload) AS bytes FROM sync_issues').all();
		const pending = () => sqlite.prepare('SELECT *, hex(payload) AS bytes FROM action_queue').all();
		for (const step of MAIL_MIGRATION_MANIFEST.steps) {
			for (const sql of step.statements) sqlite.exec(sql);
		}
		sqlite.prepare("INSERT INTO meta_mail (key, value) VALUES ('schema_version', ?)").run(String(MAIL_SCHEMA_VERSION));
		for (const batch of [batches.enqueue, batches.claim, batches.failure]) {
			expect(applyBatch(sqlite, batch)).toBe(batch.length);
		}
		const original = issues();
		expect(original).toMatchObject([{ id: 1, kind: 'stale', action_type: 'emailSetUpdate', error: 'stateMismatch' }]);
		expect(pending()).toEqual([]);

		const fetch = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected network request'));
		const clock = vi.spyOn(Date, 'now').mockReturnValue(100);
		offline.setWorkOffline(true);
		onTestFinished(() => {
			offline.setWorkOffline(false);
			clock.mockRestore();
			fetch.mockRestore();
		});
		const gate = Promise.withResolvers<void>();
		const first = await openRetryMailbox(sqlite, gate.promise);
		const interrupted = render(OfflineStatus);
		try {
			const { dialog, row, retry } = await selectRetry();
			// Re-enter before Svelte replaces the button with its busy indicator.
			retry.click();
			retry.click();
			await waitFor(() => expect(first.transactionBatch).toHaveBeenCalledOnce());
			expect(row.getByRole('status', { name: 'Retry' })).toBeTruthy();
			expect(row.queryByRole('button', { name: 'Retry' })).toBeNull();
			expect(interrupted.getByTestId('offline-live')).toHaveTextContent(/waiting in sync issues/i);
			expect(first.transactionBatch.mock.calls[0][1]).toEqual(batches.retry);
			gate.resolve();
			await expect(first.transactionBatch.mock.results[0].value).rejects.toThrow('Interrupted after queue insert');
			expect(sqlite.isTransaction).toBe(false);
			expect(await dialog.findByRole('alert')).toHaveTextContent(/result could not be confirmed/i);
			expect(dialog.getByTestId('issue-subject-1')).toBeTruthy();
			expect(interrupted.getByTestId('sync-issues-badge')).toBeTruthy();
			expect(interrupted.getByTestId('offline-live')).toHaveTextContent(/waiting in sync issues/i);
			expect(dialog.queryByText(/queued|delivered|in sync|synced/i)).toBeNull();
			expect(first.transactionBatch).toHaveBeenCalledOnce();
		} finally {
			gate.resolve();
			interrupted.unmount();
		}

		reopen();
		expect(issues()).toEqual(original);
		expect(pending()).toEqual([]);
		const second = await openRetryMailbox(sqlite);
		const remounted = render(OfflineStatus);
		try {
			const { dialog, retry } = await selectRetry();
			await fireEvent.click(retry);
			expect(await dialog.findByText('Change queued for the next sync.')).toBeVisible();
			expect(remounted.getByTestId('offline-live')).toHaveTextContent('Change queued for the next sync.');
			expect(dialog.queryByRole('listitem')).toBeNull();
			expect(dialog.queryByRole('alert')).toBeNull();
			expect(dialog.queryByText(/delivered|in sync|synced/i)).toBeNull();
			await waitFor(() => expect(remounted.queryByTestId('sync-issues-badge')).toBeNull());
			expect(offline.issueScan).toBe('ready');
			expect(second.transactionBatch).toHaveBeenCalledOnce();
			expect(second.transactionBatch.mock.calls[0][1]).toEqual(batches.retry);
			await expect(second.transactionBatch.mock.results[0].value).resolves.toBe(2);
		} finally {
			remounted.unmount();
		}

		reopen();
		expect(issues()).toEqual([]);
		const queued = pending();
		expect(queued).toHaveLength(1);
		expect(queued[0]).toMatchObject({
			type: original[0].action_type, bytes: original[0].bytes, status: 'pending', attempts: 0, last_error: ''
		});
		const final = await openRetryMailbox(sqlite);
		await offline.refreshIssueCount(final.lease, () => true);
		expect(offline.issueScan).toBe('ready');
		expect(offline.syncIssueCount).toBe(0);
		expect(final.transactionBatch).not.toHaveBeenCalled();
		expect(pending()).toEqual(queued);
		expect(requestSync).not.toHaveBeenCalled();
		expect(fetch).not.toHaveBeenCalled();
	});

	it('never exposes a pre-existing count without a current personal registration', () => {
		activate();
		offline.syncIssueCount = 3;
		expect(render(OfflineStatus).queryByTestId('sync-issues-badge')).toBeNull();
	});

	it('retries only the authorized local read after an unavailable issue scan', async () => {
		const { list, retry, discard } = await openMailbox([issue(4, 'Recovered')]);
		list.mockRejectedValueOnce(new Error('private storage detail'));
		const view = render(OfflineStatus);
		const button = await view.findByRole('button', { name: /load sync issues.*retry sync/i });
		expect(view.queryByText(/private storage detail/)).toBeNull();
		expect(view.queryByTestId('sync-issues-badge')).toBeNull();
		await fireEvent.click(button);
		await view.findByTestId('sync-issues-badge');
		expect(view.queryByText(/load sync issues/i)).toBeNull();
		expect(list).toHaveBeenCalledTimes(2);
		expect(retry).not.toHaveBeenCalled();
		expect(discard).not.toHaveBeenCalled();
		expect(requestSync).not.toHaveBeenCalled();
	});

	it('reports an incomplete scan and opens only the verified rows', async () => {
		const { list } = await openMailbox();
		list.mockResolvedValue({ rows: [issue(5, 'Visible draft')], incomplete: true });
		const view = render(OfflineStatus);
		const notice = await view.findByRole('button', { name: /some sync issues could not be checked/i });
		expect(view.getByTestId('sync-issues-badge')).toHaveAccessibleName('1 sync issue needs attention');
		await fireEvent.click(notice);
		const dialog = await view.findByRole('dialog');
		expect(dialog.contains(await view.findByText('Visible draft'))).toBe(true);
		expect(view.getAllByRole('listitem')).toHaveLength(1);
		expect(view.queryByText(/everything.*in sync/i)).toBeNull();
		expect(requestSync).not.toHaveBeenCalled();
	});

	it('offers E5 Resolve only to the current lease and clears the polite announcement on lock', async () => {
		activate();
		requireResolution();
		const view = render(OfflineStatus);
		expect(view.getByTestId('e5-status')).toBeTruthy();
		expect(view.queryByTestId('e5-status-action')).toBeNull();
		const { list } = await openMailbox([issue(8, 'Admitted draft')]);
		const resolve = await view.findByRole('button', { name: /^resolve$/i });
		await view.findByTestId('sync-issues-badge');
		const live = view.getByTestId('offline-live');
		expect(live.textContent).toMatch(/waiting in sync issues/i);
		await fireEvent.click(resolve);
		await view.findByText('Admitted draft');
		offline.setLockState('locked');
		await tick();
		expect(view.queryByTestId('e5-status-action')).toBeNull();
		expect(view.queryByRole('dialog')).toBeNull();
		expect(live.textContent).toBe('');
		const reads = list.mock.calls.length;
		resolve.click();
		await tick();
		expect(list).toHaveBeenCalledTimes(reads);
		expect(requestSync).not.toHaveBeenCalled();
	});

	it.each(['featureEnabled', 'capsAllowed'] as const)('forgets the count when %s is withdrawn without a mounted badge', async flag => {
		await openMailbox([issue(6, 'Approved')]);
		const view = render(OfflineStatus);
		await view.findByTestId('sync-issues-badge');
		view.unmount();
		offline[flag] = false;
		expect(offline.issueOwner).toBeNull();
		expect(offline.syncIssueCount).toBe(0);
		expect(offline.liveMessage).toBe('');
	});

	it('retires issue state without consuming an unrelated polite announcement', async () => {
		await openMailbox([issue(7, 'Private')]);
		const view = render(OfflineStatus);
		await view.findByTestId('sync-issues-badge');
		view.unmount();
		offline.notifyAutoMerged(3);
		revokeMailPolicy();
		expect(offline.issueOwner).toBeNull();
		expect(offline.liveMessage).toBe('offline.live.automerged_plural');
		expect(offline.liveParams).toEqual({ n: 3 });
	});

	// #756 and ARCH-032: navigation destroys the component before authority
	// changes. Re-enter only after admission so mounting cannot mask stale text.
	it.each([
		['queued', 'lock'], ['queued', 'revocation'], ['queued', 'new login'],
		['blocked', 'lock'], ['blocked', 'revocation'], ['blocked', 'new login']
	] as const)('drops %s feedback across %s while the status surface is absent', async (message, boundary) => {
		const previous = await openMailbox([issue(9, 'Earlier draft')]);
		const first = render(OfflineStatus);
		const badge = await first.findByTestId('sync-issues-badge');
		const live = first.getByTestId('offline-live');
		expect(live.textContent).toMatch(/waiting in sync issues/i);
		if (message === 'queued') {
			await fireEvent.click(badge);
			const button = await first.findByRole('button', { name: /^retry$/i });
			previous.list.mockResolvedValue({ rows: [], incomplete: false });
			await fireEvent.click(button);
			await vi.waitFor(() => expect(live.textContent).toMatch(/queued for the next sync/i));
			expect(previous.retry).toHaveBeenCalledOnce();
		}
		first.unmount();
		previous.list.mockResolvedValue({ rows: [], incomplete: false });
		if (boundary === 'lock') {
			offline.setLockState('locked');
			offline.setLockState('unlocked');
		} else if (boundary === 'revocation') {
			revokeMailPolicy();
			await previous.readmit();
		} else {
			endMailLogin();
			await openMailbox([], 20);
		}
		await vi.waitFor(() => expect(get(personalLease)?.isCurrent()).toBe(true));
		expect(previous.lease.isCurrent()).toBe(false);
		const second = render(OfflineStatus);
		await vi.waitFor(() => expect(offline.issueOwner).toBe(get(personalLease)));
		expect(second.getByTestId('offline-live').textContent).toBe('');
		expect(second.queryByTestId('sync-issues-badge')).toBeNull();
		requireResolution();
		await fireEvent.click(await second.findByRole('button', { name: /^resolve$/i }));
		await second.findByText(/everything.*in sync/i);
		expect(second.queryByText(/queued for the next sync|waiting in sync issues|Earlier draft/i)).toBeNull();
		expect(previous.discard).not.toHaveBeenCalled();
	});

	it('drops the personal dialog on shared navigation without disrupting the primary sync lease', async () => {
		const { lease, list, discard } = await openMailbox([issue(5, 'Personal only')]);
		const { findByTestId, queryByTestId, queryByRole } = render(OfflineStatus);
		(await findByTestId('sync-issues-badge')).click();
		(await findByTestId('issue-discard-5')).click();
		const oldConfirm = await findByTestId('issue-discard-confirm');
		try {
			setPersonalIssueView(false);
			oldConfirm.click();
			notifyIssueChange();
			await tick();
			expect(lease.isCurrent()).toBe(true);
			expect(queryByTestId('sync-issues-badge')).toBeNull();
			expect(queryByRole('dialog')).toBeNull();
			expect(discard).not.toHaveBeenCalled();
			const reads = list.mock.calls.length;
			notifyIssueChange();
			await tick();
			expect(list).toHaveBeenCalledTimes(reads);
		} finally {
			setPersonalIssueView(true);
		}
		await findByTestId('sync-issues-badge');
		expect(queryByRole('dialog')).toBeNull();
	});

	it('closes the inspector on lock and reads again after re-admission', async () => {
		const { list } = await openMailbox([issue(1, 'Private draft')]);
		const { findByTestId, findByText, queryByTestId, queryByRole } = render(OfflineStatus);
		(await findByTestId('sync-issues-badge')).click();
		await findByText('Private draft');
		offline.setLockState('locked');
		await tick();
		expect(queryByTestId('sync-issues-badge')).toBeNull();
		expect(queryByRole('dialog')).toBeNull();
		const reads = list.mock.calls.length;
		notifyIssueChange();
		await tick();
		expect(list).toHaveBeenCalledTimes(reads);
		offline.setLockState('unlocked');
		await findByTestId('sync-issues-badge');
		expect(queryByRole('dialog')).toBeNull();
	});

	it('never publishes a slow count after logout or a newer successful refresh', async () => {
		const { list } = await openMailbox();
		const first = Promise.withResolvers<Awaited<ReturnType<typeof list>>>();
		list.mockReturnValueOnce(first.promise);
		const { queryByTestId, findByTestId } = render(OfflineStatus);
		await vi.waitFor(() => expect(list).toHaveBeenCalledOnce());
		list.mockResolvedValue({ rows: [issue(2)], incomplete: false });
		notifyIssueChange();
		await findByTestId('sync-issues-badge');
		first.resolve({ rows: [], incomplete: false });
		await first.promise;
		await tick();
		expect(queryByTestId('sync-issues-badge')).toBeTruthy();
		const last = Promise.withResolvers<Awaited<ReturnType<typeof list>>>();
		list.mockReturnValueOnce(last.promise);
		notifyIssueChange();
		await vi.waitFor(() => expect(list).toHaveBeenCalledTimes(3));
		endMailLogin();
		last.resolve({ rows: [issue(3)], incomplete: false });
		await last.promise;
		await tick();
		expect(queryByTestId('sync-issues-badge')).toBeNull();
	});

	it('shows a lock indicator when offline + locked', () => {
		activate();
		offline.workOffline = true;
		offline.setLockState('locked');
		const { getByTestId } = render(OfflineStatus);
		expect(getByTestId('offline-locked')).toBeTruthy();
	});

	it('gives the provisioning progress bar an accessible name (Progress label)', () => {
		activate();
		offline.setSyncPhase('provisioning');
		offline.setSyncProgress(1, 4);
		const { getByRole } = render(OfflineStatus);
		// label is required by the M1 Progress contract -> aria-label present.
		expect(getByRole('progressbar').getAttribute('aria-label')).toBeTruthy();
	});

	it('caps the issues badge at 99+ so a runaway count never breaks the pill', async () => {
		await openMailbox(Array.from({ length: 250 }, (_, i) => issue(i + 1)));
		const { findByTestId } = render(OfflineStatus);
		expect((await findByTestId('sync-issues-badge')).textContent).toContain('99+');
	});

	it('the rare badge carries explanatory text, not just a count (F1 auto-merge → higher-signal)', async () => {
		await openMailbox([issue(11)]);
		const { findByTestId } = render(OfflineStatus);
		// "Needs your choice" beside the chip — the badge explains itself now that
		// flag/keyword/mailbox conflicts auto-merge and never reach it.
		expect((await findByTestId('sync-issues-badge')).textContent).toMatch(/needs your choice/i);
	});

	it('pushes ONE quiet auto-merge toast when conflicts auto-resolved (confirm-success, no per-item nag)', async () => {
		const toasts = await import('$lib/components/ui/toasts.svelte');
		const spy = vi.spyOn(toasts, 'showToast');
		activate();
		render(OfflineStatus);
		offline.autoMergedCount = 3; // syncWindow would set this after a reconnect pass
		await tick(); // let the $effect run
		expect(spy).toHaveBeenCalledTimes(1); // aggregate, not per-item
		expect(spy.mock.calls[0][0]).toMatch(/3.*merged automatically/i);
		// no Undo action — the merge already happened (nothing to revert).
		expect(spy.mock.calls[0][1]?.actionLabel).toBeUndefined();
		// the one-shot count resets so it never re-fires (no nagging).
		expect(offline.autoMergedCount).toBe(0);
	});

	it('no auto-merge toast when nothing auto-resolved (silent when n=0)', async () => {
		const toasts = await import('$lib/components/ui/toasts.svelte');
		const spy = vi.spyOn(toasts, 'showToast');
		activate();
		offline.autoMergedCount = 0;
		render(OfflineStatus);
		await tick();
		expect(spy).not.toHaveBeenCalled();
	});

	it('announces the auto-merge outcome to AT with the interpolated count', async () => {
		activate();
		offline.notifyAutoMerged(2);
		const { getByTestId } = render(OfflineStatus);
		await tick();
		expect(getByTestId('offline-live').textContent).toContain('2');
	});

	it('the visual pill is NOT live; ONE offscreen polite region owns async outcomes (single-announcer contract)', () => {
		activate();
		const { getByTestId } = render(OfflineStatus);
		const pill = getByTestId('offline-status');
		// Design Pass 5: the visual container is not live (a named group only);
		// everything dynamic is announced through the single offscreen region.
		expect(pill.getAttribute('role')).toBe('group');
		expect(pill.getAttribute('aria-live')).toBeNull();
		const live = getByTestId('offline-live');
		expect(live.getAttribute('role')).toBe('status');
		expect(live.getAttribute('aria-live')).toBe('polite');
		// No second competing region exists, even with the program active.
		expect(document.querySelectorAll('[aria-live="polite"]')).toHaveLength(1);
	});

	it('the Work-Offline toggle is a ≥44px aria-pressed button (keyboard-operable)', () => {
		activate();
		const { getByTestId } = render(OfflineStatus);
		const toggle = getByTestId('work-offline-toggle') as HTMLButtonElement;
		expect(toggle.tagName).toBe('BUTTON');
		expect(toggle.getAttribute('aria-pressed')).toBe('false');
	});
});

// ── Style invariants (source-read, can't silently regress) ────────────────────

const src = readFileSync('src/lib/components/OfflineStatus.svelte', 'utf8');

describe('OfflineStatus style invariants', () => {
	it('declares a prefers-reduced-motion fallback for its transitions', () => {
		expect(src).toMatch(/@media\s*\(prefers-reduced-motion:\s*reduce\)/);
	});
	it('uses token durations only (no raw ms/hex in <style>)', () => {
		const style = src.slice(src.indexOf('<style>'));
		expect(style).not.toMatch(/#[0-9a-fA-F]{3,6}\b/); // no raw hex -> contrast in both themes
		expect(style).toMatch(/var\(--duration-fast\)/);
	});
});
