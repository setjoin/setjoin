<svelte:options runes={true} />

<script lang="ts">
	// P5 Task 11 — export/print request flow for secure/gxp versions (spec
	// §7, §9.2). regular/secure-with-allow grants immediately; gxp always
	// routes through the approval engine. CRITICAL (AUTOPLAN correction #5):
	// the single-use download URL is BURNING on GET — it is navigated with
	// window.location.assign(), NEVER rendered as an <a href>, since a
	// prefetcher/hover-preload on an anchor would consume the grant before
	// the user's own click.
	import { onDestroy } from 'svelte';
	import { get } from 'svelte/store';
	import { authenticated, authIdentity, impersonating, user } from '$lib/stores/auth';
	import { mailLoginGeneration, mailTeardownPending } from '$lib/offline/personalSession';
	import * as api from '$lib/drive/api';
	import { DriveError, type ExportAction } from '$lib/drive/api';
	import { typedFetch } from '$lib/http';
	import { Button } from '$lib/components/ui';
	import { t } from '$lib/i18n';

	let {
		versionId,
		action,
		classification,
	}: {
		versionId: number;
		action: ExportAction;
		classification: 'regular' | 'secure' | 'gxp';
	} = $props();

	type Phase = 'idle' | 'requesting' | 'pending' | 'approved' | 'denied' | 'expired' | 'blocked' | 'error';
	let phase = $state<Phase>('idle');
	let errorMessage = $state('');
	let requestId = $state<number | null>(null);
	let storedToken = $state<string | null>(null);
	let generation = 0;
	onDestroy(() => { generation++; });

	const STORAGE_KEY = 'drive.exportTokens';

	interface StoredToken {
		requestId: number;
		token: string;
		versionId: number;
		action: ExportAction;
	}

	function validId(id: unknown): id is number {
		return typeof id === 'number' && Number.isSafeInteger(id) && id > 0;
	}

	// ponytail: client-side token retention in sessionStorage — a server-side
	// re-issue verb is the upgrade if lost-token complaints show (plan Global
	// Constraints; §7's "token only on granted" is unimplementable since the
	// approval path mints its grant at DECIDE time from a hash it cannot
	// invert, so the plaintext must be handed to the requester at request
	// time or never at all). Session-scoped on purpose: the plaintext must
	// survive a page RELOAD (same tab) but NOT outlive the browser session —
	// the export token is a bearer capability and must not persist across
	// sessions with no logout cleanup.
	function readStore(): StoredToken[] {
		try {
			const raw = sessionStorage.getItem(STORAGE_KEY);
			const entries: unknown = raw && JSON.parse(raw);
			if (!Array.isArray(entries)) return [];
			return entries.filter((entry: Partial<StoredToken> | null): entry is StoredToken =>
				!!entry && validId(entry.requestId) && validId(entry.versionId) &&
				(entry.action === 'download' || entry.action === 'print') &&
				typeof entry.token === 'string' && entry.token.trim().length > 0);
		} catch {
			return [];
		}
	}

	function writeStore(entries: StoredToken[]) {
		try {
			sessionStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
		} catch {
			/* sessionStorage unavailable (private mode / quota) — the request still
			 * succeeded server-side; the user just can't resume it after a reload. */
		}
	}

	function persist(entry: StoredToken) {
		writeStore([...readStore().filter((e) => e.requestId !== entry.requestId), entry]);
	}

	function clearPersisted(id: number) {
		writeStore(readStore().filter((e) => e.requestId !== id));
	}

	function errMsg(e: unknown): string {
		if (e instanceof DriveError) {
			if (e.code === 'BZ145') return '';
			if (e.code === 'BZ146') return t('drive.errors.BZ146');
			return e.detail;
		}
		return t('drive.export.failed');
	}

	function exportSession() {
		const actor = get(user);
		if (!actor || !get(authenticated) || mailTeardownPending()) return null;
		return JSON.stringify([authIdentity(actor), actor.accountType, get(impersonating), get(mailLoginGeneration)]);
	}

	async function submit() {
		if (phase !== 'idle' || classification === 'regular') return;
		const current = generation;
		const session = exportSession();
		if (session === null) {
			errorMessage = t('drive.export.failed');
			phase = 'error';
			return;
		}
		const target = { versionId, action };
		phase = 'requesting';
		errorMessage = '';
		try {
			const res = await api.requestExport(versionId, action);
			if (session !== exportSession()) return;
			if (typeof res.token !== 'string' || !res.token.trim()) throw new Error();
			if (res.status === 'granted') {
				if (current !== generation) return;
				window.location.assign(api.exportDownloadUrl(res.token));
				return;
			}
			// pending — persist so a page reload can resume polling instead of
			// silently losing the only copy of the plaintext token.
			if (res.status !== 'pending' || !validId(res.requestId)) throw new Error();
			persist({ requestId: res.requestId, token: res.token, ...target });
			if (current !== generation) return;
			requestId = res.requestId;
			storedToken = res.token;
			phase = 'pending';
		} catch (e) {
			if (current !== generation || session !== exportSession()) return;
			if (e instanceof DriveError && e.code === 'BZ145') {
				phase = 'blocked';
				return;
			}
			errorMessage = errMsg(e);
			phase = 'error';
		} finally {
			if (current === generation && phase === 'requesting') phase = 'idle';
		}
	}

	interface ApprovalRequestLite {
		id: number;
		status: string;
	}
	interface ApprovalsResponseLite {
		myRequests: ApprovalRequestLite[];
	}

	async function pollStatus() {
		const id = requestId;
		if (id === null) return;
		const current = generation;
		try {
			const data = await typedFetch<ApprovalsResponseLite>('/api/me/approvals');
			if (current !== generation || id !== requestId || phase !== 'pending') return;
			const mine = data.myRequests.find((r) => r.id === id);
			if (!mine) return;
			if (mine.status === 'applied') {
				phase = 'approved';
			} else if (mine.status === 'denied') {
				phase = 'denied';
				clearPersisted(requestId);
			} else if (mine.status === 'expired' || mine.status === 'cancelled') {
				phase = 'expired';
				clearPersisted(requestId);
			}
			// 'pending' — keep waiting, next poll tick.
		} catch {
			/* transient poll failure — the next interval tick retries. */
		}
	}

	function downloadNow() {
		if (!storedToken || requestId === null) return;
		window.location.assign(api.exportDownloadUrl(storedToken));
		clearPersisted(requestId);
		phase = 'idle';
		storedToken = null;
		requestId = null;
	}

	let prevKey: string | undefined;
	$effect(() => {
		const key = JSON.stringify([versionId, action, classification]);
		if (key === prevKey) return;
		prevKey = key;
		generation++;
		phase = 'idle';
		requestId = null;
		storedToken = null;
		if (classification === 'regular') return;
		const existing = readStore().find((e) => e.versionId === versionId && e.action === action);
		if (existing) {
			requestId = existing.requestId;
			storedToken = existing.token;
			phase = 'pending';
			void pollStatus();
		}
	});

	const POLL_MS = 20_000;
	$effect(() => {
		if (phase !== 'pending') return;
		const id = setInterval(() => void pollStatus(), POLL_MS);
		return () => clearInterval(id);
	});

	let label = $derived(action === 'download' ? t('drive.export.request') : t('drive.export.requestPrint'));
	// Defensive no-op: regular spaces use the plain content-download link
	// (VersionDrawer) and never mount this button — this guard just keeps the
	// component honest if a future caller wires it up unconditionally.
	let isDriveClassificationGated = $derived(classification !== 'regular');
</script>

{#if isDriveClassificationGated}
<span class="erb" aria-live="polite">
	{#if phase === 'idle' || phase === 'requesting'}
		<Button variant="ghost" size="sm" disabled={phase === 'requesting'} onclick={submit}>{label}</Button>
	{:else if phase === 'pending'}
		<span class="erb__status">{t('drive.export.pending')}</span>
	{:else if phase === 'approved'}
		<Button variant="secondary" size="sm" onclick={downloadNow}>{t('drive.export.download')}</Button>
		<span class="erb__hint">{t('drive.export.singleUse')}</span>
	{:else if phase === 'denied'}
		<span class="erb__status erb__status--error">{t('drive.export.denied')}</span>
	{:else if phase === 'expired'}
		<span class="erb__status erb__status--error">{t('drive.export.expired')}</span>
	{:else if phase === 'blocked'}
		<span class="erb__status">{t('drive.export.blockedWormPending')}</span>
	{:else if phase === 'error'}
		<span class="erb__status erb__status--error">{errorMessage}</span>
	{/if}
</span>
{/if}

<style>
	.erb {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.erb__status {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.erb__status--error {
		color: var(--danger-fg);
	}
	.erb__hint {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
</style>
