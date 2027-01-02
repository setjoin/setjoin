<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { httpRequest, typedFetch } from '$lib/http';
	import { logger } from '$lib/logger';
	import { loadSession } from '$lib/jmap/client';
	import { isIsoCalendarDate } from '$lib/mail/oofSchedule';
	import { directorySearch, setDirectoryAccountId } from '$lib/stores/directory';
	import type { DirectoryMember } from '$lib/stores/directory';
	import { Card, Switch, Input, Button, showToast, Spinner } from '$lib/components/ui';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	// Wire shape for GET/PUT /user/approval-delegation.
	// Identity (the delegator) is derived server-side from the JWT — never sent here.
	interface DelegationWire {
		enabled: boolean;
		delegate_user_id: number;
		delegate_name: string;
		delegate_email: string;
		starts_at: string | null; // "2026-07-01T09:00" or null
		ends_at: string | null;
	}

	function isDelegationTime(value: unknown): boolean {
		return value === null || (typeof value === 'string' && isIsoCalendarDate(value.slice(0, 10)) &&
			/^T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,3})?)?$/.test(value.slice(10)));
	}

	function isDelegationWire(data: unknown): data is DelegationWire {
		if (typeof data !== 'object' || data === null || Array.isArray(data)) return false;
		const d = data as Record<string, unknown>;
		return (
			typeof d.enabled === 'boolean' &&
			typeof d.delegate_user_id === 'number' &&
			Number.isSafeInteger(d.delegate_user_id) &&
			d.delegate_user_id >= 0 &&
			(d.enabled || (d.delegate_user_id === 0 && d.starts_at === null && d.ends_at === null)) &&
			typeof d.delegate_name === 'string' &&
			typeof d.delegate_email === 'string' &&
			isDelegationTime(d.starts_at) && isDelegationTime(d.ends_at)
		);
	}

	function isDirectoryMember(value: unknown): value is DirectoryMember {
		if (typeof value !== 'object' || value === null) return false;
		const m = value as Record<string, unknown>;
		return (
			typeof m.id === 'string' &&
			/^[1-9]\d*$/.test(m.id) &&
			Number.isSafeInteger(Number(m.id)) &&
			typeof m.email === 'string' &&
			(typeof m.displayName === 'string' || m.displayName === null)
		);
	}

	let enabled = $state(false);
	let delegateId = $state(0);
	let delegateName = $state('');
	let delegateEmail = $state('');
	let startsAt = $state('');
	let endsAt = $state('');

	// Delegate picker state (reuses the directory search primitive).
	let query = $state('');
	let results = $state<DirectoryMember[]>([]);
	let searching = $state(false);
	let searchError = $state('');
	let searchedQuery = $state('');
	let searchSeq = 0;
	let delegateError = $state('');
	let startError = $state('');
	let endError = $state('');

	let loading = $state(true);
	let loaded = $state(false);
	let loadInFlight = false;
	let submittedSnapshot = $state<string | null>(null);
	const saving = $derived(submittedSnapshot !== null);
	let revoking = $state(false);
	let error = $state('');
	let loadError = $state('');
	let savedSnapshot = $state<string | null>(null);
	const lifecycle = new AbortController();

	function snapshotOf(state: {
		enabled: boolean;
		delegateId: number;
		startsAt: string;
		endsAt: string;
	}): string {
		return JSON.stringify(state);
	}

	function snapshot(): string {
		return snapshotOf({ enabled, delegateId, startsAt, endsAt });
	}

	const isDirty = $derived(loaded && savedSnapshot !== null &&
		(snapshot() !== savedSnapshot || (saving && submittedSnapshot !== savedSnapshot)));
	const unsavedGuard = useUnsavedGuard(() => isDirty);
	const searchResultCount = $derived(
		!searching && !searchError && results.length > 0
			? t('approvalDelegation.search_results_count', { count: String(results.length) })
			: ''
	);

	async function load() {
		if (loadInFlight) return;
		loadInFlight = true;
		loading = true;
		loaded = false;
		loadError = '';
		error = '';
		delegateError = '';
		startError = '';
		endError = '';
		savedSnapshot = null;
		try {
			await loadSession();
			if (lifecycle.signal.aborted) return;
			setDirectoryAccountId('-1');
			const raw = await typedFetch<unknown>('/api/user/approval-delegation', {
				signal: lifecycle.signal
			});
			if (!isDelegationWire(raw)) {
				loadError = t('approvalDelegation.load_failed');
				logger.error('settings/approval-delegation: invalid response', 'malformed payload');
				return;
			}
			enabled = raw.enabled;
			delegateId = raw.delegate_user_id;
			delegateName = raw.delegate_name;
			delegateEmail = raw.delegate_email;
			startsAt = raw.starts_at ?? '';
			endsAt = raw.ends_at ?? '';
			savedSnapshot = snapshot();
			loaded = true;
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			loadError = t('approvalDelegation.load_failed');
			logger.error('settings/approval-delegation: failed to load', e);
		} finally {
			loading = false;
			loadInFlight = false;
		}
	}

	onMount(() => {
		void load();
		return () => lifecycle.abort();
	});

	async function runSearch(term: string = query) {
		const trimmed = term.trim();
		// Every input advances the sequence, so a late response or failure from an
		// older query cannot overwrite results, errors, or the spinner of this one.
		const seq = ++searchSeq;
		searchError = '';
		searchedQuery = '';
		if (trimmed.length < 2) {
			results = [];
			searching = false;
			return;
		}
		searching = true;
		try {
			const found = await directorySearch(trimmed, 8);
			if (seq !== searchSeq) return;
			if (!Array.isArray(found) || !found.every(isDirectoryMember) ||
				new SvelteSet(found.map(member => member.id)).size !== found.length) {
				throw new Error('invalid directory search response');
			}
			results = found;
			searchedQuery = trimmed;
		} catch (e) {
			if (seq !== searchSeq) return;
			logger.error('settings/approval-delegation: directory search failed', e);
			results = [];
			searchError = t('approvalDelegation.search_failed');
		} finally {
			if (seq === searchSeq) searching = false;
		}
	}

	async function pickDelegate(m: DirectoryMember) {
		// Only a result belonging to the currently displayed query can be selected.
		if (searchedQuery !== query.trim()) return;
		searchSeq += 1;
		searching = false;
		searchError = '';
		delegateError = '';
		searchedQuery = '';
		delegateId = Number(m.id);
		delegateName = m.displayName || m.email;
		delegateEmail = m.email;
		query = '';
		results = [];
		await tick();
		document.getElementById('ad-change-delegate')?.focus();
	}

	function clearDateErrors() {
		startError = '';
		endError = '';
	}

	function clearSearch() {
		searchSeq += 1;
		query = '';
		results = [];
		searching = false;
		searchError = '';
		searchedQuery = '';
	}

	function validateFields(): boolean {
		delegateError = '';
		startError = '';
		endError = '';
		if (!enabled) return true;
		if (!delegateId) delegateError = t('approvalDelegation.pick_delegate_error');
		if (!isDelegationTime(startsAt)) startError = t('approvalDelegation.start_required');
		if (!isDelegationTime(endsAt)) endError = t('approvalDelegation.end_required');
		// Compare wall times at the same precision without applying the browser's time zone.
		else if (!startError && !(Date.parse(startsAt + 'Z') < Date.parse(endsAt + 'Z'))) {
			endError = t('approvalDelegation.date_range_error');
		}
		return !delegateError && !startError && !endError;
	}

	async function save() {
		if (!loaded || loading || saving) return;
		error = '';

		// Client guards for the delegate/date window the reducer rejects (BZ119). The
		// server stays the source of truth; field errors and focus name each control.
		if (!validateFields()) {
			await tick();
			const firstInvalid = delegateError
				? document.getElementById('ad-delegate-search')
				: startError
					? document.getElementById('ad-start')
					: document.getElementById('ad-end');
			firstInvalid?.focus();
			return;
		}

		revoking = !enabled;
		submittedSnapshot = snapshot();
		const body: DelegationWire = {
			enabled,
			delegate_user_id: enabled ? delegateId : 0,
			delegate_name: '',
			delegate_email: '',
			starts_at: enabled && startsAt ? startsAt : null,
			ends_at: enabled && endsAt ? endsAt : null
		};
		try {
			await httpRequest('/api/user/approval-delegation', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				signal: lifecycle.signal,
				body: JSON.stringify(body),
				onError: async (res) => {
					const data = (await res.json().catch(() => ({}))) as { detail?: string };
					return data.detail || t('approvalDelegation.save_failed');
				}
			});
			if (lifecycle.signal.aborted) return;
			if (revoking) {
				// The server clears the delegation row when disabled. Mirror that
				// cleared state so re-enabling cannot reuse a revoked delegate/window.
				savedSnapshot = snapshotOf({
					enabled: false,
					delegateId: 0,
					startsAt: '',
					endsAt: ''
				});
				if (!enabled) {
					delegateId = 0;
					delegateName = '';
					delegateEmail = '';
					startsAt = '';
					endsAt = '';
					clearSearch();
					delegateError = '';
					startError = '';
					endError = '';
				}
			} else {
				savedSnapshot = submittedSnapshot;
			}
			showToast(t('approvalDelegation.saved'));
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			error = parseError(e).message;
			logger.error('settings/approval-delegation: failed to save', e);
		} finally {
			revoking = false;
			submittedSnapshot = null;
		}
	}

	async function changeDelegate() {
		delegateId = 0;
		delegateName = '';
		delegateEmail = '';
		delegateError = '';
		await tick();
		document.getElementById('ad-delegate-search')?.focus();
	}

	function retrySearch() {
		document.getElementById('ad-delegate-search')?.focus();
		void runSearch(query);
	}
</script>

<div class="sj-ad-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1 class="sj-page-title">{t('approvalDelegation.title')}</h1>

	<Card title={t('approvalDelegation.card_title')}>
		{#if loading}
			<Spinner label={t('common.loading')} />
		{:else if !loaded}
			<div class="sj-ad-stack">
				<p class="sj-ad-error" role="alert">{loadError}</p>
				<div class="sj-ad-actions">
					<Button variant="secondary" size="sm" onclick={load}>
						{t('common.retry')}
					</Button>
				</div>
			</div>
		{:else}
			<div class="sj-ad-stack">
				<Switch
					label={t('approvalDelegation.enable_label')}
					description={t('approvalDelegation.enable_desc')}
					checked={enabled}
					disabled={revoking}
					onchange={(e) => {
						if (revoking) return;
						enabled = e.currentTarget.checked;
						error = '';
						delegateError = '';
						clearDateErrors();
						if (!enabled) clearSearch();
					}}
				/>

				{#if enabled}
					<div class="sj-ad-field">
						{#if delegateId}
							<span class="sj-ad-label">{t('approvalDelegation.delegate_label')}</span>
							<div class="sj-ad-chip">
								<span>{delegateName}{delegateEmail ? ` <${delegateEmail}>` : ''}</span>
								<Button
									variant="secondary"
									size="sm"
									id="ad-change-delegate"
									aria-label={t('approvalDelegation.change_delegate')}
									onclick={() => void changeDelegate()}
								>
									{t('approvalDelegation.change')}
								</Button>
							</div>
						{:else}
							<Input
								id="ad-delegate-search"
								label={t('approvalDelegation.delegate_label')}
								placeholder={t('approvalDelegation.search_placeholder')}
								bind:value={query}
								error={delegateError}
								aria-invalid={searchError ? 'true' : undefined}
								aria-describedby={searchError ? 'ad-search-error' : undefined}
								oninput={(e) => {
									delegateError = '';
									void runSearch((e.currentTarget as HTMLInputElement).value);
								}}
							/>
							<p class="sr-only" role="status" aria-live="polite" data-testid="ad-search-count">
								{searchResultCount}
							</p>
							{#if searching}
								<p class="sj-ad-hint" role="status">{t('approvalDelegation.searching')}</p>
							{:else if searchError}
								<p class="sj-ad-error" id="ad-search-error" role="alert">{searchError}</p>
								<div class="sj-ad-actions">
									<Button variant="secondary" size="sm" onclick={retrySearch}>
										{t('common.retry')}
									</Button>
								</div>
							{:else if results.length > 0}
								<ul class="sj-ad-results">
									{#each results as m (m.id)}
										<li>
											<button type="button" class="sj-ad-result" onclick={() => void pickDelegate(m)}>
												<span class="sj-ad-result-name">{m.displayName || m.email}</span>
												<span class="sj-ad-result-email">{m.email}</span>
											</button>
										</li>
									{/each}
								</ul>
							{:else if searchedQuery}
								<p class="sj-ad-hint" role="status">
									{t('approvalDelegation.search_empty', { query: searchedQuery })}
								</p>
							{/if}
						{/if}
					</div>

					<div class="sj-ad-dates">
						<Input
							id="ad-start"
							type="datetime-local"
							label={t('approvalDelegation.start')}
							bind:value={startsAt}
							error={startError}
							oninput={() => clearDateErrors()}
						/>
						<Input
							id="ad-end"
							type="datetime-local"
							label={t('approvalDelegation.end')}
							bind:value={endsAt}
							error={endError}
							oninput={() => clearDateErrors()}
						/>
					</div>
				{/if}

				<div class="sj-ad-actions">
					<Button
						variant="primary"
						size="sm"
						onclick={save}
						disabled={saving}
						data-testid="ad-save"
					>
						{saving ? t('approvalDelegation.saving') : t('approvalDelegation.save')}
					</Button>
				</div>

				{#if isDirty}
					<p class="sj-ad-unsaved" role="status" aria-live="polite">
						{t('common.unsaved_title')}
					</p>
				{/if}

				{#if error}
					<p class="sj-ad-error" role="alert">{error}</p>
				{/if}
			</div>
		{/if}
	</Card>
</div>

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-ad-page {
		max-width: 720px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0 0 16px;
		color: var(--text-primary);
	}

	.sj-ad-stack {
		container-type: inline-size;
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.sj-ad-field {
		display: flex;
		flex-direction: column;
		gap: 6px;
	}

	.sj-ad-label {
		font-size: var(--text-sm);
		font-weight: 500;
		color: var(--text-primary);
	}

	.sj-ad-chip {
		flex-wrap: wrap;
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 12px;
		padding: 8px 12px;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-raised);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}

	.sj-ad-results {
		list-style: none;
		margin: 0;
		padding: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.sj-ad-result {
		display: flex;
		flex-direction: column;
		gap: 2px;
		width: 100%;
		text-align: left;
		padding: 8px 12px;
		background: transparent;
		border: none;
		border-bottom: 1px solid var(--border-subtle);
		cursor: pointer;
		color: var(--text-primary);
	}

	.sj-ad-results li:last-child .sj-ad-result {
		border-bottom: none;
		border-radius: 0 0 var(--radius-md) var(--radius-md);
	}

	.sj-ad-results li:first-child .sj-ad-result {
		border-radius: var(--radius-md) var(--radius-md) 0 0;
	}

	.sj-ad-results li:only-child .sj-ad-result {
		border-radius: var(--radius-md);
	}

	.sj-ad-result:hover {
		background: var(--surface-hover);
	}

	.sj-ad-result:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		position: relative;
		z-index: 1;
	}

	.sj-ad-result-email {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.sj-ad-hint {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}

	.sj-ad-dates {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
	}

	.sj-ad-actions {
		display: flex;
		gap: 8px;
		margin-top: 4px;
	}

	.sj-ad-unsaved {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
	}

	.sj-ad-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 4px 0 0;
	}

	@container (max-width: 460px) {
		.sj-ad-dates {
			grid-template-columns: 1fr;
		}
	}

	@media (forced-colors: active) {
		.sj-ad-result:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
