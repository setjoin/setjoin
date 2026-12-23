<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, onMount, untrack } from 'svelte';
	import { SvelteSet, SvelteURLSearchParams, SvelteDate } from 'svelte/reactivity';
	import { adminFetch } from '$lib/admin/client';
	import { createResponseStatusError, isUnavailableError } from '$lib/admin/unavailable';
	import { adminConsoles, adminPermissions, authGeneration, hasPermission } from '$lib/stores/auth';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Button, Checkbox, EmptyState, Input, ListSkeleton, Select } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';

	interface AuthLogEntry {
		id: number;
		userId?: number | null;
		email: string;
		event: string;
		provider: string;
		ipAddress: string;
		occurredAt: string;
	}

	interface Props {
		requireSystem?: boolean;
		/** False while the hosting tab is hidden; pauses auto-refresh without discarding filters. */
		active?: boolean;
	}

	interface AppliedQuery {
		provider: string;
		event: string;
		email: string;
		since: string;
		limit: number;
	}

	let { requireSystem = false, active = true }: Props = $props();

	const ALL = 'all';
	const DEFAULT_LIMIT = 200;
	const MAX_LIMIT = 10000;
	const REFRESH_MS = 5000;
	const PROVIDER_VALUES = [
		'password',
		'webauthn',
		'totp',
		'sso',
		'bcrypt',
		'app_password',
		'kerberos',
		'jwt',
		'ldap',
		'basic',
	] as const;
	const EVENT_VALUES = [
		'login_success',
		'login_failure',
		'login',
		'login_failed',
		'logout',
		'mfa_success',
		'mfa_failure',
		'password_change',
		'password_reset',
		'account_locked',
		'account_unlocked',
		'session_expired',
	] as const;
	const SINCE_VALUES = ['', '1h', '6h', '24h', '7d'] as const;

	const PROVIDER_KEYS: Record<string, string> = {
		password: 'admin.logs_review.provider_password',
		webauthn: 'admin.logs_review.provider_webauthn',
		totp: 'admin.logs_review.provider_totp',
		sso: 'admin.logs_review.provider_sso',
		bcrypt: 'admin.logs_review.provider_bcrypt',
		app_password: 'admin.logs_review.provider_app_password',
		kerberos: 'admin.logs_review.provider_kerberos',
		jwt: 'admin.logs_review.provider_jwt',
		ldap: 'admin.logs_review.provider_ldap',
		basic: 'admin.logs_review.provider_basic',
	};

	const EVENT_KEYS: Record<string, string> = {
		login_success: 'admin.logs_review.event_login_success',
		login_failure: 'admin.logs_review.event_login_failure',
		login: 'admin.logs_review.event_login',
		login_failed: 'admin.logs_review.event_login_failed',
		logout: 'admin.logs_review.event_logout',
		mfa_success: 'admin.logs_review.event_mfa_success',
		mfa_failure: 'admin.logs_review.event_mfa_failure',
		password_change: 'admin.logs_review.event_password_change',
		password_reset: 'admin.logs_review.event_password_reset',
		account_locked: 'admin.logs_review.event_account_locked',
		account_unlocked: 'admin.logs_review.event_account_unlocked',
		session_expired: 'admin.logs_review.event_session_expired',
	};

	let draftProvider = $state(ALL);
	let draftEvent = $state(ALL);
	let draftEmail = $state('');
	let draftSince = $state('');
	let appliedProvider = $state(ALL);
	let appliedEvent = $state(ALL);
	let appliedEmail = $state('');
	let appliedSince = $state('');
	let appliedLimit = $state(DEFAULT_LIMIT);
	let entries = $state<AuthLogEntry[]>([]);
	let loading = $state(true);
	let error = $state('');
	let unavailable = $state<unknown>(null);
	let autoRefresh = $state(false);
	const expandedIds = new SvelteSet<number>();
	let mounted = $state(false);
	let timer: ReturnType<typeof setInterval> | null = null;
	let requestSeq = 0;
	let wasEligible = false;
	let lastGeneration = 0;

	const eligible = $derived(
		$adminConsoles.includes('logs') &&
			hasPermission($adminPermissions, 'audit.read') &&
			(!requireSystem || $adminConsoles.includes('system')),
	);

	const providerOptions = $derived([
		{ value: ALL, label: t('admin.logs_review.all_providers') },
		...PROVIDER_VALUES.map((value) => ({ value, label: value })),
	]);
	const eventOptions = $derived([
		{ value: ALL, label: t('admin.logs_review.all_events') },
		...EVENT_VALUES.map((value) => ({ value, label: value })),
	]);
	const sinceOptions = $derived(SINCE_VALUES.map((value) => ({ value, label: sinceLabel(value) })));

	function providerLabel(value: string): string {
		const key = PROVIDER_KEYS[value];
		return key ? t(key) : value || '—';
	}

	function eventLabel(value: string): string {
		const key = EVENT_KEYS[value];
		return key ? t(key) : value || '—';
	}

	function sinceLabel(value: string): string {
		switch (value) {
			case '1h':
				return t('admin.logs_review.last_hour');
			case '6h':
				return t('admin.logs_review.last_6_hours');
			case '24h':
				return t('admin.logs_review.last_24_hours');
			case '7d':
				return t('admin.logs_review.last_7_days');
			default:
				return t('admin.logs_review.any_time');
		}
	}

	function formatOccurredAt(value: string): string {
		const date = new SvelteDate(value);
		if (!Number.isFinite(date.getTime())) return value;
		return date.toLocaleString(undefined, {
			year: 'numeric',
			month: 'short',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			timeZoneName: 'short',
		});
	}

	function isRecord(value: unknown): value is Record<string, unknown> {
		return typeof value === 'object' && value !== null && !Array.isArray(value);
	}

	function isAuthLogEntry(value: unknown): value is AuthLogEntry {
		if (!isRecord(value)) return false;
		const id = value['id'];
		const userId = value['userId'];
		const email = value['email'];
		const event = value['event'];
		const provider = value['provider'];
		const ipAddress = value['ipAddress'];
		const occurredAt = value['occurredAt'];
		if (typeof id !== 'number' || !Number.isSafeInteger(id)) return false;
		if (typeof email !== 'string' || typeof event !== 'string' || typeof provider !== 'string') return false;
		if (typeof ipAddress !== 'string' || typeof occurredAt !== 'string') return false;
		if (!Number.isFinite(Date.parse(occurredAt))) return false;
		if (userId !== undefined && userId !== null && (typeof userId !== 'number' || !Number.isSafeInteger(userId))) {
			return false;
		}
		return true;
	}

	function parseEntries(payload: unknown): AuthLogEntry[] | null {
		if (!Array.isArray(payload)) return null;
		const parsed: AuthLogEntry[] = [];
		for (const item of payload) {
			if (!isAuthLogEntry(item)) return null;
			parsed.push(item);
		}
		return parsed;
	}

	function stopTimer(): void {
		if (timer !== null) {
			clearInterval(timer);
			timer = null;
		}
	}

	function retire(): void {
		requestSeq += 1;
		stopTimer();
		autoRefresh = false;
		loading = false;
		entries = [];
		expandedIds.clear();
		error = '';
		unavailable = null;
	}

	function currentQuery(limit = appliedLimit): AppliedQuery {
		return {
			provider: appliedProvider,
			event: appliedEvent,
			email: appliedEmail,
			since: appliedSince,
			limit,
		};
	}

	function buildUrl(query: AppliedQuery): string {
		const params = new SvelteURLSearchParams();
		if (query.provider !== ALL) params.set('provider', query.provider);
		if (query.event !== ALL) params.set('event', query.event);
		if (query.email) params.set('email', query.email);
		if (query.since) params.set('since', query.since);
		params.set('limit', String(query.limit));
		return '/admin/auth-log?' + params.toString();
	}

	async function load(query: AppliedQuery): Promise<void> {
		if (!eligible) return;
		requestSeq += 1;
		const seq = requestSeq;
		loading = true;
		error = '';
		unavailable = null;
		try {
			const res = await adminFetch(buildUrl(query));
			if (seq !== requestSeq || !eligible) return;
			if (!res.ok) throw createResponseStatusError(res);
			const payload: unknown = await res.json();
			if (seq !== requestSeq || !eligible) return;
			const parsed = parseEntries(payload);
			if (!parsed) throw new Error(t('admin.logs_review.invalid_response'));
			entries = parsed;
			appliedProvider = query.provider;
			appliedEvent = query.event;
			appliedEmail = query.email;
			appliedSince = query.since;
			appliedLimit = query.limit;
			expandedIds.clear();
		} catch (cause) {
			if (seq !== requestSeq || !eligible) return;
			if (isUnavailableError(cause)) {
				unavailable = cause;
				error = '';
			} else {
				error = parseError(cause).message;
				unavailable = null;
			}
		} finally {
			if (seq === requestSeq) loading = false;
		}
	}

	function applyDrafts(): void {
		if (!eligible) return;
		const query: AppliedQuery = {
			provider: draftProvider,
			event: draftEvent,
			email: draftEmail,
			since: draftSince,
			limit: DEFAULT_LIMIT,
		};
		appliedProvider = query.provider;
		appliedEvent = query.event;
		appliedEmail = query.email;
		appliedSince = query.since;
		appliedLimit = query.limit;
		entries = [];
		expandedIds.clear();
		void load(query);
	}

	function nextLimit(limit: number): number {
		return Math.min(MAX_LIMIT, limit * 2);
	}

	function loadLarger(): void {
		if (!eligible || appliedLimit >= MAX_LIMIT) return;
		void load(currentQuery(nextLimit(appliedLimit)));
	}

	function retry(): void {
		if (!eligible) return;
		void load(currentQuery());
	}

	function toggleDetails(id: number): void {
		if (expandedIds.has(id)) expandedIds.delete(id);
		else expandedIds.add(id);
	}

	onMount(() => {
		mounted = true;
	});

	onDestroy(() => {
		requestSeq += 1;
		stopTimer();
	});

	$effect(() => {
		if (!mounted) return;
		const allowed = eligible;
		const generation = $authGeneration;
		if (!allowed) {
			if (wasEligible) retire();
			else stopTimer();
			wasEligible = false;
			return;
		}
		if (!wasEligible) {
			wasEligible = true;
			lastGeneration = generation;
			entries = [];
			expandedIds.clear();
			untrack(() => void load(currentQuery()));
			return;
		}
		if (generation !== lastGeneration) {
			lastGeneration = generation;
			retire();
			// A token rotation still carries the same authorization: re-read the
			// applied query instead of leaving a cleared, fake-empty list behind.
			untrack(() => void load(currentQuery()));
		}
	});

	$effect(() => {
		if (!autoRefresh || !eligible || !active) {
			stopTimer();
			return;
		}
		timer = setInterval(() => {
			if (!autoRefresh || !eligible || !active || loading) return;
			void load(currentQuery());
		}, REFRESH_MS);
		return () => {
			stopTimer();
		};
	});
</script>

<div class="auth-panel">
	{#if !eligible}
		<div class="auth-access" role="status">{t('admin.logs_review.access_required')}</div>
	{:else}
		<div class="auth-filters">
			<div class="auth-filter">
				<Select
					label={t('admin.logs_review.provider')}
					options={providerOptions}
					bind:value={draftProvider}
				/>
			</div>
			<div class="auth-filter">
				<Select label={t('admin.logs_review.event')} options={eventOptions} bind:value={draftEvent} />
			</div>
			<div class="auth-filter">
				<Input
					label={t('admin.logs_review.email')}
					placeholder={t('admin.logs_review.email_placeholder')}
					bind:value={draftEmail}
				/>
			</div>
			<div class="auth-filter">
				<Select
					label={t('admin.logs_review.time_scope')}
					options={sinceOptions}
					bind:value={draftSince}
				/>
			</div>
		</div>

		<div class="auth-actions">
			<Button variant="secondary" size="md" onclick={applyDrafts}>{t('admin.common.search')}</Button>
			<Checkbox
				checked={autoRefresh}
				label={t('admin.logs_review.auto_refresh')}
				onchange={(e) => {
					autoRefresh = (e.target as HTMLInputElement).checked;
				}}
			/>
		</div>

		<p class="auth-scope">
			{#if appliedSince}
				{t('admin.logs_review.applied_scope', { scope: sinceLabel(appliedSince) })}
			{:else}
				{t('admin.logs_review.applied_scope_unbounded', { scope: sinceLabel('') })}
			{/if}
		</p>

		{#if unavailable}
			<AdminUnavailableState error={unavailable} onRetry={retry} />
		{:else}
			{#if error}
				<div class="auth-error" role="alert">
					<span>{error}</span>
					<Button variant="secondary" size="sm" onclick={retry}>
						{t('admin.logs_review.retry')}
					</Button>
				</div>
			{/if}

			{#if loading && entries.length === 0}
				<ListSkeleton rows={6} variant="table" label={t('admin.logs_review.loading_events')} />
			{:else if loading}
				<p class="auth-loading" role="status" aria-live="polite">
					{t('admin.logs_review.loading_events')}
				</p>
			{/if}

			{#if !loading && !error && entries.length === 0}
				<EmptyState title={t('admin.logs_review.empty')} />
			{/if}

			{#if entries.length > 0}
				<div class="auth-results">
					<p class="auth-count">
						{t('admin.logs_review.returned_count', { count: String(entries.length) })}
					</p>
					<div class="auth-table-wrap">
						<table class="auth-table">
							<thead>
								<tr>
									<th scope="col">{t('admin.logs_review.time')}</th>
									<th scope="col">{t('admin.logs_review.user')}</th>
									<th scope="col">{t('admin.logs_review.provider')}</th>
									<th scope="col">{t('admin.logs_review.event')}</th>
									<th scope="col">{t('admin.logs_review.ip_address')}</th>
									<th scope="col" class="auth-toggle-cell"></th>
								</tr>
							</thead>
							<tbody>
								{#each entries as entry (entry.id)}
									<tr class:auth-row--expanded={expandedIds.has(entry.id)}>
										<td class="auth-extra auth-time">
											<span class="sj-mono-cell">{formatOccurredAt(entry.occurredAt)}</span>
										</td>
										<td class="auth-user">{entry.email || '—'}</td>
										<td class="auth-extra auth-provider">{providerLabel(entry.provider)}</td>
										<td class="auth-event">{eventLabel(entry.event)}</td>
										<td class="auth-extra auth-ip">
											<span class="sj-mono-cell">{entry.ipAddress || '—'}</span>
										</td>
										<td class="auth-toggle-cell">
											<button
												type="button"
												class="auth-toggle"
												aria-expanded={expandedIds.has(entry.id)}
												onclick={() => toggleDetails(entry.id)}
											>
												{t('admin.logs_review.details')}
											</button>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					{#if entries.length === appliedLimit}
						<div class="auth-limit">
							<p>
								{t('admin.logs_review.limit_reached', { count: String(entries.length) })}
							</p>
							{#if appliedLimit < MAX_LIMIT}
								<Button variant="secondary" size="sm" onclick={loadLarger}>
									{t('admin.logs_review.load_larger', {
										next: String(nextLimit(appliedLimit)),
										max: String(MAX_LIMIT),
									})}
								</Button>
							{:else}
								<p>
									{t('admin.logs_review.limit_cap', { max: String(MAX_LIMIT) })}
								</p>
							{/if}
						</div>
					{/if}
				</div>
			{/if}
		{/if}
	{/if}
</div>

<style>
	.auth-panel {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		font-family: var(--font-sans);
	}

	.auth-access,
	.auth-loading,
	.auth-scope,
	.auth-count {
		margin: 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
	}

	.auth-filters {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
		align-items: flex-end;
	}

	.auth-filter {
		flex: 1 1 12rem;
		min-width: min(100%, 18ch);
	}

	.auth-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	.auth-error {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--danger-fg);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}

	.auth-results {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.auth-table-wrap {
		overflow-x: auto;
	}

	.auth-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.auth-table th,
	.auth-table td {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		vertical-align: top;
	}

	.auth-table th {
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	.sj-mono-cell {
		font-size: var(--text-xs);
		color: var(--text-tertiary);
		white-space: nowrap;
	}

	.auth-limit {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.auth-limit p {
		margin: 0;
	}

	.auth-toggle-cell {
		display: none;
	}

	@media (max-width: 640px) {
		.auth-table thead {
			display: none;
		}

		.auth-table,
		.auth-table tbody,
		.auth-table tr,
		.auth-table td {
			display: block;
			width: 100%;
		}

		.auth-table tr {
			display: grid;
			grid-template-columns: minmax(0, 1fr) auto;
			gap: var(--space-1) var(--space-2);
			padding: var(--space-2);
			margin-bottom: var(--space-2);
			border: 1px solid var(--border-default);
			border-radius: var(--radius-sm);
		}

		.auth-table td {
			padding: 0;
			border: none;
		}

		.auth-table .auth-user {
			grid-column: 1;
			font-weight: var(--weight-medium);
		}

		.auth-table .auth-event {
			grid-column: 1;
			color: var(--text-secondary);
		}

		.auth-table .auth-toggle-cell {
			display: block;
			grid-column: 2;
			grid-row: 1 / span 2;
			align-self: center;
		}

		.auth-table .auth-extra {
			display: none;
			grid-column: 1 / -1;
		}

		.auth-table .auth-row--expanded .auth-extra {
			display: block;
		}

		.auth-toggle {
			border: 1px solid var(--border-default);
			border-radius: var(--radius-sm);
			background: var(--surface-card);
			color: var(--text-secondary);
			font: inherit;
			font-size: var(--text-xs);
			padding: var(--space-0-5) var(--space-2);
			cursor: pointer;
		}

		.auth-toggle:hover {
			color: var(--text-primary);
			background: var(--surface-hover);
		}
	}
</style>
