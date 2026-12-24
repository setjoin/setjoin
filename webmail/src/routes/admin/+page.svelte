<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { parseError } from '$lib/errors';
	import { adminHealth, type HealthResponse } from '$lib/admin/health';
	import { adminFetch } from '$lib/admin/transport';
	import { t } from '$lib/i18n';
	import { Switch, Card, Badge, Table, Button, EmptyState } from '$lib/components/ui';
	import type { TableColumn } from '$lib/components/ui';

	type LiveSource = 'manual' | 'auto';

	interface LiveVolume {
		received24h?: number;
		sent24h?: number;
		bytes24h?: number;
	}
	interface LiveThreat {
		name: string;
		count: number;
	}
	interface LiveThreats {
		authFailures?: number;
		rblBlocks?: number;
		topVirusNames?: LiveThreat[] | null;
	}
	interface LiveSystem {
		goroutines?: number;
	}
	interface LiveStats {
		timestamp?: string;
		volume?: LiveVolume;
		threats?: LiveThreats;
		system?: LiveSystem;
	}
	interface LiveMetric {
		key: string;
		label: string;
		value: number | undefined;
	}

	const LIVE_TOP_KEYS = new Set(['timestamp', 'volume', 'threats', 'system']);
	const VOLUME_KEYS = new Set(['received24h', 'sent24h', 'bytes24h']);
	const THREAT_KEYS = new Set(['authFailures', 'rblBlocks', 'topVirusNames']);
	const TOP_VIRUS_KEYS = new Set(['name', 'count']);
	const SYSTEM_KEYS = new Set(['goroutines']);

	let healthData = $state<HealthResponse | null>(null);
	let liveStats = $state<LiveStats | null>(null);
	let loading = $state(true);
	let liveLoading = $state(false);
	let liveError = $state('');
	let error = $state('');
	let autoRefresh = $state(false);
	let timer: ReturnType<typeof setInterval> | null = null;
	let healthReceiptAt = $state<number | null>(null);
	let liveReceiptAt = $state<number | null>(null);

	let mounted = false;
	let accessEpoch = 0;
	let healthRequestId = 0;
	let liveRequestId = 0;
	let healthInFlight = false;
	let liveInFlight = false;
	let liveInFlightSource: LiveSource | null = null;

	onMount(() => {
		mounted = true;
		void loadHealth();
		void loadLive();
		return () => {
			mounted = false;
			accessEpoch += 1;
			healthRequestId += 1;
			liveRequestId += 1;
			healthInFlight = false;
			liveInFlight = false;
			liveInFlightSource = null;
			stopTimer();
		};
	});

	function isRecord(value: unknown): value is Record<string, unknown> {
		return typeof value === 'object' && value !== null && !Array.isArray(value);
	}

	function hasOwn(record: Record<string, unknown>, key: string): boolean {
		return Object.prototype.hasOwnProperty.call(record, key);
	}

	function hasOnlyKeys(record: Record<string, unknown>, allowed: Set<string>): boolean {
		return Object.keys(record).every((key) => allowed.has(key));
	}

	function isCount(value: unknown): value is number {
		return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	}

	function isUsableTimestamp(value: unknown): value is string {
		return typeof value === 'string' && value.trim() !== '' && Number.isFinite(Date.parse(value));
	}

	function parseVolume(value: unknown): LiveVolume | null {
		if (!isRecord(value) || !hasOnlyKeys(value, VOLUME_KEYS)) return null;
		const volume: LiveVolume = {};
		for (const field of ['received24h', 'sent24h', 'bytes24h'] as const) {
			if (!hasOwn(value, field)) continue;
			const raw = value[field];
			if (!isCount(raw)) return null;
			volume[field] = raw;
		}
		return volume;
	}

	function parseThreats(value: unknown): LiveThreats | null {
		if (!isRecord(value) || !hasOnlyKeys(value, THREAT_KEYS)) return null;
		const threats: LiveThreats = {};
		for (const field of ['authFailures', 'rblBlocks'] as const) {
			if (!hasOwn(value, field)) continue;
			const raw = value[field];
			if (!isCount(raw)) return null;
			threats[field] = raw;
		}
		if (hasOwn(value, 'topVirusNames')) {
			const names = value.topVirusNames;
			if (names === null) {
				threats.topVirusNames = null;
			} else {
				if (!Array.isArray(names)) return null;
				const parsed: LiveThreat[] = [];
				for (const entry of names) {
					if (!isRecord(entry) || !hasOnlyKeys(entry, TOP_VIRUS_KEYS)) return null;
					if (typeof entry.name !== 'string' || !isCount(entry.count)) return null;
					parsed.push({ name: entry.name, count: entry.count });
				}
				threats.topVirusNames = parsed;
			}
		}
		return threats;
	}

	function parseSystem(value: unknown): LiveSystem | null {
		if (!isRecord(value) || !hasOnlyKeys(value, SYSTEM_KEYS)) return null;
		const system: LiveSystem = {};
		if (hasOwn(value, 'goroutines')) {
			const raw = value.goroutines;
			if (!isCount(raw)) return null;
			system.goroutines = raw;
		}
		return system;
	}

	function parseLivePayload(value: unknown): LiveStats | null {
		if (!isRecord(value) || !hasOnlyKeys(value, LIVE_TOP_KEYS)) return null;
		const stats: LiveStats = {};
		if (hasOwn(value, 'timestamp')) {
			const timestamp = value.timestamp;
			if (!isUsableTimestamp(timestamp)) return null;
			stats.timestamp = timestamp;
		}
		if (hasOwn(value, 'volume')) {
			const volume = parseVolume(value.volume);
			if (!volume) return null;
			stats.volume = volume;
		}
		if (hasOwn(value, 'threats')) {
			const threats = parseThreats(value.threats);
			if (!threats) return null;
			stats.threats = threats;
		}
		if (hasOwn(value, 'system')) {
			const system = parseSystem(value.system);
			if (!system) return null;
			stats.system = system;
		}
		return stats;
	}

	function errorStatus(value: unknown): number | null {
		if (!isRecord(value)) return null;
		if (typeof value.status === 'number') return value.status;
		if (typeof value.statusCode === 'number') return value.statusCode;
		if (isRecord(value.response) && typeof value.response.status === 'number') {
			return value.response.status;
		}
		return null;
	}

	function isAuthFailure(value: unknown): boolean {
		const parsed = parseError(value);
		const status = errorStatus(value) ?? errorStatus(parsed);
		if (status === 401 || status === 403) return true;
		const message = parsed.message.toLowerCase();
		return (
			message.includes('admin access required') ||
			message.includes('unauthorized') ||
			message.includes('forbidden') ||
			message.includes('session expired')
		);
	}

	function stopTimer() {
		if (timer !== null) {
			clearInterval(timer);
			timer = null;
		}
	}

	function invalidateForAccessLoss() {
		accessEpoch += 1;
		healthRequestId += 1;
		liveRequestId += 1;
		healthInFlight = false;
		liveInFlight = false;
		liveInFlightSource = null;
		loading = false;
		liveLoading = false;
		autoRefresh = false;
		stopTimer();
		healthData = null;
		liveStats = null;
		healthReceiptAt = null;
		liveReceiptAt = null;
		error = '';
		liveError = '';
	}

	async function loadHealth() {
		if (healthInFlight) return;
		healthInFlight = true;
		const requestId = ++healthRequestId;
		const epoch = accessEpoch;
		const current = () => mounted && requestId === healthRequestId && epoch === accessEpoch;
		loading = true;
		error = '';
		try {
			const next = await adminHealth();
			if (!current()) return;
			healthData = next;
			healthReceiptAt = Date.now();
		} catch (e) {
			if (!current()) return;
			const message = parseError(e).message;
			if (isAuthFailure(e)) {
				invalidateForAccessLoss();
				error = message;
				return;
			}
			error = message;
		} finally {
			if (current()) {
				loading = false;
				healthInFlight = false;
			}
		}
	}

	async function loadLive(source: LiveSource = 'manual') {
		if (liveInFlight) return;
		liveInFlight = true;
		liveInFlightSource = source;
		const requestId = ++liveRequestId;
		const epoch = accessEpoch;
		const current = () => mounted && requestId === liveRequestId && epoch === accessEpoch;
		liveLoading = true;
		liveError = '';
		try {
			const response = await adminFetch('/admin/monitor/live?sections=volume,threats,system', {
				onError: () => t('common.error'),
				stillCurrent: current
			});
			let payload: unknown;
			try {
				payload = await response.json();
			} catch {
				if (!current()) return;
				liveError = t('admin.health_view.invalid_live');
				return;
			}
			if (!current()) return;
			const next = parseLivePayload(payload);
			if (!next) {
				liveError = t('admin.health_view.invalid_live');
				return;
			}
			liveStats = next;
			liveReceiptAt = Date.now();
		} catch (e) {
			if (!current()) return;
			const message = parseError(e).message;
			if (isAuthFailure(e)) {
				invalidateForAccessLoss();
				liveError = message;
				return;
			}
			liveError = message;
		} finally {
			if (current()) {
				liveLoading = false;
				liveInFlight = false;
				liveInFlightSource = null;
			}
		}
	}

	function toggleRefresh() {
		autoRefresh = !autoRefresh;
		if (autoRefresh) {
			timer = setInterval(() => {
				if (mounted && autoRefresh && !liveInFlight) {
					void loadLive('auto');
				}
			}, 30000);
		} else {
			stopTimer();
			if (liveInFlight && liveInFlightSource === 'auto') {
				liveRequestId += 1;
				liveInFlight = false;
				liveInFlightSource = null;
				liveLoading = false;
			}
		}
	}

	function statusVariant(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
		switch (status) {
			case 'ok': return 'success';
			case 'warn': return 'warning';
			case 'error': return 'danger';
			default: return 'neutral';
		}
	}

	function formatReceipt(value: number | null): string {
		return value === null ? t('admin.health_view.unknown') : new Date(value).toISOString();
	}

	function formatServerTime(value: unknown): string {
		return typeof value === 'string' && value.trim() !== '' ? value : t('admin.health_view.unknown');
	}

	function formatCheckTime(value: unknown): string {
		return typeof value === 'string' && value.trim() !== '' ? value : '-';
	}

	const checks = $derived(healthData?.checks || []);
	const errors = $derived(checks.filter((h) => h.status === 'error').length);
	const warns = $derived(checks.filter((h) => h.status === 'warn').length);
	const oks = $derived(checks.filter((h) => h.status === 'ok').length);
	const hasProblems = $derived(checks.some((h) => h.status !== 'ok'));
	const orderedChecks = $derived([
		...checks.filter((h) => h.status !== 'ok'),
		...checks.filter((h) => h.status === 'ok'),
	]);
	const checkRows = $derived(orderedChecks as unknown as Record<string, unknown>[]);
	const liveMetrics: LiveMetric[] = $derived([
		{ key: 'received24h', label: t('admin.dashboard.received_24h'), value: liveStats?.volume?.received24h },
		{ key: 'sent24h', label: t('admin.dashboard.sent_24h'), value: liveStats?.volume?.sent24h },
		{ key: 'goroutines', label: t('admin.health_view.active_tasks'), value: liveStats?.system?.goroutines },
		{ key: 'rblBlocks', label: t('admin.dashboard.rbl_blocks'), value: liveStats?.threats?.rblBlocks },
		{ key: 'authFailures', label: t('admin.dashboard.auth_failures'), value: liveStats?.threats?.authFailures },
	]);

	const CHECK_COLUMNS: TableColumn[] = $derived([
		{ key: 'check_name', label: t('admin.dashboard.check'), sortable: false },
		{ key: 'status', label: t('admin.table.status'), sortable: false },
		{ key: 'value', label: t('admin.dashboard.value'), sortable: false, mono: true },
		{ key: 'details', label: t('admin.dashboard.details'), sortable: false },
		{ key: 'checked_at', label: t('admin.health_view.checked_at'), sortable: false },
	]);
</script>

<div class="dashboard">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.dashboard')}</h1>
			<p class="sj-subtitle">{t('admin.dashboard.subtitle')}</p>
		</div>
		<div class="sj-page-head-right">
			<Switch checked={autoRefresh} label={t('admin.dashboard.auto_refresh')} onchange={toggleRefresh} />
			<Button variant="ghost" size="sm" onclick={loadHealth}>{t('admin.common.refresh')}</Button>
		</div>
		<p class="sj-refresh-note">{t('admin.health_view.refresh_scope')}</p>
	</header>

	{#if error}
		<div class="sj-alert sj-alert--danger sj-alert--actions" role="alert">
			<span>{error}</span>
			<Button variant="ghost" size="sm" onclick={loadHealth}>{t('admin.health_view.retry_health')}</Button>
		</div>
	{/if}

	{#if loading && !healthData}
		<EmptyState title={t('admin.dashboard.loading_health')} />
	{:else if healthData}
		<div class="sj-section-meta">
			<p class="sj-receipt">{t('admin.health_view.last_successful_health_receipt')}: {formatReceipt(healthReceiptAt)}</p>
			{#if hasProblems}
				<a class="sj-jump-link" href="#health-problems">{t('admin.health_view.jump_to_problems')}</a>
			{/if}
		</div>

		<div class="sj-stat-grid">
			<Card>
				{#snippet children()}
					<div class="sj-stat">
						<span class="sj-stat-label">{t('admin.dashboard.total_checks')}</span>
						<span class="sj-stat-value">{checks.length}</span>
						{#if hasProblems && errors === 0 && warns === 0}
							<a class="sj-summary-link" href="#health-problems">{t('admin.health_view.view_problems')}</a>
						{/if}
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat">
						<span class="sj-stat-label">{t('admin.dashboard.ok')}</span>
						<span class="sj-stat-value sj-stat-value--success">{oks}</span>
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat">
						<span class="sj-stat-label">{t('admin.dashboard.warnings')}</span>
						<span class="sj-stat-value sj-stat-value--warning">{warns}</span>
						{#if errors === 0 && warns > 0}
							<a class="sj-summary-link" href="#health-problems">{t('admin.health_view.view_problems')}</a>
						{/if}
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat">
						<span class="sj-stat-label">{t('admin.dashboard.errors')}</span>
						<span class="sj-stat-value sj-stat-value--danger">{errors}</span>
						{#if errors > 0}
							<a class="sj-summary-link" href="#health-problems">{t('admin.health_view.view_problems')}</a>
						{/if}
					</div>
				{/snippet}
			</Card>
		</div>
	{/if}

	<section class="sj-live-section">
		<div class="sj-section-meta">
			<div class="sj-meta-stack">
				<p class="sj-receipt">{t('admin.health_view.last_successful_live_receipt')}: {formatReceipt(liveReceiptAt)}</p>
				<p class="sj-receipt">{t('admin.health_view.live_server_timestamp')}: {formatServerTime(liveStats?.timestamp)}</p>
			</div>
		</div>
		{#if liveError}
			<div class="sj-alert sj-alert--danger sj-alert--actions" role="alert">
				<span>{liveError}</span>
				<Button variant="ghost" size="sm" onclick={() => loadLive()}>{t('admin.health_view.retry_live')}</Button>
			</div>
		{/if}
		{#if liveLoading && !liveStats}
			<EmptyState title={t('admin.dashboard.loading_live')} />
		{:else if liveStats}
			<div class="sj-live-stats" aria-busy={liveLoading}>
				{#each liveMetrics as metric (metric.key)}
					<Card>
						{#snippet children()}
							<div class="sj-live-stat">
								<span class="sj-live-count">{metric.value === undefined ? t('admin.health_view.unknown') : metric.value}</span>
								<span class="sj-live-label">{metric.label}</span>
							</div>
						{/snippet}
					</Card>
				{/each}
			</div>
		{/if}
	</section>

	{#if healthData}
		<div id="health-problems" class="sj-checks-anchor" tabindex="-1">
			<Card flush={true}>
				{#snippet children()}
					{#if checkRows.length === 0}
						<EmptyState title={t('admin.dashboard.no_checks')} />
					{:else}
						<Table columns={CHECK_COLUMNS} rows={checkRows}>
							{#snippet cell(row, col)}
								{@const r = row as unknown as { check_name?: string; status?: string; value?: string | number | null; details?: string; checked_at?: string }}
								{#if col.key === 'check_name'}
									<span class="sj-check-name">{typeof r.check_name === 'string' && r.check_name.length > 0 ? r.check_name.replace(/_/g, ' ') : '-'}</span>
								{:else if col.key === 'status'}
									<Badge variant={statusVariant(r.status ?? '')} label={r.status === 'ok' ? t('admin.dashboard.ok') : r.status === 'warn' ? t('admin.dashboard.warnings') : r.status === 'error' ? t('admin.dashboard.errors') : (typeof r.status === 'string' && r.status.length > 0 ? r.status : '-')} dot={true} />
								{:else if col.key === 'value'}
									{r.value != null ? r.value : '-'}
								{:else if col.key === 'details'}
									<span class="sj-detail-cell">{typeof r.details === 'string' && r.details.length > 0 ? r.details : '-'}</span>
								{:else if col.key === 'checked_at'}
									<span class="sj-checked-cell">{formatCheckTime(r.checked_at)}</span>
								{/if}
							{/snippet}
						</Table>
					{/if}
				{/snippet}
			</Card>
		</div>
	{/if}
</div>

<style>
	.dashboard {
		max-width: 980px;
	}

	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}
	.sj-page-head-left {
		flex: 1 1 260px;
		min-width: 0;
	}
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-head-right {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: center;
	}
	.sj-refresh-note {
		flex-basis: 100%;
		margin: 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.sj-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin-top: 0.15rem;
	}

	.sj-alert {
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		margin-bottom: 12px;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}
	.sj-alert--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.sj-alert--actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}

	.sj-section-meta {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		margin-bottom: var(--space-3);
	}
	.sj-meta-stack {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.sj-receipt {
		margin: 0;
		font-size: var(--text-xs);
		font-family: var(--font-mono);
		color: var(--text-caption);
		overflow-wrap: anywhere;
	}
	.sj-jump-link,
	.sj-summary-link {
		display: inline-flex;
		align-items: center;
		min-height: var(--touch-target-min);
		max-width: 100%;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		text-decoration: underline;
		overflow-wrap: anywhere;
		white-space: normal;
	}
	.sj-summary-link {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-live-section {
		margin-bottom: var(--space-4);
	}
	.sj-checks-anchor {
		scroll-margin-top: var(--space-4);
	}

	.sj-stat-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
		gap: 12px;
		margin-bottom: 16px;
	}
	.sj-stat {
		padding: 4px 0;
		display: flex;
		flex-direction: column;
		gap: 6px;
	}
	.sj-stat-label {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-secondary);
	}
	.sj-stat-value {
		font-size: var(--text-xl);
		font-weight: 600;
		color: var(--text-primary);
		font-family: var(--font-mono);
	}
	.sj-stat-value--success { color: var(--success-fg); }
	.sj-stat-value--warning { color: var(--warning-fg); }
	.sj-stat-value--danger { color: var(--danger-fg); }

	.sj-live-stats {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 120px), 1fr));
		gap: var(--space-3);
		margin-bottom: var(--space-4);
	}
	.sj-live-stat {
		padding: var(--space-2);
		text-align: center;
		min-width: 0;
	}
	.sj-live-count {
		display: block;
		font-size: var(--text-2xl);
		font-weight: 700;
		line-height: 1.2;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.sj-live-label {
		display: block;
		font-size: var(--text-xs);
		text-transform: uppercase;
		color: var(--text-caption);
		letter-spacing: var(--tracking-caps);
		overflow-wrap: anywhere;
	}

	.sj-check-name {
		font-weight: var(--weight-medium);
	}
	.sj-detail-cell {
		display: block;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.sj-checked-cell {
		display: block;
		font-size: var(--text-xs);
		font-family: var(--font-mono);
		color: var(--text-caption);
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
