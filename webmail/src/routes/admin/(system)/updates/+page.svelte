<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { adminFetch } from '$lib/admin/client';
	import { Card, Badge, Button, Table, ListSkeleton, EmptyState } from '$lib/components/ui';
	import type { TableColumn } from '$lib/components/ui';
	import { t, formatDateTime } from '$lib/i18n';

	interface VersionCount { version: string; count: number | null | undefined; }
	interface PlatformCount { platform: string; count: number | null | undefined; }
	interface DeviceInfo { id: number; name: string; platform: string; os_version: string; app_version: string; last_seen: string; status: string; }
	interface UpdatesSummary {
		total_devices: number | null;
		up_to_date: number | null;
		outdated: number | null;
		critical: number | null;
		by_version: VersionCount[];
		by_platform: PlatformCount[];
	}

	const PAGE_SIZE = 50;
	const MISSING = '—';

	let summary = $state<UpdatesSummary | null>(null);
	let summaryLoading = $state(true);
	let summaryError = $state('');
	let summaryLoadedAt = $state<number | null>(null);
	let summaryRequest = 0;

	let devices = $state<DeviceInfo[]>([]);
	let devicesLoading = $state(true);
	let devicesLoaded = $state(false);
	let devicesError = $state('');
	let loadingMore = $state(false);
	let loadMoreError = $state('');
	let lastPageSize = $state(0);
	let devicesExhausted = $state(false);
	let duplicateDeviceCount = $state(0);
	let devicesSnapshotTotal = $state<number | null>(null);
	let devicesSnapshotPending = false;
	let nextDevicesOffset = 0;
	let seenDeviceIds = new SvelteSet<number>();
	let devicesRequest = 0;

	function finiteCount(value: unknown): number | null {
		return typeof value === 'number' && Number.isFinite(value) ? value : null;
	}

	function normalizeSummary(data: unknown): UpdatesSummary | null {
		if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
		const record = data as Record<string, unknown>;
		const distributions = (value: unknown): Record<string, unknown>[] =>
			Array.isArray(value)
				? value.filter((item): item is Record<string, unknown> =>
					Boolean(item) && typeof item === 'object' && !Array.isArray(item))
				: [];
		return {
			total_devices: finiteCount(record.total_devices),
			up_to_date: finiteCount(record.up_to_date),
			outdated: finiteCount(record.outdated),
			critical: finiteCount(record.critical),
			by_version: distributions(record.by_version).map((item) => ({
				version: typeof item.version === 'string' ? item.version : String(item.version ?? ''),
				count: finiteCount(item.count),
			})),
			by_platform: distributions(record.by_platform).map((item) => ({
				platform: typeof item.platform === 'string' ? item.platform : String(item.platform ?? ''),
				count: finiteCount(item.count),
			})),
		};
	}

	function parseDevices(data: unknown): DeviceInfo[] | null {
		if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
		const raw = (data as { devices?: unknown }).devices;
		if (!Array.isArray(raw)) return null;
		for (const item of raw) {
			if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
			const device = item as Record<string, unknown>;
			if (typeof device.id !== 'number' || !Number.isFinite(device.id)) return null;
			if (
				typeof device.name !== 'string' ||
				typeof device.platform !== 'string' ||
				typeof device.os_version !== 'string' ||
				typeof device.app_version !== 'string' ||
				typeof device.last_seen !== 'string' ||
				typeof device.status !== 'string'
			) {
				return null;
			}
		}
		return raw as DeviceInfo[];
	}

	function displayCount(value: number | null | undefined): string {
		return typeof value === 'number' && Number.isFinite(value) ? String(value) : MISSING;
	}

	async function loadSummary() {
		const request = ++summaryRequest;
		summaryLoading = true;
		summaryError = '';
		try {
			const res = await adminFetch('/admin/updates/summary');
			const data = await res.json();
			if (request !== summaryRequest) return;
			const next = normalizeSummary(data);
			if (!next) {
				summaryError = t('admin.updates.summary_failed');
				devicesSnapshotPending = false;
				return;
			}
			summary = next;
			summaryLoadedAt = Date.now();
			if (devicesSnapshotPending && !devicesLoading) {
				if (next.total_devices !== null) devicesSnapshotTotal = next.total_devices;
				devicesSnapshotPending = false;
			}
		} catch {
			if (request !== summaryRequest) return;
			summaryError = t('admin.updates.summary_failed');
			devicesSnapshotPending = false;
		} finally {
			if (request === summaryRequest) summaryLoading = false;
		}
	}

	async function loadDevices(reset: boolean) {
		if (!reset && (devicesLoading || loadingMore)) return;
		const request = ++devicesRequest;
		const offset = reset ? 0 : nextDevicesOffset;
		const pairedSummary = summaryLoading;
		if (reset) {
			devicesLoading = true;
			loadingMore = false;
			devicesError = '';
			loadMoreError = '';
			devicesExhausted = false;
			devicesSnapshotTotal = null;
			devicesSnapshotPending = true;
		} else {
			loadingMore = true;
			loadMoreError = '';
		}
		try {
			const res = await adminFetch(`/admin/updates/devices?limit=${PAGE_SIZE}&offset=${offset}`);
			const data = await res.json();
			if (request !== devicesRequest) return;
			const parsed = parseDevices(data);
			if (!parsed) {
				if (reset) {
					devicesError = t('admin.updates.devices_malformed');
					devicesSnapshotPending = false;
				} else {
					loadMoreError = t('admin.updates.devices_malformed');
				}
				return;
			}
			const seen = reset ? new SvelteSet<number>() : seenDeviceIds;
			let duplicates = reset ? 0 : duplicateDeviceCount;
			const unique: DeviceInfo[] = [];
			for (const device of parsed) {
				// Only deduplicate exact safe integers so distinct i64 IDs above
				// Number.MAX_SAFE_INTEGER can never collide or be silently dropped.
				if (Number.isSafeInteger(device.id)) {
					if (seen.has(device.id)) {
						duplicates += 1;
						continue;
					}
					seen.add(device.id);
				}
				unique.push(device);
			}
			seenDeviceIds = seen;
			duplicateDeviceCount = duplicates;
			if (reset) {
				devices = unique;
				devicesLoaded = true;
				if (devicesSnapshotPending && !summaryLoading) {
					// Only adopt summary.total_devices when loadSummary() was
					// freshly paired with this page-1 fetch; a device-only retry
					// keeps the total unknown so a stale cached total (e.g. 100
					// when 101 devices exist) cannot hide Load more.
					if (pairedSummary && !summaryError) {
						devicesSnapshotTotal = summary?.total_devices ?? null;
					}
					devicesSnapshotPending = false;
				}
			} else {
				devices = [...devices, ...unique];
			}
			devicesExhausted = parsed.length < PAGE_SIZE;
			nextDevicesOffset = offset + parsed.length;
			lastPageSize = parsed.length;
			devicesError = '';
		} catch {
			if (request !== devicesRequest) return;
			if (reset) {
				devicesError = t('admin.updates.devices_failed');
				devicesSnapshotPending = false;
			} else {
				loadMoreError = t('admin.updates.load_more_failed');
			}
		} finally {
			if (request === devicesRequest) {
				if (reset) devicesLoading = false;
				else loadingMore = false;
			}
		}
	}

	onMount(() => {
		void loadSummary();
		void loadDevices(true);
	});

	function refreshDevices() {
		void loadSummary();
		void loadDevices(true);
	}

	let hasMore = $derived(
		devicesLoaded && devices.length > 0 && !devicesExhausted && lastPageSize === PAGE_SIZE,
	);

	let deviceRange = $derived.by(() => {
		if (devices.length === 0) return '';
		const from = 1;
		const to = devices.length;
		if (
			devicesSnapshotTotal !== null &&
			summaryTotalMismatch === null &&
			devices.length <= devicesSnapshotTotal &&
			!(devicesExhausted && devices.length < devicesSnapshotTotal)
		) {
			return t('admin.updates.range_known', {
				from: String(from),
				to: String(to),
				total: String(devicesSnapshotTotal),
			});
		}
		return t('admin.updates.range_unknown', { from: String(from), to: String(to) });
	});

	let summaryTotalMismatch = $derived.by(() => {
		if (summary === null || summary.total_devices === null || devicesSnapshotTotal === null) {
			return null;
		}
		return summary.total_devices !== devicesSnapshotTotal ? summary.total_devices : null;
	});

	let summaryPositiveTotal = $derived.by(() => {
		const total = summary?.total_devices;
		return typeof total === 'number' && Number.isFinite(total) && total > 0 ? total : null;
	});

	function platformVariant(p: string): 'info' | 'accent' | 'success' | 'neutral' {
		const lower = p.toLowerCase();
		if (lower.includes('ios')) return 'info';
		if (lower.includes('android')) return 'success';
		if (lower.includes('mac')) return 'accent';
		if (lower.includes('windows')) return 'info';
		return 'neutral';
	}

	function statusVariant(s: string): 'success' | 'warning' | 'danger' | 'neutral' {
		const lower = s.toLowerCase();
		// updates.rs currently hardcodes `up_to_date` without real version-compliance checks,
		// so avoid presenting it as a green success indicator.
		if (lower === 'outdated') return 'warning';
		if (lower === 'critical') return 'danger';
		return 'neutral';
	}

	let deviceColumns = $derived<TableColumn[]>([
		{ key: 'name', label: t('admin.updates.column_device'), sortable: false },
		{ key: 'platform', label: t('admin.updates.column_platform'), sortable: false },
		{ key: 'app_version', label: t('admin.updates.column_app_version'), sortable: false },
		{ key: 'last_seen', label: t('admin.updates.column_last_seen'), sortable: false },
		{ key: 'status', label: t('admin.updates.column_status'), sortable: false },
	]);

	let versionColumns = $derived<TableColumn[]>([
		{ key: 'version', label: t('admin.updates.column_app_version'), sortable: false },
		{ key: 'count', label: t('admin.updates.column_count'), sortable: false },
	]);

	let platformColumns = $derived<TableColumn[]>([
		{ key: 'platform', label: t('admin.updates.column_platform'), sortable: false },
		{ key: 'count', label: t('admin.updates.column_count'), sortable: false },
	]);
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>{t('admin.updates.title')}</h1>
			<p class="sj-page-desc">{t('admin.updates.subtitle')}</p>
			<p class="sj-page-scope" data-updates-scope>{t('admin.updates.read_only_scope')}</p>
		</div>
	</header>

	{#if summaryLoading && !summary}
		<ListSkeleton rows={2} variant="table" label={t('loading.admin')} />
	{:else if summary}
		{@const current = summary}
		<div class="sj-summary-toolbar">
			{#if summaryLoadedAt}
				<p class="sj-as-of" data-updates-loaded-at>
					{t('admin.updates.summary_as_of', { time: formatDateTime(summaryLoadedAt) })}
				</p>
			{/if}
			<Button variant="ghost" size="sm" onclick={loadSummary} disabled={summaryLoading}>
				{summaryLoading ? t('common.loading') : t('admin.updates.refresh_summary')}
			</Button>
		</div>
		<div class="sj-summary-grid">
			<Card>
				{#snippet children()}
					<div class="sj-stat-cell">
						<span class="sj-stat-value" data-updates-stat="total">{displayCount(current.total_devices)}</span>
						<span class="sj-stat-label">{t('admin.updates.total_devices')}</span>
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat-cell">
						<span class="sj-stat-value sj-stat-value--success" data-updates-stat="up_to_date">{displayCount(current.up_to_date)}</span>
						<span class="sj-stat-label">{t('admin.updates.up_to_date')}</span>
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat-cell">
						<span class="sj-stat-value sj-stat-value--warning" data-updates-stat="outdated">{displayCount(current.outdated)}</span>
						<span class="sj-stat-label">{t('admin.updates.outdated')}</span>
					</div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="sj-stat-cell">
						<span class="sj-stat-value sj-stat-value--danger" data-updates-stat="critical">{displayCount(current.critical)}</span>
						<span class="sj-stat-label">{t('admin.updates.critical')}</span>
					</div>
				{/snippet}
			</Card>
		</div>
		<p class="sj-note" data-updates-note>{t('admin.updates.summary_note')}</p>

		{#if current.by_version.length > 0}
			<h2 class="sj-section-head">{t('admin.updates.version_distribution')}</h2>
			<Card flush={true}>
				{#snippet children()}
					{@const vrows = current.by_version as unknown as Record<string, unknown>[]}
					<Table columns={versionColumns} rows={vrows}>
						{#snippet cell(row, col)}
							{#if col.key === 'version'}
								<span class="sj-mono-cell">{String(row.version ?? '')}</span>
							{:else if col.key === 'count'}
								<span>{displayCount(row.count as number | null | undefined)}</span>
							{/if}
						{/snippet}
					</Table>
				{/snippet}
			</Card>
		{/if}

		{#if current.by_platform.length > 0}
			<h2 class="sj-section-head">{t('admin.updates.platform_distribution')}</h2>
			<Card flush={true}>
				{#snippet children()}
					{@const prows = current.by_platform.map(p => ({ ...p, _platform: p.platform })) as unknown as Record<string, unknown>[]}
					<Table columns={platformColumns} rows={prows}>
						{#snippet cell(row, col)}
							{#if col.key === 'platform'}
								<Badge variant={platformVariant(String(row.platform))} label={String(row.platform)} />
							{:else if col.key === 'count'}
								<span>{displayCount(row.count as number | null | undefined)}</span>
							{/if}
						{/snippet}
					</Table>
				{/snippet}
			</Card>
		{/if}
	{/if}

	{#if summaryError}
		<div class="sj-alert-danger" role="alert" data-updates-summary-error>
			<span>{summaryError}</span>
			{#if summary && summaryLoadedAt !== null}
				<span data-updates-summary-stale>
					{t('admin.updates.summary_stale', { time: formatDateTime(summaryLoadedAt) })}
				</span>
			{/if}
			<Button variant="secondary" size="sm" onclick={loadSummary} disabled={summaryLoading}>
				{t('admin.updates.retry_summary')}
			</Button>
		</div>
	{/if}

	<div class="sj-devices-head">
		<h2 class="sj-section-head">{t('admin.updates.devices')}</h2>
		{#if devicesLoaded}
			<Button variant="ghost" size="sm" onclick={refreshDevices} disabled={devicesLoading}>
				{devicesLoading ? t('common.loading') : t('admin.updates.refresh_devices')}
			</Button>
		{/if}
	</div>
	<Card flush={true}>
		{#snippet children()}
			{#if devicesLoading && !devicesLoaded && devices.length === 0}
				<ListSkeleton rows={4} variant="table" label={t('admin.updates.devices_loading')} />
			{:else if devicesError}
				<div class="sj-alert-danger sj-section-alert" role="alert" data-updates-devices-error>
					<span>{devicesError}</span>
					<Button variant="secondary" size="sm" onclick={() => loadDevices(true)} disabled={devicesLoading}>
						{t('admin.updates.retry_devices')}
					</Button>
				</div>
			{:else if devicesLoaded && devices.length === 0}
				<p class="sj-device-range" data-updates-range>
					{t('admin.updates.range_unknown', { from: '0', to: '0' })}
				</p>
				{#if summaryPositiveTotal !== null}
					<p class="sj-device-range" data-updates-summary-total>
						{t('admin.updates.total_devices')}: {summaryPositiveTotal}
					</p>
				{:else}
					<EmptyState title={t('admin.updates.no_devices')} />
				{/if}
			{:else if devices.length > 0}
				<p class="sj-device-range" data-updates-range>{deviceRange}</p>
				{#if summaryTotalMismatch !== null}
					<p class="sj-device-range" data-updates-summary-total>
						{t('admin.updates.total_devices')}: {summaryTotalMismatch}
					</p>
				{/if}
				{#if duplicateDeviceCount > 0}
					<p class="sj-device-range" data-updates-overlap>
						{t('admin.updates.devices_overlap', { count: String(duplicateDeviceCount) })}
					</p>
				{/if}
				{@const drows = devices.map(d => ({
					_id: d.id,
					name: d.name || `Device #${d.id}`,
					platform: d.platform,
					app_version: d.app_version || MISSING,
					last_seen: d.last_seen ? formatDateTime(d.last_seen) : MISSING,
					status: d.status,
				})) as unknown as Record<string, unknown>[]}
				<Table columns={deviceColumns} rows={drows}>
					{#snippet cell(row, col)}
						{@const d = row as unknown as { _id: number; name: string; platform: string; app_version: string; last_seen: string; status: string }}
						{#if col.key === 'name'}
							<span class="sj-device-name">{d.name}</span>
						{:else if col.key === 'platform'}
							<Badge variant={platformVariant(d.platform)} label={d.platform} />
						{:else if col.key === 'app_version'}
							<span class="sj-mono-cell">{d.app_version}</span>
						{:else if col.key === 'last_seen'}
							<span class="sj-muted-cell">{d.last_seen}</span>
						{:else if col.key === 'status'}
							<Badge variant={statusVariant(d.status)} label={d.status} dot={true} />
						{/if}
					{/snippet}
				</Table>
				{#if loadMoreError}
					<div class="sj-alert-danger sj-section-alert" role="alert" data-updates-more-error>
						<span>{loadMoreError}</span>
						<Button variant="secondary" size="sm" onclick={() => loadDevices(false)} disabled={loadingMore || devicesLoading}>
							{t('common.retry')}
						</Button>
					</div>
				{/if}
				{#if hasMore}
					<div class="sj-more-row">
						<Button
							variant="secondary"
							size="sm"
							onclick={() => loadDevices(false)}
							disabled={loadingMore || devicesLoading}
						>
							{loadingMore ? t('admin.updates.loading_more') : t('admin.updates.load_more')}
						</Button>
					</div>
				{/if}
			{/if}
		{/snippet}
	</Card>
</div>

<style>
	.sj-page { max-width: 960px; }
	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}
	.sj-page-desc {
		margin: 4px 0 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-page-scope {
		margin: var(--space-1) 0 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.sj-summary-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-top: var(--space-2);
	}
	.sj-as-of {
		margin: 0;
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-note {
		margin: var(--space-2) 0 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.sj-alert-danger {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		margin: 12px 0;
		font-size: var(--text-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.sj-alert-danger.sj-section-alert {
		margin: var(--space-3);
	}
	.sj-section-head {
		margin: 20px 0 8px;
		font-size: var(--text-lg);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-devices-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.sj-summary-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
		gap: 12px;
		margin-top: 12px;
	}
	.sj-stat-cell {
		padding: 8px;
		text-align: center;
		display: flex;
		flex-direction: column;
		gap: 4px;
	}
	.sj-stat-value {
		font-size: var(--text-2xl);
		font-weight: 700;
		color: var(--text-primary);
	}
	.sj-stat-value--success { color: var(--success-fg); }
	.sj-stat-value--warning { color: var(--warning-fg); }
	.sj-stat-value--danger { color: var(--danger-fg); }
	.sj-stat-label {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-device-name { font-size: var(--text-sm); font-weight: 500; color: var(--text-primary); }
	.sj-mono-cell { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-muted-cell { font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-device-range {
		margin: var(--space-3) var(--space-4) 0;
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-more-row {
		display: flex;
		justify-content: center;
		padding: var(--space-3);
	}
</style>
