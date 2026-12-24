<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteDate, SvelteMap } from 'svelte/reactivity';
	import { formatBytes } from '$lib/utils/display';
	import {
		Card, Table, Tabs, Badge, Button, Dialog, Progress,
		EmptyState, Spinner, showToast,
		type TableColumn, type TabItem,
	} from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { isUnavailableError } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { derived } from 'svelte/store';
	import { adminConsoles, adminPermissions, authGeneration, user, hasPermission } from '$lib/stores/auth';
	import { page } from '$app/state';
	import {
		adminStorageStatus,
		adminStorageDRScanStart,
		adminStorageDRScanList,
		adminStorageDRScanGet,
		adminStorageDRScanReconcile,
		type StorageStatus,
		type DRScan
	} from '$lib/admin/client';

	type BadgeVariant = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

	let status = $state<StorageStatus | null>(null);
	let scans = $state<DRScan[]>([]);
	let trackedScanId = $state<number | null>(null);
	let trackedScan = $state<DRScan | null>(null);
	let trackedScanAmbiguous = $state(false);
	let pendingTrackedScanId: number | null = null;
	let selectedScan = $state<DRScan | null>(null);
	let lastUpdatedAt = $state<number | null>(null);
	let selectedRequest = 0;
	let detailsLoading = $state(false);
	let detailsError = $state('');
	let scope = 0;
	let canView = $state(false);
	let denied = $state(false);
	let statusLoading = $state(false);
	let scansLoading = $state(false);
	let scansLoaded = $state(false);
	let statusError = $state('');
	let scansError = $state('');
	let statusUnavailableError = $state<unknown>(null);
	let scansUnavailableError = $state<unknown>(null);
	let pollError = $state('');
	let pollRetrying = $state(false);
	let starting = $state(false);
	let tab = $state<'status' | 'dr'>('status');
	let pendingReconcileScan = $state<DRScan | null>(null);
	let reconciling = $state(false);
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let pollingScanId: number | null = null;
	let pollSequence = 0;
	let inflightSequence: number | null = null;
	let statusLoadSequence = 0;
	let scansLoadSequence = 0;
	let mounted = false;
	let accessOwner: string | null = null;

	const POLL_INTERVAL_MS = 3000;
	const TRACKED_SCAN_PARAM = 'scan';
	const confirmedTerminalScans = new SvelteMap<number, DRScan>();

	function isNonNegativeInteger(value: unknown): value is number {
		return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
	}

	function isPositiveInteger(value: unknown): value is number {
		return isNonNegativeInteger(value) && value > 0;
	}

	function daysInMonth(year: number, month: number): number {
		if (month === 2) {
			const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
			return leap ? 29 : 28;
		}
		return [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1] ?? 0;
	}

	function isRFC3339Timestamp(value: unknown): value is string {
		if (typeof value !== 'string') return false;
		const match =
			/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(
				value
			);
		if (!match) return false;
		const year = Number(match[1]);
		const month = Number(match[2]);
		const day = Number(match[3]);
		const hour = Number(match[4]);
		const minute = Number(match[5]);
		const second = Number(match[6]);
		if (month < 1 || month > 12) return false;
		if (day < 1 || day > daysInMonth(year, month)) return false;
		if (hour > 23 || minute > 59 || second > 59) return false;
		if (match[8] !== 'Z') {
			const offsetHour = Number(match[10]);
			const offsetMinute = Number(match[11]);
			if (offsetHour > 23 || offsetMinute > 59) return false;
		}
		return Number.isFinite(Date.parse(value));
	}

	function parseTrackedScanId(raw: string | null): number | null {
		if (raw === null || !/^[1-9]\d*$/.test(raw)) return null;
		const id = Number(raw);
		return Number.isSafeInteger(id) && id > 0 ? id : null;
	}

	function readTrackedScanParam(): number | null {
		try {
			return parseTrackedScanId(page.url.searchParams.get(TRACKED_SCAN_PARAM));
		} catch {
			return null;
		}
	}

	function persistTrackedScanId(id: number | null) {
		if (typeof window === 'undefined') return;
		try {
			const url = new URL(window.location.href);
			if (id === null) {
				if (!url.searchParams.has(TRACKED_SCAN_PARAM)) return;
				url.searchParams.delete(TRACKED_SCAN_PARAM);
			} else {
				if (url.searchParams.get(TRACKED_SCAN_PARAM) === String(id)) return;
				url.searchParams.set(TRACKED_SCAN_PARAM, String(id));
			}
			history.replaceState(history.state, '', url);
		} catch {
			/* history unavailable — tracking still works for this mount */
		}
	}

	function isScanDetail(value: unknown): boolean {
		if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
		const detail = value as { sha256?: unknown; issue?: unknown; size?: unknown };
		return (
			typeof detail.sha256 === 'string' &&
			detail.sha256.length > 0 &&
			typeof detail.issue === 'string' &&
			detail.issue.length > 0 &&
			(detail.size === undefined || isNonNegativeInteger(detail.size))
		);
	}

	function isValidScanRecord(value: unknown): value is DRScan {
		if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
		const record = value as Record<string, unknown>;
		return (
			isPositiveInteger(record.id) &&
			typeof record.status === 'string' &&
			['running', 'completed', 'failed'].includes(record.status) &&
			isNonNegativeInteger(record.totalScanned) &&
			isNonNegativeInteger(record.orphanedCount) &&
			isNonNegativeInteger(record.missingCount) &&
			isNonNegativeInteger(record.reimportedCount) &&
			isRFC3339Timestamp(record.startedAt) &&
			(record.completedAt === undefined ||
				record.completedAt === null ||
				isRFC3339Timestamp(record.completedAt)) &&
			(record.details === undefined ||
				record.details === null ||
				(Array.isArray(record.details) && record.details.every(isScanDetail)))
		);
	}

	function formatScanned(value: unknown): string {
		return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString() : '—';
	}

	const TAB_ITEMS: TabItem[] = [
		{ id: 'status', label: 'Cluster status' },
		{ id: 'dr', label: 'Disaster recovery' },
	];

	const SERVER_COLUMNS: TableColumn[] = [
		{ key: 'endpoint', label: 'Endpoint', sortable: false, mono: true },
		{ key: 'state', label: 'State', sortable: false },
		{ key: 'poolNumber', label: 'Pool', sortable: false },
		{ key: 'drives', label: 'Drives', sortable: false },
	];

	const SCAN_COLUMNS: TableColumn[] = [
		{ key: 'id', label: 'ID', sortable: false, mono: true },
		{ key: 'status', label: 'Status', sortable: false },
		{ key: 'totalScanned', label: 'Scanned', sortable: false },
		{ key: 'orphanedCount', label: 'Orphaned', sortable: false },
		{ key: 'missingCount', label: 'Missing', sortable: false },
		{ key: 'reimportedCount', label: 'Reimported', sortable: false },
		{ key: 'startedAt', label: 'Started', sortable: false },
		{ key: 'actions', label: '', sortable: false },
	];

	function leaveScope() {
		scope++;
		stopPolling();
		scansLoadSequence++;
		statusLoadSequence++;
		confirmedTerminalScans.clear();
		trackedScan = selectedScan = pendingReconcileScan = null;
		trackedScanId = lastUpdatedAt = null;
		trackedScanAmbiguous = false;
		status = null;
		scans = [];
		statusUnavailableError = scansUnavailableError = null;
		pollError = statusError = scansError = detailsError = '';
		scansLoaded = starting = reconciling = pollRetrying = detailsLoading = false;
		scansLoading = statusLoading = false;
		selectedRequest++;
	}

	function lostRead(e: unknown) {
		const code = (e as { status?: number } | null)?.status;
		if (code !== 401 && code !== 403) return false;
		pendingTrackedScanId = null;
		leaveScope();
		persistTrackedScanId(null);
		denied = true;
		canView = false;
		return true;
	}

	onMount(() => {
		mounted = true;
		pendingTrackedScanId = readTrackedScanParam();
		// Both status and scan GETs have the mail-console gate. The two
		// mutations have the separate system.config requirement.
		const stop = derived(
			[adminPermissions, adminConsoles, authGeneration, user],
			([permissions, consoles, generation, actor]) => {
				const readable = consoles.includes('mail') && [
					'domains.read', 'queue.read', 'reports.read', 'mail.pipeline', 'mail.security'
				].some((name) => hasPermission(permissions, name));
				return { owner: readable ? JSON.stringify([generation, actor?.userId, actor?.email]) : '' };
			}
		).subscribe(({ owner }) => {
			const recovering = denied && owner !== '';
			if (owner === accessOwner && !recovering) return;
			const switchingOwner = accessOwner !== null && accessOwner !== '' && owner !== accessOwner;
			accessOwner = owner;
			if (switchingOwner) {
				pendingTrackedScanId = null;
				persistTrackedScanId(null);
			}
			leaveScope();
			canView = Boolean(owner);
			denied = !canView;
			if (canView) {
				void loadStatus();
				void loadScans();
			}
		});
		return () => {
			mounted = false;
			stop();
			leaveScope();
		};
	});

	function closeHistory() {
		selectedRequest++;
		selectedScan = null;
		detailsLoading = false;
		detailsError = '';
	}

	async function showHistory(scan: DRScan, forceRefresh = false) {
		if (!canView || scan.status === 'running') return;
		const request = ++selectedRequest;
		const owner = scope;
		selectedScan = scan;
		detailsError = '';
		detailsLoading = forceRefresh || !Array.isArray(scan.details);
		if (!detailsLoading) return;
		try {
			const result = await adminStorageDRScanGet(scan.id);
			if (!mounted || owner !== scope || request !== selectedRequest) return;
			if (!isValidScanRecord(result) || result.id !== scan.id || result.status === 'running') {
				detailsError = t('admin.recovery_review.unavailable');
				return;
			}
			selectedScan = result;
		} catch (e) {
			if (!mounted) return;
			if (owner === scope && lostRead(e)) return;
			if (owner === scope && request === selectedRequest) {
				detailsError = t('admin.recovery_review.unavailable');
			}
		} finally {
			if (mounted && owner === scope && request === selectedRequest) detailsLoading = false;
		}
	}

	async function loadStatus() {
		if (!canView) return;
		const request = ++statusLoadSequence;
		statusLoading = true;
		try {
			const next = await adminStorageStatus();
			if (!mounted || request !== statusLoadSequence) return;
			status = next;
			statusUnavailableError = null;
			statusError = '';
		} catch (e) {
			if (!mounted || request !== statusLoadSequence) return;
			if (lostRead(e)) return;
			if (isUnavailableError(e)) {
				statusUnavailableError = e;
				statusError = '';
			} else {
				statusError = parseError(e).message;
				statusUnavailableError = null;
			}
		} finally {
			if (mounted && request === statusLoadSequence) statusLoading = false;
		}
	}

	async function loadScans(confirmedTerminal?: DRScan) {
		if (!canView) return;
		const request = ++scansLoadSequence;
		scansLoading = true;
		try {
			const raw = await adminStorageDRScanList();
			if (!mounted || request !== scansLoadSequence) return;
			if (!Array.isArray(raw) || !raw.every(isValidScanRecord)) {
				scansError = t('admin.recovery_review.uncertain');
				scansUnavailableError = null;
				return;
			}
			let list = raw as DRScan[];
			if (confirmedTerminal) {
				const existing = list.find((s) => s.id === confirmedTerminal.id);
				const terminal =
					existing && confirmedTerminal.details === undefined && existing.details !== undefined
						? { ...confirmedTerminal, details: existing.details }
						: confirmedTerminal;
				confirmedTerminalScans.set(confirmedTerminal.id, terminal);
				list = existing
					? list.map((s) => (s.id === confirmedTerminal.id ? terminal : s))
					: [terminal, ...list];
			}
			for (const row of list) {
				if (row.status === 'running') continue;
				const known = confirmedTerminalScans.get(row.id);
				const terminal =
					known && row.details === undefined && known.details !== undefined
						? { ...row, details: known.details }
						: row;
				confirmedTerminalScans.set(row.id, terminal);
			}
			list = list.map((row) => {
				const terminal = confirmedTerminalScans.get(row.id);
				if (!terminal || terminal === row) return row;
				if (row.status !== 'running') {
					const merged =
						terminal.details !== undefined && row.details === undefined
							? { ...row, details: terminal.details }
							: row;
					confirmedTerminalScans.set(row.id, merged);
					return merged;
				}
				return terminal.details === undefined && row.details !== undefined
					? { ...terminal, details: row.details }
					: terminal;
			});
			for (const [id, terminal] of confirmedTerminalScans) {
				if (!list.some((s) => s.id === id)) list = [terminal, ...list];
			}
			scans = list;
			scansLoaded = true;
			scansError = '';
			scansUnavailableError = null;

			if (trackedScanId === null && pendingTrackedScanId !== null) {
				trackedScanId = pendingTrackedScanId;
				pendingTrackedScanId = null;
			}

			if (trackedScanId !== null) {
				const trackedResult = list.find((s) => s.id === trackedScanId);
				if (!trackedResult) {
					// The list omitted the tracked scan. Keep polling it instead of
					// switching to another running scan whose terminal state is unknown.
					trackedScanAmbiguous = false;
					if (!pollError) ensurePolling(trackedScanId);
					return;
				}
				if (trackedResult.status === 'running') {
					trackedScanAmbiguous = false;
					persistTrackedScanId(trackedScanId);
					if (!trackedScan) {
						trackedScan = trackedResult;
						lastUpdatedAt = Date.now();
					}
					if (!pollError) ensurePolling(trackedScanId);
					return;
				}
				stopPolling();
				trackedScanId = null;
				trackedScan = null;
				pollError = '';
				trackedScanAmbiguous = false;
				persistTrackedScanId(null);
			}

			const runningScans = list.filter((s) => s.status === 'running');
			if (runningScans.length > 1) {
				// Without an explicitly persisted tracked id, never pick one of several
				// running scans arbitrarily after a reload.
				stopPolling();
				trackedScanId = null;
				trackedScan = null;
				pollError = '';
				trackedScanAmbiguous = true;
				persistTrackedScanId(null);
				return;
			}
			const running = runningScans[0] ?? null;
			if (running) {
				stopPolling();
				trackedScanId = running.id;
				trackedScan = running;
				lastUpdatedAt = Date.now();
				pollError = '';
				trackedScanAmbiguous = false;
				persistTrackedScanId(running.id);
				ensurePolling(running.id);
				return;
			}

			stopPolling();
			trackedScanAmbiguous = false;
		} catch (e) {
			if (!mounted || request !== scansLoadSequence) return;
			if (lostRead(e)) return;
			if (isUnavailableError(e)) {
				scansUnavailableError = e;
				scansError = '';
			} else {
				scansError = parseError(e).message;
				scansUnavailableError = null;
			}
		} finally {
			if (mounted && request === scansLoadSequence) scansLoading = false;
		}
	}

	function stopPolling() {
		pollSequence += 1;
		pollingScanId = null;
		if (pollTimer !== null) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
	}

	function ensurePolling(scanId: number) {
		if (!mounted || !canView || trackedScanId !== scanId) return;
		if (pollTimer !== null && pollingScanId === scanId) return;
		stopPolling();
		pollingScanId = scanId;
		const sequence = pollSequence;
		pollTimer = setInterval(() => {
			void pollTrackedScan(scanId, sequence);
		}, POLL_INTERVAL_MS);
	}

	async function pollTrackedScan(scanId: number, sequence: number): Promise<void> {
		if (!mounted || sequence !== pollSequence || trackedScanId !== scanId) return;
		if (!canView) {
			stopPolling();
			return;
		}
		if (inflightSequence === sequence) return;
		inflightSequence = sequence;
		try {
			const updated = await adminStorageDRScanGet(scanId);
			if (!mounted || sequence !== pollSequence || trackedScanId !== scanId) return;
			if (!canView) {
				stopPolling();
				return;
			}
			if (!isValidScanRecord(updated) || updated.id !== scanId) {
				pollError = t('admin.recovery_review.uncertain');
				stopPolling();
				return;
			}
			trackedScan = updated;
			lastUpdatedAt = Date.now();
			pollError = '';
			if (updated.status !== 'running') {
				confirmedTerminalScans.set(updated.id, updated);
				if (!selectedScan || selectedScan.id === updated.id) {
					selectedRequest++;
					detailsError = '';
					detailsLoading = false;
					selectedScan = updated;
				}
				scans = scans.some((s) => s.id === updated.id)
					? scans.map((s) => (s.id === updated.id ? updated : s))
					: [updated, ...scans];
				stopPolling();
				trackedScanId = null;
				trackedScan = null;
				trackedScanAmbiguous = false;
				persistTrackedScanId(null);
				await loadScans(updated);
			}
		} catch (e) {
			if (!mounted || sequence !== pollSequence || trackedScanId !== scanId) return;
			if (!canView) {
				stopPolling();
				return;
			}
			if (lostRead(e)) return;
			pollError = parseError(e).message;
			stopPolling();
		} finally {
			if (inflightSequence === sequence) inflightSequence = null;
		}
	}

	async function retryTrackedScan() {
		if (trackedScanId === null || pollRetrying || !mounted || !canView) return;
		const scanId = trackedScanId;
		pollRetrying = true;
		try {
			ensurePolling(scanId);
			await pollTrackedScan(scanId, pollSequence);
		} finally {
			pollRetrying = false;
		}
	}

	async function startDRScan() {
		if (!canView || !scansLoaded || scansLoading || scansError || scansUnavailableError || starting || trackedScanId !== null || scans.some((s) => s.status === 'running')) return;
		if (!hasPermission($adminPermissions, 'system.config')) return;
		starting = true;
		const owner = scope;
		let startedId: number | null = null;
		try {
			const res = await adminStorageDRScanStart();
			if (owner !== scope) return;
			if (!res || typeof res !== 'object' || !Number.isSafeInteger(res.id) || res.id <= 0) {
				scansError = t('admin.recovery_review.uncertain');
				return;
			}
			startedId = res.id;
			if (!mounted) return;
			// The backend accepted the scan. Keep tracking it even if system.config
			// was revoked while the start request was in flight; read permission is
			// enough to poll it and prevents a duplicate start after recovery.
			stopPolling();
			trackedScanId = res.id;
			trackedScan = null;
			trackedScanAmbiguous = false;
			lastUpdatedAt = Date.now();
			pollError = '';
			persistTrackedScanId(res.id);
			ensurePolling(res.id);
			await pollTrackedScan(res.id, pollSequence);
			if (mounted && owner === scope && trackedScanId !== null) await loadScans();
		} catch (e) {
			if (!mounted) return;
			if (owner !== scope) return;
			if (startedId === null) scansError = t('admin.recovery_review.uncertain');
			else pollError = parseError(e).message;
		} finally {
			if (owner === scope) starting = false;
		}
	}

	function reconcileScan(scan: DRScan) {
		pendingReconcileScan = scan;
	}

	function trackRunningScan(scan: DRScan) {
		if (!mounted || !canView || scan.status !== 'running') return;
		stopPolling();
		trackedScanId = scan.id;
		trackedScan = scan;
		lastUpdatedAt = Date.now();
		pollError = '';
		trackedScanAmbiguous = false;
		persistTrackedScanId(scan.id);
		ensurePolling(scan.id);
	}

	async function confirmReconcile() {
		if (!pendingReconcileScan || reconciling || !hasPermission($adminPermissions, 'system.config')) return;
		const scan = pendingReconcileScan;
		const owner = scope;
		reconciling = true;
		try {
			const res = await adminStorageDRScanReconcile(scan.id);
			if (!mounted || owner !== scope) return;
			if (!hasPermission($adminPermissions, 'system.config')) {
				pendingReconcileScan = null;
				return;
			}
			pendingReconcileScan = null;
			confirmedTerminalScans.delete(scan.id);
			await loadScans();
			if (!mounted || owner !== scope) return;
			if (selectedScan?.id === scan.id) {
				const refreshed = scans.find((s) => s.id === scan.id);
				if (refreshed) await showHistory(refreshed, true);
				if (!mounted || owner !== scope) return;
			}
			showToast(`Re-imported ${res.reimported} objects.`);
		} catch (e) {
			if (!mounted || owner !== scope) return;
			if (!hasPermission($adminPermissions, 'system.config')) {
				pendingReconcileScan = null;
				return;
			}
			scansError = parseError(e).message;
			pendingReconcileScan = null;
		} finally {
			if (owner === scope) reconciling = false;
		}
	}

	function driveStateVariant(state: string): BadgeVariant {
		if (state === 'ok' || state === 'OK') return 'success';
		if (state === 'offline') return 'danger';
		return 'warning';
	}

	function scanStatusVariant(s: string): BadgeVariant {
		if (s === 'running') return 'info';
		if (s === 'completed') return 'success';
		if (s === 'failed') return 'danger';
		return 'neutral';
	}

	function issueVariant(issue: string): BadgeVariant {
		if (issue === 'orphaned') return 'warning';
		if (issue === 'missing') return 'danger';
		return 'neutral';
	}

	let serverRows = $derived((status?.servers ?? []) as unknown as Record<string, unknown>[]);
	let scanRows = $derived(scans as unknown as Record<string, unknown>[]);
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>Storage</h1>
		<p class="page-desc">Object-store cluster health and blob-integrity disaster recovery.</p>
	</div>
</header>

<h2 class="sr-only">{tab === 'status' ? 'Cluster status' : 'Disaster recovery'}</h2>
<Tabs items={TAB_ITEMS} active={tab} onChange={(id: string) => (tab = id as 'status' | 'dr')} />

{#if denied}
	<p class="storage-error" role="alert">{t('admin.recovery_review.denied')}</p>
{/if}
{#if statusUnavailableError}
	<AdminUnavailableState error={statusUnavailableError} onRetry={loadStatus} />
{/if}
{#if statusError || scansError}
	<div class="storage-error" role="alert">
		{#if statusError}
			<div class="storage-error-row">
				<span>{statusError}</span>
				<Button variant="secondary" size="sm" onclick={loadStatus} disabled={statusLoading}>
					{t('admin.recovery_review.retry_status')}
				</Button>
			</div>
		{/if}
		{#if scansError}
			<div class="storage-error-row">
				<span>{scansError}</span>
				<Button variant="secondary" size="sm" onclick={() => { void loadScans(); }} disabled={scansLoading}>
					{t('admin.recovery_review.retry_scans')}
				</Button>
			</div>
		{/if}
	</div>
{/if}

{#if tab === 'status'}
	{#if !status}
		{#if statusLoading}
			<div class="storage-loading">
				<Spinner size={28} />
				<div>Loading cluster status…</div>
			</div>
		{/if}
	{:else}
		{@const s = status}
		<div class="stat-grid">
			<Card>
				{#snippet children()}
					<div class="stat"><span class="stat-label">Objects</span><span class="stat-value">{s.objects.count.toLocaleString()}</span></div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="stat"><span class="stat-label">Size</span><span class="stat-value">{formatBytes(s.usage.size)}</span></div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="stat"><span class="stat-label">Buckets</span><span class="stat-value">{s.buckets.count}</span></div>
				{/snippet}
			</Card>
			<Card>
				{#snippet children()}
					<div class="stat"><span class="stat-label">Online disks</span><span class="stat-value stat-value--ok">{s.backend.onlineDisks}</span></div>
				{/snippet}
			</Card>
		</div>

		<div class="card-stack">
			<Card title="Cluster">
				{#snippet children()}
					<dl class="kv">
						<div><dt>Mode</dt><dd>{s.mode}</dd></div>
						<div><dt>Version</dt><dd>{s.version}</dd></div>
						<div><dt>Deployment</dt><dd><code class="mono">{s.deploymentID}</code></dd></div>
					</dl>
				{/snippet}
			</Card>

			<Card title="Backend">
				{#snippet children()}
					<dl class="kv">
						<div><dt>Type</dt><dd>{s.backend.type === 1 ? 'Erasure' : 'FS'}</dd></div>
						<div><dt>Online disks</dt><dd><Badge variant="success" label={String(s.backend.onlineDisks)} /></dd></div>
						<div><dt>Offline disks</dt><dd><Badge variant={s.backend.offlineDisks > 0 ? 'danger' : 'success'} label={String(s.backend.offlineDisks)} /></dd></div>
						<div><dt>Standard parity</dt><dd>{s.backend.standardParity}</dd></div>
					</dl>
				{/snippet}
			</Card>

			{#if s.healing?.scannedItems}
				<Card title="Healing">
					{#snippet actions()}
						<Badge variant="warning" dot={true} label="Active" />
					{/snippet}
					{#snippet children()}
						<dl class="kv">
							<div><dt>Scanned items</dt><dd>{s.healing.scannedItems.toLocaleString()}</dd></div>
							<div><dt>Heal disks</dt><dd>{s.healing.healDisks?.join(', ') || '—'}</dd></div>
						</dl>
					{/snippet}
				</Card>
			{/if}

			<Card title="Pools">
				{#snippet children()}
					<div class="pool-grid">
						{#each s.pools as pool}
							<div class="pool-card">
								<h3 class="pool-title">Pool {pool.index}</h3>
								<p class="pool-meta">{pool.objects.toLocaleString()} objects &middot; {pool.sets} set{pool.sets === 1 ? '' : 's'}</p>
								<Progress
									value={pool.rawCapacity > 0 ? (pool.rawUsage / pool.rawCapacity) * 100 : 0}
									label={`Pool ${pool.index} usage`}
								/>
								<p class="pool-cap">{formatBytes(pool.rawUsage)} / {formatBytes(pool.rawCapacity)}</p>
							</div>
						{/each}
					</div>
				{/snippet}
			</Card>

			<Card title="Servers" flush={true}>
				{#snippet children()}
					<Table columns={SERVER_COLUMNS} rows={serverRows}>
					{#snippet cell(row, col)}
						{@const srv = row as unknown as StorageStatus['servers'][number]}
						{#if col.key === 'endpoint'}
							{srv.endpoint}
						{:else if col.key === 'state'}
								<Badge variant={srv.state === 'online' ? 'success' : 'danger'} dot={true} label={srv.state} />
							{:else if col.key === 'poolNumber'}
								{srv.poolNumber ?? '—'}
							{:else if col.key === 'drives'}
								<div class="drive-chips">
									{#each srv.drives as d}
										<span class="drive-chip drive-chip--{driveStateVariant(d.state)}">
											{d.endpoint} ({formatBytes(d.used)}/{formatBytes(d.total)})
										</span>
									{/each}
								</div>
							{/if}
						{/snippet}
					</Table>
				{/snippet}
			</Card>
		</div>

		<div class="page-actions">
			<Button variant="secondary" size="md" onclick={loadStatus}>Refresh</Button>
		</div>
	{/if}
{:else}
	<Card title="Disaster recovery scans">
		{#snippet actions()}
			<Button
				variant="primary"
				size="sm"
				onclick={startDRScan}
				disabled={!canView || !scansLoaded || scansLoading || !!scansError || !!scansUnavailableError || starting || trackedScanId !== null || scans.some((s) => s.status === 'running') || !hasPermission($adminPermissions, 'system.config')}
			>
				{starting ? 'Starting…' : 'Start DR scan'}
			</Button>
		{/snippet}
		{#snippet children()}
			<p class="dr-intro">Verify object-store contents against the blobs table and reconcile orphans.</p>
		{/snippet}
	</Card>

	{#if scansUnavailableError}
		<AdminUnavailableState error={scansUnavailableError} onRetry={() => { void loadScans(); }} />
	{:else if scansLoading && scans.length === 0 && !scansError}
		<div class="storage-loading">
			<Spinner size={28} />
			<div>{t('admin.recovery_review.loading_scans')}</div>
		</div>
	{/if}

	{#if trackedScanAmbiguous}
		<div class="storage-error" role="alert">{t('admin.recovery_review.ambiguous')}</div>
	{/if}

	{#if trackedScanId !== null}
		<div class="card-stack">
			<Card title={`Scan #${trackedScan ? trackedScan.id : trackedScanId} in progress`}>
				{#snippet children()}
					{#if trackedScan}
						<Progress value={0} label="Scan in progress" indeterminate={true} />
						<p class="scan-progress-meta">Scanned: {formatScanned(trackedScan.totalScanned)} objects</p>
						{#if lastUpdatedAt}
							<p class="scan-progress-meta">{t('admin.recovery_review.last_updated', { time: new SvelteDate(lastUpdatedAt).toLocaleString() })}</p>
						{/if}
					{/if}
					{#if !trackedScan && !pollError}
						<p role="status">{t('admin.recovery_review.waiting')}</p>
					{/if}
					{#if pollError}
						<div class="scan-poll-error" role="alert">
							<span>{trackedScan ? t('admin.recovery_review.poll_failed', { time: lastUpdatedAt ? new SvelteDate(lastUpdatedAt).toLocaleString() : '—' }) : t('admin.recovery_review.uncertain')}</span>
							<Button
								variant="secondary"
								size="sm"
								onclick={retryTrackedScan}
								disabled={pollRetrying || trackedScanId === null || !canView}
							>
								{pollRetrying ? t('admin.recovery_review.retrying_poll') : t('admin.recovery_review.retry_poll')}
							</Button>
						</div>
					{/if}
				{/snippet}
			</Card>
		</div>
	{/if}

	{#if trackedScanId === null && scansLoaded && scans.length === 0 && !scansError && !scansUnavailableError}
		<EmptyState title="No DR scans yet. Start one to verify blob storage integrity." watermark={true} />
	{:else if scans.length > 0}
		<div class="card-stack">
			<Card flush={true}>
				{#snippet children()}
					<Table columns={SCAN_COLUMNS} rows={scanRows}>
						{#snippet cell(row, col)}
							{@const scan = row as unknown as DRScan}
							{#if col.key === 'id'}
								#{scan.id}
							{:else if col.key === 'status'}
								<Badge variant={scanStatusVariant(scan.status)} dot={true} label={scan.status} />
							{:else if col.key === 'totalScanned'}
								{formatScanned(scan.totalScanned)}
							{:else if col.key === 'orphanedCount'}
								{#if scan.orphanedCount > 0}<Badge variant="warning" label={String(scan.orphanedCount)} />{:else}{scan.orphanedCount}{/if}
							{:else if col.key === 'missingCount'}
								{#if scan.missingCount > 0}<Badge variant="danger" label={String(scan.missingCount)} />{:else}{scan.missingCount}{/if}
							{:else if col.key === 'reimportedCount'}
								{scan.reimportedCount}
							{:else if col.key === 'startedAt'}
								{new Date(scan.startedAt).toLocaleString()}
							{:else if col.key === 'actions'}
								<div class="scan-actions">
									{#if scan.status === 'completed' && scan.orphanedCount > 0 && scan.reimportedCount === 0}
										<Button variant="primary" size="sm" onclick={() => reconcileScan(scan)} disabled={!hasPermission($adminPermissions, 'system.config')}>Reconcile</Button>
									{/if}
									{#if scan.status === 'running'}
										<Button variant="ghost" size="sm" onclick={() => trackRunningScan(scan)} disabled={!canView || trackedScanId === scan.id}>{t('admin.recovery_review.track_scan')}</Button>
									{/if}
									<Button variant="ghost" size="sm" onclick={() => showHistory(scan)} disabled={scan.status === 'running'}>Details</Button>
								</div>
							{/if}
						{/snippet}
					</Table>
				{/snippet}
			</Card>
		</div>
	{/if}

	{#if selectedScan && selectedScan.status !== 'running'}
		{@const a = selectedScan}
		<div class="card-stack">
			<Card title={`Scan #${a.id} details`}>
				{#snippet actions()}
					<Button variant="ghost" size="sm" onclick={closeHistory}>Close</Button>
				{/snippet}
				{#snippet children()}
					<dl class="kv">
						<div><dt>Status</dt><dd><Badge variant={scanStatusVariant(a.status)} dot={true} label={a.status} /></dd></div>
						<div><dt>Total scanned</dt><dd>{formatScanned(a.totalScanned)}</dd></div>
						<div><dt>Orphaned</dt><dd>{a.orphanedCount}</dd></div>
						<div><dt>Missing</dt><dd>{a.missingCount}</dd></div>
						<div><dt>Reimported</dt><dd>{a.reimportedCount}</dd></div>
					</dl>
					{#if detailsLoading}
						<p role="status">{t('admin.recovery_review.waiting')}</p>
					{:else if detailsError}
						<p role="alert">{detailsError}</p>
						<Button variant="secondary" size="sm" onclick={() => showHistory(a, true)}>{t('common.retry')}</Button>
					{:else if a.details && a.details.length > 0}
						<details class="scan-details">
							<summary>Show {a.details.length} details</summary>
							<ul class="detail-list">
								{#each a.details as d, index (index)}
									<li class="detail-row">
										<code class="mono">{d.sha256}</code>
										<Badge variant={issueVariant(d.issue)} label={d.issue} />
										{#if d.size !== undefined}<span class="detail-size">{formatBytes(d.size)}</span>{/if}
									</li>
								{/each}
							</ul>
						</details>
					{/if}
				{/snippet}
			</Card>
		</div>
	{/if}
{/if}

{#if pendingReconcileScan}
	{@const reconcileTarget = pendingReconcileScan}
	<Dialog
		open={true}
		title={t('admin.storage.reconcile_title')}
		onClose={() => { if (!reconciling) pendingReconcileScan = null; }}
	>
		{#snippet children()}
			<p class="dr-intro">{t('admin.storage.reconcile_body', { count: String(reconcileTarget.orphanedCount) })}</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={reconciling} onclick={() => (pendingReconcileScan = null)}>
				{t('common.cancel')}
			</Button>
			<Button variant="primary" disabled={reconciling} onclick={confirmReconcile}>
				{t('admin.storage.reconcile_confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.page-header {
		margin-bottom: 16px;
	}

	.page-header h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 4px;
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}

	.storage-error {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
		padding: 8px 12px;
		margin: 12px 0;
	}

	.storage-error-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
	}

	.storage-error-row + .storage-error-row {
		margin-top: var(--space-2);
	}

	.storage-loading {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 16px;
		padding: 48px 16px;
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
	}

	.stat-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
		gap: 12px;
		margin: 16px 0;
	}

	.stat {
		display: flex;
		flex-direction: column;
		gap: 6px;
	}

	.stat-label {
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-tertiary);
	}

	.stat-value {
		font-family: var(--font-mono);
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.stat-value--ok {
		color: var(--success-fg);
	}

	.card-stack {
		display: flex;
		flex-direction: column;
		gap: 14px;
		margin-bottom: 14px;
	}

	.kv {
		display: flex;
		flex-direction: column;
		gap: 8px;
		margin: 0;
	}

	.kv div {
		display: flex;
		gap: 10px;
		align-items: center;
	}

	.kv dt {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		min-width: 120px;
	}

	.kv dd {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.pool-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
		gap: 12px;
	}

	.pool-card {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: 12px;
		background: var(--surface-sunken);
	}

	.pool-title {
		margin: 0 0 4px;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}

	.pool-meta {
		margin: 0 0 8px;
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.pool-cap {
		margin: 6px 0 0;
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-tertiary);
	}

	.drive-chips {
		display: flex;
		flex-wrap: wrap;
		gap: 4px;
	}

	.drive-chip {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		padding: 1px 5px;
		border-radius: var(--radius-xs);
		border: 1px solid var(--border-subtle);
		color: var(--text-secondary);
		background: var(--surface-sunken);
	}

	.drive-chip--success {
		color: var(--success-fg);
		background: var(--success-bg);
	}

	.drive-chip--danger {
		color: var(--danger-fg);
		background: var(--danger-bg);
	}

	.drive-chip--warning {
		color: var(--warning-fg);
		background: var(--warning-bg);
	}

	.page-actions {
		display: flex;
		gap: 8px;
		margin-top: 4px;
	}

	.dr-intro {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.scan-progress-meta {
		margin: 8px 0 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.scan-poll-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		margin-top: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
	}

	.scan-actions {
		display: flex;
		gap: 6px;
		justify-content: flex-end;
	}

	.scan-details {
		margin-top: 10px;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.scan-details summary {
		cursor: pointer;
	}

	.detail-list {
		list-style: none;
		padding: 0;
		max-height: 300px;
		overflow-y: auto;
		margin-top: 8px;
	}

	.detail-row {
		display: flex;
		gap: 8px;
		align-items: center;
		padding: 4px 0;
		border-bottom: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
	}

	.detail-size {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-tertiary);
	}
</style>
