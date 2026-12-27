<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, onMount, untrack } from 'svelte';
	import { allowsDeployment, deploymentAccepted, deploymentPhase, duplicateHost } from '../deployment';
	import ServerVersion from './ServerVersion.svelte';
	import { adminFetch, adminSystemVersion, type SystemVersion } from '$lib/admin/client';
	import { adminHealth, type HealthCheck } from '$lib/admin/health';
	import { parseError } from '$lib/errors';
	import { createResponseStatusError, getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { adminConsoles, adminPermissions, hasPermission } from '$lib/stores/auth';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { Card, Button, Badge, Table, EmptyState, Input, Select, Dialog, showToast } from '$lib/components/ui';
	import type { TableColumn } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	interface BackupRun {
		id: number;
		status: string;
		blob_count?: number | null;
		blob_total_size?: number | null;
		config_size?: number | null;
		manifest_timestamp?: string | null;
		blobs_copied?: number | null;
		blobs_skipped?: number | null;
		started_at?: string | null;
		completed_at?: string | null;
		created_at?: string | null;
	}

	interface BackupTarget {
		id: number;
		createdAt: string | null;
		sizeBytes: number | null;
	}

	const BACKUP_POLL_INTERVAL_MS = 2000;

	let healthChecks = $state<HealthCheck[]>([]);
	let healthOverall = $state('');
	let healthLoading = $state(true);
	let healthLoaded = $state(false);
	let healthError = $state('');
	let healthLoadedAt = $state<number | null>(null);
	let healthRequest = 0;

	let backups = $state<BackupRun[]>([]);
	let backupsLoading = $state(true);
	let backupsLoaded = $state(false);
	let backupsError = $state('');
	let backupsLoadedAt = $state<number | null>(null);
	let backupListRequest = 0;
	let backupSubmitting = $state(false);
	let backupTracking = $state(false);
	let trackedBackupId = $state<number | null>(null);
	let backupStartError = $state('');
	let backupStartUnconfirmed = $state(false);
	let backupPollTimer: ReturnType<typeof setInterval> | null = null;
	let backupPollGeneration = 0;
	let backupPollBusy = false;
	let componentAlive = true;
	const backupRunning = $derived(backupSubmitting || backupTracking);
	let version = $state<SystemVersion | null | undefined>(undefined);
	let versionFailed = $state(false);
	let versionChecking = $state(false);
	let versionCheckedAt = $state<number | null>(null);
	let versionDataAt = $state<number | null>(null);
	let versionRequest = 0;
	let schemaVersion = $state({ current: 0, expected: 0, up_to_date: true });
	let unavailableError = $state<unknown>(null);

	interface ImportFeedback {
		tone: 'success' | 'warning' | 'danger';
		message: string;
		detail?: string;
	}
	let importInput = $state<HTMLInputElement | null>(null);
	let importSelected = $state(false);
	let importSelectedText = $state('');
	let importFileName = $state('');
	let importing = $state(false);
	let importFeedback = $state<ImportFeedback | null>(null);
	let importSelection = 0;

	let listenAddr = $state('');
	let httpMode = $state('');
	let networkError = $state(false);

	let replicaProvider = $state('');
	let replicaEndpoint = $state('');
	let replicaBucket = $state('');
	let replicaAccessKey = $state('');
	let replicaSecretKey = $state('');

	let haStatus = $state('');
	let haRun = $state<'idle' | 'checking' | 'active'>('idle');
	const haDeploying = $derived(haRun !== 'idle');

	let pendingDeleteBackup = $state<BackupTarget | null>(null);
	let deletingBackup = $state(false);
	let deleteError = $state('');

	const canUpgrade = $derived(hasPermission($adminPermissions, 'system.upgrade'));
	let haReview = $state<string[]>([]);
	let haChecking = $state(false);
	let haCheckError = $state('');
	let haRequest = 0;
	let haDialogOpen = $state(false);
	let haPrimaryIP = $state('');
	let haStandbyIPs = $state('');
	let haSshUser = $state('root');
	let haSshKey = $state('');
	let haErrors = $state<{ primary?: string; standby?: string; user?: string; key?: string }>({});
	let haPoll: ReturnType<typeof setTimeout> | null = null;

	const canReadBranding = $derived($adminConsoles.includes('mail'));
	// /admin/health is gated by MAIL_CONSOLE (not the system console).
	const canReadHealthChecks = $derived($adminConsoles.includes('mail'));
	const canManageSystemConfig = $derived(hasPermission($adminPermissions, 'system.config'));
	let brandName = $state('SetJoin');
	let savedBrandName = $state('SetJoin');
	let brandLogoUrl = $state('');
	let brandLogoFile = $state<File | null>(null);
	let brandLoading = $state(false);
	let brandInput = $state<HTMLInputElement>();
	let brandSaving = $state(false);
	let brandError = $state('');
	let brandSavedNotice = $state('');
	let brandLoadError = $state('');

	const unsavedGuard = useUnsavedGuard(
		() => brandName !== savedBrandName || brandLogoFile !== null
	);

	onMount(() => { void loadAll(); });
	$effect(() => {
		if (canReadHealthChecks) {
			void loadHealth();
		} else {
			// Drop any Mail-console data when the current session loses that console.
			healthRequest += 1;
			healthLoading = false;
			healthLoaded = false;
			healthError = '';
			healthChecks = [];
			healthOverall = '';
			healthLoadedAt = null;
		}
	});
	$effect(() => {
		if (canReadBranding) untrack(() => void loadBranding());
	});
	$effect(() => {
		// Any pending file read or review prompt is invalid once write permission is gone.
		if (canManageSystemConfig) return;
		importSelection += 1;
		resetImportSelection();
	});
	onDestroy(() => {
		componentAlive = false;
		haRequest++;
		healthRequest += 1;
		backupListRequest += 1;
		versionRequest += 1;
		backupPollGeneration += 1;
		importSelection += 1;
		haSshKey = '';
		haErrors = {};
		if (haPoll) {
			clearTimeout(haPoll);
			haPoll = null;
		}
		stopBackupPolling();
	});

	async function loadAll() {
		unavailableError = null;
		await Promise.all([loadBackups(), loadVersion(), loadConfig()]);
	}

	function isHealthCheck(value: unknown): value is HealthCheck {
		if (!value || typeof value !== 'object') return false;
		const check = value as Record<string, unknown>;
		return typeof check.check_name === 'string' && typeof check.status === 'string';
	}

	function isBackupRun(value: unknown): value is BackupRun {
		if (!value || typeof value !== 'object') return false;
		const run = value as Record<string, unknown>;
		return (
			typeof run.id === 'number' &&
			Number.isFinite(run.id) &&
			typeof run.status === 'string'
		);
	}

	function isValidSystemVersion(value: unknown): value is SystemVersion {
		if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
		const record = value as Record<string, unknown>;
		if (typeof record.version !== 'string' || record.version.trim() === '') return false;
		if (
			record.stagedVersion !== undefined &&
			record.stagedVersion !== null &&
			typeof record.stagedVersion !== 'string'
		) {
			return false;
		}
		const advisory = record.advisory;
		if (!advisory || typeof advisory !== 'object' || Array.isArray(advisory)) return false;
		const advisoryRecord = advisory as Record<string, unknown>;
		if (
			typeof advisoryRecord.status !== 'string' ||
			!['current', 'update_available', 'stale', 'unknown'].includes(advisoryRecord.status)
		) {
			return false;
		}
		for (const key of ['latestVersion', 'publishedAt', 'expiresAt']) {
			if (
				advisoryRecord[key] !== undefined &&
				advisoryRecord[key] !== null &&
				typeof advisoryRecord[key] !== 'string'
			) {
				return false;
			}
		}
		return true;
	}

	function isTerminalBackupStatus(status: string): boolean {
		switch (status.toLowerCase()) {
			case 'completed':
			case 'succeeded':
			case 'failed':
			case 'error':
			case 'cancelled':
			case 'canceled':
				return true;
			default:
				return false;
		}
	}

	function formatTimestamp(value: string | number | null | undefined): string {
		if (value === null || value === undefined || value === '') return '—';
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
	}

	function formatBytes(value: number | null | undefined): string {
		if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
		if (value < 1024) return `${value} B`;
		if (value < 1048576) return `${(value / 1024).toFixed(1)} KB`;
		return `${(value / 1048576).toFixed(1)} MB`;
	}

	function formatCheckValue(value: number, threshold: number | undefined): string {
		return typeof threshold === 'number' ? `${value} / ${threshold}` : String(value);
	}

	type HealthCategoryKey = 'database' | 'object_storage' | 'queue' | 'quarantine';
	interface HealthCategorySummary {
		key: HealthCategoryKey;
		labelKey: string;
		state: 'ok' | 'warn' | 'error' | 'unknown' | 'unreported';
		checks: HealthCheck[];
		checkedAt: string;
		worst: HealthCheck | null;
	}
	// A UI-only overview derived from the server-reported check names. It never
	// invents a value: a category with no matching check stays "Not reported".
	const HEALTH_CATEGORIES: Array<{
		key: HealthCategoryKey;
		labelKey: string;
		match: (name: string) => boolean;
	}> = [
		{
			key: 'database',
			labelKey: 'admin.system.health.category.database',
			match: (name) =>
				/^(db_|database_|pg_|postgres|replication_)/i.test(name) || /^partition:/i.test(name)
		},
		{
			key: 'object_storage',
			labelKey: 'admin.system.health.category.object_storage',
			match: (name) => /^(minio_|s3_|storage_|bucket_|worm_|object_)/i.test(name)
		},
		{
			key: 'queue',
			labelKey: 'admin.system.health.category.queue',
			match: (name) =>
				/^(outbound_queue_|journal_|work_queue_|scheduled_actions_|security_event_outbox_|notify_intents_|dispatch_|queue_)/i.test(name)
		},
		{
			key: 'quarantine',
			labelKey: 'admin.system.health.category.quarantine',
			match: (name) => /quarantine/i.test(name)
		}
	];

	function healthSeverity(status: string): number {
		switch (status.toLowerCase()) {
			case 'error': return 4;
			case 'warn': return 3;
			case 'ok': return 1;
			default: return 2;
		}
	}

	function summarizeHealthCategory(def: (typeof HEALTH_CATEGORIES)[number]): HealthCategorySummary {
		const checks = healthChecks.filter((check) => def.match(check.check_name));
		if (checks.length === 0) {
			return {
				key: def.key,
				labelKey: def.labelKey,
				state: 'unreported',
				checks: [],
				checkedAt: '',
				worst: null
			};
		}
		let worst = checks[0];
		let worstRank = healthSeverity(worst.status);
		let checkedAt = '';
		for (const check of checks) {
			const rank = healthSeverity(check.status);
			if (rank > worstRank) {
				worst = check;
				worstRank = rank;
			}
			if (check.checked_at && check.checked_at > checkedAt) checkedAt = check.checked_at;
		}
		const state: HealthCategorySummary['state'] =
			worstRank === 4 ? 'error' : worstRank === 3 ? 'warn' : worstRank === 2 ? 'unknown' : 'ok';
		return { key: def.key, labelKey: def.labelKey, state, checks, checkedAt, worst };
	}

	const healthCategories = $derived(HEALTH_CATEGORIES.map(summarizeHealthCategory));

	function noteUnavailable(res: { status: number; headers?: Pick<Headers, 'get'> | null }) {
		if ((res.status === 404 || res.status === 503) && !unavailableError) {
			unavailableError = createResponseStatusError(res);
		}
	}

	async function loadHealth() {
		if (!canReadHealthChecks) return;
		const request = ++healthRequest;
		healthLoading = true;
		healthError = '';
		try {
			const data = await adminHealth();
			if (request !== healthRequest) return;
			if (
				!data ||
				typeof data.status !== 'string' ||
				!Array.isArray(data.checks) ||
				!data.checks.every(isHealthCheck)
			) {
				throw new Error('Malformed health response');
			}
			healthChecks = data.checks;
			healthOverall = data.status;
			healthLoaded = true;
			healthLoadedAt = Date.now();
		} catch (e) {
			if (request !== healthRequest) return;
			healthError = parseError(e).message || t('admin.system.health.load_failed');
		} finally {
			if (request === healthRequest) healthLoading = false;
		}
	}

	async function loadBackups(): Promise<BackupRun[] | null> {
		const request = ++backupListRequest;
		backupsLoading = true;
		try {
			const res = await adminFetch('/admin/system/backup/list');
			if (!res.ok) {
				noteUnavailable(res);
				if (request === backupListRequest) backupsError = t('admin.system.backups_load_failed');
				return null;
			}
			const data = await res.json();
			if (request !== backupListRequest) return null;
			if (!Array.isArray(data) || !data.every(isBackupRun)) {
				backupsError = t('admin.system.backups_load_failed');
				return null;
			}
			backups = data;
			backupsLoaded = true;
			backupsLoadedAt = Date.now();
			backupsError = '';
			return backups;
		} catch (e) {
			if (request !== backupListRequest) return null;
			if (isUnavailableError(e) && !unavailableError) unavailableError = e;
			backupsError = t('admin.system.backups_load_failed');
			return null;
		} finally {
			if (request === backupListRequest) backupsLoading = false;
		}
	}

	function deleteBackup(run: BackupRun) {
		deleteError = '';
		pendingDeleteBackup = {
			id: run.id,
			createdAt: run.created_at ?? null,
			sizeBytes: typeof run.blob_total_size === 'number' ? run.blob_total_size : null,
		};
	}

	function closeDeleteBackup() {
		if (deletingBackup) return;
		pendingDeleteBackup = null;
		deleteError = '';
	}

	async function confirmDeleteBackup() {
		if (!pendingDeleteBackup || deletingBackup) return;
		const target = pendingDeleteBackup;
		deletingBackup = true;
		deleteError = '';
		try {
			// Server-provided id is always URL-encoded before interpolation.
			const res = await adminFetch(
				`/admin/system/backup?id=${encodeURIComponent(String(target.id))}`,
				{ method: 'DELETE', allowStatuses: [501] }
			);
			if (res.status === 501) {
				deleteError = t('admin.system.backup_delete_unavailable');
				return;
			}
			if (!res.ok) {
				deleteError = t('admin.system.delete_backup_failed');
				return;
			}
			pendingDeleteBackup = null;
			deleteError = '';
			await loadBackups();
		} catch (e) {
			if (getUnavailableStatus(e) === 501) {
				deleteError = t('admin.system.backup_delete_unavailable');
			} else {
				if (isUnavailableError(e) && !unavailableError) unavailableError = e;
				deleteError = t('admin.system.delete_backup_failed');
			}
		} finally {
			deletingBackup = false;
		}
	}
	async function loadVersion() {
		if (versionChecking) return;
		const current = ++versionRequest;
		versionChecking = true;
		try {
			const next = await adminSystemVersion();
			if (current !== versionRequest) return;
			versionCheckedAt = Date.now();
			if (!isValidSystemVersion(next)) {
				versionFailed = true;
				return;
			}
			version = next;
			versionDataAt = versionCheckedAt;
			versionFailed = false;
		} catch (e) {
			if (current !== versionRequest) return;
			versionCheckedAt = Date.now();
			versionFailed = true;
			if (isUnavailableError(e) && !unavailableError) unavailableError = e;
		} finally {
			if (current === versionRequest) versionChecking = false;
		}
		try {
			const mRes = await adminFetch('/admin/system/schema-version');
			if (current !== versionRequest || !componentAlive) return;
			if (mRes.ok) {
				const data = await mRes.json();
				if (current !== versionRequest || !componentAlive) return;
				schemaVersion = data;
			}
		} catch { /* schema_migrations table may not exist yet */ }
	}

	// The server allows prefix reads, but neither network key is writable.
	// A missing override is normal. Only an exact key can replace a boot default.
	async function networkSetting(key: string, fallback: string): Promise<string> {
		try {
			const res = await adminFetch(`/admin/system/config?prefix=${encodeURIComponent(key)}`);
			if (!res.ok) throw createResponseStatusError(res);
			const settings: { key: string; value: unknown }[] = await res.json();
			const entry = settings.find((setting) => setting.key === key);
			return typeof entry?.value === 'string' && entry.value ? entry.value : fallback;
		} catch (e) {
			if (getUnavailableStatus(e) === 404) return fallback;
			throw e;
		}
	}

	async function loadConfig() {
		networkError = false;
		try {
			[listenAddr, httpMode] = await Promise.all([
				networkSetting('listen.addr', ':80'),
				networkSetting('http.mode', 'redirect'),
			]);
		} catch (e) {
			if (getUnavailableStatus(e) === 503) {
				unavailableError ??= e;
			} else {
				networkError = true;
			}
		}
	}

	async function readBranding() {
		const resp = await adminFetch('/admin/branding');
		const data = resp.ok ? await resp.json() : null;
		if (typeof data?.name !== 'string' || typeof data.logoUrl !== 'string') {
			throw new Error('Invalid branding response');
		}
		return { name: data.name as string, logoUrl: data.logoUrl as string };
	}

	async function loadBranding() {
		if (brandLoading || brandSaving) return;
		brandLoading = true;
		try {
			const current = await readBranding();
			if (brandName === savedBrandName) brandName = current.name;
			savedBrandName = current.name;
			brandLogoUrl = current.logoUrl;
			brandLoadError = '';
		} catch {
			brandLoadError = t('admin.system.branding_load_failed');
		} finally {
			brandLoading = false;
		}
	}

	async function saveBranding() {
		if (brandSaving || brandLoading || !hasPermission($adminPermissions, 'mail.pipeline')) return;
		brandSaving = true;
		brandError = '';
		brandSavedNotice = '';
		try {
			const form = new FormData();
			form.append('name', brandName);
			if (brandLogoFile) form.append('logo', brandLogoFile);
			const res = await adminFetch('/admin/branding', { method: 'POST', body: form });
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			const current = await readBranding();
			if (current.name !== brandName || (brandLogoFile && current.logoUrl !== '/blob/branding/logo')) {
				brandError = t('admin.system.branding_save_failed');
				return;
			}
			savedBrandName = current.name;
			brandLogoUrl = current.logoUrl;
			brandLogoFile = null;
			if (brandInput) brandInput.value = '';
			brandLoadError = '';
			brandSavedNotice = t('admin.system.branding_saved');
		} catch {
			// Name and logo writes can succeed independently. Keep both drafts for retry.
			brandError = t('admin.system.branding_save_failed');
		} finally {
			brandSaving = false;
		}
	}

	function stopBackupPolling() {
		if (backupPollTimer) {
			clearInterval(backupPollTimer);
			backupPollTimer = null;
		}
	}

	function stopBackupTracking() {
		stopBackupPolling();
		backupTracking = false;
		trackedBackupId = null;
		backupPollGeneration += 1;
	}

	function ensureBackupPolling() {
		if (backupPollTimer || !backupTracking || !componentAlive) return;
		const generation = backupPollGeneration;
		backupPollTimer = setInterval(() => {
			void pollBackup(generation);
		}, BACKUP_POLL_INTERVAL_MS);
	}

	// Re-read the real list and follow the accepted run_id until the server reports
	// a terminal status. A missing run or unrecognized status stays unconfirmed, so
	// a delayed or incomplete list never marks a still-running backup done.
	async function pollBackup(generation = backupPollGeneration) {
		if (!backupTracking || generation !== backupPollGeneration || backupPollBusy) return;
		backupPollBusy = true;
		try {
			const list = await loadBackups();
			if (!backupTracking || generation !== backupPollGeneration || !componentAlive) return;
			if (list === null) return; // keep the accepted run busy; the alert offers a manual check
			const tracked =
				trackedBackupId !== null
					? list.find((run) => run.id === trackedBackupId)
					: undefined;
			if (!tracked) return; // accepted run not listed yet (or unreadable receipt): keep tracking
			if (isTerminalBackupStatus(tracked.status)) stopBackupTracking();
		} finally {
			backupPollBusy = false;
		}
	}

	async function checkBackupAgain() {
		if (!backupTracking) {
			await loadBackups();
			return;
		}
		stopBackupPolling();
		await pollBackup(backupPollGeneration);
		ensureBackupPolling();
	}

	async function retryBackups() {
		if (backupTracking) {
			await checkBackupAgain();
		} else {
			await loadBackups();
		}
	}

	async function triggerBackup() {
		if (backupSubmitting || backupTracking) return;
		backupSubmitting = true;
		backupStartError = '';
		backupStartUnconfirmed = false;
		try {
			const res = await adminFetch('/admin/system/backup', { method: 'POST' });
			if (!res.ok) {
				noteUnavailable(res);
				backupStartError = t('admin.system.backup_start_failed');
				return;
			}
			let receipt: unknown = null;
			try {
				receipt = await res.json();
			} catch { /* enqueued without a readable receipt */ }
			if (!componentAlive) return;
			const receiptRunId =
				receipt && typeof receipt === 'object'
					? (receipt as Record<string, unknown>).run_id
					: undefined;
			const runId =
				typeof receiptRunId === 'number' && Number.isFinite(receiptRunId)
					? receiptRunId
					: null;
			stopBackupTracking();
			if (runId === null) {
				// A 2xx without a usable run_id is an unconfirmed outcome. Never start
				// tracking with a null id: that would poll forever and lock "Backup Now".
				// Refresh the list once and leave manual refresh recovery available.
				await loadBackups();
				if (!componentAlive) return;
				backupStartUnconfirmed = true;
				backupStartError =
					'Backup request was accepted, but the run could not be confirmed. Refresh the list to check whether it started.';
				return;
			}
			trackedBackupId = runId;
			backupTracking = true;
			const generation = ++backupPollGeneration;
			await pollBackup(generation);
			if (componentAlive) ensureBackupPolling();
		} catch (e) {
			if (!componentAlive) return;
			if (isUnavailableError(e) && !unavailableError) unavailableError = e;
			backupStartError = t('admin.system.backup_start_failed');
		} finally {
			backupSubmitting = false;
		}
	}

	async function refreshUnconfirmedBackup() {
		backupStartError = '';
		backupStartUnconfirmed = false;
		await loadBackups();
	}

	async function exportConfig() {
		const res = await adminFetch('/admin/system/config/export');
		if (!res.ok) { showToast(t('admin.system.export_failed'), { variant: 'danger' }); return; }
		const blob = await res.blob();
		downloadBlob(blob, 'mailserver-config.json');
	}

	function resetImportSelection() {
		importSelected = false;
		importSelectedText = '';
		importFileName = '';
	}

	async function handleImportFileChange(event: Event) {
		const input = event.target as HTMLInputElement;
		const file = input.files?.[0] ?? null;
		// Reset the native value so choosing the same file again still fires change.
		input.value = '';
		if (importing || !file || !canManageSystemConfig) return;
		const selection = ++importSelection;
		resetImportSelection();
		importFeedback = null;
		importFileName = file.name;
		let text: string;
		try {
			text = await file.text();
		} catch {
			if (selection !== importSelection) return;
			importFeedback = {
				tone: 'danger',
				message: t('admin.system.import_unreadable', { name: file.name }),
			};
			return;
		}
		if (selection !== importSelection) return;
		if (!canManageSystemConfig) {
			importSelection += 1;
			resetImportSelection();
			return;
		}
		// Validate syntax locally but send the original text. Reserializing it
		// rounds large integers and discards duplicate properties.
		try {
			JSON.parse(text);
		} catch {
			importFeedback = {
				tone: 'danger',
				message: t('admin.system.import_invalid', { name: file.name }),
			};
			return;
		}
		importSelectedText = text;
		importSelected = true;
	}

	function cancelImport() {
		if (importing) return;
		importSelection += 1;
		resetImportSelection();
		importFeedback = null;
		importInput?.focus();
	}

	async function confirmImport() {
		if (importing || !importSelected) return;
		if (!canManageSystemConfig) {
			importSelection += 1;
			resetImportSelection();
			return;
		}
		const text = importSelectedText;
		importing = true;
		importFeedback = null;
		try {
			const res = await adminFetch('/admin/system/config/import?format=export', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: text,
			});
			if (res && res.ok === false) {
				importFeedback = { tone: 'danger', message: t('admin.system.import_failed') };
				return;
			}
			const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
			const imported = typeof data?.imported === 'number' ? data.imported : null;
			const skipped = typeof data?.skipped === 'number' ? data.skipped : null;
			if (imported === null || skipped === null) {
				importFeedback = { tone: 'danger', message: t('admin.system.import_failed') };
				return;
			}
			// Success: clear the pending selection so this file cannot be re-submitted
			// by accident; a new file starts a fresh review round.
			resetImportSelection();
			importFeedback = {
				tone: skipped > 0 ? 'warning' : 'success',
				message: t('admin.system.import_result', {
					imported: String(imported),
					skipped: String(skipped),
				}),
				detail: skipped > 0 ? t('admin.system.import_partial_hint') : t('admin.system.import_all_hint'),
			};
		} catch {
			// Safe copy only: never reflect the server body. The selected file stays
			// available so the operator can retry or cancel.
			importFeedback = { tone: 'danger', message: t('admin.system.import_failed') };
		} finally {
			importing = false;
		}
	}

	$effect(() => {
		if (!canUpgrade && haDialogOpen) closeHaDialog();
	});

	function enableHA() {
		if (!canUpgrade || haDeploying) return;
		haPrimaryIP = typeof window !== 'undefined' ? window.location.hostname : '';
		haStandbyIPs = '';
		haSshUser = 'root';
		haSshKey = '';
		haErrors = {};
		haDialogOpen = true;
	}

	function closeHaDialog() {
		haRequest++;
		haReview = [];
		haChecking = false;
		haCheckError = '';
		haDialogOpen = false;
		haSshKey = '';
		haErrors = {};
	}

	async function submitHA() {
		if (haDeploying || haChecking || !canUpgrade || !haDialogOpen) return;
		haCheckError = '';
		const primary = haPrimaryIP.trim();
		const ips = haStandbyIPs.split(',').map((s: string) => s.trim()).filter(Boolean);
		const sshUser = haSshUser.trim();
		const sshKey = haSshKey.trim();

		const nextErrors: { primary?: string; standby?: string; user?: string; key?: string } = {};
		if (!primary) nextErrors.primary = t('admin.system.ha_err_primary');
		const duplicate = duplicateHost([primary, ...ips]);
		if (ips.length !== 2) nextErrors.standby = t('admin.system.ha_err_standby');
		else if (duplicate) nextErrors.standby = t('admin.deploy.duplicate_host', { host: duplicate });
		if (!sshUser) nextErrors.user = t('admin.system.ha_err_user');
		if (!sshKey) nextErrors.key = t('admin.system.ha_err_key');
		haErrors = nextErrors;
		if (Object.keys(nextErrors).length > 0) return;

		if (!haReview.length) {
			haReview = [primary, ...ips];
			return;
		}

		const request = ++haRequest;
		haChecking = true;
		try {
			const res = await adminFetch('/admin/deploy/status');
			const data = res.ok ? await res.json() : null;
			if (request !== haRequest || !canUpgrade) return;
			if (deploymentPhase(data?.status) === 'resumed') {
				haCheckError = interruptedDeployment();
				return;
			}
			if (!allowsDeployment(data?.status)) {
				haCheckError = t('admin.system.ha_blocked');
				return;
			}
		} catch {
			if (request === haRequest) haCheckError = t('admin.deploy.read_failed');
			return;
		} finally {
			if (request === haRequest) haChecking = false;
		}

		const nodes = [
			{ host: primary, role: 'primary', ssh_user: sshUser, ssh_key: sshKey },
			{ host: ips[0], role: 'standby', ssh_user: sshUser, ssh_key: sshKey },
			{ host: ips[1], role: 'standby', ssh_user: sshUser, ssh_key: sshKey },
		];

		closeHaDialog();
		haRun = 'checking';
		haStatus = t('admin.deploy.loading');

		try {
			const res = await adminFetch('/admin/deploy/start', {
				allowStatuses: [409],
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ nodes }),
			});
			const accepted = await deploymentAccepted(res);
			if (!componentAlive) return;
			if (res.status === 409) {
				haStatus = t('admin.system.ha_blocked');
				haRun = 'idle';
				return;
			}
			if (!res.ok) throw new Error('Deployment rejected');
			if (accepted) haRun = 'active';
			haStatus = accepted ? 'Deployment started' : t('admin.deploy.unknown_title');
			haPoll = setTimeout(refreshHA, 5000);
		} catch {
			if (!componentAlive) return;
			// Never log error details because request payloads carry the SSH private key.
			haRun = 'idle';
			haStatus = 'Failed to start deployment';
			showToast(t('admin.system.ha_deploy_failed'), { variant: 'danger' });
		}
	}

	function interruptedDeployment() {
		return `${t('admin.deploy.resumed_title')}. ${t('admin.system.ha_blocked')}`;
	}

	async function refreshHA() {
		try {
			const res = await adminFetch('/admin/deploy/status');
			const data = res.ok ? await res.json() : null;
			if (!componentAlive) return;
			const phase = deploymentPhase(data?.status);
			if (phase === 'active') haRun = 'active';
			if (phase === 'resumed') {
				haStatus = interruptedDeployment();
				haRun = 'idle';
				return;
			}
			haStatus = phase === 'empty' || phase === 'unknown'
				? t('admin.deploy.unknown_title') : data.status;
			if (phase === 'done' || phase === 'failed') {
				haRun = 'idle';
				return;
			}
		} catch {
			haStatus = t('admin.deploy.refresh_failed');
		}
		if (componentAlive) haPoll = setTimeout(refreshHA, 5000);
	}

	function healthVariant(s: string): 'success' | 'danger' | 'warning' | 'neutral' {
		const normalized = s.toLowerCase();
		if (normalized === 'ok') return 'success';
		if (normalized === 'warn') return 'warning';
		if (normalized === 'error') return 'danger';
		return 'neutral';
	}

	function backupVariant(status: string): 'success' | 'danger' | 'warning' | 'neutral' {
		switch (status.toLowerCase()) {
			case 'completed':
				return 'success';
			case 'failed':
				return 'danger';
			case 'pending':
			case 'running':
				return 'warning';
			default:
				return 'neutral';
		}
	}

	const BACKUP_PROVIDER_OPTIONS = [
		{ value: 's3', label: 'Amazon S3' },
		{ value: 'b2', label: 'Backblaze B2' },
		{ value: 'oss', label: 'Aliyun OSS' },
		{ value: 'generic', label: 'Other S3-compatible' },
	];

	const BACKUP_COLUMNS: TableColumn[] = [
		{ key: 'date', label: 'Date', sortable: false },
		{ key: 'status', label: 'Status', sortable: false },
		{ key: 'size', label: 'Size', sortable: false, mono: true },
		{ key: 'actions', label: '', sortable: false },
	];
</script>

<div class="sj-page">
	<header class="sj-page-head">
		<div class="sj-page-head-left">
			<h1>System</h1>
		</div>
	</header>

	{#if unavailableError}
		<AdminUnavailableState error={unavailableError} onRetry={loadAll} />
	{/if}

	<h2 class="sj-section-head">{t('admin.system.health.title')}</h2>
	{#if !canReadHealthChecks}
		<Card>
			{#snippet children()}
				<p class="sj-hc-detail" data-health-state="restricted">{t('admin.system.health.restricted')}</p>
			{/snippet}
		</Card>
	{:else if healthLoading && !healthLoaded}
		<p class="sj-loading" role="status" data-health-state="loading">{t('common.loading')}</p>
	{:else if healthError && !healthLoaded}
		<div class="sj-alert-danger" role="alert" data-health-state="error">
			<p>{t('admin.system.health.load_failed')}</p>
			<Button variant="secondary" size="sm" onclick={loadHealth}>{t('common.retry')}</Button>
		</div>
	{:else}
		<div class="sj-health-toolbar">
			<div class="sj-hc-row">
				<span class="sj-hc-label">{t('admin.system.health.overall')}</span>
				<span data-health-overall={healthOverall}>
					<Badge variant={healthVariant(healthOverall)} label={healthOverall || t('settings.health.unknown')} dot={true} />
				</span>
			</div>
			<Button variant="ghost" size="sm" onclick={loadHealth} disabled={healthLoading}>
				{healthLoading ? t('common.loading') : t('admin.system.health.refresh')}
			</Button>
		</div>
		{#if healthError}
			<div class="sj-alert-danger" role="alert" data-health-state="stale">
				<p>{t('admin.system.health.load_failed')}</p>
				{#if healthLoadedAt !== null}
					<p class="sj-hc-detail" data-health-loaded-at={healthLoadedAt}>
						{t('admin.system.health.last_success', { time: formatTimestamp(healthLoadedAt) })}
					</p>
				{/if}
				<Button variant="secondary" size="sm" onclick={loadHealth}>{t('common.retry')}</Button>
			</div>
		{/if}
		{#if healthChecks.length > 0}
			<p class="sj-hint" data-health-overview-note>{t('admin.system.health.overview_note')}</p>
			<div class="sj-health-grid">
				{#each healthCategories as category (category.key)}
					<Card>
						{#snippet children()}
							<div
								class="sj-hc"
								data-health-category={category.key}
								data-health-category-state={category.state}
								data-health-category-checks={category.checks.map((check) => check.check_name).join(',')}
							>
								<div class="sj-hc-row">
									<span class="sj-hc-label">{t(category.labelKey)}</span>
									{#if category.state === 'unreported'}
										<Badge variant="neutral" label={t('admin.system.health.not_reported')} dot={true} />
									{:else}
										<Badge
											variant={healthVariant(category.state)}
											label={category.state === 'unknown' ? t('settings.health.unknown') : category.state}
											dot={true}
										/>
									{/if}
								</div>
								{#if category.state === 'unreported'}
									<span class="sj-hc-detail">{t('admin.system.health.not_reported_detail')}</span>
								{:else}
									<span class="sj-hc-detail">
										{t('admin.system.health.category_count', { count: String(category.checks.length) })}
									</span>
									{#if category.worst && typeof category.worst.value === 'number'}
										<span class="sj-hc-detail">
											{category.worst.check_name}: {formatCheckValue(category.worst.value, category.worst.threshold)}
										</span>
									{/if}
									{#if category.checkedAt}
										<span class="sj-hc-detail">
											{t('admin.system.health.checked_at')}: {formatTimestamp(category.checkedAt)}
										</span>
									{/if}
								{/if}
							</div>
						{/snippet}
					</Card>
				{/each}
			</div>
		{/if}
		{#if healthChecks.length === 0}
			<p class="sj-hc-detail" data-health-state="empty">{t('admin.system.health.empty')}</p>
		{:else}
			<div class="sj-health-grid">
				{#each healthChecks as check, index (check.check_name + ':' + index)}
					<Card>
						{#snippet children()}
							<div
								class="sj-hc"
								data-health-check={check.check_name}
								data-health-checked-at={check.checked_at}
							>
								<div class="sj-hc-row">
									<span class="sj-hc-label">{check.check_name}</span>
									<Badge variant={healthVariant(check.status)} label={check.status} dot={true} />
								</div>
								{#if check.details}
									<span class="sj-hc-detail">{check.details}</span>
								{/if}
								{#if typeof check.value === 'number'}
									<span class="sj-hc-detail">{formatCheckValue(check.value, check.threshold)}</span>
								{/if}
								{#if check.checked_at}
									<span class="sj-hc-detail">{t('admin.system.health.checked_at')}: {formatTimestamp(check.checked_at)}</span>
								{/if}
							</div>
						{/snippet}
					</Card>
				{/each}
			</div>
		{/if}
		{#if healthLoadedAt !== null && !healthError}
			<p class="sj-hint" data-health-loaded-at={healthLoadedAt}>
				{t('admin.system.health.last_success', { time: formatTimestamp(healthLoadedAt) })}
			</p>
		{/if}
	{/if}

	<h2 class="sj-section-head">{t('admin.system.release.title')}</h2>
	<div class="sj-info-row">
		<ServerVersion
			{version}
			failed={versionFailed}
			checking={versionChecking}
			checkedAt={versionCheckedAt}
			dataAt={versionDataAt}
			onRetry={loadVersion}
		/>
		{#if schemaVersion.expected > 0}
			<Badge variant={schemaVersion.up_to_date ? 'success' : 'warning'} label={schemaVersion.up_to_date ? 'Schema: ' + schemaVersion.current + '/' + schemaVersion.expected + ' OK' : 'Schema: ' + schemaVersion.current + '/' + schemaVersion.expected + ' ' + (schemaVersion.expected - schemaVersion.current) + ' pending'} />
		{/if}
	</div>

	<h2 class="sj-section-head">Backups</h2>
	<div class="sj-backup-actions">
		<Button variant="primary" size="sm" onclick={triggerBackup} disabled={backupRunning || !hasPermission($adminPermissions, 'backup.write')}>
			{backupRunning ? 'Backing up...' : 'Backup Now'}
		</Button>
	</div>
	{#if backupStartError}
		{#if backupStartUnconfirmed}
			<div class="sj-alert-danger" role="alert" data-backups-state="start-unconfirmed">
				<p>{backupStartError}</p>
				<Button variant="secondary" size="sm" onclick={refreshUnconfirmedBackup}>Refresh</Button>
			</div>
		{:else}
			<div class="sj-alert-danger" role="alert" data-backups-state="start-failed">
				<p>{backupStartError}</p>
			</div>
		{/if}
	{/if}
	{#if backupsError}
		<div class="sj-alert-danger" role="alert" data-backups-state="error">
			<p>{t('admin.system.backups_load_failed')}</p>
			{#if backupsLoaded && backupsLoadedAt}
				<p>{t('admin.system.backups_last_success', { time: formatTimestamp(backupsLoadedAt) })}</p>
			{/if}
			<Button variant="secondary" size="sm" onclick={retryBackups}>
				{backupTracking ? t('admin.system.backups_check_again') : t('common.retry')}
			</Button>
		</div>
	{/if}

	<Card flush={true}>
		{#snippet children()}
			{#if backupsLoading && !backupsLoaded}
				<p class="sj-loading" role="status" data-backups-state="loading">{t('common.loading')}</p>
			{:else if backupsLoaded && backups.length === 0 && !backupsError}
				<EmptyState title="No backups yet" />
			{:else if backups.length > 0}
				{@const rows = backups.map((b) => ({
					...b,
					_date: formatTimestamp(b.created_at),
					_size: formatBytes(b.blob_total_size)
				})) as unknown as Record<string, unknown>[]}
				<Table columns={BACKUP_COLUMNS} rows={rows}>
					{#snippet cell(row, col)}
						{@const b = row as unknown as BackupRun & { _date: string; _size: string }}
						{#if col.key === 'date'}{b._date}
						{:else if col.key === 'status'}<Badge variant={backupVariant(b.status)} label={b.status} dot={true} />
						{:else if col.key === 'size'}{b._size}
						{:else if col.key === 'actions'}
							<div class="sj-actions">
								<Button
									variant="ghost"
									size="sm"
									aria-label={`Delete backup #${b.id}`}
									data-backup-delete={b.id}
									disabled={!hasPermission($adminPermissions, 'backup.write')}
									onclick={() => deleteBackup(b)}
								>Del</Button>
							</div>
						{/if}
					{/snippet}
				</Table>
			{/if}
		{/snippet}
	</Card>

	<h2 class="sj-section-head">Configuration</h2>
	<div class="sj-config-actions">
		<Button variant="primary" size="sm" onclick={exportConfig}>Export Config</Button>
		<div class="sj-import-field">
			<label class="sj-import-label" for="config-import-file">Import Config</label>
			<input
				id="config-import-file"
				class="sj-file-input sj-import-input"
				type="file"
				accept=".json"
				aria-describedby="config-import-hint"
				disabled={!canManageSystemConfig}
				bind:this={importInput}
				onchange={handleImportFileChange}
			/>
		</div>
	</div>
	<p id="config-import-hint" class="sj-hint">{t('admin.system.import_hint')}</p>
	{#if importSelected && canManageSystemConfig}
		<div
			class="sj-import-confirm"
			role="region"
			aria-label={t('admin.system.import_confirm_title')}
			data-import-confirm
		>
			<p class="sj-import-confirm-title">{t('admin.system.import_confirm_title')}</p>
			<p class="sj-import-result">{t('admin.system.import_selected', { name: importFileName })}</p>
			<p class="sj-hint">{t('admin.system.import_target')}</p>
			<p class="sj-hint">{t('admin.system.import_scope')}</p>
			<div class="sj-import-confirm-actions">
				<Button variant="primary" size="sm" onclick={confirmImport} disabled={importing || !canManageSystemConfig}>
					{importing ? t('admin.system.import_uploading') : t('admin.system.import_confirm')}
				</Button>
				<Button variant="secondary" size="sm" onclick={cancelImport} disabled={importing}>
					{t('common.cancel')}
				</Button>
			</div>
		</div>
	{/if}
	{#if importFeedback}
		<div
			class={importFeedback.tone === 'danger' ? 'sj-alert-danger' : 'sj-import-feedback'}
			role={importFeedback.tone === 'danger' ? 'alert' : 'status'}
			data-import-feedback={importFeedback.tone}
		>
			<p class="sj-import-result">{importFeedback.message}</p>
			{#if importFeedback.detail}
				<p class="sj-hint">{importFeedback.detail}</p>
			{/if}
		</div>
	{/if}

	<h2 class="sj-section-head">Backup Replica</h2>
	<Card>
		{#snippet children()}
			<!-- S19 secret-form hygiene: replica settings are server-managed
			     (BACKUP_REPLICA_* env / config file) and are NOT writable via the
			     admin config API, so these inputs are display-only placeholders —
			     never collectors for a secret that has no save path. -->
			<div class="sj-form-grid">
				<Select label="Provider" disabled={true} options={[{ value: '', label: 'Disabled' }, ...BACKUP_PROVIDER_OPTIONS]} value={replicaProvider} onchange={(e) => replicaProvider = (e.target as HTMLSelectElement).value} />
				<Input label="Endpoint" disabled={true} value={replicaEndpoint} oninput={(e) => replicaEndpoint = (e.target as HTMLInputElement).value} />
				<Input label="Bucket" disabled={true} value={replicaBucket} oninput={(e) => replicaBucket = (e.target as HTMLInputElement).value} />
				<Input label="Access Key" disabled={true} value={replicaAccessKey} oninput={(e) => replicaAccessKey = (e.target as HTMLInputElement).value} />
				<Input label="Secret Key" type="password" disabled={true} value={replicaSecretKey} oninput={(e) => replicaSecretKey = (e.target as HTMLInputElement).value} />
			</div>
			<p class="sj-hint">Configured server-side via BACKUP_REPLICA_PROVIDER / _ENDPOINT / _BUCKET / _ACCESS_KEY / _SECRET_KEY — this console cannot edit them.</p>
		{/snippet}
	</Card>

	<h2 class="sj-section-head">High Availability</h2>
	<Card>
		{#snippet children()}
			<div class="sj-ha-row">
				<span role="status">Status: {haStatus || 'Single Node — No Failover'}</span>
				<Button variant="primary" size="sm" onclick={enableHA} disabled={haDeploying || !canUpgrade}>
					{haRun === 'active' ? 'Deploying...' : 'Enable HA'}
				</Button>
			</div>
		{/snippet}
	</Card>

	<h2 class="sj-section-head">{t('admin.system.network.title')}</h2>
	<Card>
		{#snippet children()}
			{#if networkError}
				<p role="alert">{t('admin.system.network.failed')}</p>
				<Button variant="secondary" size="sm" onclick={loadConfig}>{t('common.retry')}</Button>
			{:else}
				<div class="sj-input-row">
					<Input label={t('admin.system.network.listen')} value={listenAddr} readonly />
					<Input label={t('admin.system.network.http_mode')} value={httpMode} readonly />
				</div>
				<p class="sj-hint">{t('admin.system.network.hint')}</p>
			{/if}
		{/snippet}
	</Card>

	{#if canReadBranding}
		<h2 class="sj-section-head">Branding</h2>
		<Card>
			{#snippet children()}
				{#if brandLoadError}
					<div class="sj-alert-danger" role="alert" data-branding-state="load-failed">
						<p>{brandLoadError}</p>
						<Button variant="secondary" size="sm" onclick={() => void loadBranding()} disabled={brandLoading || brandSaving}>
							{t('common.retry')}
						</Button>
					</div>
				{/if}
				{#if brandError}
					<div class="sj-alert-danger" role="alert" data-branding-state="save-failed">
						<p>{brandError}</p>
					</div>
				{/if}
				{#if brandSavedNotice}
					<p class="sj-import-result" role="status" data-branding-state="saved">{brandSavedNotice}</p>
				{/if}
				<div
					class="sj-form-group"
					data-brand-dirty={brandName !== savedBrandName || brandLogoFile !== null ? 'true' : 'false'}
				>
					<Input label="Brand name" type="text" placeholder="SetJoin" value={brandName} disabled={brandSaving || brandLoading}
						oninput={(e) => { brandSavedNotice = ''; brandName = (e.target as HTMLInputElement).value; }} />
					<p class="sj-hint">Displayed on the login page, toolbar, and app launcher.</p>
				</div>
				<div class="sj-form-group">
					<label class="sj-field-label" for="brand-logo">Logo</label>
					<input class="sj-file-input" id="brand-logo" type="file" accept="image/png,image/svg+xml,image/jpeg"
						bind:this={brandInput} disabled={brandSaving || brandLoading}
						onchange={() => { brandSavedNotice = ''; brandLogoFile = brandInput?.files?.[0] || null; }} />
					<p class="sj-hint">PNG, SVG, or JPEG. Recommended 64x64px.</p>
				</div>
				{#if brandLogoUrl || brandLogoFile}
					<div class="sj-form-group">
						<span class="sj-hint">Preview:</span>
						<div class="sj-brand-preview">
							{#if brandLogoFile}
								<img src={URL.createObjectURL(brandLogoFile)} alt="Logo preview" class="sj-brand-logo" />
							{:else if brandLogoUrl}
								<img src={brandLogoUrl} alt="Logo preview" class="sj-brand-logo" />
							{/if}
							<span>{brandName}</span>
						</div>
					</div>
				{/if}
				<Button variant="primary" size="sm" onclick={saveBranding} disabled={brandLoading || brandSaving || !hasPermission($adminPermissions, 'mail.pipeline')}>
					{brandSaving ? 'Saving...' : 'Save Branding'}
				</Button>
			{/snippet}
		</Card>
	{/if}
</div>

{#if pendingDeleteBackup}
	{@const backupTarget = pendingDeleteBackup}
	<Dialog
		open={true}
		title={t('admin.system.delete_backup_title')}
		onClose={closeDeleteBackup}
	>
		{#snippet children()}
			<p class="sj-dialog-copy">{t('admin.system.delete_backup_body')}</p>
			<p class="sj-dialog-copy" data-delete-target={backupTarget.id}>
				{t('admin.system.backup_target', {
					id: String(backupTarget.id),
					date: formatTimestamp(backupTarget.createdAt),
					size: formatBytes(backupTarget.sizeBytes),
				})}
			</p>
			{#if deleteError}
				<p class="sj-error" role="alert">{deleteError}</p>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={deletingBackup} onclick={closeDeleteBackup}>
				{t('common.cancel')}
			</Button>
			<Button variant="danger" disabled={deletingBackup} onclick={confirmDeleteBackup}>
				{t('admin.system.delete_backup_title')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

{#if haDialogOpen}
	<Dialog open={true} title={t('admin.system.ha_title')} onClose={closeHaDialog}>
		{#snippet children()}
			{#if haReview.length}
				<p>{t('admin.deploy.confirm_body')}</p>
				{#each haReview as host, index (host)}
					<p class="sj-ha-target">{index === 0 ? t('admin.deploy.role_primary') : t('admin.deploy.role_standby')} &middot; {host}</p>
				{/each}
				{#if haCheckError}
					<p role="alert">{haCheckError}</p>
					<a href="/admin/deploy">{t('admin.deploy.wizard')}</a>
				{/if}
			{:else}
				<form class="sj-ha-form" onsubmit={(e) => { e.preventDefault(); void submitHA(); }}>
					<p class="sj-dialog-copy">{t('admin.system.ha_desc')}</p>
					<Input
						label={t('admin.system.ha_primary_ip')}
						mono={true}
						bind:value={haPrimaryIP}
						error={haErrors.primary}
						autocomplete="off"
					/>
					<Input
						label={t('admin.system.ha_standby_ips')}
						mono={true}
						placeholder="10.0.0.2, 10.0.0.3"
						bind:value={haStandbyIPs}
						hint={t('admin.system.ha_standby_hint')}
						error={haErrors.standby}
						autocomplete="off"
					/>
					<Input
						label={t('admin.system.ha_ssh_user')}
						mono={true}
						bind:value={haSshUser}
						error={haErrors.user}
						autocomplete="off"
					/>
					<Input
						type="password"
						label={t('admin.system.ha_ssh_key')}
						mono={true}
						bind:value={haSshKey}
						hint={t('admin.system.ha_ssh_key_hint')}
						error={haErrors.key}
						autocomplete="off"
					/>
				</form>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" onclick={closeHaDialog}>{t('common.cancel')}</Button>
			<Button variant="primary" onclick={submitHA} disabled={haChecking || !canUpgrade}>
				{haChecking ? t('admin.deploy.loading') : haReview.length ? t('admin.deploy.confirm') : t('admin.deploy.confirm_title')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-page { max-width: 980px; }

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

	.sj-section-head {
		margin-top: 20px;
		margin-bottom: 8px;
		font-size: var(--text-lg);
		font-weight: 600;
		color: var(--text-primary);
	}

	.sj-health-grid { display: flex; gap: 12px; flex-wrap: wrap; }
	.sj-hc {
		padding: 8px;
		display: flex;
		flex-direction: column;
		gap: 6px;
		min-width: 140px;
	}
	.sj-hc-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 8px;
	}
	.sj-hc-label {
		font-size: var(--text-xs);
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		font-weight: 600;
	}
	.sj-hc-detail {
		font-size: var(--text-xs);
		color: var(--text-caption);
		font-family: var(--font-mono);
	}
	.sj-health-toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-bottom: var(--space-2);
	}
	.sj-health-toolbar .sj-hc-row { gap: var(--space-2); }
	.sj-loading { color: var(--text-caption); }
	.sj-alert-danger {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
		margin: var(--space-2) 0;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--danger-fg);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.sj-alert-danger p { margin: 0; }
	.sj-error { margin: var(--space-2) 0 0; color: var(--danger-fg); font-size: var(--text-sm); }

	.sj-info-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
		flex-wrap: wrap;
		gap: 8px;
	}

	.sj-backup-actions { display: flex; gap: 8px; margin-bottom: 12px; }
	.sj-actions { display: flex; gap: 4px; }

	.sj-config-actions { display: flex; gap: 8px; align-items: flex-end; flex-wrap: wrap; }
	.sj-import-field {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.sj-import-label { cursor: pointer; font-size: var(--text-sm); font-weight: 500; color: var(--text-primary); }
	.sj-import-input { max-width: 100%; min-height: var(--control-height-sm); }
	.sj-import-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.sj-import-result { font-size: var(--text-sm); color: var(--text-secondary); margin: 8px 0 0; }
	.sj-import-confirm {
		margin: var(--space-3) 0;
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-sunken);
	}
	.sj-import-confirm-title {
		margin: 0 0 var(--space-1);
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-import-confirm-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-top: var(--space-3);
	}
	.sj-import-feedback {
		margin: var(--space-2) 0;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
	}
	.sj-import-feedback .sj-import-result { margin: 0; color: var(--text-primary); }
	.sj-import-feedback .sj-hint { margin: var(--space-1) 0 0; }

	.sj-form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
		gap: 12px;
	}
	.sj-form-group { margin-bottom: 12px; }
	.sj-field-label {
		display: block;
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
		margin-bottom: 4px;
	}
	.sj-input-row { display: flex; gap: 8px; align-items: center; }
	.sj-input-row :global(.sj-field) { flex: 1; min-width: 0; }
	.sj-hint { font-size: var(--text-xs); color: var(--text-caption); margin: 4px 0 0; }
	.sj-file-input { font-size: var(--text-sm); }

	.sj-ha-row {
		display: flex;
		justify-content: space-between;
		align-items: center;
		gap: 8px;
		font-size: var(--text-sm);
	}

	.sj-brand-preview { display: flex; align-items: center; gap: 12px; margin-top: 4px; }
	.sj-brand-logo { max-height: 48px; }

	.sj-dialog-copy { margin: 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-ha-target { overflow-wrap: anywhere; }
	.sj-ha-form { display: flex; flex-direction: column; gap: var(--space-3); }

</style>
