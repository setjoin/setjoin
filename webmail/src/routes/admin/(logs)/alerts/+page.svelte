<svelte:options runes={true} />

<script lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { onDestroy } from 'svelte';
	import {
		Card, Badge, Button,
		EmptyState, ListSkeleton, showToast,
	} from '$lib/components/ui';
	import { adminAlertList, adminAlertAck, adminAlertUnsuppress, type AlertStatus } from '$lib/admin/client';
	import { adminConsoles, adminPermissions, authGeneration, hasPermission } from '$lib/stores/auth';
	import { alertSeverity } from '$lib/admin/audit';
	import { parseError } from '$lib/errors';
	import { locale, localeCode, t } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';

	type MutationKind = 'ack' | 'undo';
	type FailureMode = 'write' | 'reconcile';
	interface RowFailure {
		message: string;
		mode: FailureMode;
	}
	type FetchResult = { ok: true; rows: AlertStatus[] } | { ok: false; message: string };

	let alerts = $state<AlertStatus[]>([]);
	let loading = $state(true);
	let error = $state('');
	const pendingAcks = new SvelteSet<string>();
	const ackErrors = new SvelteMap<string, RowFailure>();
	const pendingUndos = new SvelteSet<string>();
	const undoErrors = new SvelteMap<string, RowFailure>();

	const canRead = $derived($adminConsoles.includes('logs') && hasPermission($adminPermissions, 'audit.read'));
	const canWrite = $derived(canRead && hasPermission($adminPermissions, 'security.write'));

	let session = 0;
	let disposed = false;

	onDestroy(() => {
		disposed = true;
		retire();
	});

	$effect(() => {
		const readable = canRead;
		const auth = $authGeneration;
		if (!readable) {
			retire();
			return;
		}
		const token = ++session;
		void load(token, auth);
		return () => {
			if (token === session) retire();
		};
	});

	function retire() {
		session += 1;
		alerts = [];
		loading = false;
		error = '';
		pendingAcks.clear();
		ackErrors.clear();
		pendingUndos.clear();
		undoErrors.clear();
	}

	function isCurrent(token: number, auth: number): boolean {
		return !disposed && token === session && canRead && $authGeneration === auth;
	}

	async function fetchAlerts(token: number, auth: number): Promise<FetchResult | null> {
		if (!isCurrent(token, auth)) return null;
		try {
			const rows = await adminAlertList();
			return isCurrent(token, auth) ? { ok: true, rows } : null;
		} catch (e) {
			return isCurrent(token, auth) ? { ok: false, message: parseError(e).message } : null;
		}
	}

	async function load(token: number, auth: number) {
		if (!isCurrent(token, auth)) return;
		loading = true;
		error = '';
		const result = await fetchAlerts(token, auth);
		if (result === null || !isCurrent(token, auth)) return;
		loading = false;
		if (result.ok) alerts = result.rows;
		else error = result.message;
	}

	function retryLoad() {
		if (!canRead || loading) return;
		const token = session;
		const auth = $authGeneration;
		if (!isCurrent(token, auth)) return;
		void load(token, auth);
	}

	function pendingFor(kind: MutationKind): SvelteSet<string> {
		return kind === 'ack' ? pendingAcks : pendingUndos;
	}

	function errorsFor(kind: MutationKind): SvelteMap<string, RowFailure> {
		return kind === 'ack' ? ackErrors : undoErrors;
	}

	function confirmedRefreshMessage(kind: MutationKind): string {
		return t(kind === 'ack'
			? 'admin.alerts_view.ack_confirmed_refresh_failed'
			: 'admin.alerts_view.undo_confirmed_refresh_failed');
	}

	function reconciled(kind: MutationKind, rows: AlertStatus[], checkName: string): boolean {
		const row = rows.find((item) => item.checkName === checkName);
		if (!row) return true;
		return kind === 'ack' ? row.suppressed : !row.suppressed;
	}

	async function runAlertAction(kind: MutationKind, checkName: string) {
		const pending = pendingFor(kind);
		const errors = errorsFor(kind);
		const existing = errors.get(checkName);
		if (existing?.mode === 'reconcile') {
			await reconcile(kind, checkName);
			return;
		}
		if (!canRead || !canWrite || pending.has(checkName)) return;
		const token = session;
		const auth = $authGeneration;
		if (!isCurrent(token, auth)) return;
		pending.add(checkName);
		errors.delete(checkName);
		try {
			const recheck = await fetchAlerts(token, auth);
			if (recheck === null || !isCurrent(token, auth)) return;
			if (!recheck.ok) {
				errors.set(checkName, { message: recheck.message, mode: 'write' });
				return;
			}
			alerts = recheck.rows;
			const row = recheck.rows.find((item) => item.checkName === checkName);
			const shouldWrite = kind === 'ack'
				? row !== undefined && !row.suppressed
				: row !== undefined && row.suppressed;
			if (!shouldWrite || !canRead || !canWrite) return;
			if (kind === 'ack') await adminAlertAck(checkName);
			else await adminAlertUnsuppress(checkName);
			if (!isCurrent(token, auth)) return;
			const readback = await fetchAlerts(token, auth);
			if (readback === null || !isCurrent(token, auth)) return;
			if (!readback.ok) {
				errors.set(checkName, { message: confirmedRefreshMessage(kind), mode: 'reconcile' });
				return;
			}
			alerts = readback.rows;
			if (!reconciled(kind, readback.rows, checkName)) {
				errors.set(checkName, { message: confirmedRefreshMessage(kind), mode: 'reconcile' });
				return;
			}
			errors.delete(checkName);
			if (kind === 'ack') showToast(t('admin.alerts_view.acknowledged'));
		} catch (e) {
			if (!isCurrent(token, auth)) return;
			errors.set(checkName, { message: parseError(e).message, mode: 'write' });
		} finally {
			if (isCurrent(token, auth)) pending.delete(checkName);
		}
	}

	async function reconcile(kind: MutationKind, checkName: string) {
		if (!canRead) return;
		const pending = pendingFor(kind);
		const errors = errorsFor(kind);
		if (pending.has(checkName)) return;
		const token = session;
		const auth = $authGeneration;
		if (!isCurrent(token, auth)) return;
		pending.add(checkName);
		try {
			const result = await fetchAlerts(token, auth);
			if (result === null || !isCurrent(token, auth)) return;
			if (result.ok) {
				alerts = result.rows;
				if (reconciled(kind, result.rows, checkName)) {
					errors.delete(checkName);
					return;
				}
			}
			const existing = errors.get(checkName);
			errors.set(checkName, {
				message: existing?.mode === 'reconcile' ? existing.message : confirmedRefreshMessage(kind),
				mode: 'reconcile',
			});
		} catch (e) {
			if (!isCurrent(token, auth)) return;
			const existing = errors.get(checkName);
			errors.set(checkName, {
				message: existing?.mode === 'reconcile' ? existing.message : parseError(e).message,
				mode: 'reconcile',
			});
		} finally {
			if (isCurrent(token, auth)) pending.delete(checkName);
		}
	}

	function deriveText(a: AlertStatus): string {
		const parts = [a.checkName];
		if (a.lastError) parts.push(a.lastError);
		if (a.consecutive > 1) parts.push(`${a.consecutive} ${t('admin.alerts_view.consecutive_failures')}`);
		return parts.join(' — ');
	}

	function deriveSeverityLabel(a: AlertStatus): string {
		if (a.suppressed) return t('admin.alerts_view.status.suppressed');
		if (a.consecutive >= 3) return t('admin.alerts_view.status.firing');
		if (a.consecutive >= 1) return t('admin.alerts_view.status.warning');
		return t('admin.alerts_view.status.ok');
	}

	function checkTime(a: AlertStatus): string {
		void $locale;
		const unknown = t('admin.alerts_view.unknown_time');
		const raw = a.lastChecked?.trim();
		if (!raw) return unknown;
		const date = Date.parse(raw);
		if (Number.isNaN(date)) return unknown;
		return new Intl.DateTimeFormat(localeCode(), {
			year: 'numeric',
			month: 'short',
			day: 'numeric',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hour12: false,
			timeZoneName: 'short',
		}).format(date);
	}

	function isFiring(a: AlertStatus): boolean {
		return !a.suppressed;
	}
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>{t('admin.sidebar.alerts')}</h1>
		<p class="page-desc">{t('admin.alerts_view.scope')}</p>
	</div>
</header>

{#if canRead}
	{#if loading}
		<ListSkeleton rows={5} variant="list" label={t('loading.admin')} />
	{:else if error}
		<div class="alerts-error">
			<Icon name="BellRing" size={24} strokeWidth={1.75} />
			<div>{error}</div>
			<Button variant="secondary" size="sm" onclick={retryLoad}>{t('common.retry')}</Button>
		</div>
	{:else if alerts.length === 0}
		<EmptyState title={t('admin.alerts_view.empty')} watermark={true} />
	{:else}
		<Card flush={true}>
			{#each alerts as a (a.checkName)}
				{@const variant = alertSeverity(a.consecutive, a.suppressed)}
				{@const ackFailure = ackErrors.get(a.checkName)}
				{@const undoFailure = undoErrors.get(a.checkName)}
				<div class="alert-row" class:alert-row--firing={isFiring(a)}>
					<Badge variant={variant} dot={true} label={deriveSeverityLabel(a)} />
					<span class="alert-text">{deriveText(a)}</span>
					<span class="alert-time">{checkTime(a)}</span>
					{#if a.suppressed}
						<Button
							variant="ghost"
							size="sm"
							disabled={pendingUndos.has(a.checkName) || (!canWrite && undoFailure?.mode !== 'reconcile')}
							onclick={() => runAlertAction('undo', a.checkName)}
						>
							{undoFailure ? t('common.retry') : t('admin.alerts_view.undo')}
						</Button>
					{:else}
						<Button
							variant="ghost"
							size="sm"
							disabled={pendingAcks.has(a.checkName) || (!canWrite && ackFailure?.mode !== 'reconcile')}
							onclick={() => runAlertAction('ack', a.checkName)}
						>
							{ackFailure ? t('common.retry') : t('admin.alerts_view.acknowledge')}
						</Button>
					{/if}
					{#if ackFailure}
						<div class="alert-ack-error" role="alert">{ackFailure.message}</div>
					{:else if undoFailure}
						<div class="alert-ack-error" role="alert">{undoFailure.message}</div>
					{/if}
				</div>
			{/each}
		</Card>
	{/if}
{:else}
	<EmptyState title={t('admin.alerts_view.access_required')} watermark={true} />
{/if}

<style>
	.page-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 16px;
		margin-bottom: 16px;
		flex-wrap: wrap;
	}

	.page-header-left {
		flex: 1;
		min-width: 0;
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

	.alert-row {
		display: flex;
		align-items: center;
		gap: 10px;
		padding: 10px 16px;
		border-bottom: 1px solid var(--border-subtle);
		flex-wrap: wrap;
	}

	.alert-row:last-child {
		border-bottom: none;
	}

	.alert-text {
		flex: 1;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		line-height: var(--leading-normal);
		min-width: 160px;
	}

	.alert-time {
		font-family: var(--font-mono);
		font-size: var(--text-2xs);
		color: var(--text-primary);
		white-space: nowrap;
	}

	.alert-ack-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		flex-basis: 100%;
		min-width: 0;
		overflow-wrap: anywhere;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--danger-fg);
		line-height: var(--leading-normal);
	}

	.alerts-error {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: 12px;
		padding: 48px 16px;
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		text-align: center;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.alert-row :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}
</style>
