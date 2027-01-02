<svelte:options runes={true} />

<script lang="ts">
	// P6 Task 16 — the audit console: filters, session-timeline grouping over
	// per-access rows (§9.3 — grouping is UI-only, drive_audit_query always
	// returns the raw list, see auditSessions.ts), a raw-table toggle, CSV
	// export, alarm-rule CRUD, and live "DriveAlarm" popups for admins.
	import { onMount, untrack } from 'svelte';
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import * as api from '$lib/drive/api';
	import { type DriveAuditRow, type DriveAuditAlarm, type AuditQueryParams } from '$lib/drive/api';
	import { formatDateTime } from '$lib/i18n';
	import { groupSessions, type AuditSession } from '$lib/drive/auditSessions';
	import { subscribeEvent } from '$lib/jmap/websocket';
	import { driveErrorMessage, isUnknownOutcomeError } from '$lib/drive/errors';
	import {
		Card,
		Button,
		Input,
		Select,
		Switch,
		Table,
		type TableColumn,
		EmptyState,
		Spinner,
		Dialog,
		showToast,
	} from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';

	let {
		spaceId,
		canManage,
	}: {
		spaceId: number;
		canManage: boolean;
	} = $props();

	// The closed §9.3 event catalog (Task 8: fetched from GET /api/drive/audit-actions,
	// which mirrors drive_audit_actions() server-side — the same closed-set posture,
	// now with one source of truth instead of a hand-copied literal).
	let auditActions = $state<string[]>([]);
	let mounted = true;
	onMount(() => {
		void api.getAuditActions().then((a) => {
			if (!mounted) return;
			auditActions = a;
			if (!alarmPattern) alarmPattern = a[0] ?? '';
		}).catch((e) => { if (mounted) error = driveErrorMessage(e); });
		return () => { mounted = false; };
	});

	// ── filters + query ───────────────────────────────────────────────────
	let filterActor = $state('');
	let filterAction = $state('');
	let filterFrom = $state('');
	let filterTo = $state('');
	let filterQ = $state('');

	let items = $state<DriveAuditRow[]>([]);
	let hasMore = $state(false);
	let loading = $state(false);
	let error = $state('');
	let rawView = $state(false);
	let auditRequestSeq = 0;
	let alarmsRequestSeq = 0;
	let feedRequestSeq = 0;
	let appliedParams: AuditQueryParams | null = null;

	function currentParams(): AuditQueryParams {
		return {
			spaceId,
			actor: filterActor ? Number(filterActor) : null,
			action: filterAction || null,
			from: filterFrom ? new SvelteDate(filterFrom).toISOString() : null,
			to: filterTo ? new SvelteDate(filterTo).toISOString() : null,
			q: filterQ || null,
			max: 50,
			beforeId: null,
		};
	}

	async function loadAudit(reset: boolean) {
		if (!reset && (loading || !hasMore || !items.length || !appliedParams)) return;
		const targetSpaceId = spaceId;
		const requestId = ++auditRequestSeq;
		loading = true;
		try {
			// A cursor belongs to the applied query, even while the filters are being edited.
			const params = reset || !appliedParams ? currentParams()
				: { ...appliedParams, beforeId: items[items.length - 1].id };
			const res = await api.queryAudit(params);
			if (requestId !== auditRequestSeq || spaceId !== targetSpaceId) return;
			if (reset) appliedParams = params;
			items = reset ? res.items : [...items, ...res.items];
			hasMore = res.hasMore;
			error = '';
		} catch (e) {
			if (requestId !== auditRequestSeq || spaceId !== targetSpaceId) return;
			if (reset) {
				appliedParams = null;
				items = [];
				hasMore = false;
			}
			error = driveErrorMessage(e);
		} finally {
			if (requestId === auditRequestSeq) loading = false;
		}
	}

	let prevKey: number | undefined;
	$effect(() => {
		if (spaceId === prevKey) return;
		prevKey = spaceId;
		untrack(() => {
			auditRequestSeq += 1;
			alarmsRequestSeq += 1;
			feedRequestSeq += 1;
			filterActor = '';
			filterAction = '';
			filterFrom = '';
			filterTo = '';
			filterQ = '';
			rawView = false;
			items = [];
			hasMore = false;
			error = '';
			expanded.clear();
			appliedParams = null;
			liveAnnouncement = '';
			alarms = [];
			firedFeed = [];
			showAlarmDialog = false;
			alarmSaving = false;
			deleteTarget = null;
			void loadAudit(true);
			void loadAlarms();
			void loadFiredFeed();
		});
	});

	const sessions = $derived(rawView ? [] : groupSessions(items));
	const expanded = new SvelteSet<string>();
	function sessionKey(s: AuditSession, i: number): string {
		return `${s.userId ?? 'system'}:${s.start}:${i}`;
	}
	function toggleExpanded(key: string) {
		if (expanded.has(key)) expanded.delete(key);
		else expanded.add(key);
	}

	const RAW_COLUMNS: TableColumn[] = [
		{ key: 'occurredAt', label: t('drive.audit.filter.time') },
		{ key: 'userEmail', label: t('drive.audit.filter.actor') },
		{ key: 'action', label: t('drive.audit.filter.action') },
		{ key: 'ip', label: 'IP' },
		{ key: 'notes', label: t('drive.audit.filter.notes') },
	];
	function rawRows(rows: DriveAuditRow[]) {
		return rows.map((r) => ({ ...r })) as unknown as Record<string, unknown>[];
	}

	const csvUrl = $derived(api.auditCsvUrl(currentParams()));

	// ── alarm rules ───────────────────────────────────────────────────────
	let alarms = $state<DriveAuditAlarm[]>([]);
	let alarmsLoading = $state(false);
	const updatingAlarms = new SvelteSet<number>();
	let firedFeed = $state<DriveAuditRow[]>([]);

	async function loadAlarms(unknownOutcome = false) {
		const targetSpaceId = spaceId;
		const requestId = ++alarmsRequestSeq;
		updatingAlarms.clear();
		alarmsLoading = true;
		try {
			const nextAlarms = await api.listAuditAlarms();
			if (requestId !== alarmsRequestSeq || spaceId !== targetSpaceId) return;
			alarms = nextAlarms;
			if (unknownOutcome && !error) error = t('drive.errors.unknownOutcome');
		} catch (e) {
			if (requestId !== alarmsRequestSeq || spaceId !== targetSpaceId) return;
			alarms = [];
			error = driveErrorMessage(e);
		} finally {
			if (requestId === alarmsRequestSeq) alarmsLoading = false;
		}
	}

	async function loadFiredFeed() {
		const targetSpaceId = spaceId;
		const requestId = ++feedRequestSeq;
		try {
			const res = await api.queryAudit({ spaceId: targetSpaceId, action: 'alarm.fire', max: 20 });
			if (requestId !== feedRequestSeq || spaceId !== targetSpaceId) return;
			firedFeed = res.items;
		} catch {
			/* the fired-alarm feed is a convenience read — a failure here doesn't block the console */
		}
	}

	async function toggleAlarmEnabled(alarm: DriveAuditAlarm) {
		if (!canManage || alarmSaving || updatingAlarms.has(alarm.id)) return;
		const targetSpaceId = spaceId;
		const generation = alarmsRequestSeq;
		const previous = alarm.enabled;
		updatingAlarms.add(alarm.id);
		alarm.enabled = !previous;
		try {
			await api.updateAuditAlarm(alarm.id, { enabled: alarm.enabled });
		} catch (e) {
			if (generation === alarmsRequestSeq && spaceId === targetSpaceId) {
				alarm.enabled = previous;
				error = driveErrorMessage(e);
			}
		} finally {
			if (generation === alarmsRequestSeq) updatingAlarms.delete(alarm.id);
		}
	}

	let showAlarmDialog = $state(false);
	let alarmPattern = $state('');
	let alarmWildcard = $state(false);
	let alarmScopeAll = $state(false);
	let alarmThreshold = $state('5');
	let alarmWindow = $state('10');
	let alarmSaving = $state(false);
	const alarmBusy = $derived(alarmSaving || updatingAlarms.size > 0);
	let deleteTarget = $state<DriveAuditAlarm | null>(null);
	const alarmValid = $derived(canManage && auditActions.includes(alarmPattern) && alarmPattern !== '' &&
		[Number(alarmThreshold), Number(alarmWindow)].every((n) => Number.isSafeInteger(n) && n > 0));

	let prevCanManage: boolean | undefined;
	$effect(() => {
		if (canManage === prevCanManage) return;
		prevCanManage = canManage;
		if (!canManage) {
			showAlarmDialog = false;
			deleteTarget = null;
		}
	});

	function openCreateAlarm() {
		alarmPattern = auditActions[0] ?? '';
		alarmWildcard = false;
		alarmScopeAll = false;
		alarmThreshold = '5';
		alarmWindow = '10';
		showAlarmDialog = true;
	}

	async function submitAlarm() {
		if (!showAlarmDialog || alarmBusy || !alarmValid) return;
		const targetSpaceId = spaceId;
		const generation = alarmsRequestSeq;
		let refresh = false;
		alarmSaving = true;
		try {
			await api.createAuditAlarm({
				spaceId: alarmScopeAll ? null : targetSpaceId,
				actionPattern: alarmWildcard ? `${alarmPattern}*` : alarmPattern,
				threshold: Number(alarmThreshold),
				windowMinutes: Number(alarmWindow),
			});
			if (generation === alarmsRequestSeq && spaceId === targetSpaceId) {
				showAlarmDialog = false;
				refresh = true;
			}
		} catch (e) {
			if (generation === alarmsRequestSeq && spaceId === targetSpaceId) {
				error = driveErrorMessage(e);
			}
		} finally {
			if (generation === alarmsRequestSeq) alarmSaving = false;
		}
		if (refresh && generation === alarmsRequestSeq && spaceId === targetSpaceId) {
			await loadAlarms();
		}
	}

	async function confirmDeleteAlarm() {
		const target = deleteTarget;
		if (!canManage || alarmBusy || !target || !alarms.some((a) => a.id === target.id)) {
			deleteTarget = null;
			return;
		}
		const targetSpaceId = spaceId;
		const generation = alarmsRequestSeq;
		let unknownOutcome = false;
		deleteTarget = null;
		alarmSaving = true;
		try {
			await api.deleteAuditAlarm(target.id);
			if (generation === alarmsRequestSeq && spaceId === targetSpaceId) {
				alarms = alarms.filter((a) => a.id !== target.id);
			}
		} catch (e) {
			if (generation === alarmsRequestSeq && spaceId === targetSpaceId) {
				if (isUnknownOutcomeError(e)) {
					unknownOutcome = true;
				} else {
					error = driveErrorMessage(e);
				}
			}
		} finally {
			if (generation === alarmsRequestSeq) alarmSaving = false;
		}
		if (unknownOutcome) await loadAlarms(true);
	}

	// ── live "DriveAlarm" popups (admin-only — the WS channel itself is
	// server-gated to drive.view/drive.manage sessions; this component only
	// mounts under the same gate its parent page already applies) ──────────
	let liveAnnouncement = $state('');
	$effect(() => {
		if (!canManage) return;
		const targetSpaceId = spaceId;
		const unsubscribe = subscribeEvent<{ ruleId?: number; spaceId?: number | null; pattern?: string; hits?: number }>('DriveAlarm', (event) => {
			if (event.spaceId !== undefined && event.spaceId !== null && event.spaceId !== targetSpaceId) return;
			const text = t('drive.audit.alarmToast', { pattern: event.pattern ?? '', hits: String(event.hits ?? '') });
			liveAnnouncement = text;
			showToast(text, {
				actionLabel: t('drive.audit.title'),
				onAction: () => {
					if (spaceId !== targetSpaceId) return;
					filterAction = 'alarm.fire';
					void loadAudit(true);
				},
			});
			void loadFiredFeed();
		});
		return unsubscribe;
	});
</script>

<div aria-live="polite" role="status" class="sr-only">{liveAnnouncement}</div>

<Card flush={true}>
	<div class="aap">
		<h2 class="aap__title">{t('drive.audit.title')}</h2>

		{#if error}
			<p class="aap__error" role="alert">{error}</p>
		{/if}

		<div class="aap__filters">
			<Input label={t('drive.audit.filter.actor')} placeholder="12345" inputmode="numeric" bind:value={filterActor} />
			<Select
				label={t('drive.audit.filter.action')}
				bind:value={filterAction}
				options={[{ value: '', label: t('drive.audit.filter.action') }, ...auditActions.map((a) => ({ value: a, label: a }))]}
			/>
			<div class="aap__field">
				<label class="aap__field-label" for="aap-from">{t('drive.audit.filter.from')}</label>
				<input id="aap-from" class="aap__native-input" type="datetime-local" bind:value={filterFrom} />
			</div>
			<div class="aap__field">
				<label class="aap__field-label" for="aap-to">{t('drive.audit.filter.to')}</label>
				<input id="aap-to" class="aap__native-input" type="datetime-local" bind:value={filterTo} />
			</div>
			<Input label={t('drive.audit.filter.keyword')} bind:value={filterQ} />
			<Button variant="primary" size="sm" onclick={() => loadAudit(true)}>{t('drive.audit.filter.action')}</Button>
		</div>

		<div class="aap__toolbar">
			<div class="aap__view-toggle" role="group" aria-label={t('drive.audit.timeline')}>
				<button type="button" class="aap__view-btn" aria-pressed={!rawView} onclick={() => (rawView = false)}>
					{t('drive.audit.timeline')}
				</button>
				<button type="button" class="aap__view-btn" aria-pressed={rawView} onclick={() => (rawView = true)}>
					{t('drive.audit.raw')}
				</button>
			</div>
			<a class="sj-btn-link" href={csvUrl} download>
				<Button variant="secondary" size="sm">
					<Icon name="Download" size={14} />
					{t('drive.audit.exportCsv')}
				</Button>
			</a>
		</div>

		{#if loading && items.length === 0}
			<div class="aap__loading"><Spinner /></div>
		{:else if items.length === 0}
			<EmptyState title={t('drive.audit.empty')} />
		{:else if rawView}
			<Table columns={RAW_COLUMNS} rows={rawRows(items)}>
				{#snippet cell(row, col)}
					{@const r = row as unknown as DriveAuditRow}
					{#if col.key === 'occurredAt'}
						{formatDateTime(r.occurredAt)}
					{:else if col.key === 'notes'}
						{r.notes || '—'}
					{:else}
						{String(row[col.key] ?? '')}
					{/if}
				{/snippet}
			</Table>
		{:else}
			<ul class="aap__sessions">
				{#each sessions as s, i (sessionKey(s, i))}
					{@const key = sessionKey(s, i)}
					{@const isOpen = expanded.has(key)}
					<li>
						<button
							type="button"
							class="aap__session-btn"
							aria-expanded={isOpen}
							aria-controls="aap-session-{key}"
							onclick={() => toggleExpanded(key)}
						>
							<Icon name={isOpen ? 'ChevronDown' : 'ChevronRight'} size={14} />
							{t('drive.audit.sessionSummary', {
								user: s.userEmail,
								start: formatDateTime(s.start),
								end: formatDateTime(s.end),
								n: String(s.count),
							})}
						</button>
						{#if isOpen}
							<div id="aap-session-{key}">
								<Table columns={RAW_COLUMNS} rows={rawRows(s.rows)}>
									{#snippet cell(row, col)}
										{@const r = row as unknown as DriveAuditRow}
										{#if col.key === 'occurredAt'}
											{formatDateTime(r.occurredAt)}
										{:else if col.key === 'notes'}
											{r.notes || '—'}
										{:else}
											{String(row[col.key] ?? '')}
										{/if}
									{/snippet}
								</Table>
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}

		{#if hasMore}
			<Button variant="ghost" size="sm" disabled={loading} onclick={() => loadAudit(false)}>{t('drive.audit.filter.loadMore')}</Button>
		{/if}
	</div>
</Card>

<Card flush={true}>
	<div class="aap">
		<div class="aap__toolbar">
			<h2 class="aap__title">{t('drive.audit.alarms.title')}</h2>
			{#if canManage}
				<Button variant="primary" size="sm" disabled={alarmBusy} onclick={openCreateAlarm}>{t('drive.audit.alarms.create')}</Button>
			{/if}
		</div>

		{#if alarmsLoading}
			<div class="aap__loading"><Spinner /></div>
		{:else if alarms.length === 0}
			<EmptyState title={t('drive.audit.empty')} />
		{:else}
			<ul class="aap__alarm-list">
				{#each alarms as alarm (alarm.id)}
					<li class="aap__alarm-row">
						<code class="aap__alarm-pattern">{alarm.actionPattern}</code>
						<span class="aap__alarm-meta">
							{alarm.spaceId === null ? t('drive.search.scope.all') : t('drive.audit.alarms.threshold')}
						</span>
						<span class="aap__alarm-meta">{t('drive.audit.alarms.threshold')}: {alarm.threshold}</span>
						<span class="aap__alarm-meta">{t('drive.audit.alarms.window')}: {alarm.windowMinutes}m</span>
						<Switch
							checked={alarm.enabled}
							disabled={!canManage || alarmSaving || updatingAlarms.has(alarm.id)}
							label={t('drive.audit.alarms.enabled')}
							onchange={() => toggleAlarmEnabled(alarm)}
						/>
						{#if canManage}
							<Button variant="ghost" size="sm" disabled={alarmBusy} onclick={() => (deleteTarget = alarm)}>
								{t('drive.audit.alarms.delete')}
							</Button>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}

		<h3 class="aap__subtitle">{t('drive.audit.alarms.fired')}</h3>
		{#if firedFeed.length === 0}
			<EmptyState title={t('drive.audit.empty')} />
		{:else}
			<ul class="aap__fired-list">
				{#each firedFeed as f (f.id)}
					<li class="aap__fired-row">
						<Icon name="AlertTriangle" size={13} />
						<span>{formatDateTime(f.occurredAt)}</span>
						<span>{f.notes || '—'}</span>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</Card>

<Dialog open={showAlarmDialog} title={t('drive.audit.alarms.create')} onClose={() => (showAlarmDialog = false)}>
	<div class="aap__alarm-form">
		<Select label={t('drive.audit.alarms.pattern')} bind:value={alarmPattern} options={auditActions.map((a) => ({ value: a, label: a }))} />
		<label class="aap__checkbox">
			<input type="checkbox" bind:checked={alarmWildcard} />
			{t('drive.audit.alarms.pattern')} *
		</label>
		<label class="aap__checkbox">
			<input type="checkbox" bind:checked={alarmScopeAll} />
			{t('drive.search.scope.all')}
		</label>
		<Input label={t('drive.audit.alarms.threshold')} type="number" min="1" bind:value={alarmThreshold} />
		<Input label={t('drive.audit.alarms.window')} type="number" min="1" bind:value={alarmWindow} />
	</div>
	{#snippet footer()}
		<Button variant="primary" disabled={alarmBusy || !alarmValid} onclick={submitAlarm}>{t('drive.audit.alarms.create')}</Button>
		<Button variant="secondary" onclick={() => (showAlarmDialog = false)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<Dialog open={deleteTarget !== null} title={t('drive.audit.alarms.delete')} onClose={() => (deleteTarget = null)}>
	<p>{t('drive.audit.alarms.confirmDelete', { pattern: deleteTarget?.actionPattern ?? '' })}</p>
	{#snippet footer()}
		<Button variant="danger" onclick={confirmDeleteAlarm}>{t('drive.audit.alarms.delete')}</Button>
		<Button variant="secondary" onclick={() => (deleteTarget = null)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<style>
	.aap {
		padding: var(--space-3);
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.aap__title {
		font-size: var(--text-md);
		font-weight: 600;
		margin: 0;
	}
	.aap__subtitle {
		font-size: var(--text-sm);
		font-weight: 600;
		margin: var(--space-2) 0 0;
	}
	.aap__error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
		margin: 0;
	}
	.aap__filters {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: var(--space-2);
	}
	.aap__field {
		display: flex;
		flex-direction: column;
		gap: 5px;
	}
	.aap__field-label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.aap__native-input {
		height: 32px;
		padding: 0 var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-family: var(--font-sans);
	}
	.aap__native-input:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.aap__toolbar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	.aap__view-toggle {
		display: inline-flex;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		overflow: hidden;
	}
	.aap__view-btn {
		padding: 4px 12px;
		font-size: var(--text-sm);
		background: var(--surface-card);
		color: var(--text-secondary);
		border: none;
		cursor: pointer;
	}
	.aap__view-btn[aria-pressed='true'] {
		background: var(--accent);
		color: var(--text-on-accent);
	}
	.sj-btn-link {
		text-decoration: none;
	}
	.aap__loading {
		display: flex;
		justify-content: center;
		padding: var(--space-6);
	}
	.aap__sessions {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.aap__session-btn {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		padding: var(--space-2);
		border: none;
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		cursor: pointer;
		text-align: left;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.aap__session-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.aap__alarm-list,
	.aap__fired-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.aap__alarm-row {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.aap__alarm-pattern {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		background: var(--surface-sunken);
		border-radius: var(--radius-xs);
		padding: 1px 5px;
	}
	.aap__alarm-meta {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.aap__fired-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-size: var(--text-xs);
		color: var(--text-caption);
		padding: var(--space-1) var(--space-2);
	}
	.aap__alarm-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.aap__checkbox {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: var(--text-sm);
	}
	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}
</style>
