<svelte:options runes={true} />

<script lang="ts">
	import { onMount, onDestroy, tick } from 'svelte';
	import {
		adminTraceSearch,
		adminTraceExport,
		adminTraceTimeline,
		type TraceRecord,
		type TraceTimeline,
	} from '$lib/admin/client';
	import { Card, Badge, Button, Input, Select, EmptyState, Spinner, Pagination } from '$lib/components/ui';
	import DeliveryTimelineDetail from './DeliveryTimelineDetail.svelte';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { adminConsoles, adminPermissions, authGeneration } from '$lib/stores/auth';
	import { jmapSession } from '$lib/stores/session';
	import { locale, t } from '$lib/i18n';
	import {
		TRACE_EVENTS,
		formatTraceDateTime,
		traceEventLabel,
		traceEventVariant,
	} from '$lib/admin/traceFormat';

	type TraceExportFilters = Parameters<typeof adminTraceExport>[0];
	type TraceSearchParams = Parameters<typeof adminTraceSearch>[0];

	type DraftFilters = {
		from: string;
		to: string;
		subject: string;
		event: string;
		dateFrom: string;
		dateTo: string;
	};

	type ResultState = {
		records: TraceRecord[];
		total: number;
		limit: number;
		offset: number;
		filters: TraceExportFilters;
		generation: number;
	};

	const DEFAULT_LIMIT = 50;
	const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
	const eventOptions = $derived([
		{ value: '', label: t('admin.trace_review.event_all') },
		...TRACE_EVENTS.map((value) => ({ value, label: traceEventLabel(value) })),
	]);
	const columnLabels = $derived({
		time: t('admin.trace_review.col_time'),
		event: t('admin.trace_review.event_label'),
		from: t('admin.trace_review.from_label'),
		to: t('admin.trace_review.to_label'),
		messageId: t('admin.trace_review.message_id'),
		details: t('admin.trace_review.col_details'),
	});

	function fmtDate(iso: string): string {
		void $locale;
		return formatTraceDateTime(iso);
	}

	function emptyDraft(): DraftFilters {
		return { from: '', to: '', subject: '', event: '', dateFrom: '', dateTo: '' };
	}

	function snapshotFilters(source: DraftFilters | TraceExportFilters): TraceExportFilters {
		return {
			from: source.from ?? '',
			to: source.to ?? '',
			subject: source.subject ?? '',
			event: source.event ?? '',
			dateFrom: source.dateFrom ?? '',
			dateTo: source.dateTo ?? '',
		};
	}

	function sameFilters(a: TraceExportFilters, b: DraftFilters): boolean {
		return (a.from ?? '') === b.from &&
			(a.to ?? '') === b.to &&
			(a.subject ?? '') === b.subject &&
			(a.event ?? '') === b.event &&
			(a.dateFrom ?? '') === b.dateFrom &&
			(a.dateTo ?? '') === b.dateTo;
	}

	function dateStamp(): string {
		const now = new Date();
		const month = String(now.getMonth() + 1).padStart(2, '0');
		const day = String(now.getDate()).padStart(2, '0');
		return `${now.getFullYear()}-${month}-${day}`;
	}

	function detailsSummary(details: unknown): string {
		if (details === null || details === undefined || details === '') return '—';
		if (typeof details === 'string') return details;
		try {
			const text = JSON.stringify(details);
			return text === undefined ? '—' : text.slice(0, 60);
		} catch {
			return '—';
		}
	}

	function formatScope(committed: TraceExportFilters): string {
		const part = (label: string, value: string | undefined): string => {
			const text = value ?? '';
			return `${label}: ${text === '' ? t('admin.trace_review.any') : text}`;
		};
		return [
			part(t('admin.trace_review.from_label'), committed.from),
			part(t('admin.trace_review.to_label'), committed.to),
			part(t('admin.trace_review.subject_label'), committed.subject),
			part(t('admin.trace_review.event_label'), committed.event ? traceEventLabel(committed.event) : ''),
			part(t('admin.trace_review.date_from'), committed.dateFrom),
			part(t('admin.trace_review.date_to'), committed.dateTo),
		].join(' · ');
	}

	function validateFilters(source: DraftFilters): string {
		const fromText = source.dateFrom.trim();
		const toText = source.dateTo.trim();
		let fromMs: number | null = null;
		let toMs: number | null = null;
		if (fromText !== '') {
			fromMs = Date.parse(fromText);
			if (!Number.isFinite(fromMs)) return t('admin.trace_review.invalid_instant');
		}
		if (toText !== '') {
			toMs = Date.parse(toText);
			if (!Number.isFinite(toMs)) return t('admin.trace_review.invalid_instant');
		}
		if (fromMs !== null && toMs !== null && fromMs > toMs) return t('admin.trace_review.invalid_order');
		return '';
	}

	function hasAddressableMessageId(messageId: string | null | undefined): messageId is string {
		return typeof messageId === 'string' && messageId.trim() !== '';
	}

	function rowKey(record: TraceRecord, index: number, generation: number): string {
		return `${generation}:${record.id}:${index}`;
	}

	let filters = $state<DraftFilters>(emptyDraft());
	let result = $state<ResultState | null>(null);
	let searchLoading = $state(false);
	let searchError = $state('');
	let validationError = $state('');
	let exportError = $state('');
	let exporting = $state(false);
	let pageSize = $state(DEFAULT_LIMIT);

	let selectedRowKey = $state<string | null>(null);
	let selectedMessageId = $state<string | null>(null);
	let timelineData = $state<TraceTimeline | null>(null);
	let timelineLoading = $state(false);
	let timelineError = $state('');

	let searchSeq = 0;
	let exportSeq = 0;
	let timelineSeq = 0;
	let resultGeneration = 0;
	let activeTrigger: HTMLButtonElement | null = null;

	let hasMailConsole = $derived($adminConsoles.includes('mail'));
	let hasExportPermission = $derived($adminPermissions.includes('mail.export'));
	let canExport = $derived(hasMailConsole && hasExportPermission);
	let sessionIdentity = $derived(`${$authGeneration}:${$jmapSession?.username ?? ''}`);
	let filtersDirty = $derived(result === null ? true : !sameFilters(result.filters, filters));
	let exportDisabled = $derived(!canExport || result === null || searchLoading || exporting || filtersDirty);
	let page = $derived(result ? Math.floor(result.offset / result.limit) + 1 : 1);

	function resetTimelineSelection(): void {
		timelineSeq += 1;
		selectedRowKey = null;
		selectedMessageId = null;
		timelineData = null;
		timelineLoading = false;
		timelineError = '';
	}

	function resetAllData(): void {
		searchSeq += 1;
		exportSeq += 1;
		searchLoading = false;
		exporting = false;
		result = null;
		filters = emptyDraft();
		searchError = '';
		validationError = '';
		exportError = '';
		pageSize = DEFAULT_LIMIT;
		resetTimelineSelection();
		activeTrigger = null;
	}

	let lastSessionIdentity: string | null = null;
	$effect(() => {
		const identity = sessionIdentity;
		if (lastSessionIdentity !== null && lastSessionIdentity !== identity) {
			resetAllData();
		}
		lastSessionIdentity = identity;
	});

	let hadMailConsole = false;
	$effect(() => {
		if (!hasMailConsole) {
			if (hadMailConsole) resetAllData();
			hadMailConsole = false;
			return;
		}
		hadMailConsole = true;
	});

	let hadExportAccess = false;
	$effect(() => {
		if (!canExport) {
			if (hadExportAccess) {
				exportSeq += 1;
				exporting = false;
				exportError = '';
			}
			hadExportAccess = false;
			return;
		}
		hadExportAccess = true;
	});

	async function runSearch(nextFilters: TraceExportFilters, requestLimit: number, requestOffset: number): Promise<void> {
		if (!hasMailConsole) return;
		const token = ++searchSeq;
		const sessionAtStart = sessionIdentity;
		searchLoading = true;
		searchError = '';
		validationError = '';
		exportError = '';
		exportSeq += 1;
		exporting = false;
		resetTimelineSelection();
		try {
			const params: TraceSearchParams = { ...nextFilters, limit: requestLimit, offset: requestOffset };
			const res = await adminTraceSearch(params);
			if (token !== searchSeq) return;
			if (!hasMailConsole || sessionAtStart !== sessionIdentity) return;
			resultGeneration += 1;
			result = {
				records: res.records,
				total: res.total,
				limit: requestLimit,
				offset: requestOffset,
				filters: nextFilters,
				generation: resultGeneration,
			};
			pageSize = requestLimit;
			resetTimelineSelection();
		} catch (e) {
			if (token !== searchSeq) return;
			if (!hasMailConsole || sessionAtStart !== sessionIdentity) return;
			searchError = e instanceof Error ? e.message : String(e);
		} finally {
			if (token === searchSeq && hasMailConsole && sessionAtStart === sessionIdentity) {
				searchLoading = false;
			}
		}
	}

	function updateDraft<K extends keyof DraftFilters>(key: K, value: DraftFilters[K]): void {
		if (filters[key] === value) return;
		filters[key] = value;
		onDraftChanged();
	}

	function onDraftChanged(): void {
		validationError = '';
		exportError = '';
		exportSeq += 1;
		if (exporting) exporting = false;
		resetTimelineSelection();
	}

	function handleSearch(): void {
		if (!hasMailConsole) return;
		const validation = validateFilters(filters);
		if (validation !== '') {
			validationError = validation;
			searchSeq += 1;
			searchLoading = false;
			exportSeq += 1;
			exporting = false;
			return;
		}
		const next = snapshotFilters(filters);
		void runSearch(next, pageSize, 0);
	}

	function handlePageChange(nextPage: number): void {
		if (!hasMailConsole || result === null) return;
		const nextOffset = (nextPage - 1) * result.limit;
		void runSearch(snapshotFilters(result.filters), result.limit, nextOffset);
	}

	function handlePageSizeChange(nextSize: number): void {
		if (!hasMailConsole || result === null) return;
		pageSize = nextSize;
		void runSearch(snapshotFilters(result.filters), nextSize, 0);
	}

	async function exportCSV(): Promise<void> {
		if (exportDisabled || result === null) return;
		const committed = result;
		const token = ++exportSeq;
		const sessionAtStart = sessionIdentity;
		if (!hasMailConsole || !hasExportPermission) return;
		exporting = true;
		exportError = '';
		try {
			const blob = await adminTraceExport(snapshotFilters(committed.filters));
			if (token !== exportSeq) return;
			if (!hasMailConsole || !hasExportPermission || sessionAtStart !== sessionIdentity) return;
			if (result === null || result.generation !== committed.generation) return;
			downloadBlob(blob, `message-trace-${dateStamp()}.csv`);
		} catch (e) {
			if (token !== exportSeq) return;
			if (!hasMailConsole || !hasExportPermission || sessionAtStart !== sessionIdentity) return;
			exportError = e instanceof Error ? e.message : String(e);
		} finally {
			if (token === exportSeq && hasMailConsole && hasExportPermission && sessionAtStart === sessionIdentity) {
				exporting = false;
			}
		}
	}

	async function toggleTimeline(record: TraceRecord, index: number, event: MouseEvent): Promise<void> {
		if (!hasMailConsole || result === null) return;
		const generation = result.generation;
		const key = rowKey(record, index, generation);
		activeTrigger = event.currentTarget instanceof HTMLButtonElement ? event.currentTarget : null;
		if (selectedRowKey === key) {
			resetTimelineSelection();
			return;
		}
		timelineSeq += 1;
		const token = timelineSeq;
		selectedRowKey = key;
		selectedMessageId = record.messageId;
		timelineData = null;
		timelineError = '';
		timelineLoading = false;
		if (!hasAddressableMessageId(record.messageId)) {
			timelineError = t('admin.trace_review.timeline_missing_id');
			return;
		}
		const messageId = record.messageId;
		const sessionAtStart = sessionIdentity;
		timelineLoading = true;
		try {
			const response = await adminTraceTimeline(messageId);
			if (token !== timelineSeq) return;
			if (!hasMailConsole || sessionAtStart !== sessionIdentity) return;
			if (selectedRowKey !== key || selectedMessageId !== messageId) return;
			if (result === null || result.generation !== generation) return;
			if (response.messageId !== messageId) {
				timelineError = t('admin.trace_review.timeline_mismatch');
				return;
			}
			timelineData = response;
		} catch (e) {
			if (token !== timelineSeq) return;
			if (!hasMailConsole || sessionAtStart !== sessionIdentity) return;
			if (selectedRowKey !== key || selectedMessageId !== messageId) return;
			if (result === null || result.generation !== generation) return;
			timelineError = e instanceof Error ? e.message : String(e);
		} finally {
			if (token === timelineSeq && selectedRowKey === key && selectedMessageId === messageId && hasMailConsole && sessionAtStart === sessionIdentity) {
				timelineLoading = false;
			}
		}
	}

	async function onDetailKeydown(event: KeyboardEvent): Promise<void> {
		if (event.key !== 'Escape') return;
		event.preventDefault();
		event.stopPropagation();
		const trigger = activeTrigger;
		resetTimelineSelection();
		await tick();
		trigger?.focus();
	}

	onMount(() => {
		if (!hasMailConsole) return;
		void runSearch(snapshotFilters(filters), pageSize, 0);
	});

	onDestroy(() => {
		searchSeq += 1;
		exportSeq += 1;
		timelineSeq += 1;
	});
</script>

<div class='sj-page'>
	<header class='sj-page-head'>
		<div class='sj-page-head-left'>
			<h1>{t('admin.trace_review.page_title')}</h1>
			<p>{t('admin.trace_review.page_description')}</p>
		</div>
		<div class='sj-page-head-right'>
			<Button variant='secondary' size='sm' onclick={() => void exportCSV()} disabled={exportDisabled}>
				{t('admin.trace_review.export_csv')}
			</Button>
		</div>
	</header>

	{#if hasMailConsole}
		<p class='sj-scope-note'>{t('admin.trace_review.export_scope')}</p>
		{#if !hasExportPermission}
			<p class='sj-scope-note'>{t('admin.trace_review.export_permission_required')}</p>
		{:else if exporting}
			<p class='sj-scope-note' role='status'>{t('admin.trace_review.export_in_progress')}</p>
		{:else if searchLoading}
			<p class='sj-scope-note' role='status'>{t('admin.trace_review.export_pending')}</p>
		{:else if result === null}
			<p class='sj-scope-note'>{t('admin.trace_review.search_required_title')}</p>
		{:else if filtersDirty}
			<p class='sj-scope-note'>{t('admin.trace_review.search_required')}</p>
		{/if}
	{/if}

	{#if validationError}<div class='alert alert-danger' role='alert'>{validationError}</div>{/if}
	{#if searchError}<div class='alert alert-danger' role='alert'>{searchError}</div>{/if}
	{#if exportError}<div class='alert alert-danger' role='alert'>{exportError}</div>{/if}

	<Card>
		{#snippet children()}
			<div class='sj-filter-bar'>
				<div class='sj-filter'>
					<Input
						label={t('admin.trace_review.from_label')}
						placeholder={t('admin.trace_review.placeholder_from')}
						value={filters.from}
						oninput={(e) => updateDraft('from', (e.currentTarget as HTMLInputElement).value)}
					/>
				</div>
				<div class='sj-filter'>
					<Input
						label={t('admin.trace_review.to_label')}
						placeholder={t('admin.trace_review.placeholder_to')}
						value={filters.to}
						oninput={(e) => updateDraft('to', (e.currentTarget as HTMLInputElement).value)}
					/>
				</div>
				<div class='sj-filter'>
					<Input
						label={t('admin.trace_review.subject_label')}
						placeholder={t('admin.trace_review.placeholder_subject')}
						value={filters.subject}
						oninput={(e) => updateDraft('subject', (e.currentTarget as HTMLInputElement).value)}
					/>
				</div>
				<div class='sj-filter'>
					<Select
						label={t('admin.trace_review.event_label')}
						options={eventOptions}
						value={filters.event}
						onchange={(e) => updateDraft('event', (e.currentTarget as HTMLSelectElement).value)}
					/>
				</div>
				<fieldset class='sj-time-group'>
					<legend>{t('admin.trace_review.time_range')}</legend>
					<div class='sj-time-controls'>
						<div class='sj-time-field'>
							<Input
								type='datetime-local'
								label={t('admin.filter.start_datetime')}
								value={filters.dateFrom}
								oninput={(e) => updateDraft('dateFrom', (e.currentTarget as HTMLInputElement).value)}
							/>
						</div>
						<div class='sj-time-field'>
							<Input
								type='datetime-local'
								label={t('admin.filter.end_datetime')}
								value={filters.dateTo}
								oninput={(e) => updateDraft('dateTo', (e.currentTarget as HTMLInputElement).value)}
							/>
						</div>
					</div>
				</fieldset>
				<Button variant='primary' size='sm' onclick={handleSearch} disabled={searchLoading || !hasMailConsole}>
					{t('admin.common.search')}
				</Button>
			</div>
			<p class='sj-time-zone'>{t('admin.trace_review.times_use_zone')} <span class='sj-mono'>{timeZone}</span></p>
		{/snippet}
	</Card>

	<div class='sj-results'>
	<Card flush={true}>
		{#if !hasMailConsole}
			<EmptyState title={t('admin.trace_review.mail_console_required')} />
		{:else if result}
			<div class='sj-result-meta'>
				<p class='sj-scope'>{t('admin.trace_review.last_successful_query')}: {formatScope(result.filters)}</p>
				{#if searchLoading}<p class='sj-updating' role='status'>{t('admin.trace_review.refreshing')}</p>{/if}
			</div>
			{#if result.records.length === 0}
				<EmptyState title={t('admin.trace_review.no_records')} />
			{:else}
				<!-- The overflow region must be keyboard-scrollable (DESIGN_PATTERNS §2.4); it is not an action target. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class='sj-table-wrap'
					role='region'
					tabindex='0'
					aria-label={t('admin.trace_review.table_region')}
				>
					<table class='sj-table'>
						<thead>
							<tr>
								<th>{columnLabels.time}</th>
								<th>{columnLabels.event}</th>
								<th>{columnLabels.from}</th>
								<th>{columnLabels.to}</th>
								<th>{columnLabels.messageId}</th>
								<th>{columnLabels.details}</th>
							</tr>
						</thead>
						<tbody>
							{#each result.records as r, i (`${result.generation}:${r.id}:${i}`)}
								{@const key = rowKey(r, i, result.generation)}
								{@const detailId = `trace-detail-${result.generation}-${i}`}
								<tr class:sj-row-expanded={selectedRowKey === key}>
									<td data-label={columnLabels.time}>{fmtDate(r.occurredAt)}</td>
									<td data-label={columnLabels.event}>
										<Badge variant={traceEventVariant(r.event)} label={traceEventLabel(r.event)} />
									</td>
									<td data-label={columnLabels.from} class='sj-break'>{r.fromAddr || '—'}</td>
									<td data-label={columnLabels.to} class='sj-break'>{r.rcptAddr || '—'}</td>
									<td data-label={columnLabels.messageId}>
										<button
											type='button'
											class='sj-msgid-btn sj-mono'
											onclick={(event) => void toggleTimeline(r, i, event)}
											aria-expanded={selectedRowKey === key}
											aria-controls={selectedRowKey === key ? detailId : undefined}
											disabled={!hasAddressableMessageId(r.messageId)}
										>
											<span>{r.messageId || '—'}</span>
											<span class='sr-only'> — {t('admin.trace_review.timeline_action')}</span>
										</button>
									</td>
									<td data-label={columnLabels.details} class='sj-mono sj-break'>{detailsSummary(r.details)}</td>
								</tr>
								{#if selectedRowKey === key}
									<tr class='sj-detail-row'>
										<td colspan='6' class='sj-detail-cell' id={detailId} onkeydown={(event) => void onDetailKeydown(event)}>
											{#if timelineLoading}
												<div class='sj-detail-loading'>
													<Spinner size={16} label={t('admin.trace_review.loading_timeline')} />
													<span>{t('admin.trace_review.loading_timeline')}</span>
												</div>
											{:else if timelineError}
												<p class='sj-detail-error' role='alert'>{timelineError}</p>
											{:else if timelineData}
												<DeliveryTimelineDetail timeline={timelineData} record={r} />
											{/if}
										</td>
									</tr>
								{/if}
							{/each}
						</tbody>
					</table>
				</div>
				<Pagination page={page} pageSize={result.limit} total={result.total}
					onPageChange={handlePageChange}
					onPageSizeChange={handlePageSizeChange} />
			{/if}
		{:else if searchLoading}
			<EmptyState title={t('admin.trace_review.loading_results')} />
		{:else if searchError}
			<EmptyState title={t('admin.trace_review.search_failed_title')} />
		{:else}
			<EmptyState title={t('admin.trace_review.search_required_title')} />
		{/if}
	</Card>
	</div>
</div>

<style>
	.sj-page { max-width: 980px; min-width: 0; }
	.sj-page-head { display: flex; align-items: flex-start; gap: var(--space-3); margin-bottom: var(--space-4); flex-wrap: wrap; }
	.sj-page-head-left { flex: 1 1 260px; min-width: 0; }
	.sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
	.sj-page-head-left p { margin: var(--space-1) 0 0; font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-page-head-right { display: flex; gap: var(--space-2); align-items: center; }
	.sj-scope-note { margin: 0 0 var(--space-2); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-filter-bar { display: flex; gap: var(--space-2); flex-wrap: wrap; align-items: flex-end; }
	.sj-filter { min-width: 0; flex: 1 1 8rem; }
	.sj-time-group { display: flex; flex-wrap: wrap; gap: var(--space-2); align-items: flex-end; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); padding: var(--space-2); margin: 0; min-width: 0; flex: 1 1 auto; }
	.sj-time-group legend { padding: 0 var(--space-1); font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); }
	.sj-time-controls { display: flex; flex-wrap: wrap; gap: var(--space-2); align-items: flex-end; min-width: 0; flex: 1 1 auto; }
	.sj-time-field { flex: 1 1 12rem; min-width: 0; }
	.sj-time-zone { margin: var(--space-2) 0 0; font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-results { margin-top: var(--space-3); }
	.sj-result-meta { display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: space-between; padding: var(--space-2) var(--space-3); border-bottom: 1px solid var(--border-subtle); }
	.sj-scope { margin: 0; font-size: var(--text-xs); color: var(--text-secondary); overflow-wrap: anywhere; }
	.sj-updating { margin: 0; font-size: var(--text-sm); color: var(--text-caption); }
	.sj-table-wrap { width: 100%; max-width: 100%; overflow-x: auto; }
	.sj-table-wrap:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }
	.sj-table { width: 100%; border-collapse: collapse; table-layout: fixed; }
	.sj-table th { text-align: left; padding: var(--space-2) var(--space-3); font-size: var(--text-xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-caption); font-weight: var(--weight-semibold); border-bottom: 1px solid var(--border-default); }
	.sj-table td { padding: var(--space-2) var(--space-3); font-size: var(--text-sm); border-bottom: 1px solid var(--border-subtle); vertical-align: top; overflow-wrap: anywhere; }
	.sj-table th:nth-child(1), .sj-table td:nth-child(1) { width: 18%; }
	.sj-table th:nth-child(2), .sj-table td:nth-child(2) { width: 12%; }
	.sj-table th:nth-child(3), .sj-table td:nth-child(3), .sj-table th:nth-child(4), .sj-table td:nth-child(4) { width: 18%; }
	.sj-table th:nth-child(5), .sj-table td:nth-child(5) { width: 22%; }
	.sj-table th:nth-child(6), .sj-table td:nth-child(6) { width: 12%; }
	.sj-mono { font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); }
	.sj-break { overflow-wrap: anywhere; }
	.alert { padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm); margin-bottom: var(--space-3); font-size: var(--text-sm); }
	.alert-danger { background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }
	.sj-msgid-btn { background: none; border: none; padding: 0; cursor: pointer; font-family: var(--font-mono); font-size: var(--text-xs); color: var(--accent); text-decoration: underline; text-underline-offset: var(--space-1); text-decoration-color: transparent; text-align: left; overflow-wrap: anywhere; white-space: normal; }
	.sj-msgid-btn:hover { text-decoration-color: var(--accent); }
	.sj-msgid-btn:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }
	.sj-msgid-btn:disabled { cursor: not-allowed; color: var(--text-tertiary); }
	.sj-row-expanded td { background: var(--surface-raised); }
	.sj-detail-row td { padding: 0; border-bottom: 2px solid var(--accent); }
	.sj-detail-cell { padding: 0 !important; }
	.sj-detail-loading { display: flex; align-items: center; gap: var(--space-2); padding: var(--space-3) var(--space-4); font-size: var(--text-sm); color: var(--text-secondary); }
	.sj-detail-error { padding: var(--space-3) var(--space-4); font-size: var(--text-sm); color: var(--danger-fg); margin: 0; }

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

	@media (max-width: 768px) {
		.sj-filter-bar { align-items: stretch; }
		.sj-filter { flex-basis: 100%; }
		.sj-time-group { flex-basis: 100%; }
		.sj-time-controls { flex-direction: column; align-items: stretch; }
		.sj-table-wrap { overflow-x: visible; }
		.sj-table, .sj-table tbody, .sj-table tr, .sj-table td { display: block; width: 100%; }
		.sj-table thead { display: none; }
		.sj-table tr { border-bottom: 1px solid var(--border-default); padding: var(--space-2) var(--space-3); }
		.sj-table td { display: flex; gap: var(--space-2); align-items: flex-start; width: auto !important; padding: var(--space-1) 0; border-bottom: none; }
		.sj-table td::before { content: attr(data-label); flex: 0 0 32%; font-size: var(--text-xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-caption); font-weight: var(--weight-semibold); }
		.sj-table td.sj-detail-cell { display: block; padding: 0 !important; }
		.sj-table td.sj-detail-cell::before { content: none; }
		.sj-table tr.sj-detail-row { padding: 0; border-bottom: 2px solid var(--accent); }
		.sj-row-expanded td { background: transparent; }
		.sj-page-head-right { width: 100%; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		.sj-msgid-btn {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			display: inline-flex;
			align-items: center;
		}
	}

	@media (forced-colors: active) {
		.sj-table-wrap:focus-visible,
		.sj-msgid-btn:focus-visible { outline: 2px solid Highlight; outline-offset: var(--space-1); box-shadow: none; }
	}
</style>
