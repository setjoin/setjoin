<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import {
		Table, Card, Badge, Button, Input, Select, Tabs, Pagination,
		EmptyState, ListSkeleton, FilterBar, FilterDrawer,
		type TableColumn, type SortDir, type TabItem, type FilterChip,
	} from '$lib/components/ui';
	import Dialog from '$lib/components/ui/Dialog.svelte';
	import Icon from '$lib/components/Icon.svelte';
	import IPRulesDialog from '$lib/components/admin/IPRulesDialog.svelte';
	import { downloadBlob } from '$lib/utils/downloadBlob';
	import { parseError } from '$lib/errors';
	import { locale, t, formatNumber } from '$lib/i18n';
	import { authenticated, authInitializing, user, adminConsoles, adminPermissions, hasPermission } from '$lib/stores/auth';
	import { sessionResolved } from '$lib/stores/session';
	import {
		buildThreatExportScope,
		fetchThreatCsv,
		fetchThreatListView,
		filterThreatRowsByRisk,
		getThreatViewConfig,
		outcomeBadgeVariant,
		outcomeInterpretationKey,
		THREAT_EXPORT_LIMIT,
		THREAT_PAGE_SIZE_OPTIONS,
		THREAT_SINCE_OPTIONS,
		threatExportBlockReason,
		ThreatHttpError,
		type ThreatExportScope,
		type ThreatListInput,
		type ThreatSince,
		type ThreatSortDir,
	} from '$lib/admin/threatReview';
	import {
		formatThreatTime,
		isThreatViewSlug,
		ThreatDataError,
		type ThreatRow,
		type ThreatViewSlug,
	} from '$lib/admin/threatView';

	const VIEW_TABS = $derived<TabItem[]>([
		{ id: 'attempts', label: t('admin.threats.view.attempts') },
		{ id: 'lockouts', label: t('admin.threats.view.lockouts') },
		{ id: 'feed-blocks', label: t('admin.threats.view.feed_blocks') },
		{ id: 'rate-counters', label: t('admin.threats.view.rate_counters') },
	]);

	const RISK_OPTIONS = ['All', 'Low', 'Medium', 'High'] as const;
	type RiskFilter = (typeof RISK_OPTIONS)[number];
	const SINCE_OPTIONS = THREAT_SINCE_OPTIONS;
	const PAGE_SIZE_OPTIONS: number[] = [...THREAT_PAGE_SIZE_OPTIONS];

	const SECONDARY_COLUMNS: Record<ThreatViewSlug, readonly string[]> = {
		attempts: ['occurred_at', 'target_username', 'protocol', 'failure_reason', 'geo_country'],
		lockouts: ['failed_count', 'escalation_level', 'updated_at'],
		'feed-blocks': ['added_at'],
		'rate-counters': ['window_start', 'blocked_until'],
	};

	interface ThreatColumn extends TableColumn {
		label: string;
		sortable?: boolean;
		mono?: boolean;
	}

	function buildColumns(view: ThreatViewSlug): ThreatColumn[] {
		switch (view) {
			case 'attempts':
				return [
					{ key: 'source_ip', label: t('admin.threat_review.col.source'), sortable: true, mono: true },
					{ key: 'outcome', label: t('admin.threat_review.col.outcome'), sortable: true },
					{ key: 'occurred_at', label: t('admin.threat_review.col.time'), sortable: true, mono: true },
					{ key: 'target_username', label: t('admin.threat_review.col.target_username') },
					{ key: 'protocol', label: t('admin.threat_review.col.protocol') },
					{ key: 'failure_reason', label: t('admin.threat_review.col.failure_reason'), mono: true },
					{ key: 'geo_country', label: t('admin.threat_review.col.geo_country') },
					{ key: 'details', label: t('admin.threat_review.col.details'), sortable: false },
				];
			case 'lockouts':
				return [
					{ key: 'lockout_key', label: t('admin.threat_review.col.lockout_key'), mono: true },
					{ key: 'locked_until', label: t('admin.threat_review.col.locked_until'), sortable: true, mono: true },
					{ key: 'failed_count', label: t('admin.threat_review.col.failed_count'), sortable: true },
					{ key: 'escalation_level', label: t('admin.threat_review.col.escalation_level') },
					{ key: 'updated_at', label: t('admin.threat_review.col.updated_at'), sortable: true, mono: true },
					{ key: 'details', label: t('admin.threat_review.col.details'), sortable: false },
				];
			case 'feed-blocks':
				return [
					{ key: 'cidr', label: t('admin.threat_review.col.cidr'), mono: true },
					{ key: 'source', label: t('admin.threat_review.col.source'), sortable: true },
					{ key: 'added_at', label: t('admin.threat_review.col.added_at'), sortable: true, mono: true },
					{ key: 'details', label: t('admin.threat_review.col.details'), sortable: false },
				];
			case 'rate-counters':
				return [
					{ key: 'key', label: t('admin.threat_review.col.counter_key'), mono: true },
					{ key: 'count', label: t('admin.threat_review.col.count'), sortable: true },
					{ key: 'window_start', label: t('admin.threat_review.col.window_start'), sortable: true, mono: true },
					{ key: 'blocked_until', label: t('admin.threat_review.col.blocked_until'), sortable: true, mono: true },
					{ key: 'details', label: t('admin.threat_review.col.details'), sortable: false },
				];
		}
	}

	// ── State ──
	let activeView = $state<ThreatViewSlug>('attempts');
	let rows = $state<ThreatRow[]>([]);
	let total = $state(0);
	let loading = $state(true);
	let error = $state('');
	let authRefused = $state(false);
	let page = $state(1);
	let pageSize = $state<number>(25);
	let sortKey = $state('occurred_at');
	let sortDir = $state<ThreatSortDir>('desc');
	let riskFilter = $state<RiskFilter>('All');
	let textFilter = $state('');
	let appliedTextFilter = $state('');
	let sinceFilter = $state<ThreatSince>('1h');
	let showIPRules = $state(false);
	let filterDrawerOpen = $state(false);
	let draftRisk = $state<RiskFilter>('All');
	let draftText = $state('');
	let draftSince = $state<ThreatSince>('1h');
	let searchInputWrap = $state<HTMLElement | null>(null);
	const expandedRows = new SvelteSet<number>();
	let failedRequest: ThreatListSnapshot | null = null;
	let debounceId: ReturnType<typeof setTimeout> | null = null;
	let loadSeq = 0;
	let listAbort: AbortController | null = null;

	let exportOpen = $state(false);
	let exportPreparing = $state(false);
	let exportError = $state('');
	let preparedExport = $state<PreparedExport | null>(null);
	let exportScope = $state<ThreatExportScope | null>(null);
	let exportAvailable = $state(0);
	let exportAbort: AbortController | null = null;
	let exportSeq = 0;
	let exportTriggerWrap = $state<HTMLElement | null>(null);

	interface ThreatListSnapshot {
		view: ThreatViewSlug;
		page: number;
		pageSize: number;
		q: string;
		since: ThreatSince;
		sort: string;
		dir: ThreatSortDir;
		requestKey: string;
	}

	interface PreparedExport {
		blob: Blob;
		count: number;
		scopeKey: string;
		accessKey: string;
		filename: string;
	}

	const allowed = $derived(
		$authenticated &&
			!$authInitializing &&
			$sessionResolved &&
			$adminConsoles.includes('logs') &&
			hasPermission($adminPermissions, 'audit.read'),
	);

	const accessKey = $derived(
		allowed ? `${$user?.userId ?? ''}|${$adminPermissions.join(',')}|${$adminConsoles.join(',')}` : 'denied',
	);

	const config = $derived(getThreatViewConfig(activeView));
	const columns = $derived(buildColumns(activeView));
	const searchPlaceholder = $derived(t(config.searchPlaceholderKey));
	const searchInputEl = $derived(searchInputWrap?.querySelector('input') ?? null);

	const listKey = $derived([
		activeView,
		page,
		pageSize,
		appliedTextFilter.trim(),
		activeView === 'attempts' ? sinceFilter : '',
		sortKey,
		sortDir,
	].join('|'));

	const filteredRows = $derived(filterThreatRowsByRisk(rows, activeView === 'attempts' ? riskFilter : 'All'));

	const resultSummary = $derived.by(() => {
		if (activeView === 'attempts') {
			if (riskFilter !== 'All') {
				return t('admin.threat_review.page_risk_summary', {
					shown: formatNumber(filteredRows.length),
					loaded: formatNumber(rows.length),
					matching: formatNumber(total),
					window: sinceLabel(sinceFilter),
				});
			}
			return t('admin.threats.result_summary', { count: formatNumber(total), window: sinceLabel(sinceFilter) });
		}
		return t('admin.threat_review.result_summary', { count: formatNumber(total) });
	});

	const activeChips = $derived.by<FilterChip[]>(() => {
		const list: FilterChip[] = [];
		if (activeView === 'attempts' && riskFilter !== 'All') {
			list.push({
				id: 'risk',
				key: 'risk',
				label: t('admin.threats.filter_risk'),
				value: riskLabel(riskFilter),
				color: riskFilter === 'High' ? 'rose' : riskFilter === 'Medium' ? 'amber' : 'green',
			});
		}
		const query = appliedTextFilter.trim();
		if (query) {
			list.push({
				id: 'q',
				key: 'q',
				label: t('admin.threats.filter_query'),
				value: query,
				color: 'blue',
			});
		}
		if (activeView === 'attempts' && sinceFilter !== '1h') {
			list.push({
				id: 'since',
				key: 'since',
				label: t('admin.threats.filter_window'),
				value: sinceLabel(sinceFilter),
				color: 'teal',
			});
		}
		return list;
	});

	const exportBlockReason = $derived(
		threatExportBlockReason({
			view: activeView,
			risk: activeView === 'attempts' ? riskFilter : 'All',
			sort: sortKey,
		}),
	);

	const exportBlockText = $derived.by(() => {
		switch (exportBlockReason) {
			case 'risk':
				return t('admin.threat_review.export_disabled_risk');
			case 'unsupported_sort':
			case 'unsupported_view':
				return t('admin.threat_review.export_disabled_filter');
			default:
				return '';
		}
	});

	const exportDisabled = $derived(
		exportBlockReason !== null || !allowed || loading || error !== '' || authRefused,
	);

	const exportScopeKey = $derived.by(() => {
		const scope = buildThreatExportScope(activeView, {
			q: appliedTextFilter,
			since: activeView === 'attempts' ? sinceFilter : '1h',
			sort: sortKey,
			dir: sortDir,
		});
		return [accessKey, activeView, scope.q, scope.since, scope.sort, scope.dir, riskFilter].join('|');
	});

	$effect(() => {
		const canLoad = allowed;
		const currentAccessKey = accessKey;
		const targetKey = listKey;
		if (!canLoad) {
			cancelListRequest();
			clearPendingDebounce();
			rows = [];
			total = 0;
			loading = false;
			error = '';
			authRefused = false;
			failedRequest = null;
			expandedRows.clear();
			return;
		}
		const snapshot: ThreatListSnapshot = {
			view: activeView,
			page,
			pageSize,
			q: appliedTextFilter.trim(),
			since: activeView === 'attempts' ? sinceFilter : '1h',
			sort: config.sortKeys.includes(sortKey) ? sortKey : config.defaultSort,
			dir: sortDir,
			requestKey: targetKey,
		};
		void executeListLoad(snapshot, currentAccessKey);
		return () => {
			cancelListRequest();
			clearPendingDebounce();
		};
	});

	$effect(() => {
		const key = exportScopeKey;
		void key;
		return () => {
			disposeExport();
		};
	});

	function riskLabel(option: RiskFilter): string {
		if (option === 'All') return t('admin.threats.risk.all');
		if (option === 'Low') return t('admin.threats.risk.low');
		if (option === 'Medium') return t('admin.threats.risk.medium');
		return t('admin.threats.risk.high');
	}

	function sinceLabel(option: ThreatSince): string {
		if (option === '6h') return t('admin.threats.window.6h');
		if (option === '24h') return t('admin.threats.window.24h');
		if (option === '7d') return t('admin.threats.window.7d');
		return t('admin.threats.window.1h');
	}

	function textOrMissing(value: string | null): string {
		return value ?? t('admin.threat_review.not_recorded');
	}

	function timeOrMissing(value: string | null): string {
		void $locale;
		return formatThreatTime(value) ?? t('admin.threat_review.not_recorded');
	}

	function countOrMissing(value: number | null): string {
		return value === null ? t('admin.threat_review.not_recorded') : formatNumber(value);
	}

	function outcomeMeaning(outcome: string | null): string {
		const key = outcomeInterpretationKey(outcome);
		if (!key || key === 'admin.threat_review.outcome.unrecognized') {
			return outcome ?? t('admin.threat_review.not_recorded');
		}
		return t(key);
	}

	function clearPendingDebounce(): void {
		if (debounceId) {
			clearTimeout(debounceId);
			debounceId = null;
		}
	}

	function cancelListRequest(): void {
		loadSeq++;
		if (listAbort) {
			listAbort.abort();
			listAbort = null;
		}
	}

	function isAbortError(value: unknown): boolean {
		if (value instanceof DOMException) return value.name === 'AbortError';
		return value instanceof Error && value.name === 'AbortError';
	}

	function describeLoadError(value: unknown): string {
		if (value instanceof ThreatDataError) {
			switch (value.code) {
				case 'invalid_response':
					return t('admin.threat_review.error.invalid_response');
				case 'invalid_csv':
					return t('admin.threat_review.error.invalid_csv');
				case 'unexpected_media_type':
					return t('admin.threat_review.error.unexpected_media_type');
				case 'too_many_records':
					return t('admin.threat_review.error.too_many_records');
			}
		}
		if (value instanceof ThreatHttpError && (value.status === 401 || value.status === 403)) {
			return t('admin.threat_review.access_denied');
		}
		return parseError(value).message;
	}

	function describeExportError(value: unknown): string {
		if (value instanceof ThreatDataError) {
			switch (value.code) {
				case 'invalid_response':
					return t('admin.threat_review.error.invalid_response');
				case 'invalid_csv':
					return t('admin.threat_review.error.invalid_csv');
				case 'unexpected_media_type':
					return t('admin.threat_review.error.unexpected_media_type');
				case 'too_many_records':
					return t('admin.threat_review.error.too_many_records');
			}
		}
		if (value instanceof ThreatHttpError) {
			if (value.status === 401 || value.status === 403) return t('admin.threat_review.access_denied');
			return t('admin.threat_review.error.export_failed');
		}
		return parseError(value).message;
	}

	async function executeListLoad(snapshot: ThreatListSnapshot, accessAtStart: string): Promise<void> {
		const seq = ++loadSeq;
		if (listAbort) listAbort.abort();
		const controller = new AbortController();
		listAbort = controller;
		loading = true;
		error = '';
		authRefused = false;
		failedRequest = null;
		rows = [];
		total = 0;
		expandedRows.clear();
		try {
			const input: ThreatListInput = {
				page: snapshot.page,
				pageSize: snapshot.pageSize,
				q: snapshot.q,
				since: snapshot.since,
				sort: snapshot.sort,
				dir: snapshot.dir,
			};
			const result = await fetchThreatListView(snapshot.view, input, controller.signal);
			if (seq !== loadSeq || controller.signal.aborted || accessAtStart !== accessKey) return;
			rows = result.rows;
			total = result.total;
			error = '';
			authRefused = false;
			failedRequest = null;
			expandedRows.clear();
		} catch (caught) {
			if (seq !== loadSeq || controller.signal.aborted || isAbortError(caught)) return;
			if (accessAtStart !== accessKey) return;
			if (caught instanceof ThreatHttpError && (caught.status === 401 || caught.status === 403)) {
				rows = [];
				total = 0;
				failedRequest = null;
				authRefused = true;
				expandedRows.clear();
				error = describeLoadError(caught);
				return;
			}
			failedRequest = snapshot;
			authRefused = false;
			error = describeLoadError(caught);
		} finally {
			if (seq === loadSeq) {
				loading = false;
				if (listAbort === controller) listAbort = null;
			}
		}
	}

	function retryList(): void {
		if (!allowed || authRefused) return;
		const snapshot = failedRequest;
		if (!snapshot) return;
		void executeListLoad(snapshot, accessKey);
	}

	function onTextInput(): void {
		clearPendingDebounce();
		debounceId = setTimeout(() => {
			debounceId = null;
			if (textFilter === appliedTextFilter) return;
			appliedTextFilter = textFilter;
			page = 1;
		}, 300);
	}

	function onViewChange(id: string): void {
		if (!isThreatViewSlug(id) || id === activeView) return;
		clearPendingDebounce();
		const nextConfig = getThreatViewConfig(id);
		activeView = id;
		riskFilter = 'All';
		textFilter = '';
		appliedTextFilter = '';
		sinceFilter = '1h';
		draftRisk = 'All';
		draftText = '';
		draftSince = '1h';
		page = 1;
		sortKey = nextConfig.defaultSort;
		sortDir = 'desc';
		rows = [];
		total = 0;
		error = '';
		authRefused = false;
		failedRequest = null;
		expandedRows.clear();
		loading = true;
		filterDrawerOpen = false;
	}

	function onSort(key: string, dir: SortDir): void {
		if (!config.sortKeys.includes(key)) return;
		sortKey = key;
		sortDir = dir === 'asc' ? 'asc' : 'desc';
		page = 1;
		expandedRows.clear();
	}

	function onPageChange(nextPage: number): void {
		if (!Number.isSafeInteger(nextPage) || nextPage < 1 || nextPage === page) return;
		page = nextPage;
		expandedRows.clear();
	}

	function onPageSizeChange(nextSize: number): void {
		if (!PAGE_SIZE_OPTIONS.includes(nextSize) || nextSize === pageSize) return;
		pageSize = nextSize;
		page = 1;
		expandedRows.clear();
	}

	function onRiskChange(risk: RiskFilter): void {
		if (activeView !== 'attempts') return;
		riskFilter = risk;
		expandedRows.clear();
	}

	function openFilterDrawer(): void {
		draftRisk = riskFilter;
		draftText = textFilter;
		draftSince = sinceFilter;
		filterDrawerOpen = true;
	}

	function closeFilterDrawer(): void {
		filterDrawerOpen = false;
	}

	function resetFilterDrawer(): void {
		draftRisk = 'All';
		draftText = '';
		draftSince = '1h';
	}

	function applyFilterDrawer(): void {
		clearPendingDebounce();
		const nextRisk = activeView === 'attempts' ? draftRisk : 'All';
		const nextSince = activeView === 'attempts' ? draftSince : '1h';
		const queryChanged = draftText !== appliedTextFilter;
		const windowChanged = activeView === 'attempts' && nextSince !== sinceFilter;
		riskFilter = nextRisk;
		textFilter = draftText;
		appliedTextFilter = draftText;
		sinceFilter = nextSince;
		page = 1;
		filterDrawerOpen = false;
		if (queryChanged || windowChanged) {
			authRefused = false;
			failedRequest = null;
		}
	}

	function handleRemoveChip(chip: FilterChip): void {
		clearPendingDebounce();
		if (chip.id === 'risk') {
			riskFilter = 'All';
		} else if (chip.id === 'q') {
			textFilter = '';
			appliedTextFilter = '';
			authRefused = false;
			failedRequest = null;
		} else if (chip.id === 'since') {
			sinceFilter = '1h';
			authRefused = false;
			failedRequest = null;
		}
		page = 1;
	}

	function handleClearAll(): void {
		clearPendingDebounce();
		const queryChanged = appliedTextFilter.trim().length > 0;
		const windowChanged = activeView === 'attempts' && sinceFilter !== '1h';
		riskFilter = 'All';
		textFilter = '';
		appliedTextFilter = '';
		sinceFilter = '1h';
		page = 1;
		if (queryChanged || windowChanged) {
			authRefused = false;
			failedRequest = null;
		}
	}

	function handleDetailsToggle(id: number, event: Event): void {
		const target = event.currentTarget;
		if (!(target instanceof HTMLDetailsElement)) return;
		if (target.open) expandedRows.add(id);
		else expandedRows.delete(id);
	}

	function captureExportScope(): ThreatExportScope {
		return buildThreatExportScope(activeView, {
			q: appliedTextFilter,
			since: activeView === 'attempts' ? sinceFilter : '1h',
			sort: sortKey,
			dir: sortDir,
		});
	}

	function disposeExport(): void {
		exportSeq++;
		if (exportAbort) {
			exportAbort.abort();
			exportAbort = null;
		}
		exportPreparing = false;
		preparedExport = null;
		exportError = '';
		exportScope = null;
		exportOpen = false;
	}

	function focusExportTrigger(): void {
		exportTriggerWrap?.querySelector<HTMLButtonElement>('button')?.focus();
	}

	function openExportDialog(): void {
		if (exportDisabled) return;
		disposeExport();
		exportScope = captureExportScope();
		exportAvailable = total;
		exportOpen = true;
	}

	function closeExportDialog(): void {
		disposeExport();
		void tick().then(focusExportTrigger);
	}

	async function prepareExport(): Promise<void> {
		if (!exportOpen || exportPreparing || preparedExport) return;
		const scope = exportScope;
		if (!scope || !allowed || exportBlockReason !== null) return;
		const keyAtStart = exportScopeKey;
		const accessAtStart = accessKey;
		const seq = ++exportSeq;
		if (exportAbort) exportAbort.abort();
		const controller = new AbortController();
		exportAbort = controller;
		exportPreparing = true;
		exportError = '';
		preparedExport = null;
		try {
			const result = await fetchThreatCsv(scope, controller.signal);
			if (seq !== exportSeq || controller.signal.aborted) return;
			if (keyAtStart !== exportScopeKey || accessAtStart !== accessKey || !allowed) return;
			preparedExport = {
				blob: result.blob,
				count: result.count,
				scopeKey: keyAtStart,
				accessKey: accessAtStart,
				filename: `threat-${scope.view}.csv`,
			};
		} catch (caught) {
			if (seq !== exportSeq || controller.signal.aborted || isAbortError(caught)) return;
			if (keyAtStart !== exportScopeKey || accessAtStart !== accessKey) return;
			exportError = describeExportError(caught);
		} finally {
			if (seq === exportSeq) {
				exportPreparing = false;
				if (exportAbort === controller) exportAbort = null;
			}
		}
	}

	function downloadPreparedExport(): void {
		const prepared = preparedExport;
		if (!prepared || !exportOpen) return;
		if (!allowed || prepared.accessKey !== accessKey || prepared.scopeKey !== exportScopeKey) {
			disposeExport();
			return;
		}
		downloadBlob(prepared.blob, prepared.filename);
	}
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>{t('admin.threats.title')}</h1>
		<p class="page-desc">{t('admin.threats.description')}</p>
	</div>
	<div class="page-header-actions">
		<span class="export-trigger" bind:this={exportTriggerWrap}>
			<Button
				variant="secondary"
				size="sm"
				onclick={openExportDialog}
				disabled={exportDisabled}
				aria-describedby={exportBlockText ? 'threat-export-blocked-reason' : undefined}
			>
				<Icon name="Download" size={14} strokeWidth={1.75} />
				{t('admin.threats.export_csv')}
			</Button>
		</span>
		<Button variant="secondary" size="sm" onclick={() => { showIPRules = true; }}>
			<Icon name="Shield" size={14} strokeWidth={1.75} />
			{t('admin.threats.policies')}
		</Button>
	</div>
	{#if exportBlockText}
		<p id="threat-export-blocked-reason" class="export-blocked-reason" role="status">{exportBlockText}</p>
	{/if}
</header>

<Tabs items={VIEW_TABS} active={activeView} onChange={onViewChange} />

<FilterBar
	chips={activeChips}
	resultCountText={resultSummary}
	focusFallbackEl={searchInputEl}
	onRemoveChip={handleRemoveChip}
	onClearAll={handleClearAll}
	onOpenFilters={openFilterDrawer}
>
	{#snippet leading()}
		{#if activeView === 'attempts'}
			<div class="sec-segment" role="radiogroup" aria-label={t('admin.threats.risk_filter_label')}>
				{#each RISK_OPTIONS as option (option)}
					<button
						class="sec-segment-btn"
						class:sec-segment-btn--active={riskFilter === option}
						role="radio"
						aria-checked={riskFilter === option}
						tabindex={riskFilter === option ? 0 : -1}
						onclick={() => onRiskChange(option)}
						onkeydown={(event) => {
							const index = RISK_OPTIONS.indexOf(option);
							if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
								event.preventDefault();
								onRiskChange(RISK_OPTIONS[(index + 1) % RISK_OPTIONS.length]);
							} else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
								event.preventDefault();
								onRiskChange(RISK_OPTIONS[(index - 1 + RISK_OPTIONS.length) % RISK_OPTIONS.length]);
							}
						}}
					>
						{riskLabel(option)}
					</button>
				{/each}
			</div>
		{/if}
		<div class="filter-input-wrap" bind:this={searchInputWrap}>
			<Input
				type="text"
				aria-label={t('admin.threats.filter_query')}
				placeholder={searchPlaceholder}
				mono={true}
				bind:value={textFilter}
				oninput={onTextInput}
			/>
		</div>
	{/snippet}
</FilterBar>

{#if !allowed}
	<EmptyState title={t('admin.threat_review.access_required')} watermark={true} />
{:else if loading && rows.length === 0}
	<ListSkeleton rows={6} variant="table" label={t('admin.threats.loading')} />
{:else if error && rows.length === 0}
	<div class="threat-error">
		<Icon name="Shield" size={24} strokeWidth={1.75} />
		<div>{error}</div>
		{#if !authRefused}
			<Button variant="secondary" size="sm" onclick={retryList}>{t('admin.threats.retry')}</Button>
		{/if}
	</div>
{:else if rows.length === 0 && total === 0}
	<EmptyState title={t('admin.threats.empty')} watermark={true} />
{:else}
	{#if error}
		<div class="threat-inline-error" role="alert">
			<span>{error}</span>
			{#if !authRefused}
				<Button variant="secondary" size="sm" onclick={retryList}>{t('admin.threat_review.retry')}</Button>
			{/if}
		</div>
	{/if}
	<div class="threat-table" data-view={activeView} class:threat-has-open-row={expandedRows.size > 0}>
		<Card flush={true}>
			<Table
				columns={columns}
				rows={filteredRows as unknown as Record<string, unknown>[]}
				sortKey={sortKey}
				sortDir={sortDir}
				onSort={onSort}
			>
				{#snippet cell(row, col)}
					{@const threat = row as unknown as ThreatRow}
					{@const secondary = SECONDARY_COLUMNS[activeView].includes(col.key)}
					{@const rowOpen = expandedRows.has(threat.id)}
					<span class="threat-cell-value" class:threat-secondary={secondary} class:threat-secondary--open={rowOpen}>
						{#if col.key === 'details'}
							<details class="row-details" ontoggle={(event) => handleDetailsToggle(threat.id, event)}>
								<summary>{t('admin.threat_review.details')}</summary>
								<span class="row-details-hint">{t('admin.threat_review.details_hint')}</span>
							</details>
						{:else if threat.view === 'attempts'}
							{#if col.key === 'source_ip'}
								<span class="mono" class:cell-missing={threat.sourceIp === null}>{textOrMissing(threat.sourceIp)}</span>
							{:else if col.key === 'outcome'}
								{#if threat.outcome}
									<Badge variant={outcomeBadgeVariant(threat.outcome)} dot={true} label={outcomeMeaning(threat.outcome)} />
								{:else}
									<span class="cell-missing">{t('admin.threat_review.not_recorded')}</span>
								{/if}
							{:else if col.key === 'occurred_at'}
								<span class="mono" class:cell-missing={threat.occurredAt === null}>{timeOrMissing(threat.occurredAt)}</span>
							{:else if col.key === 'target_username'}
								<span class:cell-missing={threat.targetUsername === null}>{textOrMissing(threat.targetUsername)}</span>
							{:else if col.key === 'protocol'}
								<span class:cell-missing={threat.protocol === null}>{textOrMissing(threat.protocol)}</span>
							{:else if col.key === 'failure_reason'}
								<span class="mono" class:cell-missing={threat.failureReason === null}>{textOrMissing(threat.failureReason)}</span>
							{:else if col.key === 'geo_country'}
								<span class:cell-missing={threat.geoCountry === null}>{textOrMissing(threat.geoCountry)}</span>
							{/if}
						{:else if threat.view === 'lockouts'}
							{#if col.key === 'lockout_key'}
								<span class="mono" class:cell-missing={threat.lockoutKey === null}>{textOrMissing(threat.lockoutKey)}</span>
							{:else if col.key === 'locked_until'}
								<span class="mono" class:cell-missing={threat.lockedUntil === null}>{timeOrMissing(threat.lockedUntil)}</span>
							{:else if col.key === 'failed_count'}
								<span class:cell-missing={threat.failedCount === null}>{countOrMissing(threat.failedCount)}</span>
							{:else if col.key === 'escalation_level'}
								<span class:cell-missing={threat.escalationLevel === null}>{countOrMissing(threat.escalationLevel)}</span>
							{:else if col.key === 'updated_at'}
								<span class="mono" class:cell-missing={threat.updatedAt === null}>{timeOrMissing(threat.updatedAt)}</span>
							{/if}
						{:else if threat.view === 'feed-blocks'}
							{#if col.key === 'cidr'}
								<span class="mono" class:cell-missing={threat.cidr === null}>{textOrMissing(threat.cidr)}</span>
							{:else if col.key === 'source'}
								<span class:cell-missing={threat.source === null}>{textOrMissing(threat.source)}</span>
							{:else if col.key === 'added_at'}
								<span class="mono" class:cell-missing={threat.addedAt === null}>{timeOrMissing(threat.addedAt)}</span>
							{/if}
						{:else if threat.view === 'rate-counters'}
							{#if col.key === 'key'}
								<span class="mono" class:cell-missing={threat.key === null}>{textOrMissing(threat.key)}</span>
							{:else if col.key === 'count'}
								<span class:cell-missing={threat.count === null}>{countOrMissing(threat.count)}</span>
							{:else if col.key === 'window_start'}
								<span class="mono" class:cell-missing={threat.windowStart === null}>{timeOrMissing(threat.windowStart)}</span>
							{:else if col.key === 'blocked_until'}
								<span class="mono" class:cell-missing={threat.blockedUntil === null}>{timeOrMissing(threat.blockedUntil)}</span>
							{/if}
						{/if}
					</span>
				{/snippet}

				{#snippet footer()}
					<Pagination
						page={page}
						pageSize={pageSize}
						total={total}
						pageSizeOptions={PAGE_SIZE_OPTIONS}
						onPageChange={onPageChange}
						onPageSizeChange={onPageSizeChange}
					/>
				{/snippet}
			</Table>
		</Card>
	</div>
{/if}

<IPRulesDialog open={showIPRules} onClose={() => { showIPRules = false; }} />

<FilterDrawer
	open={filterDrawerOpen}
	title={t('admin.threats.filter_drawer_title')}
	onClose={closeFilterDrawer}
	onApply={applyFilterDrawer}
	onReset={resetFilterDrawer}
>
	{#if activeView === 'attempts'}
		<Select
			label={t('admin.threats.filter_risk')}
			options={RISK_OPTIONS.map((option) => ({ value: option, label: riskLabel(option) }))}
			bind:value={draftRisk}
		/>
	{/if}
	<Input
		type="text"
		label={t('admin.threats.filter_query')}
		placeholder={searchPlaceholder}
		mono={true}
		bind:value={draftText}
	/>
	{#if activeView === 'attempts'}
		<Select
			label={t('admin.threats.filter_window')}
			options={SINCE_OPTIONS.map((option) => ({ value: option, label: sinceLabel(option) }))}
			bind:value={draftSince}
		/>
	{/if}
</FilterDrawer>

<Dialog open={exportOpen} title={t('admin.threat_review.export_title')} onClose={closeExportDialog}>
	{#if exportScope}
		<div class="export-facts">
			<div>
				<dt>{t('admin.threat_review.export_view_label')}</dt>
				<dd>{t(getThreatViewConfig(exportScope.view).labelKey)}</dd>
			</div>
			<div>
				<dt>{t('admin.threat_review.export_query_label')}</dt>
				<dd>{exportScope.q || t('admin.threat_review.export_none')}</dd>
			</div>
			{#if exportScope.view === 'attempts'}
				<div>
					<dt>{t('admin.threat_review.export_window_label')}</dt>
					<dd>{sinceLabel(exportScope.since)}</dd>
				</div>
			{/if}
			<div>
				<dt>{t('admin.threat_review.export_order_label')}</dt>
				<dd>{t('admin.threat_review.export_order', { sort: exportScope.sort, dir: exportScope.dir })}</dd>
			</div>
		</div>
		<p>{t('admin.threat_review.export_disclosure', { cap: formatNumber(THREAT_EXPORT_LIMIT) })}</p>
		<p>{t('admin.threat_review.export_available', { count: formatNumber(exportAvailable), cap: formatNumber(THREAT_EXPORT_LIMIT) })}</p>
		<p>{t('admin.threat_review.export_moving_window')}</p>
		{#if exportPreparing}
			<p role="status">{t('admin.threat_review.export_preparing')}</p>
		{/if}
		{#if exportError}
			<p class="export-error" role="alert">{exportError}</p>
		{/if}
		{#if preparedExport}
			<p class="export-prepared" role="status">
				{t('admin.threat_review.export_prepared', {
					count: formatNumber(preparedExport.count),
					cap: formatNumber(THREAT_EXPORT_LIMIT),
				})}
			</p>
		{/if}
	{/if}
	{#snippet footer()}
		<Button variant="secondary" onclick={closeExportDialog}>{t('common.cancel')}</Button>
		{#if preparedExport}
			<Button variant="primary" onclick={downloadPreparedExport}>
				{t('admin.threat_review.export_download')}
			</Button>
		{:else}
			<Button variant="primary" onclick={prepareExport} disabled={exportPreparing}>
				{#if exportPreparing}
					{t('admin.threat_review.export_preparing')}
				{:else if exportError}
					{t('admin.threat_review.retry')}
				{:else}
					{t('admin.threat_review.export_prepare')}
				{/if}
			</Button>
		{/if}
	{/snippet}
</Dialog>

<style>
	.page-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-4);
		margin-bottom: var(--space-4);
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
		margin: 0 0 var(--space-1);
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}

	.page-header-actions {
		display: flex;
		gap: var(--space-2);
		flex-shrink: 0;
	}

	.export-trigger {
		display: inline-flex;
	}

	.export-blocked-reason {
		flex-basis: 100%;
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	.sec-segment {
		display: inline-flex;
		gap: var(--space-0-5);
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: var(--space-0-5);
	}

	.sec-segment-btn {
		height: var(--space-6);
		padding: 0 calc(var(--space-2) + var(--space-0-5));
		border: none;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		border-radius: 3px;
		background: transparent;
		color: var(--text-secondary);
		cursor: pointer;
		font-family: var(--font-sans);
		transition: background var(--duration-fast) var(--ease-out), color var(--duration-fast) var(--ease-out), box-shadow var(--duration-fast) var(--ease-out);
	}

	.sec-segment-btn:hover {
		color: var(--text-primary);
	}

	.sec-segment-btn--active {
		background: var(--surface-card);
		color: var(--text-primary);
		box-shadow: var(--shadow-xs);
	}

	.sec-segment-btn:focus-visible {
		box-shadow: var(--focus-ring);
		outline: none;
	}

	@media (forced-colors: active) {
		.sec-segment-btn--active {
			background: Highlight;
			color: HighlightText;
			text-decoration: underline;
			text-underline-offset: var(--space-1);
		}

		.sec-segment-btn:focus-visible {
			outline: 2px solid CanvasText;
			outline-offset: -2px;
		}

		.sec-segment-btn--active:focus-visible { outline-color: HighlightText; }
	}

	.filter-input-wrap {
		flex: 1 1 200px;
		max-width: calc(7 * var(--space-10));
		min-width: calc(4 * var(--space-10));
	}

	.threat-cell-value {
		display: inline-flex;
		align-items: center;
		gap: calc(var(--space-1) + var(--space-0-5));
		flex-wrap: wrap;
	}

	.mono {
		font-family: var(--font-mono);
	}

	.cell-missing {
		color: var(--text-caption);
		font-style: italic;
	}

	.row-details {
		display: inline-block;
	}

	.row-details summary {
		cursor: pointer;
		min-height: var(--control-height-sm);
		display: inline-flex;
		align-items: center;
		padding: 0 var(--space-2);
		border-radius: var(--radius-sm);
		font-family: var(--font-sans);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.row-details summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.row-details-hint {
		display: block;
		margin-top: var(--space-1);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	.threat-inline-error {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-2) var(--space-3);
		margin-bottom: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
	}

	.export-facts {
		display: grid;
		gap: var(--space-2);
		margin: 0 0 var(--space-3);
	}

	.export-facts > div {
		display: grid;
		grid-template-columns: minmax(96px, auto) 1fr;
		gap: var(--space-2);
	}

	.export-facts dt {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}

	.export-facts dd {
		margin: 0;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		overflow-wrap: anywhere;
	}

	.export-error {
		color: var(--danger-solid);
	}

	.export-prepared {
		color: var(--text-primary);
		font-weight: var(--weight-medium);
	}

	@media (max-width: 700px) {
		.threat-table :global(th:nth-child(n+3):not(:last-child)) {
			display: none;
		}

		.threat-table :global(td:nth-child(n+3):not(:last-child)) {
			display: none;
		}

		.threat-table.threat-has-open-row :global(th:nth-child(n+3):not(:last-child)),
		.threat-table.threat-has-open-row :global(td:nth-child(n+3):not(:last-child)) {
			display: table-cell;
		}

		.threat-secondary {
			display: none;
		}

		.threat-secondary--open {
			display: inline-flex;
		}
	}

	@media (pointer: coarse) {
		.row-details summary {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.sec-segment-btn:focus-visible,
		.row-details summary:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}

		.export-blocked-reason,
		.cell-missing {
			color: GrayText;
		}
	}

	/* ── Empty / error states ── */
	.threat-error {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-12) var(--space-4);
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		text-align: center;
	}
</style>
