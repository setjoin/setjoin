<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { SvelteURLSearchParams } from 'svelte/reactivity';
	import { adminFetch } from '$lib/admin/client';
	import { classifyAdminUnavailable } from '$lib/admin/unavailable';
	import {
		adminConsoles, adminPermissions, authenticated, authIdentity, hasPermission,
		impersonating, registerAuthSessionTeardown, user
	} from '$lib/stores/auth';
	import { captureMailLogin, mailLoginGeneration } from '$lib/offline/personalSession';
	import { jmapSession } from '$lib/stores/session';
	import QuarantinePreview from '$lib/components/mail/QuarantinePreview.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import {
		Badge, Button, Card, Dialog, EmptyState, FilterBar, Input, ListSkeleton, Select, Table,
		type FilterChip, type TableColumn
	} from '$lib/components/ui';
	import {
		accepted, decisionFailure, quarantineCounts, quarantineItems, LAST_QUARANTINE_OFFSET,
		QUARANTINE_WINDOW, type Counts, type Decision, type DecisionFailure, type QuarantineItem
	} from '$lib/mail/quarantine';
	import { formatNumber, locale, localeCode, t } from '$lib/i18n';

	type Status = QuarantineItem['status'];
	type Filter = { status: Status; query: string; offset: number };
	type Scope = { actor: string; live: () => boolean };
	type Review = { item: QuarantineItem; command: Decision };
	const actor = $derived($authenticated && $user?.isAdmin && $user.accountType !== 'guest' &&
		!$jmapSession?.isGuest && (!$jmapSession?.username || $jmapSession.username === $user.email) &&
		$adminConsoles.includes('mail')
		? JSON.stringify([$mailLoginGeneration, authIdentity($user), $user.email, $impersonating]) : '');
	const canPreview = $derived(hasPermission($adminPermissions, 'mail.export'));
	const canDecide = $derived(hasPermission($adminPermissions, 'security.write'));
	const date = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hour12: false });
	});
	const columns: TableColumn[] = $derived([
		{ key: 'message', label: t('quarantine.message') },
		{ key: 'recipient', label: t('quarantine.recipient') },
		{ key: 'reason', label: t('quarantine.reason') },
		{ key: 'status', label: t('quarantine.status') },
		{ key: 'actions', label: t('quarantine.actions') }
	]);

	let scope = $state.raw<Scope | null>(null);
	let rowsRequest: AbortController | undefined;
	let statsRequest: AbortController | undefined;
	let rows = $state.raw<QuarantineItem[]>([]);
	let stats = $state.raw<Counts | null>(null);
	let listError = $state.raw<unknown>(null);
	let statsError = $state.raw<unknown>(null);
	let loading = $state(true);
	let query = $state('');
	let status = $state<Status>('active');
	let requested = $state.raw<Filter>({ status: 'active', query: '', offset: 0 });
	let applied = $state.raw<Filter | null>(null);
	let preview = $state.raw<QuarantineItem | null>(null);
	let review = $state.raw<Review | null>(null);
	let failure = $state<DecisionFailure | null>(null);
	let receipt = $state.raw<Review | null>(null);
	let busy = $state(false);
	let filters = $state<HTMLElement>();
	let result = $state<HTMLElement>();
	const locked = $derived(!!review || busy);
	const chips: FilterChip[] = $derived.by(() => {
		if (!applied) return [];
		const choices = [];
		if (applied.status !== 'active') choices.push({
			id: 'status', key: 'status', label: t('quarantine.status'), value: t('quarantine.' + applied.status)
		});
		if (applied.query) choices.push({ id: 'query', key: 'query', label: t('quarantine.search'), value: applied.query });
		return choices;
	});

	function current(owner: Scope) {
		return owner === scope && owner.live() && actor === owner.actor;
	}

	function reset() {
		scope = null;
		rowsRequest?.abort();
		statsRequest?.abort();
		preview = null;
		review = null;
		failure = null;
		receipt = null;
		busy = false;
		rows = [];
		stats = null;
		applied = null;
		query = '';
		status = 'active';
		requested = { query: '', status: 'active', offset: 0 };
		statsError = null;
		listError = null;
		loading = true;
	}

	onMount(() => {
		const unregister = registerAuthSessionTeardown(reset);
		return () => { unregister(); reset(); };
	});

	$effect(() => {
		const key = actor;
		untrack(() => {
			reset();
			if (!key) return;
			scope = { actor: key, live: captureMailLogin() };
			void loadStats();
			void loadRows();
		});
	});

	$effect(() => {
		if (!canPreview) preview = null;
		if (!canDecide) {
			review = null;
			failure = null;
		}
	});

	async function loadStats() {
		const owner = scope;
		if (!owner || !current(owner)) return;
		statsRequest?.abort();
		const request = new AbortController();
		statsRequest = request;
		const stillCurrent = () => current(owner) && !request.signal.aborted;
		statsError = null;
		stats = null;
		try {
			const response = await adminFetch('/admin/quarantine/stats', { signal: request.signal, stillCurrent });
			const data = await response.json();
			if (stillCurrent()) stats = quarantineCounts(data);
		} catch (error) {
			if (stillCurrent()) statsError = error;
		}
	}

	async function loadRows(offset = 0) {
		const owner = scope;
		if (!owner || !current(owner) || locked || offset < 0 || offset > LAST_QUARANTINE_OFFSET) return;
		rowsRequest?.abort();
		const request = new AbortController();
		rowsRequest = request;
		const filter = { status, query, offset };
		requested = filter;
		const stillCurrent = () => current(owner) && !request.signal.aborted && requested === filter;
		const params = new SvelteURLSearchParams({
			status: filter.status, limit: String(QUARANTINE_WINDOW), offset: String(filter.offset)
		});
		if (filter.query) params.set('q', filter.query);
		preview = null;
		loading = true;
		rows = [];
		listError = null;
		applied = null;
		try {
			const response = await adminFetch('/admin/quarantine?' + params, { signal: request.signal, stillCurrent });
			const data = await response.json();
			if (!stillCurrent()) return;
			const result = quarantineItems(data, true);
			if (result.some((item) => item.status !== filter.status)) throw new Error('Unexpected quarantine status');
			rows = result;
			applied = filter;
		} catch (error) {
			if (stillCurrent()) listError = error;
		} finally {
			if (stillCurrent()) loading = false;
		}
	}

	function clearFilter(id?: string) {
		if (locked) return;
		if (id !== 'status') query = '';
		if (id !== 'query') status = 'active';
		void loadRows();
	}

	function eligible(item: QuarantineItem) {
		return !!scope && current(scope) && !loading && rows.includes(item) && item.status === 'active' &&
			applied?.status === status && applied.query === query && receipt?.item.id !== item.id;
	}

	async function readPreview(item: QuarantineItem, signal: AbortSignal) {
		const owner = scope;
		const stillCurrent = () => !!owner && current(owner) && canPreview && item === preview && eligible(item);
		const response = await adminFetch(`/admin/quarantine/${item.id}/preview`, { signal, stillCurrent });
		return response.json();
	}

	function openReview(item: QuarantineItem, command: Decision) {
		if (locked || !canDecide || !eligible(item)) return;
		review = { item, command };
		failure = null;
	}

	function closeReview() {
		if (busy) return;
		const verify = failure && failure !== 'refused';
		review = null;
		failure = null;
		if (verify) {
			preview = null;
			void loadRows(requested.offset);
			void loadStats();
		}
	}

	async function submit(target: Review) {
		const owner = scope;
		if (!owner || !canDecide || busy || review !== target || !eligible(target.item) ||
			(failure && failure !== 'refused')) return;
		const stillCurrent = () => current(owner) && review === target && canDecide;
		busy = true;
		failure = null;
		receipt = null;
		try {
			const response = await adminFetch(`/admin/quarantine/${target.item.id}/${target.command}`, {
				method: 'POST', stillCurrent
			});
			const confirmed = await accepted(response, target.command);
			if (!stillCurrent()) return;
			if (!confirmed) {
				failure = 'unconfirmed';
				return;
			}
			receipt = target;
		} catch (error) {
			if (stillCurrent()) failure = decisionFailure(error, true);
			return;
		} finally {
			if (current(owner)) busy = false;
		}
		preview = null;
		closeReview();
		void loadStats();
		void loadRows(requested.offset);
		await tick();
		if (current(owner)) result?.focus();
	}
</script>

{#snippet decisions(item: QuarantineItem)}
	<Button variant="secondary" disabled={!canDecide || locked || !eligible(item)} onclick={() => openReview(item, 'release')}>
		{t('quarantine.release')}
	</Button>
	<Button variant="ghost" disabled={!canDecide || locked || !eligible(item)} onclick={() => openReview(item, 'reject')}>
		{t('quarantine.reject')}
	</Button>
{/snippet}

{#if actor && scope?.actor === actor}
<div class="quarantine">
	<header>
		<h1>{t('admin.quarantine.title')}</h1>
		<p>{t('admin.quarantine.subtitle')}</p>
	</header>

	{#if receipt}
		<div class="notice" role="status" tabindex="-1" aria-label={t('quarantine.receipts')} bind:this={result}>
			<strong>{t(receipt.command === 'release' ? 'quarantine.released' : 'quarantine.rejected')}</strong>
			<bdi>{receipt.item.subject || t('quarantine.noSubject')}</bdi>
			<bdi>{receipt.item.recipient || t('quarantine.unknown')}</bdi>
			<span>#{receipt.item.id}</span>
		</div>
	{/if}
	{#if stats}
		<div class="actions" role="group" aria-label={t('quarantine.stats')}>
			<Badge variant="warning" label={t('quarantine.active') + ': ' + formatNumber(stats.active)} />
			<Badge variant="success" label={t('quarantine.released') + ': ' + formatNumber(stats.released)} />
			<Badge variant="danger" label={t('quarantine.rejected') + ': ' + formatNumber(stats.rejected)} />
			<span>{t('quarantine.statsHint')}</span>
		</div>
	{:else if statsError}
		<div class="notice" role="alert">
			<p>{t('quarantine.statsFailed')}</p>
			<Button variant="secondary" onclick={loadStats}>{t('common.retry')}</Button>
		</div>
	{/if}

	<div class="filters" bind:this={filters}>
		<Input type="search" label={t('quarantine.search')} value={query} disabled={locked}
			oninput={(event) => { query = event.currentTarget.value; void loadRows(); }} />
		<Select label={t('admin.filter.quarantine_status')} value={status} disabled={locked} onchange={(event) => {
			status = event.currentTarget.value as Status;
			void loadRows();
		}} options={[
			{ value: 'active', label: t('quarantine.active') },
			{ value: 'released', label: t('quarantine.released') },
			{ value: 'rejected', label: t('quarantine.rejected') }
		]} />
	</div>

	{#if loading}
		<ListSkeleton rows={5} variant="table" label={t('quarantine.loading')} />
	{:else if listError}
		{#if classifyAdminUnavailable(listError)}
			<AdminUnavailableState error={listError} onRetry={() => void loadRows(requested.offset)} />
		{:else}
			<div class="notice" role="alert">
				<p>{t('quarantine.loadFailed')}</p>
				<Button variant="secondary" onclick={() => loadRows(requested.offset)}>{t('common.retry')}</Button>
			</div>
		{/if}
	{:else if applied}
		<div role="group" aria-label={t('quarantine.applied')}>
			{#if applied.status === 'active'}<span>{t('quarantine.active')}</span>{/if}
			{#if chips.length}
				<FilterBar {chips} focusFallbackEl={filters?.querySelector('input') ?? null}
					onRemoveChip={(chip) => clearFilter(chip.id)} onClearAll={() => clearFilter()} />
			{/if}
		</div>
		<nav aria-label={t('quarantine.pages')}>
			<div>
				{#if rows.length}
					<span aria-live="polite">{formatNumber(applied.offset + 1)}–{formatNumber(applied.offset + rows.length)}</span>
				{/if}
				<span>{t(applied.offset >= LAST_QUARANTINE_OFFSET ? 'quarantine.limit' : 'quarantine.window')}</span>
			</div>
			<div class="actions">
				<Button variant="secondary" disabled={locked || applied.offset === 0}
					onclick={() => loadRows(requested.offset - QUARANTINE_WINDOW)}>{t('quarantine.previous')}</Button>
				<Button variant="secondary" disabled={locked || rows.length < QUARANTINE_WINDOW || applied.offset >= LAST_QUARANTINE_OFFSET}
					onclick={() => loadRows(requested.offset + QUARANTINE_WINDOW)}>{t('quarantine.next')}</Button>
			</div>
		</nav>

		{#if rows.length === 0}
			<EmptyState title={t(applied.offset ? 'quarantine.end' : 'admin.quarantine.empty')} />
		{:else}
			<Card flush>
				<Table {columns} {rows} rowKey={(item) => String(item.id)} scrollLabel={t('admin.quarantine.title')}>
					{#snippet cell(item, col)}
						{#if col.key === 'message'}
							<bdi class="subject">{item.subject || t('quarantine.noSubject')}</bdi>
							<bdi>{item.fromAddr || t('quarantine.unknown')}</bdi>
							<time datetime={item.quarantinedAt}>{date.format(Date.parse(item.quarantinedAt))}</time>
						{:else if col.key === 'recipient'}
							<span class="compact-label">{t('quarantine.recipient')}</span>
							<bdi>{item.recipient || t('quarantine.unknown')}</bdi>
						{:else if col.key === 'reason'}
							<bdi>{item.reason}</bdi>
							{#if item.virusName}<bdi>{item.virusName}</bdi>{/if}
						{:else if col.key === 'status'}
							<Badge variant={item.status === 'active' ? 'warning' : item.status === 'released' ? 'success' : 'danger'}
								label={t('quarantine.' + item.status)} />
						{:else}
							<div class="actions">
								<Button variant="ghost" disabled={!canPreview || locked || !eligible(item)}
									onclick={() => { if (canPreview && eligible(item)) preview = item; }}>{t('quarantine.preview')}</Button>
								{@render decisions(item)}
							</div>
						{/if}
					{/snippet}
				</Table>
			</Card>
		{/if}
	{/if}
</div>

{#if preview && canPreview}
	{@const item = preview}
	{#key item}
		<QuarantinePreview {item} read={(signal) => readPreview(item, signal)} onClose={() => { if (!locked) preview = null; }}>
			{#snippet actions()}{@render decisions(item)}{/snippet}
		</QuarantinePreview>
	{/key}
{/if}

{#if review}
	{@const target = review}
	{@const item = target.item}
	{@const reject = target.command === 'reject'}
	{@const title = t(reject ? 'quarantine.rejectTitle' : 'quarantine.releaseTitle')}
	{@const verify = failure !== null && failure !== 'refused'}
	<Dialog open {title} focusableBody onClose={busy ? undefined : closeReview}>
		{#snippet children()}
			<div class="review">
				<bdi class="subject">{item.subject || t('quarantine.noSubject')}</bdi>
				<span>{t('quarantine.from')} <bdi>{item.fromAddr || t('quarantine.unknown')}</bdi></span>
				<span>{t('quarantine.recipient')} <bdi>{item.recipient || t('quarantine.unknown')}</bdi></span>
				<span>{t('quarantine.reason')} <bdi>{item.reason} {item.virusName || ''}</bdi></span>
				<span>#{item.id} · {date.format(Date.parse(item.quarantinedAt))}</span>
				<p>{t(reject ? 'quarantine.adminReject' : 'quarantine.adminRelease')}</p>
				{#if busy}<p role="status">{t('quarantine.submitting')}</p>{/if}
				{#if failure}<p role="alert">{t('quarantine.' + failure)}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<div class="actions">
				<Button variant="secondary" disabled={busy} onclick={closeReview}>{t(verify ? 'quarantine.check' : 'common.cancel')}</Button>
				<Button variant={reject ? 'danger' : 'primary'} disabled={busy || verify || !canDecide || !eligible(item)}
					onclick={() => submit(target)}>{title}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}
{/if}

<style>
	.filters { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: var(--space-3); }
	.compact-label { display: none; }
	.notice:focus-visible { outline: var(--space-0-5) solid var(--text-accent); }
	.quarantine {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1 { margin: 0 0 var(--space-2); font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	p { max-inline-size: 72ch; margin: 0; line-height: 1.5; }
	header p, time { color: var(--text-secondary); }
	time, nav { font-variant-numeric: tabular-nums; }
	bdi, time { display: block; overflow-wrap: anywhere; }
	bdi.subject { font-weight: var(--weight-semibold); }
	nav, .actions, .notice { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }
	nav { justify-content: space-between; }
	.notice {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		border-radius: var(--radius-md);
	}
	.notice bdi { display: inline; }
	[role="alert"] { color: var(--danger-fg); }
	.review { display: grid; gap: var(--space-2); overflow-wrap: anywhere; }
	.quarantine :global(.sj-table td) { white-space: normal; overflow-wrap: anywhere; }
	.actions :global(.sj-btn), .notice :global(.sj-btn) {
		height: auto;
		min-height: var(--row-height);
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (max-width: 767px) {
		.filters { grid-template-columns: minmax(0, 1fr); }
		.compact-label { display: block; color: var(--text-secondary); }
		.quarantine :global(.sj-table), .quarantine :global(.sj-table tbody) { display: block; }
		.quarantine :global(.sj-table thead) { position: absolute; clip-path: inset(50%); }
		.quarantine :global(.sj-table tr) { display: grid; grid-template-columns: minmax(0, 1fr); padding: var(--space-2); border-bottom: 1px solid var(--border-default); }
		.quarantine :global(.sj-table td) { height: auto; border: 0; padding: var(--space-1); }
		.quarantine :global(.sj-table td:last-child) { padding-block-end: var(--space-2); }
	}

	@media (forced-colors: active) {
		[role="alert"] { color: CanvasText; }
		.notice:focus-visible, .filters :global(.sj-input:focus-visible), .filters :global(.sj-select:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
