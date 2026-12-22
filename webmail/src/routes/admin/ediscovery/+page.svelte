<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { derived } from 'svelte/store';
	import { SvelteSet } from 'svelte/reactivity';
	import { Button, Dialog, Input, showToast } from '$lib/components/ui';
	import { adminFetch } from '$lib/admin/client';
	import { adminConsoles, adminPermissions, authGeneration, authenticated, impersonating, user } from '$lib/stores/auth';
	import { t } from '$lib/i18n';
	import EvidenceRows from '../EvidenceRows.svelte';
	import { id, readCases, readHold, readJob, record, statusOf, type ActiveCase, type Criteria, type MailRow } from '../evidenceRows';
	import { deliverEvidenceFile, EvidenceFileError } from './evidenceFile';

	type Scope = Criteria & { caseId: number | null; caseName: string };
	type ReviewJob = { id: number; scope: Scope };
	type Action = 'hold' | 'export';
	type Confirmation = { kind: Action; job: ReviewJob; rows: MailRow[]; ids: number[] };
	type Result = ReturnType<typeof readJob>;

	const mailReader = ['domains.read', 'queue.read', 'reports.read', 'mail.pipeline', 'mail.security'];
	const tr = (key: string, params?: Record<string, string>) => t('admin.evidence_review.' + key, params);
	const selected = new SvelteSet<number>();
	let access = $state({ identity: '', eligible: false, write: false, export: false });
	let cases = $state<ActiveCase[]>([]);
	let casesLoading = $state(false);
	let casesFailed = $state(false);
	let caseId = $state<number | null>(null);
	let keywords = $state('');
	let fromAddr = $state('');
	let dateFrom = $state('');
	let dateTo = $state('');
	let filters = $state<HTMLFormElement>();
	let applied = $state.raw<Scope | null>(null);
	let job = $state.raw<ReviewJob | null>(null);
	let result = $state.raw<Result | null>(null);
	let waiting = $state<'starting' | 'pending' | 'running' | null>(null);
	let retryStatus = $state(false);
	let error = $state('');
	let receipt = $state('');
	let confirmation = $state.raw<Confirmation | null>(null);
	let busy = $state(false);
	let holdBlocked = $state(false);
	let exportBlocked = $state(false);
	let trigger: HTMLElement | null = null;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let request: AbortController | undefined;
	let caseRequest: AbortController | undefined;
	let action: AbortController | undefined;

	const canSearch = $derived(access.eligible && access.write && access.export &&
		!casesLoading && !casesFailed && !busy && !waiting && !confirmation);
	const evidenceReady = $derived(job?.scope.caseId != null && result?.status === 'complete' && result.rows.length > 0);
	const holdOff = $derived(!evidenceReady || !selected.size || !access.write || !access.export || busy || holdBlocked);
	const exportOff = $derived(!evidenceReady || !selected.size || !access.export || busy || exportBlocked);

	function cancelAction() {
		action?.abort();
		action = undefined;
		busy = false;
		confirmation = null;
		trigger = null;
	}

	function resetSearch() {
		request?.abort();
		request = undefined;
		clearTimeout(timer);
		cancelAction();
		selected.clear();
		waiting = null;
		applied = null;
		job = null;
		result = null;
		receipt = error = '';
		retryStatus = holdBlocked = exportBlocked = false;
	}

	function clearScope() {
		caseRequest?.abort();
		caseRequest = undefined;
		cases = [];
		casesLoading = casesFailed = false;
		caseId = null;
		keywords = fromAddr = dateFrom = dateTo = '';
		resetSearch();
	}

	function withdraw(message: string) {
		clearScope();
		access = { ...access, eligible: false };
		error = tr(message);
	}

	onMount(() => {
		const stop = derived(
			[adminConsoles, adminPermissions, authGeneration, authenticated, impersonating, user],
			([consoles, permissions, generation, isAuthenticated, delegated, actor]) => ({
				identity: JSON.stringify([generation, isAuthenticated, delegated, actor?.userId, actor?.email]),
				eligible: isAuthenticated && !!actor && consoles.includes('mail') && mailReader.some((p) => permissions.includes(p)),
				write: isAuthenticated && permissions.includes('compliance.write'),
				export: isAuthenticated && permissions.includes('mail.export')
			})
		).subscribe((next) => {
			const previous = access;
			access = next;
			if (next.identity !== previous.identity || !next.eligible || !previous.eligible) {
				clearScope();
				if (next.eligible) void loadCases();
			} else if (!next.export && previous.export) {
				resetSearch();
			} else if (!next.write && previous.write) {
				if (waiting) resetSearch();
				if (confirmation?.kind === 'hold') cancelAction();
			}
		});
		return () => { stop(); clearScope(); };
	});

	async function loadCases() {
		if (!access.eligible || casesLoading) return;
		resetSearch();
		caseId = null;
		cases = [];
		casesLoading = true;
		casesFailed = false;
		const controller = new AbortController();
		caseRequest = controller;
		const current = () => controller === caseRequest && !controller.signal.aborted && access.eligible;
		try {
			const response = await adminFetch('/admin/ediscovery/cases', { signal: controller.signal, stillCurrent: current });
			if (!current()) return;
			if (response.status !== 200) throw new Error();
			const data: unknown = await response.json();
			if (current()) cases = readCases(data);
		} catch (failure) {
			if (!current()) return;
			const status = statusOf(failure);
			if (status === 401) withdraw('session_unauthorized');
			else if (status === 403) withdraw('cases_denied');
			else casesFailed = true;
		} finally {
			if (current()) casesLoading = false;
		}
	}

	function focusFilter() {
		filters?.querySelector<HTMLInputElement>('input')?.focus();
	}

	function summary(scope: Scope) {
		const parts = [scope.caseId === null ? tr('unbound_case') : scope.caseName + ' (#' + scope.caseId + ')'];
		if (scope.keywords) parts.push(tr('keywords_label') + ' ' + scope.keywords);
		if (scope.fromAddr) parts.push(tr('from_label') + ' ' + scope.fromAddr);
		if (scope.dateFrom) parts.push(tr('date_from') + ' ' + scope.dateFrom);
		if (scope.dateTo) parts.push(tr('date_to') + ' ' + scope.dateTo);
		return parts.join(' · ');
	}

	function active(controller: AbortController) {
		return controller === request && !controller.signal.aborted && access.eligible && access.export;
	}

	async function search() {
		if (!canSearch) return;
		resetSearch();
		const criteria: Criteria = { keywords: keywords.trim() };
		if (fromAddr.trim()) criteria.fromAddr = fromAddr.trim();
		if (dateFrom) criteria.dateFrom = dateFrom;
		if (dateTo) criteria.dateTo = dateTo;
		if (!criteria.keywords && !criteria.fromAddr) { error = tr('validation'); return; }
		if (dateFrom && dateTo && dateFrom > dateTo) { error = tr('date_order'); return; }
		const chosen = cases.find((entry) => entry.id === caseId);
		if (caseId !== null && !chosen) { error = tr('case_unavailable'); return; }
		const scope = { ...criteria, caseId, caseName: chosen?.name ?? '' };
		waiting = 'starting';
		const controller = new AbortController();
		request = controller;
		const current = () => active(controller) && access.write;
		try {
			const response = await adminFetch('/admin/ediscovery/search', {
				method: 'POST',
				body: JSON.stringify({ ...criteria, name: tr('search_name'), caseId: chosen?.id }),
				signal: controller.signal, stillCurrent: current
			});
			if (!current()) return;
			if (response.status !== 202) throw new Error();
			const data: unknown = await response.json();
			if (!current()) return;
			if (!record(data) || !id(data.id) || data.status !== 'pending') throw new Error();
			applied = scope;
			job = { id: data.id, scope };
			waiting = 'pending';
			schedule(job, controller);
		} catch (failure) {
			if (!current()) return;
			waiting = null;
			applied = null;
			const status = statusOf(failure);
			if (status === 401) withdraw('session_unauthorized');
			else error = tr(status === 403 ? 'search_denied' : status === 400 ? 'validation' : 'search_start_failed');
		}
	}

	function schedule(target: ReviewJob, controller: AbortController) {
		clearTimeout(timer);
		timer = setTimeout(() => poll(target, controller), 2000);
	}

	async function poll(target: ReviewJob, controller: AbortController) {
		const current = () => active(controller) && job === target;
		if (!current()) return;
		let received = false;
		try {
			const response = await adminFetch('/admin/ediscovery/' + target.id, {
				signal: controller.signal, stillCurrent: current
			});
			if (!current()) return;
			received = true;
			if (response.status !== 200) throw new Error();
			const data: unknown = await response.json();
			if (!current()) return;
			const parsed = readJob(data, target.id, target.scope.caseId, target.scope);
			if (parsed.status === 'pending' || parsed.status === 'running') {
				waiting = parsed.status;
				schedule(target, controller);
				return;
			}
			waiting = null;
			if (parsed.status === 'failed') error = tr('search_failed');
			else if (parsed.status === 'cancelled') error = tr('search_cancelled');
			else if (parsed.status === 'unavailable' && target.scope.caseId !== null) error = tr('search_unavailable');
			else result = parsed;
		} catch (failure) {
			if (!current()) return;
			waiting = null;
			const status = statusOf(failure);
			if (status === 401) { withdraw('session_unauthorized'); return; }
			if (status === 403) { withdraw('status_denied'); return; }
			retryStatus = !received && (status === undefined || status === 429 || status === 503);
			error = tr(retryStatus ? 'search_transient' : 'search_status_failed');
		}
	}

	function resume() {
		if (!job || !request || !retryStatus || waiting || !active(request)) return;
		error = '';
		retryStatus = false;
		waiting = 'pending';
		void poll(job, request);
	}

	function selectAll(on: boolean) {
		if (!evidenceReady || confirmation || !result || busy) return;
		selected.clear();
		if (on) for (const row of result.rows) selected.add(row.id);
	}

	function toggle(rowId: number) {
		if (!evidenceReady || confirmation || busy || !result?.rows.some((row) => row.id === rowId)) return;
		if (selected.has(rowId)) selected.delete(rowId);
		else selected.add(rowId);
	}

	function openBox(kind: Action, source: HTMLElement) {
		if (!job || !result || confirmation || (kind === 'hold' ? holdOff : exportOff)) return;
		const rows = result.rows.filter((row) => selected.has(row.id));
		if (!rows.length || rows.length !== selected.size || rows.length > 500) return;
		confirmation = { kind, job, rows, ids: rows.map(row => row.id) };
		trigger = source;
		error = receipt = '';
	}

	async function closeBox() {
		if (busy) return;
		const origin = trigger;
		cancelAction();
		await tick();
		if (origin?.isConnected && !origin.matches(':disabled')) origin.focus();
		else focusFilter();
	}

	async function confirmAction() {
		const target = confirmation;
		if (busy || !target || target.job.scope.caseId == null || target.job !== job) return;
		const isHold = target.kind === 'hold';
		if (isHold ? holdOff : exportOff) return;
		const { ids } = target;
		const controller = new AbortController();
		action = controller;
		const current = () => action === controller && !controller.signal.aborted &&
			confirmation === target && target.job === job && access.export && access.eligible &&
			(!isHold || access.write) && ids.length === selected.size &&
			ids.every((key) => selected.has(key) && result?.rows.some(row => row.id === key));
		if (!current()) return;
		busy = true;
		const opts = { signal: controller.signal, stillCurrent: current };
		try {
			if (isHold) {
				const response = await adminFetch('/admin/ediscovery/hold', {
					...opts, method: 'POST', body: JSON.stringify({ ids })
				});
				if (!current()) return;
				if (response.status !== 200) throw new Error();
				const data: unknown = await response.json();
				if (!current()) return;
				const held = readHold(data, ids.length);
				holdBlocked = true;
				receipt = tr('hold_result', { held: String(held.held), total: String(held.total) });
				showToast(receipt, { variant: held.held === held.total ? 'success' : 'default' });
			} else {
				const caseNumber = target.job.scope.caseId;
				const path = '/admin/ediscovery/export?caseId=' + caseNumber + '&ids=' + ids.join(',');
				const response = await adminFetch(path, { ...opts, method: 'GET' });
				if (!current()) return;
				await deliverEvidenceFile(response, caseNumber, ids, controller.signal, current);
				if (!current()) return;
				receipt = tr('export_success');
			}
		} catch (failure) {
			if (!current()) return;
			const status = statusOf(failure);
			if (status === 401) { withdraw('session_unauthorized'); return; }
			if (!isHold && status === 403) { withdraw('export_denied'); return; }
			if (isHold) {
				holdBlocked = true;
				error = tr(status === 403 ? 'hold_denied' : status === 400 ? 'hold_failed' : 'hold_unknown');
			} else {
				exportBlocked = true;
				error = failure instanceof EvidenceFileError ? failure.message : tr('export_failed');
			}
		} finally {
			if (action === controller) { busy = false; await closeBox(); }
		}
	}
</script>

<header class="page-header"><h1>{tr('title')}</h1></header>
<div class="evidence">
	{#if error}<p class="error" role="alert">{error}</p>{/if}
	{#if !access.eligible}
		{#if !error}<p role="status">{tr('no_permission')}</p>{/if}
	{:else}
		<section class="case-picker">
			<label for="case-select">{tr('case')}</label>
			<select
				id="case-select" value={caseId === null ? '' : String(caseId)}
				disabled={casesLoading || casesFailed || busy}
				onchange={(event) => {
					resetSearch();
					const value = event.currentTarget.value;
					caseId = value === '' ? null : Number(value);
				}}
			>
				<option value="">{tr('unbound_case')}</option>
				{#each cases as item (item.id)}
					<option value={String(item.id)}>{item.name} (#{item.id})</option>
				{/each}
			</select>
			{#if casesLoading}
				<span role="status">{tr('cases_loading')}</span>
			{:else if casesFailed}
				<span role="alert">{tr('cases_error')}</span>
				<Button variant="secondary" onclick={loadCases}>{tr('retry')}</Button>
			{:else if cases.length === 0}
				<span role="status">{tr('cases_empty')}</span>
			{/if}
		</section>

		<form bind:this={filters} onsubmit={(event) => { event.preventDefault(); void search(); }}
			oninput={() => { if (!busy) resetSearch(); }}>
			<Input label={tr('keywords_label')} type="search" placeholder={tr('keywords_placeholder')} bind:value={keywords} disabled={busy} />
			<Input label={tr('from_label')} placeholder={tr('from_placeholder')} bind:value={fromAddr} disabled={busy} />
			<Input label={t('admin.filter.start_date')} id="ediscovery-start-date" type="date" bind:value={dateFrom} disabled={busy} />
			<Input label={t('admin.filter.end_date')} id="ediscovery-end-date" type="date" bind:value={dateTo} disabled={busy} />
			<Button type="submit" variant="primary" disabled={!canSearch}>{tr('search')}</Button>
		</form>

		{#if applied}
			<section class="applied"><strong>{tr('applied_filters')}</strong> {summary(applied)}</section>
		{/if}
		<div role="status">
			{#if waiting}
				{tr('searching_status', { status: tr(waiting === 'running' ? 'status_running' : 'status_pending') })}
			{:else if result && applied?.caseId === null}
				{result.total === undefined ? tr('unbound_no_total') : tr('unbound_count_only', { count: String(result.total) })}
			{:else if receipt}
				{receipt}
			{:else if !access.write || !access.export}
				{tr('search_permissions')}
			{:else if !casesLoading && !casesFailed && !applied && !job && !error}
				{tr('intro')}
			{/if}
		</div>

		{#if result?.status === 'complete' && applied?.caseId != null}
			{#if result.total === 0}
				<p>{tr('zero_title')}</p>
				<Button variant="secondary" onclick={focusFilter}>{tr('adjust_search')}</Button>
			{:else if evidenceReady}
				<div class="result-bar">
					<strong>{tr('result_summary', { count: String(result.total), status: tr('status_complete') })}</strong>
					<Button variant="secondary" disabled={holdOff} onclick={(e) => openBox('hold', e.currentTarget)}>
						{tr('hold', { count: String(selected.size) })}
					</Button>
					<Button variant="primary" disabled={exportOff} onclick={(e) => openBox('export', e.currentTarget)}>
						{tr('export', { count: String(selected.size) })}
					</Button>
				</div>
				{#if result.total && result.rows.length < result.total}
					<p>{tr(result.rows.length === 500 ? 'results_capped' : 'results_partial',
						{ shown: String(result.rows.length), total: String(result.total) })}</p>
				{/if}
				<EvidenceRows rows={result.rows} {selected} disabled={busy || !!confirmation} {toggle} {selectAll} />
			{/if}
		{:else if retryStatus}
			<Button variant="secondary" disabled={busy} onclick={resume}>{tr('retry_status')}</Button>
		{/if}
	{/if}
</div>

{#if confirmation}
	{@const snapshot = confirmation}
	<Dialog open={true} title={snapshot.kind === 'hold' ? tr('hold_title') : tr('export_title')}
		onClose={() => void closeBox()}>
		{#snippet children()}
			{#if snapshot.kind === 'hold'}
				<p>{tr('hold_body', { count: String(snapshot.ids.length) })}</p>
			{:else}
				<p>{tr('export_body', { count: String(snapshot.ids.length), caseName: snapshot.job.scope.caseName })}</p>
			{/if}
			<p class="applied">{tr('confirm_scope', { filters: summary(snapshot.job.scope) })}</p>
			<ul>
				{#each snapshot.rows as row (row.id)}
					<li>{row.subject.trim() || t('admin.result_review.untitled')} · {row.mailbox} · {row.from}</li>
				{/each}
			</ul>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={busy} onclick={() => void closeBox()}>{t('common.cancel')}</Button>
			<Button variant={snapshot.kind === 'hold' ? 'danger' : 'primary'} disabled={busy} onclick={confirmAction}>
				{snapshot.kind === 'hold' ? tr('hold_confirm') : tr('export_confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.evidence, .case-picker {
		min-width: 0;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		overflow-wrap: anywhere;
	}
	.case-picker { gap: var(--space-1); }
	.case-picker label { font-weight: 600; font-size: var(--text-sm); }
	select {
		color: var(--text-primary);
		background: var(--surface-page);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		min-height: var(--control-height);
		font: inherit;
		min-width: 0;
		width: 100%;
	}
	select:focus-visible { outline: 2px solid var(--accent); outline-offset: var(--space-1); }
	form {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr));
		align-items: end;
		gap: var(--space-2);
	}
	.result-bar { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }
	.result-bar strong { margin-inline-end: auto; }
	.applied { color: var(--text-secondary); }
	li, p { overflow-wrap: anywhere; }
	li { padding-block: var(--space-1); }
	.error { color: var(--danger-fg); }

	@media (max-width: 48rem), (pointer: coarse) {
		select, form :global(input), form :global(button), .result-bar :global(button) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		select:focus-visible { outline-color: Highlight; }
	}
</style>
