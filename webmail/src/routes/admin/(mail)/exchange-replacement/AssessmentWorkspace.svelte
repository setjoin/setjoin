<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { locale, t } from '$lib/i18n';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { getUnavailableStatus } from '$lib/admin/unavailable';
	import { adminExchangeRegistry, adminExchangeProjects, adminExchangeRuns,
		adminExchangeResolveClaims, adminExchangeAudit, adminExchangeDecision, adminExchangeDelete,
		adminExchangePublish, type ExchangeRegistryProjection, type ExchangeAssessmentProject,
		type ExchangeAssessmentRun } from '$lib/admin/client';
	import type { MailScope } from '../mailScope';
	import AssessmentDecision from './AssessmentDecision.svelte';
	import AssessmentDeletion from './AssessmentDeletion.svelte';
	import AssessmentControls from './AssessmentControls.svelte';
	import DigestField from './DigestField.svelte';

	let { scope }: { scope: MailScope } = $props();

	const views = ['overview', 'assessments', 'outcomes', 'mappings', 'documents', 'settings'] as const;
	const permissions = ['read','run','decide','attest','audit','publish','delete'].map(key => 'exchange.assessment.' + key);
	const can = (key: string) => scope.can('exchange.assessment.' + key);
	let view = $state<(typeof views)[number]>('overview');
	let language = $state<'en' | 'zh' | ''>('');
	const documentLanguage = $derived(language || ($locale === 'zh' ? 'zh' : 'en'));

	let registry = $state.raw<ExchangeRegistryProjection | null>(null);
	let projects = $state.raw<ExchangeAssessmentProject[]>([]);
	let runs = $state.raw<ExchangeAssessmentRun[]>([]);
	let projectId = $state<number | null>(null);
	let runId = $state<number | null>(null);
	const project = $derived(projects.find(item => item.id === projectId) ?? null);
	const run = $derived(runs.find(item => item.id === runId) ?? null);
	let sequence = $state(0);
	let request = new AbortController();
	let loading = $state(false);
	let failed = $state(false);
	let busy = $state(false);
	let error = $state('');
	let receipt = $state('');
	let history = $state<{ claims: number; evidence: number } | null>(null);
	let projection = $state('');
	let publishDigest = $state('');

	function retire() {
		request.abort();
		request = new AbortController();
		sequence++;
		loading = busy = failed = false;
		receipt = error = publishDigest = projection = '';
		history = null;
	}

	function context() {
		const captured = request;
		const signal = AbortSignal.any([scope.signal, captured.signal]);
		return { signal, stillCurrent: () => scope.stillCurrent() && request === captured && !signal.aborted };
	}

	function denied(cause: unknown, auditRead = false) {
		const status = getUnavailableStatus(cause);
		if (status !== 401 && (status !== 403 || auditRead)) return false;
		scope.deny();
		return true;
	}

	async function load(id?: number, keepRun?: number | null, changeConfirmed = '') {
		if (!can('read')) return;
		retire();
		const current = context();
		loading = true;
		runs = [];
		runId = null;
		receipt = changeConfirmed;
		if (id !== undefined) projectId = id;
		try {
			const previous = projectId;
			if (id === undefined) {
				const [catalog, rows] = await Promise.all([adminExchangeRegistry(current), adminExchangeProjects(current)]);
				if (!current.stillCurrent()) return;
				projects = rows;
				registry = catalog;
				projectId = previous ?? rows[0]?.id ?? null;
			}
			const selected = projectId;
			if (selected === null) return;
			if (!projects.some(row => row.id === selected)) {
				projectId = null;
				error = 'selection_changed';
				return;
			}
			const rows = await adminExchangeRuns(selected, current);
			if (!current.stillCurrent()) return;
			if (rows.some(row => row.projectId !== selected)) throw new Error('Assessment scope changed');
			runs = rows;
			if (keepRun && !rows.some(row => row.id === keepRun)) {
				error = 'selection_changed';
				return;
			}
			runId = keepRun ?? rows[0]?.id ?? null;
		} catch (cause) {
			if (current.stillCurrent() && !denied(cause)) {
				runId = keepRun ?? null;
				failed = true;
			}
		} finally {
			if (current.stillCurrent()) loading = false;
		}
	}

	onMount(() => {
		void load();
		return () => request.abort();
	});

	function selectProject(value: string) {
		const id = Number(value);
		if (projects.some(row => row.id === id)) void load(id);
	}
	function selectRun(value: string) {
		const id = Number(value);
		if (!runs.some(row => row.id === id && row.projectId === projectId)) return;
		retire();
		runId = id;
	}

	type Guard = ReturnType<typeof context>;
	async function act(permission: string, success: string, send: (guard: Guard) => Promise<unknown>) {
		if (busy || failed || loading || !can('read') || !can(permission)) return false;
		const current = context();
		const selected = runId;
		busy = true;
		error = receipt = projection = '';
		history = null;
		try {
			await send(current);
			if (!current.stillCurrent()) return false;
			await load(undefined, success === 'run_created' ? null : selected, success);
			return true;
		} catch (cause) {
			if (!current.stillCurrent() || denied(cause)) return false;
			const code = getUnavailableStatus(cause);
			if (code === 400 || code === 422) error = 'rejected';
			else { failed = true; error = 'uncertain'; }
			return false;
		} finally {
			if (current.stillCurrent()) busy = false;
		}
	}

	async function audit(resolve: boolean) {
		const selected = run;
		if (!selected || selected.projectId !== projectId || busy || loading || failed || !can('read') || !can('audit')) return;
		const current = context();
		busy = true;
		history = null;
		error = '';
		let reading = !resolve;
		try {
			if (resolve) {
				projection = receipt = '';
				const result = await adminExchangeResolveClaims(selected.id, selected.generation, current);
				if (!current.stillCurrent() || !can('audit')) return;
				if (result.run_id !== selected.id || result.run_generation !== selected.generation
					|| typeof result.projection_digest !== 'string' || !/^[a-f0-9]{64}$/.test(result.projection_digest)) {
					throw new Error('Unconfirmed resolution');
				}
				// Resolution commits without advancing the run generation. A separate
				// fresh-authority check may still deny the following audit read.
				receipt = 'resolved';
				projection = result.projection_digest;
				reading = true;
			}
			const data = await adminExchangeAudit(selected.id, current);
			if (!current.stillCurrent()) return;
			history = { claims: data.claims.length, evidence: data.evidence.length };
		} catch (cause) {
			if (!current.stillCurrent() || denied(cause, reading)) return;
			if (reading) error = getUnavailableStatus(cause) === 403 ? 'audit_denied' : 'audit_error';
			else { failed = true; error = 'uncertain'; }
		} finally {
			if (current.stillCurrent()) busy = false;
		}
	}

	async function decide(input: Parameters<typeof adminExchangeDecision>[1]) {
		const selected = run;
		if (!selected || selected.projectId !== projectId || selected.generation !== input.expectedGeneration
			|| !['partial','blocked','ready'].includes(selected.state)
			|| !registry?.capabilities.some(item => item.id === input.capabilityId)) return false;
		return act('decide', 'decided', guard => adminExchangeDecision(selected.id, input, guard));
	}

	async function remove(input: Parameters<typeof adminExchangeDelete>[1]) {
		const selected = project;
		if (!selected || (input.scope !== 'project' && (!run || input.runId !== run.id || run.projectId !== selected.id))) return false;
		return act('delete', 'requested', guard => adminExchangeDelete(selected.id, input, guard));
	}

	function publish() {
		const selected = run;
		const digest = publishDigest;
		if (!selected || selected.projectId !== projectId || !/^[a-f0-9]{64}$/.test(digest)) return;
		void act('publish', 'published', guard => adminExchangePublish(selected.id, digest, guard));
	}
</script>

<svelte:head><title>{t('admin.assessment.title')} · Setjoin</title></svelte:head>

<section class="assessment" aria-labelledby="exchange-title">
	<header>
		<div>
			<h1 id="exchange-title">{t('admin.assessment.title')}</h1>
			<p>{t('admin.assessment.warning')}</p>
		</div>
		<div class="language">
			<label for="exchange-docs">{t('admin.assessment.language')}</label>
			<select id="exchange-docs" value={documentLanguage} aria-describedby="exchange-docs-note"
				onchange={(e) => language = e.currentTarget.value === 'zh' ? 'zh' : 'en'}>
				<option value="en">English</option><option value="zh">中文</option>
			</select>
			<small id="exchange-docs-note">{t('admin.assessment.language_help')}</small>
		</div>
	</header>
	{#if can('read')}
		<div class="context">
			<div>
				<label for="exchange-project">{t('admin.assessment.project')}</label>
				<select id="exchange-project" value={projectId ?? ''} onchange={(event) => selectProject(event.currentTarget.value)}
					disabled={!projects.length}>
					{#if !project}<option value="">{t(projects.length ? 'admin.assessment.no_selection' : 'admin.assessment.no_projects')}</option>{/if}
					{#each projects as row (row.id)}<option value={row.id}>{row.name} · #{row.id}</option>{/each}
				</select>
				{#if project}<p>{project.name} · #{project.id} · {project.state}</p>{/if}
			</div>
			<div>
				<label for="exchange-run">{t('admin.assessment.run')}</label>
				<select id="exchange-run" value={runId ?? ''} disabled={loading || failed || !runs.length}
					onchange={(event) => selectRun(event.currentTarget.value)}>
					{#if !run}<option value="">—</option>{/if}
					{#each runs as row (row.id)}<option value={row.id}>#{row.id} · {row.state}</option>{/each}
				</select>
				{#if run}<p>{t('admin.assessment.generation')} {run.generation} · {run.supportCellId}</p>{/if}
			</div>
			<div>
				<span>{t('admin.assessment.registry')}</span><strong>{registry ? 'v' + registry.registryVersion : '—'}</strong>
				<Button variant="secondary" disabled={busy || loading} onclick={() => load(undefined, runId)}>{t('admin.assessment.refresh')}</Button>
			</div>
		</div>
	{/if}
	<nav aria-label={t('admin.assessment.views')}>
		{#each views as name (name)}
			<button class:active={view === name} aria-current={view === name ? 'page' : undefined}
				onclick={() => view = name}>{t('admin.assessment.' + name)}</button>
		{/each}
	</nav>

	{#if receipt}<p role="status">{t('admin.assessment.' + receipt)}</p>{/if}
	{#if failed || error}
		<div role="alert">
			<span>{t('admin.assessment.' + (error || 'failed'))}</span>
			{#if failed}<Button variant="secondary" onclick={() => load(undefined, runId)}>{t('admin.assessment.retry')}</Button>{/if}
		</div>
	{/if}
	{#key sequence}
		{#if view === 'settings'}
			<h2>{t('admin.assessment.permissions')}</h2>
			<ul>
				{#each permissions as permission (permission)}
					<li><code>{permission}</code><span>{t(scope.can(permission) ? 'admin.assessment.granted' : 'admin.assessment.missing')}</span></li>
				{/each}
			</ul>
			{#if !project}
				<p>{t('admin.assessment.no_selection')}</p>
			{:else if can('read') && !loading && !failed && can('delete')}
				<AssessmentDeletion {scope} {project} {run} {busy} submit={remove} />
			{/if}
		{:else if !can('read')}
			<p>{t('admin.transfer.unavailable')}</p>
		{:else if loading}
			<ListSkeleton rows={3} label={t('loading.admin')} />
		{:else if !failed && registry}
			{#if view === 'overview'}
				<div class="cards">
					<article><h2>{t('admin.assessment.status')}</h2><strong>{run?.state ?? t('admin.assessment.not_started')}</strong><p>{t('admin.assessment.window', { count: String(runs.length) })}</p></article>
					<article><h2>{t('admin.assessment.coverage')}</h2><p>{t('admin.assessment.unreviewed')}</p></article>
					<article><h2>{t('admin.assessment.claims')}</h2><strong>OFF</strong><p>{t('admin.assessment.off')}</p></article>
				</div>
			{:else if view === 'assessments'}
				<AssessmentControls {project} {run} {runs} {registry} {scope} {busy} {act} />
			{:else if view === 'outcomes'}
				<h2>{t('admin.assessment.registry_outcomes')}</h2>
				<p>{t('admin.assessment.count', { n: String(registry.capabilities.length) })}</p>
				<div class="cards outcomes">
					{#each registry.capabilities as capability (capability.id)}
						<article>
							<small>{capability.category}</small>
							<h3 lang={documentLanguage}>{capability.outcome[documentLanguage]}</h3>
							<code>{capability.id}</code>
							<p>{t('admin.assessment.mapping_max')} {capability.mappingMaximum}</p>
							<p>{t('admin.assessment.claim_max')} {capability.claimMaximum}</p>
						</article>
					{/each}
				</div>
			{:else if view === 'mappings'}
				<h2>{t('admin.assessment.reviews')}</h2>
				{#if can('decide') && project && run}
					<AssessmentDecision {scope} {project} {run} {busy} capabilities={registry.capabilities} submit={decide} />
				{:else}<p>{t('admin.assessment.no_decision')}</p>{/if}
			{:else}
				<h2>{t('admin.assessment.summary')}</h2>
				<p>{t('admin.assessment.summary_help')}</p>
				{#if run && can('audit')}
					<div class="actions">
						<Button variant="secondary" disabled={busy} onclick={() => audit(false)}>{t('admin.assessment.view_audit')}</Button>
						<Button variant="secondary" disabled={busy} onclick={() => audit(true)}>{t('admin.assessment.resolve')}</Button>
					</div>
					{#if history}
						<p>{t('admin.assessment.history', { claims: String(history.claims), evidence: String(history.evidence) })}</p>
					{/if}
					{#if projection}<code>{projection}</code>{/if}
				{/if}
				{#if run && can('publish')}
					<DigestField kind="projection" bind:value={publishDigest} disabled={busy} />
					<div><Button disabled={busy || !/^[a-f0-9]{64}$/.test(publishDigest)} onclick={publish}>{t('admin.assessment.publish')}</Button></div>
				{/if}
			{/if}
		{/if}
	{/key}
</section>

<style>
	.assessment { min-width: 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-4); color: var(--text-primary); overflow-wrap: anywhere; }
	header, .context, .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 30ch), 1fr)); gap: var(--space-3); }
	header { grid-template-columns: minmax(0, 1fr) minmax(0, 28ch); }
	.language, .context > div { display: grid; min-width: 0; align-content: start; gap: var(--space-1); }
	h1, h2, h3, p, ul { margin: 0; }
	h1 { font-size: var(--text-2xl); }
	h2 { font-size: var(--text-lg); }
	header p { margin-top: var(--space-2); }
	p, small { color: var(--text-secondary); font-size: var(--text-sm); }
	ul { padding: 0; list-style: none; }
	li { justify-content: space-between; padding-block: var(--space-2); border-bottom: 1px solid var(--border-default); }
	article, .context, [role="alert"] { padding: var(--space-3); background: var(--surface-card); border: 1px solid var(--border-default); border-radius: var(--radius-md); }
	[role="alert"] { color: var(--danger-fg); }
	[role="status"] { color: var(--success-fg); }
	nav, li, [role="alert"], .actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	button, select { border: 1px solid var(--border-default); border-radius: var(--radius-sm); color: var(--text-primary); background: var(--surface-card); font: inherit; padding: var(--space-1) var(--space-2); min-height: var(--control-height); }
	select { width: 100%; min-width: 0; }
	button { cursor: pointer; }
	button:hover { background: var(--surface-hover); }
	button.active { color: var(--accent-fg-on-subtle); background: var(--surface-selected); border-color: var(--accent); font-weight: var(--weight-semibold); }
	button:focus-visible, select:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

	@media (max-width: 767px), (pointer: coarse) {
		header { grid-template-columns: minmax(0, 1fr); }
		button, select, .assessment :global(.sj-btn) { min-height: var(--touch-target-min); min-width: var(--touch-target-min); white-space: normal; }
	}

	@media (forced-colors: active) {
		button:focus-visible, select:focus-visible { outline-color: Highlight; }
		button.active { border-color: Highlight; text-decoration: underline; }
	}
</style>
