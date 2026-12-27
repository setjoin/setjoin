<svelte:options runes={true} />

<script lang="ts">
	import { t } from '$lib/i18n';
	import { Button, Input } from '$lib/components/ui';
	import { adminCreateExchangeProject, adminCreateExchangeRun, adminExchangeTransitionRun, adminExchangeAttest,
		type ExchangeRegistryProjection, type ExchangeAssessmentProject, type ExchangeAssessmentRun } from '$lib/admin/client';
	import type { MailScope } from '../mailScope';
	import DigestField from './DigestField.svelte';

	type Guard = { signal: AbortSignal; stillCurrent: () => boolean };
	let { project, run, runs, registry, scope, busy, act }: {
		project: ExchangeAssessmentProject | null; run: ExchangeAssessmentRun | null;
		runs: ExchangeAssessmentRun[]; registry: ExchangeRegistryProjection;
		scope: MailScope; busy: boolean;
		act: (permission: string, success: string, send: (guard: Guard) => Promise<unknown>) => Promise<boolean>;
	} = $props();
	const transitions: Record<string, string[]> = {
		created: ['preflight','cancelled'], preflight: ['uploading','failed','cancelled'],
		uploading: ['validating','failed','cancelled'], validating: ['processing','failed','cancelled'],
		processing: ['partial','ready','failed','cancelled'], partial: ['processing','ready'],
		blocked: ['processing'], failed: ['preflight']
	};
	const kinds = ['completeness','collection_zero','handling','backup_expiry'];
	const cell = $derived(registry.supportCells[0]);
	const encoder = new TextEncoder();
	let domainId = $state('');
	let name = $state('');
	let kind = $state('completeness');
	let digest = $state('');
	let nextState = $state('');
	let code = $state('');
	const options = $derived(run ? transitions[run.state] ?? [] : []);
	const desired = $derived(nextState || options[0]);
	const invalidName = $derived(encoder.encode(name.trim()).length > 128);
	const validProject = $derived(/^[1-9][0-9]*$/.test(domainId) && Number.isSafeInteger(Number(domainId)) && !!name.trim() && !invalidName);

	function createProject() {
		if (!validProject || busy) return;
		void act('run', 'project_created', guard => adminCreateExchangeProject({ domainId: Number(domainId), name: name.trim() }, guard));
	}

	function createRun() {
		const target = project;
		if (!target || !cell || busy) return;
		void act('run', 'run_created', guard => adminCreateExchangeRun(target.id, {
			supportCellId: cell.id, supportCellDigest: cell.digest, registryVersion: registry.registryVersion,
			registryDigest: registry.sourceDigest, catalogVersion: registry.catalogVersion, collectorVersion: cell.collectorVersion
		}, guard));
	}

	function transition() {
		const target = run;
		if (!target || target.projectId !== project?.id || !options.includes(desired) || busy) return;
		const failure = desired === 'failed' ? code.trim() : undefined;
		if (failure === '') return;
		void act('run', 'transitioned', async guard => {
			const updated = await adminExchangeTransitionRun(target.id, target.generation, desired, failure, guard);
			if (updated.project_id !== target.projectId) throw new Error('Unexpected project');
		});
	}

	function attest() {
		const target = run;
		if (!target || target.projectId !== project?.id || busy || !kinds.includes(kind) || !/^[a-f0-9]{64}$/.test(digest)) return;
		void act('attest', 'attested', guard => adminExchangeAttest(target.id, {
			kind, subjectDigest: digest, statement: { basis: 'explicit administrator attestation' }
		}, guard));
	}
</script>

<h2>{t('admin.assessment.immutable')}</h2>
{#if !runs.length}
	<p>{t('admin.assessment.no_runs')}</p>
{:else}
	<p>{t('admin.assessment.window', { count: String(runs.length) })}</p>
	<ul>
		{#each runs as item (item.id)}
			<li>
				<strong>#{item.id} · {item.state}</strong>
				<span>{item.supportCellId}</span>
				<span>{t('admin.assessment.generation')} {item.generation}</span>
				<span>{t('admin.assessment.updated')} {item.updatedAt}</span>
			</li>
		{/each}
	</ul>
{/if}
{#if scope.can('exchange.assessment.run')}
	<div>
		<Button variant="secondary" disabled={busy || !project || !cell} onclick={createRun}>{t('admin.assessment.new_run')}</Button>
	</div>
	<div class="controls">
		<h3>{t('admin.assessment.create_project')}</h3>
		<Input label={t('admin.assessment.domain')} bind:value={domainId} inputmode="numeric" disabled={busy} />
		<Input label={t('admin.assessment.name')} bind:value={name} disabled={busy}
			error={invalidName ? t('admin.assessment.name_error') : undefined} />
		<Button disabled={busy || !validProject} onclick={createProject}>{t('admin.assessment.create_project')}</Button>
	</div>
	{#if run && options.length}
		<div class="controls">
			<label for="next-state">{t('admin.assessment.next_state')}</label>
			<select id="next-state" value={desired} disabled={busy} onchange={event => nextState = event.currentTarget.value}>
				{#each options as next (next)}<option value={next}>{next}</option>{/each}
			</select>
			{#if desired === 'failed'}<Input label={t('admin.assessment.failure_code')} bind:value={code} disabled={busy} />{/if}
			<Button variant="secondary" disabled={busy || (desired === 'failed' && !code.trim())} onclick={transition}>{t('admin.assessment.transition')}</Button>
		</div>
	{/if}
{/if}
{#if scope.can('exchange.assessment.attest') && run}
	<div class="controls">
		<h3>{t('admin.assessment.attestation')}</h3>
		<label for="attestation-kind">{t('admin.assessment.kind')}</label>
		<select id="attestation-kind" bind:value={kind} disabled={busy}>
			{#each kinds as option (option)}<option value={option}>{option}</option>{/each}
		</select>
		<DigestField kind="subject" bind:value={digest} disabled={busy} />
		<Button variant="secondary" disabled={busy || !/^[a-f0-9]{64}$/.test(digest)} onclick={attest}>{t('admin.assessment.attest')}</Button>
	</div>
{/if}

<style>
	h2, h3, p, ul { margin: 0; padding: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	ul { list-style: none; }
	li { display: flex; flex-wrap: wrap; gap: var(--space-3); padding-block: var(--space-2); border-bottom: 1px solid var(--border-default); font-size: var(--text-sm); }
	.controls { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-2); max-width: 62ch; }
	select { min-width: 0; min-height: var(--control-height); border-radius: var(--radius-sm); border: 1px solid var(--border-default); padding: var(--space-1) var(--space-2); font: inherit; color: var(--text-primary); background: var(--surface-card); }
	select:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

	@media (max-width: 767px), (pointer: coarse) {
		select, .controls :global(input) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		select:focus-visible { outline-color: Highlight; }
	}
</style>
