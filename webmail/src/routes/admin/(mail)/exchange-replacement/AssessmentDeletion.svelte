<svelte:options runes={true} />
<script lang="ts">
	import { Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import type { adminExchangeDelete, ExchangeAssessmentProject, ExchangeAssessmentRun } from '$lib/admin/client';
	import type { MailScope } from '../mailScope';
	type Input = Parameters<typeof adminExchangeDelete>[1];
	type Target = Input['scope'];
	type ErrorKey = 'run' | 'artifact' | 'reason' | 'tooLong';
	let { scope, project, run, busy, submit }: {
		scope: MailScope; project: ExchangeAssessmentProject;
		run: ExchangeAssessmentRun | null; busy: boolean;
		submit: (input: Input) => Promise<boolean>;
	} = $props();
	const uid = $props.id();
	const encoder = new TextEncoder();
	let target = $state<Target>('run');
	let artifactId = $state('');
	let reason = $state('');
	let review = $state.raw<Input | null>(null);
	let submitting = $state(false);
	let validation = $state<ErrorKey | null>(null);
	const allowed = $derived(scope.stillCurrent() && scope.can('exchange.assessment.delete'));
	const selectedRun = $derived(run && run.projectId === project.id ? run : null);
	const locked = $derived(busy || submitting);
	const trimmedReason = $derived(reason.trim());
	const reasonBytes = $derived(encoder.encode(trimmedReason).length);
	const artifact = $derived(target === 'artifact' ? parseArtifact(artifactId) : null);
	function parseArtifact(raw: string): number | null {
		const value = raw.trim();
		if (!/^[1-9]\d*$/.test(value)) return null;
		const parsed = Number(value);
		return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
	}
	function validationError(): ErrorKey | null {
		if (target !== 'project' && !selectedRun) return 'run';
		if (target === 'artifact' && artifact === null) return 'artifact';
		if (!trimmedReason) return 'reason';
		return reasonBytes > 1024 ? 'tooLong' : null;
	}
	function errorText(error: ErrorKey): string {
		if (error === 'run') return t('admin.assessment.removal.errorRun');
		if (error === 'artifact') return t('admin.assessment.removal.errorArtifact');
		if (error === 'reason') return t('admin.assessment.removal.errorReason');
		return t('admin.assessment.removal.errorTooLong');
	}
	function buildInput(): Input | null {
		if (target === 'project') return { scope: 'project', reason: trimmedReason };
		if (!selectedRun) return null;
		if (target === 'run') return { scope: 'run', runId: selectedRun.id, reason: trimmedReason };
		return artifact === null ? null : { scope: 'artifact', runId: selectedRun.id, artifactId: artifact, reason: trimmedReason };
	}
	function changeTarget(next: string) {
		if (next !== 'artifact' && next !== 'run' && next !== 'project') return;
		if (next === target) return;
		target = next; artifactId = ''; validation = null; review = null;
	}
	function openConfirm() {
		if (locked || review || !scope.can('exchange.assessment.delete')) return;
		validation = validationError();
		if (!validation) review = buildInput();
	}
	function onClose() { if (!locked) review = null; }
	async function confirmDeletion() {
		if (!review || locked || !scope.can('exchange.assessment.delete')) return;
		const input = buildInput();
		if (!input || validationError() || input.scope !== review.scope || input.reason !== review.reason
			|| input.runId !== review.runId || input.artifactId !== review.artifactId) {
			review = null;
			return;
		}
		submitting = true;
		try { await submit(review); }
		finally { submitting = false; review = null; }
	}
</script>

{#if allowed}
	<form class="removal" onsubmit={(event) => { event.preventDefault(); openConfirm(); }}>
		<div class="field">
			<label for={`${uid}-target`}>{t('admin.assessment.removal.scope')}</label>
			<select id={`${uid}-target`} value={target} disabled={locked || !!review} onchange={(event) => changeTarget(event.currentTarget.value)}>
				<option value="artifact" disabled={!selectedRun}>{t('admin.assessment.removal.scopeArtifact')}</option>
				<option value="run" disabled={!selectedRun}>{t('admin.assessment.removal.scopeRun')}</option>
				<option value="project">{t('admin.assessment.removal.scopeProject')}</option>
			</select>
		</div>
		{#if target === 'artifact'}
			<div class="field">
				<label for={`${uid}-artifact`}>{t('admin.assessment.removal.artifact')}</label>
				<input id={`${uid}-artifact`} inputmode="numeric" value={artifactId} disabled={locked || !!review} oninput={(event) => { artifactId = event.currentTarget.value; validation = null; review = null; }} />
			</div>
		{/if}
		<div class="field">
			<label for={`${uid}-reason`}>{t('admin.assessment.removal.reason')}</label>
			<textarea id={`${uid}-reason`} rows="3" value={reason} disabled={locked || !!review} oninput={(event) => { reason = event.currentTarget.value; validation = null; review = null; }}></textarea>
			<span class="hint">{t('admin.assessment.removal.reasonHint')} {reasonBytes}/1024</span>
		</div>
		{#if validation}<p class="error" role="alert">{errorText(validation)}</p>{/if}
		<Button type="submit" variant="secondary" disabled={locked} aria-busy={locked}>{locked ? t('admin.assessment.removal.submitting') : t('admin.assessment.removal.request')}</Button>
	</form>
	<Dialog open={review !== null} title={t('admin.assessment.removal.confirm')} onClose={locked ? undefined : onClose}>
		{#snippet children()}
			<div class="confirm">
				<p>{t('admin.assessment.removal.confirmIntro')}</p>
				<dl>
					<dt>{t('admin.assessment.removal.project')}</dt><dd>{project.name} (#{project.id})</dd>
					{#if selectedRun}
						<dt>{t(target === 'project' ? 'admin.assessment.removal.viewed_run' : 'admin.assessment.removal.run')}</dt><dd>#{selectedRun.id} · {t('admin.assessment.removal.generation')} {selectedRun.generation}</dd>
					{/if}
					{#if target === 'artifact' && artifact !== null}
						<dt>{t('admin.assessment.removal.artifact')}</dt><dd>{artifact}</dd>
					{/if}
					<dt>{t('admin.assessment.removal.reason')}</dt><dd>{trimmedReason}</dd>
				</dl>
				<p>{target === 'artifact' ? t('admin.assessment.removal.impactArtifact') : target === 'run' ? t('admin.assessment.removal.impactRun') : t('admin.assessment.removal.impactProject')}</p>
			</div>
		{/snippet}
		{#snippet footer()}
			<div class="confirmation">
			<Button variant="secondary" disabled={locked} onclick={onClose}>{t('admin.assessment.removal.cancel')}</Button>
			<Button variant="danger" disabled={locked} aria-busy={locked} onclick={confirmDeletion}>{locked ? t('admin.assessment.removal.submitting') : t('admin.assessment.removal.confirm')}</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.confirmation { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: var(--space-2); }
	.removal, .confirm, .field { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); }
	label, dt { font-weight: var(--weight-semibold); }
	select, input, textarea { width: 100%; min-width: 0; font: inherit; min-height: var(--control-height); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); padding: var(--space-2); }
	select:focus-visible, input:focus-visible, textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
	.hint { color: var(--text-secondary); font-size: var(--text-sm); }
	.error { color: var(--danger-fg); }
	dl { display: grid; gap: var(--space-2); margin: 0; }
	dd { margin: 0; overflow-wrap: anywhere; white-space: pre-wrap; }

	@media (max-width: 767px), (pointer: coarse) {
		select, input, textarea, .confirmation :global(button) { min-height: var(--touch-target-min); white-space: normal; }
	}

	@media (forced-colors: active) {
		select:focus-visible, input:focus-visible, textarea:focus-visible { outline-color: Highlight; }
	}
</style>
