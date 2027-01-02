<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { redactionAuditModel, type RedactionAuditInput } from './redactionAuditModel';

	interface Props extends RedactionAuditInput {
		onSave: (revision: string) => void | Promise<void>;
	}

	let { currentRevision, audit, onSave }: Props = $props();
	const uid = $props.id();
	const decision = $derived(redactionAuditModel({ currentRevision, audit }));
	let savingRevision = $state<string>();
	const saving = $derived(savingRevision !== undefined);
	let failedRevision = $state<string>();

	const labels = $derived({
		en: {
			save: 'Save redacted copy',
			blocked: 'Save blocked',
			verified: 'Audit passed',
			ready: 'No faux redactions or recoverable text found in the redacted areas.',
			missing: 'Run the redaction audit before saving.',
			in_progress: 'Wait for the redaction audit to finish.',
			errored: 'The redaction audit failed to finish. Run it again.',
			stale: 'The copy has changed. Run the audit again.',
			invalid: 'The audit result is invalid. Run the audit again.',
			faux: 'The audit found faux redactions. Permanently remove the covered content and run the audit again.',
			rejected: 'The audit could not verify permanent removal. Check the redactions and run it again.',
			saving: 'Saving the redacted copy…',
			waiting: 'Waiting for the previous save to finish.',
			failed: 'Could not save the redacted copy. Try again.'
		},
		zh: {
			save: '保存脱敏副本',
			blocked: '禁止保存',
			verified: '审核通过',
			ready: '脱敏区域内未发现虚假脱敏或可恢复的文本。',
			missing: '保存前请先运行脱敏审核。',
			in_progress: '请等待脱敏审核完成。',
			errored: '脱敏审核未能完成，请重新运行。',
			stale: '副本已更改，请重新审核。',
			invalid: '审核结果无效，请重新审核。',
			faux: '审核发现虚假脱敏。请永久移除被遮盖的内容并重新审核。',
			rejected: '审核无法确认内容已永久移除。请检查脱敏区域并重新审核。',
			saving: '正在保存脱敏副本…',
			waiting: '正在等待上一次保存完成。',
			failed: '无法保存脱敏副本，请重试。'
		},
		de: {
			save: 'Geschwärzte Kopie speichern',
			blocked: 'Speichern gesperrt',
			verified: 'Prüfung bestanden',
			ready: 'Keine Scheinschwärzungen oder wiederherstellbaren Texte in den geschwärzten Bereichen gefunden.',
			missing: 'Prüfen Sie die Schwärzungen vor dem Speichern.',
			in_progress: 'Warten Sie, bis die Prüfung abgeschlossen ist.',
			errored: 'Die Prüfung ist fehlgeschlagen. Starten Sie sie erneut.',
			stale: 'Die Kopie wurde geändert. Prüfen Sie sie erneut.',
			invalid: 'Das Prüfergebnis ist ungültig. Wiederholen Sie die Prüfung.',
			faux: 'Scheinschwärzungen gefunden. Entfernen Sie die verdeckten Inhalte dauerhaft und prüfen Sie die Kopie erneut.',
			rejected: 'Die dauerhafte Entfernung konnte nicht bestätigt werden. Prüfen Sie die Schwärzungen erneut.',
			saving: 'Die geschwärzte Kopie wird gespeichert…',
			waiting: 'Der vorherige Speichervorgang läuft noch.',
			failed: 'Die geschwärzte Kopie konnte nicht gespeichert werden. Versuchen Sie es erneut.'
		}
	}[$locale]);

	async function save() {
		// Recheck at activation, even if the button has not yet updated.
		const latest = redactionAuditModel({ currentRevision, audit });
		if (saving || !latest.canSave) return;
		savingRevision = latest.revision;
		failedRevision = undefined;
		try {
			await onSave(latest.revision);
		} catch {
			failedRevision = latest.revision;
		} finally {
			savingRevision = undefined;
		}
	}
</script>

<div class="gate" data-redaction-status={decision.status}>
	<div id={uid}>
		<div role="alert" aria-live="assertive" aria-atomic="true">
			{#if !decision.canSave}
				<Badge dot variant="danger" label={labels.blocked} />
				{labels[decision.status]}
			{:else if failedRevision === currentRevision}
				{labels.failed}
			{/if}
		</div>
		<div role="status" aria-live="polite" aria-atomic="true">
			{#if decision.canSave}
				<Badge dot variant="success" label={labels.verified} />
				{#if saving}
					{savingRevision === currentRevision ? labels.saving : labels.waiting}
				{:else}
					{labels.ready}
				{/if}
			{/if}
		</div>
	</div>
	<Button
		type="button"
		aria-describedby={uid}
		disabled={!decision.canSave || saving}
		onclick={() => void save()}
	>
		{labels.save}
	</Button>
</div>

<style>
	.gate {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	.gate > div {
		flex: 1 1 20em;
		overflow-wrap: anywhere;
	}

	@media (forced-colors: active) {
		.gate { border-color: ButtonBorder; }
	}
</style>
