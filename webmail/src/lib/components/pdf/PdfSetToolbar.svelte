<svelte:options runes={true} />

<script lang="ts">
	import { Badge, CommandBar, type CommandBarItem } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { pdfLabels } from '$lib/pdf/labels';
	import { redactionStatus } from '$lib/pdf/operations';
	import type { PdfCommand, PdfHistory, RedactionEvidence } from '$lib/pdf/types';

	interface Props {
		history: PdfHistory;
		index: number;
		onCommand: (command: PdfCommand) => void;
		evidence?: RedactionEvidence;
	}

	let { history, index, onCommand, evidence }: Props = $props();
	const labels = $derived(pdfLabels[$locale]);
	const page = $derived(history.present[index]);
	const status = $derived(redactionStatus(evidence));

	function action(id: PdfCommand, disabled: boolean, priority = 0): CommandBarItem {
		const deleted = page?.deleted;
		return {
			id, disabled, priority,
			label: id === 'toggleDelete' && deleted ? labels.restore : labels[id],
			onclick: () => {
				if (id === 'toggleDelete' && deleted !== page?.deleted) return;
				onCommand(id);
			}
		};
	}

	const items = $derived<CommandBarItem[]>([
		action('moveEarlier', !page || index === 0, 2),
		action('moveLater', !page || index === history.present.length - 1, 2),
		action('rotate', !page, 1),
		action('toggleDelete', !page, 1),
		{ ...action('undo', !history.past.length), align: 'end' },
		action('redo', !history.future.length)
	]);
</script>

<header>
	<div class="heading">
		<h1>PdfSet / <span lang="zh">{t('suite.app.pdf.formal')}</span></h1>
		<div class="verification" role="status" data-redaction-status={status}>
			{labels.verification}
			<Badge
				dot
				variant={status === 'verified_zero_text' ? 'success'
					: status === 'rejected_faux_overlay' ? 'danger' : 'warning'}
				label={labels[status]}
			/>
		</div>
	</div>
	<div class="phase">
		<strong>{labels.phase}</strong>
		<span>{labels.banner}</span>
	</div>
	<CommandBar {items} label={labels.toolbar} size="md" />
</header>

<style>
	header {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-default);
	}

	.heading, .verification, .phase {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.heading { justify-content: space-between; }

	h1 {
		margin: 0;
		font-size: var(--text-xl);
	}

	.verification, .phase { font-size: var(--text-sm); }

	.phase {
		padding: var(--space-3);
		color: var(--info-fg);
		background: var(--info-bg);
		border-radius: var(--radius-sm);
	}

	@media (forced-colors: active) {
		header, .phase { border: 1px solid ButtonBorder; }
	}
</style>
