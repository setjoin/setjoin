<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import type { LatestReceipt } from './latestReceipt';
	import { isTerminal, legalActions, type Action } from './migrationChoices';
	import { canResume, migrationStatus } from './migrationStatus';
	import { statusCopy } from './migrationStatusCopy';
	import MigrationStatus from './MigrationStatus.svelte';

	interface Props {
		receipt: Exclude<LatestReceipt, { status: 'none' }>;
		disabled: boolean;
		stale?: boolean;
		onControl: (action: Action) => void;
		onAnother: () => void;
		onRefresh: () => void;
	}
	let { receipt, disabled, stale = false, onControl, onAnother, onRefresh }: Props = $props();

	const status = $derived(migrationStatus(receipt, stale));
	const heading = $derived(receipt.status === 'completed' && !status.complete
		? statusCopy[$locale].review : phaseHeading(receipt.status));
	const terminal = $derived(isTerminal(receipt.status));
	const actions = $derived(legalActions(receipt.status));
	const sources = $derived(receipt.sources);
	const sourceLabels = $derived(sources.map(sourceLabel));
	const connector = $derived(receipt.progress.connector);
	const calendar = $derived(receipt.progress.ics);
	const contacts = $derived(receipt.progress.vcf);
	const isImap = $derived(sources.includes('imap') && !sources.includes('ews') && !sources.includes('m365'));
	const connectorUnknown = $derived(!isImap && (sources.includes('ews') || sources.includes('m365') || connector !== undefined));
	const showMail = $derived(isImap);
	const showCalendar = $derived(sources.includes('ics') || calendar !== undefined);
	const showContacts = $derived(sources.includes('vcf') || contacts !== undefined);
	const showCountsUnavailable = $derived(sources.length === 0 && connector === undefined && calendar === undefined && contacts === undefined);

	function phaseHeading(status: string): string {
		switch (status) {
			case 'pending': return t('settings.migration_receipt.phase_pending');
			case 'testing': return t('settings.migration_receipt.phase_testing');
			case 'fetching': return t('settings.migration_receipt.phase_fetching');
			case 'importing': return t('settings.migration_receipt.phase_importing');
			case 'paused': return t('settings.migration_receipt.phase_paused');
			case 'completed': return t('settings.migration_receipt.phase_completed');
			case 'cancelled': return t('settings.migration_receipt.phase_cancelled');
			case 'failed': return t('settings.migration_receipt.phase_failed');
			default: return t('settings.migration_receipt.phase_unknown');
		}
	}

	function sourceLabel(source: string): string {
		switch (source) {
			case 'imap': return t('settings.migration_receipt.source_imap');
			case 'ics': return t('settings.migration_receipt.source_ics');
			case 'vcf': return t('settings.migration_receipt.source_vcf');
			case 'ews': return t('settings.migration_receipt.source_ews');
			case 'm365': return t('settings.migration_receipt.source_m365');
			case 'pst': return 'PST';
			default: return t('settings.migration_receipt.source_unknown');
		}
	}

	function actionLabel(action: Action): string {
		return action === 'pause' ? t('settings.migration_receipt.pause') : action === 'resume' ? t('settings.migration_receipt.resume') : t('settings.migration_receipt.cancel');
	}

	function actionVariant(action: Action): 'primary' | 'secondary' | 'danger' {
		return action === 'resume' ? 'primary' : action === 'cancel' ? 'danger' : 'secondary';
	}

	function importedText(value: number | undefined): string { return value === undefined ? t('settings.migration_receipt.imported_unknown') : t('settings.migration_receipt.imported_count', { n: String(value) }); }
	function skippedText(value: number | undefined): string { return value === undefined ? t('settings.migration_receipt.skipped_unknown') : t('settings.migration_receipt.skipped_count', { n: String(value) }); }
	function processedText(value: number | undefined): string { return value === undefined ? t('settings.migration_receipt.processed_unknown') : t('settings.migration_receipt.processed_count', { n: String(value) }); }
	function failedText(value: number | undefined): string { return value === undefined ? t('settings.migration_receipt.failed_unknown') : t('settings.migration_receipt.failed_count', { n: String(value) }); }
	function reportedText(value: number | undefined): string { return value === undefined ? t('settings.migration_receipt.reported_unknown') : t('settings.migration_receipt.reported_count', { n: String(value) }); }
</script>

<section class="migration-receipt" aria-labelledby="migration-receipt-heading">
	{#if stale}
		<p class="receipt-note">{t('settings.migration_receipt.stale_last_known')}</p>
	{/if}
	<div class="receipt-status" role="status" aria-live="polite">
		<h2 id="migration-receipt-heading">{heading}</h2>
		<p class="receipt-id">{t('settings.migration_receipt.job_id', { id: receipt.id })}</p>
	</div>

	<div class="receipt-sources">
		<span class="receipt-source-label">{t('settings.migration_receipt.sources_label')}</span>
		{#if sourceLabels.length === 0}
			<span class="receipt-source">{t('settings.migration_receipt.source_unknown')}</span>
		{:else}
			{#each sourceLabels as label (label)}
				<span class="receipt-source">{label}</span>
			{/each}
		{/if}
	</div>

	{#if showCountsUnavailable}
		<p class="receipt-note">{t('settings.migration_receipt.counts_unavailable')}</p>
	{:else if showMail || showCalendar || showContacts}
		<ul class="receipt-counts">
			{#if showMail}
				<li class="receipt-category">
					<h3 class="receipt-category-label">{t('settings.migration_receipt.category_mail')}</h3>
					<ul class="receipt-count-row">
						<li class="receipt-count">{importedText(isImap ? connector?.imported : undefined)}</li>
						<li class="receipt-count">{skippedText(undefined)}</li>
						<li class="receipt-count">{processedText(isImap ? connector?.items_done : undefined)}</li>
						<li class="receipt-count">{failedText(isImap ? connector?.items_failed : undefined)}</li>
					</ul>
				</li>
			{/if}
			{#if showCalendar}
				<li class="receipt-category">
					<h3 class="receipt-category-label">{t('settings.migration_receipt.category_calendar')}</h3>
					<ul class="receipt-count-row">
						<li class="receipt-count">{importedText(calendar?.imported)}</li>
						<li class="receipt-count">{skippedText(calendar?.skipped)}</li>
					</ul>
				</li>
			{/if}
			{#if showContacts}
				<li class="receipt-category">
					<h3 class="receipt-category-label">{t('settings.migration_receipt.category_contacts')}</h3>
					<ul class="receipt-count-row">
						<li class="receipt-count">{importedText(contacts?.imported)}</li>
						<li class="receipt-count">{skippedText(contacts?.skipped)}</li>
					</ul>
				</li>
			{/if}
		</ul>
	{/if}

	{#if connectorUnknown}
		<div class="receipt-connector">
			<h3 class="receipt-category-label">{t('settings.migration_receipt.category_connector')}</h3>
			<ul class="receipt-count-row">
				<li class="receipt-count">{reportedText(connector?.imported)}</li>
				<li class="receipt-count">{skippedText(undefined)}</li>
				<li class="receipt-count">{processedText(connector?.items_done)}</li>
				<li class="receipt-count">{failedText(connector?.items_failed)}</li>
			</ul>
			<p class="receipt-note">{t('settings.migration_receipt.connector_unknown')}</p>
		</div>
	{/if}

	{#if !stale}
		<MigrationStatus {status} review={receipt.progress.review} />
	{/if}

	<div class="receipt-actions">
		{#each actions as action (action)}
			<Button variant={actionVariant(action)} onclick={() => onControl(action)}
				disabled={disabled || stale || (action === 'resume' && !canResume(receipt))}>{actionLabel(action)}</Button>
		{/each}
		{#if terminal}
			<Button variant="primary" onclick={onAnother} disabled={disabled}>{t('settings.migration_receipt.start_another')}</Button>
		{/if}
		<Button variant="secondary" onclick={onRefresh} disabled={disabled}>{t('settings.migration_receipt.refresh')}</Button>
	</div>
</section>

<style>
	.migration-receipt {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-family: var(--font-sans);
	}
	.receipt-status { display: flex; flex-direction: column; gap: var(--space-1); }
	.receipt-status h2 { margin: 0; font-size: var(--text-xl); font-weight: var(--weight-semibold); overflow-wrap: anywhere; }
	.receipt-id { margin: 0; color: var(--text-secondary); font-size: var(--text-sm); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
	.receipt-sources { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); font-size: var(--text-sm); }
	.receipt-source-label { color: var(--text-secondary); }
	.receipt-source { padding: var(--space-1) var(--space-2); border: 1px solid var(--border-default); border-radius: var(--radius-sm); color: var(--text-primary); overflow-wrap: anywhere; }
	.receipt-counts { display: grid; gap: var(--space-3); margin: 0; padding: 0; list-style: none; }
	.receipt-category, .receipt-connector { display: flex; flex-direction: column; gap: var(--space-1); min-width: 0; }
	.receipt-category { padding-top: var(--space-3); border-top: 1px solid var(--border-default); }
	.receipt-category:first-child { padding-top: 0; border-top: 0; }
	.receipt-category-label { margin: 0; color: var(--text-primary); font-size: var(--text-sm); font-weight: var(--weight-semibold); }
	.receipt-count-row { display: flex; flex-wrap: wrap; gap: var(--space-2) var(--space-4); margin: 0; padding: 0; list-style: none; }
	.receipt-count { color: var(--text-secondary); font-size: var(--text-sm); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
	.receipt-note { margin: 0; color: var(--text-secondary); font-size: var(--text-sm); overflow-wrap: anywhere; }
	.receipt-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); }

	@media (max-width: 767px), (pointer: coarse) {
		.receipt-actions :global(.sj-btn) { min-height: var(--touch-target-min); white-space: normal; }
	}

	@media (forced-colors: active) {
		.migration-receipt, .receipt-source, .receipt-category { border-color: CanvasText; background: Canvas; color: CanvasText; }
		.receipt-id, .receipt-source-label, .receipt-count, .receipt-note { color: CanvasText; }
	}
</style>
