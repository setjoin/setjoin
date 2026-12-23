<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Dialog } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import MigrationReceipt from './MigrationReceipt.svelte';
	import { legalActions, type Action } from './migrationChoices';
	import type { ReceiptTracker } from './tracker.svelte';

	interface Props { tracker: ReceiptTracker; }
	let { tracker }: Props = $props();
	let confirmOpen = $state(false);
	let confirmId = $state('');
	let submitting = $state(false);
	let headingEl = $state<HTMLHeadingElement | undefined>();
	let returnFocus: HTMLElement | null = null;
	let dialogText = $state<HTMLParagraphElement>();

	$effect(() => {
		if (!confirmOpen || !dialogText) return;
		const dialog = dialogText.closest<HTMLElement>('[role="dialog"]');
		if (submitting) dialog?.focus();
		else dialog?.querySelector<HTMLButtonElement>('button[data-keep-job]')?.focus();
	});
	const locked = $derived(tracker.busy || tracker.stale);
	const canDismiss = $derived(!submitting);

	$effect(() => {
		if (!confirmOpen) return;
		const job = tracker.job;
		const eligible = job !== null && job.id === confirmId && !tracker.stale && legalActions(job.status).includes('cancel');
		if (!eligible && !submitting) hideConfirm();
	});

	function openConfirm() {
		const job = tracker.job;
		if (tracker.busy || tracker.stale || !job || !legalActions(job.status).includes('cancel')) return;
		returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		confirmId = job.id;
		confirmOpen = true;
	}

	function hideConfirm() {
		if (!confirmOpen) return;
		confirmOpen = false;
		confirmId = '';
		const prior = returnFocus;
		returnFocus = null;
		void tick().then(() => {
			const target = prior && prior.isConnected && !prior.matches(':disabled') ? prior : headingEl;
			target?.focus();
		});
	}

	function closeConfirm() { if (canDismiss) hideConfirm(); }

	function confirmCancel() {
		const job = tracker.job;
		if (!confirmOpen || tracker.busy || tracker.stale || !job || job.id !== confirmId || !legalActions(job.status).includes('cancel')) return;
		if (submitting) return;
		submitting = true;
		void tracker.control('cancel').finally(() => {
			submitting = false;
			hideConfirm();
		});
	}

	function control(action: Action) {
		if (tracker.busy || tracker.stale || !tracker.job) return;
		if (action === 'cancel') { openConfirm(); return; }
		void tracker.control(action);
	}

	function another() {
		if (tracker.busy || tracker.stale || !tracker.job) return;
		void tracker.another();
	}

	function refresh() {
		if (tracker.busy) return;
		void tracker.check();
	}
</script>

<section class="migration-progress" aria-busy={tracker.step === 'reading'} aria-labelledby="migration-progress-heading">
	<h2 id="migration-progress-heading" class="progress-heading" tabindex="-1" bind:this={headingEl}>{t('settings.migration_receipt.progress_heading')}</h2>
	<div class="progress-notices">
		{#if tracker.notice}
			<div class="progress-notice" role="alert">{t(tracker.notice)}</div>
		{/if}
		{#if tracker.uploadIssue && tracker.notice !== 'settings.migration_receipt.track_upload_issue'}
			<p class="progress-notice" role="alert">{t('settings.migration_receipt.track_upload_issue')}</p>
		{/if}
		{#if tracker.createdId}
			<p class="progress-created">{t('settings.migration_receipt.progress_created', { id: tracker.createdId })}</p>
		{/if}
	</div>
	{#if tracker.step === 'reading'}
		<p class="progress-copy" role="status">{t('settings.migration_receipt.progress_reading')}</p>
	{:else if tracker.job}
		<MigrationReceipt receipt={tracker.job} disabled={locked} stale={tracker.stale}
			onControl={control} onAnother={another} onRefresh={refresh} />
	{/if}
	{#if tracker.step === 'blocked'}
		<div class="progress-actions">
			<Button variant="secondary" onclick={refresh} disabled={tracker.busy}>{t('settings.migration_receipt.progress_retry')}</Button>
		</div>
	{/if}
</section>
<Dialog open={confirmOpen} title={t('settings.migration_receipt.progress_cancel_title', { id: confirmId })} onClose={canDismiss ? closeConfirm : undefined}>
	{#snippet children()}
		<p bind:this={dialogText} class="progress-copy">{t('settings.migration_receipt.progress_cancel_body')}</p>
	{/snippet}
	{#snippet footer()}
		<div class="progress-dialog-actions">
			<Button variant="secondary" data-keep-job onclick={closeConfirm} disabled={!canDismiss}>{t('settings.migration_receipt.progress_cancel_back')}</Button>
			<!-- An automatic status check must not evict keyboard focus. -->
			<Button variant="danger" onclick={confirmCancel} disabled={submitting}
				aria-disabled={submitting || locked}>{t('settings.migration_receipt.progress_cancel_confirm')}</Button>
		</div>
	{/snippet}
</Dialog>

<style>
	.migration-progress { display: flex; flex-direction: column; gap: var(--space-4); min-width: 0; padding: var(--space-4); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font-family: var(--font-sans); }
	.progress-heading { margin: 0; font-size: var(--text-xl); font-weight: var(--weight-semibold); overflow-wrap: anywhere; }
	.progress-notices { display: flex; flex-direction: column; gap: var(--space-2); }
	.progress-notice { padding: var(--space-3); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); overflow-wrap: anywhere; }
	.progress-created, .progress-copy { margin: 0; color: var(--text-secondary); font-size: var(--text-sm); overflow-wrap: anywhere; }
	.progress-created { font-variant-numeric: tabular-nums; }
	.progress-actions, .progress-dialog-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); }
	.progress-dialog-actions { justify-content: flex-end; }

	@media (max-width: 767px), (pointer: coarse) {
		.migration-progress :global(.sj-btn), .progress-dialog-actions :global(.sj-btn) { min-height: var(--touch-target-min); white-space: normal; }
	}

	@media (forced-colors: active) {
		.migration-progress, .progress-notice { border-color: CanvasText; background: Canvas; color: CanvasText; }
		.progress-heading, .progress-created, .progress-copy { color: CanvasText; }
	}
</style>
