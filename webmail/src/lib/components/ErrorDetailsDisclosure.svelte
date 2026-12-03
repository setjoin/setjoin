<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { formatSafeErrorDetails, type SafeErrorDetails } from '$lib/errors';

	let { details }: { details: SafeErrorDetails } = $props();

	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	const detailsText = $derived(formatSafeErrorDetails(details));
	const hasDetails = $derived(detailsText.length > 0);

	async function copyDetails() {
		if (!detailsText) return;
		try {
			await navigator.clipboard?.writeText(detailsText);
			copied = true;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				copied = false;
			}, 2500);
		} catch {
			/* clipboard may be unavailable in restricted contexts */
		}
	}

	onDestroy(() => {
		if (copyTimer) clearTimeout(copyTimer);
	});
</script>

{#if hasDetails}
	<details class="sj-error-details">
		<summary class="sj-error-details__summary">
			{t('errors.details.toggle')}
		</summary>
		<div class="sj-error-details__body">
			<dl class="sj-error-details__dl">
				{#if details.requestId}
					<div class="sj-error-details__row">
						<dt>{t('errors.details.request_id')}</dt>
						<dd>{details.requestId}</dd>
					</div>
				{/if}
				{#if details.status !== undefined}
					<div class="sj-error-details__row">
						<dt>{t('errors.details.status')}</dt>
						<dd>{details.status}</dd>
					</div>
				{/if}
				{#if details.code}
					<div class="sj-error-details__row">
						<dt>{t('errors.details.code')}</dt>
						<dd>{details.code}</dd>
					</div>
				{/if}
			</dl>
			<Button variant="secondary" size="sm" onclick={() => void copyDetails()}>
				{#snippet icon()}
					<Icon name={copied ? 'CheckCircle' : 'Copy'} size={14} strokeWidth={1.75} />
				{/snippet}
				{copied ? t('errors.details.copied') : t('errors.details.copy')}
			</Button>
		</div>
	</details>
{/if}

<style>
	.sj-error-details {
		width: 100%;
		margin-top: var(--space-2);
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		text-align: left;
	}

	.sj-error-details__summary {
		cursor: pointer;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-caption);
		border-radius: var(--radius-sm);
		padding: var(--space-1);
		user-select: none;
	}

	.sj-error-details__summary:hover {
		color: var(--text-primary);
	}

	.sj-error-details__summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-error-details__body {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
		margin-top: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
	}

	.sj-error-details__dl {
		margin: 0;
		width: 100%;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.sj-error-details__row {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}

	.sj-error-details__row dt {
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}

	.sj-error-details__row dd {
		margin: 0;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
</style>
