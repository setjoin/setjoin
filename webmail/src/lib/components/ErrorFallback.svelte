<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { extractSafeErrorDetails, formatSafeErrorDetails } from '$lib/errors';

	let {
		error = null,
		onRetry,
		onDismiss,
		dismissLabel,
		title,
		description,
		showInboxLink = false,
		inboxHref = '/inbox',
		inboxLabel,
		surface = 'user',
		requestId = null,
		statusCode,
	}: {
		error?: unknown;
		onRetry?: () => void;
		onDismiss?: () => void;
		dismissLabel?: string;
		title?: string;
		description?: string;
		showInboxLink?: boolean;
		inboxHref?: string;
		inboxLabel?: string;
		surface?: 'user' | 'admin';
		requestId?: string | null;
		statusCode?: number;
	} = $props();

	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	const details = $derived(extractSafeErrorDetails(error, { surface, requestId }));
	const detailsText = $derived(formatSafeErrorDetails(details));
	const hasDetails = $derived(detailsText.length > 0);
	const resolvedTitle = $derived(title ?? t('errors.boundary.title'));
	const resolvedDescription = $derived(description ?? t('errors.boundary.body'));
	const resolvedInboxLabel = $derived(inboxLabel ?? t('errors.go_to_inbox'));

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

<div class="sj-error-fallback" role="alert">
	<div class="sj-error-fallback__card">
		<div class="sj-error-fallback__icon" aria-hidden="true">
			<Icon name="AlertTriangle" size={22} strokeWidth={1.75} />
		</div>
		{#if statusCode !== undefined}
			<span class="sj-error-fallback__status">{statusCode}</span>
		{/if}
		<h2 class="sj-error-fallback__title">{resolvedTitle}</h2>
		<p class="sj-error-fallback__body">{resolvedDescription}</p>

		<div class="sj-error-fallback__actions">
			{#if onRetry}
				<Button variant="primary" onclick={onRetry}>
					{#snippet icon()}<Icon name="RefreshCw" size={14} strokeWidth={1.75} />{/snippet}
					{t('common.retry')}
				</Button>
			{/if}
			{#if showInboxLink}
				<a class="sj-error-fallback__link" href={inboxHref}>
					{resolvedInboxLabel}
				</a>
			{/if}
			{#if onDismiss}
				<Button variant="secondary" onclick={onDismiss}>
					{dismissLabel ?? t('common.close')}
				</Button>
			{/if}
		</div>

		{#if hasDetails}
			<details class="sj-error-fallback__details">
				<summary class="sj-error-fallback__summary">
					{t('errors.details.toggle')}
				</summary>
				<div class="sj-error-fallback__details-body">
					<dl class="sj-error-fallback__dl">
						{#if details.requestId}
							<div class="sj-error-fallback__row">
								<dt>{t('errors.details.request_id')}</dt>
								<dd>{details.requestId}</dd>
							</div>
						{/if}
						{#if details.status !== undefined}
							<div class="sj-error-fallback__row">
								<dt>{t('errors.details.status')}</dt>
								<dd>{details.status}</dd>
							</div>
						{/if}
						{#if details.code}
							<div class="sj-error-fallback__row">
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
	</div>
</div>

<style>
	.sj-error-fallback {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-6);
		min-height: 100%;
		font-family: var(--font-sans);
		color: var(--text-primary);
	}

	.sj-error-fallback__card {
		display: flex;
		flex-direction: column;
		align-items: center;
		text-align: center;
		gap: var(--space-3);
		width: 100%;
		max-width: 440px;
		padding: var(--space-6);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-sm);
	}

	.sj-error-fallback__icon {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: var(--control-height-lg);
		height: var(--control-height-lg);
		border-radius: var(--radius-full);
		background: var(--danger-bg);
		color: var(--danger-fg);
	}

	.sj-error-fallback__status {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-caption);
		letter-spacing: var(--tracking-caps);
	}

	.sj-error-fallback__title {
		margin: 0;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		line-height: var(--leading-tight);
		color: var(--text-primary);
	}

	.sj-error-fallback__body {
		margin: 0;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
		max-width: 38ch;
	}

	.sj-error-fallback__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		margin-top: var(--space-1);
	}

	.sj-error-fallback__link {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		height: var(--control-height);
		padding: 0 var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		text-decoration: none;
		box-shadow: var(--shadow-xs);
	}

	.sj-error-fallback__link:hover {
		background: var(--surface-hover);
		border-color: var(--border-strong);
	}

	.sj-error-fallback__link:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-error-fallback__details {
		width: 100%;
		margin-top: var(--space-2);
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		text-align: left;
	}

	.sj-error-fallback__summary {
		cursor: pointer;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-caption);
		border-radius: var(--radius-sm);
		padding: var(--space-1);
		user-select: none;
	}

	.sj-error-fallback__summary:hover {
		color: var(--text-primary);
	}

	.sj-error-fallback__summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-error-fallback__details-body {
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

	.sj-error-fallback__dl {
		margin: 0;
		width: 100%;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.sj-error-fallback__row {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}

	.sj-error-fallback__row dt {
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}

	.sj-error-fallback__row dd {
		margin: 0;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
</style>
