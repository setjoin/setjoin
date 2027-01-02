<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { loadErrorDetails } from './deferredViews';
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
		headingLevel = 2,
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
		headingLevel?: 1 | 2;
	} = $props();

	const details = $derived(extractSafeErrorDetails(error, { surface, requestId }));
	const resolvedTitle = $derived(title ?? t('errors.boundary.title'));
	const resolvedDescription = $derived(description ?? t('errors.boundary.body'));
	const resolvedInboxLabel = $derived(inboxLabel ?? t('errors.go_to_inbox'));
</script>

<div class="sj-error-fallback" role="alert">
	<div class="sj-error-fallback__card">
		<div class="sj-error-fallback__icon" aria-hidden="true">
			<Icon name="AlertTriangle" size={22} strokeWidth={1.75} />
		</div>
		{#if statusCode !== undefined}
			<span class="sj-error-fallback__status">{statusCode}</span>
		{/if}
		<svelte:element this={`h${headingLevel}`} class="sj-error-fallback__title">{resolvedTitle}</svelte:element>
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

		{#if details.requestId || details.status !== undefined || details.code}
			{#await loadErrorDetails()}
				<span aria-busy="true">{t('common.loading')}</span>
			{:then Disclosure}
				<Disclosure.default {details} />
			{:catch}
				<!-- The recovery controls and safe reference still work offline. -->
				<details>
					<summary>{t('errors.details.toggle')}</summary>
					<code>{formatSafeErrorDetails(details)}</code>
				</details>
			{/await}
		{/if}
	</div>
</div>

<style>
	.sj-error-fallback code {
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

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
</style>
