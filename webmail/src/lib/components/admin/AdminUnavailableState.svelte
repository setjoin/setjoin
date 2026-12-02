<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { t } from '$lib/i18n';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { extractSafeErrorDetails, formatSafeErrorDetails, type SafeErrorDetails } from '$lib/errors';
	import {
		classifyAdminUnavailable,
		getUnavailableStatus,
		type AdminUnavailableKind,
	} from '$lib/admin/unavailable';

	let {
		error = null,
		kind,
		onRetry,
		featuresHref = '/admin/features',
		title,
		description,
		requestId = null,
	}: {
		error?: unknown;
		kind?: AdminUnavailableKind;
		onRetry?: () => void;
		featuresHref?: string;
		title?: string;
		description?: string;
		requestId?: string | null;
	} = $props();

	let copied = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	const resolvedKind = $derived<AdminUnavailableKind>(
		kind ?? classifyAdminUnavailable(error) ?? 'service-unavailable'
	);
	const isFeatureOff = $derived(resolvedKind === 'feature-off');
	const canOpenFeatures = $derived(hasPermission($adminPermissions, 'system.config'));

	const details = $derived.by<SafeErrorDetails>(() => {
		const base = extractSafeErrorDetails(error, { surface: 'admin', requestId });
		if (base.status === undefined) {
			const inferred = getUnavailableStatus(error);
			if (inferred !== undefined) {
				return { ...base, status: inferred };
			}
		}
		return base;
	});
	const detailsText = $derived(formatSafeErrorDetails(details));
	const hasDetails = $derived(detailsText.length > 0);

	const resolvedTitle = $derived(
		title ??
			(isFeatureOff
				? t('admin.unavailable.feature_off.title')
				: t('admin.unavailable.service_unavailable.title'))
	);
	const resolvedDescription = $derived(
		description ??
			(isFeatureOff
				? t('admin.unavailable.feature_off.body')
				: t('admin.unavailable.service_unavailable.body'))
	);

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

<div
	class="sj-admin-unavailable"
	role={isFeatureOff ? 'status' : 'alert'}
>
	<div class="sj-admin-unavailable__card">
		<div
			class="sj-admin-unavailable__icon"
			class:sj-admin-unavailable__icon--off={isFeatureOff}
			aria-hidden="true"
		>
			<Icon name={isFeatureOff ? 'ToggleLeft' : 'CloudOff'} size={22} strokeWidth={1.75} />
		</div>

		<h2 class="sj-admin-unavailable__title">{resolvedTitle}</h2>
		<p class="sj-admin-unavailable__body">{resolvedDescription}</p>

		{#if isFeatureOff && !canOpenFeatures}
			<p class="sj-admin-unavailable__hint">{t('admin.unavailable.contact_admin')}</p>
		{/if}

		<div class="sj-admin-unavailable__actions">
			{#if isFeatureOff && canOpenFeatures}
				<a class="sj-admin-unavailable__cta" href={featuresHref}>
					<Icon name="ToggleLeft" size={14} strokeWidth={1.75} />
					{t('admin.unavailable.open_features')}
				</a>
			{/if}
			{#if onRetry}
				<Button variant={isFeatureOff && canOpenFeatures ? 'secondary' : 'primary'} onclick={onRetry}>
					{#snippet icon()}<Icon name="RefreshCw" size={14} strokeWidth={1.75} />{/snippet}
					{t('common.retry')}
				</Button>
			{/if}
		</div>

		{#if hasDetails}
			<details class="sj-admin-unavailable__details">
				<summary class="sj-admin-unavailable__summary">
					{t('errors.details.toggle')}
				</summary>
				<div class="sj-admin-unavailable__details-body">
					<dl class="sj-admin-unavailable__dl">
						{#if details.requestId}
							<div class="sj-admin-unavailable__row">
								<dt>{t('errors.details.request_id')}</dt>
								<dd>{details.requestId}</dd>
							</div>
						{/if}
						{#if details.status !== undefined}
							<div class="sj-admin-unavailable__row">
								<dt>{t('errors.details.status')}</dt>
								<dd>{details.status}</dd>
							</div>
						{/if}
						{#if details.code}
							<div class="sj-admin-unavailable__row">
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
	.sj-admin-unavailable {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-6);
		font-family: var(--font-sans);
		color: var(--text-primary);
	}

	.sj-admin-unavailable__card {
		display: flex;
		flex-direction: column;
		align-items: center;
		text-align: center;
		gap: var(--space-3);
		width: 100%;
		max-width: 460px;
		padding: var(--space-6);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-sm);
	}

	.sj-admin-unavailable__icon {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: var(--control-height-lg);
		height: var(--control-height-lg);
		border-radius: var(--radius-full);
		background: var(--danger-bg);
		color: var(--danger-fg);
	}

	.sj-admin-unavailable__icon--off {
		background: var(--warning-bg);
		color: var(--warning-fg);
	}

	.sj-admin-unavailable__title {
		margin: 0;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		line-height: var(--leading-tight);
		color: var(--text-primary);
	}

	.sj-admin-unavailable__body {
		margin: 0;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-secondary);
		max-width: 42ch;
	}

	.sj-admin-unavailable__hint {
		margin: 0;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: var(--text-caption);
		max-width: 42ch;
	}

	.sj-admin-unavailable__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		margin-top: var(--space-1);
	}

	.sj-admin-unavailable__cta {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		height: var(--control-height);
		padding: 0 var(--space-4);
		border: 1px solid var(--accent);
		border-radius: var(--radius-sm);
		background: var(--accent);
		color: var(--text-inverse);
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		text-decoration: none;
	}

	.sj-admin-unavailable__cta:hover {
		background: var(--accent-hover);
		border-color: var(--accent-hover);
	}

	.sj-admin-unavailable__cta:visited {
		color: var(--text-inverse);
	}

	.sj-admin-unavailable__cta:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-admin-unavailable__details {
		width: 100%;
		margin-top: var(--space-2);
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
		text-align: left;
	}

	.sj-admin-unavailable__summary {
		cursor: pointer;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-caption);
		border-radius: var(--radius-sm);
		padding: var(--space-1);
		user-select: none;
	}

	.sj-admin-unavailable__summary:hover {
		color: var(--text-primary);
	}

	.sj-admin-unavailable__summary:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-admin-unavailable__details-body {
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

	.sj-admin-unavailable__dl {
		margin: 0;
		width: 100%;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.sj-admin-unavailable__row {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}

	.sj-admin-unavailable__row dt {
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}

	.sj-admin-unavailable__row dd {
		margin: 0;
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
</style>
