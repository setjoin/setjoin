<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { logger } from '$lib/logger';
	import { user } from '$lib/stores/auth';
	import { Button, Card } from '$lib/components/ui';
	import { createEdgeClient } from '$lib/edge/client';

	const aboutEdgeClient = createEdgeClient({ loginRedirect: null });

	// The public contract carries one aggregate verdict (`ok` | `warn` | `error`).
	// `version` is optional forward-compatible metadata: the current /health handler
	// does not send it, so absence is shown as "not reported" rather than invented.
	interface HealthPayload {
		status?: string;
		version?: string;
	}

	type HealthTone = 'ok' | 'warn' | 'error' | 'unknown';

	interface HealthOutcome {
		kind: 'verdict' | 'failed';
		tone: HealthTone;
		label: string;
		detail?: string;
	}

	let health = $state<HealthPayload | null>(null);
	let version = $state('');
	let loading = $state(true);
	let failureDetail = $state('');
	let requestId = 0;

	function asHealthPayload(value: unknown): HealthPayload | null {
		if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
		const record = value as Record<string, unknown>;
		if (typeof record.status !== 'string') return null;
		return {
			status: record.status,
			version: typeof record.version === 'string' ? record.version : undefined,
		};
	}

	function verdictOutcome(raw: string | undefined): HealthOutcome {
		switch ((raw ?? '').trim().toLowerCase()) {
			case 'ok':
				return { kind: 'verdict', tone: 'ok', label: t('settings.health.ok') };
			case 'warn':
				return { kind: 'verdict', tone: 'warn', label: t('settings.health.warn') };
			case 'error':
				return { kind: 'verdict', tone: 'error', label: t('settings.health.error') };
			default:
				return { kind: 'verdict', tone: 'unknown', label: t('settings.health.unknown') };
		}
	}

	async function loadHealth() {
		const current = ++requestId;
		loading = true;
		failureDetail = '';
		try {
			const { data, error: responseError, response } = await aboutEdgeClient.GET('/health');
			if (current !== requestId) return;
			// 503 with `{status:"error"}` is the contract's error verdict, not a
			// transport failure. openapi-fetch exposes a non-2xx JSON body as `error`.
			const payload = response.ok
				? (asHealthPayload(data) ?? { status: undefined })
				: response.status === 503
					? asHealthPayload(responseError)
					: null;
			if (payload) {
				// An HTTP 503 is the contract's error verdict regardless of a
				// malformed/older body; never let it render as healthy.
				health = response.ok ? payload : { ...payload, status: 'error' };
				version = payload.version?.trim() ?? '';
				failureDetail = '';
			} else {
				health = null;
				version = '';
				failureDetail = t('errors.request_failed_status', { status: String(response.status) });
			}
		} catch (e) {
			if (current !== requestId) return;
			health = null;
			version = '';
			failureDetail = parseError(e).message;
			logger.error('settings/about: failed to load health', e);
		} finally {
			if (current === requestId) loading = false;
		}
	}

	onMount(() => {
		void loadHealth();
	});

	let brandName = $derived('SetJoin');
	let userEmail = $derived($user?.email ?? '');

	let outcome = $derived.by<HealthOutcome>(() => {
		if (failureDetail) {
			return {
				kind: 'failed',
				tone: 'error',
				label: t('settings.health.request_failed'),
				detail: failureDetail,
			};
		}
		return verdictOutcome(health?.status);
	});
</script>

<div class="sj-about-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1 class="sj-page-title">{t('settings.about.title')}</h1>

	<div class="sj-about-hero">
		<img class="sj-about-logo sj-ink" src="/brand/logo-mark.svg" alt="SetJoin" width="64" height="64" />
		<h2>{brandName}</h2>
		<p class="sj-about-tagline">{t('settings.about.tagline')}</p>
		{#if !loading}
			{#if version}
				<code class="sj-version-code">{t('settings.health.version', { version })}</code>
			{:else}
				<code class="sj-version-code">{t('settings.health.version_not_reported')}</code>
			{/if}
		{/if}
	</div>

	{#if loading}
		<p class="sj-loading" role="status">{t('common.loading')}</p>
	{:else}
		<Card title={t('settings.about.system_status')}>
			{#snippet children()}
				<div class="sj-status-grid">
					<div class="sj-status-item" data-health-result={outcome.kind}>
						<span class="sj-status-label">{t('settings.about.server')}</span>
						<span
							class="sj-status-val"
							class:sj-ok={outcome.tone === 'ok'}
							class:sj-warn={outcome.tone === 'warn'}
							class:sj-err={outcome.tone === 'error'}
							data-health-tone={outcome.tone}
						>{outcome.label}</span>
					</div>
				</div>
				{#if outcome.kind === 'failed'}
					<p class="sj-error-detail" role="alert">{outcome.detail}</p>
					<Button variant="secondary" size="sm" onclick={loadHealth}>{t('common.retry')}</Button>
				{/if}
			{/snippet}
		</Card>
	{/if}

	<Card title={t('settings.about.account')}>
		{#if userEmail}
			<code class="sj-mono-block">{userEmail}</code>
		{/if}
		<p class="sj-card-desc">{t('settings.about.account_desc')}</p>
	</Card>

	<Card title={t('settings.about.open_source')}>
		<p class="sj-card-desc">{t('settings.about.open_source_desc')}</p>
		<div class="sj-link-list">
			<a href="https://github.com/setjoin/setjoin" target="_blank" rel="noopener" class="sj-link-item">
				{t('settings.about.repo')}
				<span class="sj-link-arrow">&rarr;</span>
			</a>
			<a href="/docs" class="sj-link-item">
				{t('settings.about.docs')}
				<span class="sj-link-arrow">&rarr;</span>
			</a>
		</div>
	</Card>
</div>

<style>
	.sj-about-page {
		max-width: 640px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0;
		color: var(--text-primary);
	}

	.sj-about-hero {
		display: flex;
		flex-direction: column;
		align-items: center;
		padding: 32px 24px;
		border-radius: var(--radius-lg);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		text-align: center;
	}

	.sj-about-logo {
		display: block;
		width: 64px;
		height: 64px;
		margin-bottom: 12px;
	}

	.sj-about-hero h2 {
		font-size: var(--text-xl);
		font-weight: 600;
		color: var(--text-primary);
		margin: 0 0 8px;
	}

	.sj-about-tagline {
		font-size: var(--text-md);
		color: var(--text-secondary);
		margin: 0 0 8px;
	}

	.sj-version-code {
		font-size: var(--text-sm);
		font-family: var(--font-mono);
		color: var(--text-caption);
		background: var(--surface-sunken);
		padding: 4px 12px;
		border-radius: var(--radius-sm);
	}

	.sj-status-grid {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
	}

	.sj-status-item {
		display: flex;
		flex-direction: column;
		gap: 2px;
	}

	.sj-status-label {
		font-size: var(--text-xs);
		font-weight: 500;
		color: var(--text-caption);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.sj-status-val {
		font-size: var(--text-md);
		color: var(--text-primary);
	}

	.sj-ok { color: var(--success-fg); }
	.sj-warn { color: var(--warning-fg); }
	.sj-err { color: var(--danger-fg); }

	.sj-mono-block {
		font-family: var(--font-mono);
		font-size: var(--text-md);
		color: var(--text-primary);
		margin-bottom: 8px;
	}

	.sj-card-desc {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: 1.5;
	}

	.sj-link-list {
		display: flex;
		flex-direction: column;
		gap: 8px;
		margin-top: 12px;
	}

	.sj-link-item {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 10px 12px;
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		color: var(--text-accent);
		text-decoration: none;
		font-size: var(--text-md);
		font-weight: 500;
		transition: background 0.15s ease;
	}

	.sj-link-item:hover { background: var(--surface-hover); }
	.sj-link-arrow { font-size: 18px; }

	.sj-loading { color: var(--text-caption); text-align: center; }
	.sj-error-detail {
		margin: var(--space-1) 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--danger-fg);
	}
</style>
