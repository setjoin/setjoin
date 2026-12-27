<svelte:options runes={true} />

<script lang="ts">
	import { Card, Button, Input, Select, Spinner } from '$lib/components/ui';
	import { adminFetch } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';

	interface Settings {
		challenge: string;
		domains: string;
		email: string;
		dns_provider: string;
		cache_dir: string;
		cert_info?: { subject: string; issuer: string; not_after: string; days_left: number };
	}

	let status = $state<Settings>();
	const canWrite = $derived(hasPermission($adminPermissions, 'security.write'));
	let saved = $state(false);
	let restartRequired = $state(false);
	let loading = $state(true);
	let saving = $state(false);
	let error = $state('');

	const CHALLENGE_OPTIONS = [
		{ value: '', label: 'None (static cert only)' },
		{ value: 'tls-alpn-01', label: 'TLS-ALPN-01 (port 443)' },
		{ value: 'http-01', label: 'HTTP-01 (port 80)' },
		{ value: 'dns-01', label: 'DNS-01 (air-gap compatible)' },
	];

	const DNS_PROVIDER_OPTIONS = [
		{ value: '', label: 'Select provider...' },
		{ value: 'cloudflare', label: 'Cloudflare' },
		{ value: 'route53', label: 'AWS Route 53' },
		{ value: 'rfc2136', label: 'RFC 2136 (generic)' },
	];

	async function loadStatus() {
		loading = true;
		error = '';
		try {
			const res = await adminFetch('/admin/tls/status');
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			const data = await res.json();
			if (!data || typeof data.challenge !== 'string' || typeof data.email !== 'string'
				|| typeof data.dns_provider !== 'string' || typeof data.cache_dir !== 'string'
				|| (data.domains !== null && (!Array.isArray(data.domains)
					|| !data.domains.every((domain: unknown) => typeof domain === 'string')))) {
				throw new Error(t('admin.tls.invalidStatus'));
			}
			status = {
				...data,
				challenge: data.challenge === 'none' ? '' : data.challenge,
				domains: data.domains?.join(', ') ?? '',
			};
		} catch (e) {
			error = parseError(e).message;
		} finally {
			loading = false;
		}
	}

	async function save() {
		if (!status || !canWrite || saving || loading) return;
		error = '';
		saved = false;
		saving = true;
		try {
			const res = await adminFetch('/admin/tls/config', {
				method: 'PUT',
				body: JSON.stringify({
					'tls_autocert_challenge': status.challenge || '',
					'tls_autocert_domains': status.domains || '',
					'tls_autocert_email': status.email || '',
					'tls_dns_provider': status.dns_provider || '',
					'tls_autocert_cache_dir': status.cache_dir || '',
				}),
			});
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			saved = true;
			restartRequired = true;
		} catch (e) {
			error = parseError(e).message;
		} finally {
			saving = false;
		}
	}

	$effect(() => { loadStatus(); });
</script>

<header class="page-header">
	<div class="page-header-left">
		<h1>TLS certificate management</h1>
		<p class="page-desc">ACME automatic certificates and renewal for your mail hostnames.</p>
	</div>
</header>

<Card title="Certificate settings">
	{#snippet children()}
		{#if loading}
			<div class="tls-loading">
				<Spinner size={20} />
				<span>Loading TLS status…</span>
			</div>
		{:else if !status}
			<p class="tls-error" role="alert">{error}</p>
			<Button variant="secondary" onclick={loadStatus}>{t('common.retry')}</Button>
		{:else}
			<div class="tls-form">
				<Select
					label="ACME challenge type"
					options={CHALLENGE_OPTIONS}
					disabled={saving || !canWrite}
					bind:value={status.challenge}
				/>

				<Input
					label="Domains"
					type="text"
					placeholder="mail.corp.com, imap.corp.com"
					disabled={saving || !canWrite}
					bind:value={status.domains}
				/>

				<Input
					label="Notification email"
					type="email"
					disabled={saving || !canWrite}
					bind:value={status.email}
				/>

				{#if status.challenge === 'dns-01'}
					<Select
						label="DNS provider"
						options={DNS_PROVIDER_OPTIONS}
						disabled={saving || !canWrite}
						bind:value={status.dns_provider}
					/>
				{/if}

				{#if status.cert_info}
					<div class="tls-cert" class:tls-cert--warn={status.cert_info.days_left < 30}>
						<div>Certificate: {status.cert_info.subject}</div>
						<div>Issuer: {status.cert_info.issuer}</div>
						<div>Expires: {status.cert_info.not_after} ({status.cert_info.days_left} days)</div>
					</div>
				{/if}

				{#if error}
					<p class="tls-error" role="alert">{error}</p>
				{/if}

				{#if restartRequired}
					<p class:tls-success={saved} role="status">
						{#if saved}{t('admin.tls.saved')} {/if}{t('admin.tls.restart')}
					</p>
				{/if}

				<div class="tls-actions">
					<Button variant="primary" size="md" onclick={save} disabled={saving || !canWrite}>
						{saving ? 'Saving…' : 'Save'}
					</Button>
				</div>
			</div>
		{/if}
	{/snippet}
</Card>

<style>
	.page-header {
		margin-bottom: 16px;
	}

	.page-header h1 {
		font-family: var(--font-sans);
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: var(--text-primary);
		margin: 0 0 4px;
	}

	.page-desc {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: var(--leading-normal);
	}

	.tls-loading {
		display: flex;
		align-items: center;
		gap: 10px;
		color: var(--text-secondary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		padding: 12px 0;
	}

	.tls-form {
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
		gap: 14px;
		max-width: 480px;
	}

	.tls-cert {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--success-fg);
		background: var(--success-bg);
		border-radius: var(--radius-sm);
		padding: 10px 12px;
		line-height: var(--leading-relaxed);
	}

	.tls-cert--warn {
		color: var(--warning-fg);
		background: var(--warning-bg);
	}

	.tls-error {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
		padding: 8px 12px;
		margin: 0;
	}

	.tls-success {
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--success-fg);
		background: var(--success-bg);
		border-radius: var(--radius-sm);
		padding: 8px 12px;
		margin: 0;
	}

	.tls-actions {
		display: flex;
		gap: 8px;
	}
</style>
