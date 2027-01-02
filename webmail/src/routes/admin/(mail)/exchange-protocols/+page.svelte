<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { createResponseStatusError, isUnavailableError } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Badge, Button, ListSkeleton } from '$lib/components/ui';
	import { adminEdgeClient, type components } from '$lib/edge/client';
	import { t } from '$lib/i18n';
	import { bindMailScope, type MailScope } from '../mailScope';

	type Status = components['schemas']['Admin.ExchangeProtocolStatus'];
	type Implementation = NonNullable<Status['implementation']>;
	const protocols: { id: Status['id']; name: string; implementations: Implementation[] }[] = [
		{ id: 'autodiscover', name: 'Autodiscover', implementations: ['discovery-only', 'discovery-with-ews'] },
		{ id: 'ews', name: 'EWS', implementations: ['ews-subset'] },
		{ id: 'activesync', name: 'ActiveSync', implementations: ['qualification-only'] },
		{ id: 'mapi-http', name: 'MAPI/HTTP', implementations: ['mapi-no-support'] },
		{ id: 'oab-v4', name: 'OAB v4', implementations: ['qualification-only'] },
		{ id: 'drive-git', name: 'Drive-Git', implementations: [] }
	];
	const health = {
		healthy: 'success',
		degraded: 'warning',
		unhealthy: 'danger',
		unknown: 'neutral',
		disabled: 'neutral'
	} as const;
	type Reading = {
		enabled: boolean;
		health: keyof typeof health;
		implementation: Implementation | undefined;
	};

	function decode(data: unknown) {
		if (!data || typeof data !== 'object' || !('surfaces' in data) || !Array.isArray(data.surfaces)) {
			throw new Error('Invalid protocol report');
		}
		const results = new SvelteMap<Status['id'], Reading>();
		for (const { id, implementations } of protocols) {
			const matches = data.surfaces.filter(row => row?.id === id);
			const row = matches[0];
			if (matches.length !== 1 || typeof row.enabled !== 'boolean') continue;
			const state: unknown = row.health;
			const measured = state === 'healthy' || state === 'degraded' || state === 'unhealthy';
			results.set(id, {
				enabled: row.enabled,
				health: !row.enabled ? 'disabled' : measured ? state : 'unknown',
				implementation: row.enabled && state !== 'disabled'
					? implementations.find(value => value === row.implementation) : undefined
			});
		}
		if (data.surfaces.length && !results.size) throw new Error('No valid readings');
		const discovery = results.get('autodiscover');
		if (discovery?.implementation === 'discovery-with-ews' && !results.get('ews')?.enabled) {
			discovery.implementation = undefined;
		}
		return results;
	}

	type Report =
		| { kind: 'loading' }
		| { kind: 'ready'; readings: ReturnType<typeof decode> }
		| { kind: 'unavailable'; error?: unknown };

	let scope = $state.raw<MailScope | null>(null);
	let report = $state.raw<Report>({ kind: 'loading' });
	const busy = $derived(report.kind === 'loading');
	const readings = $derived(report.kind === 'ready' ? report.readings : null);

	onMount(() => bindMailScope(current => {
		scope = current?.can('reports.read') || current?.can('mail.security') ? current : null;
		if (scope) void refresh(scope);
		else report = { kind: 'unavailable' };
	}));

	async function refresh(current: MailScope) {
		report = { kind: 'loading' };
		try {
			const { data, response } = await adminEdgeClient.GET('/api/admin/exchange-protocols', {
				signal: current.signal
			});
			if (!current.stillCurrent()) return;
			if (!response.ok) throw createResponseStatusError(response);
			report = { kind: 'ready', readings: decode(data) };
		} catch (error) {
			if (current.stillCurrent()) report = { kind: 'unavailable', error };
		}
	}
</script>

<div class="protocols">
	<header>
		<h1>{t('admin.protocols.title')}</h1>
		<Button variant="secondary" disabled={!scope || busy}
			onclick={() => scope && refresh(scope)}>{t('admin.common.refresh')}</Button>
	</header>
	<p>{t('admin.protocols.defaults')}</p>
	{#if report.kind === 'unavailable' && isUnavailableError(report.error)}
		<AdminUnavailableState kind="service-unavailable" error={report.error}
			title={t('admin.protocols.unavailable')} description={t('admin.protocols.retry')} />
	{:else}
		<div role="status">
			{#if busy}
				{t('admin.protocols.loading')}
			{:else if !readings}
				{t('admin.protocols.unavailable')}
			{:else if !readings.size}
				{t('admin.protocols.empty')}
			{:else if readings.size < protocols.length}
				{t('admin.protocols.partial')}
			{:else}
				{t('admin.protocols.ready')}
			{/if}
		</div>
	{/if}
	<section aria-label={t('admin.protocols.region')} aria-busy={busy}>
		{#if busy}
			<ListSkeleton variant="table" rows={protocols.length} label={t('admin.protocols.region')} />
		{:else}
			{#each protocols as protocol (protocol.id)}
				{@const reading = readings?.get(protocol.id)}
				{@const state = reading?.health ?? 'unknown'}
				<article aria-label={protocol.name}>
					<h2>{protocol.name}</h2>
					<dl>
						<div>
							<dt>{t('admin.protocols.route')}</dt>
							<dd>{!reading ? t('admin.protocols.unknown') : reading.enabled
								? t('admin.common.enabled') : t('admin.protocols.off')}</dd>
						</div>
						<div>
							<dt>{t('admin.protocols.implementation')}</dt>
							<dd>{t('admin.protocols.' + (reading?.implementation ?? 'unknown'))}</dd>
						</div>
						<div>
							<dt>{t('admin.protocols.health')}</dt>
							<dd><Badge dot variant={health[state]} label={t('admin.protocols.' + state)} /></dd>
						</div>
					</dl>
				</article>
			{/each}
		{/if}
	</section>
</div>

<style>
	.protocols {
		container-type: inline-size;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		max-width: 132ch;
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h1, h2, p, dl, dd { margin: 0; }
	h1 { font-size: var(--text-xl); letter-spacing: var(--tracking-heading); }
	h2 { font-size: var(--text-md); }
	[role="status"], dt { color: var(--text-secondary); }
	article, dl {
		display: grid;
		grid-template-columns: 1fr 5fr;
		gap: var(--space-3);
	}
	article {
		padding-block: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dl { grid-template-columns: 1.5fr 3fr 1.2fr; }
	dd { margin-top: var(--space-1); }

	@container (max-width: 42rem) {
		article, dl { grid-template-columns: minmax(0, 1fr); gap: var(--space-2); }
		dl > div {
			display: grid;
			grid-template-columns: 2fr 3fr;
			gap: var(--space-2);
		}
		dd { margin-top: 0; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		.protocols :global(.sj-btn) { min-height: var(--touch-target-min); }
	}
</style>
