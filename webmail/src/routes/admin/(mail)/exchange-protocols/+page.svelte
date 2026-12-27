<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { adminFetch } from '$lib/admin/client';
	import { adminEdgeClient } from '$lib/edge/client';
	import { Badge, Button, Dialog, ListSkeleton } from '$lib/components/ui';
	import { bindMailScope, type MailScope } from '../mailScope';

	const protocols = [
		{ id: 'autodiscover', name: 'Autodiscover' },
		{ id: 'ews', name: 'EWS' },
		{ id: 'activesync', name: 'ActiveSync' },
		{ id: 'mapi-http', name: 'MAPI/HTTP' },
		{ id: 'oab-v4', name: 'OAB v4' },
		{ id: 'drive-git', name: 'Drive-Git' }
	] as const;
	type Protocol = typeof protocols[number];
	const health = {
		healthy: { label: 'Healthy', variant: 'success' },
		degraded: { label: 'Degraded', variant: 'warning' },
		unhealthy: { label: 'Unhealthy', variant: 'danger' },
		unknown: { label: 'Unknown', variant: 'neutral' },
		disabled: { label: 'Not running', variant: 'neutral' }
	} as const;
	type Reading = { enabled: boolean; badge: typeof health[keyof typeof health] };
	const endpoint = '/admin/exchange-protocols';

	// Only display known IDs with one unambiguous configuration reading.
	function decode(data: unknown) {
		if (!data || typeof data !== 'object' || !('surfaces' in data) || !Array.isArray(data.surfaces)) {
			throw new Error('Invalid protocol report');
		}
		const results = new SvelteMap<Protocol['id'], Reading>();
		for (const { id } of protocols) {
			const matches = data.surfaces.filter(row => row?.id === id);
			const row = matches[0];
			if (matches.length !== 1 || typeof row.enabled !== 'boolean') continue;
			const state: unknown = row.health;
			const badge = state === 'healthy' || state === 'degraded' || state === 'unhealthy'
				? health[state] : health.unknown;
			results.set(id, { enabled: row.enabled, badge: row.enabled ? badge : health.disabled });
		}
		if (data.surfaces.length && !results.size) throw new Error('No valid readings');
		return results;
	}

	let scope = $state.raw<MailScope | null>(null);
	let readings = $state.raw(new SvelteMap<Protocol['id'], Reading>());
	let status: HTMLDivElement;
	let phase = $state<'loading' | 'ready' | 'unavailable'>('loading');
	let review = $state.raw<Protocol | null>(null);
	let pending = $state.raw<Protocol | null>(null);
	let feedback = $state('');
	let failed = $state(false);
	const busy = $derived(phase === 'loading' || !!pending);

	onMount(() => bindMailScope(current => {
		scope = current;
		review = pending = null;
		feedback = '';
		readings.clear();
		if (current) void refresh(current);
		else phase = 'unavailable';
	}));

	async function refresh(current: MailScope, target?: Protocol) {
		phase = 'loading';
		readings.clear();
		feedback = '';
		failed = false;
		try {
			const { data, response } = await adminEdgeClient.GET('/api/admin/exchange-protocols', {
				signal: current.signal
			});
			if (!response.ok) throw new Error();
			const report = decode(data);
			if (!current.stillCurrent()) return;
			readings = report;
			phase = 'ready';
		} catch {
			if (!current.stillCurrent()) return;
			phase = 'unavailable';
		}
		if (target) {
			failed = readings.get(target.id)?.enabled !== false;
			feedback = failed ? 'Revocation could not be confirmed. Check the current status.'
				: target.name + ' is now disabled.';
		}
	}

	async function revoke() {
		const current = scope;
		const target = review;
		if (!current?.can('mail.security') || !target || busy || !readings.get(target.id)?.enabled) return;
		pending = target;
		review = null;
		readings.clear();
		await tick();
		if (!current.stillCurrent()) return;
		status.focus();
		try {
			const response = await adminFetch(endpoint + '/' + target.id + '/revoke', {
				method: 'POST', signal: current.signal
			});
			if (!response.ok) throw new Error();
		} catch {
			if (!current.stillCurrent()) return;
			pending = null;
			phase = 'unavailable';
			failed = true;
			feedback = target.name + ' revocation could not be confirmed. Refresh before retrying.';
			return;
		}
		if (!current.stillCurrent()) return;
		pending = null;
		await refresh(current, target);
	}
</script>

<div class="protocols">
	<header>
		<h1>Exchange protocols</h1>
		<Button variant="secondary" disabled={!scope || busy || !!review}
			onclick={() => scope && refresh(scope)}>Refresh</Button>
	</header>
	<div>
		<p>All six surfaces are disabled by default and return HTTP 404 until explicitly enabled.</p>
		<p>Authentication challenges may use Basic, NTLM, Negotiate or Bearer. Cookies are strictly rejected.</p>
	</div>
	<div role="status" bind:this={status} tabindex="-1">
		{#if pending}
			Revoking {pending.name}…
		{:else if busy}
			Loading protocol status…
		{:else if phase === 'unavailable'}
			Live status unavailable. Current settings and health are unknown.
		{:else if !readings.size}
			No protocol readings returned.
		{:else if readings.size < protocols.length}
			Some protocol readings are missing or invalid.
		{:else}
			Showing the latest server report.
		{/if}
		{#if feedback}<p class:failed>{feedback}</p>{/if}
	</div>
	<section aria-label="Protocol surfaces" aria-busy={busy}>
		{#if busy}
			<ListSkeleton variant="table" rows={protocols.length} label="Protocol readings" />
		{:else}
			{#each protocols as protocol (protocol.id)}
				{@const reading = readings.get(protocol.id)}
				{@const badge = reading?.badge ?? health.unknown}
				<article aria-label={protocol.name}>
					<h2>{protocol.name}</h2>
					<span>{!reading ? 'Unknown' : reading.enabled ? 'Enabled' : 'Disabled · HTTP 404'}</span>
					<div class="health">Health <Badge dot variant={badge.variant} label={badge.label} /></div>
					{#if reading?.enabled && scope?.can('mail.security')}
						<Button variant="secondary" aria-haspopup="dialog" aria-label={'Revoke ' + protocol.name}
							onclick={() => review = protocol}>Revoke</Button>
					{/if}
				</article>
			{/each}
		{/if}
	</section>
</div>

{#if review}
	{@const name = review.name}
	<Dialog open title={'Revoke ' + name + '?'} onClose={() => review = null}>
		<p>This kill switch disables {name} for all clients. New requests will return HTTP 404.
			Other protocols are unchanged.</p>
		{#snippet footer()}
			<Button variant="secondary" onclick={() => review = null}>Cancel</Button>
			<Button variant="danger" onclick={revoke}>Disable {name}</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.protocols {
		container-type: inline-size;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		max-width: 120ch;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	header, .health {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	header { justify-content: space-between; flex-wrap: wrap; }
	h1, h2, p { margin: 0; }
	h1 { font-size: var(--text-xl); letter-spacing: var(--tracking-heading); }
	h2 { font-size: var(--text-sm); }
	p + p { margin-top: var(--space-1); }
	[role="status"], .health { color: var(--text-secondary); }
	.failed { color: var(--danger-fg); }
	article {
		display: grid;
		grid-template-columns: 1fr 1fr 1fr 6rem;
		align-items: center;
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-top: 1px solid var(--border-default);
	}

	@container (max-width: 40rem) {
		article { grid-template-columns: 1fr auto; }
		.health { grid-column: 1; }
	}

	@media (pointer: coarse), (max-width: 767px) {
		.protocols :global(.sj-btn) { min-height: var(--touch-target-min); }
	}
</style>
