<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { derived } from 'svelte/store';
	import { adminFetch } from '$lib/admin/client';
	import { SIDECAR_LICENSE } from '$lib/admin/sidecarPolicy';
	import { classifyAdminUnavailable, getUnavailableStatus } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Badge, Button, Checkbox, Dialog, Input, ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { adminPermissions, authGeneration, hasPermission } from '$lib/stores/auth';
	import { discoveryRevision } from '$lib/stores/session';
	import {
		confirmChange, defaults, matchesReceipt, prepareChange, readCatalog, tiers,
		validDigest, validDomain, validReason, verifiedChange,
		type App, type Catalog, type Review,
	} from './catalog';
	import { copy } from './copy';

	const c = $derived(copy[$locale]);
	const allowed = $derived(hasPermission($adminPermissions, 'apps.manage'));
	let domain = $state('');
	let catalog = $state.raw<Catalog | null>(null);
	let selected = $state.raw<App | null>(null);
	let digest = $state('');
	let reason = $state('');
	let review = $state.raw<Review | null>(null);
	let acknowledged = $state(false);
	let busy = $state(false);
	let failure = $state<'failed' | 'conflict' | 'badRequest' | 'rejected' | 'denied' | 'unknown' | null>(null);
	let unavailable = $state.raw<unknown>(null);
	let saved = $state('');
	let controller: AbortController | undefined;

	const apps = $derived(catalog?.apps ?? defaults);
	const proposal = $derived(selected && prepareChange(
		catalog, selected.id, selected.state === 'disabled' ? digest : null, reason,
	));

	function focusReview(node: HTMLElement) {
		node.focus();
	}

	function closeDialog() {
		selected = null;
		review = null;
		acknowledged = false;
		digest = '';
		reason = '';
	}

	function reset() {
		closeDialog();
		catalog = null;
		failure = null;
		unavailable = null;
		saved = '';
	}

	// Retire in-flight work and confirmations on every identity or grant replacement.
	onMount(() => {
		const scope = derived([authGeneration, discoveryRevision], values => values);
		const stop = scope.subscribe(() => {
			controller?.abort();
			controller = new AbortController();
			busy = false;
			domain = '';
			reset();
		});
		return () => {
			stop();
			controller?.abort();
		};
	});

	async function syncCatalog(change?: Review) {
		if (!allowed || !validDomain(domain) || !controller || busy) return;
		const update = change && confirmChange(catalog, change, acknowledged);
		if (change && (!update || review !== change || domain !== change.domain)) return;

		const id = domain;
		const path = `/admin/domains/${id}/sidecars`;
		const { signal } = controller;
		const stillCurrent = () => !signal.aborted && allowed && id === domain;
		busy = true;
		failure = null;
		unavailable = null;
		saved = '';
		try {
			if (change && update) {
				const result = await adminFetch(`${path}/${change.id}`, {
					signal, stillCurrent, method: 'PUT',
					headers: change.reason ? { 'X-Audit-Reason': change.reason } : {},
					body: JSON.stringify(update),
				});
				const receipt: unknown = await result.json();
				if (!stillCurrent()) return;
				if (!matchesReceipt(change, receipt)) {
					catalog = null;
					failure = 'unknown';
					return;
				}
			}

			const response = await adminFetch(path, { signal, stillCurrent });
			const data: unknown = await response.json();
			if (!stillCurrent()) return;
			catalog = readCatalog(id, data);
			if (!catalog) failure = change ? 'unknown' : 'failed';
			else if (change) {
				if (verifiedChange(change, catalog)) saved = change.id;
				else failure = 'unknown';
			}
		} catch (error) {
			if (!stillCurrent()) return;
			catalog = null;
			const status = getUnavailableStatus(error);
			if (classifyAdminUnavailable(error)) unavailable = error;
			if (status === 403) failure = 'denied';
			else if (status === 409) failure = 'conflict';
			else if (status === 422) failure = 'rejected';
			else if (status === 400) failure = 'badRequest';
			else if (change) failure = 'unknown';
			else if (!unavailable) failure = 'failed';
		} finally {
			if (stillCurrent()) {
				busy = false;
				closeDialog();
			}
		}
	}
</script>

<svelte:head>
	<title>{c.title}</title>
</svelte:head>

<div class="catalog" lang={$locale}>
	<header>
		<h1>{c.title}</h1>
		<p>{c.intro}</p>
		<p>{c.license} <code>{SIDECAR_LICENSE}</code></p>
	</header>

	{#if !allowed}
		<p role="alert">{c.denied}</p>
	{:else}
		<form onsubmit={(event) => { event.preventDefault(); void syncCatalog(); }}>
			<Input
				label={c.domain} inputmode="numeric" autocomplete="off"
				bind:value={domain} oninput={reset} disabled={busy}
				error={domain && !validDomain(domain) ? c.invalidDomain : undefined}
			/>
			<Button type="submit" variant="secondary" disabled={busy || !validDomain(domain)}>
				{catalog ? c.refresh : c.load}
			</Button>
		</form>

		{#if unavailable}
			<AdminUnavailableState error={unavailable} onRetry={() => void syncCatalog()} />
		{/if}
		{#if failure}
			<p class="sj-alert-danger" role="alert">{c[failure]}</p>
		{/if}
		{#if busy && !selected}
			<ListSkeleton label={c.loading} rows={6} />
		{:else}
			<p role="status">
				{#if saved}{c.saved} <strong>{saved}</strong> · {/if}
				{#if catalog}{c.live} <strong>{catalog.domain}</strong>{:else}{c.preview}{/if}
			</p>
			{#if catalog}
				<p>{c.dependencyCheck} <code>{catalog.forbiddenDepClasses.join(', ')}</code></p>
			{/if}

			{#each tiers as tier (tier)}
				{@const group = apps.filter(app => app.tier === tier)}
				<section aria-labelledby={tier}>
					<h2 id={tier}>{c[tier]} <span>{group.length}</span></h2>
					<ul>
						{#each group as app (app.id)}
							{@const action = app.state === 'disabled' ? c.enable : c.disable}
							<li>
								<strong>{app.id}</strong>
								<Badge dot label={c[app.state]}
									variant={app.digest ? (app.qualified ? 'success' : 'warning') : 'neutral'} />
								{#if app.tier === 'OperatorDesktopOnly'}
									<span>{c.desktop}</span>
								{:else if catalog}
									<Button variant="secondary" aria-label={`${action} ${app.id}`}
										onclick={() => { selected = app; }}>
										{action}
									</Button>
								{/if}
								{#if app.digest}
									<div class="pin">
										<span>{app.qualified ? c.verified : c.withdrawn}</span>
										<code>{app.digest}</code>
									</div>
								{/if}
							</li>
						{/each}
					</ul>
				</section>
			{/each}
		{/if}
	{/if}
</div>

{#if allowed && catalog && selected}
	{@const enable = selected.state === 'disabled'}
	<Dialog open title={`${enable ? c.enable : c.disable} ${selected.id}`}
		onClose={busy ? undefined : closeDialog}>
		<div class="details">
			<p>{c.domain} <strong>{catalog.domain}</strong> · {c.revision} {selected.revision}</p>
			{#if review}
				<p role="status" tabindex="-1" use:focusReview>{busy ? c.saving : enable ? c.check : c.clear}</p>
				<div class="pin">{c.pin}<code>{review.digest ?? selected.digest}</code></div>
				{#if review.reason}<p>{c.reason} · {review.reason}</p>{/if}
				<Checkbox label={c.acknowledge} bind:checked={acknowledged} disabled={busy} />
			{:else}
				{#if enable}
					<Input mono label={c.pin} hint={c.pinHelp} autocomplete="off" spellcheck={false}
						bind:value={digest} error={digest && !validDigest(digest) ? c.pinError : undefined} />
				{:else}
					<p>{c.clear}</p>
				{/if}
				<Input label={c.reason} hint={c.reasonHelp} autocomplete="off" bind:value={reason}
					error={validReason(reason) ? undefined : c.reasonError} />
			{/if}
		</div>
		{#snippet footer()}
			<div class="actions">
				{#if review}
					{@const locked = review}
					<Button variant="secondary" disabled={busy}
						onclick={() => { review = null; acknowledged = false; }}>{c.back}</Button>
					<Button disabled={busy || !acknowledged} onclick={() => void syncCatalog(locked)}>
						{enable ? c.confirmEnable : c.confirmDisable}
					</Button>
				{:else}
					<Button variant="secondary" onclick={closeDialog}>{c.cancel}</Button>
					<Button disabled={!proposal} onclick={() => { review = proposal; }}>{c.review}</Button>
				{/if}
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.catalog {
		container-type: inline-size;
	}

	.catalog,
	.details {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		overflow-wrap: anywhere;
	}

	h1,
	h2,
	p,
	ul {
		margin: 0;
	}

	h1 {
		font-size: var(--text-2xl);
	}

	header p {
		margin-top: var(--space-2);
		max-width: 72ch;
	}

	form,
	.actions,
	h2 {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}

	form {
		align-items: flex-end;
	}

	.actions {
		justify-content: flex-end;
	}

	.details p:focus-visible {
		outline: 2px solid currentcolor;
		outline-offset: var(--space-1);
	}

	h2 {
		font-size: var(--text-lg);
		padding-block: var(--space-2);
	}

	ul {
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		align-items: center;
		justify-items: start;
		gap: var(--space-2);
		padding-block: var(--space-3);
		border-top: 1px solid var(--border-default);
	}

	li :global(.sj-btn),
	li > span {
		justify-self: end;
	}

	span,
	header p,
	.pin {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.pin {
		grid-column: 1 / -1;
		min-width: 0;
	}

	code {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.pin code {
		display: block;
		margin-top: var(--space-1);
	}

	@container (max-width: 32rem) {
		li {
			grid-template-columns: minmax(0, 1fr) auto;
		}

		li :global(.sj-btn),
		li > span {
			grid-column: 1 / -1;
			justify-self: start;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		.catalog :global(.sj-btn),
		.details :global(.sj-check),
		.details :global(.sj-input),
		.catalog :global(.sj-input),
		.actions :global(.sj-btn) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		li {
			border-color: currentcolor;
		}
	}
</style>
