<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { adminListAgentGrants, adminRevokeAgentGrant } from '$lib/admin/client';
	import { getUnavailableStatus, isUnavailableError } from '$lib/admin/unavailable';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { Button, Dialog, Input, ListSkeleton, Select } from '$lib/components/ui';
	import { formatDateTime, locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing, impersonating, user
	} from '$lib/stores/auth';
	import { discoveryRevision, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { copy } from './copy';
	import {
		active, cancelledCount, grantPage, grantPermissions, reviewGrant, revokeTarget, type Grant
	} from './grants';

	const limit = 20;
	const categories = ['read', 'mutate', 'act'] as const;
	const c = $derived(copy[$locale]);
	const permissions = $derived(grantPermissions($adminPermissions));
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const session = $derived(!checking && $authenticated && $user?.isAdmin === true &&
		$user.accountType === 'member' && !$isGuestSession && !$impersonating &&
		!!$user.email && $jmapSession?.username === $user.email &&
		$adminConsoles.includes('access') && permissions.read
		? { actor: $user, auth: $authGeneration, revision: $discoveryRevision, login: mailLoginSignal() }
		: null);
	let ended = $state.raw<AbortSignal>();
	const scope = $derived(session && session.login !== ended && !session.login.aborted ? session : null);
	let owner = $state.raw<typeof scope>(null);
	let heading: HTMLHeadingElement;
	let generation = 0;
	let now = $state(Date.now());
	let page = $state.raw<ReturnType<typeof grantPage>>(null);
	let draft = $state('');
	let query = $state('');
	let offset = $state(0);
	let loading = $state(false);
	let loadError = $state.raw<unknown>(null);
	let selected = $state.raw<Grant | null>(null);
	let reason = $state('');
	let reasonRequired = $state(false);
	let busy = $state(false);
	let outcome = $state<'uncertain' | 'refused' | null>(null);
	let receipt = $state<{ id: string; cancelled: number } | null>(null);

	$effect(() => {
		const current = scope;
		owner = current;
		page = null;
		selected = null;
		receipt = null;
		outcome = null;
		loadError = null;
		loading = false;
		busy = false;
		draft = '';
		query = '';
		reason = '';
		offset = 0;
		if (!current) return;
		const retire = () => { ended = current.login; };
		current.login.addEventListener('abort', retire, { once: true });
		untrack(() => void load(0, ''));
		const clock = setInterval(() => { now = Date.now(); }, 10000);
		return () => {
			generation++;
			current.login.removeEventListener('abort', retire);
			clearInterval(clock);
		};
	});

	function currentRequest(request: number) {
		return request === generation && scope !== null && !scope.login.aborted && scope === owner;
	}

	async function load(start: number, search: string, keepReceipt = false) {
		if (!scope || scope.login.aborted || scope !== owner || selected || busy || loading) return;
		const request = ++generation;
		loading = true;
		loadError = null;
		outcome = null;
		if (!keepReceipt) receipt = null;
		page = null;
		query = search.trim();
		offset = start;
		try {
			const response = await adminListAgentGrants({
				status: 'active', limit, offset, q: query || undefined
			});
			if (!currentRequest(request)) return;
			now = Date.now();
			page = grantPage(response);
		} catch (error) {
			if (currentRequest(request)) loadError = error;
		} finally {
			if (currentRequest(request)) loading = false;
		}
	}

	function openReview(grant: Grant) {
		if (scope !== owner || !scope || selected) return;
		now = Date.now();
		selected = revokeTarget(grant, page?.grants ?? [], permissions.revoke, busy, now);
		reason = '';
		reasonRequired = false;
	}

	function closeReview() {
		if (!busy) selected = null;
	}

	async function revoke() {
		now = Date.now();
		const target = revokeTarget(selected, page?.grants ?? [], permissions.revoke, busy, now);
		if (!target || !scope || scope.login.aborted || scope !== owner || (reasonRequired && !reason)) return;
		const request = ++generation;
		busy = true;
		let count: number | null = null;
		try {
			const result = await adminRevokeAgentGrant(target.id, reason || undefined);
			if (!currentRequest(request)) return;
			count = cancelledCount(target, result);
		} catch (error) {
			if (!currentRequest(request)) return;
			const status = getUnavailableStatus(error);
			if (status === 400 && !reason && error && typeof error === 'object' &&
				'detail' in error && error.detail === 'reason_required') {
				reasonRequired = true;
				return;
			}
			if (status === 403) outcome = 'refused';
		} finally {
			if (currentRequest(request)) busy = false;
		}

		selected = null;
		// The old row and its trigger disappear for both confirmed and uncertain outcomes.
		await tick();
		if (!currentRequest(request)) return;
		heading.focus();
		if (count === null) {
			// Do not replay an ambiguous write. Require a new list read and confirmation.
			outcome ??= 'uncertain';
			page = null;
			return;
		}
		receipt = { id: target.id, cancelled: count };
		const lastOnPage = page?.grants.length === 1 && !page.hasMore;
		await load(lastOnPage ? Math.max(0, offset - limit) : offset, query, true);
	}
</script>

<svelte:head>
	<title>{c.title}</title>
</svelte:head>

{#snippet identity(grant: Grant)}
	<dl class="identity">
		<dt>{c.account}</dt><dd><bdi>{grant.userEmail}</bdi></dd>
		<dt>{c.client}</dt><dd><bdi>{grant.clientId || c.none}</bdi></dd>
		<dt>{c.grant}</dt><dd><code>{grant.id}</code></dd>
	</dl>
{/snippet}

<section lang={$locale} aria-labelledby="grants-title" class="grants">
	<header>
		<h1 id="grants-title" bind:this={heading} tabindex="-1">{c.title}</h1>
		<p>{c.policy}</p>
	</header>

	{#if checking}
		<ListSkeleton label={c.loading} />
	{:else if !scope}
		<p role="alert">{c.denied}</p>
	{:else if owner !== scope}
		<ListSkeleton label={c.loading} />
	{:else}
		{#if !permissions.revoke}
			<p>{c.readOnly}</p>
		{/if}
		<form role="search" aria-label={c.results} onsubmit={(event) => {
			event.preventDefault();
			void load(0, draft);
		}}>
			<div class="field">
				<Input type="search" label={c.search} bind:value={draft} disabled={busy} />
			</div>
			<Button type="submit" disabled={loading || busy}>{c.apply}</Button>
			<Button variant="secondary" disabled={loading || busy} onclick={() => void load(offset, query)}>
				{c.refresh}
			</Button>
		</form>

		{#if receipt}
			<p role="status" class="success">{c.success} · {receipt.cancelled} · <code>{receipt.id}</code></p>
		{/if}
		{#if loading}
			<ListSkeleton label={c.loading} />
		{:else if outcome}
			<p role="alert">{c[outcome]}</p>
		{:else if isUnavailableError(loadError)}
			<AdminUnavailableState error={loadError} onRetry={() => void load(offset, query)} />
		{:else if !page}
			<p role="alert">{c.failed}</p>
		{:else}
			<div class="bar">
				<p role="status">
					{c.results} · {page.total}
					{#if query} · <bdi>{query}</bdi>{/if}
				</p>
				{#if offset || page.hasMore}
					<nav aria-label={c.results}>
						<Button variant="secondary" disabled={!offset} onclick={() => void load(Math.max(0, offset - limit), query)}>
							{c.previous}
						</Button>
						{#if page.grants.length}
							<span>{offset + 1}–{offset + page.grants.length}</span>
						{/if}
						<Button variant="secondary" disabled={!page.hasMore} onclick={() => void load(offset + limit, query)}>
							{c.next}
						</Button>
					</nav>
				{/if}
			</div>
			{#if !page.grants.length}
				<p>{c.empty}</p>
			{:else}
				<ul aria-label={c.results}>
					{#each page.grants as grant (grant.id)}
						{@const review = reviewGrant(grant, now)}
						<li>
							<div class="bar">
								<h2><bdi>{grant.name || grant.clientId || grant.id}</bdi></h2>
								{#if permissions.revoke && review.live}
									<Button
										variant="secondary"
										aria-label={[c.revoke, grant.name, grant.userEmail, grant.id].join(' · ')}
										aria-haspopup="dialog"
										onclick={() => openReview(grant)}
									>{c.revoke}</Button>
								{/if}
							</div>
							{@render identity(grant)}
							{#if grant.allowDelegatedMailboxes}<strong>{c.delegated}</strong>{/if}
							{#if review.live}
								<dl class="scopes">
									{#each categories as category (category)}
										<div>
											<dt>{c[category]}</dt>
											<dd>
												{#each review[category] as scopeId (scopeId)}
													<code>{scopeId}</code>
												{:else}
													{c.none}
												{/each}
											</dd>
										</div>
									{/each}
									<div>
										<dt>{c.egress}</dt>
										<dd>{c[review.egress]}</dd>
									</div>
								</dl>
								{#if review.unknown.length}
									<p>{c.unknown} · <bdi>{review.unknown.join(', ')}</bdi></p>
								{/if}
							{:else}
								<p>{c.expired}</p>
							{/if}
							<div class="bar">
								<span>{c.pending} · {grant.pendingActionCount}</span>
								<span>{c.expires} · <time datetime={grant.expiresAt}>{formatDateTime(grant.expiresAt)}</time></span>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		{/if}

		{#if selected}
			{@const target = selected}
			<Dialog open title={c.question} onClose={busy ? undefined : closeReview}>
				<div class="review">
					<strong><bdi>{target.name || target.clientId || target.id}</bdi></strong>
					{@render identity(target)}
					<p>{c.pending} · {target.pendingActionCount}</p>
					<p>{c.consequence}</p>
					<Select
						label={c.reason}
						bind:value={reason}
						disabled={busy}
						required={reasonRequired}
						options={[
							{ value: '', label: c.optional },
							{ value: 'security_concern', label: c.security },
							{ value: 'excessive_permissions', label: c.excessive },
							{ value: 'access_no_longer_needed', label: c.unneeded }
						]}
					/>
					{#if reasonRequired && !reason}<p role="alert">{c.required}</p>{/if}
					{#if !active(target, now) && !busy}<p role="alert">{c.expired}</p>{/if}
				</div>
				{#snippet footer()}
					<div class="actions">
						<Button variant="ghost" disabled={busy} onclick={closeReview}>{c.cancel}</Button>
						<Button
							variant="danger"
							disabled={busy || !active(target, now) || (reasonRequired && !reason)}
							onclick={() => void revoke()}
						>{busy ? c.revoking : c.confirmRevoke}</Button>
					</div>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</section>

<style>
	.grants,
	.review,
	li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	.grants {
		gap: var(--space-4);
	}

	h1,
	h2,
	p,
	ul,
	dl,
	dd {
		margin: 0;
	}

	h1,
	h2,
	strong,
	.scopes dt {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}

	h1 {
		margin-bottom: var(--space-2);
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
	}

	h2 {
		font-size: var(--text-lg);
	}

	header p {
		max-width: 78ch;
	}

	form,
	.bar,
	nav,
	.actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	form {
		align-items: end;
	}

	.field {
		flex: 1 1 32ch;
		min-width: 0;
	}

	.bar {
		justify-content: space-between;
	}

	.actions {
		justify-content: flex-end;
	}

	ul {
		padding: 0;
		list-style: none;
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}

	li {
		padding: var(--space-4);
		font-size: var(--text-sm);
	}

	li + li {
		border-top: 1px solid var(--border-default);
	}

	.identity {
		display: grid;
		grid-template-columns: fit-content(35%) minmax(0, 1fr);
		gap: var(--space-1) var(--space-3);
	}

	.identity dt,
	li .bar {
		color: var(--text-caption);
	}

	.scopes {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-subtle);
	}

	code {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}

	.scopes code {
		display: block;
	}

	[role="alert"] {
		color: var(--danger-fg);
	}

	.success {
		color: var(--success-fg);
	}
</style>
