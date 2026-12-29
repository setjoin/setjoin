<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, getContext, untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import type { Readable } from 'svelte/store';
	import { Button, Checkbox, Dialog, ListSkeleton } from '$lib/components/ui';
	import { getNodesMeta, listDriveQuickView } from '$lib/drive/api';
	import { formatDateTime, locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authIdentity, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { copy } from './copy';
	import {
		confirmedResend, driveSharing, filters, inScope, matchesReceipt, projectRows, quickReferences, resolveQuickView,
		type ActiveLink, type Filter, type Row, type Scope, type SharedSnapshot
	} from './shared';

	const text = $derived(copy[$locale]);
	const feed = getContext<Readable<SharedSnapshot | null> | undefined>(driveSharing);
	const accountId = $derived($user?.accountType === 'member' ? authIdentity($user) : null);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived(!checking && $authenticated && !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const scope = $derived(allowed && accountId ? {
		accountId, authGeneration: $authGeneration,
		discoveryRevision: $discoveryRevision, login: mailLoginSignal()
	} : null);
	let ended = $state(false);
	let filter = $state<Filter>('shared');
	let refresh = $state(0);
	let snapshot = $state.raw<{ source: SharedSnapshot } | null>(null);
	let loading = $state(false);
	let failed = $state(false);
	let now = $state(0);
	let review = $state.raw<Row | null>(null);
	let confirmed = $state(false);
	let publication: AbortController | undefined;
	let attemptScope: typeof scope = null;
	const attempts = new SvelteMap<string, 'sending' | 'sent' | 'unknown'>();
	const rows = $derived(scope && snapshot ? projectRows(scope, snapshot.source, filter, now) : []);

	function closeReview() {
		review = null;
		confirmed = false;
	}

	function replace(value: SharedSnapshot | null) {
		publication?.abort();
		publication = value?.resend ? new AbortController() : undefined;
		closeReview();
		now = Date.now();
		snapshot = value && { source: value };
	}

	$effect.pre(() => {
		const session = scope;
		filter = 'shared';
		ended = false;
		if (attemptScope && ((accountId !== null && accountId !== attemptScope.accountId)
			|| $authGeneration !== attemptScope.authGeneration
			|| attemptScope.login.aborted || (session && session.login !== attemptScope.login))) {
			attempts.clear();
			attemptScope = null;
		}
		replace(null);
		if (!session) return;
		attemptScope = session;
		const signal = getAbortSignal();
		const { login } = session;
		function end() {
			ended = true;
			replace(null);
			attempts.clear();
		}
		if (login.aborted) return end();
		login.addEventListener('abort', end, { once: true, signal });
		const unsubscribe = untrack(() => feed?.subscribe(value => {
			if (!signal.aborted && !login.aborted) replace(value && inScope(session, value) ? value : null);
		}));
		if (login.aborted) unsubscribe?.();
		else if (unsubscribe) login.addEventListener('abort', unsubscribe, { once: true, signal });
		return () => {
			publication?.abort();
			if (!login.aborted) unsubscribe?.();
		};
	});

	async function loadQuickView(session: Scope, view: 'shared' | 'shares', signal: AbortSignal) {
		try {
			const refs = quickReferences(view, await listDriveQuickView(view));
			if (signal.aborted) return;
			const metadata = refs.length ? await getNodesMeta(refs.map(ref => Number(ref.nodeId))) : [];
			if (signal.aborted) return;
			replace({ ...session, nodes: resolveQuickView(session.accountId, view, refs, metadata) });
		} catch {
			if (!signal.aborted) failed = true;
		} finally {
			if (!signal.aborted) loading = false;
		}
	}

	$effect.pre(() => {
		if (feed) return;
		const session = scope;
		const view = filter;
		void refresh;
		replace(null);
		failed = false;
		loading = false;
		if (!session || ended || (view !== 'shared' && view !== 'shares')) return;
		loading = true;
		const signal = AbortSignal.any([getAbortSignal(), session.login]);
		untrack(() => void loadQuickView(session, view, signal));
	});

	$effect(() => {
		let deadline = Infinity;
		for (const { link } of rows) {
			if (link?.status === 'active') deadline = Math.min(deadline, link.expiresAt);
		}
		if (!Number.isFinite(deadline)) return;
		const timer = setTimeout(() => {
			now = Date.now();
			if (review?.link?.status === 'active' && review.link.expiresAt <= now) closeReview();
		}, Math.min(deadline - Date.now(), 2_147_483_647));
		return () => clearTimeout(timer);
	});

	function startReview(row: Row) {
		if (!rows.includes(row)) return;
		now = Date.now();
		if (row.link?.status !== 'active' || now >= row.link.expiresAt) return;
		review = row;
		confirmed = false;
	}

	async function resend() {
		const session = scope;
		const source = snapshot?.source;
		if (!review || !session || session.login.aborted || !source?.resend || !publication) return;
		const ref = confirmedResend(session, source, filter, review, confirmed, Date.now());
		closeReview();
		if (!ref) {
			now = Date.now();
			return;
		}
		const key = JSON.stringify(ref);
		if (attempts.has(key)) return;
		attempts.set(key, 'sending');
		const signal = AbortSignal.any([session.login, publication.signal]);
		const interrupted = () => attempts.set(key, 'unknown');
		signal.addEventListener('abort', interrupted, { once: true });
		try {
			// Keep the reviewed identity independent of the host's request object.
			const receipt = await source.resend({ ...ref }, signal);
			if (!signal.aborted) attempts.set(key, matchesReceipt(ref, receipt) ? 'sent' : 'unknown');
		} catch {
			if (!signal.aborted) attempts.set(key, 'unknown');
		} finally {
			signal.removeEventListener('abort', interrupted);
		}
	}
</script>

<svelte:window onfocus={() => { if (!feed) refresh++; }} />

{#snippet audience(link: ActiveLink)}
	<div class="details">
		{#if link.audience === 'public'}
			<p class="warning">{text.public}</p>
		{:else}
			<p>{text.named}</p>
		{/if}
		{#if link.external}<p class="warning">{text.external}</p>{/if}
		<p>{link.canEdit ? text.edit : text.view} · {link.canDownload ? text.download : text.noDownload}</p>
		<p>{text.expires} {formatDateTime(link.expiresAt)}</p>
		<strong>{text.recipients}</strong>
		<ul aria-label={text.recipients}>
			{#each link.recipients as recipient (recipient.kind + ':' + recipient.id)}
				<li><bdi>{recipient.id}</bdi> · {recipient.kind === 'external' ? text.guest : text.member}</li>
			{/each}
		</ul>
	</div>
{/snippet}

<div class="shared">
	<h1>{text.title}</h1>
	{#if checking}
		<ListSkeleton label={text.loading} />
	{:else if !scope || ended}
		<p role="alert">{text.denied}</p>
	{:else}
		{#key scope}
			<div class="toolbar">
				<a href="/drive">{text.back}</a>
				{#if !feed && (filter === 'shared' || filter === 'shares')}
					<Button variant="secondary" disabled={loading} onclick={() => refresh++}>{text.refresh}</Button>
				{/if}
			</div>
			<div class="filters" role="group" aria-label={text.filters}>
				{#each filters as view (view)}
					<Button variant={filter === view ? 'primary' : 'ghost'} aria-pressed={filter === view}
						onclick={() => { closeReview(); now = Date.now(); filter = view; }}>{text[view]}</Button>
				{/each}
			</div>
			{#if loading}
				<ListSkeleton label={text.loading} />
			{:else if failed}
				<p role="alert">{text.failed}</p>
			{:else if !snapshot}
				<p role="status">{text.unavailable}</p>
			{:else if !rows.length}
				<p role="status">{text.empty}</p>
			{:else}
				<p role="status">{text.count} · {rows.length}</p>
				{#if !feed}<p>{text.noLinks}</p>{/if}
				<ul class="items" aria-label={text[filter]}>
					{#each rows as row (row.key)}
						{@const link = row.link}
						<li>
							<div class="heading"><h2><bdi>{row.name}</bdi></h2><span>{text[row.kind]}</span></div>
							{#if link?.status === 'active'}
								{@const attempt = attempts.get(JSON.stringify(link.ref))}
								{#if attempt}
									<p role="status">{text[attempt]}</p>
								{:else}
									{@render audience(link)}
									{#if snapshot?.source.resend}
										<Button variant="secondary" aria-haspopup="dialog" aria-label={text.review + ' · ' + row.name}
											onclick={() => startReview(row)}>{text.review}</Button>
									{:else}
										<p>{text.noResend}</p>
									{/if}
								{/if}
							{:else if link}
								{#if link.status === 'unverified' && link.audience === 'public'}
									<p class="warning">{text.public}</p>
								{/if}
								<p>{text[link.status]}</p>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
			{#if review?.link?.status === 'active'}
				{@const reviewedLink = review.link}
				{@const name = review.name}
				<Dialog open title={text.dialog} onClose={closeReview}>
					<strong><bdi>{name}</bdi></strong>
					{@render audience(reviewedLink)}
					<p class="consequence">{text.consequence}</p>
					<Checkbox label={text.acknowledge} bind:checked={confirmed} />
					{#snippet footer()}
						<Button variant="ghost" onclick={closeReview}>{text.cancel}</Button>
						<Button disabled={!confirmed} onclick={() => void resend()}>{text.resend}</Button>
					{/snippet}
				</Dialog>
			{/if}
		{/key}
	{/if}
</div>

<style>
	.shared {
		box-sizing: border-box;
		height: 100%;
		overflow-y: auto;
		max-width: 92ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}

	h1, h2, ul, p {
		margin: 0;
	}

	h1 {
		font-size: var(--text-xl);
	}

	h2 {
		font-size: var(--text-lg);
	}

	.toolbar, .filters, .heading {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	.toolbar, .heading {
		justify-content: space-between;
	}

	.filters :global([aria-pressed='true']) {
		text-decoration: underline;
		text-underline-offset: var(--space-1);
	}

	.toolbar, .filters, .shared > p, .consequence {
		margin-block: var(--space-3);
	}

	a {
		display: inline-flex;
		align-items: center;
	}

	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.items {
		list-style: none;
		padding: 0;
	}

	.items > li {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-3);
	}

	.heading span, p {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}

	.details {
		display: grid;
		gap: var(--space-1);
		margin-block: var(--space-3);
	}

	.details ul {
		padding-inline-start: var(--space-5);
	}

	.warning {
		padding: var(--space-2);
		border-inline-start: var(--space-1) solid var(--warning-solid);
		background: var(--warning-bg);
		color: var(--text-primary);
	}

	.shared :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}

	@media (pointer: coarse), (max-width: 767px) {
		a, .shared :global(.sj-btn), .shared :global(.sj-check) {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}

		.filters :global([aria-pressed='true']) {
			border-block-end: var(--space-1) solid currentcolor;
		}
	}
</style>
