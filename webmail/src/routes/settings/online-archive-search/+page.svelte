<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import OnlineArchiveSearchPanel from '$lib/components/mail/OnlineArchiveSearchPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { personalPrimary } from '$lib/offline/personalSession';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { archiveQuery, MAX_RANGE_DAYS, resolveArchive, type ArchiveSnapshot } from './archiveSearch';

	// No live archive provider yet. Never infer a grant from the primary mailbox.
	let { archive = null }: { archive?: ArchiveSnapshot | null } = $props();
	const id = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const caps = $derived($jmapSession && Object.hasOwn($jmapSession, 'effectiveCapabilities')
		? $jmapSession.effectiveCapabilities : undefined);
	const apps = $derived(caps && typeof caps === 'object' && !Array.isArray(caps) && Object.hasOwn(caps, 'apps')
		? caps.apps : undefined);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && typeof apps === 'object' && !Array.isArray(apps) && Object.hasOwn(apps, 'mail')
		&& $effectiveCaps.enabledApps.includes('mail') && $user.hasMailbox === true);
	const owner = $derived.by(() => {
		if (checking || !allowed) return null;
		const primary = $jmapSession && Object.hasOwn($jmapSession, 'username') &&
			typeof $user?.email === 'string' && $user.email.trim() && $jmapSession.username === $user.email
			? personalPrimary($jmapSession) : null;
		const identity = { userId: $user?.userId, primary, auth: $authGeneration, discovery: $discoveryRevision };
		return { login: mailLoginSignal(), archive: resolveArchive(identity, archive) };
	});

	// A login can end before the stores publish its replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin ? owner : 'denied');
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	let validation = $state.raw<ReturnType<typeof archiveQuery> | null>(null);
	$effect.pre(() => {
		// Only the keyed subtree loses focus. A language change keeps the same view.
		void view;
		validation = null;
		if (content?.contains(document.activeElement)) heading.focus();
	});

	// The shared panel owns the form, results and continuations. Check its
	// search, inclusive From and exclusive Before controls before it submits.
	function validate(event: Event) {
		const form = event.target;
		if (!(form instanceof HTMLFormElement) || view === 'denied' || view === 'checking' || !view.archive) {
			event.preventDefault();
			event.stopPropagation();
			return;
		}
		const term = form.querySelector<HTMLInputElement>('input[type="search"]');
		const dates = form.querySelectorAll<HTMLInputElement>('input[type="date"]');
		const [from, before] = dates;
		validation = !term || dates.length !== 2 || from.validity.badInput || before.validity.badInput
			? { ok: false, reason: 'range' }
			: archiveQuery(term.value, from.value, before.value);
		if (!validation.ok) {
			event.preventDefault();
			event.stopPropagation();
			const invalidDate = from?.value && !before?.value ? before : from;
			(validation.reason === 'term' ? term : invalidDate)?.focus();
		}
	}
</script>

<div class="online-archive-search-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1" aria-describedby={view === 'denied' ? id + '-denied' : id + '-status'}>
		<bdi dir="auto">{t('shell.page.settings_online_archive_search')
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '')}</bdi>
	</h1>
	<p id="{id}-status" role="status" aria-atomic="true">
		{#if view === 'checking'}{t('shell.checking_access')}
		{:else if view !== 'denied' && !view.archive}{t('shell.settings_online_archive_search_hint')}{/if}
	</p>
	<p id="{id}-denied" role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={view === 'checking'}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view !== 'denied'}
				<div lang="en" onsubmitcapture={validate} oninput={() => validation = null}
					onkeydowncapture={event => { if (event.key === 'Escape') validation = null; }}
					onclickcapture={event => {
						if (event.target instanceof HTMLButtonElement && event.target.type === 'button' &&
							event.target.form) validation = null;
					}}>
					<p class="scope">The primary mailbox is excluded from archive searches.</p>
					{#if view.archive}
						<p class="scope">
							{#if validation?.ok && validation.fromUtc && validation.beforeUtc}
								From <time datetime={validation.fromUtc}>{validation.fromUtc.slice(0, 10)}</time>
								up to but excluding <time datetime={validation.beforeUtc}>{validation.beforeUtc.slice(0, 10)}</time>
								at midnight UTC.
							{:else}
								Both dates use midnight UTC. Include the start date and exclude the “Before” date.
							{/if}
						</p>
						<p role="alert" aria-atomic="true">
							{#if validation?.ok === false}
								{#if validation.reason === 'term'}Enter a search term of 1 to 256 characters.
								{:else}Leave both dates blank or choose a start date earlier than “Before”, up to {MAX_RANGE_DAYS} days apart.{/if}
							{/if}
						</p>
					{/if}
					<OnlineArchiveSearchPanel session={view.archive?.session ?? null} batch={view.archive?.batch ?? null} />
				</div>
				<a href="/settings">{t('shell.back_to_settings')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.online-archive-search-page {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		min-width: 0;
		height: 100%;
		overflow: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1 {
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		clip-path: none;
		overflow: visible;
	}
	p { margin: 0; }
	.scope { color: var(--text-secondary); font-size: var(--text-sm); }
	p:not(:empty) { margin-block-end: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		height: auto;
		white-space: normal;
		margin-block-start: var(--space-2);
		padding-block: var(--space-1);
		padding-inline: var(--space-1);
		border: 1px solid var(--text-caption);
		border-radius: var(--radius-sm);
	}
	a:hover { background: var(--surface-hover); border-color: var(--text-primary); }
	a:active { background: var(--surface-active); }

	.online-archive-search-page :global(button.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
		padding-block: var(--space-1);
	}
	.online-archive-search-page :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.online-archive-search-page :global(button.sj-btn), .online-archive-search-page :global(input) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.online-archive-search-page :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']),
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']:hover),
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h1:focus, a:focus-visible,
		.online-archive-search-page :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.online-archive-search-page :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']),
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']:hover),
		.online-archive-search-page :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 1;
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
			box-shadow: none;
		}
		h1, p[role="alert"] { color: CanvasText; }
		a { border-color: ButtonBorder; box-shadow: none; }
		a:hover { border-color: Highlight; }
		h1:focus, a:focus-visible,
		.online-archive-search-page :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
