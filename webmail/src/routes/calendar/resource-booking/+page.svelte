<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import CalResourceBookPanel from '$lib/components/calendar/CalResourceBookPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	const calendars = 'urn:ietf:params:jmap:calendars';
	const personalCalendar = $derived.by(() => {
		if (!$jmapSession || !Object.hasOwn($jmapSession, 'primaryAccounts') || !Object.hasOwn($jmapSession, 'accounts')) return false;
		const { primaryAccounts: primary, accounts } = $jmapSession;
		if (!primary || Array.isArray(primary) || !Object.hasOwn(primary, calendars)) return false;
		const id = primary[calendars];
		if (!isPositiveBigIntId(id) || !accounts || Array.isArray(accounts) || !Object.hasOwn(accounts, id)) return false;
		const account = accounts[id];
		if (!account || Array.isArray(account) || !Object.hasOwn(account, 'isPersonal')
			|| account.isPersonal !== true || !Object.hasOwn(account, 'accountCapabilities')) return false;
		const grants = account.accountCapabilities;
		if (!grants || Array.isArray(grants) || !Object.hasOwn(grants, calendars)) return false;
		const grant = grants[calendars];
		return grant !== null && typeof grant === 'object' && !Array.isArray(grant);
	});

	const uid = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const caps = $derived($jmapSession?.effectiveCapabilities);
	const allowed = $derived($authenticated && $sessionResolved
		&& !!$user && Object.hasOwn($user, 'accountType') && $user.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& !!caps && !Array.isArray(caps) && Object.hasOwn(caps, 'apps')
		&& !!caps.apps && !Array.isArray(caps.apps) && Object.hasOwn(caps.apps, 'calendar')
		&& $effectiveCaps.enabledApps.includes('calendar') && personalCalendar);
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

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
	$effect.pre(() => {
		// Only the keyed subtree loses focus. A language change keeps the same view.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="resource-booking-page" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1" aria-describedby={view === 'denied' ? uid + '-denied' : undefined}>
		<bdi dir="auto">{t('shell.page.calendar_resource_booking').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{t('shell.checking_access')}{/if}</p>
	<p id="{uid}-denied" role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={checking}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view !== 'denied'}
				<CalResourceBookPanel report={null} />
				<a href="/calendar">{t('shell.error_go_to_calendar')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.resource-booking-page {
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
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		clip-path: none;
		overflow: visible;
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	p { margin: 0; }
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

	@media (forced-colors: none) {
		h1:focus, a:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		h1, p[role="alert"] { color: CanvasText; }
		a { border-color: ButtonBorder; box-shadow: none; }
		a:hover { border-color: Highlight; }
		h1:focus, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
