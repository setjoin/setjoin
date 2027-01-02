<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import MeetBreakoutRoomsPanel from '$lib/components/meet/MeetBreakoutRoomsPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = $derived({
		en: {
			checking: 'Checking access…',
			unavailable: 'Breakout rooms unavailable',
			detail: 'Open a meeting in Meet to use breakout rooms.',
			back: 'Back to Meet'
		},
		zh: {
			checking: '正在检查访问权限…',
			unavailable: '分组讨论室不可用',
			detail: '请在会议中使用分组讨论室。',
			back: '返回会议'
		},
		de: {
			checking: 'Zugriff wird geprüft…',
			unavailable: 'Gruppenräume nicht verfügbar',
			detail: 'Öffnen Sie eine Besprechung in Meet, um Gruppenräume zu nutzen.',
			back: 'Zurück zu Meet'
		}
	}[$locale]);

	const allowed = $derived(!$authInitializing && $authenticated && $sessionResolved
		&& !!$user && $user.accountType !== 'guest'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('meet'));
	const owner = $derived(allowed
		? { user: $user, authGeneration: $authGeneration, discoveryRevision: $discoveryRevision }
		: null);
	let revoked = $state(false);
	const showPanel = $derived(!!owner && !revoked);
	// Logout can reset discovery and abort the login in the same update.
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved && !revoked));

	// A login can end before discovery changes. Retire its listener with the owner.
	$effect.pre(() => {
		if (!owner) return;
		const login = mailLoginSignal();
		revoked = login.aborted;
		if (!login.aborted) {
			login.addEventListener('abort', () => { revoked = true; }, { once: true, signal: getAbortSignal() });
		}
	});
</script>

<div class="breakouts">
	<h1 class="sr-only">{t('meet.breakouts.title')}</h1>
	{#if checking}
		<div aria-hidden="true">
			<ListSkeleton rows={2} label={copy.checking} />
		</div>
	{:else if showPanel}
		{#key owner}
			<!-- Meet access alone supplies no authorized room snapshot or host actions. -->
			<MeetBreakoutRoomsPanel state={null} />
		{/key}
	{/if}
	<div role="status" aria-atomic="true" aria-busy={checking}>
		{#if checking}
			{copy.checking}
		{:else if showPanel}
			{copy.detail}
		{/if}
	</div>
	<div role="alert" aria-atomic="true">
		{#if !checking && !showPanel}
			{copy.unavailable}
		{/if}
	</div>
	{#if showPanel}
		<a href="/meet">{copy.back}</a>
	{/if}
</div>

<style>
	.breakouts {
		height: 100%;
		min-width: 0;
		overflow: auto;
		padding: var(--space-4);
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	[role='status']:not(:empty) {
		margin-block-start: var(--space-3);
		color: var(--text-secondary);
	}
	[role='alert'] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-block-start: var(--space-2);
	}
	a:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (forced-colors: active) {
		a:focus-visible { outline-color: Highlight; }
	}
</style>
