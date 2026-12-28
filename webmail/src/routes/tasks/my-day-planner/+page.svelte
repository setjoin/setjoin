<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import MyDayPlannerPanel from '$lib/components/tasks/MyDayPlannerPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { myDaySnapshot } from '$lib/stores/tasks';
	import { taskPrivacy } from '$lib/stores/tasksPrivacy.svelte';

	// A blank account selects the planner's unavailable state without inventing a day.
	const unavailable = {
		planner: { accountId: '', timeZone: '', day: '', sourceTasks: [], taskIds: [] },
		tasks: [], atMs: 0
	};
	const id = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const caps = $derived($jmapSession && Object.hasOwn($jmapSession, 'effectiveCapabilities')
		? $jmapSession.effectiveCapabilities : undefined);
	const apps = $derived(caps && typeof caps === 'object' && !Array.isArray(caps) && Object.hasOwn(caps, 'apps')
		? caps.apps : undefined);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& Number.isSafeInteger($user.userId) && ($user.userId ?? 0) > 0
		&& !taskPrivacy.locked && !taskPrivacy.needsCheck
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && typeof apps === 'object' && !Array.isArray(apps) && Object.hasOwn(apps, 'tasks')
		&& $effectiveCaps.enabledApps.includes('tasks'));
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// A login can end before the stores publish its replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin
			? { owner, snapshot: $myDaySnapshot } : 'denied');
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

<div class="my-day-planner-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1" aria-describedby={view === 'denied' ? id + '-denied' : id + '-status'}>
		<bdi dir="auto">{t('shell.page.tasks_my_day_planner')
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '')}</bdi>
	</h1>
	<p id="{id}-status" role="status" aria-atomic="true">
		{#if view === 'checking'}{t('shell.checking_access')}
		{:else if view !== 'denied'}
			{#if view.snapshot}{view.snapshot.tasks.length ? t('tasks.title') : t('tasks.no_tasks')} · UTC
			{:else}{t('shell.tasks_my_day_planner_hint')}{/if}
		{/if}
	</p>
	<p id="{id}-denied" role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={view === 'checking'}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view !== 'denied'}
				{@const snapshot = view.snapshot ?? unavailable}
				<div lang="en">
					<MyDayPlannerPanel planner={snapshot.planner} tasks={snapshot.tasks} atMs={snapshot.atMs} readOnly />
				</div>
				<a href="/tasks">{t('shell.back_to_tasks')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.my-day-planner-page {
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
