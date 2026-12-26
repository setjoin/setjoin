<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import DlpRulePriorityPanel from '$lib/components/admin/DlpRulePriorityPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
		hasPermission, impersonating, user
	} from '$lib/stores/auth';
	import { discoveryRevision, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	const uid = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));

	function owns(value: unknown, key: string): value is Record<string, unknown> {
		return !!value && typeof value === 'object' && !Array.isArray(value) && Object.hasOwn(value, key);
	}

	// Keep this in sync with compliance::dlp_rule_priority_guard.
	const grants = $derived.by(() => {
		const caps = $jmapSession?.capabilities;
		const mail = 'urn:setjoin:params:jmap:mail';
		if (!owns(caps, mail)) return false;
		const capability = caps[mail];
		if (!owns(capability, 'admin')) return false;
		const admin = capability.admin;
		return owns(admin, 'consoles') && owns(admin, 'permissions')
			&& $adminConsoles.includes('mail') && hasPermission($adminPermissions, 'compliance.write');
	});
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& $user.isAdmin === true && grants
		&& typeof $jmapSession?.username === 'string' && $jmapSession.username.trim() !== ''
		&& $jmapSession.username === $user.email);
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

<div class="dlp-rule-priority-page" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1" aria-describedby={view === 'denied' ? uid + '-denied' : undefined}>
		<bdi dir="auto">{t('shell.page.admin_dlp_rule_priority').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">
		{#if view === 'checking'}{t('shell.checking_access')}
		{:else if view !== 'denied'}{t('shell.admin_dlp_rule_priority_hint')}{/if}
	</p>
	<p id="{uid}-denied" role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={checking}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton variant="table" rows={2} label={t('shell.checking_access')} />
				</div>
			{:else if view === 'denied'}
				<a href="/apps">{t('shell.back_to_apps')}</a>
			{:else}
				<DlpRulePriorityPanel report={null} />
			{/if}
		{/key}
	</div>
</div>

<style>
	.dlp-rule-priority-page {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		min-width: 0;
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
