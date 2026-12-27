<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangeHybridCoexistencePanel from '$lib/components/admin/ExchangeHybridCoexistencePanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
		hasPermission, impersonating, user
	} from '$lib/stores/auth';
	import { discoveryRevision, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			checking: 'Checking access…',
			denied: 'You do not have access to Exchange hybrid coexistence in this session.',
			preview: 'Read-only preview. You cannot start migrations or change the MX destination here.',
			back: 'Back to apps'
		},
		zh: {
			checking: '正在检查访问权限…',
			denied: '您在当前会话中无权查看 Exchange 混合共存设置。',
			preview: '只读预览。您无法在此启动迁移或更改 MX 目标。',
			back: '返回应用列表'
		},
		de: {
			checking: 'Zugriff wird geprüft…',
			denied: 'Sie haben in dieser Sitzung keinen Zugriff auf den Exchange-Hybridbetrieb.',
			preview: 'Schreibgeschützte Vorschau. Sie können hier keine Migrationen starten oder das MX-Ziel ändern.',
			back: 'Zurück zu den Apps'
		}
	} satisfies Record<Locale, { checking: string; denied: string; preview: string; back: string }>;
	const labels = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && $user.isAdmin && !$impersonating && $adminConsoles.includes('mail')
		&& hasPermission($adminPermissions, 'mail.pipeline')
		&& !!$jmapSession?.username && $jmapSession.username === $user.email);
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can precede the session store updates.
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
		// Only a view change replaces the focused controls. Locale changes keep them in place.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="hybrid-coexistence" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.admin_hybrid_coexistence').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">
		{#if view === 'checking'}{labels.checking}{:else if view !== 'denied'}{labels.preview}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{labels.denied}{/if}</p>
	<div bind:this={content}>
		{#if view === 'checking'}
			<div aria-hidden="true">
				<ListSkeleton variant="table" rows={2} label={labels.checking} />
			</div>
		{:else if view === 'denied'}
			<a href="/apps">{labels.back}</a>
		{:else}
			{#key view}
				<ExchangeHybridCoexistencePanel batches={null} plan={null} />
			{/key}
		{/if}
	</div>
</div>

<style>
	.hybrid-coexistence {
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		overflow: visible;
		clip-path: none;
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
		height: auto;
		white-space: normal;
		border-radius: var(--radius-sm);
	}

	@media (forced-colors: none) {
		h1:focus-visible, a:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		a {
			padding-inline: var(--space-1);
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		h1:focus-visible, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
