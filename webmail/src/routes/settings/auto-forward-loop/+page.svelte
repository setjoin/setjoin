<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import AutoForwardLoopPanel from '$lib/components/mail/AutoForwardLoopPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import type { AutoForwardLoopReport, ForwardingCheck } from '$lib/mail/autoForwardLoop';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	// Only an owner-scoped transport adapter can supply a report and a checked change.
	// The personal settings route has no forwarding endpoint yet.
	let { forwarding }: {
		forwarding?: Readonly<{
			userId: number;
			authGeneration: number;
			discoveryRevision: number;
			login: AbortSignal;
			report: AutoForwardLoopReport;
			check?: ForwardingCheck;
			onSave?: () => Promise<boolean>;
		}>;
	} = $props();
	const uid = $props.id();
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const caps = $derived($jmapSession?.effectiveCapabilities);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& !!caps && !Array.isArray(caps) && Object.hasOwn(caps, 'apps')
		&& !!caps.apps && !Array.isArray(caps.apps) && Object.hasOwn(caps.apps, 'mail')
		&& $effectiveCaps.enabledApps.includes('mail'));
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// A login can end before the stores publish its replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin ? owner : 'denied');
	const scoped = $derived.by(() => {
		const source = forwarding;
		if (typeof view !== 'object' || !source || Array.isArray(source)
			|| !['userId', 'authGeneration', 'discoveryRevision', 'login', 'report'].every(key => Object.hasOwn(source, key))
			|| !Number.isSafeInteger(source.userId) || source.userId < 1 || source.userId !== view.user?.userId
			|| source.authGeneration !== view.auth || source.discoveryRevision !== view.discovery
			|| source.login !== view.login) return null;
		return {
			login: source.login, report: source.report,
			check: Object.hasOwn(source, 'check') ? source.check : undefined,
			onSave: Object.hasOwn(source, 'onSave') ? source.onSave : undefined
		};
	});
	const save = $derived.by(() => {
		const current = scoped;
		const commit = current?.onSave;
		if (!current || typeof commit !== 'function') return undefined;
		return async () => {
			// A login can end before Svelte removes the previous owner's controls.
			if (current !== scoped || current.login.aborted) return false;
			return commit();
		};
	});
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

<div class="auto-forward-loop-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1" aria-describedby={view === 'denied' ? uid + '-denied' : undefined}>
		<bdi dir="auto">{t('shell.page.settings_auto_forward_loop').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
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
				<AutoForwardLoopPanel report={scoped?.report ?? null} check={scoped?.check} onSave={save} />
				<a href="/settings">{t('settings.title')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.auto-forward-loop-page {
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
