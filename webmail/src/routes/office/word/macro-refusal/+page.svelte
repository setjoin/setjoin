<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import DocxMacroRefusalPanel from '$lib/components/office/DocxMacroRefusalPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && !$impersonating && $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can precede store updates. Retire the listener with its owner.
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
		// Move focus before keyed controls disappear. Translation updates keep the same view.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="macro-refusal-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.office_word_macro_refusal').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">
		{#if view === 'checking'}{t('shell.checking_access')}
		{:else if view !== 'denied'}{t('shell.office_word_macro_refusal_hint')}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.office_word_macro_refusal_denied')}{/if}</p>
	<div bind:this={content}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view !== 'denied'}
				<DocxMacroRefusalPanel scan={null} />
				<a href="/drive">{t('shell.back_to_drive')}</a>
			{/if}
		{/key}
	</div>
</div>

<style>
	.macro-refusal-page {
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
	h1:focus { overflow: visible; }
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
		padding: var(--space-1) var(--space-3);
		margin-block-start: var(--space-2);
		border: 1px solid var(--text-caption);
		border-radius: var(--radius-sm);
	}
	a:hover { background: var(--surface-hover); }
	a:active { background: var(--surface-active); }
	.macro-refusal-page :global(button.sj-btn) {
		height: auto;
		white-space: normal;
		padding-block: var(--space-1);
	}
	.macro-refusal-page :global(button.sj-btn[aria-disabled='true']:hover) {
		background: var(--accent);
		cursor: not-allowed;
	}

	@media (forced-colors: none) {
		h1:focus-visible, a:focus-visible {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		h1, p[role="alert"] { color: CanvasText; }
		a { border: 1px solid ButtonBorder; box-shadow: none; }
		.macro-refusal-page :global(button.sj-btn[aria-disabled='true']:hover) {
			color: GrayText;
			background: ButtonFace;
			border-color: GrayText;
			box-shadow: none;
		}
		h1:focus-visible, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
