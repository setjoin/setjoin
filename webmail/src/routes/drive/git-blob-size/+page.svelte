<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import DriveGitBlobSizePanel from '$lib/components/drive/DriveGitBlobSizePanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import {
		discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved
	} from '$lib/stores/session';

	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived.by(() => {
		if ($authenticated !== true || $sessionResolved !== true || $impersonating !== false
			|| $user?.accountType !== 'member' || $user.isAdmin !== false || $isGuestSession) return false;
		if (!$jmapSession || typeof $jmapSession !== 'object' || Array.isArray($jmapSession)
			|| ($jmapSession.isGuest !== undefined && $jmapSession.isGuest !== false)
			|| !Object.hasOwn($jmapSession, 'effectiveCapabilities')) return false;

		const caps = $jmapSession.effectiveCapabilities;
		if (!caps || typeof caps !== 'object' || Array.isArray(caps) || !Object.hasOwn(caps, 'apps')) return false;
		const apps = caps.apps;
		return apps != null && typeof apps === 'object' && !Array.isArray(apps)
			&& Object.hasOwn(apps, 'drive') && apps.drive === true
			&& $effectiveCaps.enabledApps.includes('drive');
	});
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can precede session discovery updates.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin ? owner : 'denied');
	$effect.pre(() => {
		const login = owner?.login;
		if (!login) return;
		if (login.aborted) {
			endedLogin = login;
			return;
		}
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	$effect.pre(() => {
		// Locale updates keep the current subtree and its focus.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="git-blob-size-page" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.drive_git_blob_size').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{t('shell.checking_access')}{/if}</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={view === 'checking'}>
		{#if view === 'checking'}
			<div aria-hidden="true">
				<ListSkeleton rows={3} label={t('shell.checking_access')} />
			</div>
		{:else if view !== 'denied'}
			{#key view}
				<DriveGitBlobSizePanel report={null} />
				<a href="/drive">{t('shell.error_go_to_drive')}</a>
			{/key}
		{/if}
	</div>
</div>

<style>
	.git-blob-size-page {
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
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
		margin-block-start: var(--space-2);
		padding-block: var(--space-1);
		padding-inline: var(--space-1);
		border: 1px solid var(--text-caption);
		border-radius: var(--radius-sm);
	}
	a:hover { border-color: var(--text-primary); background: var(--surface-hover); }
	a:active { background: var(--surface-active); }

	@media (pointer: coarse), (max-width: 767px) {
		a {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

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
