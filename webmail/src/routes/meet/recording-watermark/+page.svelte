<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import RecordingWatermarkPolicyPanel from '$lib/components/meet/RecordingWatermarkPolicyPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			checking: 'Checking access…',
			denied: 'You can’t view the recording watermark policy with this account.',
			back: 'Back to Meet'
		},
		zh: {
			checking: '正在检查访问权限…',
			denied: '您无法使用此账户查看录制水印策略。',
			back: '返回会议'
		},
		de: {
			checking: 'Zugriff wird geprüft…',
			denied: 'Sie können mit diesem Konto die Wasserzeichenrichtlinie für Aufnahmen nicht anzeigen.',
			back: 'Zurück zu Meet'
		}
	} satisfies Record<Locale, { checking: string; denied: string; back: string }>;
	const labels = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('meet'));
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

<div class="recording-watermark" lang={$locale}>
	<h1 bind:this={heading} tabindex="-1">
		<bdi dir="auto">{t('shell.page.meet_recording_watermark').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{labels.checking}{/if}</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{labels.denied}{/if}</p>
	<div bind:this={content}>
		{#if view === 'checking'}
			<div aria-hidden="true">
				<ListSkeleton rows={3} label={labels.checking} />
			</div>
		{:else if view !== 'denied'}
			{#key view}
				<RecordingWatermarkPolicyPanel policy={null} />
				<a href="/meet">{labels.back}</a>
			{/key}
		{/if}
	</div>
</div>

<style>
	.recording-watermark {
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
		margin-block-start: var(--space-2);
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
