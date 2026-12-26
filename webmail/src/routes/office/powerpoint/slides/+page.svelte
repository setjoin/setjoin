<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import PptxSlideSorterPanel from '$lib/components/office/PptxSlideSorterPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			title: 'PowerPoint slides', checking: 'Checking access…',
			denied: 'The slide sorter is unavailable for this account.',
			preview: 'Open a presentation in Drive to preview its slides.',
			back: 'Back to Drive'
		},
		zh: {
			title: 'PowerPoint 幻灯片', checking: '正在检查访问权限…',
			denied: '此账户无法使用幻灯片浏览功能。',
			preview: '在云盘中打开演示文稿即可预览幻灯片。',
			back: '返回云盘'
		},
		de: {
			title: 'PowerPoint-Folien', checking: 'Zugriff wird geprüft…',
			denied: 'Die Foliensortierung ist für dieses Konto nicht verfügbar.',
			preview: 'Öffnen Sie eine Präsentation in Drive, um die Folien in der Vorschau zu sehen.',
			back: 'Zurück zu Drive'
		}
	};
	const labels = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && !!$user && $user.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Abort can precede the session store updates. Only retire the login that ended.
	let endedLogin = $state.raw<AbortSignal>();
	const active = $derived(!!owner && owner.login !== endedLogin && !owner.login.aborted);
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<div class="slides" lang={$locale}>
	<h1>{labels.title}</h1>
	<p role="status" aria-atomic="true" aria-busy={!$sessionResolved}>
		{#if !$sessionResolved}{labels.checking}{:else if active}{labels.preview}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if $sessionResolved && !active}{labels.denied}{/if}</p>
	{#if !$sessionResolved}
		<div aria-hidden="true">
			<ListSkeleton rows={3} label={labels.checking} />
		</div>
	{:else if active}
		{#key owner}
			<!-- No live deck is attached. An empty array would claim a known empty deck. -->
			<PptxSlideSorterPanel slides={null} readOnly />
			<a href="/drive">{labels.back}</a>
		{/key}
	{/if}
</div>

<style>
	.slides {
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
	p:not(:empty) { margin-bottom: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-top: var(--space-2);
	}
	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
