<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import DocxCommentThreadPanel from '$lib/components/office/DocxCommentThreadPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			title: 'Word comments',
			checking: 'Checking access…',
			denied: 'Word comments are unavailable for your account.',
			guidance: 'Open a Word document in Drive to view its comments.',
			back: 'Back to Drive'
		},
		zh: {
			title: 'Word 批注',
			checking: '正在检查访问权限…',
			denied: '您的账户无法查看 Word 批注。',
			guidance: '请在云盘中打开 Word 文档以查看批注。',
			back: '返回云盘'
		},
		de: {
			title: 'Kommentare in Word',
			checking: 'Zugriff wird geprüft…',
			denied: 'Kommentare in Word sind für Ihr Konto nicht verfügbar.',
			guidance: 'Öffnen Sie ein Word-Dokument in Drive, um die Kommentare zu lesen.',
			back: 'Zurück zu Drive'
		}
	};
	const labels = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && !!$user && $user.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// Login teardown can arrive before the updated session stores.
	let endedLogin = $state.raw<AbortSignal>();
	const active = $derived(!!owner && !owner.login.aborted && owner.login !== endedLogin);
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});
</script>

<div class="comments" lang={$locale}>
	<h1>{labels.title}</h1>
	<p role="status" aria-atomic="true" aria-busy={!$sessionResolved}>
		{#if !$sessionResolved}{labels.checking}{:else if active}{labels.guidance}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if $sessionResolved && !active}{labels.denied}{/if}</p>
	{#if !$sessionResolved}
		<div aria-hidden="true">
			<ListSkeleton rows={3} label={labels.checking} />
		</div>
	{:else if active}
		{#key owner}
			<!-- Without a document snapshot, an empty list would falsely report no comments. -->
			<DocxCommentThreadPanel threads={null} canReview={false} />
			<a href="/drive">{labels.back}</a>
		{/key}
	{/if}
</div>

<style>
	.comments {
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
	[role="alert"] { color: var(--danger-fg); }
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
			box-shadow: none;
		}
	}
</style>
