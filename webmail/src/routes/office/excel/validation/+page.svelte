<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import XlsxDataValidationPanel from '$lib/components/office/XlsxDataValidationPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			title: 'Excel data validation',
			checking: 'Checking access…',
			denied: 'Data validation is unavailable for this account.',
			disconnected: 'No workbook is connected to this page.',
			back: 'Back to Drive'
		},
		zh: {
			title: 'Excel 数据验证',
			checking: '正在检查访问权限…',
			denied: '此账户无法使用数据验证。',
			disconnected: '此页面尚未连接到工作簿。',
			back: '返回云盘'
		},
		de: {
			title: 'Datenüberprüfung in Excel',
			checking: 'Zugriff wird geprüft…',
			denied: 'Die Datenüberprüfung ist für dieses Konto nicht verfügbar.',
			disconnected: 'Mit dieser Seite ist keine Arbeitsmappe verbunden.',
			back: 'Zurück zu Drive'
		}
	};
	const text = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && !!$user && $user.accountType === 'member'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('drive'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);
	let revoked = $state(false);

	// Login teardown can precede the next session snapshot.
	$effect.pre(() => {
		const login = owner?.login;
		if (!login) return;
		revoked = login.aborted;
		if (!login.aborted) {
			login.addEventListener('abort', () => { revoked = true; }, { once: true, signal: getAbortSignal() });
		}
	});
	const active = $derived(!!owner && !revoked);
</script>

<div class="validation" lang={$locale}>
	<h1 class="sr-only">{text.title}</h1>
	<p role="status" aria-atomic="true" aria-busy={!$sessionResolved}>
		{#if active}{text.disconnected}{/if}
	</p>
	<p role="alert" aria-atomic="true">
		{#if $sessionResolved && !active}{text.denied}{/if}
	</p>
	{#if !$sessionResolved}
		<ListSkeleton rows={3} variant="table" label={text.checking} />
	{:else if active}
		{#key owner}
			<!-- No worksheet snapshot is mounted. An empty array would claim there are no rules. -->
			<XlsxDataValidationPanel rules={null} readOnly />
		{/key}
		<a href="/drive">{text.back}</a>
	{/if}
</div>

<style>
	.validation {
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}
	p { margin: 0; }
	[role='status']:not(:empty) {
		margin-bottom: var(--space-3);
		color: var(--text-secondary);
	}
	[role='alert'] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-top: var(--space-2);
	}
	a:focus-visible {
		outline: solid var(--space-0-5) var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (forced-colors: active) {
		a:focus-visible { outline-color: Highlight; }
	}
</style>
