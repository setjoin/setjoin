<svelte:options runes={true} />

<script lang="ts">
	import RetentionHoldPolicyPanel from '$lib/components/admin/RetentionHoldPolicyPanel.svelte';
	import { locale, type Locale } from '$lib/i18n';
	import { adminConsoles, authenticated, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	const messages = {
		en: {
			title: 'Mailbox retention and holds',
			checking: 'Checking access…',
			denied: 'This session does not have access to mailbox retention and holds.',
			preview: 'Read-only preview. Live hold status, retention tags and quota usage are unavailable.'
		},
		zh: {
			title: '邮箱保留策略与保留状态',
			checking: '正在检查访问权限…',
			denied: '当前会话无权查看邮箱保留策略与保留状态。',
			preview: '只读预览。当前无法获取实时保留状态、保留标记和配额使用情况。'
		},
		de: {
			title: 'Aufbewahrung und Sperren für Postfächer',
			checking: 'Zugriff wird geprüft…',
			denied: 'In dieser Sitzung haben Sie keinen Zugriff auf Aufbewahrung und Sperren für Postfächer.',
			preview: 'Schreibgeschützte Vorschau. Aktuelle Daten zu Sperren, Aufbewahrungstags und Kontingentnutzung sind nicht verfügbar.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const copy = $derived(messages[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const canView = $derived(
		$authenticated && $sessionResolved && !!$user && $user.accountType !== 'guest' && !$isGuestSession &&
		$user.isAdmin && $adminConsoles.includes('system') && !$impersonating &&
		(!$jmapSession?.username || $jmapSession.username === $user.email)
	);
</script>

<div lang={$locale}>
	<h1 class="sr-only">{copy.title}</h1>
	{#if checking}
		<p role="status" aria-busy="true">{copy.checking}</p>
	{:else if canView}
		<p role="status">{copy.preview}</p>
		<!-- No mailbox snapshot endpoint yet. An empty tag list would imply a verified result. -->
		<RetentionHoldPolicyPanel holds={null} tags={null} recoverableItems={null} />
	{:else}
		<p role="alert">{copy.denied}</p>
	{/if}
</div>

<style>
	p {
		margin-block-end: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
</style>
