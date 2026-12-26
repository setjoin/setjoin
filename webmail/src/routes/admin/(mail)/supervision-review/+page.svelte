<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import SupervisionReviewPanel from '$lib/components/admin/SupervisionReviewPanel.svelte';
	import { ListSkeleton } from '$lib/components/ui';
	import { locale, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		adminConsoles, adminPermissions, authenticated, authGeneration, authInitializing,
		hasPermission, impersonating, user
	} from '$lib/stores/auth';
	import { discoveryRevision, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';

	const messages = {
		en: {
			title: 'Supervision review',
			checking: 'Checking access…',
			denied: 'This session does not have access to supervision review.',
			preview: 'Read-only preview. You cannot submit review decisions here.',
			back: 'Back to apps'
		},
		zh: {
			title: '监督审核',
			checking: '正在检查访问权限…',
			denied: '当前会话无权进行监督审核。',
			preview: '只读预览。无法在此提交审核决定。',
			back: '返回应用列表'
		},
		de: {
			title: 'Aufsichtsprüfung',
			checking: 'Zugriff wird geprüft…',
			denied: 'In dieser Sitzung haben Sie keinen Zugriff auf die Aufsichtsprüfung.',
			preview: 'Schreibgeschützte Vorschau. Sie können hier keine Prüfentscheidungen übermitteln.',
			back: 'Zurück zu den Apps'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const copy = $derived(messages[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const canView = $derived(
		$authenticated && $sessionResolved && !!$user && $user.accountType !== 'guest' && !$isGuestSession &&
		$user.isAdmin && !$impersonating && $adminConsoles.includes('mail') &&
		hasPermission($adminPermissions, 'compliance.write') &&
		!!$jmapSession?.username && $jmapSession.username === $user.email
	);
	const owner = $derived(!checking && canView
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, session: mailLoginSignal() }
		: null);
	let revoked = $state(false);
	const visible = $derived(!!owner && !revoked && !owner.session.aborted);

	// Login revocation can precede store updates. Retire the listener with its owner.
	$effect.pre(() => {
		if (!owner) return;
		const { session } = owner;
		revoked = session.aborted;
		if (!session.aborted) {
			session.addEventListener('abort', () => { revoked = true; }, { once: true, signal: getAbortSignal() });
		}
	});
</script>

<div lang={$locale}>
	<h1 class="sr-only">{copy.title}</h1>
	<p role="status">{visible ? copy.preview : ''}</p>
	<p role="alert">{!checking && !visible ? copy.denied : ''}</p>
	{#if checking}
		<ListSkeleton rows={2} label={copy.checking} />
	{:else if visible}
		{#key owner}
			<!-- An empty list would incorrectly report a verified empty queue. -->
			<SupervisionReviewPanel items={null} />
		{/key}
	{:else}
		<a href="/apps">{copy.back}</a>
	{/if}
</div>

<style>
	p {
		margin: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	p:not(:empty) { margin-block-end: var(--space-4); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		border-radius: var(--radius-sm);
	}
	a:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		a {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		a:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
