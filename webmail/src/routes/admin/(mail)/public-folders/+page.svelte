<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangePublicFolderMapPanel from '$lib/components/admin/ExchangePublicFolderMapPanel.svelte';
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
			title: 'Exchange public folders',
			checking: 'Checking access…',
			denied: 'You do not have access to Exchange public folders in this session.',
			preview: 'Read-only preview. You cannot change folder mappings or permissions here.',
			back: 'Back to apps'
		},
		zh: {
			title: 'Exchange 公用文件夹',
			checking: '正在检查访问权限…',
			denied: '您在当前会话中无权访问 Exchange 公用文件夹。',
			preview: '只读预览。您无法在此更改文件夹映射或权限。',
			back: '返回应用列表'
		},
		de: {
			title: 'Öffentliche Exchange-Ordner',
			checking: 'Zugriff wird geprüft…',
			denied: 'In dieser Sitzung haben Sie keinen Zugriff auf öffentliche Exchange-Ordner.',
			preview: 'Schreibgeschützte Vorschau. Sie können hier keine Ordnerzuordnungen oder Berechtigungen ändern.',
			back: 'Zurück zu den Apps'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const copy = $derived(messages[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const canView = $derived(
		$authenticated && $sessionResolved && !!$user && $user.accountType !== 'guest' && !$isGuestSession &&
		$user.isAdmin && !$impersonating && $adminConsoles.includes('mail') &&
		hasPermission($adminPermissions, 'mail.pipeline') &&
		!!$jmapSession?.username && $jmapSession.username === $user.email
	);
	const owner = $derived(!checking && canView
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, session: mailLoginSignal() }
		: null);
	let revoked = $state(false);
	const visible = $derived(!!owner && !revoked && !owner.session.aborted);

	// Login revocation can precede store updates. Only the current owner can withdraw the panel.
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
	<p role="status" aria-atomic="true">{checking ? copy.checking : visible ? copy.preview : ''}</p>
	<p role="alert" aria-atomic="true">{!checking && !visible ? copy.denied : ''}</p>
	{#if checking}
		<div aria-hidden="true">
			<ListSkeleton variant="table" rows={2} label={copy.checking} />
		</div>
	{:else if visible}
		{#key owner}
			<!-- Without a verified inventory, an empty list would falsely report no folders. -->
			<ExchangePublicFolderMapPanel mappings={null} />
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
		a:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; box-shadow: none; }
	}
</style>
