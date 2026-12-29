<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';
	import type { JmapSession } from '$lib/types/jmap';

	// A router remount must not revive a revoked discovery or hand it to a
	// different member. A fresh server response has its own object identity.
	const scopes = new WeakMap<JmapSession, { userId: number; auth: number; login: AbortSignal; revoked: boolean }>();
	function scopeFor(session: JmapSession, userId: number | undefined, auth: number, login: AbortSignal) {
		if (!userId || !Number.isSafeInteger(userId) || userId < 1) return null;
		const previous = scopes.get(session);
		if (previous) return previous.userId === userId && previous.auth === auth && previous.login === login ? previous : null;
		const scope = $state({ userId, auth, login, revoked: false });
		scopes.set(session, scope);
		return scope;
	}

	const en = {
		rights: 'Your permissions', fullAccess: 'Full access', sendAs: 'Send as', sendOnBehalf: 'Send on behalf',
		granted: 'Granted', denied: 'Not granted',
		hint: 'Full access lets you manage mail. Each sending permission must be granted separately.',
		legacy: 'Review legacy bundled permissions with an administrator. No sending permission is added automatically.',
		sent: 'Sent copies in the shared mailbox',
		messageCopyForSentAsEnabled: 'Copy for Send As',
		messageCopyForSendOnBehalfEnabled: 'Copy for Send on Behalf',
		on: 'On', off: 'Off', unknown: 'Unknown',
		incomplete: 'For sending modes marked “Unknown”, we can’t confirm whether the shared mailbox saves a copy.'
	};
	const messages = {
		en,
		zh: {
			rights: '您的权限', fullAccess: '完全访问', sendAs: '以共享邮箱身份发送', sendOnBehalf: '代表共享邮箱发送',
			granted: '已授予', denied: '未授予',
			hint: '完全访问权限允许您管理邮件。每项发送权限都需要单独授予。',
			legacy: '请与管理员核对旧版捆绑权限。系统不会自动授予发送权限。',
			sent: '共享邮箱中的已发送邮件副本',
			messageCopyForSentAsEnabled: '以共享邮箱身份发送时保存副本',
			messageCopyForSendOnBehalfEnabled: '代表共享邮箱发送时保存副本',
			on: '开启', off: '关闭', unknown: '未知',
			incomplete: '对于标为“未知”的发送方式，无法确认共享邮箱是否会保存副本。'
		},
		de: {
			rights: 'Ihre Berechtigungen', fullAccess: 'Vollzugriff', sendAs: 'Senden als', sendOnBehalf: 'Senden im Auftrag von',
			granted: 'Erteilt', denied: 'Nicht erteilt',
			hint: 'Mit Vollzugriff können Sie E-Mails verwalten. Jedes Senderecht muss separat erteilt werden.',
			legacy: 'Prüfen Sie frühere Berechtigungspakete mit der Administration. Senderechte werden nicht automatisch erteilt.',
			sent: 'Kopien gesendeter Nachrichten im freigegebenen Postfach',
			messageCopyForSentAsEnabled: 'Kopie bei „Senden als“',
			messageCopyForSendOnBehalfEnabled: 'Kopie bei „Senden im Auftrag von“',
			on: 'Ein', off: 'Aus', unknown: 'Unbekannt',
			incomplete: 'Bei Versandarten mit dem Status „Unbekannt“ ist unklar, ob das freigegebene Postfach eine Kopie speichert.'
		}
	} satisfies Record<Locale, typeof en>;
	const rights = ['fullAccess', 'sendAs', 'sendOnBehalf'] as const;
	const sentCopyFlags = ['messageCopyForSentAsEnabled', 'messageCopyForSendOnBehalfEnabled'] as const;
</script>

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import SharedSendAsPolicyPanel from '$lib/components/mail/SharedSendAsPolicyPanel.svelte';
	import { Badge, Card, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { subscribeMailboxInvalidated } from '$lib/sync/webmail/runtime.svelte';
	import { delegatedMailboxes } from './delegation';

	const copy = $derived(messages[$locale]);
	const title = $derived(t('shell.page.settings_shared_sendas').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', ''));
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const apps = $derived($jmapSession?.effectiveCapabilities?.apps);
	const allowed = $derived($authenticated && $sessionResolved && $user?.accountType === 'member'
		&& $user.hasMailbox === true && !$isGuestSession && !$impersonating
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& apps && !Array.isArray(apps) && Object.hasOwn(apps, 'mail')
		&& $effectiveCaps.enabledApps.includes('mail')
		&& typeof $jmapSession?.username === 'string' && !!$jmapSession.username.trim()
		&& $jmapSession.username === $user.email);
	const owner = $derived(!checking && allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() }
		: null);

	// A login can end before the stores publish its replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const view = $derived(checking ? 'checking'
		: owner && !owner.login.aborted && owner.login !== endedLogin ? owner : 'denied');
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	// The invalidation signal carries no account ID. Withdraw the entire
	// snapshot until discovery supplies a replacement.
	const scope = $derived(typeof view === 'object' && $jmapSession
		? scopeFor($jmapSession, $user?.userId, view.auth, view.login) : null);
	const mailboxes = $derived(scope && !scope.revoked ? delegatedMailboxes($jmapSession) : []);
	$effect.pre(() => {
		const current = scope;
		if (!current || !mailboxes.length) return;
		return subscribeMailboxInvalidated(() => { current.revoked = true; });
	});

	let heading: HTMLHeadingElement;
	let content: HTMLDivElement;
	$effect.pre(() => {
		// Only the keyed subtree loses focus. A language change keeps the same view.
		void view;
		if (content?.contains(document.activeElement)) heading.focus();
	});
</script>

<div class="shared-sendas-page" lang={$locale}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">
		<bdi dir="auto">{title}</bdi>
	</h1>
	<p role="status" aria-atomic="true">{#if view === 'checking'}{t('shell.checking_access')}{/if}</p>
	<p role="alert" aria-atomic="true">{#if view === 'denied'}{t('shell.page_access_denied')}{/if}</p>
	<div bind:this={content} aria-busy={view === 'checking'}>
		{#key view}
			{#if view === 'checking'}
				<div aria-hidden="true">
					<ListSkeleton rows={3} label={t('shell.checking_access')} />
				</div>
			{:else if view !== 'denied'}
				<a href="/settings">{t('settings.title')}</a>
				{#if mailboxes.length}
					<h2><bdi dir="auto">{title}</bdi></h2>
					<p>{copy.hint}</p>
					{#each mailboxes as mailbox (mailbox.id)}
						<Card>
							<section aria-labelledby="delegation-{mailbox.id}">
								<h3 id="delegation-{mailbox.id}"><bdi dir="auto">{mailbox.name}</bdi></h3>
								{#if mailbox.legacy}
									<p class="warning" role="note">{copy.legacy}</p>
								{/if}
								<h4>{copy.rights}</h4>
								<dl>
									{#each rights as key (key)}
										<div>
											<dt>{copy[key]}</dt>
											<dd><Badge dot variant={mailbox[key] ? 'success' : 'neutral'}
												label={mailbox[key] ? copy.granted : copy.denied} /></dd>
										</div>
									{/each}
								</dl>
								<h4>{copy.sent}</h4>
								<dl>
									{#each sentCopyFlags as key (key)}
										{@const value = mailbox[key]}
										<div>
											<dt>{copy[key]}</dt>
											<dd><Badge dot variant={value === null ? 'warning' : value ? 'success' : 'neutral'}
												label={value === null ? copy.unknown : value ? copy.on : copy.off} /></dd>
										</div>
									{/each}
								</dl>
								{#if sentCopyFlags.some(key => mailbox[key] === null)}
									<p class="warning">{copy.incomplete}</p>
								{/if}
							</section>
						</Card>
					{/each}
				{:else}
					<Card>
						<SharedSendAsPolicyPanel report={null} />
					</Card>
				{/if}
			{/if}
		{/key}
	</div>
</div>

<style>
	.shared-sendas-page {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		height: 100%;
		overflow: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		clip-path: none;
		overflow: visible;
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	p { margin: 0; }
	p:not(:empty) { margin-block-end: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	h2, h3, h4, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); margin-block-end: var(--space-2); }
	h3 { font-size: var(--text-lg); }
	h4 { font-size: var(--text-md); margin-block-start: var(--space-3); }
	.shared-sendas-page :global(.card + .card) { margin-block-start: var(--space-3); }
	dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
		padding-block: var(--space-2);
		border-block-end: 1px solid var(--border-subtle);
	}
	dd :global(.badge) {
		font-size: var(--text-sm);
		white-space: normal;
		height: auto;
		min-height: var(--space-5);
	}
	p.warning {
		margin-block: var(--space-2) 0;
		padding: var(--space-2);
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		height: auto;
		white-space: normal;
		margin-block-end: var(--space-2);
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
		h1, p[role="alert"], p.warning { color: CanvasText; }
		p.warning { border: 1px solid CanvasText; }
		a { border-color: ButtonBorder; box-shadow: none; }
		a:hover { border-color: Highlight; }
		h1:focus, a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
