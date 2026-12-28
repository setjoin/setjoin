<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import ExchangeOofSchedulePanel from '$lib/components/mail/ExchangeOofSchedulePanel.svelte';
	import { Card, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authGeneration, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = {
		en: {
			title: 'Automatic reply schedule',
			byDate: 'Manage automatic replies by calendar date',
			denied: 'These settings are unavailable for this account.'
		},
		zh: {
			title: '自动回复时间安排',
			byDate: '按日历日期管理自动回复',
			denied: '此账户无法使用这些设置。'
		},
		de: {
			title: 'Zeitplan für automatische Antworten',
			byDate: 'Automatische Antworten nach Kalendertagen verwalten',
			denied: 'Diese Einstellungen sind für dieses Konto nicht verfügbar.'
		}
	};
	const text = $derived(copy[$locale]);
	const allowed = $derived($sessionResolved && !!$user && $user.accountType !== 'guest'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('mail'));
	const owner = $derived(allowed
		? { user: $user, auth: $authGeneration, discovery: $discoveryRevision } : null);
	let revoked = $state(false);
	const showPanel = $derived(!!owner && !revoked);

	// A login can end before discovery updates. Retire its listener with this owner.
	$effect.pre(() => {
		if (!owner) return;
		const login = mailLoginSignal();
		revoked = login.aborted;
		if (!login.aborted) {
			login.addEventListener('abort', () => { revoked = true; }, { once: true, signal: getAbortSignal() });
		}
	});
</script>

<div class="oof-schedule">
	<h1 class="sr-only">{text.title}</h1>
	<p role="status" aria-atomic="true" aria-busy={!$sessionResolved}>
		{#if !$sessionResolved}{t('common.loading')}{/if}
	</p>
	<p role="alert" aria-atomic="true">{#if $sessionResolved && !showPanel}{text.denied}{/if}</p>
	{#if !$sessionResolved}
		<div aria-hidden="true">
			<ListSkeleton rows={2} label={t('common.loading')} />
		</div>
	{:else if showPanel}
		<a href="/settings">{t('settings.title')}</a>
		<Card>
			{#key owner}
				<!-- The automatic reply date range cannot supply Exchange's exact UTC times. -->
				<ExchangeOofSchedulePanel settings={null} readOnly />
			{/key}
			<a class="by-date" href="/settings/automatic-replies">{text.byDate}</a>
		</Card>
	{/if}
</div>

<style>
	.oof-schedule {
		height: 100%;
		overflow-y: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		font-size: var(--text-md);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	p { margin: 0; }
	p:not(:empty) { margin-bottom: var(--space-3); }
	p[role="alert"] { color: var(--danger-fg); }
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-bottom: var(--space-2);
	}
	.by-date { margin-block: var(--space-3) 0; }
	a:focus-visible {
		outline: var(--space-0-5) solid var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (forced-colors: active) {
		a:focus-visible { outline-color: Highlight; }
	}
</style>
