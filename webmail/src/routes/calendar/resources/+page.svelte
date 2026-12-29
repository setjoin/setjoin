<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import ResourceBookingAvailabilityCard from '$lib/components/calendar/ResourceBookingAvailabilityCard.svelte';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
	import { jmapCall } from '$lib/jmap/client';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import type { CalendarResource } from '$lib/types/jmap';
	import { hasCalendarAppGrant } from '../calendarAppGrant';

	const calendars = 'urn:ietf:params:jmap:calendars';
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived(!checking && $authenticated
		&& !!$user && Object.hasOwn($user, 'accountType') && $user.accountType === 'member'
		&& !$isGuestSession && !$impersonating && hasCalendarAppGrant($jmapSession)
		&& $effectiveCaps.enabledApps.includes('calendar')
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false));
	const owner = $derived.by(() => {
		if (!allowed || !$jmapSession || !Object.hasOwn($jmapSession, 'primaryAccounts')
			|| !Object.hasOwn($jmapSession, 'accounts')) return null;
		const { primaryAccounts: primary, accounts } = $jmapSession;
		if (!primary || Array.isArray(primary) || !Object.hasOwn(primary, calendars)) return null;
		const accountId = primary[calendars];
		if (!isPositiveBigIntId(accountId) || !accounts || Array.isArray(accounts) || !Object.hasOwn(accounts, accountId)) return null;
		const account = accounts[accountId];
		if (!account || Array.isArray(account) || !Object.hasOwn(account, 'isPersonal')
			|| account.isPersonal !== true || !Object.hasOwn(account, 'accountCapabilities')) return null;
		const grants = account.accountCapabilities;
		if (!grants || Array.isArray(grants) || !Object.hasOwn(grants, calendars)) return null;
		const grant = grants[calendars];
		if (!grant || typeof grant !== 'object' || Array.isArray(grant)) return null;
		return { accountId, user: $user, auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal() };
	});

	function msg(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	type Resource = Omit<CalendarResource, 'email'>;

	function readResource(value: unknown): Resource {
		if (!value || typeof value !== 'object' || Array.isArray(value)
			|| !Object.hasOwn(value, 'id') || !Object.hasOwn(value, 'name')
			|| !Object.hasOwn(value, 'resourceType') || !Object.hasOwn(value, 'bookingPolicy')
			|| ('capacity' in value && !Object.hasOwn(value, 'capacity'))) throw new Error();
		const { id, name: rawName, resourceType, bookingPolicy, capacity } = value as Record<string, unknown>;
		if (typeof rawName !== 'string' || /\p{Surrogate}/u.test(rawName)) throw new Error();
		const name = rawName.replace(/\p{Bidi_Control}/gu, '').trim();
		if (!isPositiveBigIntId(id) || !/[^\s\u2800\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(name)
			|| (resourceType !== 'room' && resourceType !== 'equipment')
			|| (bookingPolicy !== 'manual' && bookingPolicy !== 'auto-accept' && bookingPolicy !== 'decline-conflict')
			|| (capacity != null && (typeof capacity !== 'number' || !Number.isSafeInteger(capacity) || capacity < 0))) {
			throw new Error();
		}
		return { id, name, resourceType, bookingPolicy, capacity };
	}

	// listResources() cannot forward cancellation or distinguish a missing list from an empty one.
	async function loadResources(accountId: string, signal: AbortSignal, current: () => boolean) {
		const response = await jmapCall(
			[['CalendarEvent/resourceList', { accountId }, '0']], undefined, signal, current
		);
		if (!current()) return;
		if (!response || typeof response !== 'object' || Array.isArray(response)
			|| !Object.hasOwn(response, 'methodResponses')) throw new Error();
		const { methodResponses } = response;
		if (!Array.isArray(methodResponses) || methodResponses.length !== 1 || !Object.hasOwn(methodResponses, 0)) throw new Error();
		const invocation = methodResponses[0];
		if (!Array.isArray(invocation) || invocation.length !== 3
			|| !Object.hasOwn(invocation, 0) || !Object.hasOwn(invocation, 1) || !Object.hasOwn(invocation, 2)) throw new Error();
		const [method, result, callId] = invocation;
		if (method !== 'CalendarEvent/resourceList' || callId !== '0'
			|| !result || typeof result !== 'object' || Array.isArray(result)
			|| !Object.hasOwn(result, 'accountId') || !Object.hasOwn(result, 'list')
			|| result.type !== undefined || result.accountId !== accountId || !Array.isArray(result.list)) {
			throw new Error();
		}
		const resources: Resource[] = [];
		for (let i = 0; i < result.list.length; i++) {
			if (!Object.hasOwn(result.list, i)) throw new Error();
			resources.push(readResource(result.list[i]));
		}
		if (new SvelteSet(resources.map(resource => resource.id)).size !== resources.length) throw new Error();
		return { resources, nowMs: Date.now() };
	}

	let retry = $state(0);
	let view = $state.raw<{ resources: Resource[]; nowMs: number } | 'loading' | 'failed' | 'denied'>('loading');

	let page: HTMLDivElement;
	let heading: HTMLHeadingElement;
	const visibleOwner = $derived(view === 'denied' ? null : owner);
	$effect.pre(() => {
		void visibleOwner;
		void retry;
		if (page?.contains(document.activeElement)) heading.focus();
	});

	$effect.pre(() => {
		const session = owner;
		void retry;
		if (!session || session.login.aborted) {
			view = 'denied';
			return;
		}
		view = 'loading';
		const request = new AbortController();
		session.login.addEventListener('abort', () => {
			request.abort();
			view = 'denied';
		}, { once: true, signal: getAbortSignal() });
		const current = () => !request.signal.aborted && session === owner;
		void untrack(() => loadResources(session.accountId, request.signal, current)).then(
			result => { if (current() && result) view = result; },
			() => { if (current()) view = 'failed'; }
		);
		return () => request.abort();
	});
</script>

<div class="resources" lang={$locale} bind:this={page}>
	<h1 class="sr-only" bind:this={heading} tabindex="-1">{msg('Calendar resources', '日历资源', 'Kalenderressourcen')}</h1>
	{#if checking}
		<ListSkeleton label={t('common.loading')} />
	{:else if !owner || view === 'denied'}
		<p role="alert">{msg('Calendar resources are unavailable.', '日历资源不可用。', 'Kalenderressourcen sind nicht verfügbar.')}</p>
	{:else}
		{#key owner}
			<a href="/calendar">{msg('Back to calendar', '返回日历', 'Zurück zum Kalender')}</a>
			{#if view === 'loading'}
				<ListSkeleton label={t('common.loading')} />
			{:else if view === 'failed'}
				<p role="alert">{msg('Could not load calendar resources.', '无法加载日历资源。', 'Kalenderressourcen konnten nicht geladen werden.')}</p>
				<Button onclick={() => retry++}>{t('common.retry')}</Button>
			{:else if !view.resources.length}
				<p role="status">{msg('No rooms or equipment listed.', '没有列出会议室或设备。', 'Keine Räume oder Geräte aufgeführt.')}</p>
			{:else}
				<p role="status">{msg(
					'Preview only. You can’t check live availability or book resources here.',
					'仅供预览。此处无法查看实时空闲情况或预约资源。',
					'Nur Vorschau. Sie können hier weder die aktuelle Verfügbarkeit prüfen noch Ressourcen buchen.'
				)}</p>
				<!-- The directory supplies no schedule, time zone, lead time or availability evidence. -->
				{#each view.resources as resource (resource.id)}
					<ResourceBookingAvailabilityCard
						resource={{
							...resource,
							workingHours: t('calendar.roster.status_unknown'),
							timeZone: msg('Time zone unknown', '时区未知', 'Zeitzone unbekannt'),
							minimumLeadMinutes: NaN
						}}
						slots={[]}
						nowMs={view.nowMs}
						onSelect={() => undefined}
					/>
				{/each}
			{/if}
		{/key}
	{/if}
</div>

<style>
	.resources {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h1:focus {
		position: static;
		width: auto;
		height: auto;
		clip-path: none;
		overflow: visible;
		margin: 0;
		font-size: var(--text-xl);
	}
	p { margin: 0; }
	a, .resources :global(.sj-btn) { align-self: flex-start; }
	a { display: inline-flex; align-items: center; }
	h1:focus, a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (forced-colors: active) {
		h1:focus, a:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}

	@media (pointer: coarse), (max-width: 767px) {
		a, .resources :global(.sj-btn) { min-height: var(--touch-target-min); }
	}
</style>
