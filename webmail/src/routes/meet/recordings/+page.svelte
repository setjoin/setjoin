<svelte:options runes={true} />

<script lang="ts" module>
	import type { ComponentProps } from 'svelte';
	import MeetOfficeDeckPresenter from '$lib/components/meet/MeetOfficeDeckPresenter.svelte';
	import MeetRecordingCueTimeline from '$lib/components/meet/MeetRecordingCueTimeline.svelte';
	import type { AuthUser } from '$lib/stores/auth';

	export const MEET_RECORDINGS = Symbol('meet-recordings');

	export interface RecordingView {
		recordingId: number;
		deck: ComponentProps<typeof MeetOfficeDeckPresenter>;
		timeline: ComponentProps<typeof MeetRecordingCueTimeline>;
	}

	// The meeting host supplies an authorized pair, publishes null on disconnect
	// or revocation, and stops the subscription when the route aborts it.
	export type MeetRecordingsHost = (
		owner: { user: AuthUser; authGeneration: number; discoveryRevision: number },
		signal: AbortSignal,
		publish: (view: RecordingView | null) => void
	) => void;
</script>

<script lang="ts">
	import { getAbortSignal, getContext, untrack } from 'svelte';
	import { derived as deriveStore } from 'svelte/store';
	import { EmptyState } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';

	const copy = $derived({
		en: {
			title: 'Meet recordings', checking: 'Checking access…',
			unavailable: 'Recordings unavailable',
			detail: 'The timeline is available when a live presentation and its recording are connected.',
			back: 'Back to Meet'
		},
		zh: {
			title: '会议录制', checking: '正在检查访问权限…',
			unavailable: '录制暂不可用',
			detail: '连接到正在进行的演示及其录制后，即可查看时间轴。',
			back: '返回会议'
		},
		de: {
			title: 'Meet-Aufnahmen', checking: 'Zugriff wird geprüft…',
			unavailable: 'Aufnahmen nicht verfügbar',
			detail: 'Die Zeitleiste erscheint, sobald die laufende Präsentation und ihre Aufnahme verbunden sind.',
			back: 'Zurück zu Meet'
		}
	}[$locale]);

	const host = getContext<MeetRecordingsHost | undefined>(MEET_RECORDINGS);
	// Even a recheck completed between renders must retire the previous publisher.
	const access = deriveStore([authInitializing, authenticated, sessionResolved], ([initializing, signedIn, resolved]) => ({
		checking: initializing || (signedIn && !resolved),
		ready: !initializing && signedIn && resolved
	}));
	const checking = $derived($access.checking);
	const owner = $derived($access.ready && $user && $user.accountType !== 'guest'
		&& !$isGuestSession && $effectiveCaps.enabledApps.includes('meet')
		? { user: $user, authGeneration: $authGeneration, discoveryRevision: $discoveryRevision }
		: null);
	const allowed = $derived(owner !== null);
	// Undefined until the host publishes. A published null withdraws access.
	let view = $state.raw<RecordingView | null>();
	let playbackKey = $state(Symbol());
	let loginEnded = $state(false);

	const active = $derived.by(() => {
		if (!owner || !view || view.deck?.presentation?.enabled !== true ||
			(view.deck.revoked !== undefined && view.deck.revoked !== false)) return null;
		const status = view.deck.presentation.checkpoint?.status;
		if (status !== 'ACTIVE' && status !== 'DEGRADED') return null;
		const player = view.timeline;
		if (!Number.isSafeInteger(view.recordingId) || view.recordingId <= 0 ||
			!player || !Number.isSafeInteger(player.durationUs) || player.durationUs <= 0 ||
			!Number.isSafeInteger(player.currentUs) || player.currentUs < 0 || player.currentUs > player.durationUs ||
			!Array.isArray(player.cues) || typeof player.onSeek !== 'function') return null;
		return view;
	});

	$effect.pre(() => {
		const scope = owner;
		view = undefined;
		if (!scope) return;
		const login = mailLoginSignal();
		loginEnded = login.aborted;
		if (login.aborted) return;
		const controller = new AbortController();
		const { signal } = controller;
		login.addEventListener('abort', () => {
			controller.abort();
			loginEnded = true;
			view = null;
		}, { once: true, signal: getAbortSignal() });
		if (!host) return;
		try {
			let prevKey: number | undefined;
			untrack(() => host(scope, signal, (next) => {
				if (signal.aborted || owner !== scope) return;
				view = next ? { ...next } : null;
				// A withdrawal and regrant can arrive before the next render.
				const id = untrack(() => active?.recordingId);
				if (id !== prevKey) playbackKey = Symbol();
				prevKey = id;
			}));
		} catch {
			controller.abort();
			view = null;
		}
		return () => controller.abort();
	});

	const denied = $derived(!checking && (!allowed || loginEnded || (view !== undefined && !active)));
</script>

<h1 class="sr-only">{copy.title}</h1>
<div class="recordings">
	<div role="status" aria-atomic="true" aria-busy={checking}>
		{#if !active && !denied}
			<EmptyState icon="Video" title={checking ? copy.checking : copy.unavailable}
				description={allowed ? copy.detail : undefined} />
		{/if}
	</div>
	<div role="alert" aria-atomic="true">
		{#if denied}
			<EmptyState icon="Video" title={copy.unavailable} />
		{/if}
	</div>
	{#if active}
		{#key owner}
			{#key playbackKey}
				<MeetOfficeDeckPresenter {...active.deck} />
				<MeetRecordingCueTimeline {...active.timeline} />
			{/key}
		{/key}
	{/if}
	{#if allowed && !loginEnded}
		<a href="/meet">{copy.back}</a>
	{/if}
</div>

<style>
	.recordings {
		height: 100%;
		min-width: 0;
		overflow: auto;
		padding: var(--space-4);
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}
	a {
		display: inline-flex;
		align-items: center;
		margin-block-start: var(--space-2);
		min-height: var(--touch-target-min);
		font-size: var(--text-sm);
	}
	a:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	@media (forced-colors: active) {
		a:focus-visible { outline-color: Highlight; }
	}
</style>
