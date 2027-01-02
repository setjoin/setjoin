<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { copy } from './copy';
	import { recapView, type RecapAction, type RecapScope, type RecapSnapshot } from './recapGrants';

	interface Props {
		/** Current authenticated viewer and selected meeting, independent of the response. */
		scope: RecapScope | null;
		snapshot: RecapSnapshot | null;
		/** The parent owns delivery, permission rechecks and request feedback. */
		onRequest?: (action: RecapAction) => void;
		pending?: RecapAction | null;
	}

	let { scope, snapshot, onRequest, pending = null }: Props = $props();
	const id = $props.id();
	const labels = $derived(copy[$locale]);
	const sections = ['summary', 'transcript', 'playback', 'export'] as const;
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;

	const clock = { floor: 0 };
	let revision = $state(0);
	const observation = $derived.by(() => {
		void revision;
		const now = Date.now();
		const checkedAt = Number.isSafeInteger(now) && now >= 0 ? Math.max(clock.floor, now) : NaN;
		return { checkedAt, view: recapView(scope, snapshot, checkedAt) };
	});
	const view = $derived(observation.view);

	function refresh() {
		revision++;
	}

	// Recheck even without a parent refresh. Long retention periods exceed
	// the browser's maximum timeout and need more than one wake-up.
	$effect(() => {
		if (Number.isSafeInteger(observation.checkedAt)) clock.floor = observation.checkedAt;
		if (view.state !== 'active' || !snapshot) return;
		const remaining = snapshot.retainUntilMs - Date.now();
		const timer = setTimeout(refresh, Math.min(remaining, 2_147_483_647));
		return () => clearTimeout(timer);
	});

	$effect.pre(() => {
		const grants = view.state === 'active' && onRequest ? view.grants : null;
		const focused = document.activeElement;
		if (!(focused instanceof HTMLButtonElement) || !panel?.contains(focused)) return;
		const action = focused.dataset.action;
		if ((action === 'playback' || action === 'export') && !grants?.[action]) heading.focus();
	});

	function request(action: RecapAction) {
		if (!onRequest || pending !== null) return;
		// A click can precede the expiry timer on a throttled tab.
		refresh();
		if (view.state === 'active' && view.grants[action]) onRequest(action);
	}
</script>

<svelte:document onvisibilitychange={refresh} />

<section bind:this={panel} lang={$locale} aria-labelledby="{id}-title">
	<h2 id="{id}-title" bind:this={heading} tabindex="-1">{labels.title}</h2>
	<div role="status" aria-atomic="true">
		{#if view.state !== 'active'}{labels[view.state]}{/if}
	</div>
	{#if view.state === 'active'}
		{#each sections as key (key)}
			<div class="entry">
				<div class="row">
					<div class="permission" aria-live="polite" aria-atomic="true">
						<h3>{labels.label[key]}</h3>
						<span>{view.grants[key] ? labels.allowed : labels.denied}</span>
					</div>
					{#if (key === 'playback' || key === 'export') && view.grants[key] && onRequest}
						{@const action = key}
						<Button variant="secondary" data-action={action} aria-busy={pending === action}
							aria-disabled={pending !== null} onclick={() => request(action)}>
							{labels.action[action]}
						</Button>
					{/if}
				</div>
				{#if (key === 'summary' || key === 'transcript') && view.grants[key]}
					{@const item = view[key]}
					{#if item}
						{@const citation = item.citation}
						<p class="excerpt" dir="auto">{item.excerpt}</p>
						<p class="source">
							{citation.kind === 'recording' ? labels.recording : labels.label.transcript}
							{citation.sourceId} · {labels.version} {citation.versionId}
						</p>
						{#if key === 'summary'}<p>{labels.review}</p>{/if}
					{:else}
						<p>{labels.empty}</p>
					{/if}
				{/if}
			</div>
		{/each}
	{/if}
</section>

<style>
	section {
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, h3, p { margin: 0; }
	h2, h3 { font-weight: var(--weight-semibold); }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	[role='status']:not(:empty), .entry {
		margin-block-start: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-subtle);
	}
	.row, .permission {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.permission span, p { color: var(--text-secondary); }
	.permission { margin-inline-end: auto; }
	p {
		margin-block-start: var(--space-1);
		max-width: 70ch;
	}
	.excerpt {
		margin-block: var(--space-2);
		font-size: var(--text-md);
		line-height: var(--leading-relaxed);
		color: var(--text-primary);
		white-space: pre-wrap;
	}
	.source { font-variant-numeric: tabular-nums; }
	.row :global(button) {
		max-width: 100%;
		height: auto;
		min-height: var(--control-height);
		padding-block: var(--space-1);
		white-space: normal;
	}
	.row :global(button[aria-disabled='true']) {
		cursor: wait;
		color: var(--text-secondary);
		background: var(--surface-sunken);
	}
	h2:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.row :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.entry, [role='status'] { border-color: currentcolor; }
		h2:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
