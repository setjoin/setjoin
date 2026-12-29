<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { createDeadlineClock } from '../deadlineClock';
	import {
		formatTimestamp, validateAudioBookmarks, type AudioBookmarkSnapshot, type BookmarkRequest
	} from './audioBookmarks';
	import { copy } from './copy';

	// Only a fresh parent snapshot can grant access. Recovery opens review, never a restore.
	let { snapshot, onRequest }: {
		snapshot: AudioBookmarkSnapshot | null;
		onRequest: (request: BookmarkRequest) => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const readTime = createDeadlineClock();
	let now = $state(readTime());
	let heading: HTMLHeadingElement;
	let panel: HTMLElement;
	let pending = $state.raw<BookmarkRequest | null>(null);
	let result = $state.raw<BookmarkRequest | 'failed' | null>(null);

	function currentTime() {
		return Math.max(now, readTime());
	}

	function refreshTime() {
		now = currentTime();
	}

	const index = $derived(validateAudioBookmarks(snapshot, currentTime()));
	// A snapshot refresh can observe expiry before the timer advances now.
	$effect.pre(() => {
		if (index?.access === 'locked' && snapshot?.access === 'unlocked' && now < snapshot.relockAtMs) {
			now = snapshot.relockAtMs;
		}
	});
	const deadline = $derived(index?.access === 'locked' ? index.retryAtMs
		: index?.access === 'unlocked' ? index.relockAtMs : undefined);

	$effect(() => {
		// A fresh index can observe a clock advance with the same absolute deadline.
		if (!index || deadline === undefined) return;
		const timer = setTimeout(refreshTime, Math.max(0, deadline - currentTime()));
		return () => clearTimeout(timer);
	});

	// Equivalent refreshes keep duplicate protection. Revocation retires old callbacks.
	const scope = $derived.by(() => {
		if (!index) return null;
		if (index.access === 'locked') return [index.sectionId, index.access, deadline].join('|');
		const anchors = index.bookmarks.map(mark => mark.blockId + '@' + mark.offsetMs);
		return [index.sectionId, index.access, deadline, index.pageId, index.recordingId,
			index.playback, index.canRecover, ...anchors].join('|');
	});

	let lastScope: string | null | undefined;
	let lastOnRequest: typeof onRequest | undefined;
	$effect.pre(() => {
		const nextScope = scope;
		const nextHandler = onRequest;
		if (nextScope === lastScope && nextHandler === lastOnRequest) return;
		lastScope = nextScope;
		lastOnRequest = nextHandler;
		pending = null;
		result = null;
		if (panel?.contains(document.activeElement)) heading.focus();
	});

	async function send(request: BookmarkRequest) {
		pending = request;
		result = null;
		try {
			await onRequest(request);
			if (pending === request) result = request;
		} catch {
			if (pending === request) result = 'failed';
		} finally {
			if (pending === request) pending = null;
		}
	}

	function activate(action: BookmarkRequest['action'], blockId?: string) {
		// Background tabs may deliver the expiry timer after a click.
		const limit = deadline;
		if (limit !== undefined) {
			refreshTime();
			if (now >= limit) return;
		}
		if (!index || pending) return;
		const { sectionId } = index;
		if (index.access === 'locked') {
			if (action === 'unlock' && !index.retryAtMs) void send({ action, sectionId });
			return;
		}
		if (action === 'unlock') return;
		const { pageId, recordingId } = index;
		if (action === 'reviewRecovery') {
			if (index.canRecover) void send({ action, sectionId, pageId });
			return;
		}
		const mark = index.bookmarks.find(row => row.blockId === blockId);
		if (!mark || (action === 'seek' && index.playback !== 'playable')) return;
		void send({ action, sectionId, pageId, recordingId, blockId: mark.blockId, offsetMs: mark.offsetMs });
	}

	const status = $derived.by(() => {
		if (!index) return text.unavailable;
		if (pending) return text.pending;
		if (result === 'failed') return text.failed;
		if (result?.action === 'unlock') return text.unlockRequested;
		if (result?.action === 'reviewRecovery') return text.reviewRequested;
		if (result) {
			const message = result.action === 'seek' ? text.seekRequested : text.noteRequested;
			return message + ' ' + formatTimestamp(result.offsetMs);
		}
		if (index.access === 'locked') return index.retryAtMs ? text.wait : text.locked;
		const hint = !index.bookmarks.length ? text.empty : index.playback === 'playable' ? text.ready : '';
		return index.access === 'unlocked' ? text.unlocked + ' ' + hint : hint;
	});
</script>

<svelte:window onpageshow={refreshTime} />
<svelte:document onvisibilitychange={refreshTime} />

<section bind:this={panel} lang={$locale} aria-labelledby="{uid}-heading">
	<header>
		<h2 id="{uid}-heading" bind:this={heading} tabindex="-1">{text.title}</h2>
		{#if index && index.access !== 'locked'}
			<span>{text.duration} <bdi>{formatTimestamp(index.durationMs)}</bdi></span>
		{/if}
	</header>
	<p role="status" aria-live="polite" aria-atomic="true" class:failed={result === 'failed'}>
		{status}
		{#if index && index.access !== 'locked' && index.playback !== 'playable'}
			{text[index.playback]}
		{/if}
	</p>
	{#if index?.access === 'locked'}
		<div>
			<Button disabled={!!index.retryAtMs} aria-disabled={!!pending || !!index.retryAtMs}
				onclick={() => activate('unlock')}>{text.unlock}</Button>
		</div>
	{:else if index}
		{@const playable = index.playback === 'playable'}
		{#if index.bookmarks.length}
			<ol>
				{#each index.bookmarks as mark, i (mark.blockId)}
					<li>
						<div class="anchor" id="{uid}-mark-{i}">
							<span class="time">{formatTimestamp(mark.offsetMs)}</span>
							<bdi dir="auto">{mark.label}</bdi>
						</div>
						<div class="actions">
							<Button variant="secondary" aria-disabled={!!pending}
								id="{uid}-open-{i}" aria-labelledby="{uid}-open-{i} {uid}-mark-{i}"
								onclick={() => activate('openNote', mark.blockId)}>{text.open}</Button>
							<Button variant="ghost" disabled={!playable} aria-disabled={!!pending || !playable}
								id="{uid}-seek-{i}" aria-labelledby="{uid}-seek-{i} {uid}-mark-{i}"
								onclick={() => activate('seek', mark.blockId)}>{text.seek}</Button>
						</div>
					</li>
				{/each}
			</ol>
		{/if}
		<footer>
			{#if index.canRecover}
				<Button variant="secondary" aria-disabled={!!pending}
					onclick={() => activate('reviewRecovery')}>{text.review}</Button>
			{:else}
				<p>{text.restricted}</p>
			{/if}
		</footer>
	{/if}
</section>

<style>
	section {
		display: grid;
		gap: var(--space-3);
		padding: var(--space-4);
		color: var(--text-primary);
		background: var(--surface-card);
		border: thin solid var(--border-default);
		border-radius: var(--radius-md);
		overflow-wrap: anywhere;
	}
	h2, p, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	p, header span { font-size: var(--text-sm); color: var(--text-secondary); }
	[role="status"]::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
		vertical-align: middle;
	}
	.failed { color: var(--danger-fg); }
	.failed::before { background: var(--danger-solid); }
	header, li, .anchor, .actions {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	header, li { justify-content: space-between; }
	ol { list-style: none; padding: 0; }
	li, footer { border-block-start: thin solid var(--border-default); }
	li { padding-block: var(--list-item-py); }
	footer { padding-block-start: var(--space-3); }
	.anchor { min-width: 0; font-weight: var(--weight-medium); }
	.time, header bdi {
		color: var(--text-caption);
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}
	section :global(.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		white-space: normal;
	}
	section :global(.sj-btn[aria-disabled="true"]) {
		cursor: not-allowed;
		color: var(--text-caption);
		background: var(--surface-card);
		border-color: var(--border-default);
	}
	h2:focus-visible { box-shadow: var(--focus-ring); outline: none; }

	@media (pointer: coarse), (max-width: 48rem) {
		section :global(.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		h2:focus-visible, section :global(.sj-btn:focus-visible) {
			box-shadow: none;
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
	}
</style>
