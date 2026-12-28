<svelte:options runes={true} />

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { decideKnock, previewLobby, type QueueEntry, type WebinarLobby } from './admission';
	import { copy } from './copy';

	// Bind only to a synthetic snapshot. Decisions replace it synchronously, one seat at a time.
	let { lobby = $bindable(null) }: { lobby?: WebinarLobby | null } = $props();
	const id = $props.id();
	let heading = $state<HTMLHeadingElement>();
	const labels = $derived(copy[$locale]);
	const view = $derived(previewLobby(lobby));
	const formatNumber = $derived.by(() => {
		void $locale;
		return new Intl.NumberFormat(localeCode()).format;
	});

	function decide(row: QueueEntry, action: 'admit' | 'deny') {
		const next = decideKnock(lobby, row, action);
		if (!next) return;
		lobby = next;
		heading?.focus();
	}
</script>

{#if view.kind !== 'off'}
	<section lang={$locale} aria-labelledby={id}>
		<h2 {id}>{labels.title}</h2>
		{#if view.kind === 'blocked'}
			<p role="status">{labels[view.reason]}</p>
		{:else}
			<p>{labels.preview}</p>
			<div role="status" aria-live="polite" aria-atomic="true">
				<strong>{labels.occupancy(formatNumber(view.occupied), formatNumber(view.capacity))}</strong>
				{#if !view.canAdmit}
					<p class="full">{labels.full}</p>
				{/if}
			</div>
			<dl>
				<div><dt>{labels.attendees}</dt><dd>{formatNumber(view.counts.attendee)}</dd></div>
				<div><dt>{labels.presenters}</dt><dd>{formatNumber(view.counts.presenter)}</dd></div>
				<div><dt>{labels.organizers}</dt><dd>{formatNumber(view.counts.organizer)}</dd></div>
			</dl>
			<h3 id={`${id}-queue`} tabindex="-1" bind:this={heading} aria-live="polite" aria-atomic="true">
				{labels.waiting} ({formatNumber(view.queue.length)})
			</h3>
			{#if view.queue.length === 0}
				<p>{labels.empty}</p>
			{:else}
				<ol aria-labelledby={`${id}-queue`}>
					{#each view.queue as row, index (row.requestId)}
						{@const key = `${id}-${row.requestId}`}
						<li>
							<div class="person" id={key}>
								<span>{formatNumber(index + 1)}</span>
								<div>
									<bdi dir="auto">{row.displayName}</bdi>
									<p>{labels[row.role]}</p>
								</div>
							</div>
							<div class="actions">
								<Button variant="secondary" disabled={!view.canAdmit}
									aria-labelledby={`${key}-admit ${key}`} onclick={() => decide(row, 'admit')}>
									<span id={`${key}-admit`}>{labels.admit}</span>
								</Button>
								<Button variant="ghost" aria-labelledby={`${key}-deny ${key}`}
									onclick={() => decide(row, 'deny')}>
									<span id={`${key}-deny`}>{labels.deny}</span>
								</Button>
							</div>
						</li>
					{/each}
				</ol>
			{/if}
		{/if}
	</section>
{/if}

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	h2, h3, p, dl, dd, ol { margin: 0; }
	h2, h3, strong, dd, bdi { font-weight: var(--weight-semibold); }
	h2 { font-size: var(--text-lg); }
	h3, strong, bdi { font-size: var(--text-md); }
	h3, [role='status'] { margin-block-start: var(--space-2); }
	p, dt, .person > span { color: var(--text-secondary); }
	.full { color: var(--warning-fg); }
	.full::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-1);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(11ch, 100%), 1fr));
		gap: var(--space-2);
	}
	dd { font-size: var(--text-lg); }
	ol { list-style: none; padding: 0; }
	li, .person, .actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	li, .actions { flex-wrap: wrap; }
	li {
		justify-content: space-between;
		padding-block: var(--list-item-py);
		border-block-start: 1px solid var(--border-subtle);
	}
	.person { min-width: 0; }
	h3:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		.actions :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section { border: 1px solid ButtonBorder; }
		li { border-block-start-color: ButtonBorder; }
		.full::before { border: 1px solid CanvasText; }
		h3:focus-visible { outline: 2px solid Highlight; outline-offset: var(--space-0-5); }
	}
</style>
