<svelte:options runes={true} />

<script lang="ts">
	import { tick } from 'svelte';
	import Laptop from 'lucide-svelte/icons/laptop';
	import Monitor from 'lucide-svelte/icons/monitor';
	import Smartphone from 'lucide-svelte/icons/smartphone';
	import { Badge, Button, ConfirmDestructive, Dialog } from '$lib/components/ui';
	import { formatRelativeTime, locale } from '$lib/i18n';
	import { copy } from './copy';
	import {
		cancelReview, confirmRevocation, createPreview, devices, reviewRevocation,
		type Preview, type Target
	} from './sessions';

	const icons = { laptop: Laptop, phone: Smartphone, desktop: Monitor };
	const sections = ['thisDevice', 'others'] as const;
	const text = $derived(copy[$locale]);
	let preview = $state.raw(createPreview());
	const active = $derived(preview.sessions.filter(session => !session.evicted).length);
	const evicted = $derived(preview.sessions.length - active);
	const groups = $derived(devices.map(device => {
		const rows = preview.sessions.filter(row => row.device === device);
		return {
			device, rows, current: rows.some(row => row.current),
			activeCount: rows.filter(row => !row.evicted).length
		};
	}));
	let summary: HTMLHeadingElement;

	function review(target: Target) {
		preview = reviewRevocation(preview, target);
	}

	function cancel() {
		preview = cancelReview(preview);
	}

	function apply(request: NonNullable<Preview['review']>) {
		preview = confirmRevocation(preview, request);
		// The initiating control disappears after its session is evicted.
		void tick().then(() => summary?.focus());
	}
</script>

<div class="preview">
	<p>{text.notice}</p>
	<div class="overview">
		<div>
			<h2 tabindex="-1" bind:this={summary}>{active ? text.active(active) : text.none}</h2>
			<p role="status" aria-atomic="true">{text.eviction(evicted)}</p>
		</div>
		{#if active}
			<Button variant="secondary" onclick={() => review({ kind: 'all' })}>{text.everywhere}</Button>
		{/if}
	</div>

	{#each sections as section (section)}
		{@const current = section === 'thisDevice'}
		<section>
			<h2>{text[section]}</h2>
			<div class="devices" class:current={current && active > 0}>
				{#each groups.filter(item => item.current === current) as group (group.device)}
					{@const device = group.device}
					{@const Icon = icons[device]}
					<div class="device">
						<div class="device-head">
							<h3><Icon size={18} strokeWidth={1.75} aria-hidden="true" />{text[device]}</h3>
							{#if !current && group.activeCount > 1}
								<Button variant="secondary" aria-label={text.deviceLabel(text[device])}
									onclick={() => review({ kind: 'device', device })}>{text.device}</Button>
							{/if}
						</div>
						<ul>
							{#each group.rows as row (row.id)}
								<li>
									<div>
										<strong>{row.client}</strong>
										<p>
											{#if !row.evicted}
												{row.current ? text.now : text.lastActive(formatRelativeTime(-row.minutesAgo, 'minute'))} ·
											{/if}
											{text.generation(row.generation)}
										</p>
									</div>
									{#if row.evicted}
										<Badge variant="neutral" dot label={text.evicted} />
									{:else if row.current}
										<Badge variant="accent" dot label={text.current} />
									{:else}
										<Button variant="ghost" aria-label={text.signOutLabel(row.client, text[device])}
											onclick={() => review({ kind: 'session', id: row.id })}>{text.signOut}</Button>
									{/if}
								</li>
							{/each}
						</ul>
					</div>
				{/each}
			</div>
		</section>
	{/each}

	{#if evicted}
		<Button variant="secondary" onclick={() => {
			preview = createPreview();
			summary.focus();
		}}>{text.reset}</Button>
	{/if}

	{#if preview.review}
		{@const request = preview.review}
		{@const target = request.target}
		{#if target.kind === 'all'}
			<ConfirmDestructive open title={text.reviewAll} message={text.allEffect(request.sessions.length)}
				confirmWord={text.word} confirmLabel={text.everywhere}
				onCancel={cancel} onConfirm={() => apply(request)} />
		{:else}
			{@const session = request.sessions[0]}
			<Dialog open title={target.kind === 'device' ? text.reviewDevice : text.reviewSession} onClose={cancel}>
				<p>{target.kind === 'device'
					? text.deviceEffect(text[target.device], request.sessions.length)
					: text.sessionEffect(session.client, text[session.device])}</p>
				{#snippet footer()}
					<Button variant="secondary" onclick={cancel}>{text.cancel}</Button>
					<Button variant="danger" onclick={() => apply(request)}>
						{target.kind === 'device' ? text.device : text.signOut}
					</Button>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</div>

<style>
	.preview {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-5);
	}
	.preview > :global(.sj-btn) { justify-self: start; }
	.preview :global(.sj-dialog__footer) { flex-wrap: wrap; }
	.preview :global(.sj-btn) {
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
	}
	.overview, .device-head, li, h3 {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.overview {
		padding-block-end: var(--space-4);
		border-block-end: 1px solid var(--border-default);
	}
	h2, h3, ul, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h2:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	h3 {
		justify-content: flex-start;
		font-size: var(--text-md);
	}
	h3, strong { font-weight: var(--weight-semibold); }
	p {
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}
	li p, .overview p { font-size: var(--text-sm); }
	.devices {
		margin-block-start: var(--space-2);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.current { border-color: var(--border-accent); }
	.current h3 { color: var(--accent-fg-on-subtle); }
	.device {
		padding: var(--space-3) var(--space-4);
	}
	.device + .device { border-block-start: 1px solid var(--border-default); }
	ul {
		list-style: none;
		padding: 0;
	}
	li { padding-block-start: var(--space-2); }
	li + li {
		margin-block-start: var(--space-2);
		border-block-start: 1px solid var(--border-subtle);
	}

	@media (pointer: coarse), (width <= 767px) {
		.preview :global(.sj-btn),
		.preview :global(.sj-dialog__close) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.devices, .device + .device, li + li { border-color: CanvasText; }
		.current { border-color: Highlight; }
		h2:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
