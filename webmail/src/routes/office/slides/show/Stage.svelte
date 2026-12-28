<svelte:options runes={true} />

<script lang="ts">
	import type { Frame } from './show';

	// This component also mounts alone in the audience window.
	let { frame, full = false }: { frame: Frame; full?: boolean } = $props();
	const visual = $derived(frame.cue.visual);
	const entering = $derived(frame.transitionProgress);
	const appearing = $derived(frame.animationProgress);
</script>

<div class="stage" class:full>
	<article
		aria-label={frame.cue.title}
		style:opacity={frame.cue.transition === 'fade' ? entering : 1}
		style:translate={frame.cue.transition === 'push' ? (1 - entering) * 100 + '%' : 'none'}
	>
		<h2>{frame.cue.title}</h2>
		<div
			class="visual"
			style:opacity={frame.cue.animation === 'none' ? 1 : appearing}
			style:translate={frame.cue.animation === 'rise' ? '0 ' + (1 - appearing) * 25 + '%' : 'none'}
		>
			{#if visual.kind === 'shapes'}
				<svg viewBox="0 0 600 144" fill="none" aria-hidden="true">
					<path d="M0 75 Q100 30 200 75 T400 75 T600 75" stroke="var(--accent-subtle)" stroke-width="48" />
					<path d="M100 52 Q150 52 200 75 T300 98 T400 75 T500 52"
						stroke="currentcolor" stroke-dasharray="8 6" stroke-width="4" />
					<g fill="var(--surface-card)" stroke="currentcolor" stroke-width="6">
						<circle cx="100" cy="52" r="34" />
						<rect x="268" y="66" width="64" height="64" rx="5" />
						<polygon points="500,12 540,52 500,92 460,52" />
					</g>
					<g fill="currentcolor">
						<circle cx="100" cy="52" r="15" />
						<rect x="286" y="84" width="28" height="28" />
						<polygon points="500,35 517,52 500,69 483,52" />
					</g>
				</svg>
				<ol>
					{#each visual.stops as stop, i (i)}
						<li>{stop}</li>
					{/each}
				</ol>
			{:else if visual.kind === 'table'}
				<table aria-label={frame.cue.title}>
					<thead>
						<tr>
							{#each visual.columns as column, i (i)}
								<th scope="col">{column}</th>
							{/each}
						</tr>
					</thead>
					<tbody>
						{#each visual.rows as row, i (i)}
							<tr>
								{#each row as cell, j (j)}
									{#if j === 0}<th scope="row">{cell}</th>{:else}<td>{cell}</td>{/if}
								{/each}
							</tr>
						{/each}
					</tbody>
				</table>
			{:else}
				{@const peak = Math.max(1, ...visual.bars.map(bar => bar.value))}
				<div class="chart">
					{#each visual.bars as bar, i (i)}
						<span>{bar.label}</span>
						<div class="bar" aria-hidden="true" style:width={100 * bar.value / peak + '%'}></div>
						<strong>{bar.value} {visual.unit}</strong>
					{/each}
				</div>
			{/if}
		</div>
	</article>
</div>

<style>
	.stage {
		container-type: inline-size;
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		overflow: hidden;
		font-variant-numeric: tabular-nums;
	}

	.full {
		display: grid;
		align-content: center;
		min-height: 100dvh;
		border: none;
	}

	article {
		display: grid;
		align-content: center;
		aspect-ratio: 16 / 9;
		width: 100%;
		box-sizing: border-box;
		padding: 6%;
		gap: var(--space-5);
		font-size: clamp(var(--text-sm), 3cqi, var(--text-3xl));
		overflow-wrap: anywhere;
	}

	h2 {
		margin: 0;
		font-size: clamp(var(--text-xl), 6cqi, calc(var(--text-display) * 2));
		line-height: var(--leading-tight);
		letter-spacing: var(--tracking-display);
		text-align: center;
	}

	svg {
		display: block;
		width: 100%;
		color: var(--accent);
	}

	ol {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		margin: var(--space-2) 0 0;
		padding: 0;
		text-align: center;
		list-style: none;
		font-weight: var(--weight-semibold);
	}

	table {
		width: 100%;
		border-collapse: collapse;
		text-align: end;
		table-layout: fixed;
	}

	th, td {
		padding: var(--space-1) var(--space-2);
		border-bottom: 1px solid var(--border-default);
	}

	th:first-child { text-align: start; }

	thead {
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}

	.chart {
		display: grid;
		align-items: center;
		grid-template-columns: auto 1fr auto;
		gap: var(--space-4);
	}

	.bar {
		height: var(--control-height);
		background: var(--accent);
		border: 1px solid var(--accent);
	}

	@media (prefers-reduced-motion: reduce) {
		article, .visual {
			opacity: 1 !important;
			translate: none !important;
		}
	}

	@media (forced-colors: active) {
		.stage, th, td, .bar { border-color: currentcolor; }
	}
</style>
