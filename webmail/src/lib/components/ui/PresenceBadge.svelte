<svelte:options runes={true} />

<script lang="ts">
	import { LOCAL_PRESENCE_META, resolveLocalPresence, type LocalPresence } from './presence';

	interface Props {
		presence: LocalPresence;
		size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl';
	}

	let { presence, size = 'md' }: Props = $props();

	const state = $derived(resolveLocalPresence({ presence }));
</script>

{#if state}
{@const meta = LOCAL_PRESENCE_META[state]}
<span
	class="avatar__presence {meta.className} avatar__presence--{size}"
	aria-hidden="true"
	data-presence={state}
>
	<svg viewBox="0 0 12 12" width="100%" height="100%" focusable="false" aria-hidden="true">
		{#if meta.glyph === 'check'}
			<circle cx="6" cy="6" r="5" fill="var(--presence-bg)" />
			<path
				d="M3.3 6.2 5.1 8 8.7 4"
				fill="none"
				stroke="var(--presence-fg)"
				stroke-width="1.6"
				stroke-linecap="round"
				stroke-linejoin="round"
			/>
		{:else if meta.glyph === 'busy'}
			<circle cx="6" cy="6" r="5" fill="var(--presence-bg)" />
		{:else if meta.glyph === 'dnd'}
			<circle cx="6" cy="6" r="5" fill="var(--presence-bg)" />
			<line
				x1="3.2"
				y1="6"
				x2="8.8"
				y2="6"
				stroke="var(--presence-fg)"
				stroke-width="1.8"
				stroke-linecap="round"
			/>
		{:else if meta.glyph === 'away'}
			<circle cx="6" cy="6" r="5" fill="var(--presence-bg)" />
			<path
				d="M6 3.2V6l2 1.4"
				fill="none"
				stroke="var(--presence-fg)"
				stroke-width="1.5"
				stroke-linecap="round"
				stroke-linejoin="round"
			/>
		{:else}
			<circle
				cx="6"
				cy="6"
				r="3.8"
				fill="var(--presence-fg)"
				stroke="var(--presence-bg)"
				stroke-width="2"
			/>
		{/if}
	</svg>
</span>
{/if}

<style>
	.avatar__presence {
		position: absolute;
		bottom: -1px;
		right: -1px;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		box-sizing: border-box;
		border-radius: var(--radius-full);
		background: var(--surface-card);
		border: 1px solid var(--surface-card);
		pointer-events: none;
		user-select: none;
	}
	.avatar__presence--xs {
		width: var(--presence-badge-sm);
		height: var(--presence-badge-sm);
	}
	.avatar__presence--sm,
	.avatar__presence--md {
		width: var(--space-3);
		height: var(--space-3);
	}
	.avatar__presence--lg {
		width: var(--presence-badge-lg);
		height: var(--presence-badge-lg);
	}
	.avatar__presence--xl {
		width: var(--space-4);
		height: var(--space-4);
	}
	.avatar__presence--available {
		--presence-bg: var(--success-solid);
		--presence-fg: var(--text-inverse);
	}
	.avatar__presence--busy {
		--presence-bg: var(--danger-solid);
		--presence-fg: var(--text-inverse);
	}
	.avatar__presence--dnd {
		--presence-bg: var(--danger-solid);
		--presence-fg: var(--text-inverse);
	}
	.avatar__presence--away {
		--presence-bg: var(--warning-solid);
		--presence-fg: var(--warning-fg-on-solid);
	}
	.avatar__presence--offline {
		--presence-bg: var(--border-strong);
		--presence-fg: var(--surface-card);
	}

	@media (forced-colors: active) {
		.avatar__presence {
			forced-color-adjust: none;
			background: Canvas;
			border-color: Canvas;
		}
		.avatar__presence--available,
		.avatar__presence--busy {
			--presence-bg: Highlight;
			--presence-fg: HighlightText;
		}
		.avatar__presence--dnd,
		.avatar__presence--away {
			--presence-bg: CanvasText;
			--presence-fg: Canvas;
		}
		.avatar__presence--offline {
			--presence-bg: GrayText;
			--presence-fg: Canvas;
		}
	}
</style>
