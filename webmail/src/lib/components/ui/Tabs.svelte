<!-- webmail/src/lib/components/ui/Tabs.svelte -->
<svelte:options runes={true} />

<script lang="ts" module>
	export interface TabItem {
		id: string;
		label: string;
		/** Mono count pill. Rendered for any number, including 0; omitted when undefined/null. */
		count?: number | null;
	}
</script>

<script lang="ts">
	interface Props {
		items: TabItem[];
		/** id of the active tab. */
		active: string;
		disabled?: boolean;
		onChange?: (id: string) => void;
	}

	let { items, active, disabled = false, onChange }: Props = $props();
	let buttons = $state<HTMLButtonElement[]>([]);
	let focusedId = $state<string>();
	const tabStop = $derived.by(() => {
		if (!disabled && items.some((item) => item.id === focusedId)) return focusedId;
		return items.find((item) => item.id === active)?.id ?? items[0]?.id;
	});

	function handleKeydown(e: KeyboardEvent, index: number) {
		if (disabled || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (e.altKey || e.ctrlKey || e.metaKey) return;
		let next: number;
		if (e.key === 'ArrowRight') next = (index + 1) % items.length;
		else if (e.key === 'ArrowLeft') next = (index + items.length - 1) % items.length;
		else if (e.key === 'Home') next = 0;
		else if (e.key === 'End') next = items.length - 1;
		else return;
		e.preventDefault();
		buttons[next]?.focus();
	}
</script>

<div class="tabs" role="tablist">
	{#each items as item, i (item.id)}
		<button
			bind:this={buttons[i]}
			type="button"
			role="tab"
			aria-selected={active === item.id}
			tabindex={tabStop === item.id ? 0 : -1}
			disabled={disabled && active !== item.id}
			class="tab"
			class:tab--active={active === item.id}
			onfocus={() => { focusedId = item.id; }}
			onblur={() => { focusedId = undefined; }}
			onkeydown={(e) => handleKeydown(e, i)}
			onclick={() => { if (!disabled) onChange?.(item.id); }}
		>
			{item.label}
			{#if item.count != null}
				<span class="tab__count">{item.count}</span>
			{/if}
		</button>
	{/each}
</div>

<style>
	.tabs {
		display: flex;
		/* Wrap narrow viewports (e.g. the five identity tabs at 320px) instead of
		   overflowing. Wrapping keeps the tablist in one accessible flow and
		   avoids clipping focus-ring shadows with an overflow container. */
		flex-wrap: wrap;
		gap: var(--space-0-5);
		border-bottom: 1px solid var(--border-default);
		font-family: var(--font-sans);
	}
	.tab {
		position: relative;
		height: var(--tab-height);
		padding: 0 var(--space-3);
		display: inline-flex;
		align-items: center;
		gap: calc(var(--space-1) + var(--space-0-5));
		background: transparent;
		border: none;
		cursor: pointer;
		font-family: inherit;
		font-size: var(--text-sm); /* 13px */
		font-weight: var(--weight-medium); /* 500 */
		color: var(--text-secondary);
		border-radius: var(--radius-sm) var(--radius-sm) 0 0; /* 4px 4px 0 0 */
		white-space: nowrap;
		transition:
			color var(--duration-fast) var(--ease-out),
			background var(--duration-fast) var(--ease-out); /* 120ms cubic-bezier(0.2, 0, 0, 1) */
	}
	.tab:hover {
		color: var(--text-primary);
		background: var(--surface-hover);
	}
	.tab:active {
		color: var(--text-primary);
		background: var(--surface-pressed);
	}
	.tab:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.tab:disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}
	.tab--active {
		color: var(--text-accent);
	}
	.tab--active:hover {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected-hover);
	}
	.tab--active:active {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected-active);
	}
	.tab--active::after {
		content: '';
		position: absolute;
		left: 0;
		right: 0;
		bottom: -1px; /* overlaps the tablist hairline */
		height: var(--space-0-5);
		background: var(--accent);
	}
	.tab__count {
		font-size: var(--text-2xs); /* 11px */
		font-family: var(--font-mono);
		color: var(--text-caption);
		background: var(--surface-sunken);
		border-radius: var(--radius-full); /* 999px */
		padding: 1px calc(var(--space-1) + var(--space-0-5));
	}
	.tab--active .tab__count {
		color: var(--accent-fg-on-subtle);
		background: var(--accent-subtle);
	}

	@media (forced-colors: active) {
		.tabs {
			border-bottom-color: ButtonBorder;
		}
		.tab {
			color: CanvasText;
		}
		.tab:hover {
			color: Highlight;
		}
		.tab:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.tab:disabled {
			color: GrayText;
		}
		.tab--active {
			color: Highlight;
		}
		.tab--active::after {
			forced-color-adjust: none;
			background: Highlight;
		}
		.tab__count {
			border: 1px solid ButtonBorder;
			background: Canvas;
			color: CanvasText;
		}
		.tab--active .tab__count {
			border-color: Highlight;
			color: Highlight;
		}
	}
</style>
