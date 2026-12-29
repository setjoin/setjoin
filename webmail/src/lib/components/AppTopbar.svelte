<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy, type Snippet } from 'svelte';
	import { IconButton } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import QuickCommandBar from './QuickCommandBar.svelte';
	import { t } from '$lib/i18n';
	import { COMMAND_PALETTE_SHORTCUT, formatShortcut, isApplePlatform } from '$lib/shortcuts/format';

	interface Props {
		title: string;
		showBurger?: boolean;
		onBurger?: () => void;
		onSearch?: (q: string) => void;
		searchPlaceholder?: string;
		onCommandPalette?: () => void;
		apple?: boolean;
		actions?: Snippet;
	}

	let {
		title,
		showBurger = false,
		onBurger,
		onSearch,
		searchPlaceholder,
		onCommandPalette,
		apple = isApplePlatform(),
		actions,
	}: Props = $props();

	let resolvedPlaceholder = $derived(searchPlaceholder ?? t('common.search'));
	let shortcutHint = $derived(formatShortcut(COMMAND_PALETTE_SHORTCUT, apple));
	let isFocused = $state(false);
	let debounceTimer: ReturnType<typeof setTimeout> | undefined;

	function handleInput(e: Event) {
		const value = (e.target as HTMLInputElement).value;
		if (debounceTimer !== undefined) {
			clearTimeout(debounceTimer);
		}
		debounceTimer = setTimeout(() => {
			debounceTimer = undefined;
			onSearch?.(value);
		}, 300);
	}

	onDestroy(() => {
		if (debounceTimer !== undefined) {
			clearTimeout(debounceTimer);
			debounceTimer = undefined;
		}
	});
</script>

<header class="sj-topbar">
	{#if showBurger}
		<span class="sj-burger-lg">
			<IconButton
				label={t('shell.menu')}
				size="md"
				variant="ghost"
				class="sj-burger-lg"
				data-tour="apps"
				aria-haspopup="dialog"
				onclick={(event) => {
					// Some touch browsers don't focus a button before dispatching click.
					event.currentTarget.focus({ preventScroll: true });
					onBurger?.();
				}}
			>
				<Icon name="Menu" size={18} strokeWidth={1.75} />
			</IconButton>
		</span>
	{/if}

	<span class="sj-topbar-title">{title}</span>

	{#if onSearch}
		<div class="sj-topbar-search">
			<div class="sj-topbar-search-icon" aria-hidden="true">
				<Icon name="Search" size={15} />
			</div>
			<input
				type="text"
				aria-label={resolvedPlaceholder}
				placeholder={resolvedPlaceholder}
				oninput={handleInput}
				onfocus={() => { isFocused = true; }}
				onblur={() => { isFocused = false; }}
				class="sj-topbar-search-input"
				class:sj-topbar-search-input--focused={isFocused}
			/>
		</div>
	{:else}
		<div class="sj-topbar-spacer"></div>
	{/if}

	{#if onCommandPalette}
		<button
			type="button"
			class="sj-topbar-command-pill"
			aria-haspopup="dialog"
			aria-label={t('command_palette.trigger_aria', { shortcut: shortcutHint })}
			onclick={onCommandPalette}
		>
			<Icon name="Search" size={14} strokeWidth={1.75} aria-hidden="true" />
			<span class="sj-topbar-command-label">{t('command_palette.trigger_label')}</span>
			<kbd class="sj-topbar-command-kbd">{shortcutHint}</kbd>
		</button>
		<QuickCommandBar />
	{/if}

	{#if actions}
		{@render actions()}
	{/if}
</header>

<style>
	.sj-topbar {
		height: var(--topbar-height);
		flex: none;
		display: flex;
		align-items: center;
		gap: var(--space-2); /* 8px */
		padding: 0 10px;
		border-bottom: 1px solid var(--border-default);
		background: var(--surface-card);
	}

	.sj-topbar-spacer {
		flex: 1;
	}

	.sj-topbar-title {
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		font-size: var(--text-md);
		font-weight: 600;
		padding: 0 2px;
		white-space: nowrap;
		color: var(--text-primary);
	}

	.sj-topbar-search {
		flex: 1 1 auto;
		min-width: 0;
		max-width: 560px;
		position: relative;
		margin-left: 4px;
	}

	.sj-topbar-search-icon {
		position: absolute;
		left: 9px;
		top: 8px;
		color: var(--text-tertiary);
		pointer-events: none;
		z-index: 1;
		display: flex;
		align-items: center;
	}

	.sj-topbar-search-input {
		width: 100%;
		/* 1px inset from default control height on each side to sit flush in the 52px topbar */
		height: calc(var(--control-height) - 2px);
		box-sizing: border-box;
		padding: 0 10px 0 30px;
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-default);
		background: var(--surface-sunken);
		color: var(--text-primary);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		outline: none;
	}

	.sj-topbar-search-input:focus-visible,
	.sj-topbar-search-input--focused {
		background: var(--surface-card);
		border-color: var(--accent);
		box-shadow: var(--focus-ring);
	}

	.sj-topbar-command-pill {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		height: calc(var(--control-height) - 2px);
		padding: 0 var(--space-3);
		border-radius: var(--radius-full);
		border: 1px solid var(--border-default);
		background: var(--surface-sunken);
		color: var(--text-caption);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		cursor: pointer;
		outline: none;
		white-space: nowrap;
		transition:
			background var(--duration-fast) var(--ease-out),
			border-color var(--duration-fast) var(--ease-out),
			color var(--duration-fast) var(--ease-out);
	}

	.sj-topbar-command-pill:hover {
		background: var(--surface-hover);
		border-color: var(--border-strong);
		color: var(--text-primary);
	}

	.sj-topbar-command-pill:focus-visible {
		outline: none;
		border-color: var(--accent);
		box-shadow: var(--focus-ring);
	}

	.sj-topbar-command-kbd {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		border: 1px solid var(--border-subtle);
		color: var(--text-caption);
		line-height: 1;
	}

	@media (max-width: 479px) {
		.sj-topbar-command-label,
		.sj-topbar-command-kbd {
			display: none;
		}
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-topbar-command-pill {
			min-width: 44px;
			min-height: 44px;
		}
	}
</style>
