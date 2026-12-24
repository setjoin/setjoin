<!--
	Switch — setjoin's hot-toggle control for feature flags and settings.
	Switches apply instantly; never pair with a Save button.
	32x18 track, 14px thumb, duration-base motion.
-->
<script lang="ts">
	interface Props {
		/** Checked state; bindable. */
		checked?: boolean;
		disabled?: boolean;
		label?: string;
		/** Accessible name when the visible context is provided by a table row. */
		'aria-label'?: string;
		/** External description IDs wired to the switch input (e.g. a visible reason or consequence paragraph). */
		'aria-describedby'?: string;
		/** Secondary line under the label (e.g. resource impact). */
		description?: string;
		id?: string;
		class?: string;
		onchange?: (e: Event & { currentTarget: EventTarget & HTMLInputElement }) => void;
	}

	let {
		checked = $bindable(false),
		disabled = false,
		label,
		'aria-label': ariaLabel,
		'aria-describedby': ariaDescribedBy,
		description,
		id,
		class: className = '',
		onchange
	}: Props = $props();

	const uid = $props.id();
	const inputId = $derived(id ?? `sj-switch-${uid}`);
	let inputEl: HTMLInputElement | undefined = $state();

	// Keep the native checked property in step with the (possibly reverted)
	// bound value; setting the aria attribute alone would leave a controlled
	// toggle visually on after a failed parent mutation.
	$effect(() => {
		if (inputEl) inputEl.checked = checked;
	});

	function handleChange(e: Event & { currentTarget: EventTarget & HTMLInputElement }) {
		checked = e.currentTarget.checked;
		onchange?.(e);
	}

	function handleClick(e: MouseEvent) {
		if (disabled) e.preventDefault();
	}
</script>

<label
	class="sj-switch {className}"
	class:sj-switch--on={checked}
	class:sj-switch--disabled={disabled}
	for={inputId}
>
	<input
		bind:this={inputEl}
		id={inputId}
		type="checkbox"
		role="switch"
		aria-checked={checked}
		aria-label={ariaLabel}
		aria-describedby={ariaDescribedBy}
		{checked}
		{disabled}
		onclick={handleClick}
		onchange={disabled ? undefined : handleChange}
	/>
	<span class="sj-switch__track" aria-hidden="true"><span class="sj-switch__thumb"></span></span>
	{#if label}
		<span class="sj-switch__text">
			<span>{label}</span>
			{#if description}<span class="sj-switch__desc">{description}</span>{/if}
		</span>
	{/if}
</label>

<style>
	.sj-switch {
		display: inline-flex;
		align-items: center;
		min-width: 0;
		max-width: 100%;
		position: relative;
		gap: var(--space-2);
		cursor: pointer;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		user-select: none;
	}
	.sj-switch--disabled {
		opacity: 0.5;
		cursor: not-allowed;
	}
	.sj-switch input {
		position: absolute;
		opacity: 0;
		width: var(--switch-track-width);
		height: var(--switch-track-height);
		margin: 0;
		cursor: inherit;
		z-index: 1;
	}
	.sj-switch__track {
		width: var(--switch-track-width);
		height: var(--switch-track-height);
		flex: none;
		border-radius: var(--radius-full);
		background: var(--control-track);
		position: relative;
		transition: background var(--duration-base) var(--ease-out);
	}
	.sj-switch__thumb {
		position: absolute;
		top: var(--switch-thumb-inset);
		left: var(--switch-thumb-inset);
		width: var(--switch-thumb-size);
		height: var(--switch-thumb-size);
		border-radius: var(--radius-full);
		background: var(--text-inverse);
		box-shadow: var(--shadow-xs);
		transition: transform var(--duration-base) var(--ease-out);
	}
	.sj-switch:hover:not(.sj-switch--disabled, .sj-switch--on) .sj-switch__track {
		background: var(--control-track-hover);
	}
	.sj-switch:active:not(.sj-switch--disabled, .sj-switch--on) .sj-switch__track {
		background: var(--control-track-active);
	}
	.sj-switch--on .sj-switch__track {
		background: var(--accent);
	}
	.sj-switch--on:hover:not(.sj-switch--disabled) .sj-switch__track {
		background: var(--accent-solid-hover);
	}
	.sj-switch--on:active:not(.sj-switch--disabled) .sj-switch__track {
		background: var(--accent-solid-active);
	}
	.sj-switch--on .sj-switch__thumb {
		transform: translateX(var(--switch-thumb-size));
	}
	.sj-switch input:focus-visible + .sj-switch__track {
		box-shadow: var(--focus-ring);
	}
	.sj-switch__text {
		display: inline-flex;
		flex-direction: column;
		min-width: 0;
		gap: 1px;
		overflow-wrap: anywhere;
	}
	.sj-switch__desc {
		color: var(--text-caption);
		font-size: var(--text-sm);
	}

	@media (forced-colors: active) {
		.sj-switch__track {
			forced-color-adjust: none;
			background: Canvas;
			border: 1px solid ButtonBorder;
		}
		.sj-switch__thumb {
			forced-color-adjust: none;
			background: ButtonText;
		}
		.sj-switch--on .sj-switch__track {
			background: Highlight;
			border-color: Highlight;
		}
		.sj-switch--on .sj-switch__thumb {
			background: HighlightText;
		}
		.sj-switch input:focus-visible + .sj-switch__track {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.sj-switch--disabled {
			opacity: 1;
			color: GrayText;
		}
		.sj-switch--disabled .sj-switch__track {
			background: Canvas;
			border-color: GrayText;
		}
		.sj-switch--disabled .sj-switch__thumb {
			background: GrayText;
		}
		.sj-switch__desc {
			color: CanvasText;
		}
	}
</style>
