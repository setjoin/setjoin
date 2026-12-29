<svelte:options runes={true} />

<script lang="ts" module>
	const categories = ['Subtle', 'Exciting', 'Dynamic', 'Morph'] as const;
	type Category = (typeof categories)[number];
	const horizontal = { l: 'Left', r: 'Right' };
	const directions = { ...horizontal, u: 'Up', d: 'Down' };
	const orientation = { horz: 'Horizontal', vert: 'Vertical' };

	// Family and variant keys follow presentation-format. Morph uses its own matching modes.
	function transitionOption(category: Category, label: string, path: string, variants: Record<string, string>) {
		return { category, label, path, variants };
	}

	const effects = {
		none: transitionOption('Subtle', 'None', 'M3 3l18 18M3 8v11h11M10 5h11v11', { none: 'None' }),
		fade: transitionOption('Subtle', 'Fade', 'M4 5v14M8 5v14M13 5v14M20 5v14', { smooth: 'Smooth', thruBlk: 'Through black' }),
		push: transitionOption('Subtle', 'Push', 'M3 5v14M7 12h14M13 6l-6 6 6 6', directions),
		wipe: transitionOption('Subtle', 'Wipe', 'M3 5h8v14H3zM15 5v14M20 5v14', directions),
		split: transitionOption('Subtle', 'Split', 'M12 4v16M9 12H2l4-4M2 12l4 4M15 12h7l-4-4M22 12l-4 4', {
			'horz-out': 'Horizontal out', 'horz-in': 'Horizontal in', 'vert-out': 'Vertical out', 'vert-in': 'Vertical in'
		}),
		cut: transitionOption('Subtle', 'Cut', 'M3 5h18v14H3zM12 5v14', { default: 'Direct', thruBlk: 'Through black' }),
		dissolve: transitionOption('Exciting', 'Dissolve', 'M4 5h7v14H4zM15 5h1M19 9h1M15 13h1M19 17h1', { default: 'Default' }),
		ripple: transitionOption('Exciting', 'Ripple', 'M12 3a9 9 0 1 0 .01 0M12 7a5 5 0 1 0 .01 0M12 12h.1', {
			center: 'Center', lu: 'Top left', ru: 'Top right', ld: 'Bottom left', rd: 'Bottom right'
		}),
		cube: transitionOption('Exciting', 'Cube', 'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10', directions),
		flip: transitionOption('Exciting', 'Flip', 'M12 2v20M9 5L3 8v8l6 3M15 5l6 3v8l-6 3', horizontal),
		doors: transitionOption('Exciting', 'Doors', 'M3 4l7 3v10l-7 3zM21 4l-7 3v10l7 3z', orientation),
		vortex: transitionOption('Exciting', 'Vortex', 'M12 12a2 2 0 1 0 2-2 4 4 0 1 0 4 4 7 7 0 1 0-7 7', directions),
		pan: transitionOption('Dynamic', 'Pan', 'M2 6h20v12H2zM6 12h12l-3-3M18 12l-3 3', directions),
		rotate: transitionOption('Dynamic', 'Rotate', 'M4 11a8 8 0 1 1 3 7M4 5v6h6', directions),
		orbit: transitionOption('Dynamic', 'Orbit', 'M12 5a7 7 0 1 0 .01 0M2 12a10 3 0 1 0 20 0 10 3 0 1 0-20 0', directions),
		window: transitionOption('Dynamic', 'Window', 'M3 4h18v16H3zM12 4v16M3 12h18', orientation),
		ferris: transitionOption('Dynamic', 'Ferris wheel', 'M12 3a8 8 0 1 0 .01 0M7 21l5-10 5 10M5 7l14 8M19 7L5 15', horizontal),
		conveyor: transitionOption('Dynamic', 'Conveyor', 'M3 5h7v9H3zM14 5h7v9h-7zM3 19h18', horizontal),
		morph: transitionOption('Morph', 'Morph', 'M3 4h10v10H3zM15 9a6 6 0 1 0 .01 0', {
			objects: 'Objects', words: 'Words', characters: 'Characters'
		})
	};

	type Effect = keyof typeof effects;
	const families = Object.keys(effects) as Effect[];

	export interface PptxTransition {
		effect: Effect;
		variant: string;
		durationMs: number;
		sound: 'none' | 'stopPrevious' | { relId: string };
		/** Null advances on click. Zero is an immediate automatic advance. */
		advanceAfterMs: number | null;
	}

	export interface TransitionChange {
		slideId: string | number;
		scope: 'slide' | 'all';
		transition: PptxTransition;
	}

	const initial: PptxTransition = {
		effect: 'none', variant: 'none', durationMs: 1000, sound: 'none', advanceAfterMs: null
	};
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { uniqueBindings } from './uniqueBindings';
	import { Button, Dialog, Input, Radio, Select } from '$lib/components/ui';

	let {
		slideId, value = initial, sounds = [], readOnly = false, revoked = false, onSave, onCancel
	}: {
		slideId: string | number;
		value?: PptxTransition | 'unknown';
		sounds?: readonly { relId: string; name: string }[];
		readOnly?: boolean;
		revoked?: boolean;
		onSave: (change: TransitionChange) => void | Promise<void>;
		onCancel?: () => void;
	} = $props();

	const uid = $props.id();
	let reducedMotion = $state(false);
	$effect(() => {
		const media = window.matchMedia?.('(prefers-reduced-motion: reduce)');
		if (!media) return;
		const refresh = () => { reducedMotion = media.matches; };
		refresh();
		media.addEventListener('change', refresh);
		return () => media.removeEventListener('change', refresh);
	});

	function soundValue(sound: PptxTransition['sound']) {
		return typeof sound === 'string' ? sound : 'play:' + sound.relId;
	}

	function draftOf(source: PptxTransition) {
		return {
			effect: source.effect,
			variant: source.variant,
			duration: String(source.durationMs / 1000),
			sound: soundValue(source.sound),
			auto: source.advanceAfterMs !== null,
			delay: String((source.advanceAfterMs ?? 5000) / 1000)
		};
	}

	const validSlide = $derived(typeof slideId === 'string' ? !!slideId && slideId === slideId.trim()
		: Number.isSafeInteger(slideId) && slideId > 0);
	const source = $derived(validSlide && value !== 'unknown' && value != null
		&& typeof value.effect === 'string' && Object.hasOwn(effects, value.effect)
		&& typeof value.variant === 'string' && Object.hasOwn(effects[value.effect].variants, value.variant)
		&& Number.isInteger(value.durationMs) && (value.advanceAfterMs === null || Number.isInteger(value.advanceAfterMs))
		&& (value.sound === 'none' || value.sound === 'stopPrevious' ||
			(typeof value.sound === 'object' && typeof value.sound?.relId === 'string')) ? value : null);
	const incoming = $derived(revoked || !source ? null : $state.snapshot(source));

	function sameTransition(a: PptxTransition | null, b: PptxTransition | null) {
		if (!a || !b) return a === b;
		return a.effect === b.effect && a.variant === b.variant && soundValue(a.sound) === soundValue(b.sound)
			&& Object.is(a.durationMs, b.durationMs) && Object.is(a.advanceAfterMs, b.advanceAfterMs);
	}

	function createEditor() {
		const saved = incoming ?? initial;
		return {
			id: slideId, locked: readOnly, revoked, incoming, saved,
			draft: draftOf(saved), category: effects[saved.effect].category,
			confirming: false, pending: null as PptxTransition | null, message: '', failed: false
		};
	}

	let editor = $state(createEditor());
	let prevKey = untrack(() => slideId);
	$effect.pre(() => {
		if (Object.is(prevKey, slideId) && editor.locked === readOnly && editor.revoked === revoked) {
			if (sameTransition(incoming, editor.incoming)) return;
			// A controlled parent can echo the transition before or after onSave resolves.
			if (incoming && editor.incoming &&
				(sameTransition(incoming, editor.pending) || sameTransition(incoming, editor.saved))) {
				editor.incoming = incoming;
				return;
			}
		}
		// A different slide, access mode or external transition owns its own async result.
		prevKey = slideId;
		editor = createEditor();
	});

	const draft = $derived(editor.draft);
	const selected = $derived(effects[draft.effect]);
	const busy = $derived(editor.pending !== null);
	const disabled = $derived(editor.locked || revoked || !source || busy);
	const variants = $derived(Object.entries(selected.variants).map(([value, label]) => ({ value, label })));
	const soundOptions = $derived([
		{ value: 'none', label: 'No sound' }, { value: 'stopPrevious', label: 'Stop previous sound' },
		...uniqueBindings(sounds, sound => sound.relId)
			.filter(sound => !/[\s\p{Cc}]/u.test(sound.relId))
			.map(sound => ({ value: 'play:' + sound.relId, label: sound.name }))
	]);

	function milliseconds(text: string) {
		if (!/^-?(?:\d+|\d*\.\d{1,3})$/.test(text)) return NaN;
		const seconds = Number(text);
		const ms = Math.round(seconds * 1000);
		if (ms / 1000 !== seconds) return NaN;
		return ms === 0 ? 0 : ms;
	}

	const duration = $derived(milliseconds(draft.duration));
	const delay = $derived(milliseconds(draft.delay));
	const durationError = $derived(duration >= 100 && duration <= 10000
		? '' : 'Enter a duration from 0.1 to 10.0 seconds with up to three decimal places.');
	const delayError = $derived(draft.auto && !(delay >= 0 && delay <= 86400000)
		? 'Enter a delay from 0 to 86,400 seconds with up to three decimal places.' : '');
	const soundError = $derived(soundOptions.some(option => option.value === draft.sound)
		? '' : 'This sound is unavailable. Choose another sound.');
	const error = $derived(durationError || delayError || soundError);
	const status = $derived.by(() => {
		if (revoked) return 'Access to this presentation was revoked.';
		if (!source) return 'This transition is unsupported and will be preserved.';
		if (readOnly) return 'This presentation is read-only.';
		if (busy) return 'Saving transition…';
		return error || editor.message || selected.label + ' selected.';
	});

	function edit(changes: Partial<typeof draft>) {
		if (disabled || editor.confirming) return;
		Object.assign(draft, changes);
		editor.message = '';
		editor.failed = false;
	}

	function choose(family: Effect) {
		if (family === draft.effect) return;
		edit({ effect: family, variant: Object.keys(effects[family].variants)[0] });
	}

	function navigate(event: KeyboardEvent, index: number) {
		if (disabled || editor.confirming || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		const last = categories.length - 1;
		switch (event.key) {
			case 'ArrowLeft': index = index === 0 ? last : index - 1; break;
			case 'ArrowRight': index = index === last ? 0 : index + 1; break;
			case 'Home': index = 0; break;
			case 'End': index = last; break;
			default: return;
		}
		event.preventDefault();
		editor.category = categories[index];
		document.getElementById(uid + '-tab-' + index)?.focus();
	}

	function cancel() {
		if (busy || editor.confirming) return;
		editor.draft = draftOf(editor.saved);
		editor.category = effects[editor.saved.effect].category;
		editor.message = '';
		editor.failed = false;
		onCancel?.();
	}

	async function save(scope: TransitionChange['scope']) {
		if (disabled || error || editor.confirming !== (scope === 'all')) return;
		const current = editor;
		const transition: PptxTransition = {
			effect: draft.effect, variant: draft.variant, durationMs: duration,
			sound: draft.sound === 'none' || draft.sound === 'stopPrevious'
				? draft.sound : { relId: draft.sound.slice('play:'.length) },
			advanceAfterMs: draft.auto ? delay : null
		};
		current.confirming = false;
		current.pending = transition;
		current.failed = false;
		try {
			await onSave({ slideId: current.id, scope, transition });
			current.saved = transition;
			current.message = scope === 'all' ? 'Transition applied to all slides.' : 'Transition saved.';
		} catch {
			current.failed = true;
			current.message = 'Could not save the transition. Try again.';
		} finally {
			current.pending = null;
		}
	}
</script>

<section aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">Slide transition</h2>
		{#if !revoked && source}<strong>{selected.label}</strong>{/if}
	</header>
	{#if !revoked && source}
		<div role="tablist" aria-label="Transition categories">
			{#each categories as category, i (category)}
				<button type="button" role="tab" id="{uid}-tab-{i}" aria-controls="{uid}-panel-{i}"
					aria-selected={editor.category === category} tabindex={editor.category === category ? 0 : -1}
					{disabled} onclick={disabled ? undefined : () => { editor.category = category; }}
					onkeydown={event => navigate(event, i)}>{category}</button>
			{/each}
		</div>
		{#each categories as category, i (category)}
			<div role="tabpanel" id="{uid}-panel-{i}" aria-labelledby="{uid}-tab-{i}" hidden={editor.category !== category}>
				{#each families.filter(key => effects[key].category === category) as family (family)}
					<button type="button" aria-pressed={draft.effect === family} {disabled}
						onclick={disabled ? undefined : () => choose(family)}>
						<svg aria-hidden="true" width="24" height="24" viewBox="0 0 24 24" fill="none"
							stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
							<path d={effects[family].path} />
						</svg>
						{effects[family].label}
					</button>
				{/each}
			</div>
		{/each}
		{#if variants.length > 1}
			<Select label={selected.label + (selected.variants.l ? ' direction' : ' variant')}
				options={variants} value={draft.variant} {disabled} onchange={e => edit({ variant: e.currentTarget.value })} />
		{/if}

		<div class="timing">
			<label for="{uid}-duration">Duration (seconds)</label>
			<div class="duration">
				<input type="range" aria-label="Adjust duration" min="0.1" max="10" step="0.001"
					value={durationError ? 0.1 : duration / 1000} {disabled}
					aria-valuetext={durationError ? undefined : duration / 1000 + ' seconds'}
					oninput={e => edit({ duration: e.currentTarget.value })} />
				<Input id="{uid}-duration" type="number" min="0.1" max="10" step="0.001" required
					value={draft.duration} {disabled} aria-invalid={!!durationError}
					aria-describedby={durationError ? uid + '-status' : undefined}
					oninput={e => edit({ duration: e.currentTarget.value })} />
			</div>
		</div>
		<Select label="Sound" options={soundOptions} value={draft.sound} {disabled}
			aria-invalid={!!soundError} aria-describedby={soundError ? uid + '-status' : undefined}
			onchange={e => edit({ sound: e.currentTarget.value })} />
		<fieldset>
			<legend>Advance slide</legend>
			<div class="triggers">
				<Radio name="{uid}-advance" label="On click" value="click" checked={!draft.auto} {disabled}
					onchange={() => edit({ auto: false })} />
				<Radio name="{uid}-advance" label="Automatically after" value="auto" checked={draft.auto} {disabled}
					onchange={() => edit({ auto: true })} />
			</div>
			{#if draft.auto}
				<Input label="Delay (seconds)" type="number" min="0" max="86400" step="0.001" required
					value={draft.delay} {disabled} error={delayError} oninput={e => edit({ delay: e.currentTarget.value })} />
			{/if}
		</fieldset>
		{#if reducedMotion}
			<p>Reduced motion is on. Transition samples stay still. Saved timings are unchanged.</p>
		{/if}
	{/if}
	<p role="status" aria-live="polite" aria-atomic="true" id="{uid}-status"
		class:error={!disabled && (!!error || editor.failed)}>{status}</p>
	<footer>
		{#if onCancel || !disabled || busy}
			<Button variant="ghost" disabled={busy} onclick={cancel}>{disabled && !busy ? 'Close' : 'Cancel'}</Button>
		{/if}
		{#if !revoked && source}
			<Button variant="secondary" disabled={disabled || !!error} aria-haspopup="dialog"
				onclick={() => { editor.confirming = true; }}>Apply to all</Button>
			<Button disabled={disabled || !!error} onclick={() => void save('slide')}>Save</Button>
		{/if}
	</footer>
</section>

<Dialog open={editor.confirming && !disabled} title="Apply to all slides?" onClose={() => { editor.confirming = false; }}>
	<p>This will replace the transition, sound and advance settings on every slide with the current {selected.label} settings.</p>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => { editor.confirming = false; }}>Cancel</Button>
		<Button disabled={!!error} onclick={() => void save('all')}>Apply to all slides</Button>
	{/snippet}
</Dialog>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		font: var(--text-sm) var(--font-sans);
	}
	header, footer, .triggers, [role='tablist'] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	header { justify-content: space-between; }
	h2, p, fieldset { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	strong, [role='tab'][aria-selected='true'] { color: var(--text-accent); }
	[role='tablist'] { gap: 0; border-bottom: 1px solid var(--border-default); }
	button {
		min-height: var(--tab-height);
		color: var(--text-secondary);
		background: transparent;
		font: inherit;
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	[role='tab'] { flex: auto; padding: 0 var(--space-1); border-radius: 0; }
	[role='tab'][aria-selected='true'] { border-bottom: var(--space-0-5) solid var(--accent); }
	[role='tabpanel']:not([hidden]) {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 6em), 1fr));
		gap: var(--space-2);
	}
	[aria-pressed] {
		display: grid;
		justify-items: center;
		gap: var(--space-1);
		padding: var(--space-2) var(--space-1);
		border-color: var(--border-default);
	}
	[aria-pressed='true'] {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-color: var(--accent);
		font-weight: var(--weight-semibold);
	}
	button:enabled:hover { background: var(--surface-hover); }
	button:enabled:active { background: var(--surface-pressed); }
	button:disabled, input:disabled { color: var(--text-disabled); cursor: not-allowed; }
	button:focus-visible, input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.timing, fieldset { padding: 0; border: 0; min-width: 0; }
	.timing, .duration { display: grid; gap: var(--field-stack-gap); }
	.duration { grid-template-columns: 1fr 7em; align-items: center; gap: var(--space-3); }
	input { width: 100%; min-width: 0; margin: 0; accent-color: var(--accent); }
	label, legend { font-weight: var(--weight-medium); padding: 0; }
	.triggers { min-height: var(--control-height); column-gap: var(--space-4); }
	p { color: var(--text-secondary); line-height: var(--leading-normal); }
	.error { color: var(--danger-fg); }
	footer { justify-content: flex-end; padding-top: var(--space-3); border-top: 1px solid var(--border-subtle); }

	@media (pointer: coarse), (max-width: 767px) {
		button, input, .triggers :global(label) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		button { border-color: ButtonBorder; }
		button[aria-selected='true'], button[aria-pressed='true'] { border-color: Highlight; }
		button:disabled { color: GrayText; border-color: GrayText; }
		button:focus-visible, input:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
