<svelte:options runes={true} />

<script module lang="ts">
	const effects = {
		entrance: 'Entrance',
		emphasis: 'Emphasis',
		exit: 'Exit',
		'motion-path': 'Motion path',
	};
	const triggers = {
		'on-click': 'On click',
		'with-previous': 'With previous',
		'after-previous': 'After previous',
	};

	export interface AnimationStep {
		targetId: number;
		effect: keyof typeof effects;
		trigger: keyof typeof triggers;
		durationMs: number;
		delayMs: number;
	}

	// Bounds from presentation-format's slide-local AnimationTimeline.
	const maxSteps = 256;
	const timing = [
		{ key: 'durationMs', label: 'Duration', min: 1, max: 600_000 },
		{ key: 'delayMs', label: 'Delay', min: 0, max: 3_600_000 },
	] as const;

	function validTime(value: number, field: typeof timing[number]) {
		return Number.isInteger(value) && value >= field.min && value <= field.max;
	}

	function readTime(input: HTMLInputElement) {
		const value = input.valueAsNumber;
		if (!Number.isInteger(value)) return value;
		// A fractional millisecond can round to an integer during number conversion.
		const [mantissa, exponent = '0'] = input.value.split(/e/i);
		const [whole, fraction = ''] = mantissa.split('.');
		const places = fraction.length - Number(exponent);
		return places > 0 && /[1-9]/.test((whole + fraction).slice(-places)) ? NaN : value;
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { uniqueBindings } from './uniqueBindings';

	let {
		steps,
		targets,
		readOnly = false,
		revoked = false,
		onChange,
	}: {
		steps: readonly AnimationStep[];
		targets: readonly { id: number; label: string }[];
		readOnly?: boolean;
		revoked?: boolean;
		onChange?: (steps: AnimationStep[]) => void;
	} = $props();

	const uid = $props.id();
	const locked = $derived(readOnly || revoked || !onChange);
	const objects = $derived(uniqueBindings(
		targets.filter(t => Number.isInteger(t.id) && t.id > 0 && t.id <= 0xffffffff), t => String(t.id)
	));
	let targetId = $derived(objects[0]?.id);
	// A replacement snapshot or permission change discards uncommitted input.
	let rows: readonly AnimationStep[] = $derived(revoked ? [] : locked ? steps : steps.slice());
	let selection = $state(0);
	const index = $derived(Math.min(selection, rows.length - 1));
	const current = $derived(rows[index]);
	let list = $state<HTMLOListElement>();
	let addButton = $state<HTMLButtonElement>();
	let message = $state('');

	function objectLabel(step: AnimationStep) {
		const target = objects.find(t => t.id === step.targetId);
		if (!target) return 'Missing object';
		return target.label.trim() || `Object ${target.id}`;
	}

	function valid(step: AnimationStep) {
		return objects.some(t => t.id === step.targetId)
			&& typeof step.effect === 'string' && Object.hasOwn(effects, step.effect)
			&& typeof step.trigger === 'string' && Object.hasOwn(triggers, step.trigger)
			&& timing.every(field => validTime(step[field.key], field));
	}

	const invalid = $derived(rows.length > maxSteps || rows.some(step => !valid(step)));

	function update(next: AnimationStep[]) {
		if (locked || previewing) return;
		rows = next;
		message = '';
		if (!invalid) onChange?.(next.map(step => ({ ...step })));
	}

	function edit(change: Partial<AnimationStep>) {
		if (!current) return;
		const next = rows.slice();
		next[index] = { ...current, ...change };
		update(next);
	}

	async function select(position: number) {
		selection = Math.max(0, Math.min(position, rows.length - 1));
		await tick();
		if (rows.length) list?.querySelectorAll('button')[index]?.focus();
		else addButton?.focus();
	}

	function add() {
		if (disabled || invalid || rows.length >= maxSteps || !objects.some(t => t.id === targetId)) return;
		update([...rows, { targetId, effect: 'entrance', trigger: 'on-click', durationMs: 500, delayMs: 0 }]);
		void select(rows.length - 1);
		message = `Added step ${rows.length}.`;
	}

	function move(offset: number) {
		const to = index + offset;
		if (disabled || invalid || !current || to < 0 || to >= rows.length) return;
		const next = rows.slice();
		next.splice(index, 1);
		next.splice(to, 0, current);
		update(next);
		void select(to);
		message = `Moved to step ${to + 1} of ${rows.length}.`;
	}

	function remove() {
		if (disabled || !current) return;
		const removed = index;
		update(rows.filter((_, i) => i !== removed));
		void select(removed);
		message = `Deleted step ${removed + 1}.`;
	}

	function navigate(event: KeyboardEvent, position: number) {
		const { key } = event;
		if (key === 'Escape') {
			escapePreview(event);
		} else if (key === 'Home' || key === 'End') {
			event.preventDefault();
			void select(key === 'Home' ? 0 : rows.length - 1);
		} else if (key === 'ArrowUp' || key === 'ArrowDown') {
			event.preventDefault();
			const offset = key === 'ArrowUp' ? -1 : 1;
			if (event.altKey) move(offset);
			else void select(position + offset);
		}
	}

	// Preview starts the first click group. Each later click advances one group.
	let group = $state.raw<{ rows: readonly AnimationStep[]; first: number } | null>(null);
	let waiting = $state<number | null>(null);
	let playing = $state<number[]>([]);
	const previewing = $derived(group !== null);
	const disabled = $derived(locked || previewing);
	let previewButton = $state<HTMLButtonElement>();
	const playingLabels = $derived(playing.filter(i => rows[i]).map(i => `${i + 1}. ${objectLabel(rows[i])}`));

	function stop(text: string) {
		group = null;
		waiting = null;
		playing = [];
		message = text;
	}

	function preview() {
		if (revoked || invalid || !rows.length) return;
		if (previewing) stop('Preview stopped.');
		else group = { rows, first: 0 };
	}

	function escapePreview(event: KeyboardEvent) {
		if (!previewing || event.key !== 'Escape') return;
		event.preventDefault();
		event.stopPropagation();
		stop('Preview stopped.');
		previewButton?.focus();
	}

	$effect(() => {
		if (group === null) return;
		if (invalid || rows !== group.rows) {
			stop('');
			return;
		}
		const spans: { position: number; start: number; end: number }[] = [];
		let start = 0;
		let end = 0;
		let next = group.first;
		while (next < rows.length) {
			const step = rows[next];
			if (next > group.first && step.trigger === 'on-click') break;
			start = (step.trigger === 'after-previous' ? end : start) + step.delayMs;
			end = start + step.durationMs;
			spans.push({ position: next++, start, end });
		}

		waiting = null;
		const boundaries = spans.flatMap(span => [span.start, span.end]);
		const finish = Math.max(...boundaries);
		function show(at: number) {
			playing = spans.filter(s => s.start <= at && at < s.end).map(s => s.position);
			if (at === finish) {
				if (next === rows.length) stop('Preview complete.');
				else waiting = next;
			}
		}
		show(0);
		const timers = boundaries.filter((at, i) => at > 0 && boundaries.indexOf(at) === i)
			.map(at => setTimeout(() => show(at), at));
		return () => timers.forEach(timer => clearTimeout(timer));
	});
</script>

<section aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">Animation timeline</h2>
		{#if !revoked}
			<button class="btn btn--secondary" type="button" bind:this={previewButton}
				disabled={invalid || !rows.length} onclick={preview} onkeydown={escapePreview}>
				{previewing ? 'Stop preview' : 'Preview sequence'}
			</button>
		{/if}
	</header>
	<p role="status" aria-live="polite" aria-atomic="true">
		{#if revoked}
			Access revoked.
		{:else if waiting !== null}
			Waiting for a click at step {waiting + 1}.
		{:else if previewing}
			{playingLabels.length ? 'Playing ' + playingLabels.join(', ') : 'Preview delayed.'}
		{:else if invalid}
			Correct the marked steps to apply changes and preview.
		{:else if locked}
			Read only. {message}
		{:else if message}
			{message}
		{:else if rows.length}
			Use the arrow keys to select a step. Hold Alt to move it.
		{/if}
	</p>
	{#if !revoked}
		{#if waiting !== null}
			<button type="button" class="btn btn--secondary" onkeydown={escapePreview} onclick={() => {
				if (waiting !== null) group = { rows, first: waiting };
				previewButton?.focus();
			}}>Next click</button>
		{/if}
		<div class="add">
			<label class="sj-filter-field" for="{uid}-target">Target object
				<select class="input" id="{uid}-target" disabled={disabled || !objects.length} bind:value={targetId}>
					{#each objects as target (target.id)}
						<option value={target.id}>{target.label.trim() || `Object ${target.id}`}</option>
					{/each}
				</select>
			</label>
			<button class="btn btn--primary" type="button" bind:this={addButton} onclick={add}
				disabled={disabled || invalid || !objects.length || rows.length >= maxSteps}>Add animation</button>
		</div>
		{#if rows.length >= maxSteps}
			<p>Each slide can have up to {maxSteps} steps.</p>
		{:else if !objects.length}
			<p>Add an object to the slide to animate it.</p>
		{:else if !rows.length}
			<p>No animations on this slide.</p>
		{/if}
		{#if rows.length}
			<ol aria-label="Animation steps" bind:this={list}>
				{#each rows as step, i (i)}
					<li>
						<button type="button" class="step" aria-pressed={i === index}
							tabindex={i === index ? 0 : -1} aria-controls="{uid}-editor"
							aria-current={playing.includes(i) ? 'step' : undefined}
							onclick={() => selection = i} onkeydown={(event) => navigate(event, i)}>
							<span class="number">{i + 1}</span>
							<span>
								<strong>{objectLabel(step)}</strong>
								<span class="summary">{effects[step.effect]} · {triggers[step.trigger]}</span>
							</span>
							{#if !valid(step)}
								<span class="error">Check step</span>
							{:else if playing.includes(i)}
								<strong>Playing</strong>
							{:else}
								<span class="time">{step.durationMs} ms{step.delayMs ? ` (+${step.delayMs} ms)` : ''}</span>
							{/if}
						</button>
					</li>
				{/each}
			</ol>
		{/if}
		{#if current}
			<fieldset id="{uid}-editor" disabled={disabled}>
				<legend>Step {index + 1} · {objectLabel(current)}</legend>
				<div class="actions">
					<button class="btn btn--secondary" type="button" disabled={disabled || invalid || index === 0}
						onclick={() => move(-1)}>Move up</button>
					<button class="btn btn--secondary" type="button" disabled={disabled || invalid || index === rows.length - 1}
						onclick={() => move(1)}>Move down</button>
					<button class="btn btn-ghost-danger" type="button" disabled={disabled} onclick={remove}>Delete step</button>
				</div>
				<div class="fields">
					<label class="sj-filter-field" for="{uid}-effect">Effect category
						<select class="input" id="{uid}-effect" value={current.effect} disabled={disabled}
							onchange={event => edit({ effect: event.currentTarget.value as AnimationStep['effect'] })}>
							{#each Object.entries(effects) as [value, label] (value)}
								<option {value}>{label}</option>
							{/each}
						</select>
					</label>
					<label class="sj-filter-field" for="{uid}-trigger">Trigger
						<select class="input" id="{uid}-trigger" value={current.trigger} disabled={disabled}
							onchange={event => edit({ trigger: event.currentTarget.value as AnimationStep['trigger'] })}>
							{#each Object.entries(triggers) as [value, label] (value)}
								<option {value}>{label}</option>
							{/each}
						</select>
					</label>
					{#each timing as field (field.key)}
						{@const error = !validTime(current[field.key], field)}
						<div>
							<label class="sj-filter-field" for="{uid}-{field.key}">{field.label} (ms)
								<input type="number" class="input" id="{uid}-{field.key}" disabled={disabled}
									min={field.min} max={field.max} step="1" required
									value={Number.isNaN(current[field.key]) ? '' : current[field.key]}
									aria-invalid={error} aria-describedby={error ? `${uid}-${field.key}-error` : undefined}
									oninput={event => edit({ [field.key]: readTime(event.currentTarget) })} />
							</label>
							{#if error}
								<span class="error" id="{uid}-{field.key}-error" role="alert">
									Enter a whole number from {field.min} to {field.max} ms.
								</span>
							{/if}
						</div>
					{/each}
				</div>
			</fieldset>
		{/if}
	{/if}
</section>

<style>
	section, fieldset, ol {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	section {
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		overflow-wrap: anywhere;
	}
	header, .actions, .add { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }
	header { justify-content: space-between; }
	h2 { font-size: var(--text-lg); }
	p { color: var(--text-secondary); font-size: var(--text-sm); }
	.add { align-items: end; }
	.add label { flex: 1 1 var(--space-16); }
	ol { list-style: none; gap: var(--space-1); max-height: 40vh; overflow: auto; padding: var(--space-1); }
	.step {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr) auto;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		padding: var(--list-item-py) var(--space-2);
		text-align: start;
		font: inherit;
		color: inherit;
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	.step:hover { background: var(--surface-hover); }
	.step:active { background: var(--surface-active); }
	.step[aria-pressed="true"] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
	}
	.step:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	.number, .time { font-variant-numeric: tabular-nums; }
	.number { font-weight: var(--weight-semibold); }
	.summary { display: block; }
	.time { max-width: 12ch; text-align: end; }
	fieldset { border: 0; border-top: 1px solid var(--border-default); padding-top: var(--space-2); }
	legend { font-weight: var(--weight-semibold); padding-right: var(--space-2); }
	.fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); }
	.input { width: 100%; }
	.input:disabled, button:disabled { cursor: not-allowed; color: var(--text-disabled); }
	.error { color: var(--danger-fg); }
	[aria-invalid="true"] { border-color: var(--danger-fg); }

	@media (pointer: coarse), (max-width: 767px) {
		.input, .step { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		section, .step, .input { border-color: ButtonBorder; }
		.step[aria-pressed="true"] { border-color: Highlight; color: Highlight; }
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		.input:disabled, button:disabled { color: GrayText; border-color: GrayText; }
	}
</style>
