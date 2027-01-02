<svelte:options runes={true} />

<script module lang="ts">
	const types = ['bar', 'column', 'line', 'area', 'pie', 'scatter'] as const;
	const positions = ['right', 'bottom', 'left', 'top', 'hidden'] as const;

	export interface XlsxChartSeries {
		label: string;
		range: string;
		/** Omit to use one-based point numbers as categories or scatter X values. */
		categories?: string;
		visible: boolean;
	}

	export interface XlsxChartConfig {
		type: typeof types[number];
		title: string;
		subtitle: string;
		legend: typeof positions[number];
		series: XlsxChartSeries[];
		/** Null selects automatic value-axis bounds. */
		axis: { min: number; max: number } | null;
	}

	const maxSeries = 64;
	const maxPoints = 32_768;
	const previewLimit = 24;
	const encoder = new TextEncoder();

	// ChartRange::parse accepts qualified, ascending, one-dimensional A1 references.
	function rangeLength(text: string): number {
		if (encoder.encode(text).length > 512) return 0;
		const parts = /^(?:'((?:[^']|'')+)'|([\p{L}\p{N}_.]+))!(.+)$/u.exec(text);
		if (!parts) return 0;
		const sheet = parts[1]?.replaceAll("''", "'") ?? parts[2];
		if (!sheet.trim() || [...sheet].length > 31 || /^'|'$|[:\\/?*[\]]|\p{Cc}/u.test(sheet)) return 0;
		const cells = parts[3].split(':');
		if (cells.length > 2) return 0;
		function address(cell: string) {
			const match = /^\$?([a-z]{1,3})\$?([1-9]\d{0,6})$/i.exec(cell);
			if (!match) return;
			let column = 0;
			for (const c of match[1].toUpperCase()) column = column * 26 + c.charCodeAt(0) - 64;
			const row = Number(match[2]);
			if (column <= 16_384 && row <= 1_048_576) return { column, row };
		}
		const start = address(cells[0]);
		const end = address(cells[1] ?? cells[0]);
		if (!start || !end) return 0;
		const rows = end.row - start.row;
		const columns = end.column - start.column;
		return rows < 0 || columns < 0 || (rows > 0 && columns > 0) ? 0 : rows + columns + 1;
	}

	function labelError(text: string, required = true) {
		if (required && !text.trim()) return 'Enter a name.';
		if (encoder.encode(text.trim()).length > 1024) return 'Use at most 1,024 bytes.';
		if (/\p{Cc}/u.test(text)) return 'Remove control characters.';
	}

	function numberField(text: string) {
		return /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(text.trim()) ? Number(text) : NaN;
	}

	function option(value: string) {
		return { value, label: value[0].toUpperCase() + value.slice(1) };
	}

	const palette = ['var(--accent)', 'var(--tag-teal-fg)', 'var(--tag-orange-fg)',
		'var(--tag-rose-fg)', 'var(--tag-purple-fg)', 'var(--tag-blue-fg)'];
	const color = (i: number) => palette[i % palette.length];
	function tickLabel(value: number) {
		const rounded = Number(value.toPrecision(4));
		return String(Number.isFinite(rounded) ? rounded : value);
	}
</script>

<script lang="ts">
	import { Button, Checkbox, Drawer, Input, Select } from '$lib/components/ui';

	let { chart, readRange, readOnly = false, revoked = false, onSave, onCancel }: {
		chart: XlsxChartConfig;
		/** Synchronous workbook lookup. Missing cells stay blank in the preview. */
		readRange?: (range: string) => readonly (string | number | null)[] | undefined;
		readOnly?: boolean;
		revoked?: boolean;
		onSave: (config: XlsxChartConfig) => void | Promise<void>;
		onCancel: () => void;
	} = $props();

	const uid = $props.id();
	const tabs = ['Chart', 'Series', 'Axis'] as const;
	let tab = $state<typeof tabs[number]>('Chart');
	let focusId = $state('');
	$effect(() => {
		if (focusId) {
			document.getElementById(focusId)?.focus();
			focusId = '';
		}
	});

	function navigate(event: KeyboardEvent, index: number) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		let next: number;
		switch (event.key) {
			case 'ArrowRight': next = (index + 1) % tabs.length; break;
			case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
			case 'Home': next = 0; break;
			case 'End': next = tabs.length - 1; break;
			default: return;
		}
		event.preventDefault();
		tab = tabs[next];
		focusId = uid + tab;
	}

	// Replacing the input or changing access discards the previous editable copy.
	function createDraft(source: XlsxChartConfig | undefined, locked: boolean) {
		const copy = $state({
			locked, saving: false, failed: false,
			type: source?.type ?? 'column', title: source?.title ?? '', subtitle: source?.subtitle ?? '',
			legend: source?.legend ?? 'right',
			auto: !source?.axis, min: String(source?.axis?.min ?? 0), max: String(source?.axis?.max ?? 100),
			series: (source?.series ?? []).map(s => ({ ...s, categories: s.categories ?? '' }))
		});
		return copy;
	}
	const invalidSeries = $derived.by(() => {
		if (revoked) return false;
		if (!Array.isArray(chart.series)) return true;
		for (const series of chart.series) {
			if (typeof series?.visible !== 'boolean' || typeof series.label !== 'string' ||
				typeof series.range !== 'string' || (series.categories !== undefined && typeof series.categories !== 'string')) return true;
		}
		return false;
	});
	const invalidMetadata = $derived(!revoked && (typeof chart.title !== 'string' || typeof chart.subtitle !== 'string' ||
		(chart.axis !== null && (typeof chart.axis?.min !== 'number' || typeof chart.axis?.max !== 'number'))));
	const unsupported = $derived(!revoked && (!types.includes(chart.type) || !positions.includes(chart.legend) ||
		invalidSeries || invalidMetadata));
	const chartSource = $derived(revoked || unsupported ? undefined : chart);
	const chartLocked = $derived(readOnly || revoked || unsupported);
	let draft = $derived(createDraft(chartSource, chartLocked));
	let disabled = $derived(draft.locked || draft.saving);
	let pie = $derived(draft.type === 'pie');
	let manual = $derived(!pie && !draft.auto);
	let min = $derived(numberField(draft.min));
	let max = $derived(numberField(draft.max));
	let axisError = $derived(manual && (!Number.isFinite(min) || !Number.isFinite(max))
		? 'Enter finite numbers for both bounds.'
		: manual && min >= max ? 'Minimum must be less than maximum.' : '');
	let titleError = $derived(labelError(draft.title));
	let subtitleError = $derived(labelError(draft.subtitle, false));
	const rangeHint = 'Use one row or column, such as Sales!B2:B8.';
	let checks = $derived(draft.series.map(s => {
		const count = rangeLength(s.range.trim());
		const categories = s.categories.trim();
		const length = categories ? rangeLength(categories) : count;
		return {
			count, label: labelError(s.label), range: count ? '' : rangeHint,
			categories: categories && !length ? rangeHint : count && count !== length ? 'Match the values range length.' : ''
		};
	}));
	let visible = $derived(draft.series.filter(s => s.visible));
	let seriesError = $derived.by(() => {
		if (draft.series.length > maxSeries) return 'Use at most 64 series.';
		if (checks.some(c => c.label || c.range || c.categories)) return 'Check the labels and ranges in Series.';
		if (checks.reduce((n, c) => n + c.count, 0) > maxPoints) return 'Use at most 32,768 points across all series.';
		if (!visible.length) return 'Add or show at least one series.';
		return '';
	});
	let error = $derived(titleError || subtitleError ? 'Check the titles in Chart.'
		: seriesError || (axisError ? 'Check the bounds in Axis.' : ''));

	function addSeries() {
		if (disabled || draft.series.length >= maxSeries) return;
		draft.series.push({ label: '', range: '', categories: '', visible: true });
		focusId = uid + '-label-' + draft.series.length;
	}

	function removeSeries(i: number) {
		if (disabled) return;
		draft.series.splice(i, 1);
		focusId = draft.series.length ? uid + '-label-' + Math.min(i + 1, draft.series.length) : uid + '-add';
	}

	async function save() {
		if (disabled || error) return;
		const current = draft;
		current.saving = true;
		current.failed = false;
		try {
			await onSave({
				type: current.type, title: current.title.trim(), subtitle: current.subtitle.trim(),
				legend: current.legend, axis: manual ? { min, max } : null,
				series: current.series.map(s => ({
					label: s.label.trim(), range: s.range.trim(), visible: s.visible,
					...(s.categories.trim() ? { categories: s.categories.trim() } : {})
				}))
			});
		} catch {
			current.failed = true;
		} finally {
			current.saving = false;
		}
	}

	// A range edit must never show the previous range's values.
	let plots = $derived.by(() => {
		if (revoked || seriesError || !readRange) return [];
		const result = [];
		for (const [i, s] of draft.series.entries()) {
			if (!s.visible) continue;
			const values = readRange(s.range.trim()) ?? [];
			const categories = s.categories.trim() ? readRange(s.categories.trim()) ?? [] : null;
			const points = Array.from({ length: Math.min(checks[i].count, previewLimit) }, (_, index) => {
				const category = categories ? categories[index] : index + 1;
				const value = values[index];
				const x = draft.type === 'scatter' ? category : index + 1;
				if (typeof value !== 'number' || !Number.isFinite(value) || typeof x !== 'number' || !Number.isFinite(x)) return null;
				return { index, x, value, category: String(category ?? '') };
			});
			result.push({ series: s, color: color(i), points, count: checks[i].count });
			if (pie) break;
		}
		return result;
	});
	let points = $derived(plots.flatMap(p => p.points).filter(p => p !== null));
	let values = $derived(points.map(p => p.value));
	let low = $derived(manual && !axisError ? min : Math.min(0, ...values));
	let high = $derived(manual && !axisError ? max : Math.max(low < 0 ? 0 : 1, ...values));
	let slots = $derived(Math.max(1, ...plots.map(p => p.points.length)));
	let xMin = $derived(Math.min(...points.map(p => p.x)));
	let xMax = $derived(Math.max(...points.map(p => p.x)));
	function fraction(value: number, start: number, end: number) {
		if (start === end) return 0.5;
		// Halve before subtracting when the span would overflow a finite double.
		const scale = Number.isFinite(end - start) ? 1 : 0.5;
		const ratio = (value * scale - start * scale) / (end * scale - start * scale);
		return Math.max(-1000, Math.min(1000, ratio));
	}
	const position = (value: number) => Math.max(0, Math.min(1, fraction(value, low, high)));
	let baseline = $derived(position(0));
	let categoryTicks = $derived.by(() => {
		if (draft.type === 'scatter' || pie) return [];
		const step = Math.ceil(slots / (draft.type === 'bar' ? 7 : 4));
		return Array.from({ length: Math.ceil(slots / step) }, (_, i) => {
			const index = i * step;
			const label = plots.find(p => p.points[index])?.points[index]?.category ?? '';
			return { at: (index + 0.5) / slots, label: label.length > 6 ? label.slice(0, 5) + '…' : label };
		});
	});
	let slices = $derived.by(() => {
		if (!pie) return [];
		const largest = Math.max(0, ...values);
		if (!largest || values.some(v => v < 0)) return [];
		const total = values.reduce((sum, v) => sum + v / largest, 0);
		let offset = 0;
		return points.map(p => {
			const size = p.value / largest / total * 100;
			const slice = { label: p.category, color: color(p.index), size, offset };
			offset += size;
			return slice;
		});
	});
	let legend = $derived(pie ? slices : plots.map(p => ({ label: p.series.label, color: p.color })));
	let previewMessage = $derived(seriesError || axisError ? 'Check the chart settings to preview data.'
		: !points.length ? 'No numeric data to preview.'
		: pie && !slices.length ? 'Pie charts need nonnegative values and a positive total.' : '');
</script>

<Drawer open mode="overlay" size="wide" title="Chart inspector" lightDismiss={false}
	onClose={() => { if (!draft.saving) onCancel(); }}>
	<div class="inspector">
		{#if !revoked && !unsupported}
			<figure>
				<figcaption>
					<strong>{draft.title.trim() || 'Untitled chart'}</strong>
					{#if draft.subtitle}<span>{draft.subtitle}</span>{/if}
				</figcaption>
				<div class="preview legend-{draft.legend}">
					<svg role="img" aria-labelledby="{uid}-preview" class:empty={!!previewMessage}
						viewBox={pie ? '0 0 340 180' : '0 0 340 198'}>
						<title id="{uid}-preview">{draft.title} — {option(draft.type).label} chart. {draft.subtitle} {previewMessage}</title>
						{#if !previewMessage}
							{#if pie}
								{#each slices as slice, i (i)}
									<circle cx="170" cy="90" r="40" fill="none" stroke={slice.color} stroke-width="80"
										pathLength="100" stroke-dasharray="{slice.size} 100" stroke-dashoffset={-slice.offset}
										transform="rotate(-90 170 90)" />
								{/each}
							{:else}
								{@const bar = draft.type === 'bar'}
								{@const width = 264}
								{@const height = 156}
								<g transform="translate(66 12)">
									<defs>
										<clipPath id="{uid}-plot"><path d="M0 0 H{width} V{height} H0 Z" /></clipPath>
									</defs>
									{#each [0, 0.5, 1] as t (t)}
										<line x1={bar ? width*t : 0} x2={bar ? width*t : width}
											y1={bar ? 0 : height*t} y2={bar ? height : height*t} stroke="var(--border-default)" />
									{/each}
									<text x={bar ? 0 : -6} y={bar ? height+20 : height+4} text-anchor={bar ? 'start' : 'end'}>{tickLabel(low)}</text>
									<text x={bar ? width : -6} y={bar ? height+20 : 4} text-anchor="end">{tickLabel(high)}</text>
									{#if draft.type === 'scatter'}
										<text x="0" y={height+20}>{tickLabel(xMin)}</text>
										{#if xMin !== xMax}<text x={width} y={height+20} text-anchor="end">{tickLabel(xMax)}</text>{/if}
									{:else}
										{#each categoryTicks as tick (tick.at)}
											<text x={bar ? -6 : width*tick.at} y={bar ? height*tick.at+4 : height+20}
												text-anchor={bar ? 'end' : 'middle'}>{tick.label}</text>
										{/each}
									{/if}
									{#each plots as plot, j (plot.series)}
										{@const band = (bar ? height : width) / slots}
										{@const step = band * 0.8 / plots.length}
										{#each plot.points as point, i (i)}
											{#if point}
												{@const v = position(point.value)}
												{@const start = Math.min(v, baseline)}
												{@const size = Math.abs(v - baseline)}
												{@const offset = (i + 0.1) * band + j * step}
												{#if bar}
													<rect x={width*start} y={offset} width={width*size} height={step} fill={plot.color} />
												{:else if draft.type === 'column'}
													<rect x={offset} y={height*(1-start-size)} width={step} height={height*size} fill={plot.color} />
												{:else}
													{@const x = draft.type === 'scatter' ? width*fraction(point.x, xMin, xMax) : (i+0.5)*band}
													{@const y = height*(1-fraction(point.value, low, high))}
													{@const prev = plot.points[i-1]}
													{#if prev && draft.type !== 'scatter'}
														{@const py = height*(1-fraction(prev.value, low, high))}
														<g clip-path="url(#{uid}-plot)">
															{#if draft.type === 'area'}
																<polygon points="{x-band},{height*(1-baseline)} {x-band},{py} {x},{y} {x},{height*(1-baseline)}"
																	fill={plot.color} fill-opacity="0.25" />
															{/if}
															<line x1={x-band} y1={py} x2={x} y2={y} stroke={plot.color} stroke-width="2" />
														</g>
													{/if}
													{#if point.value >= low && point.value <= high}
														<circle cx={x} cy={y} r="3" fill={plot.color} />
													{/if}
												{/if}
											{/if}
										{/each}
									{/each}
								</g>
							{/if}
						{/if}
					</svg>
					{#if draft.legend !== 'hidden' && !previewMessage}
						<ul aria-label="Chart legend">
							{#each legend as item, i (i)}
								<li><span class="swatch" style:background={item.color}></span>{item.label}</li>
							{/each}
						</ul>
					{/if}
				</div>
				{#if previewMessage}<p>{previewMessage}</p>{/if}
				{#if pie && visible.length > 1}<p>Pie shows the first visible series only.</p>{/if}
				{#if plots.some(p => p.count > previewLimit)}<p>Preview shows the first {previewLimit} positions per series.</p>{/if}
				<details>
					<summary>Chart data</summary>
					<table aria-label="Chart data">
						<thead><tr><th scope="col">Series</th><th scope="col">Range</th><th scope="col">Preview values</th></tr></thead>
						<tbody>
							{#each draft.series as s (s)}
								{@const plot = plots.find(p => p.series === s)}
								<tr>
									<th scope="row">{s.label}</th><td>{s.range}</td>
									<td>{!s.visible ? 'Hidden' : plot?.points.map(p => p ? p.category + ' · ' + p.value : '—').join(', ') || '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</details>
			</figure>

			<div role="tablist" aria-label="Chart settings">
				{#each tabs as name, i (name)}
					<button type="button" role="tab" id={uid + name} aria-selected={tab === name}
						aria-controls={uid + name + '-panel'} tabindex={tab === name ? 0 : -1}
						onclick={() => tab = name} onkeydown={e => navigate(e, i)}>{name}</button>
				{/each}
			</div>
			<div role="tabpanel" id="{uid}Chart-panel" aria-labelledby="{uid}Chart" hidden={tab !== 'Chart'}>
				<div class="pair">
					<Select label="Chart type" options={types.map(option)} bind:value={draft.type} {disabled} />
					<Select label="Legend position" options={positions.map(option)} bind:value={draft.legend} {disabled} />
				</div>
				<Input label="Title" bind:value={draft.title} error={titleError} {disabled} />
				<Input label="Subtitle" bind:value={draft.subtitle} error={subtitleError} {disabled} />
			</div>
			<div role="tabpanel" id="{uid}Series-panel" aria-labelledby="{uid}Series" hidden={tab !== 'Series'}>
				<p>{rangeHint} Leave categories blank to use point numbers.</p>
				{#each draft.series as s, i (s)}
					<fieldset>
						<legend>Series {i+1}</legend>
						<Input label="Label" id="{uid}-label-{i+1}" bind:value={s.label} error={checks[i].label} {disabled} />
						<div class="pair">
							<Input label="Values range" mono bind:value={s.range} error={checks[i].range} {disabled} />
							<Input label={draft.type === 'scatter' ? 'X range' : 'Categories range'} mono
								bind:value={s.categories} error={checks[i].categories} {disabled} />
						</div>
						<div class="actions">
							<Checkbox label="Visible" ariaLabel="Visible series {i+1}" bind:checked={s.visible} {disabled} />
							<Button variant="ghost" aria-label="Remove series {i+1}" onclick={() => removeSeries(i)} {disabled}>Remove</Button>
						</div>
					</fieldset>
				{/each}
				<Button id="{uid}-add" variant="secondary" disabled={disabled || draft.series.length >= maxSeries} onclick={addSeries}>
					Add series
				</Button>
			</div>
			<div role="tabpanel" id="{uid}Axis-panel" aria-labelledby="{uid}Axis" hidden={tab !== 'Axis'}>
				{#if pie}
					<p>Pie charts have no value axis.</p>
				{:else}
					<Checkbox label="Automatic value axis" bind:checked={draft.auto} {disabled} />
					<div class="pair">
						<Input label="Minimum" inputmode="decimal" bind:value={draft.min} disabled={disabled || draft.auto}
							aria-invalid={!!axisError} aria-describedby={axisError ? uid + '-bounds' : undefined} />
						<Input label="Maximum" inputmode="decimal" bind:value={draft.max} disabled={disabled || draft.auto}
							aria-invalid={!!axisError} aria-describedby={axisError ? uid + '-bounds' : undefined} />
					</div>
					{#if axisError}<p class="problem" id="{uid}-bounds">{axisError}</p>{/if}
				{/if}
			</div>
		{/if}
		<p role="status" aria-live="polite" aria-atomic="true" class:problem={!!error && !draft.locked}>
			{revoked ? 'Access to this chart was revoked.' : invalidSeries ? 'Invalid chart series.'
				: invalidMetadata ? 'Invalid chart titles or axis bounds.'
				: unsupported ? 'Unsupported chart type or legend position.'
				: readOnly ? 'Read-only chart.' : draft.saving ? 'Saving chart…'
				: error || `${visible.length} of ${draft.series.length} series visible.`}
		</p>
		{#if draft.failed}<p class="problem" role="alert">Could not save the chart. Try again.</p>{/if}
	</div>
	{#snippet footer()}
		<Button variant="secondary" onclick={onCancel} disabled={draft.saving}>{draft.locked ? 'Done' : 'Cancel'}</Button>
		{#if !revoked && !unsupported}
			<Button disabled={disabled || !!error} onclick={() => void save()}>Save chart</Button>
		{/if}
	{/snippet}
</Drawer>

<style>
	.inspector, figure, figcaption, [role="tabpanel"]:not([hidden]), fieldset {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		margin: 0;
		font-size: var(--text-sm);
	}
	figure, fieldset {
		min-width: 0;
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	figcaption { text-align: center; gap: var(--space-1); }
	strong { font-size: var(--text-lg); }
	p, figcaption span, ul { margin: 0; color: var(--text-secondary); }
	.problem { color: var(--danger-fg); }
	.preview, ul, .actions, [role="tablist"] {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.actions { justify-content: space-between; }
	.legend-left { flex-direction: row-reverse; }
	.legend-top { flex-direction: column-reverse; }
	.legend-bottom { flex-direction: column; }
	ul { flex-wrap: wrap; justify-content: center; padding: 0; list-style: none; }
	.legend-left ul, .legend-right ul { flex-direction: column; align-items: start; max-width: 32%; }
	li { max-width: 100%; }
	.swatch {
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		margin-right: var(--space-1);
		border-radius: var(--radius-full);
	}
	svg { width: 100%; min-width: 0; }
	svg.empty { height: var(--space-1); }
	text { fill: var(--text-secondary); font-size: var(--text-sm); }
	summary { cursor: pointer; color: var(--text-accent); line-height: var(--control-height); }
	table { width: 100%; table-layout: fixed; border-collapse: collapse; }
	th, td { text-align: start; vertical-align: top; padding: var(--space-1); border-top: 1px solid var(--border-subtle); }
	.pair { display: grid; gap: var(--space-2); grid-template-columns: repeat(2, minmax(0, 1fr)); }
	[role="tablist"] { border-bottom: 1px solid var(--border-default); }
	button {
		color: var(--text-secondary);
		background: transparent;
		border: none;
		border-bottom: 2px solid transparent;
		padding: 0 var(--space-3);
		min-height: var(--tab-height);
		cursor: pointer;
	}
	button:hover, summary:hover { background: var(--surface-hover); }
	button:active, summary:active { background: var(--surface-pressed); }
	button[aria-selected="true"] { color: var(--text-accent); border-bottom-color: var(--accent); }
	:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		button, summary { min-height: var(--table-toolbar-height); }
	}

	@media (max-width: 420px) {
		.pair { grid-template-columns: minmax(0, 1fr); }
	}

	@media (forced-colors: active) {
		:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
		figure, fieldset { border-color: ButtonBorder; }
		button[aria-selected="true"] { border-bottom-color: Highlight; }
	}
</style>
