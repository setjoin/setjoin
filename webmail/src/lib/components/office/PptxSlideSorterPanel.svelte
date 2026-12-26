<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';

	export interface SorterSlide {
		readonly id: string | number;
		readonly title: string;
		readonly section?: string | null;
		readonly hidden?: boolean;
	}

	type Section = { name: string; start: number; slides: SorterSlide[] };
	// Matches the presentation-format slide sorter. Hidden slides occupy normal positions.
	const maxSlides = 1000;

	function displayText(value: string) {
		return value.replace(/\p{Bidi_Control}/gu, '').trim();
	}

	function groupSlides(slides: readonly SorterSlide[]): Section[] | null {
		if (slides.length > maxSlides) return null;
		const sections: Section[] = [];
		const ids = new SvelteSet<string>();
		for (const [index, slide] of slides.entries()) {
			if (!slide || typeof slide.title !== 'string'
				|| (slide.section != null && typeof slide.section !== 'string')
				|| (slide.hidden !== undefined && typeof slide.hidden !== 'boolean')) return null;

			const { id } = slide;
			if (typeof id === 'string' ? !id || id !== id.trim() : !Number.isSafeInteger(id) || id <= 0) return null;
			// A numeric ID and its string representation cannot identify different rows.
			if (ids.has(String(id))) return null;
			ids.add(String(id));

			// Repeated section names can occur in separate runs. Never regroup out of order.
			const name = slide.section?.trim() ?? '';
			const last = sections.at(-1);
			if (last?.name === name) last.slides.push(slide);
			else sections.push({ name, start: index, slides: [slide] });
		}
		return sections;
	}

	const copy = {
		en: {
			title: 'Slide sorter', slide: 'Slide', untitled: 'Untitled slide', ungrouped: 'No section',
			up: 'Move up', down: 'Move down', hide: 'Hide', unhide: 'Unhide', hidden: 'Hidden',
			duplicate: 'Duplicate', readOnly: 'Read-only', empty: 'No slides in this presentation.',
			unavailable: 'Slides are unavailable.',
			invalid: 'Cannot display these slides. Check the slide data and make sure each ID is unique.'
		},
		zh: {
			title: '幻灯片浏览', slide: '幻灯片', untitled: '无标题幻灯片', ungrouped: '未分节',
			up: '上移', down: '下移', hide: '隐藏', unhide: '取消隐藏', hidden: '已隐藏',
			duplicate: '复制幻灯片', readOnly: '只读', empty: '此演示文稿中没有幻灯片。',
			unavailable: '幻灯片暂不可用。',
			invalid: '无法显示幻灯片。请检查幻灯片数据并确保每个 ID 唯一。'
		},
		de: {
			title: 'Foliensortierung', slide: 'Folie', untitled: 'Folie ohne Titel', ungrouped: 'Ohne Abschnitt',
			up: 'Nach oben', down: 'Nach unten', hide: 'Ausblenden', unhide: 'Einblenden', hidden: 'Ausgeblendet',
			duplicate: 'Duplizieren', readOnly: 'Schreibgeschützt', empty: 'Diese Präsentation enthält keine Folien.',
			unavailable: 'Folien sind nicht verfügbar.',
			invalid: 'Folien können nicht angezeigt werden. Prüfen Sie die Foliendaten und die Eindeutigkeit der IDs.'
		}
	};
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type SlideId = SorterSlide['id'];
	type Direction = 'up' | 'down';

	let {
		slides, readOnly = false, revoked = false, onMove, onSetHidden, onDuplicate
	}: {
		/** The host owns display order, section membership and all edits. */
		slides: readonly SorterSlide[] | null;
		readOnly?: boolean;
		revoked?: boolean;
		onMove?: (id: SlideId, direction: Direction) => void;
		onSetHidden?: (id: SlideId, hidden: boolean) => void;
		onDuplicate?: (id: SlideId) => void;
	} = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const unavailable = $derived(revoked || slides == null);
	const sections = $derived(!revoked && Array.isArray(slides) ? groupSlides(slides) : null);
	const locked = $derived(readOnly || !sections);
	const count = $derived(slides?.length ?? 0);
	let panel: HTMLElement;

	function canMove(index: number, direction: Direction) {
		return !locked && !!onMove && (direction === 'up' ? index > 0 : index < count - 1);
	}

	function reorder(event: KeyboardEvent, index: number) {
		if (!event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.isComposing) return;
		const direction = event.key === 'ArrowUp' ? 'up' : event.key === 'ArrowDown' ? 'down' : null;
		if (!direction || !canMove(index, direction) || !slides) return;
		event.preventDefault();
		event.stopPropagation();
		if (!event.repeat) onMove?.(slides[index].id, direction);
	}

	// Moving between lists replaces the row. Keep keyboard focus with the same slide
	// when the host supplies the new order, falling back to the reverse move at an edge.
	$effect.pre(() => {
		if (!sections || !slides) return;
		const active = panel?.querySelector<HTMLButtonElement>('button:focus');
		const row = active?.closest('li');
		if (!active || !row) return;
		const id = row.dataset.slide;
		const index = slides.findIndex(slide => String(slide.id) === id);
		if (index < 0) return;
		const action = Array.from(row.querySelectorAll('button')).indexOf(active);
		void tick().then(() => {
			if (document.activeElement !== active && document.activeElement !== document.body) return;
			const target = panel?.querySelectorAll('li')[index];
			if (!target || target.dataset.slide !== id) return;
			const button = target.querySelectorAll('button')[action];
			if (button?.disabled) target.querySelector<HTMLButtonElement>('button:enabled')?.focus();
			else button?.focus();
		});
	});
</script>

<section bind:this={panel} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{labels.title}</h2>
		{#if sections && readOnly}<Badge label={labels.readOnly} />{/if}
	</header>
	{#if unavailable}
		<p role="status">{labels.unavailable}</p>
	{:else if !sections}
		<p role="alert">{labels.invalid}</p>
	{:else if sections.length === 0}
		<p role="status">{labels.empty}</p>
	{:else}
		{#each sections as group (group.start)}
			<h3 id="{uid}-section-{group.start}"><bdi dir="auto">{displayText(group.name) || labels.ungrouped}</bdi></h3>
			<ol start={group.start + 1} aria-labelledby="{uid}-section-{group.start}">
				{#each group.slides as slide, offset (slide.id)}
					{@const index = group.start + offset}
					{@const title = displayText(slide.title) || labels.untitled}
					{@const name = `${labels.slide} ${index + 1}, ${title}`}
					{@const visibility = slide.hidden ? labels.unhide : labels.hide}
					{@const handleKey = (event: KeyboardEvent) => reorder(event, index)}
					<li data-slide={slide.id}>
						<div class="row">
							<strong><bdi dir="auto">{title}</bdi></strong>
							{#if slide.hidden}<Badge dot label={labels.hidden} />{/if}
							<div class="actions" role="group" aria-label={name}>
								<Button variant="secondary" aria-label="{labels.up}, {name}" onkeydown={handleKey}
									aria-keyshortcuts={canMove(index, 'up') ? 'Alt+ArrowUp' : undefined}
									disabled={!canMove(index, 'up')} onclick={() => onMove?.(slide.id, 'up')}>
									{labels.up}
								</Button>
								<Button variant="secondary" aria-label="{labels.down}, {name}" onkeydown={handleKey}
									aria-keyshortcuts={canMove(index, 'down') ? 'Alt+ArrowDown' : undefined}
									disabled={!canMove(index, 'down')} onclick={() => onMove?.(slide.id, 'down')}>
									{labels.down}
								</Button>
								<Button variant="ghost" aria-label="{visibility}, {name}" onkeydown={handleKey}
									disabled={locked || !onSetHidden} onclick={() => onSetHidden?.(slide.id, !slide.hidden)}>
									{visibility}
								</Button>
								<Button variant="ghost" aria-label="{labels.duplicate}, {name}" onkeydown={handleKey}
									disabled={locked || !onDuplicate || count >= maxSlides} onclick={() => onDuplicate?.(slide.id)}>
									{labels.duplicate}
								</Button>
							</div>
						</div>
					</li>
				{/each}
			</ol>
		{/each}
	{/if}
</section>

<style>
	section {
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header, .row, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	header, h3, p { padding: var(--space-2) var(--space-3); }
	h2, h3, p, ol { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 {
		background: var(--surface-sidebar);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		border-block: 1px solid var(--border-default);
	}
	p[role="alert"] { color: var(--danger-fg); background: var(--danger-bg); }
	ol { padding-inline: var(--space-12) var(--space-3); }
	li::marker { color: var(--text-secondary); font-variant-numeric: tabular-nums; }
	li + li { border-top: 1px solid var(--border-default); }
	.row { padding-block: var(--space-2); }
	strong { font-weight: var(--weight-semibold); }
	section :global(.badge) {
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.actions { margin-inline-start: auto; }
	.actions :global(button) {
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
	}
	.actions :global(button:focus-visible) { box-shadow: var(--focus-ring); }

	@media (max-width: 767px), (pointer: coarse) {
		.actions :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section, h3, li + li, .actions :global(button) { border-color: ButtonBorder; }
		.actions :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
