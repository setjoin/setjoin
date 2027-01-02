<svelte:options runes={true} />

<script lang="ts" module>
	/** Recording-relative offset in microseconds. Labels are plain text from the player. */
	export interface RecordingCue {
		atUs: number;
		kind: 'slide' | 'sheet' | 'doc' | 'chapter';
		label: string;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	interface Props {
		durationUs: number;
		currentUs: number;
		cues: readonly RecordingCue[];
		/** The player confirms a seek by updating currentUs. */
		onSeek: (atUs: number) => void;
	}

	let { durationUs, currentUs, cues, onSeek }: Props = $props();
	const id = $props.id();
	const second = 1_000_000;
	const copy = $derived({
		en: {
			title: 'Recording timeline', position: 'Playback position', preview: 'Preview', of: 'of',
			chapters: 'Chapters', office: 'Office cues', chapter: 'Chapter',
			slide: 'Slide', sheet: 'Sheet', doc: 'Document',
			help: 'Use ← or → to move 5 seconds, Page Up or Page Down to move 30 seconds, and Home or End to jump to either end. Press Enter to seek. Esc cancels.',
			unavailable: 'Recording duration unavailable', empty: 'No markers in this recording',
		},
		zh: {
			title: '录制时间轴', position: '播放位置', preview: '预览', of: '共',
			chapters: '章节', office: 'Office 标记', chapter: '章节',
			slide: '幻灯片', sheet: '工作表', doc: '文档',
			help: '按 ← 或 → 移动 5 秒，按 Page Up 或 Page Down 移动 30 秒，按 Home 或 End 跳到开头或结尾，按 Enter 确认跳转，按 Esc 取消。',
			unavailable: '无法获取录制时长', empty: '此录制没有标记',
		},
		de: {
			title: 'Zeitleiste der Aufnahme', position: 'Wiedergabeposition', preview: 'Vorschau', of: 'von',
			chapters: 'Kapitel', office: 'Office-Marken', chapter: 'Kapitel',
			slide: 'Folie', sheet: 'Tabellenblatt', doc: 'Dokument',
			help: 'Mit ← oder → um 5 Sekunden springen, mit Bild auf oder Bild ab um 30 Sekunden, mit Pos1 oder Ende zum Anfang oder Ende. Eingabe bestätigt, Esc bricht ab.',
			unavailable: 'Aufnahmedauer nicht verfügbar', empty: 'Keine Marken in dieser Aufnahme',
		},
	}[$locale]);

	function clamp(us: number, limit: number): number {
		return Number.isFinite(us) ? Math.max(0, Math.min(Math.trunc(us), limit)) : 0;
	}

	function timestamp(us: number): string {
		const seconds = Math.floor(us / second);
		const hours = Math.floor(seconds / 3600);
		const minutes = Math.floor(seconds / 60) % 60;
		const pad = (n: number) => String(n).padStart(2, '0');
		return (hours ? pad(hours) + ':' : '') + pad(minutes) + ':' + pad(seconds % 60);
	}

	const duration = $derived(clamp(durationUs, Number.MAX_SAFE_INTEGER));
	const current = $derived(clamp(currentUs, duration));
	let preview = $state<number | null>(null);
	const position = $derived(preview === null ? current : clamp(preview, duration));

	// A disabled slider can lose focus without a blur event.
	$effect.pre(() => {
		if (!duration) preview = null;
	});

	// Keep simultaneous markers in source order. A chapter never replaces the active Office cue.
	const cueList: readonly RecordingCue[] = $derived(Array.isArray(cues) ? cues : []);
	const markers = $derived(cueList
		.filter(cue => cue && duration > 0 && Number.isSafeInteger(cue.atUs)
			&& cue.atUs >= 0 && cue.atUs <= duration && typeof cue.label === 'string'
			&& ['chapter', 'slide', 'sheet', 'doc'].includes(cue.kind))
		.map(cue => ({ ...cue, label: cue.label.replace(/\p{Bidi_Control}/gu, '').trim() }))
		.sort((a, b) => a.atUs - b.atUs));
	const chapters = $derived(markers.filter((cue) => cue.kind === 'chapter'));
	const office = $derived(markers.filter((cue) => cue.kind !== 'chapter'));
	const chapterIndex = $derived(chapters.findLastIndex((cue) => cue.atUs <= position));
	const officeIndex = $derived(office.findLastIndex((cue) => cue.atUs <= position));

	function cueName(cue: RecordingCue): string {
		return `${copy[cue.kind]} ${cue.label}`.trim();
	}

	const valueText = $derived([
		preview === null ? '' : copy.preview,
		`${timestamp(position)} ${copy.of} ${timestamp(duration)}`,
		chapterIndex >= 0 && cueName(chapters[chapterIndex]),
		officeIndex >= 0 && cueName(office[officeIndex]),
	].filter(Boolean).join(', '));

	function seek(us: number) {
		preview = null;
		if (duration > 0) onSeek(clamp(us, duration));
	}

	function scrub(event: KeyboardEvent) {
		if (!duration || event.defaultPrevented || event.isComposing ||
			event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		switch (event.key) {
			case 'ArrowLeft': case 'ArrowDown': preview = clamp(position - 5 * second, duration); break;
			case 'ArrowRight': case 'ArrowUp': preview = clamp(position + 5 * second, duration); break;
			case 'PageUp': preview = clamp(position + 30 * second, duration); break;
			case 'PageDown': preview = clamp(position - 30 * second, duration); break;
			case 'Home': preview = 0; break;
			case 'End': preview = duration; break;
			case 'Enter': seek(position); break;
			case 'Escape':
				if (preview === null) return;
				event.stopPropagation();
				preview = null;
				break;
			default: return;
		}
		event.preventDefault();
	}
</script>

{#snippet track(title: string, items: RecordingCue[], activeIndex: number)}
	{#if items.length}
		<div class="track">
			<strong>{title}</strong>
			<ol aria-label={title}>
				{#each items as cue, index (index)}
					<li>
						<Button variant="ghost" aria-current={index === activeIndex ? 'time' : undefined}
							onclick={() => seek(cue.atUs)}>
							<span class="time">{timestamp(cue.atUs)}</span>
							<span>{copy[cue.kind]} <bdi dir="auto">{cue.label}</bdi></span>
						</Button>
					</li>
				{/each}
			</ol>
		</div>
	{/if}
{/snippet}

<section aria-label={copy.title}>
	<div class="header">
		<label for={id}>{copy.position}</label>
		<span class="time">
			{#if preview !== null}{copy.preview} {/if}{timestamp(position)} / {timestamp(duration)}
		</span>
	</div>
	<input id={id} type="range" min="0" max={duration} step="1" value={position}
		list="{id}-markers" disabled={!duration} aria-valuetext={valueText} aria-describedby="{id}-help"
		onkeydown={scrub} onblur={() => (preview = null)}
		oninput={(event) => {
			seek(event.currentTarget.valueAsNumber);
			event.currentTarget.valueAsNumber = current;
		}} />
	<datalist id="{id}-markers">
		{#each markers as cue, index (index)}
			<option value={cue.atUs}>{cueName(cue)}</option>
		{/each}
	</datalist>
	<span class="hint" id="{id}-help">{duration ? copy.help : copy.unavailable}</span>
	{#if duration && !markers.length}
		<span>{copy.empty}</span>
	{/if}
	{@render track(copy.chapters, chapters, chapterIndex)}
	{@render track(copy.office, office, officeIndex)}
</section>

<style>
	section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-card);
		color: var(--text-primary);
		border-block: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.header, ol {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1);
	}
	.header {
		justify-content: space-between;
		font-weight: var(--weight-semibold);
	}
	.time { font-variant-numeric: tabular-nums; }
	.hint { color: var(--text-secondary); }
	input {
		width: 100%;
		margin: 0;
		min-height: var(--control-height);
		accent-color: var(--accent);
		cursor: pointer;
	}
	input:disabled { cursor: not-allowed; }
	input:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.track {
		padding-block-start: var(--space-2);
		border-block-start: 1px solid var(--border-subtle);
	}
	ol {
		list-style: none;
		margin: var(--space-1) 0 0;
		padding: 0;
	}
	li { max-width: 100%; }
	.track :global(button) {
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding: var(--space-1) var(--space-2);
		white-space: normal;
		text-align: start;
	}
	li :global(button[aria-current='time']) {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		font-weight: var(--weight-semibold);
		border-color: var(--accent);
	}

	@media (pointer: coarse), (max-width: 767px) {
		input, .track :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section, .track { border-color: CanvasText; }
		input { accent-color: Highlight; }
		input:disabled { accent-color: GrayText; }
		input:focus-visible, li :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		li :global(button[aria-current='time']) {
			border-color: Highlight;
			text-decoration: underline;
		}
	}
</style>
