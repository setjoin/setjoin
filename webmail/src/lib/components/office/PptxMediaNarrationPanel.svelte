<svelte:options runes={true} />

<script module lang="ts">
	export interface PptxMediaClip {
		objectId: number;
		name: string;
		kind: 'audio' | 'video';
		durationMs: number;
		startMs: number;
		endMs: number;
		/** OOXML fixed percentage, from 0 to 100000. */
		volume: number;
		muted: boolean;
		looping: boolean;
		autoplay: boolean;
		captions?: { language: string; webvtt: string };
	}

	export type PptxExportFormat = 'pptx' | 'pdf' | 'video';
	export type RecordingPermission = 'missing' | 'denied' | 'revoked' | 'granted';
</script>

<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge, Button, Checkbox, Dialog, Input, Select, Textarea } from '$lib/components/ui';

	type Action = 'save' | 'record' | 'export';
	type Result = void | Promise<void>;
	interface Props {
		slideId: number;
		clips: readonly PptxMediaClip[];
		readOnly?: boolean;
		revoked?: boolean;
		permission?: RecordingPermission;
		onSave: (slideId: number, clips: PptxMediaClip[]) => Result;
		/** The host owns capture and rechecks the grant before attaching the take. */
		onRecord: (slideId: number, signal: AbortSignal) => Promise<void>;
		onExport: (format: PptxExportFormat) => Result;
	}

	let {
		slideId, clips, readOnly = false, revoked = false, permission = 'missing',
		onSave, onRecord, onExport
	}: Props = $props();

	const uid = $props.id();
	const formats = [
		{ value: 'pptx', label: 'PPTX copy' },
		{ value: 'pdf', label: 'PDF handout' },
		{ value: 'video', label: 'Video package' }
	];
	const notices: Record<RecordingPermission, string> = {
		missing: 'Allow microphone access before recording narration.',
		denied: 'Microphone access denied. Allow access in your browser settings.',
		revoked: 'Microphone access revoked. Grant access again to record.',
		granted: 'Microphone access granted.'
	};

	function draft(clip: PptxMediaClip) {
		return {
			original: clip,
			start: String(clip.startMs / 1000),
			end: String(clip.endMs / 1000),
			volume: clip.volume,
			muted: clip.muted,
			looping: clip.looping,
			autoplay: clip.autoplay,
			captions: clip.captions
		};
	}

	type Draft = ReturnType<typeof draft>;

	function milliseconds(seconds: string) {
		return /^\d+(?:\.\d{1,3})?$/.test(seconds) ? Math.round(Number(seconds) * 1000) : NaN;
	}

	function trimError(row: Draft) {
		const start = milliseconds(row.start);
		const end = milliseconds(row.end);
		if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) {
			return 'Enter nonnegative times with up to three decimal places.';
		}
		if (start >= end) return 'Trim end must be after trim start.';
		if (!Number.isSafeInteger(row.original.durationMs) || end > row.original.durationMs) {
			return 'Trim end exceeds the clip duration.';
		}
		return '';
	}

	function validVolume(row: Draft) {
		return Number.isInteger(row.volume) && row.volume >= 0 && row.volume <= 100000;
	}

	function changed(row: Draft) {
		const clip = row.original;
		return milliseconds(row.start) !== clip.startMs || milliseconds(row.end) !== clip.endMs
			|| row.volume !== clip.volume || row.muted !== clip.muted || row.looping !== clip.looping
			|| row.autoplay !== clip.autoplay || row.captions?.language !== clip.captions?.language
			|| row.captions?.webvtt !== clip.captions?.webvtt;
	}

	function snapshot(row: Draft): PptxMediaClip {
		return {
			...row.original,
			startMs: milliseconds(row.start), endMs: milliseconds(row.end),
			volume: row.volume, muted: row.muted, looping: row.looping, autoplay: row.autoplay,
			captions: row.captions && { ...row.captions }
		};
	}

	function sameNumber(a: number, b: number) {
		return a === b || (Number.isNaN(a) && Number.isNaN(b));
	}

	function sameClips(left: readonly PptxMediaClip[], right: readonly PptxMediaClip[]) {
		return left.length === right.length && left.every((clip, index) => {
			const other = right[index];
			return clip.objectId === other.objectId && clip.name === other.name && clip.kind === other.kind
				&& sameNumber(clip.durationMs, other.durationMs) && sameNumber(clip.startMs, other.startMs)
				&& sameNumber(clip.endMs, other.endMs) && sameNumber(clip.volume, other.volume)
				&& clip.muted === other.muted && clip.looping === other.looping
				&& clip.autoplay === other.autoplay && clip.captions?.language === other.captions?.language
				&& clip.captions?.webvtt === other.captions?.webvtt;
		});
	}

	const validIds = $derived.by(() => {
		if (revoked || !Number.isSafeInteger(slideId) || slideId <= 0 || !Array.isArray(clips)) return false;
		const ids = new SvelteSet<number>();
		for (const clip of clips) {
			const id = clip?.objectId;
			if (!Number.isInteger(id) || id <= 0 || id > 0xffffffff || ids.has(id)) return false;
			if (typeof clip.name !== 'string' || (clip.kind !== 'audio' && clip.kind !== 'video') ||
				typeof clip.durationMs !== 'number' || typeof clip.startMs !== 'number' || typeof clip.endMs !== 'number' ||
				typeof clip.volume !== 'number' ||
				typeof clip.muted !== 'boolean' || typeof clip.looping !== 'boolean' || typeof clip.autoplay !== 'boolean') return false;
			if (clip.captions !== undefined && (typeof clip.captions?.language !== 'string' ||
				typeof clip.captions.webvtt !== 'string')) return false;
			ids.add(id);
		}
		return true;
	});
	const source = $derived({ slideId, readOnly, validIds, clips: validIds ? $state.snapshot(clips) : [] });
	let prevKey = untrack(() => source);
	let rows = $state(prevKey.clips.map(draft));
	let selected = $state(0);
	let current = $derived(rows[selected]);
	let dirty = $derived(rows.some(changed));
	let invalid = $derived(rows.some((row) => trimError(row) !== '' || !validVolume(row)));
	let format = $state<PptxExportFormat>('pptx');
	let pending = $state.raw<{ action: Action; controller: AbortController }>();
	let locked = $derived(readOnly || !validIds || !!pending);
	let message = $state('');
	let failure = $state('');
	let editor = $state<PptxMediaClip['captions']>();

	// A host can publish clips while its save or recording is still pending.
	$effect(() => {
		if (source === prevKey) return;
		const previous = prevKey;
		prevKey = source;
		const reset = source.slideId !== previous.slideId || !source.validIds || (source.readOnly && !previous.readOnly);
		if (!reset && (sameClips(source.clips, previous.clips) ||
			untrack(() => sameClips(source.clips, rows.map(row => row.original))))) return;
		const selectedId = untrack(() => current?.original.objectId);
		rows = source.clips.map(draft);
		selected = reset ? 0 : Math.max(0, source.clips.findIndex(clip => clip.objectId === selectedId));
		editor = undefined;
		if (!reset) return;
		untrack(() => pending?.controller.abort());
		pending = undefined;
		failure = message = '';
	});

	onDestroy(() => pending?.controller.abort());

	function cancelRecording() {
		if (pending?.action !== 'record') return;
		pending.controller.abort();
		pending = undefined;
		message = 'Recording canceled.';
	}

	$effect(() => {
		if (permission !== 'granted') cancelRecording();
	});

	function navigate(event: KeyboardEvent, index: number) {
		if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		const count = rows.length;
		switch (event.key) {
			case 'ArrowDown': selected = (index + 1) % count; break;
			case 'ArrowUp': selected = (index + count - 1) % count; break;
			case 'Home': selected = 0; break;
			case 'End': selected = count - 1; break;
			default: return;
		}
		event.preventDefault();
		document.getElementById(uid + '-tab-' + selected)?.focus();
	}

	let languageError = $derived(editor && !/^(?:[a-z]{2,3}|x(?=-))(?:-[a-z0-9]{1,8})*$/i.test(editor.language)
		? 'Enter a language tag such as en or en-US.' : '');
	// Check the envelope here. The courseware parser owns cue timing and export limits.
	let trackError = $derived.by(() => {
		if (!editor) return '';
		const text = editor.webvtt;
		if (new TextEncoder().encode(text).length > 256 * 1024) return 'Limit the track to 256 KiB.';
		if (!text.startsWith('WEBVTT\n\n')) return 'Start with WEBVTT followed by a blank line.';
		if (!/^(?:\d\d:)?[0-5]\d:[0-5]\d\.\d{3}[ \t]+-->[ \t]+(?:\d\d:)?[0-5]\d:[0-5]\d\.\d{3}\n[^\n]*\S/m.test(text)) {
			return 'Include a timed cue such as 00:00.000 --> 00:02.000 followed by caption text on the next line.';
		}
		return '';
	});

	function applyCaptions() {
		if (locked || !editor || languageError || trackError) return;
		current.captions = { ...editor };
		editor = undefined;
	}

	async function run(action: Action) {
		if (locked || editor || invalid || (action === 'save' ? !dirty : dirty)) return;
		if (action === 'record' && permission !== 'granted') return;
		const request = { action, controller: new AbortController() };
		pending = request;
		failure = message = '';
		try {
			if (action === 'save') {
				const submitted = rows;
				const updated = submitted.map(snapshot);
				await onSave(slideId, updated);
				if (pending !== request) return;
				if (rows === submitted) rows = updated.map(draft);
				message = 'Media changes saved.';
			} else if (action === 'record') {
				await onRecord(slideId, request.controller.signal);
				if (pending === request && permission === 'granted') {
					message = 'Narration saved.';
				}
			} else {
				await onExport(format);
				if (pending === request) message = 'Export requested.';
			}
		} catch {
			if (pending === request) {
				failure = 'Could not ' + action + '. Try again.';
			}
		} finally {
			if (pending === request) pending = undefined;
		}
	}
</script>

<section class="panel" aria-labelledby="{uid}-title">
	<h2 id="{uid}-title">Media and narration</h2>
	{#if revoked}
		<p role="alert">Access to this presentation was revoked.</p>
	{:else if !validIds}
		<p role="alert">Media unavailable. Check the slide ID, clip settings and each clip’s unique object ID.</p>
	{:else}
		{#if readOnly}<p>Read-only presentation</p>{/if}
		{#if current}
			{@const error = trimError(current)}
			{@const duration = current.original.durationMs / 1000}
			<div role="tablist" aria-label="Embedded clips" aria-orientation="vertical">
				{#each rows as row, index (row.original.objectId)}
					{@const clip = row.original}
					<button
						type="button" role="tab" id="{uid}-tab-{index}"
						aria-controls="{uid}-playback" aria-selected={index === selected}
						tabindex={index === selected ? 0 : -1}
						onclick={() => selected = index}
						onkeydown={(event) => navigate(event, index)}
					>
						<strong>{clip.name.split(/[\\/]/).pop() || 'Untitled clip'}</strong>
						<span>{clip.kind === 'audio' ? 'Audio' : 'Video'} · {clip.durationMs / 1000} s</span>
						{#if trimError(row)}<Badge variant="danger" label="Check trim" />
						{:else if !validVolume(row)}<Badge variant="danger" label="Check volume" />
						{:else if changed(row)}<Badge variant="accent" label="Edited" />{/if}
					</button>
				{/each}
			</div>

			<div role="tabpanel" id="{uid}-playback" aria-labelledby="{uid}-tab-{selected}" class="stack">
				<div class="times">
					<Input label="Trim start (s)" type="number" min="0" max={duration} step="0.001"
						bind:value={current.start} disabled={locked} aria-invalid={!!error}
						aria-describedby={error ? uid + '-trim' : undefined} />
					<Input label="Trim end (s)" type="number" min="0" max={duration} step="0.001"
						bind:value={current.end} disabled={locked} aria-invalid={!!error}
						aria-describedby={error ? uid + '-trim' : undefined} />
				</div>
				{#if error}
					<p role="alert" id="{uid}-trim">{error}</p>
				{:else}
					<p>Playback length · {(milliseconds(current.end) - milliseconds(current.start)) / 1000} s</p>
				{/if}
				<div class="line">
					<label for="{uid}-volume">Volume</label>
					<input id="{uid}-volume" type="range" min="0" max="100000" step="1"
						aria-invalid={!validVolume(current)}
						aria-valuetext={current.volume / 1000 + '%'} bind:value={current.volume}
						disabled={locked || current.muted} />
					<span>{current.volume / 1000}%</span>
				</div>
				<div class="line">
					<Checkbox label="Mute" bind:checked={current.muted} disabled={locked} />
					<Checkbox label="Loop" bind:checked={current.looping} disabled={locked} />
					<Checkbox label="Autoplay" bind:checked={current.autoplay} disabled={locked} />
				</div>
				<div class="line">
					<p>{current.captions ? 'WebVTT · ' + current.captions.language : 'No WebVTT track'}</p>
					<Button variant="secondary" disabled={locked} aria-haspopup="dialog"
						onclick={() => editor = current.captions
							? { ...current.captions, webvtt: current.captions.webvtt.replace(/^\uFEFF/, '').replaceAll('\r\n', '\n') }
							: { language: 'en', webvtt: 'WEBVTT\n\n' }}>
						{current.captions ? 'Edit captions' : 'Attach captions'}
					</Button>
				</div>
			</div>
			<div class="line">
				<Button disabled={locked || !dirty || invalid} onclick={() => run('save')}>Save changes</Button>
				<Button variant="ghost" disabled={locked || !dirty} onclick={() => {
					rows = rows.map((row) => draft(row.original));
					failure = message = '';
				}}>Discard changes</Button>
			</div>
		{:else}
			<p>No embedded audio or video on this slide.</p>
		{/if}

		<div class="stack">
			<h3>Narration</h3>
			<p id="{uid}-permission" aria-live="polite">{pending?.action === 'record' && permission === 'granted'
				? 'Recording narration for this slide.' : notices[permission]}</p>
			{#if pending?.action === 'record'}
				<Button variant="secondary" onclick={cancelRecording}>Cancel recording</Button>
			{:else}
				<Button variant="secondary" aria-describedby="{uid}-permission"
					disabled={locked || permission !== 'granted' || dirty || invalid}
					onclick={() => run('record')}>Record narration</Button>
			{/if}
		</div>
		<div class="stack">
			<h3>Export presentation</h3>
			<Select label="Export format" options={formats} bind:value={format} disabled={locked} />
			<Button variant="secondary" disabled={locked || dirty || invalid} onclick={() => run('export')}>Export</Button>
		</div>
		{#if failure}<p role="alert">{failure}</p>{/if}
		<p role="status" aria-live="polite" aria-atomic="true">
			{pending?.action === 'save' ? 'Saving changes…' : pending?.action === 'export' ? 'Requesting export…'
				: dirty ? 'Save or discard changes before recording or exporting.' : message}
		</p>
	{/if}
</section>

{#if editor && !locked}
	<Dialog open title="WebVTT captions" onClose={() => editor = undefined}>
		<div class="stack">
			<Input label="Language" maxlength={35} bind:value={editor.language} error={languageError} />
			<Textarea label="WebVTT track" rows={8} bind:value={editor.webvtt} error={trackError}
				hint="Separate cues with a blank line." />
		</div>
		{#snippet footer()}
			<Button variant="ghost" onclick={() => editor = undefined}>Cancel</Button>
			<Button disabled={!!languageError || !!trackError} onclick={applyCaptions}>Apply captions</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.panel, .stack, [role="tablist"] {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.panel {
		padding: var(--space-4);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
	}
	.panel > .stack {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}
	h2, h3, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	p, button span { color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
	[role="tablist"] { gap: var(--space-1); }
	.line, [role="tab"] {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}
	[role="tab"] {
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		padding: var(--space-2);
		font: inherit;
		text-align: start;
		color: inherit;
		cursor: pointer;
	}
	[role="tab"]:hover { background: var(--surface-hover); }
	[role="tab"]:active { background: var(--surface-pressed); }
	[role="tab"][aria-selected="true"] {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
		border-inline-start: var(--space-1) solid var(--accent);
	}
	strong, input, .line p { flex: 1; min-width: 0; overflow-wrap: anywhere; }
	input { accent-color: var(--accent); min-height: var(--control-height); }
	.times {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: var(--space-3);
	}
	button:focus-visible, input:focus-visible { outline: none; box-shadow: var(--focus-ring); }

	@media (pointer: coarse), (max-width: 767px) {
		button, input { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.panel, button { border-color: ButtonBorder; }
		[role="tab"][aria-selected="true"] { border-color: Highlight; }
		button:focus-visible, input:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
