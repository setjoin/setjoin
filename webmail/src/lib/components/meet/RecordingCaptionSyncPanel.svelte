<svelte:options runes={true} />

<script lang="ts" module>
	import type { Locale } from '$lib/i18n';

	interface Interval {
		readonly startMs: number;
		readonly endMs: number;
	}

	/** Authorized WebVTT metadata only. Use recording-relative, half-open intervals. */
	export interface RecordingCaptionTrack {
		readonly label?: string;
		readonly cues: readonly Interval[];
		/** Complete, ordered, disjoint consent gaps. Pass null for the track if unknown. */
		readonly consentGaps: readonly Interval[];
		/** Caption time minus the corresponding recording time. Positive means late. */
		readonly driftMs: number;
		readonly driftToleranceMs: number;
	}

	const maxDurationMs = 86_400_000;
	const maxIntervals = 86_400;

	function validInterval(range: Interval): boolean {
		return !!range && Number.isSafeInteger(range.startMs) && Number.isSafeInteger(range.endMs)
			&& range.startMs >= 0 && range.startMs < range.endMs && range.endMs <= maxDurationMs;
	}

	// Find the first gap ending after this cue starts. Even a regressing cue
	// must be checked, and a cue spanning several gaps counts only once.
	function overlapsGap(cue: Interval, gaps: readonly Interval[]): boolean {
		let low = 0;
		let high = gaps.length;
		while (low < high) {
			const mid = Math.floor((low + high) / 2);
			if (gaps[mid].endMs <= cue.startMs) low = mid + 1;
			else high = mid;
		}
		return low < gaps.length && gaps[low].startMs < cue.endMs;
	}

	function summarize(track: RecordingCaptionTrack | null) {
		if (!track) return null;
		const { label = '', cues, consentGaps, driftMs, driftToleranceMs } = track;
		if (typeof label !== 'string' || label.length > 256 ||
			!Array.isArray(cues) || !cues.length || cues.length > maxIntervals ||
			!Array.isArray(consentGaps) || consentGaps.length > maxIntervals ||
			!Number.isSafeInteger(driftMs) || Math.abs(driftMs) > maxDurationMs ||
			!Number.isSafeInteger(driftToleranceMs) || driftToleranceMs < 0 || driftToleranceMs > maxDurationMs) {
			return null;
		}

		let lastEnd = 0;
		for (const gap of consentGaps) {
			if (!validInterval(gap) || gap.startMs < lastEnd) return null;
			lastEnd = gap.endMs;
		}

		let ordered = true;
		let lastStart = 0;
		let redacted = 0;
		for (const cue of cues) {
			if (!validInterval(cue)) return null;
			// WebVTT permits simultaneous starts and overlapping subtitle cues.
			if (cue.startMs < lastStart) ordered = false;
			lastStart = cue.startMs;
			if (overlapsGap(cue, consentGaps)) redacted++;
		}
		return {
			label: label.replace(/[\p{Bidi_Control}\p{Cc}\p{Cf}\p{Cs}\u2028\u2029\ufffe\uffff]/gu, '').trim(),
			ordered, total: cues.length, redacted, driftMs, driftToleranceMs,
			exceedsTolerance: Math.abs(driftMs) > driftToleranceMs,
		};
	}

	const en = {
		title: 'Caption sync', unavailable: 'Caption timing unavailable.',
		ordered: 'Cue start times are in order.', unordered: 'Cue start times are out of order.',
		drift: 'Caption offset', tolerance: 'Allowed offset', total: 'WebVTT cues',
		redacted: 'Cues redacted due to missing consent',
		early: 'Captions appear too early.', late: 'Captions appear too late.',
		review: 'Please check the timing before playback.',
		check: 'Check again', checking: 'Checking timing…', failed: 'Timing check failed. Please try again.',
	};
	const messages = {
		en,
		zh: {
			title: '字幕同步', unavailable: '字幕时间信息暂不可用。',
			ordered: '字幕开始时间顺序正确。', unordered: '字幕开始时间顺序有误。',
			drift: '字幕偏移量', tolerance: '允许的偏移量', total: 'WebVTT 字幕条数',
			redacted: '因未获同意而隐去的字幕条数',
			early: '字幕显示过早。', late: '字幕显示过晚。', review: '请您在播放前检查字幕时间。',
			check: '重新检查', checking: '正在检查字幕时间…', failed: '检查失败。请您重试。',
		},
		de: {
			title: 'Untertitelsynchronisierung', unavailable: 'Zeitangaben für Untertitel nicht verfügbar.',
			ordered: 'Die Startzeiten sind chronologisch geordnet.', unordered: 'Die Startzeiten sind nicht chronologisch geordnet.',
			drift: 'Zeitversatz', tolerance: 'Zulässiger Zeitversatz', total: 'WebVTT-Untertitel',
			redacted: 'Wegen fehlender Einwilligung ausgeblendete Untertitel',
			early: 'Die Untertitel erscheinen zu früh.', late: 'Die Untertitel erscheinen zu spät.',
			review: 'Bitte prüfen Sie die Zeitangaben vor der Wiedergabe.',
			check: 'Erneut prüfen', checking: 'Zeitangaben werden geprüft…', failed: 'Prüfung fehlgeschlagen. Bitte versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	interface Props {
		track: RecordingCaptionTrack | null;
		/** The player supplies a new snapshot after checking. Omit for read-only use. */
		onRecheck?: () => void | Promise<void>;
	}

	let { track, onRecheck }: Props = $props();
	const id = $props.id();
	const report = $derived(summarize(track));
	const copy = $derived(messages[$locale]);
	const separator = $derived($locale === 'zh' ? '' : ' ');
	const language = $derived.by(() => {
		void $locale;
		return localeCode();
	});
	const signed = $derived(new Intl.NumberFormat(language, { signDisplay: 'exceptZero' }));
	const unsigned = $derived(new Intl.NumberFormat(language, { signDisplay: 'never' }));

	let heading: HTMLHeadingElement;
	let actions: HTMLDivElement | undefined = $state();
	let pending = $state<symbol | null>(null);
	let failed = $state(false);
	const recheck = $derived(report && typeof onRecheck === 'function' ? { run: onRecheck } : null);
	const canRecheck = $derived(recheck !== null);
	let prevTrack: RecordingCaptionTrack | null | undefined;
	let prevCanRecheck: boolean | undefined;

	// A new report supersedes outstanding checks. Move focus before the action disappears.
	$effect.pre(() => {
		if (track === prevTrack && canRecheck === prevCanRecheck) return;
		prevTrack = track;
		prevCanRecheck = canRecheck;
		if (!canRecheck && actions?.contains(document.activeElement)) heading.focus();
		pending = null;
		failed = false;
	});

	async function check() {
		if (!recheck || pending) return;
		const request = Symbol();
		pending = request;
		failed = false;
		try {
			await recheck.run();
		} catch {
			if (pending === request) failed = true;
		} finally {
			if (pending === request) pending = null;
		}
	}
</script>

<section class="caption-sync" lang={$locale} aria-labelledby="{id}-title">
	<h2 id="{id}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
	{#if report?.label}<bdi dir="auto">{report.label}</bdi>{/if}
	<div role="status" aria-atomic="true" id="{id}-status">
		{#if pending}
			<p>{copy.checking}</p>
		{:else if report}
			{@const warning = !report.ordered || report.exceedsTolerance}
			{@const order = report.ordered ? copy.ordered : copy.unordered}
			{@const drift = report.driftMs < 0 ? copy.early : copy.late}
			<div class="sync-outcome" class:sync-warning={warning}>
				<Icon name={warning ? 'AlertTriangle' : 'CheckCircle2'} size={16} aria-hidden="true" />
				<p>
					{order}{#if report.exceedsTolerance}{separator}<strong>{drift}</strong>{/if}{#if warning}{separator}{copy.review}{/if}
				</p>
			</div>
			{#if failed}<p>{copy.failed}</p>{/if}
		{:else}
			<p>{copy.unavailable}</p>
		{/if}
	</div>
	{#if report}
		<dl>
			<dt>{copy.drift}</dt><dd>{signed.format(report.driftMs)} ms</dd>
			<dt>{copy.tolerance}</dt><dd>±{unsigned.format(report.driftToleranceMs)} ms</dd>
			<dt>{copy.total}</dt><dd>{unsigned.format(report.total)}</dd>
			<dt>{copy.redacted}</dt><dd>{unsigned.format(report.redacted)}</dd>
		</dl>
	{/if}
	{#if recheck}
		<div bind:this={actions}>
			<Button variant="secondary" aria-describedby="{id}-status" aria-busy={pending !== null}
				aria-disabled={pending !== null} onclick={() => void check()}>
				{pending ? copy.checking : copy.check}
			</Button>
		</div>
	{/if}
</section>

<style>
	section, [role='status'] {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	section {
		padding: var(--space-3);
		background: var(--surface-card);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); font-weight: var(--weight-semibold); }
	bdi { font-weight: var(--weight-medium); }
	.sync-outcome {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr);
		gap: var(--space-2);
		align-items: center;
		padding: var(--space-2);
		background: var(--success-bg);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.sync-warning { background: var(--warning-bg); }
	dl {
		display: grid;
		grid-template-columns: 1fr auto;
		gap: var(--space-1) var(--space-3);
	}
	dt { color: var(--text-secondary); }
	dd { font-variant-numeric: tabular-nums; text-align: end; }
	.caption-sync :global(button.sj-btn) {
		min-height: var(--control-height);
		max-width: 100%;
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.caption-sync :global(button.sj-btn[aria-disabled='true']),
	.caption-sync :global(button.sj-btn[aria-disabled='true']:hover) {
		cursor: not-allowed;
		background: var(--surface-sunken);
		border-color: var(--text-caption);
		color: var(--text-secondary);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.caption-sync :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.caption-sync :global(button.sj-btn) { border-color: var(--text-caption); }
		h2:focus-visible, .caption-sync :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, dt, .sync-outcome { border-color: CanvasText; color: CanvasText; }
		.caption-sync :global(button.sj-btn) { border-color: ButtonBorder; box-shadow: none; }
		.caption-sync :global(button.sj-btn[aria-disabled='true']),
		.caption-sync :global(button.sj-btn[aria-disabled='true']:hover) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus-visible, .caption-sync :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
