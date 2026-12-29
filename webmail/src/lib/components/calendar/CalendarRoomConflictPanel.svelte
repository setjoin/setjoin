<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';
	import type { AvailabilityInterval } from '$lib/types/jmap';
	import { MAX_QUANTITY } from './room-booking/roomBooking';

	/** One room, with whole-minute ISO timestamps including Z or a numeric offset. */
	export interface RoomConflicts {
		roomName: string;
		capacity: number | null;
		attendeeCount: number;
		requested: AvailabilityInterval;
		setupMinutes: number;
		teardownMinutes: number;
		/** Snapshot clock in epoch milliseconds, including for the setup cutoff. */
		nowMs: number;
		/** Occupied intervals include existing reservations' own buffers. */
		busy: readonly AvailabilityInterval[];
		/** Same-room suggestions. Only explicitly available slots can be selected. */
		alternatives: readonly (AvailabilityInterval & { available: boolean })[];
	}

	type Span = { start: number; end: number };
	type Choice = { key: string; time: Span; slot: AvailabilityInterval };

	function instant(value: string) {
		if (typeof value !== 'string' || value.length > 32 ||
			!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d(?::00(?:\.0{1,3})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) return NaN;
		// Date.parse normalizes impossible dates such as February 30.
		const day = value.slice(0, 10);
		const midnight = Date.parse(day);
		return Number.isFinite(midnight) && new SvelteDate(midnight).toISOString().startsWith(day)
			? Date.parse(value) : NaN;
	}

	function span(interval: AvailabilityInterval): Span | null {
		const start = instant(interval?.start);
		const end = instant(interval?.end);
		return start < end ? { start, end } : null;
	}

	function snapshot(data: RoomConflicts | null) {
		if (!data || typeof data.roomName !== 'string' || data.roomName.length > 512) return null;
		const name = data.roomName.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
		const { capacity, attendeeCount, setupMinutes, teardownMinutes, busy, alternatives, nowMs } = data;
		const requested = span(data.requested);
		if (!name || !requested || !Number.isSafeInteger(nowMs) || nowMs < 0 ||
			!Number.isSafeInteger(attendeeCount) || attendeeCount < 1 || attendeeCount > MAX_QUANTITY ||
			(capacity !== null && (!Number.isSafeInteger(capacity) || capacity < 0 || capacity > MAX_QUANTITY)) ||
			![setupMinutes, teardownMinutes].every(n => Number.isInteger(n) && n >= 0 && n <= 1440) ||
			!Array.isArray(busy) || busy.length > 256 ||
			!Array.isArray(alternatives) || alternatives.length > 64) return null;

		const before = setupMinutes * 60_000;
		const after = teardownMinutes * 60_000;
		const occupied: Span[] = [];
		for (const interval of busy) {
			const time = span(interval);
			if (!time) return null;
			occupied.push(time);
		}

		// Half-open intervals allow an existing booking to end exactly at setup.
		function overlaps(slot: Span, hold: Span) {
			return hold.start < slot.end + after && hold.end > slot.start - before;
		}
		const clashes = occupied.filter(hold => overlaps(requested, hold)).map(hold => ({
			hold,
			setup: before > 0 && hold.start < requested.start,
			meeting: hold.start < requested.end && hold.end > requested.start,
			teardown: after > 0 && hold.end > requested.end
		}));
		const fits = capacity !== null && attendeeCount <= capacity;
		const choices: Choice[] = [];
		if (fits && clashes.length) {
			const candidates = Array.from(alternatives, slot => ({ slot, time: span(slot) }));
			for (const { slot, time } of candidates) {
				if (!time || slot.available !== true || time.start - before < nowMs ||
					time.end - time.start !== requested.end - requested.start ||
					occupied.some(hold => overlaps(time, hold)) ||
					candidates.some(other => other.time !== time && other.time?.start === time.start)) continue;
				choices.push({
					key: JSON.stringify([name, time.start, time.end]),
					time, slot: { start: slot.start, end: slot.end }
				});
			}
		}
		return { name, requested, setupMinutes, teardownMinutes, attendeeCount, capacity, fits, clashes, choices };
	}

	const en = {
		title: 'Room conflicts', requested: 'Requested time', setup: 'Setup', teardown: 'Teardown',
		minutes: 'min', attendees: 'Attendees', capacity: 'Capacity', unknown: 'Unknown',
		unavailable: 'Room booking details are unavailable. Please try again.',
		tooSmall: 'Please choose a larger room.', unverified: 'Please check the room capacity.',
		clear: 'No room conflicts found.', conflict: 'The room is occupied during setup, the meeting or teardown.',
		busy: 'Conflicting reservations', meeting: 'Double booking', before: 'Setup overlap', after: 'Teardown overlap',
		alternatives: 'Alternative times', none: 'No suitable alternative times found.',
		select: 'Use this time', retry: 'Try again', pending: 'Please wait…', failed: 'The request failed. Please try again.'
	};
	const copy = {
		en,
		zh: {
			title: '会议室冲突', requested: '申请时段', setup: '会前布置', teardown: '会后清理',
			minutes: '分钟', attendees: '参会人数', capacity: '容纳人数', unknown: '未知',
			unavailable: '暂时无法查询会议室的可用时段，请您重试。',
			tooSmall: '请您选择更大的会议室。', unverified: '请您确认会议室可容纳的人数。',
			clear: '未发现会议室冲突。', conflict: '您申请的时段或缓冲时间内已有预订。',
			busy: '冲突的预订', meeting: '重复预订', before: '会前布置时间冲突', after: '会后清理时间冲突',
			alternatives: '备选时段', none: '未找到合适的备选时段。',
			select: '使用此时段', retry: '重试', pending: '请稍候…', failed: '请求失败，请您重试。'
		},
		de: {
			title: 'Raumkonflikte', requested: 'Gewünschter Zeitraum', setup: 'Aufbau', teardown: 'Abbau',
			minutes: 'Min.', attendees: 'Teilnehmende', capacity: 'Kapazität', unknown: 'Unbekannt',
			unavailable: 'Die Raumverfügbarkeit ist unbekannt. Bitte versuchen Sie es erneut.',
			tooSmall: 'Bitte wählen Sie einen größeren Raum.', unverified: 'Bitte prüfen Sie die Raumkapazität.',
			clear: 'Keine Raumkonflikte gefunden.', conflict: 'Der Raum ist während Ihres Termins oder der Pufferzeiten belegt.',
			busy: 'Überschneidungen', meeting: 'Doppelbuchung', before: 'Konflikt beim Aufbau', after: 'Konflikt beim Abbau',
			alternatives: 'Alternative Zeiten', none: 'Keine passenden Alternativzeiten gefunden.',
			select: 'Zeit übernehmen', retry: 'Erneut versuchen', pending: 'Bitte warten…',
			failed: 'Die Anfrage ist fehlgeschlagen. Bitte versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Button, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { conflicts, onSelect, onRetry }: {
		conflicts: RoomConflicts | null;
		/** Suggest a change only. The parent rechecks availability before booking. */
		onSelect?: (slot: AvailabilityInterval) => void | Promise<void>;
		onRetry?: () => void | Promise<void>;
	} = $props();

	let panel: HTMLElement;
	const text = $derived(copy[$locale]);
	const currentConflicts = $derived(conflicts);
	const selectHandler = $derived(onSelect);
	const retryHandler = $derived(onRetry);
	const view = $derived(snapshot(currentConflicts));
	const formats = $derived.by(() => {
		void $locale;
		const language = localeCode();
		const day = new Intl.DateTimeFormat(language, { dateStyle: 'medium' });
		const clock = new Intl.DateTimeFormat(language, {
			hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'shortOffset'
		});
		return {
			number: new Intl.NumberFormat(language).format,
			range({ start, end }: Span) {
				const from = day.format(start);
				const to = day.format(end);
				return from + ' · ' + clock.format(start) + ' – ' + (from === to ? '' : to + ' ') + clock.format(end);
			}
		};
	});

	// Replacing the snapshot or its active callback isolates feedback from earlier requests.
	const feedback = $derived.by(() => {
		void (view ? selectHandler : retryHandler);
		const state = $state({ pending: false, failed: false });
		return state;
	});
	const summary = $derived.by(() => {
		const messages: string[] = [];
		if (!view) {
			messages.push(text.unavailable);
		} else {
			if (view.clashes.length) messages.push(text.conflict);
			else if (view.fits) messages.push(text.clear);
			if (!view.fits) messages.push(view.capacity === null ? text.unverified : text.tooSmall);
		}
		if (feedback.pending) messages.push(text.pending);
		if (feedback.failed) messages.push(text.failed);
		return messages.join($locale === 'zh' ? '' : ' ');
	});

	function action(key: string) {
		if (!view) return key === 'retry' && typeof onRetry === 'function' ? onRetry : null;
		const choice = view.choices.find(item => item.key === key);
		const select = onSelect;
		return choice && typeof select === 'function' ? () => select({ ...choice.slot }) : null;
	}

	$effect.pre(() => {
		// Track changes even when no button has focus on the first run.
		const pending = feedback.pending;
		void onSelect;
		void onRetry;
		const focused = document.activeElement;
		if (!(focused instanceof HTMLButtonElement) || !panel?.contains(focused)) return;
		if (pending || !action(focused.dataset.roomAction ?? '')) panel.focus();
	});

	async function request(key: string) {
		const status = feedback;
		const run = action(key);
		if (!run || status.pending) return;
		status.pending = true;
		status.failed = false;
		try {
			await run();
		} catch {
			status.failed = true;
		} finally {
			status.pending = false;
		}
	}
</script>

<section aria-label={text.title} lang={$locale} bind:this={panel} tabindex="-1">
	<Card title={text.title}>
		<div class="room-conflict">
			{#if view}
				<h3><bdi dir="auto">{view.name}</bdi></h3>
				<p>{text.requested} · {formats.range(view.requested)}</p>
				<dl>
					<div><dt>{text.setup}</dt><dd>{formats.number(view.setupMinutes)} {text.minutes}</dd></div>
					<div><dt>{text.teardown}</dt><dd>{formats.number(view.teardownMinutes)} {text.minutes}</dd></div>
					<div><dt>{text.attendees}</dt><dd>{formats.number(view.attendeeCount)}</dd></div>
					<div><dt>{text.capacity}</dt><dd>{view.capacity === null ? text.unknown : formats.number(view.capacity)}</dd></div>
				</dl>
			{/if}
			<p role="status" aria-atomic="true" class:room-clear={view?.fits && !view.clashes.length}>
				{summary}
			</p>
			{#if view?.clashes.length}
				<h3>{text.busy}</h3>
				<ul aria-label={text.busy}>
					{#each view.clashes as clash (clash)}
						<li>
							<span>{formats.range(clash.hold)}</span>
							{#if clash.meeting}<strong>{text.meeting}</strong>{/if}
							{#if clash.setup}<strong>{text.before}</strong>{/if}
							{#if clash.teardown}<strong>{text.after}</strong>{/if}
						</li>
					{/each}
				</ul>
				{#if view.fits}
					<h3>{text.alternatives}</h3>
					{#if view.choices.length}
						<ul aria-label={text.alternatives}>
							{#each view.choices as item (item.key)}
								{@const range = formats.range(item.time)}
								<li>
									<span>{range}</span>
									{#if typeof onSelect === 'function'}
										<Button variant="secondary" data-room-action={item.key}
											aria-label="{text.select} {range}" disabled={feedback.pending}
											onclick={() => void request(item.key)}>{text.select}</Button>
									{/if}
								</li>
							{/each}
						</ul>
					{:else}
						<p>{text.none}</p>
					{/if}
				{/if}
			{:else if !view && typeof onRetry === 'function'}
				<Button variant="secondary" data-room-action="retry" disabled={feedback.pending}
					onclick={() => void request('retry')}>{text.retry}</Button>
			{/if}
		</div>
	</Card>
</section>

<style>
	section {
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	.room-conflict {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-2);
	}
	h3, p, dl, dd, ul { margin: 0; }
	h3, strong, dd { font-size: var(--text-sm); font-weight: var(--weight-semibold); }
	h3:first-child { font-size: var(--text-md); }
	dl, li {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2) var(--space-4);
		padding-block: var(--space-2);
	}
	dt, li span { color: var(--text-secondary); }
	ul { list-style: none; padding: 0; }
	li { border-top: 1px solid var(--border-default); }
	li span { flex-grow: 1; }
	strong, [role='status'] {
		background: var(--warning-bg);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
	}
	[role='status'] { padding: var(--space-2); }
	[role='status']::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		vertical-align: middle;
		background: var(--warning-solid);
		border-radius: var(--radius-full);
	}
	.room-clear { background: var(--success-bg); }
	.room-clear::before { background: var(--success-solid); }
	.room-conflict :global(button) {
		justify-self: start;
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.room-conflict :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		section:focus-visible, .room-conflict :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, dt, li span { color: CanvasText; }
		strong, [role='status'] { color: CanvasText; border: 1px solid ButtonBorder; }
		[role='status']::before { forced-color-adjust: none; background: CanvasText; border: 1px solid CanvasText; }
		li, .room-conflict :global(button) { border-color: ButtonBorder; box-shadow: none; }
		.room-conflict :global(button:disabled) { color: GrayText; border-color: GrayText; }
		section:focus-visible, .room-conflict :global(button:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
