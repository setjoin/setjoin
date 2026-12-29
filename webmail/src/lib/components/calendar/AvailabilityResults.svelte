<svelte:options runes={true} />

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { t, locale, localeCode } from '$lib/i18n';
	import type { AvailabilityInterval, AvailabilityResult, AvailabilitySlot, AvailabilityWindow } from '$lib/types/jmap';
	import { MAX_PEOPLE, MAX_WINDOW, MINUTE, span as availabilitySpan } from './freebusy-grid/grid';

	let {
		result,
		labels,
		checkedAt,
		zone,
		loading = false,
		pickingKey = '',
		onPick
	}: {
		result: AvailabilityResult;
		labels: string[];
		checkedAt: number | null;
		zone: string;
		loading?: boolean;
		pickingKey?: string;
		onPick: (slot: AvailabilitySlot) => void;
	} = $props();

	const dateLocale = $derived.by(() => {
		void $locale;
		return localeCode();
	});
	const windows = $derived(Array.isArray(result.windows) && result.windows.length <= 7 && result.windows.every(window => {
		const range = availabilitySpan(window);
		return range && range.end - range.start <= MAX_WINDOW;
	}) ? result.windows.map((window) => ({ ...window, people: orderedPeople(window) })) : []);
	const hasUnknown = $derived(!Number.isSafeInteger(result.durationMinutes) || result.durationMinutes < 1 ||
		!windows.length || !Array.isArray(result.slots) || windows.some((window) =>
		!window.people.length || window.people.length !== windows[0].people.length ||
		window.people.some((person) => person.state === 'unknown')
	) || result.slots.some((slot) => {
		const time = availabilitySpan(slot);
		if (!time || !Number.isInteger(slot.windowIndex) || slot.conflictCount !== 0 ||
			!Number.isFinite(slot.score) || !Number.isSafeInteger(slot.contiguousFreeMinutes) ||
			slot.contiguousFreeMinutes < result.durationMinutes ||
			time.end - time.start !== BigInt(result.durationMinutes) * MINUTE) return true;
		const window = windows[slot.windowIndex];
		return !window || compareInstants(window.start, slot.start) > 0 || compareInstants(slot.end, window.end) > 0 ||
			windows.some(checked => checked.people.some(person => person.state === 'known' && person.busy.some(span =>
				compareInstants(span.start, slot.end) < 0 && compareInstants(slot.start, span.end) < 0
			)));
	}));
	const knownWithoutSlots = $derived(!hasUnknown && result.slots.length === 0);

	function zonedParts(date: Date): { year: string; month: string; day: string; hour: string; minute: string } {
		const parts = new Intl.DateTimeFormat('en-US', {
			timeZone: zone,
			year: 'numeric',
			month: '2-digit',
			day: '2-digit',
			hour: '2-digit',
			minute: '2-digit',
			hourCycle: 'h23'
		}).formatToParts(date);
		const get = (type: string) => parts.find((part) => part.type === type)?.value ?? '';
		return { year: get('year'), month: get('month'), day: get('day'), hour: get('hour'), minute: get('minute') };
	}

	function wallTime(time: number): number {
		const parts = zonedParts(new SvelteDate(time));
		return Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour, +parts.minute);
	}

	function isAmbiguous(iso: string): boolean {
		const time = Date.parse(iso);
		if (!Number.isFinite(time)) return false;
		const local = wallTime(time);
		// Try the offsets on both sides of a transition, including non-hour rollbacks.
		return [-86_400_000, 86_400_000].some(delta => {
			const other = time + delta + (local - wallTime(time + delta));
			return other !== time && wallTime(other) === local;
		});
	}

	function offsetLabel(iso: string): string {
		try {
			const part = new Intl.DateTimeFormat(dateLocale, {
				timeZone: zone,
				timeZoneName: 'shortOffset'
			}).formatToParts(new SvelteDate(iso)).find((item) => item.type === 'timeZoneName');
			return part?.value ?? '';
		} catch {
			return '';
		}
	}

	function fraction(iso: string): string {
		return (/\.(\d+)/.exec(iso)?.[1] ?? '').replace(/0+$/, '');
	}

	// Date.parse drops fractional digits beyond milliseconds.
	function compareInstants(a: string, b: string): number {
		const delta = Date.parse(a) - Date.parse(b);
		if (delta !== 0) return delta;
		const left = fraction(a);
		const right = fraction(b);
		return left === right ? 0 : left < right ? -1 : 1;
	}

	function formatClock(iso: string): string {
		const instant = new SvelteDate(iso);
		const digits = fraction(iso);
		const time = new Intl.DateTimeFormat(dateLocale, {
			timeZone: zone,
			hour: '2-digit',
			minute: '2-digit',
			second: instant.getUTCSeconds() || digits ? '2-digit' : undefined,
			fractionalSecondDigits: digits ? 3 : undefined,
			hourCycle: 'h23'
		}).formatToParts(instant).map(part => part.type === 'fractionalSecond' ? digits : part.value).join('');
		if (!isAmbiguous(iso)) return time;
		const offset = offsetLabel(iso);
		return offset ? `${time} (${offset})` : time;
	}

	const dayFormatter = $derived(new Intl.DateTimeFormat(dateLocale, {
		timeZone: zone,
		weekday: 'short',
		month: 'short',
		day: 'numeric'
	}));

	function formatDay(iso: string): string {
		return dayFormatter.format(new SvelteDate(iso));
	}

	function formatRange(start: string, end: string, windowStart = start): string {
		const from = formatDay(start);
		const to = formatDay(end);
		const startDate = start !== windowStart && from !== formatDay(windowStart) ? from + ' ' : '';
		const endDate = from !== to ? to + ' ' : '';
		return `${startDate}${formatClock(start)} – ${endDate}${formatClock(end)}`;
	}

	function formatCheckedAt(value: number): string {
		return new Intl.DateTimeFormat(dateLocale, {
			timeZone: zone,
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hourCycle: 'h23'
		}).format(new SvelteDate(value));
	}

	function freeGaps(window: AvailabilityWindow, busy: AvailabilityInterval[]): AvailabilityInterval[] {
		const gaps: AvailabilityInterval[] = [];
		let cursor = window.start;
		for (const span of busy) {
			if (compareInstants(span.start, cursor) > 0) gaps.push({ start: cursor, end: span.start });
			if (compareInstants(span.end, cursor) > 0) cursor = span.end;
		}
		if (compareInstants(cursor, window.end) < 0) gaps.push({ start: cursor, end: window.end });
		return gaps;
	}

	// Status, conflicts and gaps must all describe the same checked window.
	function orderedPeople(window: AvailabilityWindow): AvailabilityWindow['people'] {
		if (!Array.isArray(window.people) || window.people.length > MAX_PEOPLE || window.people.length < labels.length ||
			window.people.some(person => !person)) return [];
		const people = window.people.map((person) => {
			if (person.state !== 'known' || !Array.isArray(person.busy)) {
				return { index: person.index, state: 'unknown' as const };
			}
			const busy: AvailabilityInterval[] = [];
			for (const span of person.busy) {
				if (!availabilitySpan(span)) return { index: person.index, state: 'unknown' as const };
				if (compareInstants(span.end, window.start) <= 0 || compareInstants(span.start, window.end) >= 0) continue;
				busy.push({
					start: compareInstants(span.start, window.start) < 0 ? window.start : span.start,
					end: compareInstants(span.end, window.end) > 0 ? window.end : span.end
				});
			}
			busy.sort((a, b) => compareInstants(a.start, b.start));
			return { ...person, busy };
		}).sort((a, b) => a.index - b.index);
		return people.some((person, index) => person.index !== index) ? [] : people;
	}

	function busyRows(window: AvailabilityWindow): { index: number; span: AvailabilityInterval }[] {
		return window.people.flatMap((person) =>
			person.state === 'known' ? person.busy.map((span) => ({ index: person.index, span })) : []
		);
	}

	function personLabel(index: number): string {
		return labels[index] || (index === 0 ? t('calendar.roster.organizer') : t('calendar.roster.unknown_person'));
	}

	function stateLabel(person: AvailabilityWindow['people'][number]): string {
		if (person.state === 'unknown') return t('calendar.roster.status_unknown');
		return person.busy.length > 0 ? t('calendar.roster.status_busy') : t('calendar.roster.status_free');
	}
</script>

<div class="roster-results" aria-busy={loading}>
	{#if checkedAt != null}
		<p class="roster-hint">{t('calendar.roster.last_checked', { time: formatCheckedAt(checkedAt) })}</p>
	{/if}
	{#if hasUnknown}
		<p class="roster-hint" role="status">{t('calendar.roster.withheld')}</p>
	{/if}
	<div class="roster-windows">
		{#each windows as window, windowIndex (`${window.start}-${window.end}-${windowIndex}`)}
			<section class="roster-window" aria-label={`${formatDay(window.start)} ${formatRange(window.start, window.end)}`}>
				<h4>{formatDay(window.start)} · {formatRange(window.start, window.end)}</h4>
				<ul class="roster-people" aria-label={t('calendar.roster.people')}>
					{#each window.people as person (`${windowIndex}-${person.index}`)}
						{@const gaps = person.state === 'known' ? freeGaps(window, person.busy) : []}
						<li class="roster-person" class:unknown={person.state === 'unknown'}>
							<span class="roster-person-name">{personLabel(person.index)}</span>
							<span class="roster-person-state">{stateLabel(person)}</span>
							{#if person.state === 'known'}
								{#if person.busy.length > 0}
									<span class="roster-person-detail">{t('calendar.roster.busy_spans', { spans: person.busy.map((span) => formatRange(span.start, span.end, window.start)).join(', ') })}</span>
								{/if}
								<span class="roster-person-detail">
									{#if gaps.length > 0}
										{t('calendar.roster.free_gaps', { spans: gaps.map((gap) => formatRange(gap.start, gap.end, window.start)).join(', ') })}
									{:else}
										{t('calendar.roster.no_free_gaps')}
									{/if}
								</span>
							{/if}
						</li>
					{/each}
				</ul>
				<div class="roster-conflicts" aria-label={t('calendar.roster.conflicts')}>
					<h5>{t('calendar.roster.conflicts')}</h5>
					{#if busyRows(window).length > 0}
						<ul class="roster-conflict-list">
							{#each busyRows(window) as row, index (`${windowIndex}-${row.index}-${row.span.start}-${row.span.end}-${index}`)}
								<li class="roster-conflict-row">
									<span>{personLabel(row.index)}</span>
									<span>{formatRange(row.span.start, row.span.end, window.start)}</span>
								</li>
							{/each}
						</ul>
					{:else if window.people.length && !window.people.some((person) => person.state === 'unknown')}
						<p class="roster-hint">{t('calendar.roster.no_conflicts')}</p>
					{/if}
				</div>
			</section>
		{/each}
	</div>
	{#if knownWithoutSlots}
		<p class="roster-hint" role="status">{t('calendar.roster.no_match')}</p>
	{/if}
	{#if !hasUnknown && result.slots.length > 0}
		<div class="roster-slots">
			<h3>{t('calendar.roster.recommended', { n: String(result.slots.length) })}</h3>
			{#each result.slots as slot, index (`${slot.windowIndex}-${slot.start}-${slot.end}-${index}`)}
				{@const slotKey = `${slot.windowIndex}-${slot.start}-${slot.end}`}
				<button
					type="button"
					class="roster-slot"
					disabled={loading}
					onclick={() => onPick(slot)}
				>
					<span class="slot-time">
						{formatDay(slot.start)}
						<br />
						{formatRange(slot.start, slot.end)}
					</span>
					<span class="slot-meta">
						<span class="slot-score">{t('calendar.scheduling.score')} {slot.score}</span>
						<span class="slot-free-block">{t('calendar.scheduling.free_block', { n: String(slot.contiguousFreeMinutes) })}</span>
						{#if pickingKey === slotKey}
							<span class="slot-free-block">{t('calendar.roster.rechecking')}</span>
						{/if}
					</span>
				</button>
			{/each}
		</div>
	{/if}
</div>

<style>
	.roster-results {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		margin-top: var(--space-3);
		min-width: 0;
	}
	.roster-hint {
		color: var(--text-caption);
		font-size: var(--text-xs);
		margin: 0;
		overflow-wrap: anywhere;
	}
	.roster-windows {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.roster-window {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		background: var(--surface-card);
		min-width: 0;
	}
	.roster-window h4 {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.roster-people,
	.roster-conflict-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.roster-person {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: var(--space-1) var(--space-2);
		min-width: 0;
	}
	.roster-person-name {
		font-weight: var(--weight-medium);
		overflow-wrap: anywhere;
	}
	.roster-person-state {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.roster-person.unknown .roster-person-state {
		color: var(--warning-fg);
	}
	.roster-person-detail {
		flex-basis: 100%;
		font-size: var(--text-xs);
		color: var(--text-caption);
		overflow-wrap: anywhere;
	}
	.roster-conflicts {
		margin-top: var(--space-3);
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-2);
	}
	.roster-conflicts h5 {
		margin: 0 0 var(--space-1);
		font-size: var(--text-xs);
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.roster-conflict-row {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		font-size: var(--text-xs);
		color: var(--warning-fg);
		background: var(--warning-bg);
		border-radius: var(--radius-xs);
		padding: var(--space-1) var(--space-2);
		overflow-wrap: anywhere;
	}
	.roster-slots {
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
		max-height: min(50vh, var(--drawer-width-compact));
		overflow-y: auto;
	}
	.roster-slots h3 {
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin: 0 0 var(--space-2);
		font-weight: var(--weight-medium);
	}
	.roster-slot {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		width: 100%;
		min-height: var(--touch-target-min);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		cursor: pointer;
		text-align: left;
		font-size: var(--text-xs);
	}
	.roster-slot:hover {
		border-color: var(--success-solid);
		background: var(--success-bg);
	}
	.roster-slot:active {
		background: var(--surface-selected);
	}
	.roster-slot:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.roster-slot:disabled {
		cursor: wait;
		opacity: 0.7;
	}
	.slot-time {
		font-weight: var(--weight-medium);
		line-height: var(--leading-snug);
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.slot-meta {
		display: flex;
		flex-direction: column;
		align-items: flex-end;
		gap: var(--space-0-5);
		flex-shrink: 0;
		max-width: 100%;
	}
	.slot-score {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.slot-free-block {
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}

	@media (pointer: coarse) {
		.roster-slot {
			min-height: var(--touch-target-min);
		}
	}

	@media (max-width: 480px) {
		.slot-meta {
			align-items: flex-start;
			flex-shrink: 1;
		}
	}

	@media (forced-colors: active) {
		.roster-slot:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
		.roster-slot:disabled {
			color: GrayText;
			border-color: GrayText;
		}
	}
</style>
