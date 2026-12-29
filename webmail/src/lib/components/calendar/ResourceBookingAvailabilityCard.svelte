<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteDate, SvelteMap } from 'svelte/reactivity';
	import type { AvailabilityInterval, CalendarResource } from '$lib/types/jmap';

	export interface BookingResource extends Omit<CalendarResource, 'email'> {
		/** Local working hours for display in the resource's time zone. */
		workingHours: string;
		timeZone: string;
		minimumLeadMinutes: number;
	}

	export interface BookingSlot extends AvailabilityInterval {
		/** Unique within this resource. Start and end are ISO instants with offsets. */
		id: string;
		conflictPercentage: number;
		declined?: boolean;
		approvalRequired?: boolean;
		tentative?: boolean;
	}

	export type BookingStatus = 'available' | 'tentative' | 'conflict' | 'approval_required' | 'declined';

	function parseInstant(value: string): number {
		// Date.parse drops sub-millisecond digits that would still be sent on selection.
		if (typeof value !== 'string' ||
			!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,3}0*)?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.test(value)) return NaN;
		// Check the written day before applying its offset. Date.parse rolls February 30 into March.
		const day = value.slice(0, 10);
		const midnight = Date.parse(day);
		return Number.isFinite(midnight) && new SvelteDate(midnight).toISOString().startsWith(day)
			? Date.parse(value) : NaN;
	}

	// Preview only. Selecting a time never authorizes or submits a booking.
	function statusFor(slot: BookingSlot, policy: CalendarResource['bookingPolicy']): BookingStatus | null {
		if ([slot.declined, slot.approvalRequired, slot.tentative].some(
			flag => flag !== undefined && typeof flag !== 'boolean'
		)) return null;
		if (slot.declined) return 'declined';
		if (slot.conflictPercentage > 0) {
			return policy === 'decline-conflict' ? 'declined' : 'conflict';
		}
		if (policy === 'manual' || slot.approvalRequired) return 'approval_required';
		return slot.tentative ? 'tentative' : 'available';
	}
</script>

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { formatNumber, locale, localeCode, t } from '$lib/i18n';
	import { MAX_QUANTITY, validId } from './room-booking/roomBooking';

	let { resource, slots, nowMs, onSelect }: {
		resource: BookingResource;
		slots: readonly BookingSlot[];
		/** Snapshot time supplied by the caller, in epoch milliseconds. */
		nowMs: number;
		onSelect: (slot: BookingSlot) => void;
	} = $props();

	const uid = $props.id();
	let card: HTMLElement;

	// Card-specific strings follow the room picker's live locale.
	function label(en: string, zh: string, de: string) {
		return { en, zh, de }[$locale];
	}

	const resourceLabel = $derived(resource.resourceType === 'room' ? label('Room', '会议室', 'Raum')
		: resource.resourceType === 'equipment' ? label('Equipment', '设备', 'Gerät') : null);
	const validCapacity = $derived(resource.capacity == null || (
		Number.isSafeInteger(resource.capacity) && resource.capacity >= 0 && resource.capacity <= MAX_QUANTITY
	));
	const policies = $derived({
		'auto-accept': label('Auto-accept', '自动接受', 'Automatische Zusage'),
		manual: label('Delegate approval', '代理人审批', 'Freigabe durch Vertretung'),
		'decline-conflict': label('Decline on conflict', '冲突时拒绝', 'Bei Konflikt ablehnen')
	});
	const policyLabel = $derived(typeof resource.bookingPolicy === 'string' && Object.hasOwn(policies, resource.bookingPolicy)
		? policies[resource.bookingPolicy] : null);
	const statuses = $derived({
		available: label('Available', '可用', 'Verfügbar'),
		tentative: t('calendar.roster.tentative'),
		conflict: label('Conflict', '冲突', 'Konflikt'),
		approval_required: label('Approval required', '需要审批', 'Freigabe erforderlich'),
		declined: t('calendar.roster.declined')
	});
	const warning = $derived.by(() => {
		if (resource.minimumLeadMinutes === 0) {
			return label('This start time is in the past.', '开始时间已过。', 'Die Startzeit liegt in der Vergangenheit.');
		}
		const minutes = formatNumber(resource.minimumLeadMinutes);
		return label(
			`Short notice. Book at least ${minutes} min in advance.`,
			`预约时间过近。请至少提前 ${minutes} 分钟预约。`,
			`Zu kurzfristig. Bitte mindestens ${minutes} Min. im Voraus buchen.`
		);
	});

	const formatters = $derived.by(() => {
		void $locale;
		const { timeZone } = resource;
		// Intl may accept numeric offsets and ambiguous abbreviations such as PST.
		// Use region names (including Etc/*) or the explicit zero-offset names.
		if (typeof timeZone !== 'string' || !/^(?:UTC|GMT|[A-Za-z_]+\/\S+)$/i.test(timeZone)) return null;
		try {
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone, dateStyle: 'medium' });
			const options = {
				timeZone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'shortOffset'
			} as const;
			const minutes = new Intl.DateTimeFormat(localeCode(), options);
			const seconds = new Intl.DateTimeFormat(localeCode(), { ...options, second: '2-digit' });
			const milliseconds = new Intl.DateTimeFormat(localeCode(), { ...options, second: '2-digit', fractionalSecondDigits: 3 });
			return { day, minutes, seconds, milliseconds };
		} catch {
			return null;
		}
	});

	const rows = $derived.by(() => {
		void $locale;
		const { bookingPolicy, minimumLeadMinutes } = resource;
		const validLead = Number.isFinite(minimumLeadMinutes) && minimumLeadMinutes >= 0 &&
			Number.isFinite(nowMs) && nowMs >= 0;
		const percent = new Intl.NumberFormat(localeCode(), { style: 'percent', maximumSignificantDigits: 4 });

		function timeRange(start: number, end: number) {
			if (!formatters || !Number.isFinite(start) || !Number.isFinite(end) || start >= end) return null;
			const { day, minutes, seconds, milliseconds } = formatters;
			const clock = start % 1000 || end % 1000 ? milliseconds : start % 60_000 || end % 60_000 ? seconds : minutes;
			const startDay = day.format(start);
			const endDay = day.format(end);
			const from = clock.formatToParts(start);
			const until = clock.formatToParts(end);
			// Keep both offsets when a clock change falls inside the slot.
			const offset = (part: Intl.DateTimeFormatPart) => part.type === 'timeZoneName';
			const sameOffset = from.find(offset)?.value === until.find(offset)?.value;
			const startTime = from.filter((part) => !sameOffset || !offset(part))
				.map((part) => part.value).join('').trim();
			return `${startDay} · ${startTime} – ${startDay === endDay ? '' : endDay + ' '}${clock.format(end)}`;
		}

		const candidates: readonly BookingSlot[] = Array.isArray(slots) ? slots.filter(slot => slot != null) : [];
		const counts = new SvelteMap<string, number>();
		for (const slot of candidates) counts.set(slot.id, (counts.get(slot.id) ?? 0) + 1);
		return candidates.map((slot, index) => {
			const unique = validId(resource.id) && validId(slot.id) && counts.get(slot.id) === 1;
			const start = parseInstant(slot.start);
			const time = timeRange(start, parseInstant(slot.end));
			const amount = slot.conflictPercentage;
			const validAmount = Number.isFinite(amount) && amount >= 0 && amount <= 100;
			const status = unique && resourceLabel && policyLabel && validCapacity && time && validLead && validAmount
				? statusFor(slot, bookingPolicy) : null;
			const disabled = !status || status === 'conflict' || status === 'declined';
			return {
				slot, status, disabled,
				// Retire the native checked state if a refresh replaces or blocks this interval.
				key: JSON.stringify([resource.id, resource.resourceType, slot.id, slot.start, slot.end, status, unique ? null : index]),
				time: time ?? label('Invalid time', '时间无效', 'Ungültige Zeit'),
				percentage: validAmount ? percent.format(amount / 100) : null,
				shortNotice: time !== null && validLead && start - nowMs < minimumLeadMinutes * 60_000
			};
		});
	});

	$effect.pre(() => {
		const current = rows;
		const focused = document.activeElement;
		if (focused instanceof HTMLInputElement && card?.contains(focused)
			&& !current.some((row) => row.key === focused.dataset.slotKey)) {
			card.focus();
		}
	});
</script>

<section aria-label={resource.name} lang={$locale} bind:this={card} tabindex="-1">
	<Card title={resource.name}>
		<div class="details">
			<span>{resourceLabel ?? t('calendar.roster.status_unknown')}</span>
			<Badge variant="accent" label={policyLabel ?? t('calendar.roster.status_unknown')} />
			<span>{t('calendar.rooms.capacity_label')} {validCapacity && resource.capacity != null ? resource.capacity : t('calendar.roster.status_unknown')}</span>
			<span>{t('calendar.scheduling.working_hours')} {resource.workingHours} ({resource.timeZone})</span>
		</div>
		{#if rows.length}
			<fieldset>
				<legend>{label('Choose a time', '选择时段', 'Zeit auswählen')}</legend>
				{#each rows as row, index (row.key)}
					{@const id = `${uid}-slot-${index}`}
					<div class="slot" data-status={row.status}>
						<input
							type="radio" {id} name={uid} value={row.slot.id} data-slot-key={row.key} disabled={row.disabled}
							onchange={row.disabled ? undefined : () => onSelect(row.slot)}
						/>
						<label for={id}>
							<span class="time">{row.time}</span>
							<span class="status">{row.status ? statuses[row.status] : t('calendar.roster.status_unknown')}</span>
							<span id="{id}-conflicts">
								{label('Conflicts', '冲突比例', 'Konflikte')} {row.percentage ?? t('calendar.roster.status_unknown')}
							</span>
							{#if row.shortNotice}<span class="warning">{warning}</span>{/if}
						</label>
						{#if row.percentage}
							<meter min="0" max="100" low="0" high="0" optimum="0"
								value={row.slot.conflictPercentage} aria-labelledby="{id}-conflicts"></meter>
						{/if}
					</div>
				{/each}
			</fieldset>
		{:else}
			<p role="status">{label('No time slots found.', '没有可选时段。', 'Keine Zeitfenster gefunden.')}</p>
		{/if}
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
	.details, label {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
		color: var(--text-secondary);
	}
	fieldset, p {
		margin: var(--space-4) 0 0;
		padding: 0;
		border: 0;
		min-width: 0;
	}
	legend, .time {
		padding: 0;
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}
	.slot {
		position: relative;
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-height: var(--touch-target-min);
		padding: var(--space-2);
		margin-top: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	input {
		margin: 0;
		accent-color: var(--accent);
	}
	label {
		flex: 1;
		min-width: 0;
		cursor: pointer;
	}
	label::after {
		content: '';
		position: absolute;
		inset: 0;
	}
	.time, .warning { flex-basis: 100%; }
	.warning { font-weight: var(--weight-semibold); }
	meter { width: min(20%, var(--space-16)); }
	.status {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
	}
	.status::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		background: var(--text-secondary);
		border-radius: var(--radius-full);
	}
	[data-status='available'] .status::before { background: var(--success-solid); }
	[data-status='tentative'] .status::before { background: var(--warning-solid); }
	[data-status='approval_required'] .status::before { background: var(--info-solid); }
	[data-status='conflict'] .status::before,
	[data-status='declined'] .status::before { background: var(--danger-solid); }
	input:disabled + label { cursor: not-allowed; }
	.slot:has(:enabled):hover { background: var(--surface-hover); }
	.slot:has(:enabled):active { background: var(--surface-pressed); }
	.slot:has(:checked) {
		background: var(--surface-selected);
		border-color: var(--accent);
	}
	input:focus-visible { outline: none; }
	section:focus-visible, .slot:has(:focus-visible) { box-shadow: var(--focus-ring); }

	@media (forced-colors: active) {
		.slot .status::before { forced-color-adjust: none; background: CanvasText; }
		.slot { border-color: ButtonBorder; }
		.slot:has(:disabled) { border-color: GrayText; }
		.slot:has(:checked) { border-color: Highlight; }
		section:focus-visible, .slot:has(:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
