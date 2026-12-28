<svelte:options runes={true} />

<script lang="ts">
	import { Button, Card, Input, Select } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { copy } from './copy';
	import {
		validateBooking,
		visibleSchedule,
		type Booking,
		type BookingError,
		type Capability,
		type CompanyScope,
		type ScheduleSnapshot
	} from './schedule';

	interface Props {
		enabled?: boolean;
		scope?: CompanyScope;
		capability?: Capability;
		snapshot?: ScheduleSnapshot;
		/** Synchronous preview notification only. No session fields or persistence. */
		onPreview?: (booking: Booking) => void;
	}

	let { enabled = false, scope, capability = 'revoked', snapshot, onPreview }: Props = $props();

	const statusId = $props.id();
	const labels = $derived(copy[$locale]);
	const schedule = $derived(enabled ? visibleSchedule(scope, capability, snapshot) : null);
	const assetOptions = $derived([
		{ value: '', label: labels.choose },
		...(schedule ? Array.from(schedule.assets, ([value, label]) => ({ value, label })) : [])
	]);
	const formatter = $derived.by(() => {
		// localeCode reads the store synchronously. Subscribe for live changes.
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC',
			dateStyle: 'medium',
			timeStyle: 'medium',
			hourCycle: 'h23'
		});
	});

	let assetId = $state('');
	let kind = $state<Booking['kind']>('rental');
	let start = $state('');
	let end = $state('');
	let previews = $state.raw<readonly Booking[]>([]);
	let feedback = $state<'added' | 'cleared' | 'check' | null>(null);

	function resetDraft() {
		assetId = '';
		kind = 'rental';
		start = '';
		end = '';
		feedback = null;
	}

	$effect.pre(() => {
		// A replacement view, loss of access or company/identity switch invalidates
		// the entire local preview. Locale changes leave the draft intact.
		void schedule;
		void capability;
		previews = [];
		resetDraft();
	});

	const bookings = $derived(schedule ? [...schedule.bookings, ...previews] : []);
	const rows = $derived.by(() => {
		if (!schedule) return [];
		const { assets, bookings: existing } = schedule;
		return bookings
			.map((booking, index) => ({
				booking,
				name: assets.get(booking.assetId),
				preview: index >= existing.length,
				index
			}))
			.sort((a, b) => Date.parse(a.booking.startUtc) - Date.parse(b.booking.startUtc));
	});

	// datetime-local supplies wall-clock fields. Interpret them directly as UTC.
	function asUtc(value: string) {
		return value.length === 16 ? value + ':00Z' : value + 'Z';
	}

	const candidate = $derived<Booking>({
		assetId,
		kind,
		startUtc: asUtc(start),
		endUtc: asUtc(end)
	});
	const error = $derived<BookingError | null>(
		schedule && capability === 'schedule'
			? validateBooking(candidate, schedule.assets, bookings)
			: 'unavailable'
	);
	const issue = $derived(feedback === 'check' || (assetId && start && end) ? error : null);
	const timeInvalid = $derived(issue === 'invalidOrder' || issue === 'invalidTime' || issue === 'overlap');

	function add(event: SubmitEvent) {
		event.preventDefault();
		if (!schedule || capability !== 'schedule') return;
		if (error) {
			feedback = 'check';
			return;
		}
		const booking = candidate;
		previews = [...previews, booking];
		resetDraft();
		feedback = 'added';
		onPreview?.({ ...booking });
	}

	function clearPreview() {
		previews = [];
		resetDraft();
		feedback = 'cleared';
	}
</script>

{#if enabled}
	{#if schedule}
		<section lang={$locale} aria-label={labels.title}>
			<Card title={labels.title}>
				{#if schedule.assets.size === 0}
					<p role="status">{labels.empty}</p>
				{:else}
					{#if capability === 'schedule'}
						<form novalidate onsubmit={add} oninput={() => (feedback = null)}>
							<p>{labels.hint}</p>
							<div class="fields">
								<Select
									label={labels.asset}
									bind:value={assetId}
									options={assetOptions}
									aria-invalid={issue === 'assetRequired'}
									aria-describedby={issue === 'assetRequired' ? statusId : undefined}
									required
								/>
								<Select
									label={labels.kind}
									bind:value={kind}
									options={[
										{ value: 'rental', label: labels.rental },
										{ value: 'maintenance', label: labels.maintenance }
									]}
								/>
								<Input
									type="datetime-local"
									label={labels.start}
									bind:value={start}
									aria-invalid={timeInvalid}
									aria-describedby={timeInvalid ? statusId : undefined}
									required
								/>
								<Input
									type="datetime-local"
									label={labels.end}
									bind:value={end}
									aria-invalid={timeInvalid}
									aria-describedby={timeInvalid ? statusId : undefined}
									required
								/>
							</div>
							<div class="actions">
								<Button type="submit">{labels.add}</Button>
								{#if previews.length}
									<Button variant="secondary" onclick={clearPreview}>{labels.clear}</Button>
								{/if}
							</div>
							<p id={statusId} role="status" aria-live="polite" class:invalid={issue !== null}>
								{#if issue}
									{labels[issue]}
								{:else if feedback === 'added' || feedback === 'cleared'}
									{labels[feedback]}
								{/if}
							</p>
						</form>
					{:else}
						<p role="status">{labels.readOnly}</p>
					{/if}
					<h3>{labels.schedule}</h3>
					{#if rows.length}
						<ol>
							{#each rows as row (row.index)}
								<li>
									<div>
										<strong>{row.name}</strong>
										{labels[row.booking.kind]}
										{#if row.preview}<span>({labels.preview})</span>{/if}
									</div>
									<div class="window">
										<time datetime={row.booking.startUtc}>{formatter.format(Date.parse(row.booking.startUtc))}</time>
										–
										<time datetime={row.booking.endUtc}>{formatter.format(Date.parse(row.booking.endUtc))}</time>
									</div>
								</li>
							{/each}
						</ol>
					{:else}
						<p>{labels.noBookings}</p>
					{/if}
				{/if}
			</Card>
		</section>
	{:else}
		<p lang={$locale} role="status" aria-live="polite">{labels.unavailable}</p>
	{/if}
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	p, ol, h3 {
		margin: 0;
	}
	p, .window {
		color: var(--text-secondary);
	}
	form, .fields {
		display: grid;
		gap: var(--space-3);
	}
	.fields {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
	}
	.fields > :global(*) {
		min-width: 0;
	}
	.actions, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.invalid {
		color: var(--danger-fg);
	}
	h3 {
		margin-block: var(--space-4) var(--space-2);
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
	}
	ol {
		padding: 0;
		list-style: none;
	}
	li {
		justify-content: space-between;
		border-top: 1px solid var(--border-subtle);
		padding-block: var(--list-item-py);
	}
	strong {
		margin-inline-end: var(--space-2);
	}
	.window {
		font-variant-numeric: tabular-nums;
	}
</style>
