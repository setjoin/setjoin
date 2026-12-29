<svelte:options runes={true} />

<!--
	/book/[slug] — the PUBLIC self-service booking page (feature #6). Standalone:
	no app shell, no session/JMAP fetch — only /api/public/booking/* (see
	+layout.svelte's auth guard exemption for /book/*). Renders open slots in
	the BOOKER'S browser timezone (Intl.DateTimeFormat) while noting the page's
	own timezone; picking a slot reveals the details form (honeypot "website"
	field hidden but present for every real browser); submit sends a
	double-opt-in verification email — no calendar event exists yet.
-->

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { page } from '$app/state';
	import { Card, Button, Input, Textarea } from '$lib/components/ui';
	import { locale, localeCode, t } from '$lib/i18n';
	import type { TransportError } from '$lib/errors';
	import { bookingTimes, localWeek, queryDates } from '../window';
	import {
		getBookingPage,
		getBookingSlots,
		submitBooking,
		BookingNotFoundError,
		BookingSlotGoneError,
		type PublicBookingMeta,
		type BookingSlot
	} from '$lib/api/publicBooking';

	const slug = $derived(page.params.slug ?? '');
	const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
	const language = $derived.by(() => {
		void $locale;
		return localeCode();
	});
	const times = $derived(bookingTimes(language));

	let meta = $state<PublicBookingMeta | null>(null);
	let notFound = $state(false);
	let loading = $state(true);
	let loadError = $state(false);
	let slots = $state<BookingSlot[]>([]);
	let anchor = $state(Date.now());
	let weekOffset = $state(0);
	const week = $derived(localWeek(anchor, weekOffset));
	const slotsByDay = $derived(times.group(slots));
	let selectedSlot = $state<BookingSlot | null>(null);
	let email = $state('');
	let name = $state('');
	const answers = new SvelteMap<string, string>();
	let website = $state(''); // honeypot
	let submitting = $state(false);
	let submitError = $state('');
	let receipt = $state<{ slot: BookingSlot; email: string; sent: boolean } | null>(null);
	let conflict = $state(false);
	let notice = $state<HTMLDivElement>();
	let request = 0;

	// SvelteKit can reuse this component for another slug. No response or
	// private draft from a previous page may appear on its replacement.
	$effect(() => {
		const target = slug;
		untrack(() => {
			anchor = Date.now();
			weekOffset = 0;
			meta = null;
			selectedSlot = null;
			receipt = null;
			conflict = false;
			submitting = false;
			email = '';
			name = '';
			website = '';
			submitError = '';
			answers.clear();
			void load(target, true);
		});
		return () => { request++; };
	});

	async function load(target: string, refreshMeta = false) {
		const id = ++request;
		const current = () => id === request && slug === target;
		loading = true;
		loadError = false;
		notFound = false;
		slots = [];
		try {
			const info = refreshMeta || !meta ? await getBookingPage(target) : meta;
			if (!current()) return;
			const { from, to } = queryDates(week, info.timezone, language);
			const available = await getBookingSlots(target, from, to);
			if (!current()) return;
			// A retry can replace the form. Keep drafts only for unchanged prompts.
			if (refreshMeta && meta) {
				for (const { id: key, label } of meta.questions) {
					if (!info.questions.some((q) => q.id === key && q.label === label)) answers.delete(key);
				}
			}
			meta = info;
			slots = available.filter((slot) => {
				const start = Date.parse(slot.start);
				return start >= week.start && start < week.end;
			});
		} catch (error) {
			if (!current()) return;
			if (error instanceof BookingNotFoundError) notFound = true;
			else loadError = true;
		} finally {
			if (current()) loading = false;
		}
	}

	function changeWeek(delta: number) {
		if (loading || submitting || weekOffset + delta < 0) return;
		conflict = false;
		weekOffset += delta;
		void load(slug);
	}

	function pick(slot: BookingSlot | null) {
		if (submitting || receipt || loading) return;
		conflict = false;
		submitError = '';
		selectedSlot = slot;
	}

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (!selectedSlot || loading || submitting || receipt) return;
		const id = ++request;
		const target = slug;
		const current = () => id === request && target === slug;
		const slot = { ...selectedSlot };
		const payload = { start: slot.start, email, name, answers: Object.fromEntries(answers), website };
		submitting = true;
		submitError = '';
		try {
			await submitBooking(target, payload);
			if (current()) receipt = { slot, email: payload.email, sent: true };
		} catch (error) {
			if (!current()) return;
			const status = (error as TransportError | null)?.status;
			if (error instanceof BookingSlotGoneError) {
				conflict = true;
				selectedSlot = null;
				submitting = false;
				await load(target);
				await tick();
				if (target === slug && conflict) notice?.focus();
			} else if (error instanceof BookingNotFoundError) {
				notFound = true;
			} else if (status === 400 || status === 413 || status === 422) {
				submitError = 'booking.public.checkDetails';
			} else if (status && status >= 400 && status < 500 && status !== 408) {
				submitError = 'booking.public.unavailable';
			} else {
				// No receipt. The reservation might already be pending.
				receipt = { slot, email: payload.email, sent: false };
			}
		} finally {
			if (current()) submitting = false;
		}
	}
</script>


<div class="sj-book-page">
	<div class="sj-book-inner">
		<div class="sj-book-live" role="status" aria-live="assertive" aria-atomic="true" tabindex="-1" bind:this={notice}>
			{#if conflict}{t('booking.public.slotGone')}{/if}
		</div>
		{#if notFound}
			<Card><p class="sj-book-empty">{t('booking.public.notFound')}</p></Card>
		{:else if loadError}
			<Card>
				<p class="sj-book-empty" role="alert">{t('booking.public.loadError')}</p>
				<Button onclick={() => load(slug, true)}>{t('common.retry')}</Button>
			</Card>
		{:else if meta}
			<Card>
				<h1 class="sj-book-title">{meta.title}</h1>
				{#if meta.ownerName}<p class="sj-book-owner">{meta.ownerName}</p>{/if}
				{#if meta.description}<p class="sj-book-description">{meta.description}</p>{/if}
				<p class="sj-book-duration">{t('booking.public.duration', { minutes: String(meta.durationMinutes) })}</p>
				<p class="sj-book-tz-note">{t('booking.public.timezoneNote', { tz: browserTz })}</p>
				{#if meta.timezone !== browserTz}
					<p class="sj-book-tz-note">{t('booking.public.scheduleZone', { tz: meta.timezone })}</p>
				{/if}
			</Card>

			{#if receipt}
				<Card>
					{#if receipt.sent}
						<p class="sj-book-check-email" role="status">{t('booking.public.checkEmail', { email: receipt.email })}</p>
					{:else}
						<p class="sj-book-error" role="alert">{t('booking.public.submitUnknown', { email: receipt.email })}</p>
					{/if}
					<p class="sj-book-selected">{times.interval(receipt.slot)}</p>
				</Card>
			{:else if !selectedSlot}
				<Card title={t('booking.public.pickSlot')}>
					<div class="sj-book-week-nav">
						<Button variant="ghost" aria-label={t('booking.public.prevWeek')} disabled={loading || weekOffset === 0} onclick={() => changeWeek(-1)}>
							←
						</Button>
						<p class="sj-book-range" role="status" aria-live="polite" aria-atomic="true">
							{times.date.format(week.start)} – {times.date.format(week.end - 1)} ({browserTz})
						</p>
						<Button variant="ghost" aria-label={t('booking.public.nextWeek')} disabled={loading} onclick={() => changeWeek(1)}>→</Button>
					</div>
					{#if loading}
						<p class="sj-book-loading">{t('common.loading')}</p>
					{:else if slots.length === 0}
						<p class="sj-book-empty">{t('booking.public.emptyWeek')}</p>
					{:else}
						{#each slotsByDay as group (group.label)}
							<div class="sj-book-day-group">
								<h2 class="sj-book-day-heading">{group.label}</h2>
								<div class="sj-book-slot-grid">
									{#each group.choices as choice (choice.slot.start)}
										<button type="button" class="sj-book-slot" aria-label={times.interval(choice.slot)} onclick={() => pick(choice.slot)}>
											{choice.time}
										</button>
									{/each}
								</div>
							</div>
						{/each}
					{/if}
				</Card>
			{:else}
				<Card title={t('booking.public.yourDetails')}>
					<p class="sj-book-selected">{times.interval(selectedSlot)}</p>
					<form class="sj-book-form" onsubmit={submit} aria-busy={submitting}>
						<Input label={t('booking.public.name')} bind:value={name} autocomplete="name" disabled={submitting} />
						<Input label={t('booking.public.email')} type="email" required bind:value={email} autocomplete="email" disabled={submitting} />
						{#each meta.questions as q (q.id)}
							<Textarea
								label={q.label}
								required={q.required}
								disabled={submitting}
								value={answers.get(q.id) ?? ''}
								oninput={(e2) => answers.set(q.id, e2.currentTarget.value)}
							/>
						{/each}
						<!-- Keep the honeypot out of the accessibility and tab order. -->
						<div class="sj-book-honeypot" aria-hidden="true">
							<label for="booking-website">Website</label>
							<input id="booking-website" name="website" type="text" tabindex="-1" autocomplete="off" bind:value={website} disabled={submitting} />
						</div>
						{#if submitError}<p class="sj-book-error" role="alert">{t(submitError)}</p>{/if}
						<div class="sj-book-form-actions">
							<Button type="submit" variant="primary" disabled={submitting || !email}>{submitting ? t('common.loading') : t('booking.public.book')}</Button>
							<Button type="button" variant="ghost" disabled={submitting} onclick={() => pick(null)}>{t('common.cancel')}</Button>
						</div>
					</form>
				</Card>
			{/if}
		{:else}
			<p class="sj-book-loading" role="status">{t('common.loading')}</p>
		{/if}
	</div>
</div>

<style>
	.sj-book-page {
		min-height: 100vh;
		background: var(--surface-page);
	}
	.sj-book-inner {
		max-width: var(--dialog-width-wide);
		margin: 0 auto;
		padding: clamp(var(--space-4), 4vw, var(--space-8)) clamp(var(--space-3), 4vw, var(--space-5)) var(--space-12);
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		overflow-wrap: anywhere;
	}
	.sj-book-live:empty {
		position: absolute;
	}
	.sj-book-live:not(:empty) {
		padding: var(--space-3) var(--space-4);
		color: var(--text-primary);
		background: var(--warning-bg);
		border: 1px solid var(--warning-solid);
		border-radius: var(--radius-md);
	}
	.sj-book-loading,
	.sj-book-empty {
		color: var(--text-secondary);
	}
	.sj-book-title {
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		margin: 0;
		color: var(--text-primary);
	}
	.sj-book-owner,
	.sj-book-description {
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.sj-book-duration {
		margin: var(--space-2) 0 0;
		color: var(--text-primary);
		font-weight: 500;
	}
	.sj-book-tz-note {
		margin: var(--space-1) 0 0;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.sj-book-week-nav {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr) auto;
		align-items: center;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
	}
	.sj-book-range {
		margin: 0;
		text-align: center;
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		line-height: var(--leading-normal);
	}
	.sj-book-day-group {
		margin-bottom: var(--space-3);
	}
	.sj-book-day-heading {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-secondary);
		margin: 0 0 var(--space-1);
	}
	.sj-book-slot-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(7rem, 1fr));
		gap: var(--space-2);
	}
	.sj-book-slot {
		padding: var(--space-2) var(--space-1);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		font-variant-numeric: tabular-nums;
		color: var(--text-primary);
		cursor: pointer;
	}
	.sj-book-slot:hover {
		background: var(--surface-hover);
	}
	.sj-book-slot:focus-visible,
	.sj-book-live:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-book-slot:active {
		background: var(--surface-pressed);
	}
	.sj-book-selected {
		font-weight: 500;
		color: var(--text-primary);
	}
	.sj-book-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		margin-top: var(--space-2);
	}
	.sj-book-honeypot {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
	.sj-book-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
		margin: 0;
	}
	.sj-book-form-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.sj-book-check-email {
		color: var(--text-primary);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-book-slot,
		.sj-book-page :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.sj-book-slot, .sj-book-live:not(:empty) { border-color: ButtonBorder; }
		.sj-book-slot:focus-visible, .sj-book-live:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
