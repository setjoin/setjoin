<svelte:options runes={true} />

<!--
	/settings/booking — owner config for self-service booking pages (feature #6,
	feature.booking_pages). List existing pages + create/edit form. A 404 on the
	list call means the feature is disabled by the admin (BookingFeatureOffError)
	— shown as a plain notice, not a load-fail retry (there's nothing to retry).
-->

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { Card, Button, Input, Textarea, Switch, Dialog } from '$lib/components/ui';
	import { authIdentity, user } from '$lib/stores/auth';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import { t } from '$lib/i18n';
	import {
		listBookingPages,
		upsertBookingPage,
		deleteBookingPage,
		BookingFeatureOffError,
		type BookingPage,
		type BookingAvailabilityWindow
	} from '$lib/api/booking';
	import type { TransportError } from '$lib/errors';

	const DOW_LABELS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] as const;
	const DEFAULT_WINDOW = { start: '09:00', end: '17:00' };

	const TIME_FIELDS = ['start', 'end'] as const;
	type Hours = Pick<BookingAvailabilityWindow, 'start' | 'end'>;
	type DayRow = { enabled: boolean; windows: Hours[] };

	function dayRows(availability?: BookingAvailabilityWindow[]): DayRow[] {
		return DOW_LABELS.map((_, dow) => {
			const windows = availability?.filter((w) => w.dow === dow).map(({ start, end }) => ({ start, end })) ?? [];
			return {
				enabled: availability ? windows.length > 0 : dow >= 1 && dow <= 5,
				windows: windows.length ? windows : [{ ...DEFAULT_WINDOW }]
			};
		});
	}

	function availabilityFromDays(days: DayRow[]): BookingAvailabilityWindow[] {
		return days.flatMap((day, dow) =>
			day.enabled ? day.windows.map(({ start, end }) => ({ dow, start, end })) : []
		);
	}

	const uid = $props.id();
	const weekday = (dow: number) => t(`booking.settings.dow.${DOW_LABELS[dow]}`);
	const timeId = (dow: number, index: number, field: keyof Hours) => `${uid}-${dow}-${index}-${field}`;

	function invalidHours() {
		for (const [dow, day] of days.entries()) {
			if (!day.enabled) continue;
			for (const [index, hours] of day.windows.entries()) {
				const { start, end } = hours;
				const field = !start ? 'start' : 'end';
				let key = '';
				if (!start) key = 'booking.settings.needStart';
				else if (!end) key = 'booking.settings.needEnd';
				else if (start === end) key = 'booking.settings.equalTimes';
				else if (start > end) key = 'booking.settings.reversedTimes';
				if (key) return { id: timeId(dow, index, field), key, dow };
			}
		}
		return null;
	}

	function emptyForm(): BookingPage {
		return {
			slug: '',
			title: '',
			description: '',
			durationMinutes: 30,
			bufferMinutes: 0,
			maxPerDay: 8,
			minNoticeMinutes: 120,
			maxAdvanceDays: 60,
			availability: [],
			questions: [],
			timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
			enabled: true
		};
	}

	let pages = $state<BookingPage[]>([]);
	let loading = $state(true);
	let featureOff = $state(false);
	let loadError = $state('');
	let saving = $state(false);
	let announce = $state('');
	let editing = $state<BookingPage | null>(null);
	let days = $state<DayRow[]>(dayRows());
	let editSnapshot = $state<string | null>(null);
	let pendingDeletePage = $state<BookingPage | null>(null);
	let fieldError = $state<ReturnType<typeof invalidHours>>(null);
	let saveError = $state('');
	let errorBox = $state<HTMLParagraphElement>();
	let fallbackSlug = $state('');
	let copying = 0;
	let lifetime = 0;
	const owner = $derived($user ? authIdentity($user) : null);
	let checking = $state(false);
	let uncertain = $state<{
		submission: string;
		id?: string;
		slug: string;
		checked: boolean;
		canEdit: boolean;
		candidate: BookingPage | null;
	} | null>(null);

	const pageDraft = $derived(editing && { ...editing, availability: availabilityFromDays(days) });
	const draft = $derived(JSON.stringify(pageDraft));
	const isDirty = $derived(editing !== null && editSnapshot !== null && draft !== editSnapshot);
	const unsavedGuard = useUnsavedGuard(() => isDirty);
	const locked = $derived(saving || checking || (!!uncertain && !uncertain.canEdit));
	const canSave = $derived(!locked && !!editing?.slug && !!editing.title && draft !== uncertain?.submission);

	// A late clipboard or HTTP response must not update a different owner.
	$effect(() => {
		void owner;
		untrack(() => {
			saving = false;
			checking = false;
			cancelEdit();
			pendingDeletePage = null;
			pages = [];
			resetFeedback();
			void load();
		});
		return () => {
			lifetime++;
			copying++;
		};
	});

	function captureOwner() {
		const generation = lifetime;
		const identity = owner;
		return () => generation === lifetime && identity === owner;
	}

	function resetFeedback() {
		copying++;
		fallbackSlug = '';
		announce = '';
		loadError = '';
	}

	async function load() {
		const current = captureOwner();
		loading = true;
		loadError = '';
		featureOff = false;
		try {
			const list = await listBookingPages();
			if (current()) pages = list;
		} catch (error) {
			if (!current()) return;
			if (error instanceof BookingFeatureOffError) featureOff = true;
			else loadError = 'booking.settings.loadFailed';
		} finally {
			if (current()) loading = false;
		}
	}

	function startEdit(page?: BookingPage) {
		if (saving || checking) return;
		resetFeedback();
		editing = page ? { ...page, questions: page.questions.map((q) => ({ ...q })) } : emptyForm();
		days = dayRows(page?.availability);
		editSnapshot = draft;
	}

	function cancelEdit() {
		if (saving || checking) return;
		editing = null;
		editSnapshot = null;
		uncertain = null;
		fieldError = null;
		saveError = '';
	}

	function addQuestion() {
		if (!editing) return;
		let next = Date.now();
		while (editing.questions.some((q) => q.id === `q${next}`)) next++;
		editing.questions = [...editing.questions, { id: `q${next}`, label: '', required: false }];
	}

	function removeQuestion(id: string) {
		if (!editing) return;
		editing.questions = editing.questions.filter((q) => q.id !== id);
	}

	function randomizeSlug() {
		if (!editing) return;
		editing.slug = `book-${Math.random().toString(36).slice(2, 8)}`;
	}

	async function save() {
		const payload = pageDraft;
		if (!payload || !canSave) return;
		saveError = '';
		fieldError = invalidHours();
		if (fieldError) {
			const id = fieldError.id;
			await tick();
			document.getElementById(id)?.focus();
			return;
		}
		const current = captureOwner();
		const submission = draft;
		saving = true;
		try {
			const receipt = await upsertBookingPage(payload);
			if (!current()) return;
			announce = 'booking.settings.saved';
			editing = null;
			editSnapshot = null;
			uncertain = null;
			// A failed refresh after a valid receipt can only retry the list read.
			await load();
			if (current() && !loadError && !featureOff && !pages.some((p) => p.id === receipt.id)) {
				loadError = 'booking.settings.loadFailed';
			}
		} catch (error) {
			if (!current()) return;
			const status = (error as TransportError | null)?.status;
			if (status && status >= 400 && status < 500 && status !== 408) {
				saveError = 'booking.settings.refused';
			} else {
				uncertain = { submission, id: payload.id, slug: payload.slug, checked: false, candidate: null, canEdit: false };
				saveError = 'booking.settings.uncertain';
			}
			await tick();
			if (current()) errorBox?.focus();
		} finally {
			if (current()) saving = false;
		}
	}

	async function checkSaved() {
		if (checking || saving || !uncertain || !editing) return;
		const current = captureOwner();
		const attempt = uncertain;
		const { id, slug } = attempt;
		checking = true;
		try {
			const list = await listBookingPages();
			if (!current() || uncertain !== attempt) return;
			pages = list;
			attempt.candidate = list.find((p) => id ? p.id === id : p.slug === slug.toLowerCase()) ?? null;
			attempt.checked = true;
			saveError = 'booking.settings.uncertain';
		} catch {
			if (!current() || uncertain !== attempt) return;
			attempt.checked = false;
			attempt.canEdit = false;
			attempt.candidate = null;
			saveError = 'booking.settings.checkFailed';
		} finally {
			if (current()) checking = false;
		}
	}

	function remove(page: BookingPage) {
		if (!page.id || saving) return;
		// Destructive-confirm parity (S19): rules/storage/security gate their
		// deletes; a booking-page delete (users' live /book/ links stop working)
		// must not fire on a single click.
		resetFeedback();
		pendingDeletePage = page;
	}

	async function confirmRemove() {
		const target = pendingDeletePage;
		if (!target?.id || saving) return;
		const current = captureOwner();
		saving = true;
		try {
			await deleteBookingPage(target.id);
			if (!current()) return;
			pendingDeletePage = null;
			await load();
		} catch {
			if (!current()) return;
			loadError = 'booking.settings.removeFailed';
			pendingDeletePage = null;
		} finally {
			if (current()) saving = false;
		}
	}

	function publicLink(slug: string) {
		return location.origin + '/book/' + encodeURIComponent(slug);
	}

	async function copyLink(slug: string) {
		resetFeedback();
		const id = copying;
		const current = captureOwner();
		const link = publicLink(slug);
		try {
			await navigator.clipboard.writeText(link);
			if (current() && id === copying) announce = 'booking.settings.copied';
		} catch {
			if (!current() || id !== copying) return;
			fallbackSlug = slug;
			await tick();
			if (!current() || id !== copying) return;
			const field = document.getElementById(uid + '-manual-link');
			if (field instanceof HTMLInputElement) {
				field.focus();
				field.select();
			}
		}
	}
</script>


<div class="sj-booking-page">
	<div class="sj-booking-inner">
		<h1 class="sj-page-title">{t('booking.settings.title')}</h1>
		<p class="sj-booking-subtitle">{t('booking.settings.description')}</p>

		<div class="sj-booking-announce" role="status" aria-live="polite" aria-atomic="true">{announce ? t(announce) : ''}</div>

		{#if loading}
			<Card><p class="sj-booking-empty">{t('common.loading')}</p></Card>
		{:else if featureOff}
			<Card><p class="sj-booking-empty">{t('booking.settings.featureOff')}</p></Card>
		{:else if loadError}
			<Card>
				<p class="sj-booking-error" role="alert">{t(loadError)}</p>
				<Button variant="secondary" onclick={load}>{t('common.retry')}</Button>
			</Card>
		{:else}
			{#if editing}
				<Card title={editing.id ? editing.title : t('booking.settings.newPage')}>
					<form class="sj-booking-form" novalidate
						onsubmit={(e) => { e.preventDefault(); void save(); }}
						oninput={() => { fieldError = null; if (!uncertain) saveError = ''; }}>
						<fieldset class="sj-booking-fields" disabled={locked}>
						<Input label={t('booking.settings.pageTitle')} bind:value={editing.title} />
						<div class="sj-booking-slug-row">
							<Input label={t('booking.settings.slug')} hint={t('booking.settings.slugHint')} bind:value={editing.slug} />
							<Button variant="ghost" size="sm" onclick={randomizeSlug}>{t('booking.settings.randomize')}</Button>
						</div>
						<Textarea label={t('booking.settings.pageDescription')} bind:value={editing.description} />

						<div class="sj-booking-grid">
							<Input
								type="number"
								label={t('booking.settings.duration')}
								value={String(editing.durationMinutes)}
								oninput={(e) => (editing!.durationMinutes = Number(e.currentTarget.value) || 30)}
							/>
							<Input
								type="number"
								label={t('booking.settings.buffer')}
								value={String(editing.bufferMinutes)}
								oninput={(e) => (editing!.bufferMinutes = Number(e.currentTarget.value) || 0)}
							/>
							<Input
								type="number"
								label={t('booking.settings.maxPerDay')}
								value={String(editing.maxPerDay)}
								oninput={(e) => (editing!.maxPerDay = Number(e.currentTarget.value) || 1)}
							/>
							<Input
								type="number"
								label={t('booking.settings.minNotice')}
								value={String(editing.minNoticeMinutes)}
								oninput={(e) => (editing!.minNoticeMinutes = Number(e.currentTarget.value) || 0)}
							/>
							<Input
								type="number"
								label={t('booking.settings.maxAdvance')}
								value={String(editing.maxAdvanceDays)}
								oninput={(e) => (editing!.maxAdvanceDays = Number(e.currentTarget.value) || 1)}
							/>
						</div>

						<Switch label={t('booking.settings.enabled')} bind:checked={editing.enabled} />

						<fieldset class="sj-booking-availability">
							<legend>{t('booking.settings.availability')}</legend>
							<p class="sj-booking-zone">{t('booking.settings.zone', { zone: editing.timezone })}</p>
							{#each days as day, i (i)}
								<div class="sj-booking-day-row">
									<Switch label={weekday(i)} bind:checked={day.enabled} disabled={locked} />
									{#if day.enabled}
										<div class="sj-booking-windows">
											{#each day.windows as hours, n (n)}
												<div class="sj-booking-hours">
													{#each TIME_FIELDS as field (field)}
														{@const id = timeId(i, n, field)}
														{@const invalid = fieldError?.id === id}
														<label for={id} class="sj-booking-time-label">
															<span>
																<span class="sj-sr-only">{weekday(i)} {day.windows.length > 1 ? n + 1 : ''}</span>
																{t(field === 'start' ? 'booking.settings.dayStart' : 'booking.settings.dayEnd')}
															</span>
															<input {id} type="time" required bind:value={hours[field]}
																aria-invalid={invalid ? 'true' : undefined}
																aria-describedby={invalid ? uid + '-hours-error' : undefined} />
														</label>
													{/each}
												</div>
												{#if fieldError && fieldError.dow === i && (fieldError.id === timeId(i, n, 'start') || fieldError.id === timeId(i, n, 'end'))}
													<p id={uid + '-hours-error'} class="sj-booking-error" role="alert">
														{t(fieldError.key, { day: weekday(i) })}
													</p>
												{/if}
											{/each}
										</div>
									{/if}
								</div>
							{/each}
						</fieldset>

						<fieldset class="sj-booking-questions">
							<legend>{t('booking.settings.questions')}</legend>
							{#each editing.questions as q (q.id)}
								<div class="sj-booking-question-row">
									<Input
										label={t('booking.settings.questionLabel')}
										value={q.label}
										oninput={(e) => (q.label = e.currentTarget.value)}
									/>
									<Switch label={t('booking.settings.questionRequired')} bind:checked={q.required} />
									<Button variant="ghost" size="sm" onclick={() => removeQuestion(q.id)}>
										{t('common.remove')}
									</Button>
								</div>
							{/each}
							<Button variant="secondary" size="sm" onclick={addQuestion}>
								{t('booking.settings.addQuestion')}
							</Button>
						</fieldset>

						</fieldset>
						{#if saveError}
							<p class="sj-booking-error" role="alert" tabindex="-1" bind:this={errorBox}>{t(saveError)}</p>
						{/if}
						{#if uncertain}
							<div class="sj-booking-check">
								<Button variant="secondary" disabled={checking || saving} onclick={checkSaved}>
									{t('booking.settings.checkSaved')}
								</Button>
								{#if checking}
									<p>{t('common.loading')}</p>
								{:else if uncertain.checked}
									{#if uncertain.candidate}
										{@const candidate = uncertain.candidate}
										<p>{t('booking.settings.currentPage')}</p>
										<strong>{candidate.title}</strong>
										<p>/book/{candidate.slug} · {candidate.timezone}</p>
										{#each candidate.availability as hours, n (n)}
											<p>{weekday(hours.dow)} {hours.start} – {hours.end}</p>
										{/each}
									{:else}
										<p>{t('booking.settings.noMatch')}</p>
									{/if}
									{#if !uncertain.canEdit}
										<Button variant="secondary" onclick={() => { if (uncertain) uncertain.canEdit = true; }}>
											{t('booking.settings.editAfterCheck')}
										</Button>
									{/if}
								{/if}
							</div>
						{/if}
						<div class="sj-booking-form-actions">
							<Button type="submit" variant="primary" disabled={!canSave}>
								{t('common.save')}
							</Button>
							<Button variant="ghost" disabled={saving || checking} onclick={cancelEdit}>{t('common.cancel')}</Button>
						</div>
					</form>
				</Card>
			{:else}
				<Card title={t('booking.settings.title')}>
					{#if pages.length === 0}
						<p class="sj-booking-empty">{t('booking.settings.noPages')}</p>
					{:else}
						<ul class="sj-booking-list">
							{#each pages as page (page.id)}
								<li class="sj-booking-row">
									<div class="sj-booking-who">
										<span class="sj-booking-name">{page.title}</span>
										<span class="sj-booking-slug">/book/{page.slug}{page.enabled ? '' : ` (${t('booking.settings.disabled')})`}</span>
										<span class="sj-booking-zone">{t('booking.settings.zone', { zone: page.timezone })}</span>
									</div>
									<div class="sj-booking-row-actions">
										<Button variant="ghost" size="sm" onclick={() => copyLink(page.slug)}>
											{t('booking.settings.copyLink')}
										</Button>
										<Button variant="ghost" size="sm" onclick={() => startEdit(page)}>{t('common.edit')}</Button>
										<Button variant="ghost" size="sm" disabled={saving} onclick={() => remove(page)}>
											{t('booking.settings.delete')}
										</Button>
									</div>
									{#if fallbackSlug === page.slug}
										<div class="sj-booking-manual">
											<p class="sj-booking-error" role="alert">{t('booking.settings.copyFailed')}</p>
											<Input id={uid + '-manual-link'} label={t('booking.settings.linkAddress')}
												readonly value={publicLink(page.slug)} onfocus={(e) => e.currentTarget.select()} />
										</div>
									{/if}
								</li>
							{/each}
						</ul>
					{/if}
					<div class="sj-booking-actions">
						<Button variant="secondary" size="sm" onclick={() => startEdit()}>{t('booking.settings.newPage')}</Button>
					</div>
				</Card>
			{/if}
		{/if}
	</div>
</div>

{#if pendingDeletePage}
	{@const deleteTarget = pendingDeletePage}
	<Dialog
		open={true}
		title={t('booking.settings.delete')}
		onClose={() => { if (!saving) pendingDeletePage = null; }}
	>
		{#snippet children()}
			<p class="sj-booking-empty">
				{t('booking.settings.delete_body', { title: deleteTarget.title, slug: deleteTarget.slug })}
			</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="ghost" disabled={saving} onclick={() => (pendingDeletePage = null)}>
				{t('common.cancel')}
			</Button>
			<Button variant="danger" disabled={saving} onclick={confirmRemove}>
				{t('booking.settings.delete')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-booking-page {
		height: 100%;
		overflow-y: auto;
		background: var(--surface-page);
	}
	.sj-booking-inner {
		max-width: var(--dialog-width-wide);
		overflow-wrap: anywhere;
		margin: 0 auto;
		padding: clamp(var(--space-4), 4vw, var(--space-8)) clamp(var(--space-3), 4vw, var(--space-5)) var(--space-12);
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0;
		color: var(--text-primary);
	}
	.sj-booking-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: var(--space-1) 0 0;
	}
	.sj-booking-announce {
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	.sj-booking-announce:empty {
		position: absolute;
	}
	.sj-booking-empty,
	.sj-booking-error {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-booking-error {
		color: var(--danger-fg);
	}
	.sj-booking-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sj-booking-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		gap: var(--space-2);
	}
	.sj-booking-row-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.sj-booking-who {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.sj-booking-name {
		color: var(--text-primary);
	}
	.sj-booking-slug {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sj-booking-actions {
		margin-top: var(--space-3);
	}
	.sj-booking-form, .sj-booking-fields {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.sj-booking-fields {
		margin: 0;
		padding: 0;
		border: 0;
		min-width: 0;
	}
	.sj-booking-slug-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: var(--space-2);
	}
	.sj-booking-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 10rem), 1fr));
		gap: var(--space-2);
	}
	.sj-booking-availability,
	.sj-booking-questions {
		min-width: 0;
		margin: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: var(--space-3);
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.sj-booking-zone {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		margin: 0;
	}
	.sj-booking-day-row {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding-block: var(--space-1);
		border-top: 1px solid var(--border-subtle);
	}
	.sj-booking-day-row :global(.sj-switch) {
		flex: 1 1 8rem;
	}
	.sj-booking-windows {
		flex: 2 1 18rem;
		min-width: 0;
	}
	.sj-booking-hours {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 7rem), 1fr));
		gap: var(--space-2);
	}
	.sj-booking-time-label {
		display: grid;
		gap: var(--space-1);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		min-width: 0;
	}
	.sj-booking-time-label input {
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		min-width: 0;
		min-height: var(--control-height);
		font: inherit;
	}
	.sj-booking-time-label input[aria-invalid='true'] {
		border-color: var(--danger-fg);
	}
	.sj-booking-time-label input:disabled {
		color: var(--text-disabled);
		border-color: var(--border-subtle);
		cursor: not-allowed;
	}
	.sj-booking-time-label input:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-booking-question-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: var(--space-2);
	}
	.sj-booking-form-actions {
		display: flex;
		gap: var(--space-2);
	}
	.sj-sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
	.sj-booking-manual {
		flex-basis: 100%;
		min-width: 0;
	}
	.sj-booking-check {
		display: grid;
		justify-items: start;
		gap: var(--space-2);
	}
	.sj-booking-check p {
		margin: 0;
	}
	.sj-booking-page :global(.sj-field),
	.sj-booking-page :global(.sj-input) {
		min-width: 0;
		max-width: 100%;
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-booking-page :global(.sj-switch),
		.sj-booking-page :global(.sj-btn),
		.sj-booking-time-label input {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.sj-booking-time-label input { border-color: ButtonBorder; }
		.sj-booking-time-label input:disabled {
			color: GrayText;
			border-color: GrayText;
		}
		.sj-booking-time-label input:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
