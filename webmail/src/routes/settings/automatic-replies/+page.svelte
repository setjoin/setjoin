<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { locale, t, formatDate } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { httpRequest, typedFetch } from '$lib/http';
	import { logger } from '$lib/logger';
	import { oofCopy } from '$lib/mail/oofCopy';
	import {
		externalAudience, isIsoCalendarDate, replyIssue, validateDateWindow, type ExternalAudience
	} from '$lib/mail/oofSchedule';
	import { Card, Switch, Select, Input, Textarea, Button, showToast, Spinner } from '$lib/components/ui';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	const messages = $derived(oofCopy[$locale]);
	// "range" requires both dates and is the only mode that sends a date window;
	// "indefinite" is an explicit long-term choice that sends null dates.
	type Duration = '' | 'indefinite' | 'range';

	// Wire shape for GET/PUT /user/automatic-replies. Identity
	// (which mailbox) is derived server-side from the JWT — never sent in this body.
	interface AutoReplyWire {
		enabled: boolean;
		subject: string;
		body_internal: string;
		body_internal_html: string;
		body_external: string;
		body_external_html: string;
		start_date: string | null; // "2026-07-01" or null
		end_date: string | null;
		external_audience: ExternalAudience;
	}

	function isAutoReplyWire(data: unknown): data is AutoReplyWire {
		if (typeof data !== 'object' || data === null || Array.isArray(data)) return false;
		const d = data as Record<string, unknown>;
		return (
			typeof d.enabled === 'boolean' &&
			typeof d.subject === 'string' &&
			typeof d.body_internal === 'string' &&
			typeof d.body_internal_html === 'string' &&
			typeof d.body_external === 'string' &&
			typeof d.body_external_html === 'string' &&
			(d.start_date === null || isIsoCalendarDate(d.start_date)) &&
			(d.end_date === null || isIsoCalendarDate(d.end_date)) &&
			(d.external_audience === 'all' ||
				d.external_audience === 'contacts' ||
				d.external_audience === 'none')
		);
	}

	let enabled = $state(false);
	let duration = $state<Duration>('indefinite');
	let durationRevision = 0;
	let subject = $state('');
	let bodyInternal = $state('');
	let bodyExternal = $state('');
	let startDate = $state('');
	let endDate = $state('');
	let audience = $state<ExternalAudience>('none');
	let needsReview = $state(false);
	let editor = $state<HTMLDivElement>();

	let loading = $state(true);
	let loaded = $state(false);
	let loadInFlight = false;
	let loadError = $state('');
	let submittedSnapshot = $state<string | null>(null);
	const saving = $derived(submittedSnapshot !== null);
	let error = $state('');
	let showErrors = $state(false);
	const bounds = $derived(duration === 'range' ? validateDateWindow(startDate, endDate) : null);
	const internalIssue = $derived(enabled ? replyIssue(bodyInternal) : null);
	const externalIssue = $derived(enabled && audience !== 'none' ? replyIssue(bodyExternal, bodyInternal) : null);
	let savedSnapshot = $state<string | null>(null);
	let savedReply = $state.raw<AutoReplyWire | null>(null);
	let keepExternalHtml = $state(false);
	const externalHtml = $derived(keepExternalHtml && enabled && audience !== 'none'
		&& savedReply?.external_audience === audience && savedReply.body_external === bodyExternal
		? savedReply.body_external_html : '');
	const lifecycle = new AbortController();

	function snapshot(choice: Duration = duration): string {
		return JSON.stringify({
			enabled,
			duration: choice,
			subject,
			bodyInternal,
			bodyExternal,
			externalHtml,
			// Dates only define the saved settings while the range mode is selected;
			// hidden leftovers from a previous mode must not keep the form dirty.
			startDate: choice === 'range' ? startDate : '',
			endDate: choice === 'range' ? endDate : '',
			audience,
		});
	}

	const isDirty = $derived(loaded && savedSnapshot !== null &&
		(snapshot() !== savedSnapshot || (saving && submittedSnapshot !== savedSnapshot)));
	const unsavedGuard = useUnsavedGuard(() => isDirty);

	const durationOptions = $derived([
		{ value: '', label: t('autoReply.choose_duration') },
		{ value: 'indefinite', label: t('autoReply.duration_indefinite') },
		{ value: 'range', label: t('autoReply.duration_range') }
	]);

	const audienceOptions = $derived([
		{ value: 'none', label: t('autoReply.audience_none') },
		{ value: 'contacts', label: t('autoReply.audience_contacts') },
		{ value: 'all', label: t('autoReply.audience_all') }
	]);

	// Complete effective-period summary shown before submitting. formatDate keeps
	// the calendar day of a YYYY-MM-DD value in every time zone; read $locale so a
	// live language switch re-renders the dates.
	const periodSummary = $derived.by(() => {
		$locale;
		if (!loaded) return '';
		if (duration === 'indefinite') return t('autoReply.range_summary_indefinite');
		if (bounds?.valid) {
			return t('autoReply.range_summary', {
				start: formatDate(startDate),
				end: formatDate(endDate)
			});
		}
		return '';
	});

	function selectAudience(value: string) {
		const next = externalAudience(enabled, value);
		if (next !== audience) keepExternalHtml = false;
		audience = next;
		if (audience === 'none') bodyExternal = '';
	}

	function coerceDuration(v: string): Duration {
		return v === 'range' || v === 'indefinite' ? v : '';
	}

	async function load() {
		if (loadInFlight) return;
		loadInFlight = true;
		loading = true;
		loaded = false;
		loadError = '';
		error = '';
		showErrors = false;
		savedSnapshot = null;
		try {
			const raw = await typedFetch<unknown>('/api/user/automatic-replies', {
				signal: lifecycle.signal
			});
			if (!isAutoReplyWire(raw)) {
				// A malformed 200 must block the form just like a read failure: saving
				// defaults could disable or clear the stored automatic replies.
				loadError = t('autoReply.load_failed');
				logger.error('settings/automatic-replies: invalid response', 'malformed payload');
				return;
			}
			const data = raw;
			enabled = data.enabled;
			subject = data.subject;
			bodyInternal = data.body_internal;
			needsReview = enabled && data.external_audience !== 'none'
				&& replyIssue(data.body_external, bodyInternal) !== null;
			bodyExternal = data.body_external;
			selectAudience(needsReview ? 'none' : data.external_audience);
			savedReply = data;
			keepExternalHtml = audience !== 'none';
			startDate = data.start_date ?? '';
			endDate = data.end_date ?? '';
			duration = startDate || endDate ? 'range' : enabled ? 'indefinite' : '';
			savedSnapshot = snapshot();
			loaded = true;
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			// Never fall back to a default form (or mark it clean): a save from an
			// unread state could disable or clear the saved automatic replies.
			loadError = t('autoReply.load_failed');
			logger.error('settings/automatic-replies: failed to load', e);
		} finally {
			loading = false;
			loadInFlight = false;
		}
	}

	onMount(() => {
		void load();
		return () => lifecycle.abort();
	});

	async function save() {
		if (!loaded || loading || saving || (enabled && !duration)) return;
		error = '';

		if ((bounds && !bounds.valid) || internalIssue || externalIssue) {
			showErrors = true;
			await tick();
			editor?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
			return;
		}

		showErrors = false;
		const revision = durationRevision;
		const resetDuration = !enabled && duration === 'indefinite';
		submittedSnapshot = snapshot(resetDuration ? '' : duration);
		const target = externalAudience(enabled, audience);
		const body: AutoReplyWire = {
			enabled,
			subject,
			body_internal: bodyInternal,
			body_internal_html: savedReply?.body_internal === bodyInternal ? savedReply.body_internal_html : '',
			body_external: target === 'none' ? '' : bodyExternal,
			body_external_html: externalHtml,
			// Dates only travel for the explicit range; otherwise null = indefinite.
			start_date: duration === 'range' && startDate ? startDate : null,
			end_date: duration === 'range' && endDate ? endDate : null,
			external_audience: target
		};
		try {
			await httpRequest('/api/user/automatic-replies', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				signal: lifecycle.signal,
				body: JSON.stringify(body),
				onError: async (res) => {
					const data = (await res.json().catch(() => ({}))) as { detail?: string };
					return data.detail || t('autoReply.save_failed');
				}
			});
			if (lifecycle.signal.aborted) return;
			if (resetDuration && revision === durationRevision) duration = '';
			savedReply = body;
			savedSnapshot = submittedSnapshot;
			needsReview = false;
			showToast(t('autoReply.saved'));
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			error = parseError(e).message;
			logger.error('settings/automatic-replies: failed to save', e);
		} finally {
			submittedSnapshot = null;
		}
	}
</script>

<div class="sj-ar-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1 class="sj-page-title">{t('autoReply.title')}</h1>

	<Card title={t('autoReply.card_title')}>
		{#if loading}
			<Spinner label={t('common.loading')} />
		{:else if !loaded}
			<div class="sj-ar-stack">
				<p class="sj-ar-error" role="alert">{loadError}</p>
				<div class="sj-ar-actions">
					<Button variant="secondary" size="sm" onclick={load}>
						{t('common.retry')}
					</Button>
				</div>
			</div>
		{:else}
			<div class="sj-ar-stack" bind:this={editor}>
				<Switch
					label={t('autoReply.enable_label')}
					description={messages.loopPrevention}
					bind:checked={enabled}
					onchange={(event) => {
						if (!event.currentTarget.checked) selectAudience('none');
					}}
				/>

				<Select
					label={t('autoReply.duration_label')}
					options={durationOptions}
					value={duration}
					onchange={(e) => {
						durationRevision++;
						duration = coerceDuration((e.currentTarget as HTMLSelectElement).value);
						showErrors = false;
					}}
				/>

				{#if enabled && !duration}
					<p role="status">{t('autoReply.choose_duration')}</p>
				{/if}

				{#if duration === 'range'}
					<div class="sj-ar-dates">
						<Input
							id="auto-reply-start-date"
							type="date"
							label={t('autoReply.start_date')}
							bind:value={startDate}
							error={showErrors && bounds?.invalidStart ? t('autoReply.start_date_required') : ''}
						/>
						<Input
							id="auto-reply-end-date"
							type="date"
							label={t('autoReply.end_date')}
							bind:value={endDate}
							error={!showErrors ? '' : bounds?.invalidEnd ? t('autoReply.end_date_required')
								: bounds?.outOfOrder ? messages.dateOrder : ''}
						/>
					</div>
				{/if}

				<Input
					label={t('autoReply.subject')}
					placeholder={t('autoReply.subject_placeholder')}
					bind:value={subject}
				/>

				<Textarea
					label={t('autoReply.internal_label')}
					placeholder={t('autoReply.internal_placeholder')}
					required={enabled}
					error={showErrors && internalIssue ? messages[internalIssue] : ''}
					rows={4}
					bind:value={bodyInternal}
				/>

				<Select
					label={t('autoReply.external_audience_label')}
					options={audienceOptions}
					disabled={!enabled}
					value={audience}
					onchange={(e) => selectAudience(e.currentTarget.value)}
				/>

				{#if needsReview}
					<p class="sj-ar-summary-note" role="status">{messages.review}</p>
				{/if}

				{#if enabled && audience !== 'none'}
					<Textarea
						label={t('autoReply.external_label')}
						placeholder={t('autoReply.external_placeholder')}
						required
						error={showErrors && externalIssue ? messages[externalIssue] : ''}
						rows={4}
						bind:value={bodyExternal}
					/>
				{/if}

				<div
					class="sj-ar-summary"
					class:sj-ar-summary--empty={!periodSummary}
					data-testid="ar-summary"
					role="status"
					aria-live="polite"
				>
					{#if periodSummary}
						<p class="sj-ar-summary-text">{periodSummary}</p>
						{#if duration === 'range'}
							<p class="sj-ar-summary-note">{t('autoReply.range_summary_note')}</p>
						{/if}
					{/if}
				</div>

				<div class="sj-ar-actions">
					<Button
						variant="primary"
						size="sm"
						onclick={save}
						disabled={saving || (enabled && !duration)}
						data-testid="ar-save"
					>
						{saving ? t('autoReply.saving') : t('autoReply.save')}
					</Button>
				</div>

				{#if isDirty}
					<p class="sj-ar-unsaved" role="status" aria-live="polite">
						{t('common.unsaved_title')}
					</p>
				{/if}

				{#if error}
					<p class="sj-ar-error" role="alert">{error}</p>
				{/if}
			</div>
		{/if}
	</Card>
</div>

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-ar-page {
		max-width: 720px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0 0 16px;
		color: var(--text-primary);
	}

	.sj-ar-stack {
		container-type: inline-size;
		overflow-wrap: anywhere;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.sj-ar-dates {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 12px;
	}

	.sj-ar-actions {
		display: flex;
		gap: 8px;
		margin-top: 4px;
	}

	.sj-ar-summary {
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-md);
		background: var(--surface-sunken);
	}

	.sj-ar-summary--empty {
		padding: 0;
		border: none;
		background: transparent;
	}

	.sj-ar-summary-text {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-ar-summary-note {
		margin: var(--space-1) 0 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	.sj-ar-unsaved {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	.sj-ar-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 4px 0 0;
	}

	@container (max-width: 460px) {
		.sj-ar-dates {
			grid-template-columns: 1fr;
		}
	}
</style>
