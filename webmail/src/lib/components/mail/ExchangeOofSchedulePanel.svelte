<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';
	import { oofCopy } from '$lib/mail/oofCopy';
	import { replyIssue, validateUtcWindow } from '$lib/mail/oofSchedule';

	const modes = ['Disabled', 'Enabled', 'Scheduled'] as const;
	const audiences = ['None', 'Known', 'All'] as const;

	/** Plain text and UTC instants only. The parent owns mailbox identity and transport. */
	export interface ExchangeOofSettings {
		state: typeof modes[number];
		startUtc: string | null;
		endUtc: string | null;
		internalReply: string;
		externalAudience: typeof audiences[number];
		externalReply: string;
	}

	// Match http-wire/src/ews_oof_settings.rs, including precision beyond JS milliseconds.
	const maxReplyBytes = 64 * 1024;
	const encoder = new TextEncoder();

	function fitsReply(value: string) {
		return typeof value === 'string' && value.length <= maxReplyBytes
			&& encoder.encode(value).length <= maxReplyBytes;
	}

	function validSnapshot(value: ExchangeOofSettings | null): value is ExchangeOofSettings {
		if (!value || !modes.includes(value.state) || !audiences.includes(value.externalAudience)
			|| !fitsReply(value.internalReply) || !fitsReply(value.externalReply)) return false;
		if (value.startUtc === null && value.endUtc === null) return value.state !== 'Scheduled';
		return validateUtcWindow(value.startUtc, value.endUtc).valid;
	}

	// A datetime-local control supplies wall-clock digits. Interpret them as UTC in every zone.
	function pickerUtc(value: string) {
		if (!value) return null;
		return value.length === 16 ? value + ':00Z' : value.replace(/\.0+$/, '') + 'Z';
	}

	function effective(value: ExchangeOofSettings): ExchangeOofSettings {
		const active = value.state !== 'Disabled';
		const scheduled = value.state === 'Scheduled';
		const externalAudience = active ? value.externalAudience : 'None';
		return {
			state: value.state,
			startUtc: scheduled ? value.startUtc : null,
			endUtc: scheduled ? value.endUtc : null,
			internalReply: active ? value.internalReply : '',
			externalAudience,
			externalReply: externalAudience === 'None' ? '' : value.externalReply
		};
	}

	function changed(a: ExchangeOofSettings, b: ExchangeOofSettings) {
		return a.state !== b.state || a.startUtc !== b.startUtc || a.endUtc !== b.endUtc
			|| a.internalReply !== b.internalReply || a.externalAudience !== b.externalAudience
			|| a.externalReply !== b.externalReply;
	}

	const en = {
		mode: 'When to send replies', Disabled: 'Off', Enabled: 'On until turned off', Scheduled: 'Scheduled',
		start: 'Start (UTC)', end: 'End (UTC)', time: 'Enter a valid date and time in UTC.',
		order: 'Choose an end time after the start time.',
		limit: 'Shorten the reply to 64 KiB or less in UTF-8.',
		readOnly: 'You can view these settings but cannot change them.',
		unavailable: 'Automatic reply settings are unavailable.'
	};
	const copy = {
		en,
		zh: {
			mode: '发送自动回复的时间', Disabled: '关闭', Enabled: '开启，直到手动关闭', Scheduled: '按计划发送',
			start: '开始时间 (UTC)', end: '结束时间 (UTC)', time: '请输入有效的 UTC 日期和时间。',
			order: '结束时间必须晚于开始时间。',
			limit: '请缩短回复内容，按 UTF-8 编码最多为 64 KiB。',
			readOnly: '您只能查看这些设置，无法更改。',
			unavailable: '自动回复设置暂不可用。'
		},
		de: {
			mode: 'Wann Antworten gesendet werden', Disabled: 'Aus', Enabled: 'Bis zum Ausschalten', Scheduled: 'Geplant',
			start: 'Beginn (UTC)', end: 'Ende (UTC)', time: 'Geben Sie ein gültiges Datum mit Uhrzeit in UTC ein.',
			order: 'Das Ende muss nach dem Beginn liegen.',
			limit: 'Kürzen Sie die Antwort auf höchstens 64 KiB in UTF-8.',
			readOnly: 'Sie können diese Einstellungen nur ansehen.',
			unavailable: 'Die Einstellungen für automatische Antworten sind nicht verfügbar.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Input, Select, Spinner, Textarea } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	let { settings, onChange, readOnly = false }: {
		settings: ExchangeOofSettings | null;
		/** Resolve on success and reject on failure. Inactive fields are cleared in the payload. */
		onChange?: (change: ExchangeOofSettings) => void | Promise<void>;
		readOnly?: boolean;
	} = $props();

	const id = $props.id();
	const text = $derived(copy[$locale]);
	const messages = $derived(oofCopy[$locale]);
	const modeOptions = $derived(modes.map(value => ({ value, label: text[value] })));
	const audienceOptions = $derived([
		{ value: 'None', label: t('autoReply.audience_none') },
		{ value: 'Known', label: t('autoReply.audience_contacts') },
		{ value: 'All', label: t('autoReply.audience_all') }
	]);

	// A replacement snapshot or permission change discards the old draft and its pending result.
	function editor(snapshot: ExchangeOofSettings | null, writable: boolean) {
		if (!validSnapshot(snapshot)) return null;
		const confirmed = effective(snapshot);
		const needsReview = writable && confirmed.externalAudience !== 'None'
			&& replyIssue(confirmed.externalReply, confirmed.internalReply) !== null;
		const values: ExchangeOofSettings = {
			...snapshot,
			externalAudience: needsReview ? 'None' : confirmed.externalAudience,
			externalReply: needsReview ? '' : confirmed.externalReply
		};
		const fields = $state({
			writable,
			needsReview,
			source: { ...snapshot },
			values,
			confirmed,
			status: 'idle' as 'idle' | 'busy' | 'saved' | 'failed'
		});
		return fields;
	}
	const writable = $derived(readOnly === false && typeof onChange === 'function');
	let prevSettings = untrack(() => settings);
	let prevWritable = untrack(() => writable);
	let draft = $state.raw<ReturnType<typeof editor>>(untrack(() => editor(settings, writable)));
	$effect.pre(() => {
		if (settings === prevSettings && writable === prevWritable) return;
		prevSettings = settings;
		prevWritable = writable;
		draft = editor(settings, writable);
	});
	const busy = $derived(draft?.status === 'busy');
	const disabled = $derived(!draft?.writable || busy);
	const next = $derived(draft && effective(draft.values));
	const bounds = $derived(next?.state === 'Scheduled' ? validateUtcWindow(next.startUtc, next.endUtc) : null);
	const startError = $derived(bounds?.invalidStart ? text.time : '');
	const endError = $derived(bounds?.invalidEnd ? text.time : bounds?.outOfOrder ? text.order : '');

	function replyError(reply: string, internal?: string) {
		if (!fitsReply(reply)) return text.limit;
		const issue = replyIssue(reply, internal);
		return issue ? messages[issue] : '';
	}
	const internalError = $derived(next && next.state !== 'Disabled' ? replyError(next.internalReply) : '');
	const externalError = $derived(next && next.externalAudience !== 'None'
		? replyError(next.externalReply, next.internalReply) : '');
	const canSave = $derived(!disabled && draft && next && modes.includes(next.state)
		&& audiences.includes(next.externalAudience) && !startError && !endError && !internalError && !externalError
		&& changed(next, draft.confirmed));

	function edited() {
		if (!draft || disabled) return;
		draft.status = 'idle';
		if (draft.values.state === 'Disabled') draft.values.externalAudience = 'None';
		if (draft.values.externalAudience === 'None') draft.values.externalReply = '';
	}

	async function save() {
		if (!canSave || !draft || !next || !onChange) return;
		const target = draft;
		if (!settings || (changed(settings, target.source) && changed(settings, target.confirmed))) {
			draft = null;
			return;
		}
		const change = next;
		target.status = 'busy';
		try {
			await onChange({ ...change });
			if (settings && !changed(settings, change)) target.source = { ...change };
			// After saving, re-enabling replies must not revive a discarded external audience or draft.
			target.values = { ...change };
			target.confirmed = change;
			target.needsReview = false;
			target.status = 'saved';
		} catch {
			target.status = 'failed';
		}
	}
</script>

<section aria-labelledby="{id}-title">
	<h2 id="{id}-title">{t('autoReply.title')}</h2>
	<p>{messages.loopPrevention}</p>
	{#if !draft}
		<p role="status">{text.unavailable}</p>
	{:else}
		<form class="oof-form" aria-labelledby="{id}-title" aria-busy={busy} novalidate
			onsubmit={event => { event.preventDefault(); void save(); }}
			oninput={edited} onchange={edited}>
			{#if !draft.writable}<p role="status">{text.readOnly}</p>{/if}
			<Select label={text.mode} options={modeOptions} bind:value={draft.values.state} {disabled} />
			{#if draft.values.state === 'Scheduled'}
				<div class="times">
					<Input type="datetime-local" step="1" required {disabled} label={text.start}
						value={draft.values.startUtc?.slice(0, 19) ?? ''}
						hint={draft.values.startUtc?.includes('.') ? draft.values.startUtc : undefined}
						oninput={event => { if (draft && !disabled) draft.values.startUtc = pickerUtc(event.currentTarget.value); }}
						error={startError} />
					<Input type="datetime-local" step="1" required {disabled} label={text.end}
						value={draft.values.endUtc?.slice(0, 19) ?? ''}
						hint={draft.values.endUtc?.includes('.') ? draft.values.endUtc : undefined}
						oninput={event => { if (draft && !disabled) draft.values.endUtc = pickerUtc(event.currentTarget.value); }}
						error={endError} />
				</div>
			{/if}
			{#if draft.values.state !== 'Disabled'}
				<Textarea label={t('autoReply.internal_label')} bind:value={draft.values.internalReply}
					{disabled} required maxlength={maxReplyBytes} error={internalError} />
				<Select label={t('autoReply.external_audience_label')} options={audienceOptions}
					bind:value={draft.values.externalAudience} {disabled} />
				{#if draft.needsReview}<p role="status">{messages.review}</p>{/if}
				{#if draft.values.externalAudience !== 'None'}
					<Textarea label={t('autoReply.external_label')} bind:value={draft.values.externalReply}
						{disabled} required maxlength={maxReplyBytes} error={externalError} />
				{/if}
			{/if}
			{#if draft.writable}
				<div class="actions">
					<Button type="submit" disabled={!canSave}>
						{busy ? t('autoReply.saving') : t('autoReply.save')}
					</Button>
					{#if busy}
						<Spinner size={16} label={t('autoReply.saving')} />
					{:else if draft.status === 'failed'}
						<p role="alert">{t('autoReply.save_failed')}</p>
					{:else if draft.status === 'saved'}
						<p role="status">{t('autoReply.saved')}</p>
					{/if}
				</div>
			{/if}
		</form>
	{/if}
</section>

<style>
	section, form, .times {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		min-width: 0;
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h2 { margin: 0; font-size: var(--text-lg); }
	p { margin: 0; color: var(--text-secondary); font-size: var(--text-sm); }
	[role="alert"] { color: var(--danger-fg); }
	.times {
		grid-template-columns: repeat(auto-fit, minmax(min(100%, var(--datetime-picker-min-width)), 1fr));
	}
	.actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-3); }
	.oof-form :global(button) {
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
	}
	.oof-form :global(:is(input, select, textarea, button):focus-visible) {
		outline: var(--space-0-5) solid var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.oof-form :global(:is(input, select, textarea, button)) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oof-form :global(:is(input, select, textarea):not([aria-invalid="true"], :disabled, :focus-visible)) {
			border-color: var(--border-hover);
		}
		.oof-form :global(:is(input, select, textarea):disabled) { color: var(--text-secondary); }
	}

	@media (forced-colors: active) {
		.oof-form :global(:is(input, select, textarea):not([aria-invalid="true"])) { border-color: ButtonBorder; }
		.oof-form :global(:is(input, select, textarea, button):focus-visible) {
			outline-color: Highlight;
			border-color: Highlight;
		}
		.oof-form :global(:is(input, select, textarea, button):disabled) { color: GrayText; border-color: GrayText; }
	}
</style>
