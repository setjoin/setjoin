<svelte:options runes={true} />

<script module lang="ts">
	import type { LocalPresence } from '$lib/components/ui';

	export interface PresenceSettings {
		status: LocalPresence;
		message: string;
		clearAfter: '30m' | '1h' | 'today' | 'never';
		calendarSync: boolean;
	}
</script>

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { on } from 'svelte/events';
	import { Button, Checkbox, Input, LOCAL_PRESENCE_META, PresenceBadge, Select } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	const limit = 140;
	const statuses: LocalPresence[] = ['available', 'busy', 'dnd', 'away', 'offline'];
	const presets: PresenceSettings['clearAfter'][] = ['30m', '1h', 'today', 'never'];
	const defaults: PresenceSettings = {
		status: 'available', message: '', clearAfter: 'never', calendarSync: false,
	};

	// The owner applies the duration and calendar policy for the signed-in user.
	let {
		value = $bindable({ ...defaults }),
		onSave,
	}: {
		value?: PresenceSettings;
		onSave?: (settings: PresenceSettings) => void | Promise<void>;
	} = $props();

	const labels = $derived({
		en: {
			title: 'Set status', message: 'Status message', clear: 'Clear after',
			'30m': '30 minutes', '1h': '1 hour', today: 'End of today', never: 'Never',
			sync: 'Sync automatically with calendar', urgent: 'Urgent messages can still notify you.',
			tooLong: `Use at most ${limit} characters.`, saved: 'Status saved.',
			failed: 'Could not save your status. Try again.',
		},
		zh: {
			title: '设置状态', message: '状态消息', clear: '自动清除时间',
			'30m': '30 分钟后', '1h': '1 小时后', today: '今天结束时', never: '从不',
			sync: '自动与日历同步', urgent: '紧急消息仍会通知你。',
			tooLong: `最多可输入 ${limit} 个字符。`, saved: '状态已保存。',
			failed: '无法保存状态，请重试。',
		},
		de: {
			title: 'Status festlegen', message: 'Statusmeldung', clear: 'Zurücksetzen',
			'30m': 'Nach 30 Minuten', '1h': 'Nach 1 Stunde', today: 'Am Tagesende', never: 'Nie',
			sync: 'Automatisch mit Kalender synchronisieren',
			urgent: 'Dringende Nachrichten können dich weiterhin benachrichtigen.',
			tooLong: `Höchstens ${limit} Zeichen eingeben.`, saved: 'Status gespeichert.',
			failed: 'Status konnte nicht gespeichert werden. Bitte erneut versuchen.',
		},
	}[$locale]);

	const uid = $props.id();
	let destroyed = false;
	let trigger: HTMLButtonElement | undefined;
	let panel: HTMLFormElement | undefined = $state();
	let expanded = $state(false);
	let draft = $state<PresenceSettings>({ ...defaults });
	let phase = $state<'idle' | 'saving' | 'saved' | 'failed'>('idle');
	const saving = $derived(phase === 'saving');
	const length = $derived(Array.from(draft.message).length);
	const tooLong = $derived(length > limit);

	onDestroy(() => { destroyed = true; });

	function clearFailure() {
		if (phase === 'failed') phase = 'idle';
	}

	function close(restoreFocus = true) {
		clearFailure();
		expanded = false;
		if (restoreFocus && !destroyed && trigger?.isConnected) trigger.focus();
	}

	function toggle() {
		if (expanded) return close();
		if (saving) return;
		if (phase !== 'failed') draft = { ...value };
		phase = 'idle';
		expanded = true;
	}

	function handleEscape(event: KeyboardEvent) {
		if (!expanded || event.key !== 'Escape' || event.isComposing || event.defaultPrevented) return;
		event.preventDefault();
		event.stopPropagation();
		close();
	}

	$effect(() => {
		if (!panel) return;
		panel.querySelector<HTMLInputElement>('input[type="radio"]:checked')?.focus();
		return on(panel, 'keydown', handleEscape);
	});

	function navigate(event: KeyboardEvent, index: number) {
		if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
		const count = statuses.length;
		let next: number;
		switch (event.key) {
			case 'ArrowDown':
			case 'ArrowRight': next = (index + 1) % count; break;
			case 'ArrowUp':
			case 'ArrowLeft': next = (index + count - 1) % count; break;
			case 'Home': next = 0; break;
			case 'End': next = count - 1; break;
			default: return;
		}
		event.preventDefault();
		if (draft.status !== statuses[next]) clearFailure();
		draft.status = statuses[next];
		panel?.querySelectorAll<HTMLInputElement>('input[type="radio"]')[next]?.focus();
	}

	async function save() {
		if (tooLong || saving) return;
		const settings = { ...draft, message: draft.message.trim() };
		phase = 'saving';
		try {
			await onSave?.(settings);
			if (destroyed || !trigger?.isConnected) return;
			value = settings;
			phase = 'saved';
			if (expanded) {
				const focused = document.activeElement;
				close(focused === document.body || panel?.contains(focused) === true);
			}
		} catch {
			if (!destroyed && trigger?.isConnected) phase = 'failed';
		}
	}
</script>

{#snippet badge(status: LocalPresence)}
	<span class="badge"><PresenceBadge presence={status} size="xl" /></span>
{/snippet}

<button
	type="button"
	bind:this={trigger}
	aria-expanded={expanded}
	aria-controls={expanded ? uid : undefined}
	aria-disabled={!expanded && saving}
	onclick={toggle}
	onkeydown={handleEscape}
>
	{@render badge(value.status)}
	<span class="sr-only">{labels.title}</span>
	{t(LOCAL_PRESENCE_META[value.status].i18nKey)}
	<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
		stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
		<path d={expanded ? 'm6 15 6-6 6 6' : 'm6 9 6 6 6-6'} />
	</svg>
</button>

{#if expanded}
	<form
		id={uid}
		bind:this={panel}
		aria-label={labels.title}
		aria-busy={saving}
		oninput={clearFailure}
		onchange={clearFailure}
		onsubmit={(event) => { event.preventDefault(); void save(); }}
	>
		<div role="radiogroup" aria-labelledby="{uid}-title">
			<strong id="{uid}-title">{labels.title}</strong>
			{#each statuses as status, index (status)}
				<label for="{uid}-{status}" class:selected={draft.status === status}>
					{@render badge(status)}
					{t(LOCAL_PRESENCE_META[status].i18nKey)}
					<input
						type="radio"
						name="{uid}-status"
						id="{uid}-{status}"
						value={status}
						bind:group={draft.status}
						aria-describedby={status === 'dnd' && draft.status === 'dnd' ? uid + '-urgent' : undefined}
						disabled={saving}
						onkeydown={(event) => navigate(event, index)}
					/>
				</label>
			{/each}
		</div>
		{#if draft.status === 'dnd'}
			<p id="{uid}-urgent">{labels.urgent}</p>
		{/if}
		<Input
			label={labels.message}
			bind:value={draft.message}
			hint="{length} / {limit}"
			error={tooLong ? labels.tooLong : undefined}
			disabled={saving}
		/>
		<Select label={labels.clear} bind:value={draft.clearAfter} disabled={saving}>
			{#each presets as preset (preset)}
				<option value={preset}>{labels[preset]}</option>
			{/each}
		</Select>
		<Checkbox label={labels.sync} bind:checked={draft.calendarSync} disabled={saving} />
		<div class="actions">
			<Button variant="secondary" onclick={() => close()} disabled={saving}>{t('common.cancel')}</Button>
			<Button type="submit" disabled={tooLong} aria-disabled={saving || tooLong}>
				{saving ? t('common.saving') : t('common.save')}
			</Button>
		</div>
	</form>
{/if}

<div role="status" aria-live="polite" aria-atomic="true" class:sr-only={phase !== 'failed'}>
	{#if phase === 'failed'}
		{labels.failed}
	{:else if saving}
		{t('common.saving')}
	{:else if phase === 'saved'}
		{labels.saved} {t(LOCAL_PRESENCE_META[value.status].i18nKey)}
	{:else if expanded && tooLong}
		{labels.tooLong}
	{:else if expanded && draft.status === 'dnd'}
		{labels.urgent}
	{/if}
</div>

<style>
	form {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		box-sizing: border-box;
		width: min(100%, var(--drawer-width-compact));
		margin-top: var(--space-1);
		padding: var(--space-4);
		background: var(--surface-card);
		color: var(--text-primary);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-lg);
		font-size: var(--text-md);
	}
	strong {
		display: block;
		margin-bottom: var(--space-2);
		font-weight: var(--weight-semibold);
	}
	button, label {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-height: var(--row-height);
		padding: var(--space-1) var(--space-2);
		color: var(--text-primary);
		background: transparent;
		border: 1px solid transparent;
		border-radius: var(--radius-md);
		font: inherit;
		cursor: pointer;
	}
	button:hover, label:hover { background: var(--surface-hover); }
	button:active, label:active { background: var(--surface-pressed); }
	button[aria-expanded="true"], .selected {
		color: var(--accent-fg-on-subtle);
		background: var(--surface-selected);
		border-color: var(--border-accent);
	}
	button:focus-visible, label:has(:focus-visible) {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.badge {
		position: relative;
		width: var(--space-4);
		height: var(--space-4);
		flex: none;
	}
	input {
		margin-inline-start: auto;
		accent-color: var(--accent);
	}
	p, [role="status"]:not(.sr-only) {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	[role="status"]:not(.sr-only) { color: var(--danger-fg); }
	.actions {
		display: flex;
		justify-content: flex-end;
		gap: var(--space-2);
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
	}

	@media (pointer: coarse), (max-width: 767px) {
		button, label, form :global(.sj-check) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		form, button { border-color: ButtonBorder; }
		.selected { border-color: Highlight; }
		button:focus-visible, label:has(:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
