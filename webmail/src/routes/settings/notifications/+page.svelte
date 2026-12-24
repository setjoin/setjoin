<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { locale, t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { httpRequest } from '$lib/http';
	import { logger } from '$lib/logger';
	import { Card, Switch, Select, Input, Button, showToast } from '$lib/components/ui';
	import {
		permissionState,
		readPushStatus,
		enablePushNotifications,
		type PushPermissionState
	} from '$lib/push/subscribe';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';

	interface NotificationPrefs {
		device_fingerprint?: string;
		push_enabled: boolean;
		push_sound: string;
		stop_push_when_desktop_online: boolean;
		dnd_start?: string;
		dnd_end?: string;
		dnd_days: number;
		mail_notifications: string;
		calendar_reminders: boolean;
		task_reminders: boolean;
	}

	interface NotificationEdit {
		push_enabled: boolean;
		push_sound: string;
		stop_push_when_desktop_online: boolean;
		dnd_start: string;
		dnd_end: string;
		dnd_days: number;
		mail_notifications: string;
		calendar_reminders: boolean;
		task_reminders: boolean;
	}

	function normalizeTime(value: string | null | undefined): string {
		if (!value) return '';
		const match = /^(\d{2}):(\d{2})/.exec(value);
		return match ? `${match[1]}:${match[2]}` : value;
	}

	function isNotificationPrefs(value: unknown): value is NotificationPrefs {
		if (typeof value !== 'object' || value === null) return false;
		const row = value as Record<string, unknown>;
		return (
			(row.device_fingerprint === undefined ||
				(typeof row.device_fingerprint === 'string' &&
					row.device_fingerprint.trim().length > 0)) &&
			typeof row.push_enabled === 'boolean' &&
			typeof row.push_sound === 'string' &&
			typeof row.stop_push_when_desktop_online === 'boolean' &&
			(row.dnd_start === undefined ||
				row.dnd_start === null ||
				typeof row.dnd_start === 'string') &&
			(row.dnd_end === undefined || row.dnd_end === null || typeof row.dnd_end === 'string') &&
			Number.isInteger(row.dnd_days) &&
			typeof row.mail_notifications === 'string' &&
			typeof row.calendar_reminders === 'boolean' &&
			typeof row.task_reminders === 'boolean'
		);
	}

	function isNotificationPrefsResponse(
		data: unknown
	): data is { preferences: NotificationPrefs[] } {
		if (typeof data !== 'object' || data === null) return false;
		const response = data as { preferences?: unknown };
		return (
			Array.isArray(response.preferences) &&
			response.preferences.every(isNotificationPrefs) &&
			response.preferences.filter((row) => !row.device_fingerprint).length <= 1
		);
	}

	// Defaults a first-time user sees. They are also the cancel baseline until a
	// preference has actually been loaded or saved.
	const DEFAULT_EDIT: NotificationEdit = {
		push_enabled: true,
		push_sound: 'default',
		stop_push_when_desktop_online: false,
		dnd_start: '',
		dnd_end: '',
		dnd_days: 127,
		mail_notifications: 'all',
		calendar_reminders: true,
		task_reminders: true,
	};

	function toEdit(p: NotificationPrefs | null): NotificationEdit {
		if (!p) return { ...DEFAULT_EDIT };
		return {
			push_enabled: p.push_enabled,
			push_sound: p.push_sound || 'default',
			stop_push_when_desktop_online: p.stop_push_when_desktop_online,
			dnd_start: normalizeTime(p.dnd_start),
			dnd_end: normalizeTime(p.dnd_end),
			dnd_days: p.dnd_days ?? 127,
			mail_notifications: p.mail_notifications || 'all',
			calendar_reminders: p.calendar_reminders ?? true,
			task_reminders: p.task_reminders ?? true,
		};
	}

	function snapshot(value: NotificationEdit): string {
		return JSON.stringify(value);
	}

	function weekNames(lang: string) {
		const short = new Intl.DateTimeFormat(lang, { weekday: 'short', timeZone: 'UTC' });
		const full = new Intl.DateTimeFormat(lang, { weekday: 'long', timeZone: 'UTC' });
		return Array.from({ length: 7 }, (_, i) => {
			const mondayFirst = Date.UTC(2024, 0, 1 + i);
			return { short: short.format(mondayFirst), full: full.format(mondayFirst) };
		});
	}
	const dayNames = $derived(weekNames($locale));
	const dayMasks = [1, 2, 4, 8, 16, 32, 64];

	let edit = $state<NotificationEdit>({ ...DEFAULT_EDIT });
	// Last loaded/saved version. The form is dirty whenever it differs from this.
	let saved = $state<NotificationEdit>({ ...DEFAULT_EDIT });
	let savedSnapshot = $state(snapshot(DEFAULT_EDIT));
	let loaded = $state(false);
	let loading = $state(true);
	let loadInFlight = false;
	let loadError = $state('');
	let saving = $state(false);
	let error = $state('');

	const lifecycle = new AbortController();

	const isDirty = $derived(loaded && snapshot(edit) !== savedSnapshot);
	const unsavedGuard = useUnsavedGuard(() => isDirty);

	const soundOptions = $derived([
		{ value: 'default', label: t('settings.notif_sound_default') },
		{ value: 'chime', label: t('settings.notif_sound_chime') },
		{ value: 'ping', label: t('settings.notif_sound_ping') },
		{ value: 'silent', label: t('settings.notif_sound_silent') }
	]);
	const mailScopeOptions = $derived([
		{ value: 'all', label: t('settings.notif_mail_all') },
		{ value: 'important', label: t('settings.notif_mail_important') },
		{ value: 'off', label: t('settings.notif_mail_off') }
	]);

	// Browser push-subscribe state (QoL #9). Distinct from edit.push_enabled
	// above (a server-side "notify me" preference) — this is whether THIS
	// device/browser is actually subscribed to Web Push. Reading it on mount
	// is safe: permissionState() only reads Notification.permission, it never
	// prompts. The prompt fires ONLY from enablePush() below, itself only ever
	// called from the button's onclick.
	const initialPushPermission = permissionState();
	let pushState = $state<PushPermissionState>(initialPushPermission);
	let pushSubscribed = $state(false);
	let pushStatusLoading = $state(initialPushPermission === 'granted');
	let pushBusy = $state(false);
	let pushStatusEl = $state<HTMLElement | undefined>(undefined);
	let pushStatusSeq = 0;

	const canReceive = $derived(
		edit.push_enabled && pushState === 'granted' && pushSubscribed
	);
	const pushDeviceMessage = $derived.by(() => {
		if (pushState === 'unsupported') return t('settings.push_subscribe_unsupported');
		if (pushState === 'denied') return t('settings.push_subscribe_denied');
		if (pushStatusLoading) return t('common.loading');
		if (pushState === 'granted') {
			return pushSubscribed
				? t('settings.push_subscribe_granted')
				: t('settings.push_status_not_subscribed');
		}
		return t('settings.push_status_not_asked');
	});

	async function refreshPushStatus() {
		const seq = ++pushStatusSeq;
		const status = await readPushStatus();
		if (seq !== pushStatusSeq || lifecycle.signal.aborted) return;
		pushState = status.permission;
		pushSubscribed = status.subscribed;
		pushStatusLoading = false;
	}

	async function load() {
		if (loadInFlight) return;
		loadInFlight = true;
		loading = true;
		loaded = false;
		loadError = '';
		error = '';
		try {
			const res = await httpRequest('/api/user/notification-preferences', {
				signal: lifecycle.signal
			});
			let data: unknown;
			try {
				data = await res.json();
			} catch (parseFailure) {
				if (lifecycle.signal.aborted) return;
				logger.error('settings/notifications: invalid JSON response', parseFailure);
				loadError = t('settings.notif_load_failed');
				return;
			}
			if (lifecycle.signal.aborted) return;
			if (!isNotificationPrefsResponse(data)) {
				logger.error('settings/notifications: invalid preferences response', 'malformed payload');
				loadError = t('settings.notif_load_failed');
				return;
			}
			const global = data.preferences.find((p) => !p.device_fingerprint) ?? null;
			// A first-time user (no global row) keeps the defaults as their cancel baseline.
			saved = toEdit(global);
			edit = { ...saved };
			savedSnapshot = snapshot(saved);
			loaded = true;
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			// Never show defaults as if they were the loaded preference.
			loadError = t('settings.notif_load_failed');
			logger.error('settings/notifications: failed to load', e);
		} finally {
			loading = false;
			loadInFlight = false;
		}
	}

	onMount(() => {
		void refreshPushStatus();
		void load();
		return () => lifecycle.abort();
	});

	async function enablePush() {
		if (pushBusy) return;
		pushBusy = true;
		const seq = ++pushStatusSeq;
		try {
			const next = await enablePushNotifications();
			if (seq !== pushStatusSeq || lifecycle.signal.aborted) return;
			pushState = next;
			pushSubscribed = next === 'granted';
			pushStatusLoading = false;
			if (next === 'granted') showToast(t('settings.push_subscribe_enabled_toast'));
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			logger.error('settings/notifications: push subscribe failed', e);
			pushState = permissionState();
			pushSubscribed = false;
			pushStatusLoading = false;
			showToast(t('settings.push_subscribe_error'));
		} finally {
			pushBusy = false;
		}
		if (lifecycle.signal.aborted) return;
		await tick();
		pushStatusEl?.focus();
	}

	function dayChecked(mask: number): boolean {
		return (edit.dnd_days & mask) !== 0;
	}

	function toggleDay(mask: number) {
		if (dayChecked(mask)) {
			edit.dnd_days &= ~mask;
		} else {
			edit.dnd_days |= mask;
		}
	}

	async function save() {
		if (!loaded || loading || saving) return;
		error = '';
		saving = true;
		// Confirm only this submitted version. The page stays editable, so any later
		// change must still be shown as unsaved and survive cancel.
		const submitted: NotificationEdit = { ...edit };
		const submittedSnapshot = snapshot(submitted);
		try {
			await httpRequest('/api/user/notification-preferences', {
				method: 'PUT',
				headers: { 'Content-Type': 'application/json' },
				signal: lifecycle.signal,
				body: JSON.stringify({
					preferences: {
						push_enabled: submitted.push_enabled,
						push_sound: submitted.push_sound,
						stop_push_when_desktop_online: submitted.stop_push_when_desktop_online,
						dnd_start: submitted.dnd_start || null,
						dnd_end: submitted.dnd_end || null,
						dnd_days: submitted.dnd_days,
						mail_notifications: submitted.mail_notifications,
						calendar_reminders: submitted.calendar_reminders,
						task_reminders: submitted.task_reminders,
					},
				}),
				onError: async (res) => {
					const data = (await res.json().catch(() => ({}))) as {
						detail?: unknown;
						error?: unknown;
					};
					if (typeof data.detail === 'string' && data.detail) return data.detail;
					if (typeof data.error === 'string' && data.error) return data.error;
					return t('settings.notif_save_failed');
				},
			});
			if (lifecycle.signal.aborted) return;
			saved = submitted;
			savedSnapshot = submittedSnapshot;
			showToast(t('settings.saved'));
		} catch (e) {
			if (lifecycle.signal.aborted) return;
			error = parseError(e).message;
			logger.error('settings/notifications: failed to save', e);
		} finally {
			saving = false;
		}
	}

	function resetEdit() {
		if (saving) return;
		edit = { ...saved };
		error = '';
	}
</script>

<div class="sj-notif-page">
	<h1 class="sj-page-title">{t('settings.notifications')}</h1>

	{#if loading}
		<p class="sj-loading" role="status">{t('common.loading')}</p>
	{:else if !loaded}
		<div class="sj-load-error">
			<p class="sj-error" role="alert">{loadError}</p>
			<Button variant="secondary" size="sm" onclick={load}>{t('common.retry')}</Button>
		</div>
	{:else}
		<Card title={t('settings.push_notifications')}>
			<div class="sj-form-group">
				<p class="sj-push-hint" data-testid="push-account-state">
					{edit.push_enabled
						? t('settings.push_account_on')
						: t('settings.push_account_off')}
				</p>
				<p
					bind:this={pushStatusEl}
					class="sj-push-hint"
					class:sj-push-hint-warn={pushState === 'denied'}
					role="status"
					aria-live="polite"
					tabindex="-1"
					data-testid="push-device-state"
				>
					{pushDeviceMessage}
				</p>
				{#if !pushStatusLoading && (pushState === 'not-asked' || (pushState === 'granted' && !pushSubscribed))}
					<Button variant="secondary" size="sm" disabled={pushBusy} onclick={enablePush}>
						{t('settings.push_subscribe_enable')}
					</Button>
				{/if}
				<p class="sj-push-hint" data-testid="push-receive-state">
					{canReceive
						? t('settings.push_status_can_receive')
						: t('settings.push_status_cannot_receive')}
				</p>
			</div>
			<Switch label={t('settings.notif_enable_push')} checked={edit.push_enabled} onchange={(e) => { edit.push_enabled = e.currentTarget.checked; }} />
			<Switch label={t('settings.notif_stop_desktop')} checked={edit.stop_push_when_desktop_online} onchange={(e) => { edit.stop_push_when_desktop_online = e.currentTarget.checked; }} />
			<div class="sj-form-group">
				<Select
					label={t('settings.notif_sound')}
					options={soundOptions}
					bind:value={edit.push_sound}
				/>
			</div>
		</Card>

		<Card title={t('settings.email_notifications')}>
			<div class="sj-form-group">
				<Select
					label={t('settings.notif_mail_about')}
					options={mailScopeOptions}
					bind:value={edit.mail_notifications}
				/>
			</div>
			<Switch label={t('settings.notif_calendar')} checked={edit.calendar_reminders} onchange={(e) => { edit.calendar_reminders = e.currentTarget.checked; }} />
			<Switch label={t('settings.notif_tasks')} checked={edit.task_reminders} onchange={(e) => { edit.task_reminders = e.currentTarget.checked; }} />
		</Card>

		<Card title={t('settings.dnd')}>
			<div class="sj-form-row">
				<div class="sj-form-group" style="flex:1">
					<Input label={t('settings.notif_dnd_start')} type="time" bind:value={edit.dnd_start} />
				</div>
				<div class="sj-form-group" style="flex:1">
					<Input label={t('settings.notif_dnd_end')} type="time" bind:value={edit.dnd_end} />
				</div>
			</div>

			<div class="sj-form-group">
				<span class="sj-field-label" id="sj-dnd-days-label">{t('settings.notif_dnd_days')}</span>
				<div class="sj-day-chips" role="group" aria-labelledby="sj-dnd-days-label">
					{#each dayNames as day, i}
						<button
							type="button"
							class="sj-chip"
							class:sj-chip-active={dayChecked(dayMasks[i])}
							aria-pressed={dayChecked(dayMasks[i])}
							aria-label={day.full}
							onclick={() => toggleDay(dayMasks[i])}
						>
							{day.short}
						</button>
					{/each}
				</div>
			</div>
		</Card>

		<div class="sj-button-row">
			<Button
				variant="primary"
				size="sm"
				onclick={save}
				disabled={saving}
				data-testid="notif-save"
			>
				{saving ? t('common.saving') : t('common.save')}
			</Button>
			<Button
				variant="secondary"
				size="sm"
				onclick={resetEdit}
				disabled={saving}
				data-testid="notif-cancel"
			>
				{t('common.cancel')}
			</Button>
		</div>

		{#if isDirty}
			<p class="sj-unsaved" role="status" aria-live="polite">{t('common.unsaved_title')}</p>
		{/if}

		{#if error}
			<p class="sj-error" role="alert">{error}</p>
		{/if}
	{/if}
</div>

<UnsavedGuardDialog guard={unsavedGuard} />

<style>
	.sj-notif-page {
		max-width: 640px;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0;
		color: var(--text-primary);
	}

	.sj-form-group {
		margin: 4px 0 12px;
	}

	.sj-form-row {
		display: flex;
		gap: 12px;
	}

	.sj-field-label {
		display: block;
		font-size: var(--text-xs);
		font-weight: 500;
		color: var(--text-caption);
		text-transform: uppercase;
		letter-spacing: 0.04em;
		margin-bottom: 4px;
	}

	.sj-day-chips {
		display: flex;
		gap: 6px;
		margin-top: 4px;
		flex-wrap: wrap;
	}

	.sj-chip {
		padding: 4px 10px;
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		font-weight: 500;
		font-family: inherit;
		cursor: pointer;
		transition: background 0.15s ease, border-color 0.15s ease;
	}

	.sj-chip:hover { background: var(--surface-hover); }
	.sj-chip:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		position: relative;
		z-index: 1;
	}
	.sj-chip-active {
		background: var(--surface-selected);
		border-color: var(--border-accent);
		color: var(--text-accent);
	}

	.sj-button-row {
		display: flex;
		gap: 10px;
	}

	.sj-loading { color: var(--text-caption); }
	.sj-error { color: var(--danger-fg); font-size: var(--text-sm); }
	.sj-load-error { display: flex; flex-direction: column; align-items: flex-start; gap: var(--space-2); }
	.sj-unsaved { color: var(--text-caption); font-size: var(--text-sm); margin: 0; }

	.sj-push-hint {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}
	.sj-push-hint-warn { color: var(--danger-fg); }

	@media (forced-colors: active) {
		.sj-chip:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
