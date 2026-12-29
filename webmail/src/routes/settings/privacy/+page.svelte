<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { t, formatDate } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { logger } from '$lib/logger';
	import { Card, Select, Switch, Button, EmptyState, showToast, Spinner } from '$lib/components/ui';
	import { imageTrust } from '$lib/stores/imageTrust.svelte';
	import type { ReceiptPolicy } from '$lib/mail/readReceipt';
	import { loadSessionStore } from '$lib/stores/session';
	import { createSettingsResource } from '$lib/composables/settings-resource.svelte';
	import { authedBootstrap } from '$lib/composables/authed-bootstrap.svelte';
	import { isNotificationPrefsResponse as validNotificationPreferences } from '../notifications/preferences';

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
		read_receipt_policy: ReceiptPolicy;
	}

	interface NotificationPrefsResponse {
		preferences?: NotificationPrefs[];
	}

	interface ExternalSenderResponse {
		userEnabled?: boolean;
	}

	function isReceiptPolicy(value: unknown): value is ReceiptPolicy {
		return value === 'ask' || value === 'always' || value === 'never';
	}

	function isNotificationPrefs(value: unknown): value is NotificationPrefs {
		if (typeof value !== 'object' || value === null) return false;
		const row = value as Record<string, unknown>;
		return (
			(row.device_fingerprint === undefined ||
				(typeof row.device_fingerprint === 'string' && row.device_fingerprint.trim().length > 0)) &&
			typeof row.push_enabled === 'boolean' &&
			typeof row.push_sound === 'string' &&
			typeof row.stop_push_when_desktop_online === 'boolean' &&
			(row.dnd_start === undefined ||
				row.dnd_start === null ||
				typeof row.dnd_start === 'string') &&
			(row.dnd_end === undefined ||
				row.dnd_end === null ||
				typeof row.dnd_end === 'string') &&
			Number.isInteger(row.dnd_days) &&
			typeof row.mail_notifications === 'string' &&
			typeof row.calendar_reminders === 'boolean' &&
			typeof row.task_reminders === 'boolean' &&
			isReceiptPolicy(row.read_receipt_policy)
		);
	}

	function isNotificationPrefsResponse(
		data: unknown
	): data is NotificationPrefsResponse & { preferences: NotificationPrefs[] } {
		if (typeof data !== 'object' || data === null) return false;
		const response = data as { preferences?: unknown };
		if (!Array.isArray(response.preferences) || !response.preferences.every(isNotificationPrefs)) return false;
		const globals = response.preferences.filter((row) => !row.device_fingerprint);
		return globals.length === 1 || (globals.length === 0 && validNotificationPreferences(data));
	}

	// Both settings resources run through the shared settings-resource
	// composable, which wraps the $lib/http seam (timeout/abort/401 handling,
	// typed errors) with per-instance pending/error state, supersede protection
	// and unmount abort. Save failures keep their authored display messages via
	// the seam's onError hook (never a raw server body).
	const prefsRes = createSettingsResource<NotificationPrefsResponse>({
		load: { url: '/api/user/notification-preferences', method: 'GET' },
	});
	const externalSenderRes = createSettingsResource<ExternalSenderResponse>({
		load: {
			url: '/api/settings/external-sender',
			method: 'GET',
			onError: () => t('privacy.external_labels_load_failed'),
		},
	});

	let globalPrefs: NotificationPrefs | null = $state(null);
	let policy: ReceiptPolicy = $state('ask');
	let loading = $state(true);
	let error = $state('');
	let prefsVerified = $state(false);
	let bootstrapSignal: AbortSignal | undefined;
	let externalLabelsEnabled = $state(true);
	let externalLabelsLoaded = $state(false);
	let externalLabelsSaving = $state(false);
	let externalLabelsError = $state('');

	// Trusted senders (WAVE-5 #5): the durable undo surface for the per-message
	// "Always load images from this sender" action. Shares the imageTrust cache
	// with the message cards, so removes reflect immediately in open threads.
	let trustError = $state('');
	let trustSettled = $state(false);
	let trustLoading = $state(false);
	let removing = $state<string | null>(null);
	let trustedBody = $state<HTMLDivElement | undefined>(undefined);

	function isExternalSenderResponse(data: unknown): data is { userEnabled: boolean } {
		if (typeof data !== 'object' || data === null) return false;
		return typeof (data as { userEnabled?: unknown }).userEnabled === 'boolean';
	}

	async function loadExternalSender(signal: AbortSignal | undefined) {
		if (!signal || signal.aborted || externalSenderRes.pending) return;
		const data = await externalSenderRes.load({ signal });
		if (signal.aborted) return;
		if (isExternalSenderResponse(data)) {
			externalLabelsEnabled = data.userEnabled;
			externalLabelsLoaded = true;
			externalLabelsError = '';
		} else {
			externalLabelsLoaded = false;
			externalLabelsError =
				externalSenderRes.error || t('privacy.external_labels_load_failed');
			logger.error(
				'settings/privacy: invalid or failed external-label preference',
				externalSenderRes.error || 'malformed payload'
			);
		}
	}

	async function retryExternalLabels() {
		await loadExternalSender(bootstrapSignal);
	}

	async function retryTrusted() {
		const signal = bootstrapSignal;
		// Fail closed unless the session is proven: retrying here must never issue
		// the protected trusted-senders GET on an unproven page.
		if (!signal || signal.aborted || trustLoading) return;
		trustLoading = true;
		trustSettled = false;
		try {
			// ensureLoaded keeps the cache unloaded on failure and clears its in-flight
			// guard, so the next Retry genuinely calls the endpoint again.
			await imageTrust.ensureLoaded();
		} catch {
			// The failure is rendered from imageTrust.loaded below; keep the retry visible.
		} finally {
			trustLoading = false;
			if (!signal.aborted) trustSettled = true;
		}
		if (signal.aborted) return;
		await tick();
		if (signal.aborted) return;
		if (imageTrust.loaded) trustedBody?.focus();
		else document.getElementById('trust-retry')?.focus();
	}

	async function removeTrusted(sender: string) {
		const signal = bootstrapSignal;
		if (!signal || signal.aborted || removing) return;
		trustError = '';
		removing = sender;
		try {
			await imageTrust.remove(sender, signal);
			if (signal.aborted) return;
			showToast(t('privacy.trusted_senders_removed'));
		} catch (e) {
			if (signal.aborted) return;
			trustError = parseError(e).message;
		} finally {
			removing = null;
		}
		if (signal.aborted) return;
		await tick();
		if (signal.aborted) return;
		const buttons = Array.from(
			trustedBody?.querySelectorAll<HTMLButtonElement>('[data-trusted-remove]') ?? []
		);
		const target =
			buttons.find((button) => button.dataset.trustedRemove === sender) ?? buttons[0];
		(target ?? trustedBody)?.focus();
	}

	const policyOptions = $derived([
		{ value: 'ask', label: t('privacy.read_receipt_ask') },
		{ value: 'always', label: t('privacy.read_receipt_always') },
		{ value: 'never', label: t('privacy.read_receipt_never') },
	]);

	// WP5: authenticated mount bootstrap — the protected preference loads run
	// only after a proven session; an unproven page settles its loading state
	// and unmount aborts in-flight work (cleanup below).
	async function loadNotificationPrefs(signal: AbortSignal | undefined) {
		if (!signal || signal.aborted || prefsRes.pending || prefsRes.saving) return;
		prefsVerified = false;
		error = '';
		const prefsData = await prefsRes.load({ signal });
		if (signal.aborted) return;
		if (!prefsData) {
			error = prefsRes.error || t('privacy.review_invalid_preferences');
			return;
		}
		if (!isNotificationPrefsResponse(prefsData)) {
			error = t('privacy.review_invalid_preferences');
			logger.error('settings/privacy: invalid notification preferences response', 'malformed payload');
			return;
		}
		const global = prefsData.preferences.find(
			(p: NotificationPrefs) => !p.device_fingerprint
		);
		globalPrefs = global ?? prefsData.preferences[0] ?? null;
		policy = global?.read_receipt_policy ?? 'ask';
		prefsVerified = true;
	}

	authedBootstrap(
		async (signal) => {
			bootstrapSignal = signal;
			imageTrust
				.ensureLoaded()
				.catch(() => {})
				.finally(() => {
					if (!signal.aborted) trustSettled = true;
				});
			await loadNotificationPrefs(signal);
			if (signal.aborted) {
				loading = false;
				return;
			}
			await loadExternalSender(signal);
			if (signal.aborted) {
				loading = false;
				return;
			}
			loading = false;
		},
		{
			onUnproven: () => {
				loading = false;
				// Settle the trusted-senders card too; otherwise an unproven session
				// leaves its spinner running with no error or retry.
				trustSettled = true;
			}
		}
	);
	onMount(() => () => {
		prefsRes.cleanup();
		externalSenderRes.cleanup();
	});

	async function saveExternalLabels(next: boolean) {
		const signal = bootstrapSignal;
		if (!signal || signal.aborted || externalLabelsSaving) return;
		const prev = externalLabelsEnabled;
		externalLabelsEnabled = next;
		externalLabelsSaving = true;
		externalLabelsError = '';
		try {
			const result = await externalSenderRes.save({
				url: '/api/settings/external-sender',
				method: 'PUT',
				body: { enabled: next },
				onError: () => t('privacy.external_labels_save_failed'),
				signal,
			});
			if (signal.aborted) return;
			if (result.ok) {
				// Refresh the effective org-toggle ∧ user-toggle capability so open
				// message cards and compose windows update without a page reload.
				await loadSessionStore();
				if (signal.aborted) return;
				showToast(t('settings.saved'));
			} else {
				externalLabelsEnabled = prev;
				externalLabelsError =
					externalSenderRes.saveError || t('privacy.external_labels_save_failed');
			}
		} finally {
			externalLabelsSaving = false;
		}
	}

	async function savePolicy(next: ReceiptPolicy) {
		const signal = bootstrapSignal;
		if (!signal || signal.aborted || !prefsVerified || prefsRes.pending || prefsRes.saving || !isReceiptPolicy(next)) return;
		const prev = policy;
		policy = next;
		error = '';
		// Send the existing global prefs back unchanged (defaults when absent) plus the
		// new policy, so saving here never resets other notification preferences.
		const base = globalPrefs ?? {
			push_enabled: true,
			push_sound: 'default',
			stop_push_when_desktop_online: false,
			dnd_start: '',
			dnd_end: '',
			dnd_days: 127,
			mail_notifications: 'all',
			calendar_reminders: true,
			task_reminders: true,
			read_receipt_policy: 'ask' as ReceiptPolicy,
		};
		const result = await prefsRes.save({
			url: '/api/user/notification-preferences',
			method: 'PUT',
			body: {
				preferences: {
					push_enabled: base.push_enabled,
					push_sound: base.push_sound,
					stop_push_when_desktop_online: base.stop_push_when_desktop_online,
					dnd_start: base.dnd_start || null,
					dnd_end: base.dnd_end || null,
					dnd_days: base.dnd_days,
					mail_notifications: base.mail_notifications,
					calendar_reminders: base.calendar_reminders,
					task_reminders: base.task_reminders,
					read_receipt_policy: next,
				},
			},
			// Surface the backend's authored problem message; fall back to the
			// page's own display string (never a raw server body).
			onError: async (res) => {
				const data = (await res.json().catch(() => ({}))) as {
					detail?: unknown;
					error?: unknown;
				};
				if (typeof data.detail === 'string' && data.detail) return data.detail;
				if (typeof data.error === 'string' && data.error) return data.error;
				return t('privacy.save_failed');
			},
			signal,
		});
		if (signal.aborted) return;
		if (result.ok) {
			globalPrefs = { ...base, device_fingerprint: undefined, read_receipt_policy: next };
			policy = next;
			showToast(t('settings.saved'));
		} else {
			policy = prev;
			error = prefsRes.saveError;
		}
	}
</script>

<div class="sj-privacy-page">
	<a href="/settings">{t('shell.back_to_settings')}</a>
	<h1 class="sj-page-title">{t('privacy.page_title')}</h1>

	<Card title={t('privacy.card_title')}>
		{#if loading}
			<Spinner label={t('common.loading')} />
		{:else}
			<h2 class="sj-section-label">{t('privacy.external_labels_label')}</h2>
			<p class="sj-section-desc">{t('privacy.external_labels_desc')}</p>
			<Switch
				label={t('privacy.external_labels_toggle')}
				checked={externalLabelsEnabled}
				disabled={!externalLabelsLoaded || externalLabelsSaving}
				onchange={(e) => saveExternalLabels(e.currentTarget.checked)}
			/>
			{#if externalLabelsError}
				<p class="sj-error" role="alert">{externalLabelsError}</p>
				{#if !externalLabelsLoaded}
					<Button
						variant="secondary"
						size="sm"
						disabled={externalSenderRes.pending}
						data-testid="external-labels-retry"
						onclick={retryExternalLabels}
					>
						{t('common.retry')}
					</Button>
				{/if}
			{/if}

			<div class="sj-section-divider"></div>
			<h2 class="sj-section-label">{t('privacy.read_receipt_label')}</h2>
			<p class="sj-section-desc">{t('privacy.read_receipt_desc')}</p>
			<div class="sj-policy-row">
				<label class="sj-policy-label" for="sj-read-receipt-policy">
					{t('privacy.read_receipt_label')}
				</label>
				<Select
					id="sj-read-receipt-policy"
					options={policyOptions}
					value={policy}
					disabled={!prefsVerified || prefsRes.pending || prefsRes.saving}
					aria-invalid={error ? 'true' : undefined}
					aria-describedby={error ? 'sj-read-receipt-policy-error' : undefined}
					onchange={(e: Event) =>
						savePolicy((e.currentTarget as HTMLSelectElement).value as ReceiptPolicy)}
				/>
			</div>
			{#if error}
				<p class="sj-error" id="sj-read-receipt-policy-error" role="alert">{error}</p>
			{/if}
			{#if !prefsVerified && error}
				<Button
					size="sm"
					variant="ghost"
					disabled={prefsRes.pending}
					onclick={() => loadNotificationPrefs(bootstrapSignal)}
				>
					{t('common.retry')}
				</Button>
			{/if}
		{/if}
	</Card>

	<Card title={t('privacy.trusted_senders_title')}>
		<div class="sj-trusted-body" bind:this={trustedBody} tabindex="-1">
			<p class="sj-section-desc">{t('privacy.trusted_senders_desc')}</p>
			{#if !trustSettled && !imageTrust.loaded}
				<Spinner label={t('common.loading')} />
			{:else if !imageTrust.loaded}
				<div class="sj-trusted-error">
					<p class="sj-error" role="alert">{t('privacy.trusted_senders_load_failed')}</p>
					<Button
						size="sm"
						variant="ghost"
						disabled={trustLoading}
						id="trust-retry"
						data-testid="trust-retry"
						onclick={retryTrusted}
					>
						{t('common.retry')}
					</Button>
				</div>
			{:else if imageTrust.senders.length === 0}
				<EmptyState title={t('privacy.trusted_senders_empty')} />
			{:else}
				<ul class="sj-trusted-list">
					{#each imageTrust.senders as row (row.sender)}
						<li class="sj-trusted-row">
							<span class="sj-trusted-sender">{row.sender}</span>
							<span class="sj-trusted-date">{formatDate(row.createdAt)}</span>
							<Button
								size="sm"
								variant="ghost"
								disabled={removing !== null}
								data-trusted-remove={row.sender}
								aria-label={t('privacy.trusted_senders_remove', { sender: row.sender })}
								onclick={() => removeTrusted(row.sender)}
							>
								{t('common.remove')}
							</Button>
						</li>
					{/each}
				</ul>
			{/if}
			{#if trustError}
				<p class="sj-error" role="alert">{trustError}</p>
			{/if}
		</div>
	</Card>
</div>

<style>
	.sj-privacy-page {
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

	.sj-section-label {
		font-size: var(--text-md);
		font-weight: 600;
		color: var(--text-primary);
		margin: 0 0 4px;
	}

	.sj-section-desc {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 12px;
	}

	.sj-section-divider {
		height: 1px;
		background: var(--border-subtle);
		margin: 20px 0;
	}

	.sj-policy-row {
		display: flex;
		flex-direction: column;
		gap: 6px;
		max-width: 320px;
	}

	.sj-policy-label {
		font-size: var(--text-sm);
		font-weight: 500;
		color: var(--text-primary);
	}

	.sj-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 12px 0 0;
	}

	.sj-trusted-error {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-2);
	}

	.sj-trusted-body:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	.sj-trusted-list {
		list-style: none;
		margin: 0;
		padding: 0;
	}

	.sj-trusted-row {
		display: flex;
		align-items: center;
		gap: 12px;
		padding: 6px 0;
		border-bottom: 1px solid var(--border-subtle);
	}

	.sj-trusted-row:last-child {
		border-bottom: none;
	}

	.sj-trusted-sender {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-trusted-date {
		flex: none;
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
</style>
