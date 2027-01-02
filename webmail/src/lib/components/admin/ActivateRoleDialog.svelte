<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Dialog, Button, Spinner, Tooltip } from '$lib/components/ui';
	import { adminActivateRole, type MyRole, type ActivateResult } from '$lib/admin/client';
	import { refreshSession as realRefreshSession } from '$lib/stores/auth';
	import { DURATION_PRESETS, roleInstant, roleStatus, splitWindow } from '$lib/admin/jitStatus';
	import { getUnavailableStatus } from '$lib/admin/unavailable';
	import { parseError } from '$lib/errors';
	import { formatDate, t } from '$lib/i18n';

	let {
		role,
		onClose,
		onActivated,
		onRecheck,
		// Injectable for the cold-start (D6) refresh; defaults to the real auth path.
		refreshSession = realRefreshSession,
	}: {
		role: MyRole;
		onClose: () => void;
		onActivated: (result: ActivateResult) => void;
		onRecheck?: () => void;
		refreshSession?: () => Promise<void>;
	} = $props();

	let selectedMinutes = $state(0);
	let reason = $state('');
	let submitting = $state(false);
	let refreshing = $state(false);
	let unconfirmed = $state(false);
	let inlineError = $state('');
	let reasonEl = $state<HTMLTextAreaElement | null>(null);
	let disposed = false;
	onDestroy(() => { disposed = true; });

	const max = $derived(role.policy.maxDurationMinutes);
	const requireJustification = $derived(role.policy.requireJustification);

	// Format a duration in minutes via the localized unit keys.
	function fmt(minutes: number): string {
		const w = splitWindow(minutes);
		return t(w.unit === 'hr' ? 'admin.jit.dur_hr' : 'admin.jit.dur_min', { n: String(w.n) });
	}

	// Reset when (re)opened for a role: default to the largest allowed preset.
	let prevKey: number | undefined;
	let generation = 0;
	$effect(() => {
		const key = role.roleGroupId;
		if (key === prevKey && selectedMinutes <= max) return;
		const allowed = DURATION_PRESETS.filter((p) => p <= max);
		selectedMinutes = allowed.length ? allowed[allowed.length - 1] : max;
		if (key === prevKey) return;
		prevKey = key;
		generation++;
		submitting = false;
		refreshing = false;
		reason = '';
		inlineError = '';
		unconfirmed = false;
	});

	function pick(minutes: number, overMax: boolean) {
		if (overMax || submitting || unconfirmed) return;
		selectedMinutes = minutes;
	}

	function close() {
		if (submitting) return;
		if (unconfirmed && onRecheck) onRecheck();
		else onClose();
	}

	async function submit() {
		if (submitting || unconfirmed || disposed) return;
		const state = roleStatus(role, Date.now());
		if (state !== 'dormant' && state !== 'expiring') {
			unconfirmed = true;
			inlineError = t('admin.jit.status.unavailable');
			return;
		}
		// Justification is validated on submit (not keystroke); focus stays on the field.
		if (requireJustification && reason.trim() === '') {
			inlineError = t('admin.jit.reason_missing');
			reasonEl?.focus();
			return;
		}
		const request = generation;
		submitting = true;
		inlineError = '';
		try {
			const result = await adminActivateRole(
				role.roleGroupId,
				selectedMinutes,
				reason.trim() || undefined
			);
			if (disposed || request !== generation) return;
			if ('pendingApproval' in result) {
				onActivated(result);
				return;
			}
			const expires = Date.parse(result.activatedUntil);
			// D6 cold-start: re-mint the token before the console is treated as active.
			if (result.tokenRefreshRequired && expires > Date.now()) {
				refreshing = true;
				await refreshSession();
				if (disposed || request !== generation) return;
			}
			if (!Number.isFinite(expires) || expires <= Date.now()) {
				unconfirmed = true;
				inlineError = t('admin.jit.activation_unconfirmed');
				return;
			}
			onActivated(result);
		} catch (e) {
			if (disposed || request !== generation) return;
			const status = getUnavailableStatus(e);
			// A refused request can be corrected. A lost acknowledgement cannot be safely replayed.
			unconfirmed = refreshing || (status !== 400 && status !== 403);
			inlineError = unconfirmed ? t('admin.jit.activation_unconfirmed') : parseError(e).message;
		} finally {
			if (request === generation) {
				submitting = false;
				refreshing = false;
			}
		}
	}

	const grantExpiry = $derived(
		role.expiresAt && roleInstant(role.expiresAt) !== null ? formatDate(role.expiresAt) : null
	);
</script>

<div class="jit-dialog">
	<Dialog open={true} title={t('admin.jit.dialog_title', { name: role.name })} onClose={submitting ? undefined : close}>
		{#snippet children()}
			<div class="jit-dlg">
				<div class="jit-field">
					<span class="jit-label" id="jit-window-label">{t('admin.jit.window_length')}</span>
					<div class="jit-seg" role="group" aria-labelledby="jit-window-label">
						{#each DURATION_PRESETS as minutes (minutes)}
							{@const overMax = minutes > max}
							{#if overMax}
								<Tooltip text={t('admin.jit.over_max_reason', { max: fmt(max) })}>
									<button
										type="button"
										class="jit-seg-btn"
										aria-pressed={false}
										aria-disabled="true"
										onclick={() => pick(minutes, true)}
									>{fmt(minutes)}</button>
								</Tooltip>
							{:else}
								<button
									type="button"
									class="jit-seg-btn"
									class:jit-seg-btn--sel={selectedMinutes === minutes}
									aria-pressed={selectedMinutes === minutes}
									disabled={submitting || unconfirmed}
									onclick={() => pick(minutes, false)}
								>{fmt(minutes)}</button>
							{/if}
						{/each}
					</div>
					<p class="jit-hint">{t('admin.jit.window_hint', { max: fmt(max) })}</p>
				</div>

				<div class="jit-field">
					<label class="jit-label" for="jit-reason">
						{t('admin.jit.reason_label')}
						{#if requireJustification}<span class="jit-req" aria-hidden="true">*</span>{/if}
						<span class="jit-note">
							{requireJustification ? t('admin.jit.reason_required_note') : t('admin.jit.reason_optional_note')}
						</span>
					</label>
					<textarea
						id="jit-reason"
						class="jit-textarea"
						bind:this={reasonEl}
						bind:value={reason}
						readonly={submitting || unconfirmed}
						required={requireJustification}
						aria-required={requireJustification}
						aria-invalid={inlineError !== ''}
						aria-describedby={inlineError ? 'jit-error' : undefined}
						placeholder={t('admin.jit.reason_placeholder')}
					></textarea>
				</div>

				{#if grantExpiry}
					<p class="jit-hint">{t('admin.jit.expiry_cap_hint', { date: grantExpiry })}</p>
				{/if}

				<!-- Rejection + validation surface: announced politely, focus stays in the dialog. -->
				<div class="jit-error-region" id="jit-error" role="alert" aria-live="assertive">
					{#if inlineError}<span class="jit-error">{inlineError}</span>{/if}
				</div>
			</div>
		{/snippet}
		{#snippet footer()}
			{#if unconfirmed}
				<Button onclick={close}>{t('admin.common.refresh')}</Button>
			{:else}
				<Button variant="ghost" onclick={close} disabled={submitting}>{t('common.cancel')}</Button>
				<Button variant="primary" onclick={submit} disabled={submitting}>
					{#if refreshing}
						<Spinner size={16} /> {t('admin.jit.refreshing')}
					{:else if submitting}
						<Spinner size={16} /> {t('admin.jit.activating')}
					{:else}
						{t('admin.jit.activate')}
					{/if}
				</Button>
			{/if}
		{/snippet}
	</Dialog>
</div>

<style>
	.jit-dialog :global(.sj-dialog__title) {
		min-width: 0;
		overflow-wrap: anywhere;
	}
	.jit-dialog :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}
	.jit-dialog :global(.sj-dialog__footer .sj-btn) {
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (max-width: 767px), (pointer: coarse) {
		.jit-dialog :global(.sj-dialog__footer .sj-btn) {
			min-height: var(--touch-target-min);
		}
	}
	.jit-dlg {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	.jit-field {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.jit-label {
		display: block;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.jit-req {
		color: var(--danger-fg);
		font-weight: var(--weight-bold);
	}
	.jit-note {
		color: var(--text-caption);
		font-weight: var(--weight-regular);
		font-size: var(--text-sm);
	}
	.jit-seg {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.jit-seg-btn {
		font-family: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		min-height: var(--touch-target-min);
		padding: 0 var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		cursor: pointer;
	}
	.jit-seg-btn:hover {
		border-color: var(--text-tertiary);
	}
	.jit-seg-btn:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.jit-seg-btn--sel {
		background: var(--accent-subtle);
		border-color: var(--accent);
		color: var(--accent-fg-on-subtle);
	}
	.jit-seg-btn[aria-disabled='true'] {
		opacity: 0.45;
		cursor: not-allowed;
	}
	.jit-textarea {
		width: 100%;
		font-family: inherit;
		font-size: var(--text-sm);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		padding: var(--space-2);
		resize: vertical;
		min-height: var(--space-16);
	}
	.jit-textarea:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.jit-hint {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.jit-error-region:empty {
		display: none;
	}
	.jit-error {
		display: block;
		font-size: var(--text-sm);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
		padding: var(--space-2) var(--space-3);
	}
</style>
