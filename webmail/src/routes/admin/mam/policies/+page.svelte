<svelte:options runes={true} />

<script lang='ts'>
	import { onMount, tick } from 'svelte';
	import { adminMAMListPolicies, type MAMPolicyListResponse } from '$lib/admin/client';
	import { t } from '$lib/i18n';
	import { Button, ListSkeleton } from '$lib/components/ui';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { deviceAccess } from '../devices/deviceAccess';
	import { commandFailure } from '../devices/deviceReview';
	import PolicyForm from './PolicyForm.svelte';
	import PolicyTable from './PolicyTable.svelte';
	import PolicyReviewDialog from './PolicyReviewDialog.svelte';
	import { allowedChange, readBack, applyChange, type PolicyChange } from './policyChanges';

	type Access = { key: string; read: boolean; write: boolean; loading: boolean };
	type Pending = { change: PolicyChange; kind: 'accepted' | 'check' | 'unavailable' };
	type Review = { change: PolicyChange; subject: string; title: string; effect: string; confirmLabel: string };
	type Tone = 'success' | 'error' | 'notice';

	let access = $state<Access>({ key: '', read: false, write: false, loading: true });
	let current = $state<MAMPolicyListResponse | null>(null);
	let loading = $state(false);
	let readError = $state(false);
	let accessDenied = $state(false);
	let busy = $state(false);
	let locked = $state(false);
	let dialogError = $state('');
	let pending = $state<Pending | null>(null);
	let review = $state<Review | null>(null);
	let status = $state<{ tone: Tone; text: string } | null>(null);
	let statusEl = $state<HTMLElement | null>(null);
	let errorEl = $state<HTMLElement | null>(null);
	let authority = 0, loadSequence = 0, previous: Access | null = null;

	const canWrite = $derived(access.read && access.write && !access.loading && !accessDenied && !locked);
	const ready = $derived(current !== null && !loading && !readError && !accessDenied && !access.loading && !locked);

	function setStatus(tone: Tone, text: string) { status = { tone, text }; }
	function invalidateScope() {
		authority += 1; loadSequence += 1; busy = false; locked = false; pending = null; review = null;
		dialogError = ''; current = null; loading = false; readError = false; status = null; accessDenied = false;
	}
	async function focusStatus() { await tick(); statusEl?.focus(); }
	async function focusError() {
		await tick();
		const retry = errorEl?.querySelector('button');
		if (retry instanceof HTMLButtonElement) retry.focus(); else errorEl?.focus();
	}
	function successText(change: PolicyChange): string {
		if (change.action === 'save' && change.scope === 'global') return t('admin.policy_review.page_saved_global');
		if (change.action === 'save') return t('admin.policy_review.page_saved_group');
		if (change.action === 'clear') return t('admin.policy_review.page_cleared_global');
		return t('admin.policy_review.page_removed_group');
	}
	function reviewCopy(change: PolicyChange) {
		if (change.action === 'clear') return {
			title: t('admin.policy_review.page_clear_title'),
			effect: t('admin.policy_review.page_clear_effect'),
			confirmLabel: t('admin.policy_review.page_clear_confirm'),
		};
		return {
			title: t('admin.policy_review.page_remove_title'),
			effect: t('admin.policy_review.page_remove_effect'),
			confirmLabel: t('admin.policy_review.page_remove_confirm'),
		};
	}
	function denyAccess() { invalidateScope(); accessDenied = true; }
	function beginUncertain(change: PolicyChange, kind: 'check' | 'unavailable') {
		review = null; dialogError = ''; current = null; readError = false; loading = false;
		pending = { change, kind }; locked = true;
		if (kind === 'unavailable') setStatus('error', t('admin.policy_review.page_target_unavailable'));
		else setStatus('error', t('admin.policy_review.page_check_required'));
		void focusStatus();
	}
	async function loadPolicies(automatic = false): Promise<void> {
		if (access.loading || !access.read || accessDenied || busy || loading || review) return;
		const deliberateCheck = locked && pending !== null && !automatic;
		const sequence = ++loadSequence, atAuthority = authority, keyAtStart = access.key;
		const stillCurrent = () =>
			sequence === loadSequence &&
			atAuthority === authority &&
			keyAtStart === access.key &&
			access.read &&
			!access.loading &&
			!accessDenied;
		current = null; readError = false; loading = true; review = null; dialogError = ''; status = null;
		try {
			const fresh = await adminMAMListPolicies(stillCurrent);
			if (!stillCurrent()) return;
			loading = false; current = fresh; readError = false;
			if (pending) {
				const item = pending;
				const matches = item.kind !== 'unavailable' && readBack(item.change, fresh);
				if (!matches && !deliberateCheck) {
					current = null;
					setStatus('notice', t('admin.policy_review.page_check_pending'));
				} else {
					pending = null;
					locked = false;
					if (item.kind === 'unavailable') setStatus('error', t('admin.policy_review.page_target_unavailable'));
					else if (matches && item.kind === 'accepted') setStatus('success', successText(item.change));
					else if (matches) setStatus('notice', t('admin.policy_review.page_matches_unconfirmed'));
					else setStatus('error', t('admin.policy_review.page_change_unconfirmed'));
				}
				void focusStatus();
			}
		} catch (error) {
			if (!stillCurrent()) return;
			if (commandFailure(error) === 'denied') { denyAccess(); return; }
			loading = false; current = null; readError = true;
			if (pending || locked) setStatus('notice', t('admin.policy_review.page_check_pending'));
			void focusError();
		}
	}
	function savePolicy(change: PolicyChange) {
		status = null; dialogError = '';
		if (!current || !canWrite || loading || busy || locked || review || accessDenied) return;
		if (!allowedChange(change, current)) { setStatus('error', t('admin.policy_review.page_invalid_change')); return; }
		void runWrite(change, false);
	}
	function openReview(change: PolicyChange, subject: string) {
		if (!current || !canWrite || loading || busy || locked || review || accessDenied) return;
		if (change.action === 'save' || !allowedChange(change, current)) return;
		status = null; dialogError = ''; review = { change, subject, ...reviewCopy(change) };
	}
	function cancelReview() { if (!busy) { review = null; dialogError = ''; } }
	function confirmReview() {
		const active = review;
		if (!active || !current || !canWrite || loading || busy || locked || accessDenied) return;
		if (!allowedChange(active.change, current)) { dialogError = t('admin.policy_review.page_invalid_change'); return; }
		void runWrite(active.change, true);
	}
	async function runWrite(change: PolicyChange, fromDialog: boolean): Promise<void> {
		if (!access.read || !access.write || access.loading || accessDenied || busy || loading || locked || !current) return;
		const atAuthority = authority, keyAtStart = access.key, currentAtStart = current;
		const stillCurrent = () =>
			atAuthority === authority &&
			keyAtStart === access.key &&
			current === currentAtStart &&
			access.read &&
			access.write &&
			!access.loading &&
			!accessDenied &&
			busy;
		status = null; dialogError = ''; busy = true;
		try {
			const acknowledged = await applyChange(change, stillCurrent);
			if (!stillCurrent()) return;
			if (!acknowledged) { beginUncertain(change, 'check'); return; }
			review = null; pending = { change, kind: 'accepted' }; locked = true; busy = false;
			await loadPolicies(true);
		} catch (error) {
			if (!stillCurrent()) return;
			const failure = commandFailure(error);
			if (failure === 'denied') { denyAccess(); return; }
			if (failure === 'rejected') {
				if (fromDialog && review) dialogError = t('admin.policy_review.page_rejected');
				else setStatus('error', t('admin.policy_review.page_rejected'));
				return;
			}
			if (failure === 'unavailable') { beginUncertain(change, 'unavailable'); return; }
			beginUncertain(change, 'check');
		} finally {
			if (atAuthority === authority && keyAtStart === access.key) busy = false;
		}
	}
	onMount(() => {
		const stop = deviceAccess.subscribe((next) => {
			const prev = previous; previous = next; access = next;
			const changed = !prev || prev.key !== next.key || prev.read !== next.read || prev.write !== next.write || prev.loading !== next.loading;
			if (!changed) return;
			invalidateScope();
			if (next.loading) return;
			if (next.read) void loadPolicies();
		});
		return () => { stop(); invalidateScope(); };
	});
</script>

<div class='policies'>
	<header class='page-header'>
		<div>
			<h1>{t('admin.policy_review.page_title')}</h1>
			<p class='subtitle'>{t('admin.policy_review.page_subtitle')}</p>
		</div>
		{#if ready && !busy && !review}
			<Button variant='secondary' size='sm' onclick={() => void loadPolicies()}>{t('admin.policy_review.page_refresh')}</Button>
		{/if}
	</header>

	{#if access.loading}
		<ListSkeleton rows={5} variant='table' label={t('admin.policy_review.page_loading')} />
	{:else if accessDenied || !access.read}
		<AdminUnavailableState title={t('admin.policy_review.page_denied_title')} description={t('admin.policy_review.page_denied_description')} />
	{:else}
		{#if status}
			<div class={`status status--${status.tone}`} bind:this={statusEl} tabindex='-1' role='status' aria-live='polite'>
				<p>{status.text}</p>
				{#if locked && pending && !loading && !busy && !readError}
					<Button variant='secondary' size='sm' onclick={() => void loadPolicies()}>{t('admin.policy_review.page_check')}</Button>
				{/if}
			</div>
		{/if}

		{#if loading}
			<ListSkeleton rows={5} variant='table' label={t('admin.policy_review.page_loading')} />
		{:else if readError}
			<div class='error-boundary' bind:this={errorEl} tabindex='-1'>
				<ErrorFallback surface='admin' title={t('admin.policy_review.page_read_failed_title')} description={t('admin.policy_review.page_read_failed_description')} onRetry={() => void loadPolicies()} />
			</div>
		{:else if current && !locked}
			{#if !access.write}
				<p class='readonly'>{t('admin.policy_review.page_readonly')}</p>
			{/if}
			<section class='panel'>
				<h2>{t('admin.policy_review.page_global_heading')}</h2>
				{#if access.write}
					<PolicyForm scope='global' {current} disabled={!canWrite || busy || loading || locked || !!review} onSave={savePolicy} />
				{/if}
				<PolicyTable scope='global' {current} canWrite={access.write} disabled={busy || loading || locked || !!review} onReview={openReview} />
			</section>
			<section class='panel'>
				<h2>{t('admin.policy_review.page_group_heading')}</h2>
				{#if access.write}
					<PolicyForm scope='group' {current} disabled={!canWrite || busy || loading || locked || !!review} onSave={savePolicy} />
				{/if}
				<PolicyTable scope='group' {current} canWrite={access.write} disabled={busy || loading || locked || !!review} onReview={openReview} />
			</section>
		{/if}
	{/if}
</div>

{#if review && current && !accessDenied && !access.loading}
	<PolicyReviewDialog
		title={review.title}
		subject={review.subject}
		policyKey={review.change.key}
		currentValue={review.change.value}
		effect={review.effect}
		confirmLabel={review.confirmLabel}
		cancelLabel={t('admin.policy_review.page_cancel')}
		busy={busy}
		error={dialogError}
		onCancel={cancelReview}
		onConfirm={confirmReview}
	/>
{/if}

<style>
	.policies { display: grid; gap: var(--space-4); min-width: 0; grid-template-columns: minmax(0, 1fr); color: var(--text-primary); }
	.page-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--space-2); }
	h1, h2, p { margin: 0; }
	h1 { font-size: var(--text-xl); }
	h2 { font-size: var(--text-lg); }
	.subtitle, .readonly { color: var(--text-secondary); font-size: var(--text-sm); }
	.panel { display: grid; gap: var(--space-3); min-width: 0; padding: var(--space-3); border: thin solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-card); }
	.status { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); min-width: 0; padding: var(--space-3); border: thin solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-card); color: var(--text-primary); overflow-wrap: anywhere; }
	.status--success { border-color: var(--success-solid); background: var(--success-bg); color: var(--success-fg); }
	.status--error { border-color: var(--danger-solid); background: var(--danger-bg); color: var(--danger-fg); }
	.status--notice { border-color: var(--border-strong); }
	.status p { flex: 1 1 16rem; }
	.error-boundary { min-width: 0; }
	.status:focus-visible, .error-boundary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: var(--focus-ring); }

	@media (max-width: 48rem), (pointer: coarse) {
		.page-header :global(button), .status :global(button) { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.status { border-color: CanvasText; background: Canvas; color: CanvasText; }
		.status:focus-visible, .error-boundary:focus-visible { outline-color: Highlight; }
	}
</style>
