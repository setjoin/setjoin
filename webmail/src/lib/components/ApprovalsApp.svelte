<svelte:options runes={true} />
<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { user } from '$lib/stores/auth';
	import { ProblemError, problemFromResponse, typedFetch } from '$lib/http';
	import { parseError } from '$lib/errors';
	import { approvalsCount, countPendingApprovals } from '$lib/stores/approvals.svelte';
	import { t } from '$lib/i18n';
	import ApprovalQueue from '$lib/components/ApprovalQueue.svelte';
	import ApprovalDetail from '$lib/components/ApprovalDetail.svelte';
	import { isPersonalApproval } from '$lib/types/approvals';
	import type { ApprovalRequest, ApprovalsResponse, DriveAccessDecisionInput } from '$lib/types/approvals';

	const POLL_MS = 60_000;
	const decisions = {
		approve: { status: 'applied', message: 'approvals.decision.approved' },
		deny: { status: 'denied', message: 'approvals.decision.denied' },
		cancel: { status: 'cancelled', message: 'approvals.decision.cancelled' },
	} as const;
	type ApprovalAction = keyof typeof decisions;

	let pendingItems = $state<ApprovalRequest[]>([]);
	let myRequests = $state<ApprovalRequest[]>([]);
	let loading = $state(false);
	let error = $state('');
	let tab = $state<'pending' | 'my_requests'>('pending');
	let selectedId = $state<number | null>(null);
	let deciding = $state<ApprovalAction | null>(null);
	let decideError = $state('');
	let queueNotice = $state('');
	let comment = $state('');
	let showDetail = $state(false); // mobile: true when a row is selected

	const session = approvalsCount.generation;
	let loadVersion = 0;
	let pollTimer: ReturnType<typeof setInterval> | null = null;

	let selectedRequest = $derived.by(() => {
		if (selectedId === null) return null;
		const all = [...pendingItems, ...myRequests];
		return all.find(r => r.id === selectedId) ?? null;
	});

	function updateCount() {
		approvalsCount.setForGeneration(session, countPendingApprovals(pendingItems, $user?.email ?? ''));
	}

	async function load() {
		if (session !== approvalsCount.generation) return;
		const version = ++loadVersion;
		loading = true;
		error = '';
		try {
			const data = await typedFetch<ApprovalsResponse>('/api/me/approvals');
			if (version !== loadVersion || session !== approvalsCount.generation) return;
			pendingItems = (data.pendingForMe ?? []).filter(isPersonalApproval);
			myRequests = (data.myRequests ?? []).filter(isPersonalApproval);
			updateCount();
		} catch (e) {
			if (version === loadVersion) error = parseError(e).message;
		} finally {
			if (version === loadVersion) loading = false;
		}
	}

	onMount(() => {
		load();
		pollTimer = setInterval(load, POLL_MS);
	});

	onDestroy(() => {
		loadVersion++;
		if (pollTimer !== null) clearInterval(pollTimer);
	});

	function selectRequest(id: number) {
		selectedId = id;
		decideError = '';
		queueNotice = '';
		comment = '';
		showDetail = true;
	}

	function handleBack() {
		showDetail = false;
		selectedId = null;
	}

	function finishDecision(id: number, action: ApprovalAction, notice: string, stale = false) {
		// A poll started before the decision may still contain this pending row.
		loadVersion++;
		loading = false;
		if (action === 'cancel') {
			myRequests = stale ? myRequests.filter(r => r.id !== id)
				: myRequests.map(r => r.id === id ? { ...r, status: 'cancelled' } : r);
		} else {
			pendingItems = pendingItems.filter(r => r.id !== id);
			updateCount();
		}
		if (selectedId !== id) return;
		queueNotice = notice;
		handleBack();
	}

	async function handleDecide(action: ApprovalAction, narrowing?: DriveAccessDecisionInput) {
		if (!selectedRequest || deciding !== null) return;
		const { id, consumerType } = selectedRequest;
		const releasingMail = action === 'approve' &&
			(consumerType === 'mail.external_send' || consumerType === 'mail.group_moderation');
		const cancel = action === 'cancel';
		const path = cancel ? `/api/me/approvals/${id}/cancel` : `/api/me/approvals/${id}/decide`;
		let reference = '';
		deciding = action;
		decideError = '';
		queueNotice = '';
		try {
			const result = await typedFetch<{ status: string }>(path, {
				method: 'POST',
				...(cancel ? {} : {
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ decision: action, comment, ...(action === 'approve' ? narrowing : undefined) }),
				}),
				onError: async (response) => {
					if (releasingMail && response.status === 503) {
						const operation = response.headers.get('x-operation-id') ?? '';
						if (/^[0-9a-f]{32}$/.test(operation)) reference = operation;
					}
					return problemFromResponse(response);
				},
			});
			if (result?.status === decisions[action].status) {
				finishDecision(id, action, t(decisions[action].message));
			} else if (selectedId === id) {
				decideError = t('approvals.decision.unconfirmed');
			}
		} catch (e) {
			const code = e instanceof ProblemError ? e.code : '';
			if (code === (cancel ? 'BZ125' : 'BZ108')) {
				finishDecision(id, action, t('approvals.decision.race'), true);
			} else if (selectedId === id) {
				if (code === 'BZ107') decideError = t('approvals.decision.not_yours');
				else if (releasingMail && code === 'BZ005') decideError = t('approvals.decision.blocked');
				else if (reference) decideError = t('approvals.decision.delivery_unknown', { reference });
				else decideError = t('approvals.decision.unconfirmed');
			}
		} finally {
			deciding = null;
		}
	}
</script>

<div class="aa-shell" class:aa-shell--detail={showDetail}>
	<h1 class="sr-only">{t('app.approvals')}</h1>
	<div class="aa-queue" class:aa-queue--hidden={showDetail}>
		{#if queueNotice}
			<p class="aa-notice" role="status">{queueNotice}</p>
		{/if}
		<ApprovalQueue
			{pendingItems}
			{myRequests}
			{selectedId}
			{tab}
			{loading}
			{error}
			currentUserEmail={$user?.email ?? ''}
			onSelect={selectRequest}
			onTabChange={(newTab) => { tab = newTab; queueNotice = ''; handleBack(); }}
			onRetry={load}
		/>
	</div>

	<div class="aa-detail" class:aa-detail--visible={showDetail || selectedRequest !== null}>
		<ApprovalDetail
			request={selectedRequest}
			{deciding}
			{decideError}
			{comment}
			{tab}
			onCommentChange={(v) => { comment = v; }}
			onApprove={(narrowing) => handleDecide('approve', narrowing)}
			onDeny={() => handleDecide('deny')}
			onCancel={() => handleDecide('cancel')}
			onBack={handleBack}
		/>
	</div>
</div>

<style>
	.aa-shell {
		display: flex;
		height: 100%;
		overflow: hidden;
		background: var(--surface-card);
	}
	.aa-queue {
		flex: 0 0 auto;
		width: clamp(260px, 36vw, 380px);
		border-right: 1px solid var(--border-default);
		overflow: hidden;
		display: flex;
		flex-direction: column;
	}
	.aa-notice {
		margin: 0;
		padding: var(--space-3) var(--space-4);
		font-size: var(--text-sm);
		background: var(--surface-sunken);
	}
	.aa-detail {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		display: flex;
		flex-direction: column;
	}

	/* Mobile: single-pane, full-width */
	@media (max-width: 767px) {
		.aa-queue {
			width: 100%;
			border-right: none;
		}
		.aa-detail {
			display: none;
		}
		/* When detail is active on mobile, show it fullscreen */
		.aa-shell--detail .aa-queue--hidden {
			display: none;
		}
		.aa-shell--detail .aa-detail {
			display: flex;
			position: fixed;
			inset: 0;
			z-index: 20;
			background: var(--surface-card);
		}
	}
</style>
