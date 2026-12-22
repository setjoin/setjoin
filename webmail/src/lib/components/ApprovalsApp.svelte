<svelte:options runes={true} />
<script lang="ts">
	import { onMount, onDestroy, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { user, authIdentity, registerAuthSessionTeardown } from '$lib/stores/auth';
	import { ProblemError, problemFromResponse, typedFetch } from '$lib/http';
	import { parseError } from '$lib/errors';
	import { approvalsCount, countPendingApprovals, isPendingApprovalForUser } from '$lib/stores/approvals.svelte';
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
	let pendingById = $state<Record<string, ApprovalAction>>({});
	let uncertainById = $state<Record<string, ApprovalAction>>({});
	let decideErrorsById = $state<Record<string, string>>({});
	let draftsById = $state<Record<string, string>>({});
	let notices = $state<DecisionNotice[]>([]);
	let showDetail = $state(false); // mobile: true when a row is selected

	interface DecisionNotice {
		id: number;
		message: string;
	}

	const session = approvalsCount.generation;
	let activeOwner = $derived($user ? authIdentity($user) : '');
	let localOwner = $state($user ? authIdentity($user) : '');
	let queueEl: HTMLDivElement | null = $state(null);
	let loadVersion = 0;
	let accessEpoch = 0;
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let unregisterTeardown: (() => void) | null = null;

	let selectedRequest = $derived.by(() => {
		if (selectedId === null) return null;
		if (tab === 'my_requests') return myRequests.find(r => r.id === selectedId) ?? null;
		return pendingItems.find(
			(r) => r.id === selectedId && isPendingApprovalForUser(r, $user?.email ?? '', $user?.userId)
		) ?? null;
	});
	let selectedKey = $derived(selectedId === null ? null : String(selectedId));
	let selectedDraft = $derived(selectedKey === null ? '' : draftsById[selectedKey] ?? '');
	let selectedDeciding = $derived(selectedKey === null ? null : pendingById[selectedKey] ?? uncertainById[selectedKey] ?? null);
	let selectedDecideError = $derived(selectedKey === null ? '' : decideErrorsById[selectedKey] ?? '');

	function isCurrentOwner(owner: string): boolean {
		return owner !== '' && session === approvalsCount.generation && localOwner === owner && activeOwner === owner;
	}

	function isOperationCurrent(owner: string, epoch: number): boolean {
		return epoch === accessEpoch && isCurrentOwner(owner);
	}

	function omitKey<T>(source: Record<string, T>, key: string): Record<string, T> {
		if (!Object.hasOwn(source, key)) return source;
		const next = { ...source };
		delete next[key];
		return next;
	}

	function setDecisionError(id: number, message: string) {
		decideErrorsById = { ...decideErrorsById, [String(id)]: message };
	}

	function lockUncertain(id: number, action: ApprovalAction, message: string) {
		setDecisionError(id, message);
		uncertainById = { ...uncertainById, [String(id)]: action };
	}

	function clearDraftState(id: number) {
		const key = String(id);
		draftsById = omitKey(draftsById, key);
		decideErrorsById = omitKey(decideErrorsById, key);
		uncertainById = omitKey(uncertainById, key);
	}

	function showNotice(id: number, message: string) {
		notices = [...notices.filter((notice) => notice.id !== id), { id, message }];
	}

	function decisionReceipt(action: ApprovalAction, subject: string): string {
		return `${t(decisions[action].message)}: ${subject}`;
	}

	function staleReceipt(subject: string): string {
		return `${t('approvals.decision.race')}: ${subject}`;
	}

	function selectionLostReceipt(subject: string): string {
		const key = 'approvals.detail.selection_lost';
		const translated = t(key);
		const base = translated === key
			? 'The list changed; this request is no longer available'
			: translated;
		return subject ? `${base}: ${subject}` : base;
	}

	function updateCount() {
		approvalsCount.setForGeneration(session, countPendingApprovals(pendingItems, $user?.email ?? '', $user?.userId));
	}

	function clearLocalState(clearCount: boolean) {
		accessEpoch++;
		loadVersion++;
		pendingItems = [];
		myRequests = [];
		loading = false;
		error = '';
		tab = 'pending';
		selectedId = null;
		showDetail = false;
		pendingById = {};
		uncertainById = {};
		decideErrorsById = {};
		draftsById = {};
		notices = [];
		if (clearCount) approvalsCount.setForGeneration(session, 0);
	}

	$effect(() => {
		if (activeOwner === localOwner) return;
		localOwner = activeOwner;
		clearLocalState(true);
	});

	function pruneMissingState(nextPending: ApprovalRequest[], nextMy: ApprovalRequest[]) {
		const present = new SvelteSet<number>();
		for (const item of nextPending) present.add(item.id);
		for (const item of nextMy) present.add(item.id);
		const prune = <T>(source: Record<string, T>): Record<string, T> => {
			let changed = false;
			const next: Record<string, T> = {};
			for (const [key, value] of Object.entries(source)) {
				if (present.has(Number(key)) || Object.hasOwn(pendingById, key)) {
					next[key] = value;
				} else {
					changed = true;
				}
			}
			return changed ? next : source;
		};
		draftsById = prune(draftsById);
		decideErrorsById = prune(decideErrorsById);
	}

	async function focusQueueAfterLoss(index: number) {
		await tick();
		if (!queueEl) return;
		const options = Array.from(queueEl.querySelectorAll<HTMLElement>('[role="option"]'));
		const target = options[Math.min(index, options.length - 1)] ??
			queueEl.querySelector<HTMLElement>('[role="tab"]');
		target?.focus();
	}

	async function load() {
		if (!isCurrentOwner(localOwner)) return;
		const version = ++loadVersion;
		const epoch = accessEpoch;
		loading = true;
		error = '';
		try {
			const data = await typedFetch<ApprovalsResponse>('/api/me/approvals', {
				stillCurrent: () => version === loadVersion && isOperationCurrent(localOwner, epoch),
			});
			if (version !== loadVersion || epoch !== accessEpoch || !isCurrentOwner(localOwner)) return;
			const nextPending = (data.pendingForMe ?? []).filter((item) =>
				isPendingApprovalForUser(item, $user?.email ?? '', $user?.userId)
			);
			const nextMy = (data.myRequests ?? []).filter(isPersonalApproval);
			const previousSelectedId = selectedId;
			const previousSelected = selectedId === null ? null : selectedRequest;
			const previousTabItems = tab === 'pending' ? pendingItems : myRequests;
			const previousIndex = previousSelectedId === null
				? 0
				: Math.max(0, previousTabItems.findIndex((item) => item.id === previousSelectedId));
			pendingItems = nextPending;
			myRequests = nextMy;
			uncertainById = {};
			pruneMissingState(nextPending, nextMy);
			updateCount();
			if (previousSelectedId !== null &&
				!nextPending.some((item) => item.id === previousSelectedId) &&
				!nextMy.some((item) => item.id === previousSelectedId) &&
				!Object.hasOwn(pendingById, String(previousSelectedId))) {
				selectedId = null;
				showDetail = false;
				showNotice(previousSelectedId, selectionLostReceipt(previousSelected?.subject ?? ''));
				void focusQueueAfterLoss(previousIndex);
			}
		} catch (e) {
			if (version !== loadVersion || epoch !== accessEpoch || !isCurrentOwner(localOwner)) return;
			if (e instanceof Error && 'status' in e && (e.status === 401 || e.status === 403)) {
				clearLocalState(true);
				error = parseError(e).message;
				return;
			}
			error = parseError(e).message;
		} finally {
			if (version === loadVersion && epoch === accessEpoch && isCurrentOwner(localOwner)) loading = false;
		}
	}

	onMount(() => {
		unregisterTeardown = registerAuthSessionTeardown(() => {
			if (pollTimer !== null) {
				clearInterval(pollTimer);
				pollTimer = null;
			}
			clearLocalState(false);
		});
		load();
		pollTimer = setInterval(load, POLL_MS);
	});

	onDestroy(() => {
		clearLocalState(false);
		unregisterTeardown?.();
		unregisterTeardown = null;
		if (pollTimer !== null) clearInterval(pollTimer);
	});

	function selectRequest(id: number) {
		selectedId = id;
		showDetail = true;
	}

	function handleBack() {
		showDetail = false;
		selectedId = null;
	}

	function finishDecision(id: number, action: ApprovalAction, subject: string, stale = false) {
		// A poll started before the decision may still contain this pending row.
		loadVersion++;
		loading = false;
		clearDraftState(id);
		if (action === 'cancel') {
			myRequests = stale ? myRequests.filter(r => r.id !== id)
				: myRequests.map(r => r.id === id ? { ...r, status: 'cancelled' } : r);
		} else {
			pendingItems = pendingItems.filter(r => r.id !== id);
			updateCount();
		}
		showNotice(id, stale ? staleReceipt(subject) : decisionReceipt(action, subject));
		if (selectedId === id) handleBack();
	}

	async function handleDecide(action: ApprovalAction, narrowing?: DriveAccessDecisionInput) {
		if (!selectedRequest || !activeOwner || !isCurrentOwner(activeOwner)) return;
		if ((action === 'cancel') !== (tab === 'my_requests')) return;
		if (
			action !== 'cancel' &&
			!isPendingApprovalForUser(selectedRequest, $user?.email ?? '', $user?.userId)
		) {
			return;
		}
		const { id, consumerType, subject } = selectedRequest;
		const key = String(id);
		if (Object.hasOwn(pendingById, key) || Object.hasOwn(uncertainById, key)) return;
		const requestOwner = activeOwner;
		const requestEpoch = accessEpoch;
		const draftComment = draftsById[key] ?? '';
		const releasingMail = action === 'approve' &&
			(consumerType === 'mail.external_send' || consumerType === 'mail.group_moderation');
		const cancel = action === 'cancel';
		const path = cancel ? `/api/me/approvals/${id}/cancel` : `/api/me/approvals/${id}/decide`;
		let reference = '';
		pendingById = { ...pendingById, [key]: action };
		decideErrorsById = omitKey(decideErrorsById, key);
		try {
			const result = await typedFetch<{ status: string }>(path, {
				method: 'POST',
				...(cancel ? {} : {
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ decision: action, comment: draftComment, ...(action === 'approve' ? narrowing : undefined) }),
				}),
				onError: async (response) => {
					if (releasingMail && response.status === 503) {
						const operation = response.headers.get('x-operation-id') ?? '';
						if (/^[0-9a-f]{32}$/.test(operation)) reference = operation;
					}
					return problemFromResponse(response);
				},
			});
			if (!isOperationCurrent(requestOwner, requestEpoch)) return;
			if (result?.status === decisions[action].status) {
				finishDecision(id, action, subject);
			} else {
				lockUncertain(id, action, t('approvals.decision.unconfirmed'));
			}
		} catch (e) {
			if (!isOperationCurrent(requestOwner, requestEpoch)) return;
			const code = e instanceof ProblemError ? e.code : '';
			if (code === (cancel ? 'BZ125' : 'BZ108')) {
				finishDecision(id, action, subject, true);
			} else if (code === 'BZ107') {
				setDecisionError(id, t('approvals.decision.not_yours'));
			} else if (releasingMail && code === 'BZ005') {
				setDecisionError(id, t('approvals.decision.blocked'));
			} else if (reference) {
				lockUncertain(id, action, t('approvals.decision.delivery_unknown', { reference }));
			} else {
				lockUncertain(id, action, t('approvals.decision.unconfirmed'));
			}
		} finally {
			if (isOperationCurrent(requestOwner, requestEpoch) && pendingById[key] === action) {
				pendingById = omitKey(pendingById, key);
			}
		}
	}
</script>

<div class="aa-page">
	{#if notices.length}
		<div class="aa-notices">
			{#each notices as notice (notice.id)}
				<p class="aa-notice" role="status" aria-label={notice.message}>{notice.message}</p>
			{/each}
		</div>
	{/if}
	<div class="aa-shell" class:aa-shell--detail={showDetail}>
		<div class="aa-queue" class:aa-queue--hidden={showDetail} bind:this={queueEl}>
			<ApprovalQueue
				{pendingItems}
				{myRequests}
				{selectedId}
				{tab}
				{loading}
				{error}
				currentUserEmail={$user?.email ?? ''}
				currentUserId={$user?.userId}
				onSelect={selectRequest}
				onTabChange={(newTab) => { tab = newTab; handleBack(); }}
				onRetry={load}
			/>
		</div>

		<div class="aa-detail" class:aa-detail--visible={showDetail || selectedRequest !== null}>
			<ApprovalDetail
				request={selectedRequest}
				deciding={selectedDeciding}
				decideError={selectedDecideError}
				comment={selectedDraft}
				{tab}
				onCommentChange={(v) => {
					if (selectedKey === null) return;
					draftsById = v === '' ? omitKey(draftsById, selectedKey) : { ...draftsById, [selectedKey]: v };
				}}
				onApprove={(narrowing) => handleDecide('approve', narrowing)}
				onDeny={() => handleDecide('deny')}
				onCancel={() => handleDecide('cancel')}
				onBack={handleBack}
			/>
		</div>
	</div>
</div>

<style>
	.aa-page {
		display: flex;
		flex-direction: column;
		height: 100%;
		min-height: 0;
	}
	.aa-shell {
		display: flex;
		flex: 1;
		min-height: 0;
		overflow: hidden;
		background: var(--surface-card);
	}
	.aa-notices {
		max-height: 30%;
		overflow-y: auto;
		overflow-wrap: anywhere;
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
