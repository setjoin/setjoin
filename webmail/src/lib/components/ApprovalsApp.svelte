<svelte:options runes={true} />
<script lang="ts">
	import { onMount, onDestroy, tick } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { derived } from 'svelte/store';
	import { authGeneration, authenticated, authInitializing, impersonating, user, authIdentity, registerAuthSessionTeardown } from '$lib/stores/auth';
	import { jmapSession, sessionResolved } from '$lib/stores/session';
	import { ProblemError, problemFromResponse, typedFetch } from '$lib/http';
	import { parseError } from '$lib/errors';
	import { approvalsCount, countPendingApprovals, isPendingApprovalForUser, isValidApprovalRequestId } from '$lib/stores/approvals.svelte';
	import { t } from '$lib/i18n';
	import { Button } from '$lib/components/ui';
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
	type ApprovalTab = 'pending' | 'my_requests';

	let pendingItems = $state<ApprovalRequest[]>([]);
	let myRequests = $state<ApprovalRequest[]>([]);
	let loading = $state(false);
	let error = $state('');
	let tab = $state<ApprovalTab>('pending');
	let selectedKey = $state<string | null>(null);
	let pendingByKey = $state<Record<string, ApprovalAction>>({});
	let uncertainByKey = $state<Record<string, ApprovalAction>>({});
	type TranslatableMessageKey =
		| 'approvals.decision.approved'
		| 'approvals.decision.denied'
		| 'approvals.decision.cancelled'
		| 'approvals.decision.race'
		| 'approvals.detail.selection_lost'
		| 'approvals.decision.unconfirmed'
		| 'approvals.decision.not_yours'
		| 'approvals.decision.refused'
		| 'approvals.decision.blocked'
		| 'approvals.decision.delivery_unknown';

	type TranslatableMessage =
		| { key: Exclude<TranslatableMessageKey, 'approvals.decision.delivery_unknown'> }
		| { key: 'approvals.decision.delivery_unknown'; params: { reference: string } };

	interface DecisionNotice {
		key: string;
		message: TranslatableMessage;
		subject: string | null;
		checkQueue: boolean;
	}

	let decideErrorsByKey = $state<Record<string, TranslatableMessage>>({});
	let draftsByKey = $state<Record<string, string>>({});
	let notices = $state<DecisionNotice[]>([]);
	let showDetail = $state(false); // mobile: true when a row is selected

	const session = approvalsCount.generation;
	const approvalOwner = derived(
		[authenticated, authInitializing, authGeneration, user, impersonating, jmapSession, sessionResolved],
		([signedIn, initializing, generation, actor, delegated, discovery, resolved]) => {
			if (initializing || !signedIn || !actor || delegated || !resolved ||
				actor.accountType === 'guest' || !discovery || discovery.isGuest ||
				discovery.effectiveCapabilities?.apps?.approvals !== true) return '';
			return JSON.stringify([generation, authIdentity(actor), actor.email, discovery.username,
				discovery.primaryAccounts?.['urn:ietf:params:jmap:mail']]);
		},
	);
	let localOwner = $state('');
	let stopAccessWatch: (() => void) | null = null;
	let queueEl: HTMLDivElement | null = $state(null);
	let loadVersion = 0;
	let accessEpoch = 0;
	let reads = new AbortController();
	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let unregisterTeardown: (() => void) | null = null;

	function requestKey(forTab: ApprovalTab, request: ApprovalRequest): string {
		return JSON.stringify([
			forTab, request.id, request.consumerType, request.createdAt,
			request.requesterUserId ?? request.requesterEmail?.trim().toLowerCase() ?? null,
			request.consumerType === 'drive.access' ? request.payload?.expectedEpoch : null,
		]);
	}

	function selectedRequestFor(list: ApprovalRequest[], forTab: ApprovalTab, key: string | null): ApprovalRequest | null {
		return key === null ? null : list.find((request) => requestKey(forTab, request) === key) ?? null;
	}

	let selectedRequest = $derived.by(() => {
		return selectedRequestFor(tab === 'my_requests' ? myRequests : pendingItems, tab, selectedKey);
	});
	let selectedId = $derived(selectedRequest?.id ?? null);
	let selectedDraft = $derived(selectedKey === null ? '' : draftsByKey[selectedKey] ?? '');
	let selectedDeciding = $derived(selectedKey === null ? null : pendingByKey[selectedKey] ?? null);
	let selectedLocked = $derived(selectedKey !== null && Object.hasOwn(uncertainByKey, selectedKey));
	let selectedDecideError = $derived(selectedKey === null ? null : decideErrorsByKey[selectedKey] ?? null);

	function isCurrentOwner(owner: string): boolean {
		return owner !== '' && session === approvalsCount.generation && localOwner === owner;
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

	function setDecisionError(key: string, message: TranslatableMessage) {
		decideErrorsByKey = { ...decideErrorsByKey, [key]: message };
	}

	function lockUncertain(key: string, action: ApprovalAction, message: TranslatableMessage, subject: string) {
		loadVersion++;
		loading = false;
		setDecisionError(key, message);
		uncertainByKey = { ...uncertainByKey, [key]: action };
		showNotice(key, message, subject, true);
	}

	function clearDraftState(key: string) {
		draftsByKey = omitKey(draftsByKey, key);
		decideErrorsByKey = omitKey(decideErrorsByKey, key);
		uncertainByKey = omitKey(uncertainByKey, key);
	}

	function translateMessage(message: TranslatableMessage): string {
		if (message.key === 'approvals.decision.delivery_unknown') {
			return t(message.key, message.params);
		}
		return t(message.key);
	}

	function noticeText(notice: DecisionNotice): string {
		const base = translateMessage(notice.message);
		return notice.subject === null ? base : `${base}: ${notice.subject}`;
	}

	function showNotice(key: string, message: TranslatableMessage, subject: string | null, checkQueue = false) {
		notices = [...notices.filter((notice) => notice.key !== key), { key, message, subject, checkQueue }];
	}

	function updateCount() {
		approvalsCount.setForGeneration(session, countPendingApprovals(pendingItems, $user?.email ?? '', $user?.userId));
	}

	function clearLocalState(clearCount: boolean) {
		accessEpoch++;
		loadVersion++;
		reads.abort();
		reads = new AbortController();
		pendingItems = [];
		myRequests = [];
		loading = false;
		error = '';
		tab = 'pending';
		selectedKey = null;
		showDetail = false;
		pendingByKey = {};
		uncertainByKey = {};
		decideErrorsByKey = {};
		draftsByKey = {};
		notices = [];
		if (clearCount) approvalsCount.setForGeneration(session, 0);
	}

	function pruneMissingState(nextPending: ApprovalRequest[], nextMy: ApprovalRequest[]) {
		const present = new SvelteSet<string>();
		for (const item of nextPending) present.add(requestKey('pending', item));
		for (const item of nextMy) present.add(requestKey('my_requests', item));
		const prune = <T>(source: Record<string, T>): Record<string, T> => {
			let changed = false;
			const next: Record<string, T> = {};
			for (const [key, value] of Object.entries(source)) {
				if (present.has(key) || Object.hasOwn(pendingByKey, key)) {
					next[key] = value;
				} else {
					changed = true;
				}
			}
			return changed ? next : source;
		};
		draftsByKey = prune(draftsByKey);
		decideErrorsByKey = prune(decideErrorsByKey);
	}

	async function focusQueueAfterLoss(index: number) {
		await tick();
		if (!queueEl) return;
		const options = Array.from(queueEl.querySelectorAll<HTMLElement>('[role="option"]'));
		const target = options[Math.min(index, options.length - 1)] ??
			queueEl.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]') ??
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
				signal: reads.signal,
				stillCurrent: () => version === loadVersion && isOperationCurrent(localOwner, epoch),
			});
			if (version !== loadVersion || epoch !== accessEpoch || !isCurrentOwner(localOwner)) return;
			if (!Array.isArray(data.pendingForMe) || !Array.isArray(data.myRequests)) throw new Error(t('approvals.error.load'));
			const nextPending = data.pendingForMe.filter((item) =>
				isValidApprovalRequestId(item.id) && isPendingApprovalForUser(item, $user?.email ?? '', $user?.userId)
			);
			const nextMy = data.myRequests.filter((item) => isValidApprovalRequestId(item.id) && isPersonalApproval(item));
			const previousSelectedKey = selectedKey;
			const previousSelected = selectedRequest;
			const previousTab = tab;
			const previousTabItems = previousTab === 'pending' ? pendingItems : myRequests;
			const previousIndex = previousSelected === null
				? 0
				: Math.max(0, previousTabItems.findIndex((item) => requestKey(previousTab, item) === previousSelectedKey));
			pendingItems = nextPending;
			myRequests = nextMy;
			// Only a later successful queue read reconciles an uncertain
			// decision. Retain a surviving draft, never its stale reference.
			for (const key of Object.keys(uncertainByKey)) decideErrorsByKey = omitKey(decideErrorsByKey, key);
			uncertainByKey = {};
			notices = notices.filter((notice) => !notice.checkQueue);
			pruneMissingState(nextPending, nextMy);
			updateCount();
			if (previousSelectedKey !== null &&
				!nextPending.some((item) => requestKey('pending', item) === previousSelectedKey) &&
				!nextMy.some((item) => requestKey('my_requests', item) === previousSelectedKey)) {
				selectedKey = null;
				showDetail = false;
				if (!Object.hasOwn(pendingByKey, previousSelectedKey)) {
					const subject = previousSelected?.subject ?? '';
					showNotice(previousSelectedKey, { key: 'approvals.detail.selection_lost' }, subject || null);
				}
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
		// Do not wait for a reactive flush to abort an old read or command.
		stopAccessWatch = approvalOwner.subscribe((owner) => {
			if (pollTimer !== null) clearInterval(pollTimer);
			pollTimer = null;
			clearLocalState(true);
			localOwner = owner;
			if (!owner || session !== approvalsCount.generation) return;
			void load();
			pollTimer = setInterval(load, POLL_MS);
		});
	});

	onDestroy(() => {
		stopAccessWatch?.();
		stopAccessWatch = null;
		clearLocalState(false);
		unregisterTeardown?.();
		unregisterTeardown = null;
		if (pollTimer !== null) clearInterval(pollTimer);
	});

	function selectRequest(id: number) {
		const list = tab === 'my_requests' ? myRequests : pendingItems;
		const request = list.find((item) => item.id === id);
		if (!request) return;
		selectedKey = requestKey(tab, request);
		showDetail = true;
	}

	function handleBack() {
		showDetail = false;
		selectedKey = null;
	}

	function finishDecision(key: string, action: ApprovalAction, subject: string, stale = false) {
		// A poll started before the decision may still contain this pending row.
		loadVersion++;
		loading = false;
		clearDraftState(key);
		if (action === 'cancel') {
			myRequests = stale
				? myRequests.filter((r) => requestKey('my_requests', r) !== key)
				: myRequests.map((r) => requestKey('my_requests', r) === key ? { ...r, status: 'cancelled' } : r);
		} else {
			pendingItems = pendingItems.filter((r) => requestKey('pending', r) !== key);
			updateCount();
		}
		showNotice(key, stale ? { key: 'approvals.decision.race' } : { key: decisions[action].message }, subject);
		if (selectedKey === key) handleBack();
	}

	function isDecisionAllowed(action: ApprovalAction, request: ApprovalRequest): boolean {
		if (!isValidApprovalRequestId(request.id) || !isPersonalApproval(request) || request.status !== 'pending' ||
			!(Date.parse(request.expiresAt) > Date.now())) return false;
		// The server owns assignment and the separate myRequests projection.
		if (action === 'cancel') return tab === 'my_requests';
		return tab === 'pending' && isPendingApprovalForUser(request, $user?.email ?? '', $user?.userId);
	}

	async function handleDecide(action: ApprovalAction, narrowing?: DriveAccessDecisionInput) {
		const request = selectedRequest;
		if (!request || !isCurrentOwner(localOwner)) return;
		if (!isDecisionAllowed(action, request)) return;
		const { id, consumerType, subject } = request;
		const key = requestKey(tab, request);
		if (key !== selectedKey) return;
		if (Object.hasOwn(pendingByKey, key) || Object.hasOwn(uncertainByKey, key)) return;
		const requestOwner = localOwner;
		const requestEpoch = accessEpoch;
		const draftComment = draftsByKey[key] ?? '';
		if (action === 'deny' && !draftComment.trim()) return;
		if (action === 'approve' && consumerType === 'drive.access' &&
			(!narrowing || narrowing.expectedEpoch !== request.payload?.expectedEpoch)) return;
		const releasingMail = action === 'approve' &&
			(consumerType === 'mail.external_send' || consumerType === 'mail.group_moderation');
		const cancel = action === 'cancel';
		const path = cancel ? `/api/me/approvals/${id}/cancel` : `/api/me/approvals/${id}/decide`;
		let reference = '';
		pendingByKey = { ...pendingByKey, [key]: action };
		decideErrorsByKey = omitKey(decideErrorsByKey, key);
		try {
			const result = await typedFetch<{ status: string }>(path, {
				method: 'POST',
				// A late denial must not redirect or prompt the next account.
				stillCurrent: () => isOperationCurrent(requestOwner, requestEpoch) && pendingByKey[key] === action,
				...(cancel ? {} : {
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ decision: action, comment: draftComment, ...(action === 'approve' && consumerType === 'drive.access' ? narrowing : undefined) }),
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
				finishDecision(key, action, subject);
			} else {
				lockUncertain(key, action, { key: 'approvals.decision.unconfirmed' }, subject);
			}
		} catch (e) {
			if (!isOperationCurrent(requestOwner, requestEpoch)) return;
			if (e instanceof Error && 'status' in e && e.status === 401) {
				clearLocalState(true);
				return;
			}
			const code = e instanceof ProblemError ? e.code : '';
			if (code === (cancel ? 'BZ125' : 'BZ108')) {
				finishDecision(key, action, subject, true);
			} else if (code === 'BZ107') {
				const message: TranslatableMessage = { key: 'approvals.decision.not_yours' };
				setDecisionError(key, message);
				showNotice(key, message, subject);
			} else if (releasingMail && code === 'BZ005') {
				const message: TranslatableMessage = { key: 'approvals.decision.blocked' };
				setDecisionError(key, message);
				showNotice(key, message, subject);
			} else if (e instanceof Error && 'status' in e && e.status === 403) {
				// A rejected write does not establish loss of queue read access.
				// Recheck immediately. A denied read retires all private state.
				const message: TranslatableMessage = { key: 'approvals.decision.refused' };
				setDecisionError(key, message);
				showNotice(key, message, subject);
				await load();
			} else if (reference) {
				lockUncertain(key, action, { key: 'approvals.decision.delivery_unknown', params: { reference } }, subject);
			} else {
				lockUncertain(key, action, { key: 'approvals.decision.unconfirmed' }, subject);
			}
		} finally {
			if (isOperationCurrent(requestOwner, requestEpoch) && pendingByKey[key] === action) {
				pendingByKey = omitKey(pendingByKey, key);
			}
		}
	}
</script>

<div class="aa-page">
	<h1 class="sr-only">{t('app.approvals')}</h1>
	{#if notices.length}
		<div class="aa-notices">
			{#each notices as notice (notice.key)}
				<div class="aa-notice" role="status" aria-label={noticeText(notice)}>
					<span>{noticeText(notice)}</span>
					{#if notice.checkQueue}
						<Button variant="secondary" disabled={loading} onclick={() => void load()}>
							{t('approvals.checkQueue')}
						</Button>
					{/if}
				</div>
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
			{#key selectedKey}
				<ApprovalDetail
					request={selectedRequest}
					deciding={selectedDeciding}
					locked={selectedLocked}
					decideError={selectedDecideError === null ? '' : translateMessage(selectedDecideError)}
					comment={selectedDraft}
					{tab}
					onCommentChange={(v) => {
						if (selectedKey === null || selectedDeciding) return;
						draftsByKey = v === '' ? omitKey(draftsByKey, selectedKey) : { ...draftsByKey, [selectedKey]: v };
					}}
					onApprove={(narrowing) => handleDecide('approve', narrowing)}
					onDeny={() => handleDecide('deny')}
					onCancel={() => handleDecide('cancel')}
					onBack={handleBack}
				/>
			{/key}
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
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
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
		/* Keep receipts and the queue check reachable above the active detail. */
		.aa-shell--detail .aa-queue--hidden {
			display: none;
		}
		.aa-shell--detail .aa-detail {
			display: flex;
			background: var(--surface-card);
		}
	}
</style>
