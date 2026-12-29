<svelte:options runes={true} />

<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { authenticated, authIdentity, impersonating, registerAuthSessionTeardown, user } from '$lib/stores/auth';
	import { jmapSession, loadSessionStore } from '$lib/stores/session';
	import { captureMailLogin, personalPrimary } from '$lib/offline/personalSession';
	import { formatNumber, locale, localeCode, t } from '$lib/i18n';
	import { httpRequest, typedFetch } from '$lib/http';
	import { authedBootstrap } from '$lib/composables/authed-bootstrap.svelte';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import QuarantinePreview from '$lib/components/mail/QuarantinePreview.svelte';
	import {
		accepted, decisionFailure, quarantineItems, sameMessage, LAST_QUARANTINE_OFFSET,
		QUARANTINE_WINDOW, type QuarantineItem, type Decision
	} from '$lib/mail/quarantine';
	import {
		Badge, Button, Card, Dialog, EmptyState, ListSkeleton, Table, showToast, toasts,
		type TableColumn, type ToastHandle
	} from '$lib/components/ui';

	const WINDOW_MS = 6000;
	type Scope = { actor: string; mailbox: string; live: () => boolean };
	type Pending = {
		item: QuarantineItem;
		owner: Scope;
		deadline: number;
		timer?: ReturnType<typeof setTimeout>;
		toast?: ToastHandle;
	};
	type Result = 'submitting' | 'released' | 'rejected' | 'releaseRefused' | 'rejectRefused' | 'unconfirmed' | 'canceled';

	const pending = new SvelteMap<number, Pending>();
	const receipts = new SvelteMap<number, { item: QuarantineItem; result: Result; offset: number }>();
	const actor = $derived($authenticated && $user?.hasMailbox && $user.accountType !== 'guest'
		? JSON.stringify([authIdentity($user), $user.email, $impersonating]) : '');
	const mailbox = $derived($jmapSession && !$jmapSession.isGuest && $jmapSession.username === $user?.email &&
		$jmapSession.effectiveCapabilities?.apps?.mail !== false ? personalPrimary($jmapSession) : null);
	const readOnly = $derived(mailbox && $jmapSession?.accounts[mailbox]?.isReadOnly === true);
	const date = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hour12: false });
	});
	const columns: TableColumn[] = $derived([
		{ key: 'message', label: t('quarantine.message') },
		{ key: 'reason', label: t('quarantine.reason') },
		{ key: 'status', label: t('quarantine.status') },
		{ key: 'actions', label: t('quarantine.actions') }
	]);

	let owner = $state.raw<Scope | null>(null);
	let items = $state.raw<QuarantineItem[]>([]);
	let offset = $state(0);
	let loading = $state(true);
	let failure = $state<'verify' | 'list' | null>(null);
	let preview = $state.raw<QuarantineItem | null>(null);
	let previewBusy = $state(false);
	let rejecting = $state.raw<QuarantineItem | null>(null);
	let rejectFailure = $state<'rejectRefused' | 'unconfirmed' | null>(null);
	let read: AbortController | undefined;
	let active = true;
	const saving = $derived(!!rejecting && receipts.get(rejecting.id)?.result === 'submitting');
	const holding = $derived(pending.size > 0 || Array.from(receipts.values()).some((entry) => entry.result === 'submitting'));
	const guard = useUnsavedGuard(() => pending.size > 0, {
		get title() { return t('quarantine.leaveTitle'); },
		get message() { return t('quarantine.leaveBody'); }
	});

	function current(scope: Scope) {
		return active && scope === owner && scope.live() && scope.actor === actor && mailbox === scope.mailbox;
	}

	function stop(job: Pending) {
		if (pending.get(job.item.id) !== job) return;
		clearTimeout(job.timer);
		job.toast?.dismiss();
		pending.delete(job.item.id);
	}

	function retire() {
		owner = null;
		read?.abort();
		for (const job of pending.values()) stop(job);
		receipts.clear();
		items = [];
		preview = null;
		previewBusy = false;
		rejecting = null;
		rejectFailure = null;
		offset = 0;
		loading = false;
		failure = 'verify';
	}

	onMount(() => {
		const unregister = registerAuthSessionTeardown(retire);
		return () => { active = false; unregister(); retire(); };
	});

	$effect(() => {
		if (owner && !current(owner)) untrack(retire);
	});

	authedBootstrap(() => establish(), { onUnproven: retire });

	function establish() {
		if (!active) return;
		if (!actor || !mailbox) {
			retire();
			return;
		}
		owner = { actor, mailbox, live: captureMailLogin() };
		void loadItems();
	}

	async function retrySession() {
		if (!actor || loading || !active) return;
		loading = true;
		failure = null;
		const before = $jmapSession;
		const sameLogin = captureMailLogin();
		await loadSessionStore();
		if (!active) return;
		// A failed probe preserves the previous store, even if it looks valid.
		if (!sameLogin() || !$jmapSession || before === $jmapSession) retire();
		else establish();
	}

	function listed(item: QuarantineItem) {
		return items.some((row) => row.id === item.id && row.messageId === item.messageId);
	}

	async function loadItems(start = offset, recheck?: QuarantineItem) {
		const scope = owner;
		if (!scope || !current(scope) || start < 0 || start > LAST_QUARANTINE_OFFSET) return;
		read?.abort();
		const controller = new AbortController();
		read = controller;
		const stillCurrent = () => !controller.signal.aborted && current(scope);
		loading = true;
		offset = start;
		try {
			const data = await typedFetch<unknown>(`/api/quarantine?limit=${QUARANTINE_WINDOW}&offset=${start}`, {
				signal: controller.signal, stillCurrent
			});
			if (!stillCurrent()) return;
			items = quarantineItems(data);
			failure = null;
			if (recheck && listed(recheck) && receipts.get(recheck.id)?.result === 'unconfirmed') {
				receipts.delete(recheck.id);
			}
			if (preview && !items.some((row) => preview && sameMessage(row, preview))) closePreview();
			if (rejecting && !saving && !items.some((row) => rejecting && sameMessage(row, rejecting))) closeReject();
			for (const job of pending.values()) {
				if (items.some((row) => sameMessage(row, job.item))) continue;
				stop(job);
				receipts.set(job.item.id, { item: job.item, result: 'canceled', offset });
			}
		} catch {
			if (stillCurrent()) failure = 'list';
		} finally {
			if (stillCurrent()) loading = false;
		}
	}

	function eligible(item: QuarantineItem) {
		const result = receipts.get(item.id)?.result;
		return !!owner && current(owner) && !readOnly && !failure && item.status === 'active' &&
			items.some((row) => sameMessage(row, item)) && !pending.has(item.id) &&
			(!result || result === 'releaseRefused' || result === 'rejectRefused' || result === 'canceled');
	}

	function closePreview() {
		preview = null;
		previewBusy = false;
	}

	function readPreview(item: QuarantineItem, signal: AbortSignal) {
		const scope = owner;
		// This legacy member endpoint is unavailable on current servers. Keep
		// the member boundary and show its absence without trying admin access.
		return typedFetch<unknown>(`/api/quarantine/${item.id}/preview`, {
			signal, stillCurrent: () => !!scope && current(scope) && preview === item
		});
	}

	function notify(job: Pending) {
		job.toast = showToast(t('quarantine.pending') + ' ' + (job.item.subject || t('quarantine.noSubject')), {
			actionLabel: t('quarantine.undo'), durationMs: 0, onAction: () => undo(job)
		});
	}

	// The toast has one shared action slot. Every message also owns an inline
	// Undo, and one deadline dismisses both controls before the POST begins.
	$effect(() => {
		void $locale;
		untrack(() => {
			for (const job of pending.values()) {
				if (job.toast && toasts.some((item) => item.id === job.toast?.id)) {
					job.toast.dismiss();
					notify(job);
				}
			}
		});
	});

	function release(item: QuarantineItem) {
		if (!owner || !eligible(item) || loading || rejecting || preview) return;
		const job: Pending = { owner, item, deadline: Date.now() + WINDOW_MS };
		pending.set(item.id, job);
		receipts.delete(item.id);
		job.timer = setTimeout(() => dispatch(job), WINDOW_MS);
		notify(job);
	}

	function undo(job: Pending) {
		if (pending.get(job.item.id) !== job) return;
		if (Date.now() >= job.deadline) dispatch(job);
		else stop(job);
	}

	function dispatch(job: Pending) {
		const { item } = job;
		if (pending.get(item.id) !== job) return;
		stop(job);
		if (!current(job.owner)) return;
		if (!eligible(item)) {
			receipts.set(item.id, { item, result: 'canceled', offset });
			return;
		}
		void submit(item, 'release');
	}

	function closeReject() {
		if (saving) return;
		rejecting = null;
		rejectFailure = null;
	}

	async function submit(item: QuarantineItem, command: Decision) {
		const scope = owner;
		const reject = command === 'reject';
		if (!scope || !eligible(item) || (reject && (loading || rejecting !== item))) return;
		const stillCurrent = () => current(scope);
		const decisionOffset = offset;
		receipts.set(item.id, { item, result: 'submitting', offset: decisionOffset });
		if (reject) rejectFailure = null;
		let result: Result;
		try {
			const response = await httpRequest(`/api/quarantine/${item.id}/${command}`, { method: 'POST', stillCurrent });
			result = await accepted(response, command) ? (reject ? 'rejected' : 'released') : 'unconfirmed';
		} catch (error) {
			result = decisionFailure(error) === 'refused' ? (reject ? 'rejectRefused' : 'releaseRefused') : 'unconfirmed';
		}
		if (!stillCurrent()) return;
		receipts.set(item.id, { item, result, offset: decisionOffset });
		if (reject && (result === 'rejectRefused' || result === 'unconfirmed')) rejectFailure = result;
		if (result === 'released' || result === 'rejected') {
			if (reject) closeReject();
			void loadItems();
		}
	}
</script>

<div class="quarantine">
	<header>
		<h1>{t('quarantine.memberTitle')}</h1>
		<p>{t('quarantine.memberIntro')}</p>
	</header>

	{#if receipts.size || pending.size}
		<section role="status" aria-label={t('quarantine.receipts')}>
			{#if pending.size}<p>{t('quarantine.pendingHint')}</p>{/if}
			{#each Array.from(receipts.values()) as entry (entry.item.id)}
				<div class="notice">
					<strong>{t('quarantine.' + entry.result)}</strong>
					<bdi>{entry.item.subject || t('quarantine.noSubject')}</bdi>
					<span>#{entry.item.id}</span>
					{#if entry.result === 'unconfirmed'}
						{@const targetOffset = !failure && listed(entry.item) ? offset : entry.offset}
						<Button variant="secondary" disabled={loading || (holding && targetOffset !== offset)}
							onclick={() => loadItems(targetOffset, entry.item)}>
							{t('quarantine.check')}
						</Button>
					{/if}
				</div>
			{/each}
		</section>
	{/if}

	{#if failure && !loading}
		<div class="notice" role="alert">
			<p>{t(failure === 'verify' ? 'quarantine.verifyFailed' : 'quarantine.loadFailed')}</p>
			{#if actor}
				<Button variant="secondary" onclick={() => failure === 'verify' ? retrySession() : loadItems()}>{t('common.retry')}</Button>
			{/if}
		</div>
	{/if}
	{#if loading}
		<ListSkeleton rows={5} variant="table" label={t('quarantine.loading')} />
	{/if}

	{#if owner && (!loading || holding) && (!failure || holding)}
		<nav aria-label={t('quarantine.pages')}>
			{#if items.length}
				<span aria-live="polite">{formatNumber(offset + 1)}–{formatNumber(offset + items.length)}</span>
			{/if}
			<div class="actions">
				<Button variant="secondary" disabled={holding || loading || offset === 0} onclick={() => loadItems(offset - QUARANTINE_WINDOW)}>
					{t('quarantine.previous')}
				</Button>
				<Button variant="secondary" disabled={holding || loading || items.length < QUARANTINE_WINDOW || offset >= LAST_QUARANTINE_OFFSET}
					onclick={() => loadItems(offset + QUARANTINE_WINDOW)}>{t('quarantine.next')}</Button>
			</div>
		</nav>
		{#if offset >= LAST_QUARANTINE_OFFSET}<p>{t('quarantine.limit')}</p>{/if}
		{#if items.length === 0}
			<EmptyState title={t(offset ? 'quarantine.end' : 'quarantine.empty')} />
		{:else}
			<Card flush>
				<Table {columns} rows={items} rowKey={(item) => String(item.id)} scrollLabel={t('quarantine.memberTitle')}>
					{#snippet cell(item, col)}
						{@const job = pending.get(item.id)}
						{@const locked = !eligible(item) || loading}
						{#if col.key === 'message'}
							<bdi class="subject">{item.subject || t('quarantine.noSubject')}</bdi>
							<bdi>{item.fromAddr || t('quarantine.unknown')}</bdi>
							<time datetime={item.quarantinedAt}>{date.format(Date.parse(item.quarantinedAt))}</time>
						{:else if col.key === 'reason'}
							<bdi>{item.reason}</bdi>
							{#if item.virusName}<bdi>{item.virusName}</bdi>{/if}
						{:else if col.key === 'status'}
							{#if job}
								{t('quarantine.pending')}
							{:else}
								<Badge variant={item.status === 'released' ? 'success' : item.status === 'rejected' ? 'danger' : 'warning'}
									label={t('quarantine.' + item.status)} />
							{/if}
						{:else}
							<div class="actions">
								{#if job}
									<Button variant="secondary" aria-label={t('quarantine.undo') + ' ' + (item.subject || '#' + item.id)}
										onclick={() => undo(job)}>{t('quarantine.undo')}</Button>
								{:else}
									<Button variant="ghost" disabled={item.status !== 'active' || loading || (previewBusy && preview === item)}
										onclick={() => { preview = item; }}>{t('quarantine.preview')}</Button>
									<Button variant="secondary" disabled={locked} onclick={() => release(item)}>{t('quarantine.release')}</Button>
									<Button variant="ghost" disabled={locked} onclick={() => {
										if (eligible(item)) { rejecting = item; rejectFailure = null; }
									}}>{t('quarantine.reject')}</Button>
								{/if}
							</div>
						{/if}
					{/snippet}
				</Table>
			</Card>
		{/if}
	{/if}
</div>

{#if preview}
	{@const target = preview}
	{#key target}
		<QuarantinePreview item={target} onBusy={(busy) => { previewBusy = busy; }} onClose={closePreview}
			read={(signal) => readPreview(target, signal)} />
	{/key}
{/if}

{#if rejecting}
	{@const item = rejecting}
	<Dialog open title={t('quarantine.rejectTitle')} onClose={saving ? undefined : closeReject} focusableBody>
		{#snippet children()}
			<div class="review">
				<bdi class="subject">{item.subject || t('quarantine.noSubject')}</bdi>
				<bdi>{item.fromAddr || t('quarantine.unknown')}</bdi>
				<bdi>{item.reason} {item.virusName || ''}</bdi>
				<span>#{item.id} · {date.format(Date.parse(item.quarantinedAt))}</span>
				<p>{t('quarantine.memberReject')}</p>
				{#if rejectFailure}<p role="alert">{t('quarantine.' + rejectFailure)}</p>{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" disabled={saving} onclick={closeReject}>{t('common.cancel')}</Button>
			{#if rejectFailure === 'unconfirmed'}
				<Button onclick={() => { closeReject(); void loadItems(offset, item); }}>{t('quarantine.check')}</Button>
			{:else}
				<Button variant="danger" disabled={saving || loading || !eligible(item)} onclick={() => submit(item, 'reject')}>
					{t('quarantine.rejectTitle')}
				</Button>
			{/if}
		{/snippet}
	</Dialog>
{/if}
<UnsavedGuardDialog {guard} />

<style>
	.quarantine {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-4);
		padding: var(--space-4);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1 { margin: 0 0 var(--space-2); font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	p { max-inline-size: 72ch; margin: 0; line-height: 1.5; }
	header p, time { color: var(--text-secondary); }
	time, nav { font-variant-numeric: tabular-nums; }
	bdi, time { display: block; overflow-wrap: anywhere; }
	bdi.subject { font-weight: var(--weight-semibold); }
	nav, .actions, .notice { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }
	nav { justify-content: space-between; }
	.notice {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		border-radius: var(--radius-md);
	}
	.notice bdi { display: inline; }
	[role="alert"] { color: var(--danger-fg); }
	.review { display: grid; gap: var(--space-2); overflow-wrap: anywhere; }
	.quarantine :global(.sj-table td) { white-space: normal; overflow-wrap: anywhere; }
	.actions :global(.sj-btn), .notice :global(.sj-btn) {
		height: auto;
		min-height: var(--row-height);
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (max-width: 767px) {
		.quarantine :global(.sj-table), .quarantine :global(.sj-table tbody) { display: block; }
		.quarantine :global(.sj-table thead) { position: absolute; clip-path: inset(50%); }
		.quarantine :global(.sj-table tr) { display: grid; grid-template-columns: minmax(0, 1fr); padding: var(--space-2); border-bottom: 1px solid var(--border-default); }
		.quarantine :global(.sj-table td) { height: auto; border: 0; padding: var(--space-1); }
		.quarantine :global(.sj-table td:last-child) { padding-block-end: var(--space-2); }
	}

	@media (forced-colors: active) {
		[role="alert"] { color: CanvasText; }
	}
</style>
