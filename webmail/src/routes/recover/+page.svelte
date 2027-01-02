<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import {
		authenticated, authIdentity, authInitializing, impersonating, registerAuthSessionTeardown, user
	} from '$lib/stores/auth';
	import { jmapSession } from '$lib/stores/session';
	import { captureMailLogin, mailLoginGeneration, personalPrimary } from '$lib/offline/personalSession';
	import { emailDeletedQuery, emailPurge, emailRecover, isJmapMethodError, loadSession } from '$lib/jmap/client';
	import { formatNumber, locale, localeCode, t } from '$lib/i18n';
	import { Badge, Button, Card, Dialog, EmptyState, ListSkeleton, Table, type TableColumn } from '$lib/components/ui';
	import type { Email, JmapMethodResponse } from '$lib/types/jmap';

	const PAGE_SIZE = 100;
	const DAY = 86_400_000;
	type Row = { id: string; subject: string; sender: string; deleted: number; held: boolean };
	type Owner = { key: string; email: string; accountId: string; sameLogin: () => boolean };
	type Action = 'recover' | 'purge';
	type Outcome = 'recovered' | 'notRecovered' | 'purged' | 'notPurged' | 'unconfirmed';

	let rows = $state.raw<Row[]>([]);
	let selected = $state.raw<ReadonlySet<string>>(new SvelteSet<string>());
	let review = $state.raw<Row[] | null>(null);
	let reviewOpener: HTMLButtonElement | undefined;
	let receipt = $state.raw<Array<{ row: Row; outcome: Outcome }>>([]);
	let busy = $state(false);
	let loading = $state(true);
	let failure = $state<'discovery' | 'list' | null>(null);
	let days = $state<number | null>(null);
	let discoveredReadOnly = $state(false);
	let position = $state(0);
	let total = $state(0);
	let resultNode = $state<HTMLElement>();
	let owner: Owner | null = null;
	let read: AbortController | undefined;

	const selectedRows = $derived(rows.filter((row) => selected.has(row.id)));
	const containsHold = $derived(selectedRows.some((row) => row.held));
	const columns: TableColumn[] = $derived([
		{ key: 'message', label: t('deletedMail.message') },
		{ key: 'deleted', label: t('deletedMail.deleted') },
		{ key: 'remaining', label: t('deletedMail.remaining') },
		{ key: 'actions', label: t('deletedMail.actions') }
	]);
	const dates = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hour12: false });
	});
	const identity = $derived(
		!$authInitializing && $authenticated && $user && $user.accountType !== 'guest' && !$jmapSession?.isGuest
			? JSON.stringify([$mailLoginGeneration, authIdentity($user), $user.email, $impersonating, $user.hasMailbox])
			: ''
	);
	// A fresh discovery supplies the primary. A concurrent shell discovery may
	// confirm it or supersede it, but cannot substitute a delegated account.
	const declared = $derived.by(() => {
		// Only an absent shell session leaves discovery unconstrained.
		if (!$jmapSession) return undefined;
		if ($jmapSession.username !== $user?.email) return null;
		return personalPrimary($jmapSession) ?? null;
	});
	const readOnly = $derived(discoveredReadOnly || (!!declared && $jmapSession?.accounts[declared]?.isReadOnly === true));
	const disabled = $derived($jmapSession?.effectiveCapabilities?.apps?.mail === false);

	function current(scope: Owner) {
		return owner === scope && scope.sameLogin() && identity === scope.key &&
			(!scope.accountId || declared === undefined || declared === scope.accountId) && !disabled;
	}

	function clearSelection() {
		selected = new SvelteSet<string>();
		review = null;
		reviewOpener = undefined;
	}

	function clearPage() {
		clearSelection();
		rows = [];
	}

	$effect(() => {
		if (readOnly && !busy) clearSelection();
	});

	function retire() {
		owner = null;
		read?.abort();
		clearPage();
		busy = false;
		loading = true;
		receipt = [];
		failure = null;
		discoveredReadOnly = false;
		days = null;
		total = 0;
		position = 0;
	}

	onMount(() => {
		const unregister = registerAuthSessionTeardown(retire);
		return () => { unregister(); retire(); };
	});

	$effect(() => {
		const key = identity;
		const member = $user;
		const mailbox = declared;
		const unavailable = disabled;
		untrack(() => {
			if (key && member?.hasMailbox && owner?.key === key && !unavailable &&
				(mailbox === undefined || !owner.accountId || mailbox === owner.accountId)) return;
			retire();
			if (!key || !member) return;
			if (!member.hasMailbox || unavailable) {
				void goto('/apps');
				return;
			}
			void discover(key, member.email);
		});
	});

	async function discover(key: string, email: string) {
		retire();
		const scope: Owner = { key, email, accountId: '', sameLogin: captureMailLogin() };
		owner = scope;
		try {
			// A fresh response bypasses the stale discovery fallback and does
			// not change the global client account. Bind each call explicitly.
			const session = await loadSession({ fresh: true, stillCurrent: () => current(scope) });
			if (!current(scope)) return;
			const account = personalPrimary(session);
			if (!account || (declared !== undefined && account !== declared) || session.username !== scope.email ||
				session.isGuest || session.effectiveCapabilities?.apps?.mail === false) {
				failure = 'discovery';
				loading = false;
				return;
			}
			scope.accountId = account;
			discoveredReadOnly = session.accounts[account].isReadOnly === true;
			const value = session.purgeConfig?.deletedPurgeDays;
			days = typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 2147483647 ? value : null;
			await loadPage(0);
		} catch {
			if (!current(scope)) return;
			failure = 'discovery';
			loading = false;
		}
	}

	function message(value: unknown): Row {
		const item = value as Partial<Email>;
		// The guarded query checked each canonical id against the ordered ids.
		// Retain just the fields used for review, never the message body.
		if (!item?.id || (item.subject != null && typeof item.subject !== 'string') ||
			(item.held !== undefined && typeof item.held !== 'boolean') ||
			(item.from != null && !Array.isArray(item.from))) throw new Error('Invalid deleted message');
		const sender = item.from?.[0]?.email;
		return {
			id: item.id, subject: item.subject ?? '', sender: typeof sender === 'string' ? sender : '',
			deleted: typeof item.deletedAt === 'string' ? Date.parse(item.deletedAt) : NaN, held: item.held === true
		};
	}

	async function loadPage(start: number) {
		const scope = owner;
		if (!scope?.accountId || !current(scope) || busy || review) return;
		read?.abort();
		const controller = new AbortController();
		read = controller;
		const stillCurrent = () => current(scope) && !controller.signal.aborted;
		loading = true;
		failure = null;
		clearPage();
		position = start;
		try {
			const query = (at: number) => emailDeletedQuery(PAGE_SIZE, at, controller.signal, {
				accountId: scope.accountId, stillCurrent, errorPolicy: 'throw'
			});
			let page = await query(start);
			if (!stillCurrent()) return;
			if (start > 0 && !page.list.length) {
				// The last item on this page may just have been restored.
				position = Math.floor(Math.max(0, (page.total ?? 0) - 1) / PAGE_SIZE) * PAGE_SIZE;
				page = await query(position);
				if (!stillCurrent()) return;
			}
			if (page.total === undefined || (page.total > 0 && !page.list.length)) throw new Error('Page changed');
			total = page.total;
			rows = page.list.map(message);
		} catch {
			if (stillCurrent()) failure = 'list';
		} finally {
			if (stillCurrent()) loading = false;
		}
	}

	function estimate(row: Row) {
		if (days == null || !Number.isFinite(row.deleted)) return t('deletedMail.unknown');
		if (days === 0) return t('deletedMail.off');
		const left = Math.max(0, Math.ceil((row.deleted - Date.now()) / DAY + days));
		return t(left === 1 ? 'deletedMail.day' : 'deletedMail.days', { days: formatNumber(left) });
	}

	function eligible(target: Row[], action: Action) {
		return !loading && !busy && !readOnly && !failure && target.length > 0 &&
			target.every((row) => rows.includes(row) && (action !== 'purge' || !row.held));
	}

	function askPurge(target: Row[], opener: HTMLButtonElement) {
		if (!owner || !current(owner) || review || !eligible(target, 'purge')) return;
		reviewOpener = opener;
		review = [...target];
	}

	async function cancelPurge() {
		if (!review || busy) return;
		const scope = owner;
		const opener = reviewOpener;
		review = null;
		reviewOpener = undefined;
		// The fieldset was disabled before the dialog mounted. Restore the
		// actual trigger only once the same page and account are interactive.
		await tick();
		if (scope && current(scope) && !review && opener?.isConnected) opener.focus();
	}

	function outcome(result: JmapMethodResponse, action: Action, id: string): Outcome {
		const accepted = action === 'recover' ? result.recovered : result.purged;
		const rejected = action === 'recover' ? result.notRecovered : result.notPurged;
		if (!Array.isArray(accepted) || !rejected || typeof rejected !== 'object' || Array.isArray(rejected)) return 'unconfirmed';
		const matches = accepted.filter((value) => value === id).length;
		if (Object.hasOwn(rejected, id)) {
			const type = rejected[id]?.type;
			if (matches || typeof type !== 'string' || !type.trim()) return 'unconfirmed';
			return action === 'recover' ? 'notRecovered' : 'notPurged';
		}
		return matches === 1 ? (action === 'recover' ? 'recovered' : 'purged') : 'unconfirmed';
	}

	async function submit(action: Action, target: Row[]) {
		const scope = owner;
		if (!scope?.accountId || !current(scope) || !eligible(target, action) ||
			(action === 'purge' ? review !== target : !!review)) return;
		const snapshot = [...target];
		const ids = snapshot.map((row) => row.id);
		const stillCurrent = () => current(scope);
		busy = true;
		receipt = [];
		try {
			const change = action === 'recover' ? emailRecover : emailPurge;
			const response = await change(ids, { accountId: scope.accountId, stillCurrent });
			if (!stillCurrent()) return;
			receipt = snapshot.map((row) => ({ row, outcome: outcome(response, action, row.id) }));
		} catch (error) {
			if (!stillCurrent()) return;
			const refused = isJmapMethodError(error) && ['forbidden', 'invalidArguments', 'notFound', 'overQuota'].includes(error.jmapType);
			receipt = snapshot.map((row) => ({
				row, outcome: refused ? (action === 'recover' ? 'notRecovered' : 'notPurged') : 'unconfirmed'
			}));
		}
		review = null;
		busy = false;
		// Never replay a mutation. Separate its durable receipt from verification.
		void loadPage(position);
		await tick();
		if (stillCurrent()) resultNode?.focus();
	}
</script>

<div class="recover-page">
	<header>
		<h1>{t('deletedMail.title')}</h1>
		{#if days !== null}
			<p>{days === 0 ? t('deletedMail.disabled') : t(days === 1 ? 'deletedMail.periodOne' : 'deletedMail.period', { days: formatNumber(days) })}</p>
		{/if}
		{#if readOnly}<p>{t('deletedMail.readOnly')}</p>{/if}
	</header>

	{#if receipt.length}
		<section role="status" aria-label={t('deletedMail.result')} tabindex="-1" bind:this={resultNode}>
			<ul>
				{#each receipt as entry (entry.row.id)}
					<li>
						<strong>{t('deletedMail.' + entry.outcome)}</strong>
						<bdi>{entry.row.subject || t('deletedMail.noSubject')}</bdi>
						<span>#{entry.row.id}</span>
					</li>
				{/each}
			</ul>
			{#if receipt.some((item) => item.outcome === 'unconfirmed')}
				<p>{t('deletedMail.recheck')}</p>
			{/if}
		</section>
	{/if}

	{#if !loading && (days === null || failure)}
		<div class="alert" role="alert">
			{#if days === null}
				<p>{t('deletedMail.unknownPeriod')}</p>
				<Button variant="secondary" disabled={busy || !!review} onclick={() => {
					if (owner && current(owner)) void discover(owner.key, owner.email);
				}}>{t('deletedMail.retryPeriod')}</Button>
			{/if}
			{#if failure === 'list'}
				<p>{t('deletedMail.readFailed')}</p>
				<Button variant="secondary" onclick={() => loadPage(position)}>{t('common.retry')}</Button>
			{/if}
		</div>
	{/if}

	{#if loading}
		<ListSkeleton rows={5} variant="table" label={t('deletedMail.loading')} />
	{:else if !failure}
		<nav aria-label={t('deletedMail.pages')}>
			<Button variant="secondary" onclick={() => loadPage(position)} disabled={busy || !!review}>{t('deletedMail.refresh')}</Button>
			{#if total > 0}
				<span aria-live="polite">{t('deletedMail.range', {
					start: formatNumber(position + 1), end: formatNumber(position + rows.length), total: formatNumber(total)
				})}</span>
			{/if}
			{#if total > PAGE_SIZE}
				<div class="actions">
					<Button variant="secondary" disabled={busy || !!review || position === 0} onclick={() => loadPage(position - PAGE_SIZE)}>
						{t('deletedMail.previous')}
					</Button>
					<Button variant="secondary" disabled={busy || !!review || position + rows.length >= total} onclick={() => loadPage(position + PAGE_SIZE)}>
						{t('deletedMail.next')}
					</Button>
				</div>
			{/if}
		</nav>

		{#if rows.length === 0}
			<EmptyState title={t('deletedMail.empty')} />
		{:else}
			{#if containsHold}<p role="status">{t('deletedMail.heldNotice')}</p>{/if}
			<Card flush>
				<fieldset disabled={busy || !!review} aria-busy={busy}>
					<legend class="sr-only">{t('deletedMail.title')}</legend>
					<Table {columns} {rows} selectable={!readOnly}
						scrollLabel={t('deletedMail.table')} rowKey={(row) => row.id}
						rowLabel={(row) => '#' + row.id + ' ' + (row.subject || t('deletedMail.noSubject'))}
						selectedKeys={selected}
						onSelectionChange={(keys) => { if (!busy && !review) selected = keys; }}
					>
						{#snippet toolbar()}<span>{t('deletedMail.selectPage')}</span>{/snippet}
						{#snippet batchActions()}
							<Button disabled={busy} onclick={() => submit('recover', selectedRows)}>{t('deletedMail.recoverSelected')}</Button>
							<Button variant="danger" disabled={busy || containsHold} onclick={(event) => askPurge(selectedRows, event.currentTarget)}>
								{t('deletedMail.purgeSelected')}
							</Button>
						{/snippet}
						{#snippet cell(row, col)}
							{#if col.key === 'message'}
								<bdi class="subject">{row.subject || t('deletedMail.noSubject')}</bdi>
								<bdi>{row.sender || t('deletedMail.unknownSender')}</bdi>
							{:else if col.key === 'deleted'}
								<span class="compact-label" aria-hidden="true">{t('deletedMail.deleted')} </span>
								{Number.isFinite(row.deleted) ? dates.format(row.deleted) : t('deletedMail.unknown')}
							{:else if col.key === 'remaining'}
								{#if row.held}
									<Badge variant="warning" label={t('deletedMail.held')} />
								{:else}
									<span class="compact-label" aria-hidden="true">{t('deletedMail.remaining')} </span>
									{estimate(row)}
								{/if}
							{:else if col.key === 'actions'}
								<div class="actions">
									<Button variant="secondary" disabled={busy || readOnly} onclick={() => submit('recover', [row])}>
										{t('deletedMail.recover')}
									</Button>
									<Button variant="ghost" disabled={busy || readOnly || row.held} onclick={(event) => askPurge([row], event.currentTarget)}>
										{t('deletedMail.purge')}
									</Button>
								</div>
							{/if}
						{/snippet}
					</Table>
				</fieldset>
			</Card>
		{/if}
	{/if}
</div>

{#if review}
	{@const targets = review}
	<Dialog open title={t('deletedMail.purgeTitle')} focusableBody onClose={busy ? undefined : cancelPurge}>
		{#snippet children()}
			<p>{t(targets.length === 1 ? 'deletedMail.purgeOne' : 'deletedMail.purgeMany', { count: formatNumber(targets.length) })}</p>
			<ol>
				{#each targets as row (row.id)}
					<li>
						<bdi class="subject">{row.subject || t('deletedMail.noSubject')}</bdi>
						<bdi>{row.sender || t('deletedMail.unknownSender')}</bdi>
						<span>#{row.id} · {Number.isFinite(row.deleted) ? dates.format(row.deleted) : t('deletedMail.unknown')}</span>
					</li>
				{/each}
			</ol>
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" disabled={busy} onclick={cancelPurge}>{t('common.cancel')}</Button>
			<Button variant="danger" disabled={busy} onclick={() => submit('purge', targets)}>
				{busy ? t('deletedMail.purging') : t('deletedMail.purge')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	.recover-page {
		display: grid;
		gap: var(--space-4);
		grid-template-columns: minmax(0, 1fr);
		padding: var(--space-5);
		min-width: 0;
		font-size: var(--text-md);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	h1 { margin: 0 0 var(--space-2); font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	p { margin: 0; max-inline-size: 72ch; line-height: 1.5; }
	header p, li span { color: var(--text-secondary); }
	nav, .actions, .alert { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	nav { justify-content: space-between; font-variant-numeric: tabular-nums; }
	.alert, section {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
	}
	.alert { border-color: var(--danger-fg); }
	section:focus-visible { outline: none; box-shadow: var(--focus-ring); }
	section ul { margin: 0; padding-inline-start: var(--space-4); }
	ol { padding-inline-start: var(--space-6); margin: var(--space-4) 0 0; }
	li { line-height: 1.5; overflow-wrap: anywhere; }
	li + li { margin-block-start: var(--space-2); }
	li strong, li span { margin-inline-end: var(--space-1); }
	ol bdi, .subject { display: block; }
	.subject { font-weight: var(--weight-semibold); }
	.compact-label { display: none; color: var(--text-secondary); }
	fieldset { min-inline-size: 0; margin: 0; border: 0; padding: 0; }
	fieldset :global(.sj-table td) { white-space: normal; overflow-wrap: anywhere; }
	fieldset :global(.sj-table__toolbar-slot) { min-height: var(--table-toolbar-height); height: auto; margin: var(--space-2); }
	fieldset :global(.sj-table__batch-bar), fieldset :global(.sj-table__batch-actions) {
		flex-wrap: wrap;
		gap: var(--space-2);
		padding-block: var(--space-1);
	}
	fieldset :global(.sj-table__utility-bar) { color: var(--text-secondary); }
	fieldset :global(.sj-check) { min-height: var(--space-6); min-width: var(--space-6); justify-content: center; }
	fieldset :global(.sj-btn) { white-space: normal; height: auto; min-height: var(--row-height); overflow-wrap: anywhere; }

	@media (pointer: coarse), (max-width: 767px) {
		.recover-page { padding: var(--space-3); }
		fieldset :global(.sj-check), fieldset :global(.sj-btn) {
			min-height: var(--table-toolbar-height);
			min-width: var(--table-toolbar-height);
		}
	}

	@media (max-width: 767px) {
		.compact-label { display: inline; }
		fieldset :global(.sj-table) { display: block; }
		fieldset :global(.sj-table tbody tr) { display: grid; grid-template-columns: auto minmax(0, 1fr); border-bottom: 1px solid var(--border-default); }
		fieldset :global(.sj-table thead tr) { display: flex; align-items: center; }
		fieldset :global(.sj-table th:not(:first-child)) { position: absolute; clip-path: inset(50%); }
		fieldset :global(.sj-table td) { grid-column: 2; height: auto; border: 0; padding: var(--space-1) var(--space-2); }
		fieldset :global(.sj-table td.sj-table__select-col) { grid-column: 1; grid-row: 1; padding: 0; }
		fieldset :global(.sj-table td:last-child) { grid-column: 1 / -1; padding-block-end: var(--space-3); }
		fieldset :global(.sj-table tbody), fieldset :global(.sj-table thead) { display: block; }
	}

	@media (forced-colors: active) {
		section:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
