<svelte:options runes={true} />
<script lang="ts">
	import { t } from '$lib/i18n';
	import { untrack } from 'svelte';
	import {
		issueRevision, notifyIssueChange, personalIssueView, personalLease, readPersonalIssues, resolvePersonalIssue
	} from '$lib/offline/personalSession';
	import type { PersonalIssue, PersonalLease } from '$lib/offline/personalQueue';
	import { offline } from '$lib/offline/state.svelte';
	import Dialog from '$lib/components/ui/Dialog.svelte';
	import Button from '$lib/components/ui/Button.svelte';
	import Badge from '$lib/components/ui/Badge.svelte';
	import EmptyState from '$lib/components/ui/EmptyState.svelte';
	import Spinner from '$lib/components/ui/Spinner.svelte';
	import { AlertTriangle, Clock, RefreshCw, Trash2 } from 'lucide-svelte';

	let { open = $bindable(false) }: { open?: boolean } = $props();

	// Keep the frozen handles intact. Svelte proxies would lose adapter identity.
	let issues = $state.raw<PersonalIssue[]>([]);
	let confirming = $state.raw<PersonalIssue | null>(null);
	let changing = $state.raw<PersonalIssue | null>(null);
	let incomplete = $state(false);
	let loadState = $state<'loading' | 'ready' | 'error'>('loading');
	let feedback = $state<string | null>(null);
	let dialogTicket = 0;
	let readTicket = 0;
	const MAX_ROWS = 50;
	const scope = $derived(open ? offline.visibleIssueLease($personalLease, $personalIssueView) : null);

	$effect(() => {
		const lease = scope;
		dialogTicket++;
		issues = [];
		confirming = null;
		feedback = null;
		incomplete = false;
		if (!lease) return;
		return () => {
			dialogTicket++;
			readTicket++;
		};
	});

	$effect(() => {
		const lease = scope;
		const revision = $issueRevision;
		if (!lease) return;
		untrack(() => { void loadIssues(lease, revision); });
	});

	async function loadIssues(lease: PersonalLease, revision: number) {
		const request = ++readTicket;
		const view = $personalIssueView;
		const current = () => request === readTicket && revision === $issueRevision &&
			view === $personalIssueView && open && scope === lease && lease.isCurrent();
		issues = [];
		confirming = null;
		loadState = 'loading';
		try {
			const result = await readPersonalIssues(lease, current);
			if (!current()) return;
			issues = result.rows;
			incomplete = result.incomplete;
			loadState = 'ready';
		} catch {
			if (current()) loadState = 'error';
		}
	}

	function close() {
		dialogTicket++;
		readTicket++;
		confirming = null;
		issues = [];
		open = false;
	}

	function askDiscard(row: PersonalIssue) {
		if (scope?.isCurrent() && !changing && !confirming && issues.includes(row)) confirming = row;
	}

	async function resolve(row: PersonalIssue, action: 'retry' | 'discard') {
		const lease = scope;
		if (!lease || changing || !issues.includes(row) ||
			(action === 'retry' ? confirming !== null : confirming !== row)) return;
		const ticket = dialogTicket;
		const view = $personalIssueView;
		const current = () => ticket === dialogTicket && view === $personalIssueView &&
			open && scope === lease && lease.isCurrent();
		changing = row;
		confirming = null;
		feedback = null;
		try {
			const outcome = await resolvePersonalIssue(lease, row, action, () => current() && issues.includes(row));
			if (current()) {
				if (outcome === 'committed') {
					if (action === 'retry') offline.announceIssueQueued(lease);
				} else {
					feedback = t(outcome === 'unknown' ? 'offline.conflict.uncertain' : 'offline.conflict.changed');
				}
			}
		} catch {
			if (current()) feedback = t('offline.conflict.write_error');
		} finally {
			if (changing === row) changing = null;
			// Reopening retires the old result, but its IPC may have committed.
			// Ask the current personal view to reread without reusing the row.
			if (lease.isCurrent()) notifyIssueChange();
		}
	}

	const displayedIssues = $derived(issues.slice(0, MAX_ROWS));
	const showingCap = $derived(issues.length > MAX_ROWS);
</script>

<Dialog
	open={scope !== null}
	title={t('offline.conflict.title')}
	wide
	onClose={close}
>
	{#snippet children()}
		<p class="subtitle">{t('offline.conflict.subtitle')}</p>

		{#if loadState === 'loading'}
			<div class="centered">
				<Spinner size={20} label={t('offline.conflict.loading')} />
				<span class="load-text">{t('offline.conflict.loading')}</span>
			</div>
		{:else if loadState === 'error'}
			<div role="alert" class="error-block">
				<AlertTriangle size={16} aria-hidden="true" />
				{t('offline.conflict.error')}
				<Button variant="secondary" size="sm" onclick={notifyIssueChange}>{t('offline.status.retry')}</Button>
			</div>
		{:else}
			{#if feedback}
				<div role="alert" class="error-block">{feedback}</div>
			{/if}
			{#if incomplete}
				<div role="alert" class="error-block">{t('offline.conflict.incomplete')}</div>
			{:else if !issues.length && !feedback && offline.liveMessage !== 'offline.live.issue_queued'}
				<EmptyState watermark title={t('offline.conflict.empty')} />
				<p class="empty-hint">{t('offline.conflict.empty_hint')}</p>
			{:else if !issues.length && !feedback}
				<p class="empty-hint">{t('offline.live.issue_queued')}</p>
			{/if}
			{#if showingCap}
				<p class="cap-note">{t('offline.conflict.showing_of', { shown: String(MAX_ROWS), total: String(issues.length) })}</p>
			{/if}
			<ul class="issue-list" role="list">
				{#each displayedIssues as issue (issue.id)}
					{@const subject = issue.subject || t('offline.conflict.no_subject')}
					{@const isStale = issue.kind === 'stale'}
					{@const isBusy = changing === issue}
					<li
						class="issue-row"
						class:issue-row--stale={isStale}
						class:issue-row--rejected={!isStale}
						role="listitem"
					>
						<div class="issue-primary">
							<span
								class="issue-subject"
								data-testid="issue-subject-{issue.id}"
								title={subject}
								aria-label={subject}
							>{subject}</span>
							<span class="issue-action">{t('offline.conflict.action.' + issue.actionType)}</span>
						</div>
						<div class="issue-secondary">
							<span class="issue-cause">{t(isStale ? 'offline.conflict.cause_stale' : 'offline.conflict.cause_rejected')}</span>
						</div>
						<div class="issue-tertiary">
							{#if isStale}
							<Clock size={14} aria-hidden="true" class="kind-icon kind-icon--stale" />
						{:else}
							<AlertTriangle size={14} aria-hidden="true" class="kind-icon kind-icon--rejected" />
						{/if}
						<Badge
							variant={isStale ? 'warning' : 'danger'}
							label={t(isStale ? 'offline.conflict.kind_stale' : 'offline.conflict.kind_rejected')}
						/>
							<div class="issue-actions">
								{#if isBusy}
									<Spinner size={16} label={t('offline.conflict.retry')} />
								{:else}
									<Button
										variant="secondary"
										size="sm"
										onclick={() => resolve(issue, 'retry')}
										disabled={changing !== null || confirming !== null}
									>
										{#snippet icon()}<RefreshCw size={14} aria-hidden="true" />{/snippet}
										{t('offline.conflict.retry')}
									</Button>
									<Button
										variant="ghost"
										size="sm"
										data-testid="issue-discard-{issue.id}"
										disabled={changing !== null || confirming !== null}
										onclick={() => askDiscard(issue)}
									>
										{#snippet icon()}<Trash2 size={14} aria-hidden="true" />{/snippet}
										{t('offline.conflict.discard')}
									</Button>
								{/if}
							</div>
						</div>
					</li>
				{/each}
			</ul>
		{/if}
	{/snippet}
</Dialog>

<!-- Discard confirm sub-dialog -->
<Dialog
	open={scope !== null && confirming !== null}
	title={t('offline.conflict.discard_confirm_title')}
	onClose={() => (confirming = null)}
>
	{#snippet children()}
		<p>{t('offline.conflict.discard_confirm_body')}</p>
	{/snippet}
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (confirming = null)}>{t('offline.conflict.cancel')}</Button>
		<Button
			variant="danger"
			data-testid="issue-discard-confirm"
			disabled={changing !== null || !confirming}
			onclick={() => { if (confirming) void resolve(confirming, 'discard'); }}
		>{t('offline.conflict.discard_confirm_cta')}</Button>
	{/snippet}
</Dialog>

<style>
	.subtitle {
		margin: 0 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.centered {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-6) 0;
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.load-text { font-size: var(--text-sm); color: var(--text-secondary); }

	.error-block {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}

	.empty-hint {
		margin: var(--space-2) 0 0;
		text-align: center;
		font-size: var(--text-xs);
		color: var(--text-secondary);
		line-height: var(--leading-normal);
	}

	.cap-note {
		margin: 0 0 var(--space-2);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.issue-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}

	/* ponytail: border-inline-start is the RTL-safe accent bar — flips to the correct
	   visual edge in RTL automatically. Ceiling: if per-language visual customisation
	   needed, add a [dir=rtl] override. */
	.issue-row {
		padding: var(--space-3);
		border-radius: var(--radius-sm);
		border: 1px solid var(--border-subtle);
		border-inline-start: 3px solid transparent;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}

	.issue-row--stale {
		border-inline-start: 3px solid var(--warning-solid);
	}
	.issue-row--rejected {
		border-inline-start: 3px solid var(--danger-solid);
	}

	.issue-primary {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	.issue-subject {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.issue-action {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.issue-secondary {
		overflow-wrap: anywhere;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.issue-cause { font-style: italic; }

	.issue-tertiary {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}

	.issue-actions {
		display: flex;
		gap: var(--space-1);
		margin-inline-start: auto;
		align-items: center;
	}

	/* Row leave: instant removal (Svelte removes DOM node on reactivity update).
	   The empty-state arrival animates via Dialog's backdrop (--duration-base).
	   Reduced-motion: no transition on the rows. */
	@media (prefers-reduced-motion: reduce) {
		.issue-row {
			transition: none;
		}
	}

	/* Mobile: stack action buttons under text */
	@media (max-width: 640px) {
		.issue-tertiary {
			flex-direction: column;
			align-items: flex-start;
		}
		.issue-actions {
			margin-inline-start: 0;
		}
	}
</style>
