<svelte:options runes={true} />

<script module lang="ts">
	export type AddinHost = 'word' | 'excel' | 'pptx' | 'mail' | 'unsupported';
	export type ApprovalStatus = 'approved' | 'pending' | 'revoked' | 'blocked';
	export type AddinAction = 'approve' | 'revoke';

	/** The trusted shell supplies one immutable review per unique catalog ID. */
	export interface AddinCatalogEntry {
		readonly id: string;
		readonly name: string;
		readonly version: string;
		readonly hosts: readonly AddinHost[];
		readonly scopes: readonly string[];
		readonly status: ApprovalStatus;
		readonly usesAI: boolean;
		readonly externalData: boolean;
	}

	const hostNames = {
		word: 'Word', excel: 'Excel', pptx: 'PowerPoint', mail: 'Mail', unsupported: 'Unsupported'
	};
	const statuses = {
		pending: { label: 'Pending', variant: 'warning' },
		approved: { label: 'Approved', variant: 'success' },
		revoked: { label: 'Revoked', variant: 'neutral' },
		blocked: { label: 'Blocked', variant: 'danger' }
	} as const;

	function supportedHost(host: AddinHost) {
		return typeof host === 'string' && host !== 'unsupported' && Object.hasOwn(hostNames, host);
	}

	function reviewKey(entry: AddinCatalogEntry) {
		return JSON.stringify([entry.id, entry.version, entry.name, entry.hosts, entry.scopes, entry.usesAI, entry.externalData]);
	}

	function actionFor(entry: AddinCatalogEntry): AddinAction | null {
		if (entry.status === 'approved') return 'revoke';
		if (entry.status !== 'pending' && entry.status !== 'revoked') return null;
		if (!entry.hosts.length) return null;
		for (const host of entry.hosts) {
			if (!supportedHost(host)) return null;
		}
		for (const scope of entry.scopes) {
			if (typeof scope !== 'string' || !scope.trim()) return null;
		}
		return 'approve';
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Badge, Button, Dialog } from '$lib/components/ui';

	let {
		addins, isAdmin = false, onDecision
	}: {
		addins: readonly AddinCatalogEntry[];
		isAdmin?: boolean;
		/** Recheck authority and the review, then publish updated addins and return true on success. */
		onDecision?: (entry: AddinCatalogEntry, action: AddinAction) => boolean | Promise<boolean>;
	} = $props();

	const uid = $props.id();
	let searchInput: HTMLInputElement;
	let query = $state('');
	let statusFilter = $state<ApprovalStatus | 'all'>('all');
	let review = $state.raw<{ entry: AddinCatalogEntry; action: AddinAction } | null>(null);
	let saving = $state(false);
	let feedbackFor = $state.raw<AddinCatalogEntry | null>(null);
	let prevKey = '';
	let prevStatus: ApprovalStatus;
	let notice = $state('');
	let error = $state('');

	const canManage = $derived(isAdmin === true && typeof onDecision === 'function');
	const term = $derived(query.trim().toLowerCase());
	const visible = $derived(addins.filter(entry => {
		if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
		return !term || [entry.name, entry.id, ...entry.scopes, ...entry.hosts,
			...Array.from(entry.hosts, host => supportedHost(host) ? hostNames[host] : hostNames.unsupported)]
			.some(value => typeof value === 'string' && value.toLowerCase().includes(term));
	}));

	function clearFilters() {
		query = '';
		statusFilter = 'all';
		searchInput.focus();
	}

	function isCurrent(entry: AddinCatalogEntry, action: AddinAction) {
		return canManage && visible.includes(entry) && actionFor(entry) === action;
	}

	async function restoreFocus() {
		await tick();
		// The dialog returns focus to its trigger unless that row disappeared or was disabled.
		if (document.activeElement === document.body) searchInput?.focus();
	}

	$effect(() => {
		const subject = feedbackFor;
		const current = subject && canManage && addins.find(item => item.id === subject.id && reviewKey(item) === prevKey);
		const expected = subject?.status === 'approved' ? 'revoked' : 'approved';
		if (current && current.status === expected) {
			prevStatus = expected;
		} else if (subject && (!current || current.status !== prevStatus)) {
			feedbackFor = null;
			prevKey = '';
			notice = '';
			error = '';
		}
		if (review && !isCurrent(review.entry, review.action)) {
			review = null;
			notice = 'Access or add-in details changed. Review the catalog again.';
			void restoreFocus();
		}
	});

	function beginReview(entry: AddinCatalogEntry, action: AddinAction) {
		if (saving || !isCurrent(entry, action)) return;
		feedbackFor = null;
		prevKey = '';
		error = '';
		notice = '';
		review = { entry, action };
	}

	async function submitDecision() {
		if (saving || !review || !onDecision || !isCurrent(review.entry, review.action)) return;
		const { entry, action } = review;
		review = null;
		saving = true;
		prevKey = reviewKey(entry);
		prevStatus = entry.status;
		feedbackFor = entry;
		notice = `Saving decision for ${entry.name}…`;
		void restoreFocus();
		let accepted = false;
		try {
			accepted = await onDecision(entry, action);
		} catch {
			// Keep transport and policy details out of the catalog.
		} finally {
			saving = false;
		}
		if (feedbackFor !== entry) return;
		if (accepted === true) {
			notice = action === 'approve' ? `Approved ${entry.name}.` : `Revoked access for ${entry.name}.`;
		} else {
			notice = '';
			error = `Could not save the decision for ${entry.name}. Review the add-in and try again.`;
		}
	}
</script>

{#snippet permissions(entry: AddinCatalogEntry)}
	{@const external = entry.externalData || entry.scopes.includes('content.send')}
	<div class="details">
		<div class="line">
			<span>Hosts</span>
			{#each entry.hosts as host, index (index)}
				{@const supported = supportedHost(host)}
				<Badge label={supported ? hostNames[host] : hostNames.unsupported} variant={supported ? 'info' : 'danger'} />
			{:else}
				<Badge label="Unsupported" variant="danger" />
			{/each}
		</div>
		<div class="line">
			<span>Requested permissions</span>
			{#each entry.scopes as scope, index (index)}
				<code>{scope}</code>
			{:else}
				<span>None</span>
			{/each}
		</div>
		{#if entry.usesAI || external}
			<span class="warning">
				<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none"
					stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
					<path d="M10.3 4a2 2 0 0 1 3.4 0l8 14a2 2 0 0 1-1.7 3H4a2 2 0 0 1-1.7-3zM12 9v4m0 4h.01" />
				</svg>
				{entry.usesAI && external ? 'AI may send data outside your organization'
					: external ? 'May send data outside your organization' : 'Uses AI to process data'}
			</span>
		{/if}
	</div>
{/snippet}

<section aria-labelledby="{uid}-title" class="catalog">
	<div class="line">
		<h2 id="{uid}-title">Add-in approvals</h2>
		<span role="status" aria-atomic="true">{visible.length} of {addins.length} {addins.length === 1 ? 'add-in' : 'add-ins'}</span>
	</div>
	{#if !canManage}
		<p>{isAdmin === true ? 'Approval controls are unavailable.' : 'Only administrators can approve or revoke add-ins.'}</p>
	{/if}
	<div class="filters">
		<label class="sj-filter-field search" for="{uid}-query">
			Search add-ins
			<input class="input" type="search" id="{uid}-query" bind:this={searchInput} bind:value={query} />
		</label>
		<label class="sj-filter-field" for="{uid}-status">
			Approval status
			<select class="input" id="{uid}-status" bind:value={statusFilter}>
				<option value="all">All statuses</option>
				{#each Object.entries(statuses) as [key, item] (key)}
					<option value={key}>{item.label}</option>
				{/each}
			</select>
		</label>
		{#if query || statusFilter !== 'all'}
			<Button variant="ghost" onclick={clearFilters}>Clear filters</Button>
		{/if}
	</div>
	<div role="status" aria-atomic="true">{notice}</div>
	{#if error}<p role="alert">{error}</p>{/if}
	{#if visible.length}
		<ul aria-label="Add-ins" aria-busy={saving}>
			{#each visible as entry (entry.id)}
				{@const action = actionFor(entry)}
				<li>
					<article aria-label={entry.name}>
						<div class="details">
							<div class="line">
								<h3>{entry.name}</h3>
								<Badge dot {...statuses[entry.status]} />
							</div>
							<p>{entry.id} · v{entry.version}</p>
							{@render permissions(entry)}
						</div>
						{#if canManage && action}
							{@const label = action === 'approve' ? 'Approve' : 'Revoke'}
							<Button variant="secondary" aria-label="{label} {entry.name}" aria-haspopup="dialog"
								disabled={saving} onclick={() => beginReview(entry, action)}>
								{label}
							</Button>
						{/if}
					</article>
				</li>
			{/each}
		</ul>
	{:else}
		<p class="empty">{addins.length ? 'No add-ins match these filters.' : 'No add-ins in this catalog.'}</p>
	{/if}
</section>

{#if review}
	{@const approving = review.action === 'approve'}
	{@const entry = review.entry}
	<Dialog open title={approving ? 'Approve add-in?' : 'Revoke access?'} focusableBody
		onClose={() => { review = null; }}>
		<div class="details">
			<strong>{entry.name} · v{entry.version}</strong>
			<p>{entry.id}</p>
			<p>{approving ? 'Allow this version to request the listed permissions from users.'
				: 'This add-in will lose access until an administrator approves it again.'}</p>
			{@render permissions(entry)}
		</div>
		{#snippet footer()}
			<div class="line">
				<Button variant="ghost" onclick={() => { review = null; }}>Cancel</Button>
				<Button variant={approving ? 'primary' : 'danger'} onclick={() => void submitDecision()}>
					{approving ? 'Confirm approval' : 'Confirm revocation'}
				</Button>
			</div>
		{/snippet}
	</Dialog>
{/if}

<style>
	.catalog {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, h3, p, ul { margin: 0; }
	h2, h3, strong { color: var(--text-primary); font-weight: var(--weight-semibold); }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	.filters, .line, article {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.filters {
		margin-block: var(--space-4);
		align-items: end;
		gap: var(--space-3);
	}
	.search { flex: 1 1 16rem; }
	ul { list-style: none; padding: 0; }
	article, .empty {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-4);
		justify-content: space-between;
	}
	article { align-items: flex-start; }
	.details { display: grid; min-width: 0; gap: var(--space-2); }
	article > .details { flex: 1 1 20rem; }
	code {
		font-family: var(--font-mono);
		color: var(--text-primary);
		background: var(--surface-page);
		padding: var(--space-0-5) var(--space-1);
		border-radius: var(--radius-xs);
	}
	.warning {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		justify-self: start;
		color: var(--warning-fg);
		background: var(--warning-bg);
		border-radius: var(--radius-sm);
		padding: var(--space-1) var(--space-2);
	}
	svg { flex: none; }
	[role="alert"] { color: var(--danger-fg); }
	.catalog > [role="status"]:not(:empty), [role="alert"] { margin-bottom: var(--space-3); }

	@media (pointer: coarse), (max-width: 767px) {
		input, select, .catalog :global(.sj-btn), .line :global(.sj-btn) { min-height: var(--touch-target-min); }
	}

	@media (forced-colors: active) {
		.catalog, .warning, .input { border: 1px solid ButtonBorder; }
		.input:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; }
	}
</style>
