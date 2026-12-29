<svelte:options runes={true} />

<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { Card, Button, Dialog, ListSkeleton, Spinner, Tabs, showToast } from '$lib/components/ui';
	import type { TabItem } from '$lib/components/ui';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { classifyAdminUnavailable } from '$lib/admin/unavailable';
	import Icon from '$lib/components/Icon.svelte';
	import PolicyEditor from './PolicyEditor.svelte';
	import {
		adminListApprovalPolicies,
		adminCreateApprovalPolicy,
		adminUpdateApprovalPolicy,
		adminDeleteApprovalPolicy,
		adminReorderApprovalPolicies,
		adminListApprovalAudit,
		type ApprovalPolicy,
		type ApprovalConsumerType,
		type ApprovalRequestAuditRow,
	} from '$lib/admin/client';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';

	type TabId = ApprovalConsumerType | 'audit';

	const tabs: TabItem[] = $derived([
		{ id: 'rbac.jit_activation', label: t('admin.approvals.tab.rbac') },
		{ id: 'mail.external_send', label: t('admin.approvals.tab.external_send') },
		{ id: 'mail.group_moderation', label: t('admin.approvals.tab.group_mod') },
		{ id: 'guest.invite', label: t('approvals.consumer.guest_invite') },
		{ id: 'drive.share', label: t('approvals.consumer.drive_share') },
		{ id: 'drive.export', label: t('approvals.consumer.drive_export') },
		{ id: 'audit', label: t('admin.approvals.tab.audit') },
	]);

	let activeTab = $state<TabId>('rbac.jit_activation');
	let policies = $state<ApprovalPolicy[]>([]);
	let auditRows = $state<ApprovalRequestAuditRow[]>([]);
	let auditOffset = $state(0);
	let auditHasMore = $state(true);
	let loading = $state(false);
	let loadGeneration = 0;
	let unavailable = $state<unknown>(null);
	let error = $state('');
	let readFailed = $derived(!!error && (activeTab === 'audit' ? auditRows.length === 0 : policies.length === 0));

	let editorOpen = $state(false);
	let editTarget = $state<ApprovalPolicy | null>(null);

	let deleteTarget = $state<ApprovalPolicy | null>(null);
	let deleting = $state(false);
	let deleteError = $state('');

	// aria-live announcement for keyboard reorder
	let announcement = $state('');

	let canManage = $derived(hasPermission($adminPermissions, 'approvals.manage'));

	$effect(() => {
		if (canManage) return;
		editorOpen = false;
		editTarget = null;
		deleteTarget = null;
	});

	onMount(() => loadTab(activeTab));

	async function loadTab(tab: TabId, offset = 0) {
		const generation = ++loadGeneration;
		loading = true;
		unavailable = null;
		error = '';
		dragSrcIdx = null;
		announcement = '';
		policies = [];
		if (offset === 0) auditRows = [];
		try {
			if (tab === 'audit') {
				const rows = await adminListApprovalAudit(50, offset);
				if (generation !== loadGeneration) return;
				auditRows = [...auditRows, ...rows];
				auditOffset = offset + rows.length;
				auditHasMore = rows.length === 50;
			} else {
				const rows = await adminListApprovalPolicies(tab);
				if (generation === loadGeneration) policies = rows;
			}
		} catch (e) {
			if (generation !== loadGeneration) return;
			if (classifyAdminUnavailable(e)) unavailable = e;
			else error = parseError(e).message;
		} finally {
			if (generation === loadGeneration) loading = false;
		}
	}

	function changeTab(id: string) {
		activeTab = id as TabId;
		void loadTab(activeTab);
	}

	let dragSrcIdx = $state<number | null>(null);
	let reordering = $state(false);

	type MoveDirection = 'up' | 'down';

	interface MoveFocusRequest {
		policyId: number;
		direction: MoveDirection;
	}

	async function focusMovedRow(request: MoveFocusRequest) {
		await tick();
		const rowButton = (direction: MoveDirection) =>
			document.querySelector<HTMLButtonElement>(
				`button[data-policy-id="${request.policyId}"][data-move="${direction}"]`
			);
		const preferred = rowButton(request.direction);
		if (preferred && !preferred.disabled) {
			preferred.focus();
			return;
		}
		const fallbackDirection: MoveDirection = request.direction === 'up' ? 'down' : 'up';
		const fallback = rowButton(fallbackDirection);
		if (fallback && !fallback.disabled) {
			fallback.focus();
			return;
		}
		// The row may be gone or its move buttons disabled after a failure reload;
		// keep keyboard focus in the policy table region instead of dropping to body.
		document.querySelector<HTMLElement>('[data-policy-table]')?.focus();
	}

	async function movePolicy(from: number | null, to: number, direction: MoveDirection | null = null) {
		dragSrcIdx = null;
		const tab = activeTab;
		if (!canManage || tab === 'audit' || reordering || from === null ||
			from === to || !policies[from] || !policies[to]) return;
		const generation = loadGeneration;
		const reordered = [...policies];
		const [moved] = reordered.splice(from, 1);
		reordered.splice(to, 0, moved);
		const focusRequest: MoveFocusRequest | null = direction
			? { policyId: moved.id, direction }
			: null;
		reordering = true;
		error = '';
		announcement = '';
		try {
			// The server checks the entire consumer set, including disabled rows.
			await adminReorderApprovalPolicies(tab, reordered.map((p) => p.id));
			if (generation !== loadGeneration) return;
			policies = reordered;
			announcement = `${moved.name}: ${t('admin.approvals.order_announce', {
				pos: String(to + 1), total: String(policies.length),
			})}`;
		} catch (e) {
			if (generation === loadGeneration) {
				error = parseError(e).message;
				// The server may have partially applied the reorder before failing;
				// reload the authoritative order instead of keeping a stale local list.
				try {
					const rows = await adminListApprovalPolicies(tab);
					if (generation === loadGeneration) policies = rows;
				} catch (reloadError) {
					if (generation === loadGeneration) {
						policies = [];
						if (classifyAdminUnavailable(reloadError)) unavailable = reloadError;
						else error = parseError(reloadError).message;
					}
				}
			}
		} finally {
			reordering = false;
		}
		if (focusRequest && generation === loadGeneration) {
			await focusMovedRow(focusRequest);
		}
	}

	// ── create / edit ─────────────────────────────────────────────────────────

	function openCreate() {
		editTarget = null;
		editorOpen = true;
	}

	function openEdit(p: ApprovalPolicy) {
		editTarget = p;
		editorOpen = true;
	}

	async function handleSave(data: Omit<ApprovalPolicy, 'id' | 'createdAt' | 'updatedAt' | 'priority'>) {
		if (!canManage || !editorOpen) return;
		if (editTarget) {
			await adminUpdateApprovalPolicy(editTarget.id, data);
		} else {
			await adminCreateApprovalPolicy(data);
		}
		editorOpen = false;
		showToast(t('admin.approvals.saved'));
		await loadTab(activeTab);
	}

	// ── delete ────────────────────────────────────────────────────────────────

	function confirmDelete(p: ApprovalPolicy) {
		deleteError = '';
		deleteTarget = p;
	}

	function closeDeleteDialog() {
		if (deleting) return;
		deleteTarget = null;
	}

	async function doDelete() {
		if (!canManage || !deleteTarget || deleting) return;
		deleting = true;
		deleteError = '';
		try {
			await adminDeleteApprovalPolicy(deleteTarget.id);
			showToast(t('admin.approvals.deleted'));
			deleteTarget = null;
			await loadTab(activeTab);
		} catch (e) {
			deleteError = parseError(e).message;
		} finally {
			deleting = false;
		}
	}

	// ── approver spec summary label ───────────────────────────────────────────

	function approverLabel(p: ApprovalPolicy): string {
		const spec = p.approverSpec as unknown as { kind: string };
		return t(`admin.approvals.spec.${spec?.kind ?? 'default_admin'}`);
	}
</script>


<div class="ap-page">
	<div class="ap-header">
		<div>
			<h1 class="ap-title">{t('admin.approvals.title')}</h1>
			<p class="ap-subtitle">{t('admin.approvals.subtitle')}</p>
		</div>
		{#if canManage && activeTab !== 'audit' && !unavailable && !loading && !readFailed && policies.length > 0}
			<Button variant="primary" disabled={reordering} onclick={openCreate}>
				<Icon name="Plus" size={16} />
				{t('admin.approvals.add_policy')}
			</Button>
		{/if}
	</div>

	<Tabs items={tabs} active={activeTab} onChange={changeTab} />

	<!-- aria-live region for keyboard reorder announcements -->
	<div aria-live="polite" aria-atomic="true" class="ap-sr-only">{announcement}</div>

	{#if error}
		<p class="ap-error" role="alert">{error}</p>
	{/if}

	{#if unavailable}
		<AdminUnavailableState error={unavailable} onRetry={() => loadTab(activeTab)} />
	{:else if readFailed}
		<div><Button onclick={() => loadTab(activeTab)}>{t('common.retry')}</Button></div>
	{:else if activeTab !== 'audit'}
		<!-- Policy list tab content -->
		{#if loading}
			<div class="ap-loading"><ListSkeleton rows={5} variant="table" label={t('loading.admin')} /></div>
		{:else if policies.length === 0}
			<Card>
				<div class="ap-empty">
					<p class="ap-empty__title">{t('admin.approvals.empty_title')}</p>
					<p class="ap-empty__body">{t('admin.approvals.empty_body')}</p>
					{#if canManage}
						<Button variant="primary" disabled={reordering} onclick={openCreate}>{t('admin.approvals.add_policy')}</Button>
					{/if}
				</div>
			</Card>
		{:else}
			<p class="ap-hint">{t('admin.approvals.precedence_hint')}</p>
			<Card flush>
				<!-- Allow keyboard scrolling when the full table exceeds the viewport. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="ap-table-scroll" role="region" tabindex="0" aria-label={t('admin.approvals.title')} data-policy-table>
					<table class="ap-table">
						<thead>
							<tr>
								<th>{t('admin.approvals.col_name')}</th>
								<th>{t('admin.approvals.col_requires')}</th>
								<th>{t('admin.approvals.col_approver')}</th>
								<th>{t('admin.approvals.col_enabled')}</th>
								<th class="ap-th-actions">{t('admin.approvals.col_actions')}</th>
							</tr>
						</thead>
						<tbody>
							{#each policies as policy, idx (policy.id)}
								<tr
									class="ap-row"
									draggable={canManage && !reordering}
									ondragstart={() => (dragSrcIdx = idx)}
									ondragover={(e) => e.preventDefault()}
									ondrop={() => movePolicy(dragSrcIdx, idx)}
									ondragend={() => (dragSrcIdx = null)}
								>
									<td class="ap-td-name">
										{#if canManage}
											<span class="ap-drag-handle" aria-hidden="true">⠿</span>
										{/if}
										<span>{policy.name}</span>
									</td>
									<td>
										{#if policy.requiresApproval}
											<span class="ap-badge ap-badge--yes">{t('admin.approvals.val_yes')}</span>
										{:else}
											<span class="ap-badge ap-badge--no">{t('admin.approvals.val_no')}</span>
										{/if}
									</td>
									<td>{approverLabel(policy)}</td>
									<td>
										{#if policy.enabled}
											<span class="ap-badge ap-badge--yes">{t('admin.approvals.col_enabled')}</span>
										{:else}
											<span class="ap-badge ap-badge--no">—</span>
										{/if}
									</td>
									<td class="ap-td-actions">
										{#if canManage}
											<button
												type="button"
												class="ap-icon-btn"
												data-policy-id={policy.id}
												data-move="up"
												aria-label={`${t('admin.approvals.move_up')} — ${policy.name}`}
												disabled={reordering || idx === 0}
												onclick={() => movePolicy(idx, idx - 1, 'up')}
											>
												<Icon name="ChevronUp" size={16} />
											</button>
											<button
												type="button"
												class="ap-icon-btn"
												data-policy-id={policy.id}
												data-move="down"
												aria-label={`${t('admin.approvals.move_down')} — ${policy.name}`}
												disabled={reordering || idx === policies.length - 1}
												onclick={() => movePolicy(idx, idx + 1, 'down')}
											>
												<Icon name="ChevronDown" size={16} />
											</button>
											<button
												type="button"
												class="ap-icon-btn"
												aria-label={`${t('admin.approvals.edit')} — ${policy.name}`}
												disabled={reordering}
												onclick={() => openEdit(policy)}
											>
												<Icon name="Pencil" size={16} />
											</button>
											<button
												type="button"
												class="ap-icon-btn ap-icon-btn--danger"
												aria-label={`${t('admin.approvals.delete')} — ${policy.name}`}
												disabled={reordering}
												onclick={() => confirmDelete(policy)}
											>
												<Icon name="Trash2" size={16} />
											</button>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</Card>
		{/if}
	{:else}
		<!-- Audit log tab content -->
		<h2 class="ap-audit-title">{t('admin.approvals.audit.title')}</h2>
		{#if loading && auditRows.length === 0}
			<div class="ap-loading"><ListSkeleton rows={5} variant="table" label={t('admin.approvals.audit.loading')} /></div>
		{:else if auditRows.length === 0}
			<Card><p class="ap-audit-empty">{t('admin.approvals.audit.empty')}</p></Card>
		{:else}
			<Card flush>
				<!-- Allow keyboard scrolling when the full table exceeds the viewport. -->
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="ap-table-scroll" role="region" tabindex="0" aria-label={t('admin.approvals.audit.title')}>
					<table class="ap-table">
						<thead>
							<tr>
								<th>{t('admin.approvals.audit.col_subject')}</th>
								<th>{t('admin.approvals.audit.col_consumer')}</th>
								<th>{t('admin.approvals.audit.col_status')}</th>
								<th>{t('admin.approvals.audit.col_requested')}</th>
								<th>{t('admin.approvals.audit.col_decided')}</th>
							</tr>
						</thead>
						<tbody>
							{#each auditRows as row (row.id)}
								<tr class="ap-row">
									<td>{row.subject}</td>
									<td class="ap-mono">{row.consumerType}</td>
									<td><span class="ap-badge ap-badge--status">{row.status}</span></td>
									<td class="ap-mono">{row.createdAt.slice(0, 16)}</td>
									<td class="ap-mono">{row.decidedAt ? row.decidedAt.slice(0, 16) : '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</Card>
			{#if auditHasMore}
				<div class="ap-load-more">
					<Button variant="ghost" onclick={() => loadTab('audit', auditOffset)} disabled={loading}>
						{#if loading}<Spinner />{/if}
						{t('admin.approvals.audit.load_more')}
					</Button>
				</div>
			{/if}
		{/if}
	{/if}
</div>

{#if activeTab !== 'audit'}
	<PolicyEditor
		open={editorOpen}
		policy={editTarget}
		consumerType={activeTab}
		onsave={handleSave}
		oncancel={() => (editorOpen = false)}
	/>
{/if}

<!-- Delete confirmation reuses the shared Dialog focus trap: the dialog itself
     (not Delete) receives initial focus, Tab stays inside, and Escape/Cancel close
     without mutating while returning focus to the invoking row action. -->
<Dialog
	open={deleteTarget !== null}
	title={t('admin.approvals.delete_title')}
	onClose={closeDeleteDialog}
>
	{#if deleteTarget}
		<p class="ap-confirm-msg">
			{t('admin.approvals.delete_confirm').replace('{name}', deleteTarget.name)}
		</p>
	{/if}
	{#if deleteError}<p class="ap-error" role="alert">{deleteError}</p>{/if}
	{#snippet footer()}
		<Button variant="ghost" onclick={closeDeleteDialog} disabled={deleting}>
			{t('admin.approvals.editor.cancel')}
		</Button>
		<Button variant="danger" onclick={doDelete} disabled={deleting}>
			{#if deleting}<Spinner />{/if}
			{t('admin.approvals.delete')}
		</Button>
	{/snippet}
</Dialog>

<style>
	.ap-page {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		padding: var(--space-6);
		max-width: 900px;
	}
	.ap-page :global([role="tablist"]) {
		flex-wrap: wrap;
	}
	.ap-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-4);
	}
	.ap-title {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		margin: 0;
	}
	.ap-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: var(--space-1) 0 0;
	}
	.ap-hint {
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin: 0;
	}
	.ap-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
	}
	.ap-loading {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-6);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.ap-empty {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-8);
		text-align: center;
	}
	.ap-empty__title {
		font-size: var(--text-md);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin: 0;
	}
	.ap-empty__body {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}
	.ap-table-scroll {
		overflow-x: auto;
	}
	.ap-table-scroll:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
		border-radius: var(--radius-sm);
	}

	@media (forced-colors: active) {
		.ap-table-scroll:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
	.ap-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.ap-table th {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		border-bottom: 1px solid var(--border-default);
		white-space: nowrap;
	}
	.ap-th-actions {
		width: 140px;
	}
	.ap-row td {
		padding: var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		vertical-align: middle;
	}
	.ap-row:last-child td {
		border-bottom: none;
	}
	.ap-td-name {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.ap-drag-handle {
		cursor: grab;
		color: var(--text-caption);
		font-size: var(--text-md);
		line-height: 1;
		user-select: none;
	}
	.ap-td-actions {
		display: flex;
		align-items: center;
		gap: 4px;
	}
	.ap-icon-btn {
		display: flex;
		align-items: center;
		justify-content: center;
		min-width: 44px;
		min-height: 44px;
		border: none;
		background: transparent;
		border-radius: var(--radius-md);
		cursor: pointer;
		color: var(--text-secondary);
	}
	.ap-icon-btn:hover:not(:disabled) {
		background: var(--surface-hover);
		color: var(--text-primary);
	}
	.ap-icon-btn:disabled {
		opacity: 0.35;
		cursor: default;
	}
	.ap-icon-btn--danger:hover:not(:disabled) {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.ap-badge {
		display: inline-flex;
		align-items: center;
		padding: 2px 8px;
		border-radius: var(--radius-full);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
	}
	.ap-badge--yes {
		background: var(--success-bg);
		color: var(--success-fg);
	}
	.ap-badge--no {
		background: var(--gray-100);
		color: var(--text-caption);
	}
	.ap-badge--status {
		background: var(--surface-sunken);
		color: var(--text-secondary);
		font-family: var(--font-mono);
	}
	.ap-mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.ap-audit-title {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		margin: 0;
	}
	.ap-audit-empty {
		padding: var(--space-6);
		text-align: center;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.ap-load-more {
		display: flex;
		justify-content: center;
		padding-top: var(--space-2);
	}
	.ap-sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
	.ap-confirm-msg {
		font-size: var(--text-sm);
		color: var(--text-primary);
		margin: 0 0 var(--space-4);
	}
</style>
