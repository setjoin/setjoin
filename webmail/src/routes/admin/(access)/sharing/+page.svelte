<svelte:options runes={true} />

<!--
	Admin Sharing console (spec 2026-06-27-sharing-delegation-design.md §7).
	Three tabs: Defaults (sharing_defaults CRUD, sharing.manage to write),
	Per-user oversight (search a user → effective defaults + explicit calendar
	grants + mailbox delegates; manage can set a user-scope override), and
	Audit (the four D8 sharing audit actions, filterable by user).
	Read gate: sharing.read or sharing.manage; the backend re-enforces both.
-->

<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { Card, Button, Dialog, Input, Spinner, Tabs, showToast } from '$lib/components/ui';
	import type { TabItem } from '$lib/components/ui';
	import AdminUnavailableState from '$lib/components/admin/AdminUnavailableState.svelte';
	import { classifyAdminUnavailable } from '$lib/admin/unavailable';
	import Icon from '$lib/components/Icon.svelte';
	import SharingDefaultEditor from './SharingDefaultEditor.svelte';
	import {
		adminListSharingDefaults,
		adminCreateSharingDefault,
		adminDeleteSharingDefault,
		adminSharingUserOversight,
		adminListSharingAudit,
		adminUserList,
		type SharingDefaultAdminRow,
		type SharingUserOversight,
		type SharingAuditRow,
		type AdminUser
	} from '$lib/admin/client';
	import { isUnknownOutcomeError } from '$lib/drive/errors';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';

	type TabId = 'defaults' | 'user' | 'audit';

	interface DeleteDefaultTarget {
		row: SharingDefaultAdminRow;
		// Undefined while unverified, null when no matching rule remains.
		fallback: SharingDefaultAdminRow | null | undefined;
		userEmail?: string;
	}

	const TABS: TabItem[] = [
		{ id: 'defaults', label: t('admin.sharing.tab.defaults') },
		{ id: 'user', label: t('admin.sharing.tab.user') },
		{ id: 'audit', label: t('admin.sharing.tab.audit') }
	];

	let activeTab = $state<TabId>('defaults');
	let error = $state('');
	let canManage = $derived(hasPermission($adminPermissions, 'sharing.manage'));

	// ── Defaults tab ──
	let defaults = $state<SharingDefaultAdminRow[]>([]);
	let defaultsLoading = $state(true);
	let defaultsFailure = $state.raw<unknown>(null);
	let defaultsQuerySeq = 0;
	let editorOpen = $state(false);
	let editorLockUser = $state<{ userId: number; email: string } | null>(null);
	let deleteTarget = $state<DeleteDefaultTarget | null>(null);
	let deleteBusy = $state(false);
	let deleteError = $state('');

	// ── Per-user tab ──
	let userQuery = $state('');
	let userResults = $state<AdminUser[]>([]);
	let userSearching = $state(false);
	let userSearchSeq = 0;
	let oversight = $state<SharingUserOversight | null>(null);
	let oversightLoading = $state(false);
	let oversightQuerySeq = 0;

	// ── Audit tab ──
	let auditRows = $state<SharingAuditRow[]>([]);
	let auditLoading = $state(false);
	let auditError = $state('');
	let auditOffset = $state(0);
	let auditHasMore = $state(false);
	let auditUserFilter = $state('');
	let auditCandidates = $state<AdminUser[]>([]);
	let auditSearching = $state(false);
	let auditSearchError = $state('');
	let auditHasSearched = $state(false);
	let auditNoMatchQuery = $state('');
	let auditSelectedUser = $state<AdminUser | null>(null);
	let auditUserSearchSeq = 0;
	let auditQuerySeq = 0;

	onMount(() => loadTab(activeTab));
	onDestroy(() => { deleteTarget = null; });

	$effect(() => {
		if (canManage) return;
		editorOpen = false;
		editorLockUser = null;
		deleteTarget = null;
	});

	function changeTab(id: string) {
		activeTab = id as TabId;
		error = '';
		void loadTab(activeTab);
	}

	async function loadTab(tab: TabId) {
		if (tab === 'defaults') await loadDefaults();
		else if (tab === 'audit') await loadAudit(0, auditSelectedUser?.id ?? null);
	}

	async function loadDefaults() {
		const requestId = ++defaultsQuerySeq;
		defaultsLoading = true;
		defaultsFailure = null;
		defaults = [];
		try {
			const nextDefaults = await adminListSharingDefaults();
			if (requestId !== defaultsQuerySeq) return null;
			defaults = nextDefaults;
			return nextDefaults;
		} catch (e) {
			if (requestId === defaultsQuerySeq) defaultsFailure = e || new Error(t('common.error'));
			return null;
		} finally {
			if (requestId === defaultsQuerySeq) defaultsLoading = false;
		}
	}

	function openCreate(lock: { userId: number; email: string } | null = null) {
		editorLockUser = lock;
		editorOpen = true;
	}

	async function handleSubmit(data: {
		ownerScope: SharingDefaultAdminRow['ownerScope'];
		ownerRef: number;
		audience: SharingDefaultAdminRow['audience'];
		audienceRef: number;
		level: SharingDefaultAdminRow['level'];
	}) {
		if (!canManage || !editorOpen) return;
		// Thrown errors render inside the editor dialog (role=alert).
		await adminCreateSharingDefault(data);
		editorOpen = false;
		showToast(t('admin.sharing.saved'));
		await loadDefaults();
		if (oversight) await selectUser(oversight.userId, oversight.email);
	}

	function sameRule(row: SharingDefaultAdminRow, current: SharingDefaultAdminRow) {
		return current.id === row.id && current.resource === row.resource && current.level === row.level &&
			current.ownerScope === row.ownerScope && current.ownerRef === row.ownerRef &&
			current.audience === row.audience && current.audienceRef === row.audienceRef;
	}

	async function requestDeleteDefault(row: SharingDefaultAdminRow, owner?: SharingUserOversight) {
		if (!canManage || deleteBusy) return;
		deleteError = '';
		const rules = row.ownerScope === 'user' ? owner?.defaults : defaults;
		deleteTarget = {
			row: { ...row },
			fallback: rules ? fallbackRule(row, rules) : undefined,
			userEmail: owner?.email
		};
		// The global list does not describe this owner's group memberships.
		const target = deleteTarget;
		if (target.fallback === undefined) {
			try {
				const current = await adminSharingUserOversight(row.ownerRef);
				if (deleteTarget !== target) return;
				if (current.userId !== row.ownerRef || !current.defaults.some(r => sameRule(target.row, r))) {
					deleteError = t('admin.sharing.rule_changed');
					return;
				}
				target.fallback = fallbackRule(target.row, current.defaults);
				target.userEmail = current.email;
			} catch (e) {
				if (deleteTarget === target) deleteError = parseError(e).message;
			}
		}
	}

	function cancelDeleteDefault() {
		if (deleteBusy) return;
		deleteTarget = null;
		deleteError = '';
	}

	// Only compare rules for this exact audience. Viewer-specific grants and
	// overlapping audiences are resolved by the server.
	function fallbackRule(row: SharingDefaultAdminRow, rules: SharingDefaultAdminRow[]) {
		const scopes = ['user', 'group', 'ou', 'org'];
		const levels = ['read', 'freebusy', 'none'];
		const [next] = rules.filter(r => r.id !== row.id && r.resource === row.resource &&
			r.audience === row.audience && r.audienceRef === row.audienceRef &&
			(row.ownerScope === 'user' || (r.ownerScope === row.ownerScope && r.ownerRef === row.ownerRef)))
			.sort((a, b) => scopes.indexOf(a.ownerScope) - scopes.indexOf(b.ownerScope) ||
				levels.indexOf(a.level) - levels.indexOf(b.level));
		return next ? { ...next } : null;
	}

	function sameFallback(reviewed: SharingDefaultAdminRow | null, current: SharingDefaultAdminRow | null) {
		return reviewed && current ? sameRule(reviewed, current) : reviewed === current;
	}

	function fallbackLabel(next: SharingDefaultAdminRow | null) {
		if (next) return scopeLabel(next) + ' · ' + t('sharing.level.' + next.level);
		return t('sharing.level.none');
	}

	async function confirmDeleteDefault() {
		const target = deleteTarget;
		if (!target || target.fallback === undefined || !canManage || deleteBusy) return;
		deleteBusy = true;
		deleteError = '';
		const row = target.row;
		const reviewed = target.fallback;
		let submitted = false;
		try {
			const owner = row.ownerScope === 'user' ? await adminSharingUserOversight(row.ownerRef) : null;
			const current = owner ? owner.defaults : await adminListSharingDefaults();
			if (target !== deleteTarget || !canManage) return;
			if ((row.ownerScope === 'user' && owner?.userId !== row.ownerRef) ||
				!current.some(r => sameRule(row, r))) {
				target.fallback = undefined;
				deleteError = t('admin.sharing.rule_changed');
				return;
			}
			const currentFallback = fallbackRule(row, current);
			if (!sameFallback(reviewed, currentFallback)) {
				target.fallback = currentFallback;
				deleteError = t('admin.sharing.fallback_review', {
					reviewed: fallbackLabel(reviewed), fallback: fallbackLabel(currentFallback)
				});
				return;
			}
			submitted = true;
			await adminDeleteSharingDefault(row.id);
			const refresh = loadDefaults();
			const defSeq = defaultsQuerySeq;
			const refreshedDefaults = await refresh;
			const targetUserId = target.row.ownerScope === 'user' ? target.row.ownerRef : oversight?.userId;
			let refreshedOversight: SharingUserOversight | null = null;
			if (targetUserId !== undefined) {
				const ovSeq = ++oversightQuerySeq;
				refreshedOversight = await adminSharingUserOversight(targetUserId).catch(() => null);
				if (ovSeq !== oversightQuerySeq || refreshedOversight?.userId !== targetUserId) refreshedOversight = null;
				if (ovSeq === oversightQuerySeq && oversight?.userId === targetUserId) {
					oversight = refreshedOversight;
				}
			}
			const rules = row.ownerScope === 'user' ? refreshedOversight?.defaults : refreshedDefaults;
			if (!refreshedDefaults || !rules || defSeq !== defaultsQuerySeq) {
				showToast(t('admin.sharing.deleted_reread_failed'));
			} else if (refreshedDefaults.some(r => r.id === row.id) || rules.some(r => r.id === row.id)) {
				showToast(t('admin.sharing.unverified'));
			} else if (row.ownerScope === 'org' || row.ownerScope === 'user') {
				const actual = fallbackRule(row, rules);
				const audience = audienceLabel(row);
				const fallback = fallbackLabel(actual);
				if (!sameFallback(reviewed, actual)) {
					showToast(t('admin.sharing.fallback_changed', {
						audience, reviewed: fallbackLabel(reviewed), fallback
					}), { variant: 'danger' });
				} else {
					showToast(t('admin.sharing.deleted_reread', { audience, fallback }));
				}
			} else {
				showToast(t('admin.sharing.removed'));
			}
			deleteTarget = null;
		} catch (e) {
			if (submitted && isUnknownOutcomeError(e)) {
				await loadDefaults();
				if (oversight) await selectUser(oversight.userId, oversight.email);
				deleteError = t('drive.errors.unknownOutcome');
			} else {
				deleteError = parseError(e).message;
			}
		} finally {
			deleteBusy = false;
		}
	}

	async function searchUsers() {
		const q = userQuery.trim();
		const requestId = ++userSearchSeq;
		if (!q) {
			userResults = [];
			userSearching = false;
			return;
		}
		userSearching = true;
		error = '';
		try {
			const nextResults = await adminUserList(q, 10, 0);
			if (requestId !== userSearchSeq) return;
			userResults = nextResults;
		} catch (e) {
			if (requestId !== userSearchSeq) return;
			userResults = [];
			error = parseError(e).message;
		} finally {
			if (requestId === userSearchSeq) userSearching = false;
		}
	}

	async function selectUser(id: number, _email: string) {
		const requestId = ++oversightQuerySeq;
		oversightLoading = true;
		error = '';
		try {
			const nextOversight = await adminSharingUserOversight(id);
			if (requestId !== oversightQuerySeq) return;
			oversight = nextOversight;
		} catch (e) {
			if (requestId !== oversightQuerySeq) return;
			oversight = null;
			error = parseError(e).message;
		} finally {
			if (requestId === oversightQuerySeq) oversightLoading = false;
		}
	}

	async function applyAuditUserSearch() {
		const filter = auditUserFilter.trim();
		const searchId = ++auditUserSearchSeq;
		auditSearchError = '';
		auditNoMatchQuery = '';
		auditCandidates = [];
		if (!filter) {
			auditSearching = false;
			auditHasSearched = false;
			auditSelectedUser = null;
			await loadAudit(0, null);
			return;
		}
		auditSearching = true;
		auditHasSearched = false;
		try {
			const users = await adminUserList(filter, 10, 0);
			if (searchId !== auditUserSearchSeq) return;
			auditHasSearched = true;
			if (users.length === 0) {
				auditNoMatchQuery = filter;
				auditCandidates = [];
			} else {
				auditCandidates = users;
			}
		} catch (e) {
			if (searchId !== auditUserSearchSeq) return;
			auditCandidates = [];
			auditSearchError = parseError(e).message || t('admin.sharing.audit.search_failed');
		} finally {
			if (searchId === auditUserSearchSeq) auditSearching = false;
		}
	}

	function selectAuditCandidate(u: AdminUser) {
		auditUserSearchSeq += 1;
		auditSearching = false;
		auditSearchError = '';
		auditNoMatchQuery = '';
		auditHasSearched = false;
		auditCandidates = [];
		auditSelectedUser = u;
		auditRows = [];
		auditOffset = 0;
		auditHasMore = false;
		void loadAudit(0, u.id);
	}

	function clearAuditIdentityFilter() {
		auditUserSearchSeq += 1;
		auditSearching = false;
		auditSearchError = '';
		auditNoMatchQuery = '';
		auditHasSearched = false;
		auditCandidates = [];
		auditSelectedUser = null;
		auditUserFilter = '';
		auditRows = [];
		auditOffset = 0;
		auditHasMore = false;
		void loadAudit(0, null);
	}

	async function loadAudit(offset: number, userId: number | null = auditSelectedUser?.id ?? null) {
		const requestId = ++auditQuerySeq;
		const targetUserId = userId;
		auditLoading = true;
		auditError = '';
		if (offset === 0) {
			auditRows = [];
			auditHasMore = false;
		}
		try {
			const rows = await adminListSharingAudit(50, offset, targetUserId ?? undefined);
			if (requestId !== auditQuerySeq || (auditSelectedUser?.id ?? null) !== targetUserId) return;
			auditRows = offset === 0 ? rows : [...auditRows, ...rows];
			auditOffset = offset + rows.length;
			auditHasMore = rows.length === 50;
		} catch (e) {
			if (requestId !== auditQuerySeq || (auditSelectedUser?.id ?? null) !== targetUserId) return;
			auditError = parseError(e).message || t('admin.sharing.audit.query_failed');
		} finally {
			if (requestId === auditQuerySeq) auditLoading = false;
		}
	}

	function scopeLabel(row: SharingDefaultAdminRow): string {
		const scope = t(`admin.sharing.scope.${row.ownerScope}`);
		return row.ownerLabel ? `${scope} — ${row.ownerLabel}` : scope + ' #' + row.ownerRef;
	}

	function audienceLabel(row: SharingDefaultAdminRow): string {
		const aud = t(`admin.sharing.audience.${row.audience}`);
		return row.audienceLabel ? `${aud} — ${row.audienceLabel}` : aud + ' #' + row.audienceRef;
	}
</script>


<div class="shc-page">
	<div class="shc-header">
		<div>
			<h1 class="shc-title">{t('admin.sharing.title')}</h1>
			<p class="shc-subtitle">{t('admin.sharing.subtitle')}</p>
		</div>
		{#if canManage && activeTab === 'defaults' && !defaultsLoading && !defaultsFailure}
			<Button variant="primary" onclick={() => openCreate()}>
				<Icon name="Plus" size={16} />
				{t('admin.sharing.add_default')}
			</Button>
		{/if}
	</div>

	<Tabs items={TABS} active={activeTab} onChange={changeTab} />

	{#if activeTab === 'user' && error}
		<p class="shc-error" role="alert">{error}</p>
	{/if}

	{#if activeTab === 'defaults'}
		{#if defaultsLoading}
			<div class="shc-loading"><Spinner /></div>
		{:else if defaultsFailure && classifyAdminUnavailable(defaultsFailure)}
			<AdminUnavailableState error={defaultsFailure} onRetry={() => void loadDefaults()} />
		{:else if defaultsFailure}
			<div class="shc-error-row">
				<p class="shc-error" role="alert">{parseError(defaultsFailure).message}</p>
				<Button variant="secondary" size="sm" onclick={() => void loadDefaults()}>{t('common.retry')}</Button>
			</div>
		{:else if defaults.length === 0}
			<Card>
				<div class="shc-empty">
					<p class="shc-empty__title">{t('admin.sharing.empty_title')}</p>
					<p class="shc-empty__body">{t('admin.sharing.empty_body')}</p>
					{#if canManage}
						<Button variant="primary" onclick={() => openCreate()}>{t('admin.sharing.add_default')}</Button>
					{/if}
				</div>
			</Card>
		{:else}
			<p class="shc-hint">{t('admin.sharing.precedence_hint')}</p>
			<Card flush>
				<table class="shc-table">
					<thead>
						<tr>
							<th>{t('admin.sharing.col_scope')}</th>
							<th>{t('admin.sharing.col_audience')}</th>
							<th>{t('admin.sharing.col_level')}</th>
							<th>{t('admin.sharing.col_updated')}</th>
							{#if canManage}<th class="shc-th-actions">{t('admin.sharing.col_actions')}</th>{/if}
						</tr>
					</thead>
					<tbody>
						{#each defaults as row (row.id)}
							<tr class="shc-row">
								<td>{scopeLabel(row)}</td>
								<td>{audienceLabel(row)}</td>
								<td>{t(`sharing.level.${row.level}`)}</td>
								<td class="shc-mono">{row.updatedAt.slice(0, 16)}</td>
								{#if canManage}
									<td class="shc-td-actions">
										<button
											type="button"
											class="shc-icon-btn shc-icon-btn--danger"
											aria-label={t('admin.sharing.delete')}
											onclick={() => requestDeleteDefault(row)}
										>
											<Icon name="Trash2" size={16} />
										</button>
									</td>
								{/if}
							</tr>
						{/each}
					</tbody>
				</table>
			</Card>
		{/if}
	{:else if activeTab === 'user'}
		<Card>
			<div class="shc-search">
				<Input
					label={t('admin.sharing.user.search_label')}
					placeholder={t('admin.sharing.user.search_placeholder')}
					bind:value={userQuery}
					onkeydown={(e: KeyboardEvent) => e.key === 'Enter' && searchUsers()}
				/>
				<Button variant="secondary" size="sm" disabled={userSearching} onclick={searchUsers}>
					{t('admin.sharing.user.search')}
				</Button>
			</div>
			{#if userResults.length > 0}
				<ul class="shc-user-results">
					{#each userResults as u (u.id)}
						<li>
							<button type="button" class="shc-user-result" onclick={() => selectUser(u.id, u.email)}>
								<span>{u.email}</span>
								<span class="shc-user-name">{u.displayName}</span>
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</Card>

		{#if oversightLoading}
			<div class="shc-loading"><Spinner /></div>
		{:else if oversight}
			<Card title={`${oversight.email} — ${oversight.displayName}`}>
				<div class="shc-oversight">
					<div class="shc-oversight__head">
						<h3 class="shc-section">{t('admin.sharing.user.defaults')}</h3>
						{#if canManage}
							<Button
								variant="secondary"
								size="sm"
								onclick={() => openCreate({ userId: oversight!.userId, email: oversight!.email })}
							>
								{t('admin.sharing.user.set_default')}
							</Button>
						{/if}
					</div>
					{#if oversight.defaults.length === 0}
						<p class="shc-muted">{t('admin.sharing.user.no_defaults')}</p>
					{:else}
						<ul class="shc-list">
							{#each oversight.defaults as d (d.id)}
								<li class="shc-list-row">
									<span>{t(`admin.sharing.scope.${d.ownerScope}`)} · {t(`admin.sharing.audience.${d.audience}`)} · {t(`sharing.level.${d.level}`)}</span>
									{#if canManage && d.ownerScope === 'user'}
										<button
											type="button"
											class="shc-icon-btn shc-icon-btn--danger"
											aria-label={t('admin.sharing.delete')}
											onclick={() => requestDeleteDefault(d, oversight ?? undefined)}
										>
											<Icon name="Trash2" size={16} />
										</button>
									{/if}
								</li>
							{/each}
						</ul>
					{/if}

					<h3 class="shc-section">{t('admin.sharing.user.grants')}</h3>
					{#if oversight.calendarGrants.length === 0}
						<p class="shc-muted">{t('admin.sharing.user.none')}</p>
					{:else}
						<ul class="shc-list">
							{#each oversight.calendarGrants as g (`${g.calendarId}-${g.userEmail}`)}
								<li class="shc-list-row"><span>{g.userEmail} · {t(`calendar.share.level.${g.level}`)} · {g.calendarName}</span></li>
							{/each}
						</ul>
					{/if}

					<h3 class="shc-section">{t('admin.sharing.user.delegates')}</h3>
					{#if oversight.delegates.length === 0}
						<p class="shc-muted">{t('admin.sharing.user.none')}</p>
					{:else}
						<ul class="shc-list">
							{#each oversight.delegates as d (`${d.userId}-${d.permission}`)}
								<li class="shc-list-row"><span>{d.email} · {t(`sharing.perm.${d.permission}`)}</span></li>
							{/each}
						</ul>
					{/if}
				</div>
			</Card>
		{/if}
	{:else}
		<Card>
			<div class="shc-search">
				<Input
					label={t('admin.sharing.audit.filter')}
					placeholder={t('admin.sharing.user.search_placeholder')}
					bind:value={auditUserFilter}
					onkeydown={(e: KeyboardEvent) => e.key === 'Enter' && applyAuditUserSearch()}
				/>
				<Button variant="secondary" size="sm" onclick={() => applyAuditUserSearch()}>
					{t('admin.sharing.audit.apply')}
				</Button>
			</div>
			{#if auditSelectedUser}
				<div class="shc-filter-chip" role="status">
					<span>{t('admin.sharing.audit.active_filter', { email: auditSelectedUser.email })}</span>
					<Button variant="ghost" size="sm" onclick={clearAuditIdentityFilter}>
						{t('admin.sharing.audit.clear_filter')}
					</Button>
				</div>
			{:else}
				<p class="shc-muted shc-audit-hint">{t('admin.sharing.audit.all_users_scope')}</p>
			{/if}
			{#if auditSearching}
				<div class="shc-inline-status"><Spinner size={16} /></div>
			{:else if auditSearchError}
				<div class="shc-error-row">
					<p class="shc-error" role="alert">{auditSearchError}</p>
					<Button variant="secondary" size="sm" onclick={() => applyAuditUserSearch()}>{t('common.retry')}</Button>
				</div>
			{:else if auditNoMatchQuery}
				<p class="shc-muted shc-audit-hint" role="status">{t('admin.sharing.audit.no_user', { q: auditNoMatchQuery })}</p>
			{:else if auditCandidates.length > 0}
				<p class="shc-section shc-audit-hint">{t('admin.sharing.audit.candidates')}</p>
				<ul class="shc-user-results">
					{#each auditCandidates as u (u.id)}
						<li>
							<button type="button" class="shc-user-result" onclick={() => selectAuditCandidate(u)}>
								<span>{u.email}</span>
								<span class="shc-user-name">{u.displayName}</span>
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</Card>
		{#if auditLoading && auditRows.length === 0}
			<div class="shc-loading"><Spinner /></div>
		{:else if auditError}
			<Card>
				<div class="shc-error-row">
					<p class="shc-error" role="alert">{auditError}</p>
					<Button variant="secondary" size="sm" onclick={() => loadAudit(0, auditSelectedUser?.id ?? null)}>
						{t('common.retry')}
					</Button>
				</div>
			</Card>
		{:else if auditRows.length === 0}
			<Card>
				<p class="shc-muted shc-audit-empty">
					{#if auditSelectedUser}
						{t('admin.sharing.audit.no_audit_for_user', { email: auditSelectedUser.email })}
					{:else if !auditHasSearched}
						{t('admin.sharing.audit.not_searched')}
					{:else}
						{t('admin.sharing.audit.empty')}
					{/if}
				</p>
			</Card>
		{:else}
			<Card flush>
				<table class="shc-table">
					<thead>
						<tr>
							<th>{t('admin.sharing.audit.col_when')}</th>
							<th>{t('admin.sharing.audit.col_actor')}</th>
							<th>{t('admin.sharing.audit.col_action')}</th>
							<th>{t('admin.sharing.audit.col_target')}</th>
						</tr>
					</thead>
					<tbody>
						{#each auditRows as row (row.id)}
							<tr class="shc-row">
								<td class="shc-mono">{row.occurredAt.slice(0, 16)}</td>
								<td>{row.userEmail}</td>
								<td class="shc-mono">{row.action}</td>
								<td class="shc-mono">{row.targetType ?? ''} {row.targetId ?? ''}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</Card>
			{#if auditHasMore}
				<div class="shc-load-more">
					<Button variant="ghost" onclick={() => loadAudit(auditOffset, auditSelectedUser?.id ?? null)} disabled={auditLoading}>
						{#if auditLoading}<Spinner />{/if}
						{t('admin.sharing.audit.load_more')}
					</Button>
				</div>
			{/if}
		{/if}
	{/if}
</div>

<Dialog open={deleteTarget !== null} title={t('admin.sharing.delete_confirm_title')} onClose={cancelDeleteDefault}>
	{#if deleteTarget}
		<div class="shc-delete-confirm">
			<p>
				{t('admin.sharing.delete_confirm_body', {
					scope: scopeLabel(deleteTarget.row),
					audience: audienceLabel(deleteTarget.row),
					level: t(`sharing.level.${deleteTarget.row.level}`),
					id: String(deleteTarget.row.id)
				})}
			</p>
			{#if deleteTarget.fallback === undefined && !deleteError}
				<p role="status">{t('common.loading')}</p>
			{:else if deleteTarget.fallback !== undefined && (deleteTarget.row.ownerScope === 'org' || deleteTarget.row.ownerScope === 'user')}
				<p>{t('admin.sharing.fallback', { fallback: fallbackLabel(deleteTarget.fallback) })}</p>
			{/if}
			{#if deleteTarget.userEmail}
				<p class="shc-muted">{t('admin.sharing.delete_confirm_user_note', { email: deleteTarget.userEmail })}</p>
			{/if}
			{#if deleteTarget.row.level === 'none' || deleteTarget.row.level === 'freebusy'}
				<p class="shc-warning" role="status">
					{t('admin.sharing.delete_confirm_broaden', { level: t(`sharing.level.${deleteTarget.row.level}`) })}
				</p>
			{/if}
			{#if deleteError}
				<p class="shc-error" role="alert">{deleteError}</p>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" disabled={deleteBusy} onclick={cancelDeleteDefault}>{t('common.cancel')}</Button>
		<Button variant="danger" disabled={deleteBusy || deleteTarget?.fallback === undefined} onclick={confirmDeleteDefault}>
			{#if deleteBusy}<Spinner size={16} />{/if}
			{t('admin.sharing.delete_confirm_action')}
		</Button>
	{/snippet}
</Dialog>

{#if canManage}
	<SharingDefaultEditor
		open={editorOpen}
		lockUser={editorLockUser}
		onSubmit={handleSubmit}
		oncancel={() => (editorOpen = false)}
	/>
{/if}

<style>
	.shc-page {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		padding: var(--space-6);
		max-width: 900px;
	}
	.shc-header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: var(--space-4);
	}
	.shc-title {
		font-size: var(--text-xl);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
		margin: 0;
	}
	.shc-subtitle {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: var(--space-1) 0 0;
	}
	.shc-hint {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: 0;
	}
	.shc-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 0;
	}
	.shc-error-row {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.shc-error-row .shc-error {
		flex: 1;
		min-width: 0;
	}
	.shc-filter-chip {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		margin-top: var(--space-2);
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		font-size: var(--text-sm);
	}
	.shc-audit-hint {
		margin-top: var(--space-2);
	}
	.shc-inline-status {
		padding-top: var(--space-2);
	}
	.shc-delete-confirm {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		font-size: var(--text-sm);
	}
	.shc-delete-confirm p {
		margin: 0;
	}
	.shc-warning {
		font-size: var(--text-sm);
		color: var(--warning-fg);
		background: var(--warning-bg);
		padding: var(--space-2);
		border-radius: var(--radius-sm);
	}
	.shc-loading {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-6);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.shc-empty {
		display: flex;
		flex-direction: column;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-8);
		text-align: center;
	}
	.shc-empty__title {
		font-size: var(--text-base);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin: 0;
	}
	.shc-empty__body {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
	}
	.shc-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.shc-table th {
		text-align: left;
		padding: var(--space-2) var(--space-3);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
		border-bottom: 1px solid var(--border-default);
		white-space: nowrap;
	}
	.shc-th-actions {
		width: 60px;
	}
	.shc-row td {
		padding: var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
		vertical-align: middle;
	}
	.shc-row:last-child td {
		border-bottom: none;
	}
	.shc-td-actions {
		text-align: right;
	}
	.shc-icon-btn {
		display: inline-flex;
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
	.shc-icon-btn:hover {
		background: var(--surface-hover);
		color: var(--text-primary);
	}
	.shc-icon-btn--danger:hover {
		background: var(--danger-bg);
		color: var(--danger-fg);
	}
	.shc-mono {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.shc-search {
		display: flex;
		gap: var(--space-2);
		align-items: flex-end;
	}
	.shc-user-results {
		list-style: none;
		margin: var(--space-2) 0 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.shc-user-result {
		display: flex;
		justify-content: space-between;
		width: 100%;
		min-height: 44px;
		align-items: center;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: transparent;
		cursor: pointer;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.shc-user-result:hover {
		background: var(--surface-hover);
	}
	.shc-user-name {
		color: var(--text-caption);
	}
	.shc-oversight {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.shc-oversight__head {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	.shc-section {
		margin: 0;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}
	.shc-muted {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.shc-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.shc-list-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.shc-audit-empty {
		padding: var(--space-6);
		text-align: center;
	}
	.shc-load-more {
		display: flex;
		justify-content: center;
		padding-top: var(--space-2);
	}
</style>
