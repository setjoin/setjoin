<svelte:options runes={true} />

<script lang="ts">
    import { onMount } from 'svelte';
    import {
        adminDeptTree,
        adminDeptCreate,
        adminDeptUpdate,
        adminDeptDelete,
        adminDeptAssignUser,
        adminUserList,
        type TreeNode,
        type AdminUser
    } from '$lib/admin/client';
    import { parseError } from '$lib/errors';
    import { t } from '$lib/i18n';
    import { adminPermissions, hasPermission } from '$lib/stores/auth';
    import { Card, Badge, Button, Input, Dialog, EmptyState, showToast } from '$lib/components/ui';

    const canWrite = $derived(hasPermission($adminPermissions, 'users.create'));
    const USER_PAGE_SIZE = 100;

    type AssignmentPhase = 'idle' | 'pending' | 'saved' | 'error';
    interface AssignmentReceipt {
        phase: AssignmentPhase;
        target: number | null;
        message: string;
        requestId: number;
    }
    type UserLoadMode = 'replace' | 'refresh';

    let tree = $state<TreeNode[]>([]);
    let users = $state<AdminUser[]>([]);
    let loading = $state(true);
    let error = $state('');
    let usersLoadError = $state('');
    let usersRefreshError = $state('');
    let usersLoading = $state(true);
    let userQuery = $state('');
    let appliedUserQuery = $state('');
    let userOffset = $state(0);
    let hasMoreUsers = $state(false);
    let usersRequestId = 0;
    let assignmentRequestId = 0;
    let lastAttemptQuery = '';
    let lastAttemptOffset = 0;
    let assignmentStates = $state<Record<number, AssignmentReceipt>>({});

    let showCreate = $state(false);
    let createParentId = $state<number | null>(null);
    let createName = $state('');
    let createLdapOu = $state('');

    let editingId = $state<number | null>(null);
    let editName = $state('');
    let editLdapOu = $state('');

    let showDeleteConfirm = $state(false);
    let deleteTargetId = $state<number | null>(null);

    onMount(() => {
        void refreshTree();
        void loadUsers('', 0);
        return () => {
            usersRequestId += 1;
            assignmentStates = {};
        };
    });

    async function refreshTree() {
        try { tree = await adminDeptTree(); }
        catch (e) { error = parseError(e).message; }
        finally { loading = false; }
    }

    async function loadUsers(query: string, offset: number, mode: UserLoadMode = 'replace') {
        const requestId = ++usersRequestId;
        if (mode === 'replace') assignmentStates = {};
        lastAttemptQuery = query;
        lastAttemptOffset = offset;
        usersLoadError = '';
        usersRefreshError = '';
        usersLoading = true;
        try {
            const list = await adminUserList(query || undefined, USER_PAGE_SIZE, offset);
            if (requestId !== usersRequestId) return false;
            if (mode === 'refresh') {
                for (const u of list) {
                    const current = assignmentStates[u.id];
                    if (current?.phase === 'saved' && current.target !== (u.departmentId ?? null)) {
                        setAssignmentReceipt(u.id, { ...current, phase: 'error', message: t('admin.membership_review.needs_review') });
                    }
                }
            }
            users = list;
            appliedUserQuery = query;
            userOffset = offset;
            hasMoreUsers = list.length === USER_PAGE_SIZE && offset < 1_000_000;
            return true;
        } catch (e) {
            if (requestId !== usersRequestId) return false;
            const code = (e as { status?: number } | null)?.status;
            if (code === 401 || code === 403) {
                users = [];
                assignmentStates = {};
                hasMoreUsers = false;
                userOffset = 0;
            }
            if (mode === 'replace') usersLoadError = parseError(e).message;
            else usersRefreshError = parseError(e).message;
            return false;
        } finally {
            if (requestId === usersRequestId) usersLoading = false;
        }
    }

    async function searchUsers() {
        await loadUsers(userQuery.trim(), 0);
    }

    async function previousUsers() {
        if (userOffset === 0) return;
        await loadUsers(appliedUserQuery, Math.max(0, userOffset - USER_PAGE_SIZE));
    }

    async function nextUsers() {
        if (!hasMoreUsers) return;
        await loadUsers(appliedUserQuery, userOffset + USER_PAGE_SIZE);
    }

    async function retryUsers() {
        await loadUsers(lastAttemptQuery, lastAttemptOffset);
    }

    const assigning = $derived(Object.values(assignmentStates).some((item) => item.phase === 'pending'));
    const usersRangeLabel = $derived.by(() => {
        if (users.length === 0) return '0';
        return `${userOffset + 1}–${userOffset + users.length}`;
    });

    async function createDept() {
        if (!createName.trim()) return;
        try {
            await adminDeptCreate({ name: createName.trim(), parentId: createParentId, ldapOu: createLdapOu.trim() || createName.trim() });
            showCreate = false; createName = ''; createLdapOu = ''; createParentId = null;
            await refreshTree();
            showToast('Department created');
        } catch (e) { error = parseError(e).message; }
    }

    async function saveEdit() {
        if (!editingId || !editName.trim()) return;
        try {
            await adminDeptUpdate(editingId, { name: editName.trim(), ldapOu: editLdapOu.trim() });
            editingId = null;
            await refreshTree();
            showToast('Department saved');
        } catch (e) { error = parseError(e).message; }
    }

    async function removeDept(id: number) {
        deleteTargetId = id;
        showDeleteConfirm = true;
    }

    async function doDeleteDept() {
        if (!deleteTargetId) return;
        try {
            await adminDeptDelete(deleteTargetId);
            showDeleteConfirm = false; deleteTargetId = null;
            await refreshTree();
            showToast('Department deleted');
        } catch (e) {
            error = parseError(e).message;
            showDeleteConfirm = false; deleteTargetId = null;
        }
    }

    function setAssignmentReceipt(userId: number, receipt: AssignmentReceipt) {
        assignmentStates = { ...assignmentStates, [userId]: receipt };
    }

    function assignmentSelectValue(u: AdminUser): string | number {
        const receipt = assignmentStates[u.id];
        if (receipt?.phase === 'pending') return receipt.target == null ? '' : receipt.target;
        return u.departmentId == null ? '' : u.departmentId;
    }

    function departmentName(id: number | null | undefined): string {
        if (id == null) return t('admin.membership_review.unassigned');
        return flatList.find((f) => f.node.id === id)?.node.name ?? t('admin.membership_review.unknown');
    }

    function assignmentLabel(u: AdminUser): string {
        return `${t('admin.membership_review.assign_member_label')}: ${u.displayName || u.email} (${departmentName(u.departmentId)})`;
    }

    function clearStaleAssignment(userId: number, requestId: number) {
        if (assignmentStates[userId]?.requestId !== requestId) return;
        setAssignmentReceipt(userId, { phase: 'idle', target: null, message: '', requestId });
    }

    async function assignUser(user: AdminUser, deptId: number | null) {
        const receipt = assignmentStates[user.id];
        if (!canWrite || usersLoading || usersLoadError || usersRefreshError || assigning || receipt?.phase === 'pending') return;
        if ((user.departmentId ?? null) === deptId) return;
        const requestId = ++assignmentRequestId;
        setAssignmentReceipt(user.id, { phase: 'pending', target: deptId, message: '', requestId });
        try {
            await adminDeptAssignUser(user.id, deptId);
            if (!canWrite || assignmentStates[user.id]?.requestId !== requestId) {
                clearStaleAssignment(user.id, requestId);
                return;
            }
            const targetPath = deptId == null
                ? t('admin.membership_review.unassigned')
                : flatList.find((f) => f.node.id === deptId)?.node.path ?? t('admin.membership_review.unknown');
            users = users.map((item) => item.id === user.id ? { ...item, departmentId: deptId } : item);
            setAssignmentReceipt(user.id, {
                phase: 'saved',
                target: deptId,
                message: `${t('admin.membership_review.assign_saved')} ${targetPath}`,
                requestId,
            });
            if (!usersLoading) await loadUsers(appliedUserQuery, userOffset, 'refresh');
        } catch (e) {
            if (!canWrite || assignmentStates[user.id]?.requestId !== requestId) {
                clearStaleAssignment(user.id, requestId);
                return;
            }
            setAssignmentReceipt(user.id, {
                phase: 'error',
                target: deptId,
                message: parseError(e).message,
                requestId,
            });
        }
    }

    function flatDepts(nodes: TreeNode[], depth = 0): Array<{ node: TreeNode; depth: number }> {
        const out: Array<{ node: TreeNode; depth: number }> = [];
        for (const n of nodes) {
            out.push({ node: n, depth });
            if (n.children?.length) out.push(...flatDepts(n.children, depth + 1));
        }
        return out;
    }

    const flatList = $derived(flatDepts(tree));
</script>

<div class="sj-page">
    <header class="sj-page-head">
        <div class="sj-page-head-left">
            <h1>Departments</h1>
        </div>
        <div class="sj-page-head-right">
            <Button variant="primary" size="sm" disabled={!canWrite} onclick={() => { showCreate = true; createParentId = null; }}>New department</Button>
        </div>
    </header>

    {#if error}<div class="sj-alert-danger">{error}</div>{/if}

    {#if loading}
        <EmptyState title="Loading…" />
    {:else}
        <Card title="Departments" flush={true}>
            {#snippet children()}
                <table class="sj-table">
                    <thead>
                        <tr><th>Name</th><th>Path</th><th>LDAP OU</th><th>Users</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                        {#each flatList as { node, depth } (node.id)}
                            <tr>
                                <td style="padding-left: {depth * 24 + 12}px">{node.name}</td>
                                <td class="sj-mono">{node.path}</td>
                                <td>{node.ldapOu}</td>
                                <td><Badge variant="info" count={node.userCount} /></td>
                                <td>
                                    {#if editingId === node.id}
                                        <div class="sj-inline-edit">
                                            <input class="sj-inline-input" bind:value={editName} placeholder="Name" maxlength="128" />
                                            <input class="sj-inline-input" bind:value={editLdapOu} placeholder="LDAP OU" />
                                            <Button variant="primary" size="sm" disabled={!canWrite} onclick={saveEdit}>Save</Button>
                                            <Button variant="ghost" size="sm" onclick={() => editingId = null}>Cancel</Button>
                                        </div>
                                    {:else}
                                        <div class="sj-actions">
                                            <Button variant="ghost" size="sm" disabled={!canWrite} onclick={() => { editingId = node.id; editName = node.name; editLdapOu = node.ldapOu; }}>Edit</Button>
                                            <Button variant="ghost" size="sm" disabled={!canWrite} onclick={() => { showCreate = true; createParentId = node.id; }}>Add sub</Button>
                                            <Button variant="ghost" size="sm" disabled={!canWrite} onclick={() => removeDept(node.id)}>Delete</Button>
                                        </div>
                                    {/if}
                                </td>
                            </tr>
                        {:else}
                            <tr>
                                <td colspan="5">
                                    <EmptyState title="No departments yet." />
                                </td>
                            </tr>
                        {/each}
                    </tbody>
                </table>
            {/snippet}
        </Card>

        <div style="margin-top:var(--space-6)">
        <Card title="Assign users" flush={true}>
            {#snippet children()}
                <div class="sj-directory-toolbar">
                    <div class="sj-directory-search">
                        <Input label={t('admin.membership_review.member_search_label')} value={userQuery}
                            oninput={(e) => userQuery = (e.target as HTMLInputElement).value}
                            placeholder={t('admin.membership_review.member_search_placeholder')} />
                    </div>
                    <div class="sj-directory-actions">
                        <Button variant="primary" size="sm" disabled={assigning || usersLoading} onclick={searchUsers}>{t('admin.membership_review.search')}</Button>
                        <Button variant="ghost" size="sm" disabled={assigning || usersLoading || userOffset === 0} onclick={previousUsers}>{t('admin.membership_review.previous_page')}</Button>
                        <Button variant="ghost" size="sm" disabled={assigning || usersLoading || !hasMoreUsers} onclick={nextUsers}>{t('admin.membership_review.next_page')}</Button>
                    </div>
                </div>
                <div class="sj-directory-meta" aria-live="polite">
                    <span>{t('admin.membership_review.loaded_query')}: {appliedUserQuery || t('admin.membership_review.all_members')}</span>
                    <span>{t('admin.membership_review.loaded_range')}: {usersRangeLabel}</span>
                </div>
                {#if usersLoadError}
                    <div class="sj-field-error" role="alert">{usersLoadError}</div>
                    <div class="sj-directory-actions">
                        <Button variant="ghost" size="sm" disabled={assigning || usersLoading} onclick={retryUsers}>{t('admin.membership_review.retry')}</Button>
                    </div>
                {/if}
                {#if usersRefreshError}
                    <div class="sj-field-error" role="alert">{usersRefreshError}</div>
                    <Button variant="ghost" size="sm" disabled={assigning || usersLoading} onclick={retryUsers}>{t('admin.membership_review.retry')}</Button>
                {/if}
                <table class="sj-table sj-members-table">
                    <thead>
                        <tr><th>User</th><th>Current department</th><th>Assign to</th></tr>
                    </thead>
                    <tbody>
                        {#if usersLoading && users.length === 0}
                            <tr>
                                <td colspan="3"><span role="status">{t('admin.membership_review.members_loading')}</span></td>
                            </tr>
                        {:else if users.length === 0 && usersLoadError}
                            <tr>
                                <td colspan="3">{t('admin.membership_review.members_load_failed')}</td>
                            </tr>
                        {:else if users.length === 0}
                            <tr>
                                <td colspan="3"><EmptyState title={t('admin.membership_review.no_members')} /></td>
                            </tr>
                        {:else}
                            {#each users as u (u.id)}
                                {@const receipt = assignmentStates[u.id]}
                                {@const pending = receipt?.phase === 'pending'}
                                <tr>
                                    <td class="sj-user-name">{u.displayName || u.email}</td>
                                    <td>{departmentName(u.departmentId)}</td>
                                    <td>
                                        <select class="sj-select" value={assignmentSelectValue(u)}
                                            disabled={!canWrite || usersLoading || !!usersLoadError || !!usersRefreshError || assigning}
                                            aria-label={assignmentLabel(u)}
                                            aria-busy={pending}
                                            onchange={(e) => assignUser(u, e.currentTarget.value ? Number(e.currentTarget.value) : null)}>
                                            <option value="">— None —</option>
                                            {#each flatList as { node } (node.id)}
                                                <option value={node.id}>{node.path}</option>
                                            {/each}
                                        </select>
                                        {#if receipt && receipt.phase !== 'idle'}
                                            <span class="sj-assignment-status" class:sj-assignment-error={receipt.phase === 'error'} role="status" aria-live="polite">
                                                {receipt.phase === 'pending' ? t('admin.membership_review.assigning') : receipt.message}
                                            </span>
                                        {/if}
                                    </td>
                                </tr>
                            {/each}
                        {/if}
                    </tbody>
                </table>
            {/snippet}
        </Card>
        </div>
    {/if}

    {#if showCreate}
    <Dialog open={showCreate} title="Create department" onClose={() => showCreate = false}>
        {#snippet children()}
            <div class="sj-form">
                <Input label="Department name" value={createName}
                    oninput={(e) => createName = (e.target as HTMLInputElement).value}
                    placeholder="Name" maxlength={128} required={true} />
                <Input label="LDAP OU" value={createLdapOu}
                    oninput={(e) => createLdapOu = (e.target as HTMLInputElement).value}
                    placeholder="LDAP OU (optional)" />
                <div class="form-group">
                    <label for="create-parent">Parent department</label>
                    <select id="create-parent" class="sj-select" bind:value={createParentId}>
                        <option value={null}>No parent (top level)</option>
                        {#each flatList as { node } (node.id)}
                            <option value={node.id}>{node.path}</option>
                        {/each}
                    </select>
                </div>
            </div>
        {/snippet}
        {#snippet footer()}
            <Button variant="primary" disabled={!canWrite} onclick={createDept}>Create</Button>
            <Button variant="ghost" onclick={() => showCreate = false}>Cancel</Button>
        {/snippet}
    </Dialog>
    {/if}

    {#if showDeleteConfirm}
    <Dialog open={showDeleteConfirm} title="Delete department" onClose={() => { showDeleteConfirm = false; deleteTargetId = null; }}>
        {#snippet children()}
            <p>Delete this department? It must be empty.</p>
        {/snippet}
        {#snippet footer()}
            <Button variant="danger" disabled={!canWrite} onclick={doDeleteDept}>Delete</Button>
            <Button variant="ghost" onclick={() => { showDeleteConfirm = false; deleteTargetId = null; }}>Cancel</Button>
        {/snippet}
    </Dialog>
    {/if}
</div>

<style>
    .sj-page { max-width: 980px; }
    .sj-page-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
    .sj-page-head-left { flex: 1 1 260px; min-width: 0; }
    .sj-page-head-left h1 { margin: 0; font-size: clamp(20px, 16px + 1.2vw, 24px); font-weight: 600; letter-spacing: var(--tracking-display); color: var(--text-primary); }
    .sj-page-head-right { display: flex; gap: 8px; align-items: center; }
    .sj-alert-danger { padding: 8px 12px; border-radius: var(--radius-sm); margin-bottom: 12px; font-size: var(--text-sm); background: var(--danger-bg); color: var(--danger-fg); border: 1px solid var(--danger-fg); }
    .sj-table { width: 100%; border-collapse: collapse; font-size: var(--text-sm); }
    .sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-secondary); font-weight: 600; border-bottom: 1px solid var(--border-default); white-space: nowrap; }
    .sj-table td { padding: 8px 12px; border-bottom: 1px solid var(--border-subtle); }
    .sj-mono { font-family: var(--font-mono); font-size: var(--text-xs); }
    .sj-actions { display: flex; gap: 2px; }
    .sj-inline-edit { display: flex; gap: 4px; align-items: center; }
    .sj-inline-input { width: 110px; height: var(--control-height-sm); padding: 0 8px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font-size: var(--text-xs); }
    .sj-inline-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
    .sj-user-name { font-weight: 500; }
    .sj-members-table td, .sj-directory-meta { overflow-wrap: anywhere; }
    .sj-members-table .sj-select { max-width: 100%; }
    .sj-form { display: flex; flex-direction: column; gap: 12px; }
    .sj-field-error { color: var(--danger-fg); font-size: var(--text-xs); margin: 0 0 8px; }
    .sj-select { width: 100%; height: var(--control-height); padding: 0 10px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font: var(--font-sans); font-size: var(--text-sm); }
    .sj-select:focus-visible { outline: none; box-shadow: var(--focus-ring); }
    .form-group label { display: block; font-size: var(--text-sm); font-weight: 500; margin-bottom: 4px; color: var(--text-primary); }
    .sj-directory-toolbar { display: flex; align-items: flex-end; gap: var(--space-2); flex-wrap: wrap; padding: var(--space-3); border-bottom: 1px solid var(--border); }
    .sj-directory-search { flex: 1 1 12rem; min-width: 0; }
    .sj-directory-actions { display: flex; align-items: center; gap: var(--space-1); flex-wrap: wrap; }
    .sj-directory-meta { display: flex; gap: var(--space-2); flex-wrap: wrap; padding: var(--space-2) var(--space-3); color: var(--text-secondary); font-size: var(--text-xs); }
    .sj-assignment-status { display: block; margin-top: var(--space-1); color: var(--text-secondary); font-size: var(--text-xs); }
    .sj-assignment-error { color: var(--danger-fg); }

    @media (max-width: 480px) {
        .sj-members-table thead { display: none; }
        .sj-members-table, .sj-members-table tbody, .sj-members-table tr, .sj-members-table td { display: block; width: 100%; }
        .sj-members-table tr { padding: var(--space-2); border-bottom: 1px solid var(--border); }
        .sj-members-table td { padding: var(--space-1) 0; border-bottom: none; }
    }
</style>
