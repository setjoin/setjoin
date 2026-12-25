<svelte:options runes={true} />

<script lang="ts">
    import { onMount } from 'svelte';
    import { t } from '$lib/i18n';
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
    let treeRequestId = 0;
    let assignmentRequestId = 0;
    let lastAttemptQuery = '';
    let lastAttemptOffset = 0;
    let lastAttemptMode: UserLoadMode = 'replace';
    let assignmentStates = $state<Record<number, AssignmentReceipt>>({});

    let showCreate = $state(false);
    let createParentId = $state<number | null>(null);
    let createName = $state('');
    let createLdapOu = $state('');
    let createNameError = $state('');
    let createError = $state('');
    let creating = $state(false);

    let editingId = $state<number | null>(null);
    let editName = $state('');
    let editLdapOu = $state('');
    let editError = $state('');
    let savingEdit = $state(false);
    let editEpoch = 0;

    let showDeleteConfirm = $state(false);
    let deleteTargetId = $state<number | null>(null);
    let deleteError = $state('');
    let deleting = $state(false);

    onMount(() => {
        void refreshTree();
        void loadUsers('', 0);
        return () => {
            usersRequestId += 1;
            treeRequestId += 1;
            assignmentStates = {};
        };
    });

    async function refreshTree() {
        const requestId = ++treeRequestId;
        error = '';
        try {
            const next = await adminDeptTree();
            if (requestId !== treeRequestId) return;
            tree = next;
        } catch (e) {
            if (requestId !== treeRequestId) return;
            error = parseError(e).message;
        } finally {
            if (requestId === treeRequestId) loading = false;
        }
    }

    async function loadUsers(query: string, offset: number, mode: UserLoadMode = 'replace') {
        const requestId = ++usersRequestId;
        if (mode === 'replace') assignmentStates = {};
        lastAttemptQuery = query;
        lastAttemptOffset = offset;
        lastAttemptMode = mode;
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
            const message = parseError(e).message;
            if (code === 401 || code === 403) {
                users = [];
                assignmentStates = {};
                hasMoreUsers = false;
                userOffset = 0;
                usersLoadError = message;
            } else if (mode === 'replace') {
                usersLoadError = message;
            } else {
                usersRefreshError = message;
            }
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
        await loadUsers(lastAttemptQuery, lastAttemptOffset, lastAttemptMode);
    }

    const assigning = $derived(Object.values(assignmentStates).some((item) => item.phase === 'pending'));
    const usersRangeLabel = $derived.by(() => {
        if (users.length === 0) return '0';
        return `${userOffset + 1}–${userOffset + users.length}`;
    });

    function openCreate(parentId: number | null = null) {
        createParentId = parentId;
        createName = '';
        createLdapOu = '';
        createNameError = '';
        createError = '';
        showCreate = true;
    }

    function closeCreate() {
        if (creating) return;
        showCreate = false;
        createNameError = '';
        createError = '';
    }

    async function createDept() {
        if (!canWrite || creating) return;
        const name = createName.trim();
        if (!name) {
            createNameError = t('admin.membership_review.department_name_required');
            createError = '';
            return;
        }
        createNameError = '';
        createError = '';
        creating = true;
        try {
            await adminDeptCreate({ name, parentId: createParentId, ldapOu: createLdapOu.trim() || name });
            showCreate = false; createName = ''; createLdapOu = ''; createParentId = null;
            await refreshTree();
            showToast('Department created');
        } catch (e) {
            createError = parseError(e).message;
        } finally {
            creating = false;
        }
    }

    function startEdit(node: TreeNode) {
        if (savingEdit) return;
        editEpoch += 1;
        editingId = node.id;
        editName = node.name;
        editLdapOu = node.ldapOu;
        editError = '';
    }

    function cancelEdit() {
        if (savingEdit) return;
        editEpoch += 1;
        editingId = null;
        editError = '';
    }

    async function saveEdit() {
        if (!canWrite || !editingId || savingEdit) return;
        const targetId = editingId;
        const epoch = editEpoch;
        const name = editName.trim();
        if (!name) {
            editError = t('admin.membership_review.department_name_required');
            return;
        }
        editError = '';
        savingEdit = true;
        try {
            await adminDeptUpdate(targetId, { name, ldapOu: editLdapOu.trim() });
            if (editingId !== targetId || editEpoch !== epoch) return;
            editingId = null;
            await refreshTree();
            showToast('Department saved');
        } catch (e) {
            if (editingId !== targetId || editEpoch !== epoch) return;
            editError = parseError(e).message;
        } finally {
            savingEdit = false;
        }
    }

    function removeDept(id: number) {
        deleteTargetId = id;
        deleteError = '';
        showDeleteConfirm = true;
    }

    function closeDelete() {
        if (deleting) return;
        showDeleteConfirm = false;
        deleteTargetId = null;
        deleteError = '';
    }

    async function doDeleteDept() {
        if (!canWrite || !deleteTargetId || deleting) return;
        deleting = true;
        deleteError = '';
        try {
            await adminDeptDelete(deleteTargetId);
            showDeleteConfirm = false; deleteTargetId = null;
            await refreshTree();
            showToast('Department deleted');
        } catch (e) {
            deleteError = parseError(e).message;
        } finally {
            deleting = false;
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

    function departmentPath(id: number | null | undefined): string {
        if (id == null) return t('admin.membership_review.unassigned');
        return flatList.find((f) => f.node.id === id)?.node.path ?? t('admin.membership_review.unknown');
    }

    function memberIdentity(u: AdminUser): string {
        if (u.displayName && u.email && u.displayName !== u.email) {
            return `${u.displayName} (${u.email})`;
        }
        return u.displayName || u.email;
    }

    function assignmentLabel(u: AdminUser): string {
        return `${t('admin.membership_review.assign_member_label')}: ${memberIdentity(u)} — ${departmentPath(u.departmentId)}`;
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
    const deleteTargetPath = $derived.by(() => {
        if (deleteTargetId == null) return '';
        return flatList.find((f) => f.node.id === deleteTargetId)?.node.path ?? '';
    });
</script>

<div class="sj-page">
    <header class="sj-page-head">
        <div class="sj-page-head-left">
            <h1>Departments</h1>
        </div>
        <div class="sj-page-head-right">
            <Button variant="primary" size="sm" disabled={!canWrite} onclick={() => openCreate(null)}>New department</Button>
        </div>
    </header>

    {#if error}
        <div class="sj-tree-error">
            <div class="sj-alert-danger" role="alert">{error}</div>
            <div class="sj-directory-actions">
                <Button variant="ghost" size="sm" onclick={() => refreshTree()}>{t('admin.membership_review.retry')}</Button>
            </div>
        </div>
    {/if}

    {#if loading}
        <EmptyState title="Loading…" />
    {:else}
        <Card title="Departments" flush={true}>
            {#snippet children()}
                <!-- Horizontally scrollable table wrapper requires keyboard focusability (DESIGN_PATTERNS.md §2.4). -->
                <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
                <div class="sj-table-scroll" role="region" tabindex="0" aria-label={t('admin.sidebar.departments')}>
                <table class="sj-table">
                    <thead>
                        <tr><th>Name</th><th>Path</th><th>LDAP OU</th><th>Users</th><th>{t('admin.common.actions')}</th></tr>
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
                                            <input class="sj-inline-input" bind:value={editName} placeholder="Name" maxlength="128"
                                                aria-label="Department name" required oninput={() => editError = ''} />
                                            <span class="sj-required-hint">{t('admin.membership_review.required')}</span>
                                            <input class="sj-inline-input" bind:value={editLdapOu} placeholder="LDAP OU" aria-label="LDAP OU" />
                                            <Button variant="primary" size="sm" disabled={!canWrite || savingEdit} onclick={saveEdit}>Save</Button>
                                            <Button variant="ghost" size="sm" disabled={savingEdit} onclick={cancelEdit}>Cancel</Button>
                                            {#if editError}
                                                <span class="sj-assignment-status sj-assignment-error" role="alert">{editError}</span>
                                            {/if}
                                        </div>
                                    {:else}
                                        <div class="sj-actions">
                                            <Button variant="ghost" size="sm" disabled={!canWrite || savingEdit} onclick={() => startEdit(node)}>Edit</Button>
                                            <Button variant="ghost" size="sm" disabled={!canWrite} onclick={() => openCreate(node.id)}>Add sub</Button>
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
                </div>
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
                <!-- Horizontally scrollable table wrapper requires keyboard focusability (DESIGN_PATTERNS.md §2.4). -->
                <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
                <div class="sj-table-scroll" role="region" tabindex="0" aria-label={t('admin.table.assign_users')}>
                <table class="sj-table sj-members-table">
                    <thead>
                        <tr><th>User</th><th>Current department</th><th>{t('admin.table.assign_to')}</th></tr>
                    </thead>
                    <tbody>
                        {#if usersLoading && users.length === 0}
                            <tr>
                                <td colspan="3"><span role="status">{t('admin.membership_review.members_loading')}</span></td>
                            </tr>
                        {:else if users.length === 0 && (usersLoadError || usersRefreshError)}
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
                                    <td class="sj-user-name">
                                        <span>{u.displayName || u.email}</span>
                                        {#if u.displayName && u.email && u.displayName !== u.email}
                                            <span class="sj-user-email">{u.email}</span>
                                        {/if}
                                    </td>
                                    <td class="sj-current-dept">{departmentPath(u.departmentId)}</td>
                                    <td>
                                        <select class="sj-select" value={assignmentSelectValue(u)}
                                            disabled={!canWrite || usersLoading || !!usersLoadError || !!usersRefreshError || (!!error && flatList.length === 0) || assigning}
                                            aria-label={assignmentLabel(u)}
                                            aria-busy={pending}
                                            onchange={(e) => assignUser(u, e.currentTarget.value ? Number(e.currentTarget.value) : null)}>
                                            <option value="">{t('admin.membership_review.unassigned')}</option>
                                            {#each flatList as { node } (node.id)}
                                                <option value={node.id}>{node.path}</option>
                                            {/each}
                                        </select>
                                        {#if receipt && receipt.phase !== 'idle'}
                                            <span class="sj-assignment-status" class:sj-assignment-error={receipt.phase === 'error'} role={receipt.phase === 'error' ? 'alert' : 'status'} aria-live={receipt.phase === 'error' ? 'assertive' : 'polite'}>
                                                {receipt.phase === 'pending' ? t('admin.membership_review.assigning') : receipt.message}
                                            </span>
                                        {/if}
                                    </td>
                                </tr>
                            {/each}
                        {/if}
                    </tbody>
                </table>
                </div>
            {/snippet}
        </Card>
        </div>
    {/if}

    {#if showCreate}
    <Dialog open={showCreate} title="Create department" onClose={closeCreate}>
        {#snippet children()}
            <div class="sj-form">
                <Input label="Department name" value={createName}
                    oninput={(e) => { createName = (e.target as HTMLInputElement).value; createNameError = ''; createError = ''; }}
                    placeholder="Name" maxlength={128} required={true}
                    hint={t('admin.membership_review.required')}
                    error={createNameError} />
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
                {#if createError}
                    <p class="sj-field-error" role="alert">{createError}</p>
                {/if}
            </div>
        {/snippet}
        {#snippet footer()}
            <Button variant="primary" disabled={!canWrite || creating} onclick={createDept}>Create</Button>
            <Button variant="ghost" disabled={creating} onclick={closeCreate}>Cancel</Button>
        {/snippet}
    </Dialog>
    {/if}

    {#if showDeleteConfirm}
    <Dialog open={showDeleteConfirm} title="Delete department" onClose={closeDelete}>
        {#snippet children()}
            <p>Delete {deleteTargetPath}? It must be empty.</p>
            {#if deleteError}
                <p class="sj-field-error" role="alert">{deleteError}</p>
            {/if}
        {/snippet}
        {#snippet footer()}
            <Button variant="danger" disabled={!canWrite || deleting} onclick={doDeleteDept}>Delete</Button>
            <Button variant="ghost" disabled={deleting} onclick={closeDelete}>Cancel</Button>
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
    .sj-table-scroll { overflow-x: auto; max-width: 100%; }
    .sj-table-scroll:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--radius-sm); }
    .sj-table th { text-align: left; padding: 8px 12px; font-size: var(--text-2xs); letter-spacing: var(--tracking-caps); text-transform: uppercase; color: var(--text-caption); font-weight: 600; border-bottom: 1px solid var(--border-default); white-space: nowrap; }
    .sj-table td { padding: 8px 12px; border-bottom: 1px solid var(--border-subtle); }
    .sj-mono { font-family: var(--font-mono); font-size: var(--text-xs); }
    .sj-actions { display: flex; gap: 2px; }
    .sj-inline-edit { display: flex; gap: 4px; align-items: center; flex-wrap: wrap; }
    .sj-inline-input { width: 110px; height: var(--control-height-sm); padding: 0 8px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font-size: var(--text-xs); }
    .sj-inline-input:focus-visible { outline: none; box-shadow: var(--focus-ring); }
    .sj-user-name { font-weight: 500; }
    .sj-user-email { display: block; margin-top: var(--space-0-5); color: var(--text-caption); font-size: var(--text-xs); font-weight: 400; overflow-wrap: anywhere; }
    .sj-required-hint { color: var(--text-caption); font-size: var(--text-xs); }
    .sj-members-table td, .sj-directory-meta { overflow-wrap: anywhere; }
    .sj-members-table .sj-select { max-width: 100%; }
    .sj-form { display: flex; flex-direction: column; gap: 12px; }
    .sj-field-error { color: var(--danger-fg); font-size: var(--text-xs); margin: 0 0 8px; }
    .sj-select { width: 100%; height: var(--control-height); padding: 0 10px; border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font: var(--font-sans); font-size: var(--text-sm); }
    .sj-select:focus-visible { outline: none; box-shadow: var(--focus-ring); }
    .form-group label { display: block; font-size: var(--text-sm); font-weight: 500; margin-bottom: 4px; color: var(--text-primary); }
    .sj-directory-toolbar { display: flex; align-items: flex-end; gap: var(--space-2); flex-wrap: wrap; padding: var(--space-3); border-bottom: 1px solid var(--border-subtle); }
    .sj-directory-search { flex: 1 1 12rem; min-width: 0; }
    .sj-directory-actions { display: flex; align-items: center; gap: var(--space-1); flex-wrap: wrap; }
    .sj-directory-meta { display: flex; gap: var(--space-2); flex-wrap: wrap; padding: var(--space-2) var(--space-3); color: var(--text-secondary); font-size: var(--text-xs); }
    .sj-assignment-status { display: block; margin-top: var(--space-1); color: var(--text-secondary); font-size: var(--text-xs); }
    .sj-assignment-error { color: var(--danger-fg); }

    @media (max-width: 480px) {
        .sj-members-table thead { display: none; }
        .sj-members-table, .sj-members-table tbody, .sj-members-table tr, .sj-members-table td { display: block; width: 100%; }
        .sj-members-table tr { padding: var(--space-2); border-bottom: 1px solid var(--border-subtle); }
        .sj-members-table td { padding: var(--space-1) 0; border-bottom: none; }
    }

    @media (forced-colors: active) {
        .sj-table-scroll:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; box-shadow: none; }
    }
</style>
