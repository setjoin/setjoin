<svelte:options runes={true} />

<script lang='ts'>
  import { onMount } from 'svelte';
  import { t } from '$lib/i18n';
  import { adminMailboxCreateFolder, adminMailboxDeleteFolder, adminMailboxFolders, type AdminFolder, type AdminMailbox } from '$lib/admin/client';
  import { getUnavailableStatus } from '$lib/admin/unavailable';
  import { Badge, Button, Dialog, Input } from '$lib/components/ui';
  import type { MailScope } from '../mailScope';

  type Props = { scope: MailScope; mailbox: AdminMailbox; onClose: () => void; onRefresh: () => Promise<void> };
  type LoadState = 'loading' | 'ready' | 'error' | 'hidden';

  let { scope, mailbox, onClose, onRefresh }: Props = $props();
  const canWrite = $derived(scope.can('users.create'));
  const uid = $props.id();
  const nameId = `${uid}-folder-name`;
  const abort = new AbortController();
  let mounted = false;
  let readSeq = 0;
  let hidden = $state(false);
  let loadState = $state<LoadState>('loading');
  let folders = $state<AdminFolder[]>([]);
  let name = $state('');
  let busy = $state(false);
  let reading = $state(false);
  let notice = $state('');
  let inputError = $state('');
  let deleteTarget = $state<AdminFolder | null>(null);

  onMount(() => {
    mounted = true;
    const onAbort = () => abort.abort();
    if (scope.signal.aborted) abort.abort(); else scope.signal.addEventListener('abort', onAbort, { once: true });
    if (!abort.signal.aborted) void loadFolders();
    return () => { mounted = false; abort.abort(); scope.signal.removeEventListener('abort', onAbort); };
  });

  // The guarded client validates IDs, mailbox ownership, counts and role,
  // including the empty-string role used for user-created folders.
  function isCurrent(): boolean { return mounted && !abort.signal.aborted && scope.stillCurrent(); }
  function request() { return { signal: abort.signal, stillCurrent: isCurrent }; }
  function deny() {
    hidden = true; loadState = 'hidden'; folders = []; deleteTarget = null; name = ''; notice = ''; inputError = ''; busy = false; reading = false;
    abort.abort(); scope.deny();
  }
  function denied(error: unknown): boolean { const status = getUnavailableStatus(error); if (status === 401 || status === 403) { deny(); return true; } return false; }
  async function loadFolders() {
    if (!isCurrent() || reading) return;
    reading = true; const seq = ++readSeq; loadState = 'loading'; folders = []; deleteTarget = null;
    try {
      const rows = await adminMailboxFolders(mailbox.id, request());
      if (seq !== readSeq || !isCurrent()) return;
      folders = rows; loadState = 'ready';
    } catch (error) {
      if (seq !== readSeq || !isCurrent()) return;
      if (denied(error)) return;
      folders = []; loadState = 'error';
    } finally { if (seq === readSeq && isCurrent()) reading = false; }
  }
  async function refreshAll() {
    if (!isCurrent()) return;
    await loadFolders();
    if (!isCurrent()) return;
    await onRefresh();
  }
  function dismiss() { if (busy) return; hidden = true; loadState = 'hidden'; folders = []; deleteTarget = null; abort.abort(); onClose(); }
  function cancelDelete() { if (!busy) deleteTarget = null; }
  function retry() { if (!isCurrent() || busy || reading) return; notice = ''; void loadFolders(); }
  function askDelete(folder: AdminFolder) { if (busy || reading || !scope.can('users.create') || !isCurrent()) return; notice = ''; inputError = ''; deleteTarget = folder; }
  async function addFolder() {
    if (!isCurrent() || busy || reading || !scope.can('users.create')) return;
    const clean = name.trim();
    if (!clean) { inputError = t('admin.folders.nameError'); return; }
    inputError = ''; notice = ''; busy = true;
    try {
      await adminMailboxCreateFolder(mailbox.id, { name: clean }, request());
      if (!isCurrent()) return;
      name = ''; await refreshAll();
      if (isCurrent()) notice = t('admin.folders.created');
    } catch (error) {
      if (!isCurrent()) return;
      if (denied(error)) return;
      if (getUnavailableStatus(error) === 400) { inputError = t('admin.folders.nameError'); return; }
      name = ''; notice = t('admin.folders.createUnknown'); await refreshAll();
    } finally { if (isCurrent()) busy = false; }
  }
  async function confirmDelete() {
    if (!isCurrent() || busy || reading || !scope.can('users.create') || !deleteTarget) return;
    const target = deleteTarget, expectedPath = target.path;
    busy = true; notice = '';
    try {
      let rows: AdminFolder[];
      try { rows = await adminMailboxFolders(mailbox.id, request()); }
      catch (error) {
        if (!isCurrent()) return;
        if (denied(error)) return;
        folders = []; deleteTarget = null; loadState = 'error'; return;
      }
      if (!isCurrent()) return;
      folders = rows; loadState = 'ready';
      const currentTarget = rows.find((f) => f.id === target.id && f.mailboxId === mailbox.id && f.path === expectedPath && f.role === target.role && f.name === target.name);
      if (!currentTarget) { deleteTarget = null; notice = t('admin.folders.changed'); return; }
      if (!isCurrent() || !scope.can('users.create')) { deleteTarget = null; return; }
      await adminMailboxDeleteFolder(mailbox.id, currentTarget.id, request());
      if (!isCurrent()) return;
      deleteTarget = null; notice = t('admin.folders.accepted'); await refreshAll();
    } catch (error) {
      if (!isCurrent()) return;
      if (denied(error)) return;
      deleteTarget = null; notice = t('admin.folders.deleteUnknown'); await refreshAll();
    } finally { if (isCurrent()) busy = false; }
  }
</script>

{#if !hidden}
  <Dialog open={true} title={t('admin.folders.title')} onClose={busy ? undefined : dismiss}>
    {#snippet children()}
      <p class='sj-folder-mailbox'>{mailbox.email} · #{mailbox.id}</p>
      {#if notice}<p class='sj-folder-notice' role='status'>{notice}</p>{/if}
      {#if inputError}<p class='sj-folder-error' role='alert'>{inputError}</p>{/if}
      {#if loadState === 'loading'}
        <p class='sj-folder-status' role='status'>{t('admin.folders.loading')}</p>
      {:else if loadState === 'error'}
        <p class='sj-folder-error' role='alert'>{t('admin.folders.loadError')}</p>
        <div class='sj-folder-touch'><Button variant='ghost' size='sm' onclick={retry} disabled={busy || reading}>{t('admin.folders.retry')}</Button></div>
      {:else if loadState === 'ready'}
        {#if !canWrite}<p class='sj-folder-hint'>{t('admin.folders.readOnly')}</p>{/if}
        {#if folders.length === 0}
          <p class='sj-folder-hint'>{t('admin.folders.empty')}</p>
        {:else}
          <ul class='sj-folder-list'>
            {#each folders as f (f.id)}
              <li class='sj-folder-row'>
                <span class='sj-folder-path'>{f.path}</span>{#if f.role}<Badge variant='info' label={f.role} />{/if}<span class='sj-folder-count'>{f.totalCount} {t('admin.folders.messages')} · {f.unreadCount} {t('admin.folders.unread')}</span>
                <div class='sj-folder-touch'><Button variant='ghost' size='sm' aria-label={`${t('admin.folders.delete')} ${f.path}`} onclick={() => askDelete(f)} disabled={busy || reading || !canWrite}>{t('admin.folders.delete')}</Button></div>
              </li>
            {/each}
          </ul>
        {/if}
        <div class='sj-folder-add'>
          <label class='sj-folder-label' for={nameId}>{t('admin.folders.name')}</label>
          <div class='sj-folder-add-row'>
            <Input id={nameId} aria-label={t('admin.folders.name')} value={name} oninput={(e) => (name = (e.target as HTMLInputElement).value)} placeholder={t('admin.folders.name')} disabled={busy || reading || !canWrite} onkeydown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void addFolder(); } }} />
            <div class='sj-folder-touch'><Button variant='primary' size='sm' onclick={() => void addFolder()} disabled={busy || reading || !canWrite}>{t('admin.folders.add')}</Button></div>
          </div>
        </div>
      {/if}
    {/snippet}
    {#snippet footer()}
      <div class='sj-folder-footer'><Button variant='ghost' onclick={dismiss} disabled={busy}>{t('admin.folders.close')}</Button></div>
    {/snippet}
  </Dialog>
  {#if deleteTarget}
    {@const removing = deleteTarget}
    <Dialog open={true} title={t('admin.folders.deleteFolder')} onClose={busy ? undefined : cancelDelete}>
      {#snippet children()}
        <p>{t('admin.folders.deletePath')}: <strong>{removing.path}</strong></p>
        <p>{t('admin.folders.deleteMailbox')}: <strong>{mailbox.email} (#{mailbox.id})</strong></p>
        {#if removing.role}<p>{t('admin.folders.deleteRole')}: <strong>{removing.role}</strong></p>{/if}
        <p>{t('admin.folders.deleteCascade')}</p>
        <p>{t('admin.folders.deleteMemberships')}</p>
      {/snippet}
      {#snippet footer()}
        <div class='sj-folder-footer'>
          <Button variant='ghost' onclick={cancelDelete} disabled={busy}>{t('admin.folders.cancel')}</Button>
          <div class='sj-folder-touch'><Button variant='danger' onclick={() => void confirmDelete()} disabled={busy || reading || !canWrite}>{t('admin.folders.deleteFolder')}</Button></div>
        </div>
      {/snippet}
    </Dialog>
  {/if}
{/if}

<style>
  .sj-folder-mailbox, .sj-folder-hint, .sj-folder-count { margin: 0 0 var(--space-2); color: var(--text-secondary); }
  .sj-folder-notice, .sj-folder-error, .sj-folder-status { margin: 0 0 var(--space-2); }
  .sj-folder-error { color: var(--danger-fg); }
  .sj-folder-list { list-style: none; margin: 0 0 var(--space-3); padding: 0; display: grid; gap: var(--space-2); }
  .sj-folder-row { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); padding: var(--space-2) 0; border-bottom: 1px solid var(--border-default); }
  .sj-folder-path { flex: 1 1 20ch; min-width: 0; overflow-wrap: anywhere; }
  .sj-folder-add { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-1); }
  .sj-folder-add-row, .sj-folder-footer { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
  .sj-folder-footer { justify-content: flex-end; }
  .sj-folder-footer :global(button) { min-height: var(--touch-target-min); }
  .sj-folder-touch { display: inline-flex; min-height: var(--touch-target-min); }
  .sj-folder-touch :global(button) { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
  .sj-folder-add-row :global(input) { flex: 1 1 20ch; min-height: var(--touch-target-min); }
</style>
