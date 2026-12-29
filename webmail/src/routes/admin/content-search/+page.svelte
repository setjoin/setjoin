<svelte:options runes={true} />

<script lang='ts'>
  import { onMount, tick } from 'svelte';
  import { derived } from 'svelte/store';
  import { SvelteSet } from 'svelte/reactivity';
  import { Input, Button, Dialog } from '$lib/components/ui';
  import EvidenceRows from '../EvidenceRows.svelte';
  import { adminFetch } from '$lib/admin/client';
  import { adminConsoles, adminPermissions, authGeneration, authenticated, impersonating, user, hasPermission } from '$lib/stores/auth';
  import { t } from '$lib/i18n';
  import { readPurge, readSearch, statusOf, type Criteria, type MailRow } from '../evidenceRows';

  type ResultState = 'idle' | 'pending' | 'ready' | 'failed' | 'refreshing' | 'unverified';
  type ActionState = 'confirm' | 'submitting' | 'failed' | 'checking' | 'reconciled' | 'committed' | 'refresh_failed';
  type Receipt = { deleted: number; held: number; notFound: number };
  type Reconcile = { visible: number; unknown: number };
  type Scope = { key: string; canAccess: boolean; generation: number; login: string };
  type Snapshot = { rows: MailRow[]; ids: number[]; criteria: Criteria; login: string; generation: number; scopeKey: string };

  let keywords = $state(''); let fromAddr = $state(''); let dateFrom = $state(''); let dateTo = $state('');
  let rows = $state<MailRow[]>([]);
  const selected = new SvelteSet<number>();
  let applied = $state<Criteria | null>(null); let resultState = $state<ResultState>('idle'); let searching = $state(false);
  let alertMessage = $state(''); let canUse = $state(false); let authorityLost = $state(false);
  let dialogOpen = $state(false); let actionState = $state<ActionState>('confirm'); let snapshot = $state<Snapshot | null>(null);
  let dialogReason = $state(''); let failureNotice = $state(''); let receipt = $state<Receipt | null>(null);
  let reconcile = $state<Reconcile | null>(null); let filtersEl = $state<HTMLDivElement | null>(null); let deleteEl = $state<HTMLDivElement | null>(null);
  let epoch = 0; let destroyed = false; let searchLock = false; let actionLock = $state(false); let checkLock = $state(false);
  let currentScope: Scope = { key: '', canAccess: false, generation: 0, login: '' };
  let canInteract = $derived(canUse && !authorityLost);
  let activeRequest: AbortController | undefined;
  let reconciliationFailed = $state(false);
  const changed = $derived(!!applied && (
    keywords.trim() !== applied.keywords || fromAddr.trim() !== (applied.fromAddr ?? '') ||
    dateFrom !== (applied.dateFrom ?? '') || dateTo !== (applied.dateTo ?? '')
  ));

  function beginRequest() {
    activeRequest?.abort();
    activeRequest = new AbortController();
    return activeRequest.signal;
  }

  function updateFilter() {
    selected.clear();
  }
  let reasonValid = $derived([...dialogReason.trim()].length >= 10);

  function clearDialog() {
    dialogOpen = false; snapshot = null; dialogReason = ''; failureNotice = ''; reconciliationFailed = false; receipt = null; reconcile = null;
    actionState = 'confirm'; actionLock = false; checkLock = false;
  }
  function clearResults() { rows = []; selected.clear(); applied = null; clearDialog(); }
  function clearSensitive(clearDraft: boolean) {
    epoch++; activeRequest?.abort(); clearResults(); alertMessage = ''; searching = false; searchLock = false; actionLock = false; checkLock = false; resultState = 'idle';
    if (clearDraft) { keywords = ''; fromAddr = ''; dateFrom = ''; dateTo = ''; }
  }
  function loseAuthority() { authorityLost = true; clearSensitive(true); }
  function isCurrent(token: number, scope: Scope): boolean { return !destroyed && token === epoch && currentScope.key === scope.key && currentScope.canAccess && !authorityLost; }

  onMount(() => {
    const unsubscribe = derived(
      [adminConsoles, adminPermissions, authGeneration, authenticated, impersonating, user],
      ([consoles, permissions, generation, signedIn, imp, currentUser]) => {
        const canAccess = signedIn && !!currentUser && consoles.includes('mail') && hasPermission(permissions, 'compliance.write');
        const login = currentUser?.email ?? '';
        const key = JSON.stringify([generation, currentUser?.userId, login, imp, canAccess]);
        return { key, canAccess, generation, login };
      }
    ).subscribe((next) => {
      if (destroyed || next.key === currentScope.key) return;
      currentScope = next; canUse = next.canAccess; authorityLost = false; clearSensitive(true);
    });
    return () => { destroyed = true; unsubscribe(); clearSensitive(true); };
  });

  function payloadTooLarge(): boolean {
    return snapshot !== null && new TextEncoder().encode(JSON.stringify({ ids: snapshot.ids, reason: dialogReason.trim() })).byteLength > 64 * 1024;
  }
  function canConfirm(): boolean {
    return canInteract && !changed && snapshot !== null && actionState === 'confirm' && !actionLock && reasonValid && snapshot.ids.length >= 1 && snapshot.ids.length <= 500 && !payloadTooLarge();
  }
  function toggleRow(id: number) {
    if (!canInteract || changed || resultState !== 'ready' || dialogOpen) return;
    if (!rows.some(row => row.id === id)) return;
    if (selected.has(id)) selected.delete(id);
    else selected.add(id);
  }

  function selectAll(on: boolean) {
    if (!canInteract || changed || resultState !== 'ready' || dialogOpen) return;
    selected.clear();
    if (on) for (const row of rows) selected.add(row.id);
  }

  async function search() {
    if (!canInteract || dialogOpen || searchLock) return;
    const token = ++epoch; const scope = currentScope;
    const signal = beginRequest();
    const kw = keywords.trim(); const from = fromAddr.trim(); const df = dateFrom.trim(); const dt = dateTo.trim();
    alertMessage = '';
    if (!kw && !from) { clearResults(); resultState = 'idle'; alertMessage = t('admin.content_review.enter_filter'); return; }
    if (df && dt && df > dt) { clearResults(); resultState = 'idle'; alertMessage = t('admin.content_review.date_order'); return; }
    const criteria: Criteria = { keywords: kw };
    if (from) criteria.fromAddr = from; if (df) criteria.dateFrom = df; if (dt) criteria.dateTo = dt;
    searchLock = true; searching = true; clearResults(); resultState = 'pending';
    try {
      const res = await adminFetch('/admin/content-search/search', { signal, stillCurrent: () => isCurrent(token, scope), method: 'POST', body: JSON.stringify(criteria) });
      if (!isCurrent(token, scope)) return;
      if (res.status === 401 || res.status === 403) { loseAuthority(); return; }
      if (res.status !== 200) { publishSearchFailure(token, scope); return; }
      const raw: unknown = await res.json();
      if (!isCurrent(token, scope)) return;
      const nextRows = readSearch(raw);
      if (!isCurrent(token, scope)) return;
      rows = nextRows; applied = criteria; resultState = 'ready';
    } catch (err) {
      if (!isCurrent(token, scope)) return;
      const status = statusOf(err);
      if (status === 401 || status === 403) { loseAuthority(); return; }
      publishSearchFailure(token, scope);
    } finally {
      if (token === epoch) { searching = false; searchLock = false; }
    }
  }
  function publishSearchFailure(token: number, scope: Scope) {
    if (!isCurrent(token, scope)) return;
    clearResults(); resultState = 'failed'; alertMessage = t('admin.content_review.search_failed');
  }
  function adjustSearch() { filtersEl?.querySelector<HTMLInputElement>('input')?.focus(); }
  function openDelete() {
    if (!canInteract || changed || resultState !== 'ready' || selected.size === 0 || !applied) return;
    const chosen = rows.filter((r) => selected.has(r.id));
    if (chosen.length === 0 || chosen.length !== selected.size) return;
    snapshot = { rows: chosen, ids: chosen.map((r) => r.id), criteria: { ...applied }, login: currentScope.login, generation: currentScope.generation, scopeKey: currentScope.key };
    dialogReason = ''; failureNotice = ''; reconciliationFailed = false; receipt = null; reconcile = null;
    actionState = 'confirm'; actionLock = false; checkLock = false; dialogOpen = true;
  }
  async function closeDialogAndFocus(clearSelection: boolean, toTrigger: boolean) {
    if (clearSelection) selected.clear();
    clearDialog();
    await tick();
    if (toTrigger) {
      const trigger = deleteEl?.querySelector<HTMLButtonElement>('button');
      if (trigger && !trigger.disabled) { trigger.focus(); return; }
    }
    filtersEl?.querySelector<HTMLInputElement>('input')?.focus();
  }
  function requestCloseDialog() {
    if (actionState === 'submitting' || actionState === 'checking') return;
    if (actionState === 'failed' || actionState === 'refresh_failed') {
      rows = []; selected.clear(); applied = null; resultState = 'unverified';
    }
    void closeDialogAndFocus(actionState !== 'confirm', actionState === 'confirm');
  }
  function cancelDialog() {
    if (actionState === 'submitting' || actionState === 'checking') return;
    requestCloseDialog();
  }
  function finishCommitted() { requestCloseDialog(); }
  async function returnToReviewed() { if (actionState !== 'reconciled') return; await closeDialogAndFocus(true, false); }
  function publishPurgeFailure(token: number, scope: Scope, status?: number) {
    if (!isCurrent(token, scope)) return;
    actionState = 'failed'; failureNotice = status && [400, 409, 422, 429].includes(status) ? t('admin.content_review.rejected') : t('admin.content_review.failure_notice'); actionLock = false;
  }
  function publishRefreshFailure(token: number, scope: Scope) {
    if (!isCurrent(token, scope)) return;
    rows = []; selected.clear(); applied = null; resultState = 'unverified';
    if (dialogOpen && receipt) { actionState = 'refresh_failed'; failureNotice = t('admin.content_review.refresh_failed'); }
    else alertMessage = t('admin.content_review.refresh_failed');
  }

  async function confirmDelete() {
    if (!canConfirm() || !snapshot) return;
    const snap = snapshot; const reason = dialogReason.trim();
    if ([...reason].length < 10 || resultState !== 'ready' || !canInteract) return;
    if (snap.scopeKey !== currentScope.key || snap.login !== currentScope.login || snap.generation !== currentScope.generation) return;
    const currentSelected = rows.filter((r) => selected.has(r.id));
    if (currentSelected.length !== snap.rows.length || currentSelected.some((r, i) => r.id !== snap.ids[i])) return;
    if (snap.ids.length < 1 || snap.ids.length > 500) return;
    const body = JSON.stringify({ ids: snap.ids, reason });
    if (new TextEncoder().encode(body).byteLength > 64 * 1024) return;
    actionLock = true; actionState = 'submitting'; failureNotice = '';
    epoch++; const token = epoch; const scope = currentScope;
    try {
      const res = await adminFetch('/admin/content-search/delete', { signal: beginRequest(), stillCurrent: () => isCurrent(token, scope), method: 'POST', body });
      if (!isCurrent(token, scope)) return;
      if (res.status === 401 || res.status === 403) { loseAuthority(); return; }
      if (res.status !== 200) { publishPurgeFailure(token, scope, res.status); return; }
      const raw: unknown = await res.json();
      if (!isCurrent(token, scope)) return;
      const parsed = readPurge(raw, snap.ids.length);
      if (parsed.deleted + parsed.held + parsed.notFound !== snap.ids.length) { publishPurgeFailure(token, scope); return; }
      if (!isCurrent(token, scope)) return;
      receipt = parsed; actionState = 'committed'; actionLock = false;
      selected.clear(); rows = []; applied = null; resultState = 'refreshing';
      await refreshCommitted(snap, scope, token);
    } catch (err) {
      if (!isCurrent(token, scope)) return;
      const status = statusOf(err);
      if (status === 401 || status === 403) { loseAuthority(); return; }
      if (receipt) { publishRefreshFailure(token, scope); return; }
      publishPurgeFailure(token, scope, status);
    } finally {
      if (token === epoch) actionLock = false;
    }
  }
  async function refreshCommitted(snap: Snapshot, scope: Scope, token: number) {
    try {
      const res = await adminFetch('/admin/content-search/search', { signal: beginRequest(), stillCurrent: () => isCurrent(token, scope), method: 'POST', body: JSON.stringify(snap.criteria) });
      if (!isCurrent(token, scope)) return;
      if (res.status === 401 || res.status === 403) { loseAuthority(); return; }
      if (res.status !== 200) { publishRefreshFailure(token, scope); return; }
      const raw: unknown = await res.json();
      if (!isCurrent(token, scope)) return;
      const fresh = readSearch(raw);
      if (!isCurrent(token, scope)) return;
      rows = fresh; applied = { ...snap.criteria }; resultState = 'ready'; alertMessage = '';
    } catch (err) {
      if (!isCurrent(token, scope)) return;
      const status = statusOf(err);
      if (status === 401 || status === 403) { loseAuthority(); return; }
      publishRefreshFailure(token, scope);
    }
  }
  async function checkStatus() {
    if (!snapshot || actionState !== 'failed' || checkLock || actionLock || !canInteract) return;
    const snap = snapshot;
    if (snap.scopeKey !== currentScope.key || snap.login !== currentScope.login || snap.generation !== currentScope.generation) { loseAuthority(); return; }
    epoch++; const token = epoch; const scope = currentScope;
    checkLock = true; reconciliationFailed = false; actionState = 'checking';
    try {
      const res = await adminFetch('/admin/content-search/search', { signal: beginRequest(), stillCurrent: () => isCurrent(token, scope), method: 'POST', body: JSON.stringify(snap.criteria) });
      if (!isCurrent(token, scope)) return;
      if (res.status === 401 || res.status === 403) { loseAuthority(); return; }
      if (res.status !== 200) { actionState = 'failed'; reconciliationFailed = true; return; }
      const raw: unknown = await res.json();
      if (!isCurrent(token, scope)) return;
      const fresh = readSearch(raw);
      if (!isCurrent(token, scope)) return;
      const freshIds = new SvelteSet<number>(fresh.map((r) => r.id));
      const visible = snap.ids.filter((rowId) => freshIds.has(rowId)).length;
      rows = fresh; applied = { ...snap.criteria }; resultState = 'ready'; alertMessage = '';
      reconcile = { visible, unknown: snap.ids.length - visible };
      failureNotice = ''; actionState = 'reconciled';
    } catch (err) {
      if (!isCurrent(token, scope)) return;
      const status = statusOf(err);
      if (status === 401 || status === 403) { loseAuthority(); return; }
      actionState = 'failed'; reconciliationFailed = true;
    } finally {
      if (token === epoch) { checkLock = false; if (actionState === 'checking') actionState = 'failed'; }
    }
  }
</script>

<div class='sj-content-search'>
  {#if !canInteract}<p role='alert'>{t('admin.content_review.denied')}</p>{/if}
  <header class='sj-page-head'><h1>{t('admin.content_review.page_title')}</h1></header>
  {#if alertMessage}<div class='alert alert-danger' role='alert'>{alertMessage}</div>{/if}
  <div class='sj-search-form' bind:this={filtersEl}>
    <Input label={t('admin.content_review.keywords_label')} placeholder={t('admin.content_review.keywords_placeholder')} value={keywords}
      oninput={(e) => { updateFilter(); keywords = (e.target as HTMLInputElement).value; }}
      onkeydown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void search(); } }} />
    <Input label={t('admin.content_review.from_label')} placeholder={t('admin.content_review.from_placeholder')} value={fromAddr}
      oninput={(e) => { updateFilter(); fromAddr = (e.target as HTMLInputElement).value; }} />
    <label class='sj-date-field sj-filter-field' for='content-search-start-date'><span>{t('admin.filter.start_date')}</span><input class='sj-date-input' id='content-search-start-date' type='date' oninput={updateFilter} bind:value={dateFrom} /></label>
    <label class='sj-date-field sj-filter-field' for='content-search-end-date'><span>{t('admin.filter.end_date')}</span><input class='sj-date-input' id='content-search-end-date' type='date' oninput={updateFilter} bind:value={dateTo} /></label>
    <Button variant='primary' onclick={() => void search()} disabled={searching || !canInteract}>{t('admin.content_review.search')}</Button>
  </div>
  {#if resultState === 'pending' || resultState === 'refreshing'}
    <p role='status'>{t('admin.content_review.searching')}</p>
  {:else if resultState === 'unverified' && canInteract && !dialogOpen && !alertMessage}
    <p role='status'>{t('admin.content_review.unverified')}</p>
  {:else if resultState === 'idle' && canInteract}
    <p role='status'>{t('admin.content_review.intro')}</p>
  {/if}
  {#if resultState === 'ready' && applied && canInteract}
    <div class='sj-applied' role='status'>
      <span>{t('admin.content_review.applied_label')}:</span>
      {#if applied.keywords}<span>{t('admin.content_review.applied_keywords')}: {applied.keywords}</span>{/if}
      {#if applied.fromAddr}<span>{t('admin.content_review.applied_from')}: {applied.fromAddr}</span>{/if}
      {#if applied.dateFrom}<span>{t('admin.content_review.applied_from_date')}: {applied.dateFrom}</span>{/if}
      {#if applied.dateTo}<span>{t('admin.content_review.applied_to_date')}: {applied.dateTo}</span>{/if}
    </div>
    {#if changed}<p role='status'>{t('admin.content_review.changed')}</p>{/if}
    <div class='sj-toolbar'>
      <span>{t('admin.content_review.results_count', { count: String(rows.length) })}</span>
      {#if rows.length === 500}<span>{t('admin.content_review.results_capped')}</span>{/if}
      <Button variant='ghost' size='sm' onclick={adjustSearch}>{t('admin.content_review.adjust_search')}</Button>
      <div bind:this={deleteEl}>
        <Button variant='danger' size='sm' onclick={openDelete} disabled={changed || selected.size === 0 || dialogOpen || searching}>
          {t('admin.content_review.delete_selected', { count: String(selected.size) })}
        </Button>
      </div>
    </div>
    {#if rows.length === 0}
      <p role='status'>{t('admin.content_review.zero_state')}</p>
    {:else}
      <EvidenceRows rows={rows} selected={selected} disabled={!canInteract || changed || dialogOpen} toggle={toggleRow} selectAll={selectAll} />
    {/if}
  {/if}

  <Dialog open={dialogOpen} title={t('admin.content_review.dialog_title')} onClose={requestCloseDialog}>
    {#snippet children()}
      {#if receipt}
        <div class='sj-receipt'>
          <p>{receipt.deleted === 1 ? t('admin.content_review.deleted_one', { count: String(receipt.deleted) }) : t('admin.content_review.deleted_many', { count: String(receipt.deleted) })}</p>
          <p>{receipt.held === 1 ? t('admin.content_review.held_one', { count: String(receipt.held) }) : t('admin.content_review.held_many', { count: String(receipt.held) })}</p>
          <p>{receipt.notFound === 1 ? t('admin.content_review.not_found_one', { count: String(receipt.notFound) }) : t('admin.content_review.not_found_many', { count: String(receipt.notFound) })}</p>
        </div>
        {#if failureNotice}<div role='alert'>{failureNotice}</div>{/if}
      {:else if snapshot}
        <p>{t('admin.content_review.confirm_prompt', { count: String(snapshot.ids.length) })}</p>
        <ul class='sj-selected-list'>
          {#each snapshot.rows as row (row.id)}
            <li><span>{row.subject.trim() || t('admin.result_review.untitled')}</span><span>{row.mailbox}</span></li>
          {/each}
        </ul>
        <Input label={t('admin.content_review.reason_label')} placeholder={t('admin.content_review.reason_placeholder')} value={dialogReason}
          readonly={actionState !== 'confirm'} oninput={(e) => { if (actionState === 'confirm') dialogReason = (e.target as HTMLInputElement).value; }} />
        {#if failureNotice}<div role='alert'>{failureNotice}</div>{/if}
        {#if payloadTooLarge()}<div role='alert'>{t('admin.content_review.oversize')}</div>{/if}
        {#if reconciliationFailed}<p role='alert'>{t('admin.content_review.reconcile_failed')}</p>{/if}
        {#if reconcile}
          <div class='sj-reconcile'>
            <p>{t('admin.content_review.reconcile_visible', { count: String(reconcile.visible) })}</p>
            <p>{t('admin.content_review.reconcile_unknown', { count: String(reconcile.unknown) })}</p>
          </div>
        {/if}
      {/if}
    {/snippet}
    {#snippet footer()}
      <div class='sj-review-actions'>
        {#if receipt}
          <Button variant='primary' onclick={finishCommitted}>{t('admin.content_review.done')}</Button>
        {:else if actionState === 'reconciled'}
          <Button variant='primary' onclick={() => void returnToReviewed()}>{t('admin.content_review.return_results')}</Button>
        {:else if actionState === 'failed' || actionState === 'checking'}
          <Button variant='ghost' onclick={() => void checkStatus()} disabled={actionState !== 'failed' || checkLock || actionLock}>{t('admin.content_review.check_status')}</Button>
          <Button variant='danger' onclick={() => void confirmDelete()} disabled={true}>{t('admin.content_review.confirm_delete')}</Button>
          <Button variant='ghost' onclick={cancelDialog} disabled={actionState === 'checking'}>{t('admin.content_review.cancel')}</Button>
        {:else}
          <Button variant='danger' onclick={() => void confirmDelete()} disabled={!canConfirm()}>{t('admin.content_review.confirm_delete')}</Button>
          <Button variant='ghost' onclick={cancelDialog} disabled={actionState === 'submitting'}>{t('admin.content_review.cancel')}</Button>
        {/if}
      </div>
    {/snippet}
  </Dialog>
</div>

<style>
  .sj-content-search { display: grid; min-width: 0; gap: var(--space-4); overflow-wrap: anywhere; }
  .sj-search-form, .sj-toolbar, .sj-applied, .sj-selected-list li {
    display: flex;
    align-items: flex-end;
    gap: var(--space-2);
    flex-wrap: wrap;
    min-width: 0;
  }
  .sj-date-field { display: flex; flex-direction: column; gap: var(--space-1); min-width: 0; }
  .sj-date-field input {
    background: var(--surface-page);
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    padding-inline: var(--space-2);
    min-height: var(--control-height);
    border-radius: var(--radius-sm);
    font: inherit;
  }
  .sj-date-field input:focus-visible { outline: 2px solid var(--accent); outline-offset: var(--space-1); }
  .sj-selected-list { list-style: none; padding: 0; margin: var(--space-2) 0 var(--space-3); overflow-wrap: anywhere; }
  .sj-selected-list li { padding-block: var(--space-2); border-block-end: 1px solid var(--border-default); }
  .sj-receipt p, .sj-reconcile p { margin: var(--space-1) 0; }
  .sj-applied { font-size: var(--text-sm); color: var(--text-secondary); }
  .sj-toolbar { align-items: center; }
  .sj-review-actions { display: flex; justify-content: flex-end; gap: var(--space-2); flex-wrap: wrap; min-width: 0; }
  .sj-review-actions :global(button) { max-width: 100%; white-space: normal; overflow-wrap: anywhere; height: auto; min-height: var(--control-height); }
  .alert-danger { color: var(--danger-fg); }

  @media (max-width: 48rem) {
    .sj-search-form { display: grid; grid-template-columns: minmax(0, 1fr); }
  }

  @media (max-width: 48rem), (pointer: coarse) {
    .sj-search-form :global(input), .sj-search-form :global(button), .sj-toolbar :global(button),
    .sj-review-actions :global(button) { min-height: var(--touch-target-min); }
  }

  @media (forced-colors: active) {
    .sj-date-field input:focus-visible { outline-color: Highlight; }
  }
</style>
