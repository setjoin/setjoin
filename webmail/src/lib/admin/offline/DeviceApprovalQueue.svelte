<!--
  DeviceApprovalQueue — pending device approvals only.
  Writes require explicit canWrite and a current verified row.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { tick, onDestroy, untrack } from 'svelte';
  import { t, locale, localeCode } from '$lib/i18n';
  import { Button, Badge, Card, Input, EmptyState, Spinner, Dialog, IconButton, Pagination } from '$lib/components/ui';
  import {
    adminOfflineApproveDevice, adminOfflineDenyDevice, adminOfflineRevokeDevice, adminOfflineWipeDevice,
    type OfflinePendingDevice,
  } from '$lib/admin/client';
  import { Monitor, Smartphone, Trash2, RefreshCw } from 'lucide-svelte';

  type ActionKind = 'approve' | 'deny' | 'revoke' | 'wipe';
  type FailureKind = 'denied' | 'rejected' | 'missing' | 'conflict' | 'unconfirmed';

  let {
    devices, loading, error, pageSize = 25, canWrite = false,
    onRetry: retryRequest, onChanged, onBusyChange, onUnconfirmed, onDenied, isCurrent,
  }: {
    devices: OfflinePendingDevice[]; loading: boolean; error: string; pageSize?: number; canWrite?: boolean;
    onRetry?: () => void; onChanged?: (outcome: string) => void; onBusyChange?: (busy: boolean) => void;
    onUnconfirmed?: (message: string) => void; onDenied?: () => void;
    isCurrent?: () => boolean;
  } = $props();

  const platforms = ['desktop', 'ios', 'android'] as const;
  const states = ['pending', 'approved', 'denied', 'revoked'] as const;
  const statusBadgeVariant: Record<OfflinePendingDevice['offline_approval'], 'neutral'|'success'|'warning'|'danger'> = {
    pending: 'warning', approved: 'success', denied: 'neutral', revoked: 'danger',
  };

  let destroyed = false;
  let accessLost = $state(false);
  let unconfirmed = $state(false);
  let staleList = $state(false);
  let unavailableId = $state<number | null>(null);
  let actionAlert = $state('');
  let actionBusy = $state(false);
  const busy = $derived(actionBusy);
  let actionSeq = 0; let activeAction = 0; let publishEpoch = 0;
  let dialogTrigger: HTMLElement | null = null;
  let dialog: HTMLElement | null = null;

  let denyTarget = $state<OfflinePendingDevice | null>(null);
  let denyOpen = $state(false); let denyBusy = $state(false); let denyError = $state(''); let denyList: OfflinePendingDevice[] | null = null;
  let revokeTarget = $state<OfflinePendingDevice | null>(null);
  let revokeOpen = $state(false); let revokeBusy = $state(false); let revokeInput = $state(''); let revokeError = $state(''); let revokeList: OfflinePendingDevice[] | null = null;
  let wipeTarget = $state<OfflinePendingDevice | null>(null);
  let wipeOpen = $state(false); let wipeBusy = $state(false); let wipeInput = $state(''); let wipeError = $state(''); let wipeList: OfflinePendingDevice[] | null = null;

  let page = $state(1);
  let pageSizeLocal = $state(25);
  $effect(() => { pageSizeLocal = pageSize; });
  let liveStatus = $state(''); let liveAssertive = $state('');
  let narrow = $state(false); let coarse = $state(false); let reducedMotion = $state(false);
  const compact = $derived(narrow || coarse);
  const hasCurrentList = $derived(!loading && !error && !unconfirmed && !accessLost && !staleList);
  const visibleDevices = $derived(hasCurrentList ? devices : []);
  const totalDevices = $derived(visibleDevices.length);
  const totalPages = $derived(Math.max(1, Math.ceil(totalDevices / Math.max(1, pageSizeLocal))));
  const currentPage = $derived(Math.min(Math.max(1, page), totalPages));
  const pagedDevices = $derived(visibleDevices.slice((currentPage - 1) * pageSizeLocal, currentPage * pageSizeLocal));
  const showPager = $derived(totalDevices > pageSizeLocal);
  const revokeNameMatch = $derived(revokeTarget !== null && hasVerifiedName(revokeTarget) && revokeInput === revokeTarget.device_name);
  const wipeNameMatch = $derived(wipeTarget !== null && hasVerifiedName(wipeTarget) && wipeInput === wipeTarget.device_name);
  function fmt(n: number): string { return new Intl.NumberFormat($locale).format(n); }
  const showingText = $derived(hasCurrentList && showPager ? t('admin.offline.devices.showing_of', { shown: fmt(pagedDevices.length), total: fmt(totalDevices) }) : '');
  const countText = $derived(hasCurrentList ? t('admin.offline.devices.count', { n: String(totalDevices) }) : '');

  function activeElement(): HTMLElement | null {
    return typeof document !== 'undefined' && document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  function dialogAnchor(node: HTMLElement) {
    const owner = node.closest<HTMLElement>('[role="dialog"]');
    dialog = owner;
    void focusDialog();
    return { destroy() { if (dialog === owner) dialog = null; } };
  }

  async function focusDialog() {
    const owner = dialog;
    await tick();
    if (!owner?.isConnected || destroyed || owner !== dialog) return;
    const cancel = owner.querySelector<HTMLButtonElement>('button[data-queue-cancel]');
    if (actionBusy || !cancel) owner.focus();
    else cancel.focus();
  }

  function restoreFocus(): void {
    const trigger = dialogTrigger;
    dialogTrigger = null;
    void tick().then(() => {
      if (!destroyed && trigger?.isConnected) trigger.focus();
    });
  }

  function clearDeny(): void { denyOpen = false; denyTarget = null; denyError = ''; denyList = null; }
  function clearRevoke(): void { revokeOpen = false; revokeTarget = null; revokeInput = ''; revokeError = ''; revokeList = null; }
  function clearWipe(): void { wipeOpen = false; wipeTarget = null; wipeInput = ''; wipeError = ''; wipeList = null; }
  function clearDialogs(): void { clearDeny(); clearRevoke(); clearWipe(); }
  function releaseBusy(): void {
    const wasBusy = actionBusy; activeAction = 0; actionBusy = false; denyBusy = false; revokeBusy = false; wipeBusy = false;
    if (wasBusy && !destroyed) onBusyChange?.(false);
  }
  function finishBusy(token: number): void {
    if (destroyed || activeAction !== token) return;
    activeAction = 0; actionBusy = false; denyBusy = false; revokeBusy = false; wipeBusy = false; onBusyChange?.(false);
  }

  function statusOf(e: unknown): number | null {
    if (typeof e !== 'object' || e === null || !('status' in e)) return null;
    const status = e.status;
    return typeof status === 'number' && Number.isInteger(status) ? status : null;
  }
  function classifyFailure(e: unknown): FailureKind {
    const status = statusOf(e);
    if (status === 401 || status === 403) return 'denied';
    if (status === 400) return 'rejected';
    if (status === 404) return 'missing';
    if (status === 409) return 'conflict';
    return 'unconfirmed';
  }
  function failureMessage(kind: 'rejected' | 'missing' | 'conflict'): string {
    if (kind === 'missing') return t('admin.offline_review.action_target_missing');
    if (kind === 'conflict') return t('admin.offline_review.action_conflict');
    return t('admin.offline_review.action_rejected');
  }

  function isUsableDevice(device: OfflinePendingDevice | null | undefined): device is OfflinePendingDevice {
    if (!device) return false;
    return Number.isSafeInteger(device.id) && device.id > 0 && Number.isSafeInteger(device.user_id) && device.user_id > 0
      && (platforms as readonly string[]).includes(device.platform) && (states as readonly string[]).includes(device.offline_approval);
  }
  function hasVerifiedName(device: OfflinePendingDevice): boolean {
    return typeof device.device_name === 'string' && device.device_name.trim().length > 0;
  }
  function userLabel(device: OfflinePendingDevice): string {
    const email = device.user_email;
    return typeof email === 'string' && email.trim() !== '' ? email : t('admin.offline_review.action_user_id', { id: String(device.user_id) });
  }
  function deviceLabel(device: OfflinePendingDevice): string {
    const name = device.device_name;
    return typeof name === 'string' && name.trim() !== '' ? name : t('admin.offline_review.action_device_id', { id: String(device.id) });
  }
  function sameRecord(a: OfflinePendingDevice, b: OfflinePendingDevice): boolean {
    return a.id === b.id && a.user_id === b.user_id && a.platform === b.platform && a.device_name === b.device_name
      && a.offline_approval === b.offline_approval && a.last_seen_at === b.last_seen_at && (a.user_email ?? '') === (b.user_email ?? '')
      && Boolean(a.wipe_requested) === Boolean(b.wipe_requested) && (a.wipe_acked_at ?? '') === (b.wipe_acked_at ?? '');
  }
  function writableCurrent(device: OfflinePendingDevice): OfflinePendingDevice | null {
    if (!hasCurrentList || !canWrite || destroyed || isCurrent?.() === false || unavailableId === device.id) return null;
    if (!isUsableDevice(device) || !hasVerifiedName(device)) return null;
    const current = devices.find((row) => row.id === device.id);
    return current && sameRecord(current, device) ? current : null;
  }
  function canAct(device: OfflinePendingDevice): boolean { return writableCurrent(device) !== null; }
  function canApprove(device: OfflinePendingDevice): boolean { return canAct(device) && device.offline_approval === 'pending'; }
  function canDeny(device: OfflinePendingDevice): boolean { return canAct(device) && device.offline_approval === 'pending'; }
  function canRevoke(device: OfflinePendingDevice): boolean { return canAct(device) && device.offline_approval === 'approved'; }
  function canWipe(device: OfflinePendingDevice): boolean { return canAct(device) && device.offline_approval === 'approved' && !device.wipe_requested && !device.wipe_acked_at; }
  function actionAllowed(kind: ActionKind, device: OfflinePendingDevice): boolean {
    const current = writableCurrent(device);
    if (!current) return false;
    if (kind === 'approve' || kind === 'deny') return current.offline_approval === 'pending';
    if (kind === 'wipe') return current.offline_approval === 'approved' && !current.wipe_requested && !current.wipe_acked_at;
    return current.offline_approval === 'approved';
  }

  function platformLabel(p: OfflinePendingDevice['platform']): string { return t(`admin.offline.devices.platform.${p}`); }
  function wipeTime(value: string): string {
    const instant = Date.parse(value);
    if (!Number.isFinite(instant)) return t('admin.offline_review.action_time_unavailable');
    return new Intl.DateTimeFormat(localeCode(), {
      dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
    }).format(instant);
  }

  function relativeTime(iso: string): string {
    const unavailable = t('admin.offline_review.action_time_unavailable');
    if (typeof iso !== 'string' || iso.trim() === '') return unavailable;
    const timestamp = Date.parse(iso);
    if (Number.isNaN(timestamp)) return unavailable;
    const diff = (Date.now() - timestamp) / 1000;
    try {
      const rtf = new Intl.RelativeTimeFormat($locale, { numeric: 'always' });
      if (Math.abs(diff) < 60) return rtf.format(-Math.round(diff), 'second');
      if (Math.abs(diff) < 3600) return rtf.format(-Math.round(diff / 60), 'minute');
      if (Math.abs(diff) < 86400) return rtf.format(-Math.round(diff / 3600), 'hour');
      return rtf.format(-Math.round(diff / 86400), 'day');
    } catch { return unavailable; }
  }

  function openDeny(device: OfflinePendingDevice): void {
    if (actionBusy || !canDeny(device)) return;
    dialogTrigger = activeElement(); denyTarget = device; denyList = devices; denyError = ''; denyOpen = true;
  }
  function closeDeny(): void { if (denyBusy || actionBusy) return; clearDeny(); restoreFocus(); }
  function openRevoke(device: OfflinePendingDevice): void {
    if (actionBusy || !canRevoke(device)) return;
    dialogTrigger = activeElement(); revokeTarget = device; revokeList = devices; revokeInput = ''; revokeError = ''; revokeOpen = true;
  }
  function closeRevoke(): void { if (revokeBusy || actionBusy) return; clearRevoke(); restoreFocus(); }
  function openWipe(device: OfflinePendingDevice): void {
    if (actionBusy || !canWipe(device)) return;
    dialogTrigger = activeElement(); wipeTarget = device; wipeList = devices; wipeInput = ''; wipeError = ''; wipeOpen = true;
  }
  function closeWipe(): void { if (wipeBusy || actionBusy) return; clearWipe(); restoreFocus(); }

  function unconfirm(token: number, epoch: number): void {
    if (destroyed || activeAction !== token || publishEpoch !== epoch || isCurrent?.() === false) return;
    const message = t('admin.offline_review.action_unconfirmed');
    unconfirmed = true; actionAlert = message; liveStatus = ''; liveAssertive = message;
    const hadDialog = denyTarget !== null || revokeTarget !== null || wipeTarget !== null;
    clearDialogs();
    if (hadDialog) restoreFocus();
    onUnconfirmed?.(message);
  }
  function handleDenied(): void {
    if (destroyed) return;
    accessLost = true; unconfirmed = false; unavailableId = null; clearDialogs(); actionAlert = ''; liveStatus = ''; liveAssertive = '';
    dialogTrigger = null; dialog = null; publishEpoch++; releaseBusy(); onDenied?.();
  }
  function handleFailure(e: unknown, kind: ActionKind, target: OfflinePendingDevice, token: number, epoch: number): void {
    const failure = classifyFailure(e);
    if (failure === 'denied') { handleDenied(); return; }
    if (failure === 'unconfirmed') { unconfirm(token, epoch); return; }
    const message = failureMessage(failure);
    liveStatus = ''; liveAssertive = message;
    if (failure === 'missing') {
      unavailableId = target.id; clearDialogs(); actionAlert = message; restoreFocus(); return;
    }
    if (kind === 'deny' && denyTarget?.id === target.id) denyError = message;
    else if (kind === 'revoke' && revokeTarget?.id === target.id) revokeError = t('admin.offline.devices.revoke.failed', { message });
    else if (kind === 'wipe' && wipeTarget?.id === target.id) wipeError = message;
    else actionAlert = message;
  }
  function successOutcome(kind: ActionKind, device: OfflinePendingDevice): string {
    if (kind === 'approve') return t('admin.offline.devices.approved_announce', { user: userLabel(device) });
    if (kind === 'deny') return t('admin.offline.devices.denied_announce', { user: userLabel(device) });
    if (kind === 'revoke') return t('admin.offline.devices.revoked_announce', { device: deviceLabel(device) });
    return t('admin.offline.wipe_requested');
  }

  async function perform(kind: ActionKind, target: OfflinePendingDevice): Promise<void> {
    if (actionBusy || !actionAllowed(kind, target)) return;
    const token = ++actionSeq; const epoch = publishEpoch; const listRef = devices;
    if (dialogTrigger === null) dialogTrigger = activeElement();
    activeAction = token; actionBusy = true;
    if (kind === 'deny') denyBusy = true; else if (kind === 'revoke') revokeBusy = true; else if (kind === 'wipe') wipeBusy = true;
    const stillCurrent = (): boolean =>
      !destroyed
      && activeAction === token
      && publishEpoch === epoch
      && devices === listRef
      && actionAllowed(kind, target)
      && isCurrent?.() !== false;
    actionAlert = ''; liveStatus = ''; liveAssertive = '';
    denyError = ''; revokeError = ''; wipeError = '';
    onBusyChange?.(true);
    if (kind !== 'approve') void focusDialog();
    let result: unknown;
    try {
      if (kind === 'approve') result = await adminOfflineApproveDevice(target.id, stillCurrent);
      else if (kind === 'deny') result = await adminOfflineDenyDevice(target.id, stillCurrent);
      else if (kind === 'revoke') result = await adminOfflineRevokeDevice(target.id, stillCurrent);
      else result = await adminOfflineWipeDevice(target.id, stillCurrent);
      if (destroyed || activeAction !== token || publishEpoch !== epoch || isCurrent?.() === false) return;
      if (result !== undefined) { unconfirm(token, epoch); return; }
      if (devices !== listRef || !actionAllowed(kind, target)) return;
      const outcome = successOutcome(kind, target);
      if (kind === 'deny') clearDeny(); else if (kind === 'revoke') clearRevoke(); else if (kind === 'wipe') clearWipe();
      liveStatus = outcome; liveAssertive = ''; actionAlert = '';
      onChanged?.(outcome); restoreFocus();
    } catch (e: unknown) {
      if (destroyed || activeAction !== token || publishEpoch !== epoch || isCurrent?.() === false) return;
      handleFailure(e, kind, target, token, epoch);
    } finally {
      if (activeAction === token && !destroyed && publishEpoch === epoch) {
        finishBusy(token);
        if (dialog && (denyError || revokeError || wipeError)) void focusDialog();
      }
    }
  }
  function approve(device: OfflinePendingDevice): void { if (canApprove(device)) void perform('approve', device); }
  function confirmDeny(): void { if (denyTarget && denyList === devices && !denyBusy && !actionBusy && actionAllowed('deny', denyTarget)) void perform('deny', denyTarget); }
  function confirmRevoke(): void { if (revokeTarget && revokeList === devices && revokeNameMatch && !revokeBusy && !actionBusy && actionAllowed('revoke', revokeTarget)) void perform('revoke', revokeTarget); }
  function confirmWipe(): void { if (wipeTarget && wipeList === devices && wipeNameMatch && !wipeBusy && !actionBusy && actionAllowed('wipe', wipeTarget)) void perform('wipe', wipeTarget); }

  function refreshQueue(): void { if (!destroyed && !actionBusy && !accessLost && !loading) retryRequest?.(); }

  let prevDevices = untrack(() => devices);
  let prevCanWrite = untrack(() => canWrite);
  let prevLoading = untrack(() => loading);
  let prevError = untrack(() => error);
  $effect(() => {
    const d = devices; const c = canWrite; const l = loading; const e = error;
    const devicesChanged = d !== prevDevices; const authorityChanged = c !== prevCanWrite;
    const loadingChanged = l !== prevLoading; const errorChanged = e !== prevError;
    if (!devicesChanged && !authorityChanged && !loadingChanged && !errorChanged) return;
    prevDevices = d; prevCanWrite = c; prevLoading = l; prevError = e;
    publishEpoch++;
    untrack(releaseBusy);
    const hadDialog = untrack(() => denyTarget !== null || revokeTarget !== null || wipeTarget !== null);
    untrack(() => clearDialogs()); actionAlert = ''; liveStatus = ''; liveAssertive = ''; unavailableId = null;
    if (authorityChanged) { page = 1; staleList = true; unconfirmed = false; }
    if (loadingChanged && l) staleList = true;
    if (devicesChanged) { staleList = false; unconfirmed = false; }
    if (e !== '') staleList = true;
    if (loadingChanged && !l && e === '' && !authorityChanged) staleList = false;
    if (hadDialog) restoreFocus();
  });
  $effect(() => { if (page !== currentPage) page = currentPage; });
  $effect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const bind = (query: string, apply: (matches: boolean) => void): (() => void) => {
      const mql = window.matchMedia(query); apply(mql.matches);
      const handler = (event: MediaQueryListEvent): void => apply(event.matches);
      mql.addEventListener?.('change', handler); return () => mql.removeEventListener?.('change', handler);
    };
    const cleanups = [bind('(max-width: 767px)', (v) => { narrow = v; }), bind('(pointer: coarse)', (v) => { coarse = v; }), bind('(prefers-reduced-motion: reduce)', (v) => { reducedMotion = v; })];
    return () => { for (const stop of cleanups) stop(); };
  });
  onDestroy(() => { destroyed = true; publishEpoch++; activeAction = 0; dialogTrigger = null; dialog = null; });
</script>

<!-- Aria-live regions: polite for success, assertive for failure (no role="alert" — avoids double with in-dialog alert) -->
<div role="status" aria-live="polite" aria-atomic="true" class="sj-daq__vh">{liveStatus}</div>
<div aria-live="assertive" aria-atomic="true" class="sj-daq__vh">{liveAssertive}</div>

<!-- ── Header strip ──────────────────────────────────────────────────────────── -->
<div class="sj-daq__header">
	<div class="sj-daq__header-left">
		<span class="sj-daq__title">{t('admin.offline.devices.title')}</span>
		<p class="sj-daq__pending-only">{t('admin.offline_review.queue_pending_only')}</p>
		{#if !loading && !error && totalDevices > 0}
			<span class="sj-daq__showing">{showingText || countText}</span>
		{/if}
	</div>
	<div class="sj-daq__header-right">
		<IconButton
			label={t('admin.offline.devices.refresh')}
			disabled={loading || busy}
			onclick={refreshQueue}
		>
			{#if loading}
				<Spinner size={16} />
			{:else}
				<RefreshCw size={16} aria-hidden="true" />
			{/if}
		</IconButton>
	</div>
</div>

<!-- ── Error banner ───────────────────────────────────────────────────────────── -->
{#if accessLost}
	<div class="sj-daq__error" role="alert">{t('admin.offline_review.parent_locked_title')}</div>
{:else if unconfirmed || staleList && !error && !loading}
	<div class="sj-daq__error" role="alert">
		{actionAlert || t('admin.offline_review.parent_unconfirmed_title')}
		{#if retryRequest}
			<Button variant="secondary" onclick={refreshQueue}>{t('common.retry')}</Button>
		{/if}
	</div>
{:else if error}
	<div role="alert" class="sj-daq__error">
		<span>{error}</span>
		{#if retryRequest}
			<Button variant="secondary" size="sm" onclick={refreshQueue} disabled={busy}>{t('common.retry')}</Button>
		{/if}
	</div>

<!-- ── Loading skeleton ───────────────────────────────────────────────────────── -->
{:else if loading}
	<div class="sj-daq__skeletons" aria-hidden="true">
		{#each [1, 2, 3, 4, 5] as item (item)}
			<div class="sj-daq__skeleton-row"></div>
		{/each}
	</div>

<!-- ── Empty state ────────────────────────────────────────────────────────────── -->
{:else if totalDevices === 0}
	<EmptyState
		watermark
		title={t('admin.offline.devices.empty')}
	>
		{#snippet action()}
			<p class="sj-daq__empty-sub">{t('admin.offline_review.queue_pending_only')}</p>
			<Button variant="secondary" onclick={refreshQueue} disabled={busy}>
				{t('admin.offline.devices.refresh')}
			</Button>
		{/snippet}
	</EmptyState>

<!-- ── Device table / card list (JS-switched by compact flag) ────────────────── -->
{:else}
	{#if actionAlert}
		<p role="alert" class="sj-daq__error">{actionAlert}</p>
	{/if}
	{#if compact}
		<!-- Narrow-viewport card list -->
		<div class="sj-daq__card-list">
			{#each pagedDevices as device (device.id)}
				<Card title={userLabel(device)}>
					{#snippet children()}
						<div class="sj-daq__card-meta">
							<span class="sj-daq__card-device">{deviceLabel(device)}</span>
							<span class="sj-daq__platform">
								{#if device.platform === 'desktop'}
									<Monitor size={14} aria-hidden="true" />
								{:else}
									<Smartphone size={14} aria-hidden="true" />
								{/if}
								{platformLabel(device.platform)} · {#if device.last_seen_at && !Number.isNaN(Date.parse(device.last_seen_at))}{relativeTime(device.last_seen_at)}{:else}{t('admin.offline_review.queue_last_seen_unknown')}{/if}
							</span>
						</div>
						<div class="sj-daq__card-actions">
							{#if device.offline_approval === 'pending'}
								{#if canWrite && canAct(device)}
									<Button
										variant="primary"
										size="sm"
										aria-label={t('admin.offline.devices.approve_aria', { user: userLabel(device), device: deviceLabel(device) })}
										onclick={() => approve(device)}
										disabled={busy}
									>{t('admin.offline.devices.approve')}</Button>
									<Button
										variant="ghost"
										size="sm"
										aria-label={t('admin.offline.devices.deny_aria', { user: userLabel(device), device: deviceLabel(device) })}
										onclick={() => openDeny(device)}
										disabled={busy}
									>{t('admin.offline.devices.deny')}</Button>
								{:else}
									<Badge
										variant={statusBadgeVariant[device.offline_approval]}
										label={t(`device.status.${device.offline_approval}`)}
									/>
								{/if}
							{:else if device.offline_approval === 'approved'}
								{#if canWrite && canAct(device)}
									<Button
										variant="danger"
										size="sm"
										aria-label={t('admin.offline.devices.revoke_aria', { user: userLabel(device), device: deviceLabel(device) })}
										onclick={() => openRevoke(device)}
										disabled={busy}
									>
										{#snippet icon()}<Trash2 size={14} aria-hidden="true" />{/snippet}
										{t('admin.offline.devices.revoke')}
									</Button>
									{#if canWipe(device)}
										<Button
											variant="danger"
											size="sm"
											aria-label={t('admin.offline.wipe_aria', { user: userLabel(device), device: deviceLabel(device) })}
											onclick={() => openWipe(device)}
											disabled={busy}
										>
											{t('admin.offline.wipe_device')}
										</Button>
									{/if}
									{#if device.wipe_acked_at}
										<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
									{:else if device.wipe_requested}
										<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
									{/if}
								{:else}
									<Badge
										variant={statusBadgeVariant[device.offline_approval]}
										label={t(`device.status.${device.offline_approval}`)}
									/>
									{#if device.wipe_acked_at}
										<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
									{:else if device.wipe_requested}
										<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
									{/if}
								{/if}
							{:else}
								<Badge
									variant={statusBadgeVariant[device.offline_approval]}
									label={t(`device.status.${device.offline_approval}`)}
								/>
								{#if device.wipe_acked_at}
									<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
								{:else if device.wipe_requested}
									<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
								{/if}
							{/if}
						</div>
					{/snippet}
				</Card>
			{/each}
		</div>
	{:else}
		<!-- Keyboard users need a tab stop to scroll this named table region. -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="sj-daq__table-wrap" role="region" aria-label={t('admin.offline_review.queue_table_region')} tabindex="0">
			<table class="sj-daq__table">
				<thead>
					<tr>
						<th scope="col">{t('admin.offline.devices.col_user')}</th>
						<th scope="col">{t('admin.offline.devices.col_device')}</th>
						<th scope="col">{t('admin.offline.devices.col_platform')}</th>
						<th scope="col">{t('admin.offline.devices.col_lastseen')}</th>
						<th scope="col">{t('admin.offline.devices.col_actions')}</th>
					</tr>
				</thead>
				<tbody>
					{#each pagedDevices as device (device.id)}
						<tr class:sj-daq__row--reduced={reducedMotion}>
							<td>
								<span class="sj-daq__full">{userLabel(device)}</span>
							</td>
							<td>
								<span class="sj-daq__full">{deviceLabel(device)}</span>
							</td>
							<td>
								<span class="sj-daq__platform">
									{#if device.platform === 'desktop'}
										<Monitor size={14} aria-hidden="true" />
									{:else}
										<Smartphone size={14} aria-hidden="true" />
									{/if}
									<span>{platformLabel(device.platform)}</span>
								</span>
							</td>
							<td class="sj-daq__mono">
								{#if device.last_seen_at && !Number.isNaN(Date.parse(device.last_seen_at))}
									{relativeTime(device.last_seen_at)}
								{:else}
									{t('admin.offline_review.queue_last_seen_unknown')}
								{/if}
							</td>
							<td>
								<div class="sj-daq__actions">
									{#if device.offline_approval === 'pending'}
										{#if canWrite && canAct(device)}
											<Button
												variant="primary"
												size="sm"
												aria-label={t('admin.offline.devices.approve_aria', { user: userLabel(device), device: deviceLabel(device) })}
												onclick={() => approve(device)}
												disabled={busy}
											>{t('admin.offline.devices.approve')}</Button>
											<Button
												variant="ghost"
												size="sm"
												aria-label={t('admin.offline.devices.deny_aria', { user: userLabel(device), device: deviceLabel(device) })}
												onclick={() => openDeny(device)}
												disabled={busy}
											>{t('admin.offline.devices.deny')}</Button>
										{:else}
											<Badge
												variant={statusBadgeVariant[device.offline_approval]}
												label={t(`device.status.${device.offline_approval}`)}
											/>
										{/if}
									{:else if device.offline_approval === 'approved'}
										{#if canWrite && canAct(device)}
											<Button
												variant="danger"
												size="sm"
												aria-label={t('admin.offline.devices.revoke_aria', { user: userLabel(device), device: deviceLabel(device) })}
												onclick={() => openRevoke(device)}
												disabled={busy}
											>
												{#snippet icon()}<Trash2 size={14} aria-hidden="true" />{/snippet}
												{t('admin.offline.devices.revoke')}
											</Button>
											{#if canWipe(device)}
												<Button
													variant="danger"
													size="sm"
													aria-label={t('admin.offline.wipe_aria', { user: userLabel(device), device: deviceLabel(device) })}
													onclick={() => openWipe(device)}
													disabled={busy}
												>
													{t('admin.offline.wipe_device')}
												</Button>
											{/if}
											{#if device.wipe_acked_at}
												<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
											{:else if device.wipe_requested}
												<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
											{/if}
										{:else}
											<Badge
												variant={statusBadgeVariant[device.offline_approval]}
												label={t(`device.status.${device.offline_approval}`)}
											/>
											{#if device.wipe_acked_at}
												<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
											{:else if device.wipe_requested}
												<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
											{/if}
										{/if}
									{:else}
										<Badge
											variant={statusBadgeVariant[device.offline_approval]}
											label={t(`device.status.${device.offline_approval}`)}
										/>
										{#if device.wipe_acked_at}
											<Badge variant="neutral" label={t('admin.offline.wiped', { date: wipeTime(device.wipe_acked_at) })} />
										{:else if device.wipe_requested}
											<Badge variant="warning" label={t('admin.offline.wipe_pending')} />
										{/if}
									{/if}
								</div>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	{#if showPager}
		<nav inert={busy} aria-label={t('common.pagination')}>
			<Pagination
				page={currentPage}
				pageSize={pageSizeLocal}
				total={totalDevices}
				onPageChange={(p) => { page = p; }}
				onPageSizeChange={(s) => { pageSizeLocal = s; page = 1; }}
			/>
		</nav>
	{/if}
{/if}

<!-- ── Deny dialog (light confirm — deny is reversible) ──────────────────────── -->
{#if denyTarget}
	<Dialog
		open={denyOpen}
		title={t('admin.offline.devices.deny.title')}
		onClose={(busy || denyBusy) ? undefined : closeDeny}
	>
		{#snippet children()}
			{#if denyError}<p role="alert" class="sj-daq__revoke-error">{denyError}</p>{/if}
			<p use:dialogAnchor>
				{t('admin.offline.devices.deny.body', {
					user: userLabel(denyTarget!),
					device: deviceLabel(denyTarget!),
				})}
			</p>
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" onclick={closeDeny} disabled={busy || denyBusy} data-queue-cancel>
				{t('common.cancel')}
			</Button>
			<Button variant="danger" onclick={confirmDeny} disabled={busy || denyBusy}>
				{#if denyBusy || busy}<Spinner size={16} label={t('admin.offline_review.queue_busy')} />{/if}
				{t('admin.offline.devices.deny.confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<!-- ── Remote-wipe dialog (T2 type-to-confirm, #2b Task 5) ──────────────────── -->
{#if wipeTarget}
	<Dialog
		open={wipeOpen}
		title={t('admin.offline.wipe_title')}
		onClose={(busy || wipeBusy) ? undefined : closeWipe}
	>
		{#snippet children()}
			<!-- Blast radius first — AT users hear consequence before the input -->
			<p use:dialogAnchor id="sj-daq-wipe-blast">
				{t('admin.offline.wipe_body', {
					device: deviceLabel(wipeTarget!),
					user: userLabel(wipeTarget!),
				})}
			</p>
			<!-- Type-to-confirm: must match full (untruncated) device name -->
			<div class="sj-daq__revoke-input">
				<Input
					label={t('admin.offline.wipe_confirm_hint', { word: deviceLabel(wipeTarget!) })}
					bind:value={wipeInput}
					aria-label={t('admin.offline.wipe_confirm_aria')}
					aria-describedby="sj-daq-wipe-blast"
					disabled={busy || wipeBusy}
					autocomplete="off"
				/>
			</div>
			{#if wipeError}
				<div role="alert" class="sj-daq__revoke-error">{wipeError}</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<!-- Cancel has initial focus (safe default — shared-doc §2) -->
			<Button variant="secondary" onclick={closeWipe} disabled={busy || wipeBusy} data-queue-cancel>
				{t('common.cancel')}
			</Button>
			<Button
				variant="danger"
				onclick={confirmWipe}
				disabled={busy || wipeBusy || !wipeNameMatch}
				aria-disabled={!busy && !wipeBusy && wipeNameMatch ? 'false' : 'true'}
			>
				{#if wipeBusy || busy}<Spinner size={16} label={t('admin.offline.wiping')} />{/if}
				{t('admin.offline.wipe_confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<!-- ── Revoke dialog (T2 type-to-confirm — irreversible remote wipe) ─────────── -->
{#if revokeTarget}
	<Dialog
		open={revokeOpen}
		title={t('admin.offline.devices.revoke.title')}
		onClose={(busy || revokeBusy) ? undefined : closeRevoke}
	>
		{#snippet children()}
			<!-- Danger header strip -->
			<div class="sj-daq__revoke-danger" aria-hidden="true">
				<Trash2 size={20} />
			</div>
			<!-- Blast radius — aria-describedby wired to the type-to-confirm input -->
			<p use:dialogAnchor id="sj-daq-revoke-blast">
				{t('admin.offline.devices.revoke.blast', {
					user: userLabel(revokeTarget!),
					device: deviceLabel(revokeTarget!),
					platform: platformLabel(revokeTarget!.platform),
				})}
			</p>
			<p class="sj-daq__revoke-note">{t('admin.offline.devices.revoke.selective_note')}</p>

			<!-- Type-to-confirm input -->
			<div class="sj-daq__revoke-input">
				<Input
					label={t('admin.offline.devices.revoke.type_label')}
					bind:value={revokeInput}
					aria-describedby="sj-daq-revoke-blast"
					disabled={busy || revokeBusy}
					autocomplete="off"
				/>
				{#if revokeNameMatch}
					<p class="sj-daq__revoke-hint" aria-live="polite">
						{t('admin.offline.devices.revoke.match_hint')}
					</p>
				{/if}
			</div>

			<!-- In-dialog failure alert (unmissable: wipe did NOT happen) -->
			{#if revokeError}
				<div role="alert" class="sj-daq__revoke-error">{revokeError}</div>
			{/if}
		{/snippet}
		{#snippet footer()}
			<Button variant="secondary" onclick={closeRevoke} disabled={busy || revokeBusy} data-queue-cancel>
				{t('common.cancel')}
			</Button>
			<Button
				variant="danger"
				onclick={confirmRevoke}
				disabled={busy || revokeBusy || !revokeNameMatch}
				aria-disabled={!busy && !revokeBusy && revokeNameMatch ? 'false' : 'true'}
			>
				{#if revokeBusy || busy}<Spinner size={16} label={t('admin.offline_review.queue_busy')} />{/if}
				{t('admin.offline.devices.revoke.confirm')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

<style>
	/* Visually hidden but AT-accessible */
	.sj-daq__vh {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}

	/* Header */
	.sj-daq__header {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-3) 0 var(--space-2);
		font-family: var(--font-sans);
	}
	.sj-daq__header-left {
		display: flex;
		flex-direction: column;
		gap: var(--space-0-5);
		min-width: 0;
		flex: 1 1 28ch;
	}
	.sj-daq__header-right {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-shrink: 0;
	}
	.sj-daq__title {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		color: var(--text-primary);
	}
	.sj-daq__pending-only {
		margin: 0;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-daq__showing {
		font-size: var(--text-sm);
		color: var(--text-caption);
		font-family: var(--font-mono);
	}

	/* Error banner */
	.sj-daq__error {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-radius: var(--radius-sm);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		margin-block: var(--space-2);
	}

	/* Loading skeleton */
	.sj-daq__skeletons {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: var(--space-2) 0;
	}
	.sj-daq__skeleton-row {
		height: var(--touch-target-min);
		border-radius: var(--radius-sm);
		background: var(--surface-hover);
		animation: sj-daq-shimmer 1.4s ease-in-out infinite;
	}

	@keyframes sj-daq-shimmer {
		0%, 100% { opacity: 1; }
		50%       { opacity: 0.45; }
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-daq__skeleton-row { animation: none; }
	}

	/* Empty sub-text */
	.sj-daq__empty-sub {
		margin: 0 0 var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-caption);
		font-family: var(--font-sans);
		text-align: center;
		max-width: 42ch;
	}

	/* Table */
	.sj-daq__table-wrap {
		overflow-x: auto;
	}
	.sj-daq__table-wrap:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.sj-daq__table {
		width: 100%;
		border-collapse: collapse;
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sj-daq__table th {
		height: var(--row-height);
		padding: 0 var(--space-3);
		text-align: start;
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-tertiary);
		border-bottom: thin solid var(--border-subtle);
		white-space: nowrap;
	}
	.sj-daq__table td {
		height: var(--touch-target-min); /* touch target */
		min-height: var(--touch-target-min);
		padding: 0 var(--space-3);
		border-bottom: thin solid var(--border-subtle);
	}
	.sj-daq__table tbody tr {
		transition: background var(--duration-fast) var(--ease-out),
		            opacity var(--duration-base) var(--ease-out),
		            height var(--duration-base) var(--ease-out);
	}
	.sj-daq__table tbody tr:hover {
		background: var(--surface-hover);
	}
	/* Instant removal under reduced motion */

	@media (prefers-reduced-motion: reduce) {
		.sj-daq__table tbody tr {
			transition: none;
		}
	}
	.sj-daq__mono {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	/* Full wrapped text — no truncation title attributes */
	.sj-daq__full {
		display: block;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	/* Platform cell */
	.sj-daq__platform {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	/* Action buttons — logical properties for RTL */
	.sj-daq__actions {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		flex-wrap: wrap; /* de +35% expansion: buttons wrap rather than clip */
	}

	/* Revoke dialog danger strip */
	.sj-daq__revoke-danger {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-radius: var(--radius-sm);
		margin-block-end: var(--space-3);
	}
	.sj-daq__revoke-note {
		margin: var(--space-1) 0 var(--space-3);
		font-size: var(--text-sm);
		color: var(--text-caption);
		font-family: var(--font-sans);
	}
	.sj-daq__revoke-input {
		margin-block-start: var(--space-3);
	}
	.sj-daq__revoke-hint {
		margin: var(--space-1) 0 0;
		font-size: var(--text-sm);
		color: var(--success-fg);
		font-family: var(--font-sans);
	}
	.sj-daq__revoke-error {
		margin-block-start: var(--space-3);
		padding: var(--space-2) var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		border-radius: var(--radius-sm);
		font-size: var(--text-sm);
		font-family: var(--font-sans);
	}

	/* Mobile card list — rendered only when JS compact flag is true */
	.sj-daq__card-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding-block: var(--space-2);
	}
	.sj-daq__card-meta {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		margin-block-end: var(--space-3);
	}
	.sj-daq__card-device {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		font-family: var(--font-sans);
		overflow-wrap: anywhere;
	}
	/* Card action row: full-width, buttons grow equally, ≥44px touch target */
	.sj-daq__card-actions {
		display: flex;
		gap: var(--space-2);
		flex-wrap: wrap;
	}
	.sj-daq__card-actions :global(button) {
		flex: 1;
		min-height: var(--touch-target-min);
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-daq__header-right :global(button),
		.sj-daq__actions :global(button),
		.sj-daq__card-actions :global(button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.sj-daq__error,
		.sj-daq__revoke-error,
		.sj-daq__revoke-danger,
		.sj-daq__table-wrap {
			border: thin solid ButtonBorder;
		}
		.sj-daq__table-wrap:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
