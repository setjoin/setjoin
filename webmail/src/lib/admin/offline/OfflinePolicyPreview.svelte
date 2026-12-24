<!--
  Device-specific offline policy preview for administrators.
  The parent gates access: authenticated resolved non-guest console,
  mail.offline_policy and a validated policy list read. Preview does not
  depend on e5ui.active; that flag is only the operator device's native
  cache state, not the remote target's preview entitlement.
  Responses bind the selected target and operation generation; target or
  authority changes abort and clear retained facts. Disabled winning
  policies remain visible.
-->
<svelte:options runes={true} />

<script lang="ts">
  import { onDestroy, untrack } from 'svelte';
  import { previewIdentifier } from './previewInput';
  import { t } from '$lib/i18n';
  import { Button, Input, Spinner } from '$lib/components/ui';
  import { createAdminPreviewController, type E5PreviewPayload, type E5PreviewStatus, type E5PreviewTarget } from '$lib/offline/e5AdminPreview';

  type PreviewLoad = (target: E5PreviewTarget, signal: AbortSignal, current: () => boolean) => Promise<unknown>;

  interface Props {
    load: PreviewLoad;
    isCurrent?: () => boolean;
    __controller?: ReturnType<typeof createAdminPreviewController>;
  }

  let { load, isCurrent = () => false, __controller = undefined }: Props = $props();
  const controller = untrack(() => __controller ?? createAdminPreviewController());

  const initial = controller.status();
  let targetUserId = $state(initial.kind === 'idle' ? '' : initial.target.targetUserId);
  let deviceId = $state(initial.kind === 'idle' ? '' : initial.target.deviceId);
  let announcement = $state(''); let formNotice = $state('');
  let userError = $state(''); let deviceError = $state('');
  let status = $state.raw<E5PreviewStatus>(controller.status());
  let statusAnchor: HTMLDivElement | undefined = $state();
  let mounted = true; let sequence = 0;
  let activeAbort: AbortController | null = null; let activeTarget: E5PreviewTarget | null = null;
  let authorityGate: (() => boolean) | null = null; let inFlight = false;

  const busy = $derived(status.kind === 'loading');
  const submitLabel = $derived(
    busy ? t('offline.e5.admin.preview_loading')
      : status.kind === 'unavailable' || status.kind === 'unauthorized' ? t('offline.e5.admin.preview_retry')
      : t('offline.e5.admin.preview_run'),
  );

  function samePreviewTarget(a: E5PreviewTarget, b: E5PreviewTarget): boolean {
    return a.targetUserId === b.targetUserId && a.deviceId === b.deviceId;
  }
  function syncStatus(): void { status = controller.status(); }
  function resetPreview(clearDrafts = false): void {
    sequence += 1;
    activeAbort?.abort();
    activeAbort = null;
    activeTarget = null;
    inFlight = false;
    controller.clear();
    syncStatus();
    announcement = '';
    formNotice = '';
    userError = '';
    deviceError = '';
    if (clearDrafts) { targetUserId = ''; deviceId = ''; }
  }
  function inputValue(event: Event): string {
    const target = event.currentTarget;
    return target instanceof HTMLInputElement ? target.value : '';
  }
  function handleInput(field: 'user' | 'device', value: string): void {
    if (!isCurrent() || !mounted) { resetPreview(true); return; }
    resetPreview();
    if (field === 'user') targetUserId = value; else deviceId = value;
  }
  function focusTargetField(userOk: boolean, deviceOk: boolean): void {
    const id = !userOk ? 'e5-preview-user' : !deviceOk ? 'e5-preview-device' : null;
    if (id === null) return;
    const element = document.getElementById(id);
    if (element instanceof HTMLInputElement) element.focus();
  }
  function settleFailure(target: E5PreviewTarget, generation: number, forbidden: boolean, dropRetained: boolean): void {
    sequence += 1;
    activeAbort = null; activeTarget = null; inFlight = false;
    if (dropRetained) {
      controller.clear();
      controller.selectTarget(target);
      controller.failed(controller.generation, { forbidden });
    } else controller.failed(generation, { forbidden });
    syncStatus();
    const settled = controller.status();
    if (forbidden) announcement = t('offline.e5.admin.preview_unauthorized');
    else if (settled.kind === 'unavailable' && settled.stale) announcement = `${t('offline.e5.admin.preview_unavailable')} ${t('offline.e5.admin.retained_stale')}`;
    else announcement = t('offline.e5.admin.preview_unavailable');
    formNotice = ''; userError = ''; deviceError = '';
  }

  async function runPreview(): Promise<void> {
    if (inFlight) return;
    const permission = isCurrent;
    if (!permission()) { resetPreview(true); return; }
    const user = targetUserId, device = deviceId;
    const userOk = previewIdentifier(user) !== null, deviceOk = previewIdentifier(device) !== null;
    if (!userOk || !deviceOk) {
      resetPreview();
      userError = userOk ? '' : user.length === 0 ? t('offline.e5.admin.target_user_required') : t('offline.e5.admin.target_user_invalid');
      deviceError = deviceOk ? '' : device.length === 0 ? t('offline.e5.admin.target_device_required') : t('offline.e5.admin.target_device_invalid');
      formNotice = t('offline.e5.admin.invalid_target');
      announcement = formNotice;
      focusTargetField(userOk, deviceOk);
      return;
    }
    const target: E5PreviewTarget = { targetUserId: user, deviceId: device };
    const previous = controller.status();
    if (previous.kind !== 'idle' && !samePreviewTarget(previous.target, target)) { controller.clear(); syncStatus(); }
    statusAnchor?.focus();
    const abort = new AbortController();
    const operation = sequence;
    activeAbort = abort; activeTarget = { ...target }; inFlight = true;
    controller.selectTarget(target);
    const generation = controller.generation;
    syncStatus();
    announcement = t('offline.e5.admin.preview_loading');
    formNotice = ''; userError = ''; deviceError = '';
    const current = (): boolean => {
      if (!mounted || sequence !== operation || activeAbort !== abort || activeTarget === null) return false;
      if (controller.generation !== generation || abort.signal.aborted) return false;
      if (!samePreviewTarget(activeTarget, target)) return false;
      if (targetUserId !== target.targetUserId || deviceId !== target.deviceId) return false;
      return isCurrent === permission && permission();
    };
    if (!current()) { resetPreview(true); return; }
    let payload: unknown;
    try { payload = await load(target, abort.signal, current); }
    catch (error) {
      if (!current()) return;
      const failure = error as { forbidden?: boolean; invalidTarget?: boolean } | null;
      if (failure?.invalidTarget === true) {
        resetPreview();
        userError = t('offline.e5.admin.target_rejected');
        deviceError = userError;
        formNotice = userError;
        announcement = userError;
        focusTargetField(false, false);
        return;
      }
      const forbidden = failure?.forbidden === true;
      settleFailure(target, generation, forbidden, forbidden);
      return;
    }
    if (!current()) return;
    const result = controller.loaded(generation, payload);
    if (result.kind === 'applied') {
      sequence += 1; activeAbort = null; activeTarget = null; inFlight = false;
      syncStatus();
      formNotice = ''; userError = ''; deviceError = '';
      announcement = t('offline.e5.admin.preview_loaded');
      return;
    }
    if (result.kind === 'stale-generation') { sequence += 1; activeAbort = null; activeTarget = null; inFlight = false; return; }
    settleFailure(target, generation, false, true);
  }

  $effect(() => {
    const check = isCurrent;
    if (authorityGate !== null && authorityGate !== check) resetPreview(true);
    authorityGate = check;
    if (!check()) resetPreview(true);
  });
  onDestroy(() => { mounted = false; resetPreview(true); });
	function sourceBadgeLabel(source: { policyId?: string; scope?: string } | undefined): string {
		if (source === undefined || (source.policyId === undefined && source.scope === undefined)) {
			return t('offline.e5.admin.source_default');
		}
		const policy = source.policyId ?? '?';
		const scope = source.scope ?? t('offline.e5.admin.source_scope_unknown');
		return t('offline.e5.admin.source_policy', { policy, scope });
	}

	// Wire enums are stable machine values; the UI renders them translated.
	// Unknown values fail visible as the raw key (never silently mislabeled).
	function networkPrefLabel(value: string): string {
		return t(`offline.e5.settings.net.${value}`);
	}
	function attachmentPrefLabel(value: string): string {
		return t(`offline.e5.settings.att.${value}`);
	}
</script>

<div class="e5-preview" data-testid="e5-admin-preview">
  <h2 class="e5-preview__title">{t('offline.e5.admin.preview_title')}</h2>
  <p class="e5-preview__hint">{t('offline.e5.admin.preview_hint')}</p>

  <form class="e5-preview__target" onsubmit={(event) => { event.preventDefault(); void runPreview(); }}>
    <div class="e5-preview__field">
      <Input id="e5-preview-user" label={t('offline.e5.admin.target_user')}
        hint={t('offline.e5.admin.target_id_hint')} error={userError || undefined}
        value={targetUserId} oninput={(event) => handleInput('user', inputValue(event))}
        inputmode="numeric" autocomplete="off" data-testid="e5-preview-user" />
    </div>
    <div class="e5-preview__field">
      <Input id="e5-preview-device" label={t('offline.e5.admin.target_device')}
        hint={t('offline.e5.admin.target_id_hint')} error={deviceError || undefined}
        value={deviceId} oninput={(event) => handleInput('device', inputValue(event))}
        inputmode="numeric" autocomplete="off" data-testid="e5-preview-device" />
    </div>
    <div class="e5-preview__actions">
      <Button type="submit" variant="secondary" size="sm" disabled={busy || !isCurrent() || !targetUserId || !deviceId} data-testid="e5-preview-run">
        {submitLabel}
      </Button>
    </div>
  </form>

  <div bind:this={statusAnchor} class="e5-preview__status" role="group" aria-label={t('offline.e5.admin.preview_status')} tabindex="-1" data-testid="e5-preview-status">
    <div class="e5-preview__status-visual" aria-hidden="true">
      {#if status.kind === 'loading'}
        <p class="e5-preview__state" data-testid="e5-preview-loading"><Spinner size={16} label={t('offline.e5.admin.preview_loading')} /><span>{t('offline.e5.admin.preview_loading')}</span></p>
      {:else if status.kind === 'current'}
        <p class="e5-preview__state e5-preview__state--success" data-testid="e5-preview-loaded">{t('offline.e5.admin.preview_loaded')}</p>
      {:else if status.kind === 'unauthorized'}
        <p class="e5-preview__state e5-preview__state--danger" data-testid="e5-preview-unauthorized"><span class="e5-preview__icon">!</span><span>{t('offline.e5.admin.preview_unauthorized')}</span></p>
      {:else if status.kind === 'unavailable'}
        <p class="e5-preview__state e5-preview__state--warn" data-testid="e5-preview-unavailable"><span class="e5-preview__icon">!</span><span>{t('offline.e5.admin.preview_unavailable')}</span></p>
      {:else if formNotice.length > 0}
        <p class="e5-preview__state e5-preview__state--warn" data-testid="e5-preview-invalid"><span class="e5-preview__icon">!</span><span>{formNotice}</span></p>
      {/if}
    </div>
  </div>

  {#if status.kind === 'current' || (status.kind === 'unavailable' && status.stale && status.retained !== null)}
    {@const payload = (status.kind === 'current' ? status.payload : status.retained) as E5PreviewPayload}
    {@const projection = payload.projection}
    {@const stale = status.kind !== 'current'}
    <dl class="e5-preview__facts" data-testid="e5-preview-facts">
      {#if stale}
        <dt>{t('offline.e5.admin.stale_notice_label')}</dt>
        <dd class="e5-preview__stale"><span class="e5-preview__icon" aria-hidden="true">!</span><span>{t('offline.e5.admin.retained_stale')}</span></dd>
      {/if}
      <dt>{t('offline.e5.admin.winning_policy')}</dt>
      <dd><span class="e5-preview__policy-id">{projection.sources.automaticNetwork?.policyId ?? t('offline.e5.admin.source_default')}</span></dd>
      <dt>{t('offline.e5.admin.requested_refresh')}</dt><dd data-testid="e5-preview-requested-refresh">{networkPrefLabel(projection.requested.automaticNetwork)}</dd>
      <dt>{t('offline.e5.admin.effective_refresh')}</dt><dd data-testid="e5-preview-effective-refresh">{networkPrefLabel(projection.effective.automaticNetwork)}</dd>
      <dt>{t('offline.e5.admin.requested_attachments')}</dt><dd data-testid="e5-preview-requested-attachments">{attachmentPrefLabel(projection.requested.attachmentPrefetch)}</dd>
      <dt>{t('offline.e5.admin.effective_attachments')}</dt><dd data-testid="e5-preview-effective-attachments">{attachmentPrefLabel(projection.effective.attachmentPrefetch)}</dd>
      <dt>{t('offline.e5.admin.background_allowed')}</dt><dd>{projection.backgroundAllowed ? t('offline.e5.admin.on') : t('offline.e5.admin.off')}</dd>
      <dt>{t('offline.e5.admin.source_refresh')}</dt><dd>{sourceBadgeLabel(projection.sources.automaticNetwork)}</dd>
      <dt>{t('offline.e5.admin.source_attachments')}</dt><dd>{sourceBadgeLabel(projection.sources.attachmentPrefetch)}</dd>
    </dl>
  {/if}

  <span class="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="e5-preview-live">{announcement}</span>
</div>

<style>
  .e5-preview {
    margin-top: var(--space-4); padding-top: var(--space-4);
    border-top: 1px solid var(--border-subtle);
    display: grid; gap: var(--space-2); min-width: 0;
  }
  .e5-preview__title {
    margin: 0; font-size: var(--text-sm);
    font-weight: var(--font-weight-semibold); color: var(--text-primary); overflow-wrap: anywhere;
  }
  .e5-preview__hint {
    margin: 0; font-size: var(--text-sm); color: var(--text-caption); overflow-wrap: anywhere;
  }
  .e5-preview__target {
    display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-2); align-items: end; min-width: 0;
  }

  @media (min-width: 768px) {
    .e5-preview__target { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; }
  }
  .e5-preview__field { min-width: 0; font-size: var(--text-sm); color: var(--text-secondary); }
  .e5-preview__actions { display: flex; align-items: end; min-width: 0; }
  .e5-preview__actions :global(button) { width: 100%; }

  @media (min-width: 768px) { .e5-preview__actions :global(button) { width: auto; } }

  @media (max-width: 767px), (pointer: coarse) {
    .e5-preview__field :global(input), .e5-preview__actions :global(button) { min-height: var(--touch-target-min); }
  }
  .e5-preview__status {
    display: grid; gap: var(--space-1); min-width: 0;
    padding: var(--space-1) var(--space-2); border: 1px solid transparent; border-radius: var(--radius-sm);
  }
  .e5-preview__status:focus { outline: 2px solid var(--accent); outline-offset: 2px; box-shadow: var(--focus-ring); }
  .e5-preview__status-visual { min-width: 0; }
  .e5-preview__state {
    margin: 0; display: flex; flex-wrap: wrap; align-items: center;
    gap: var(--space-1); font-size: var(--text-sm); color: var(--text-secondary); overflow-wrap: anywhere;
  }
  .e5-preview__state--success { color: var(--success-fg, var(--text-primary)); }
  .e5-preview__state--warn { color: var(--warning-fg); }
  .e5-preview__state--danger { color: var(--danger-fg); }
  .e5-preview__icon {
    display: inline-grid; place-items: center; flex: 0 0 auto;
    width: var(--space-5); height: var(--space-5); border: 1px solid currentcolor; border-radius: 50%;
    font-size: var(--text-sm); font-weight: var(--font-weight-semibold); line-height: 1;
  }
  .e5-preview__stale { display: flex; align-items: center; gap: var(--space-1); font-size: var(--text-sm); color: var(--text-caption); font-style: italic; overflow-wrap: anywhere; }
  .e5-preview__facts {
    margin: 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-1) var(--space-3); font-size: var(--text-sm);
  }

  @media (min-width: 768px) { .e5-preview__facts { grid-template-columns: minmax(0, max-content) minmax(0, 1fr); } }
  .e5-preview__facts dt { min-width: 0; color: var(--text-secondary); overflow-wrap: anywhere; }
  .e5-preview__facts dd {
    margin: 0; min-width: 0; display: flex; flex-wrap: wrap;
    align-items: center; gap: var(--space-2); color: var(--text-primary); overflow-wrap: anywhere;
  }
  .e5-preview__policy-id { font-family: var(--font-mono); font-size: var(--text-sm); overflow-wrap: anywhere; }

  @media (forced-colors: active) {
    .e5-preview__status:focus, .e5-preview__field :global(input:focus-visible), .e5-preview__actions :global(button:focus-visible) { outline: 2px solid Highlight; outline-offset: 2px; }
  }
  .sr-only {
    position: absolute; width: 1px; height: 1px; overflow: hidden;
    clip-path: inset(50%); white-space: nowrap;
  }
</style>
