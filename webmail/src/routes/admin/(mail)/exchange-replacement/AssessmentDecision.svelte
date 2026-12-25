<svelte:options runes={true} />

<script lang="ts">
  import { Button, Dialog } from '$lib/components/ui';
  import { t, locale } from '$lib/i18n';
  import { SvelteDate } from 'svelte/reactivity';
  import type { ExchangeAssessmentRun, ExchangeAssessmentProject, ExchangeCapability, adminExchangeDecision } from '$lib/admin/client';
  import type { MailScope } from '../mailScope';

  type Decision = 'pending' | 'accepted' | 'rejected' | 'waived';
  type OutcomeMapping = 'native' | 'transformed' | 'alternative' | 'none';
  type DecisionInput = Parameters<typeof adminExchangeDecision>[1];
  interface Review {
    readonly projectId: number; readonly projectName: string; readonly runId: number; readonly generation: number; readonly capabilityId: string; readonly capabilityKey: string;
    readonly outcomeMapping: OutcomeMapping; readonly decision: Decision; readonly reason: string; readonly waiverExpiresAt: string | null; readonly input: DecisionInput;
  }

  const PERMISSION = 'exchange.assessment.decide';
  const MAPPINGS = ['native', 'transformed', 'alternative', 'none'] as const;
  const DECISIONS = ['pending', 'accepted', 'rejected', 'waived'] as const;
  const ALLOWED_RUN_STATES = ['partial', 'blocked', 'ready'];
  const encoder = new TextEncoder();
  const uid = $props.id();

  let { scope, project, run, capabilities, busy, submit }: {
    scope: MailScope; project: ExchangeAssessmentProject; run: ExchangeAssessmentRun;
    capabilities: ExchangeCapability[]; busy: boolean; submit: (input: DecisionInput) => Promise<boolean>;
  } = $props();

  let capabilityId = $state(''); let mapping = $state<OutcomeMapping>('native');
  let decision = $state<Decision>('accepted'); let reason = $state(''); let waiverLocal = $state('');
  let review = $state.raw<Review | null>(null); let saving = $state(false); let status = $state('');

  const allowedRun = $derived(ALLOWED_RUN_STATES.includes(run.state)); const locked = $derived(busy || saving);
  const valid = $derived(!!capabilityId && !!reason.trim() && utf8Bytes(reason.trim()) <= 2048
    && (decision !== 'waived' || normalizeFutureUtc(waiverLocal) !== null));
  const selectedCapability = $derived(capabilities.find((item) => item.id === capabilityId) ?? null);

  function capabilityKey(item: ExchangeCapability): string {
    return [item.id, item.category, item.mappingMaximum, item.outcome.en, item.outcome.zh].join('\u0000');
  }

  function normalizeFutureUtc(value: string): string | null {
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(value);
    if (!match) return null;
    const year = Number(match[1]); const month = Number(match[2]); const day = Number(match[3]);
    const hour = Number(match[4]); const minute = Number(match[5]); const second = Number(match[6] ?? 0);
    const date = new SvelteDate(Date.UTC(year, month - 1, day, hour, minute, second));
    const exact = date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day &&
      date.getUTCHours() === hour && date.getUTCMinutes() === minute && date.getUTCSeconds() === second;
    return exact && date.getTime() > Date.now() ? date.toISOString() : null;
  }

  function utf8Bytes(value: string): number { return encoder.encode(value).length; }
  function mappingLabel(value: OutcomeMapping): string { return t(`admin.assessment.decision.mapping.${value}`); }
  function decisionLabel(value: Decision): string { return t(`admin.assessment.decision.decision.${value}`); }

  function reviewMatches(current: Review): boolean {
    if (!ALLOWED_RUN_STATES.includes(run.state) || project.id !== current.projectId || project.name !== current.projectName) return false;
    if (run.id !== current.runId || run.projectId !== current.projectId || run.generation !== current.generation) return false;
    const capability = capabilities.find((item) => item.id === current.capabilityId);
    return capability !== undefined && capabilityKey(capability) === current.capabilityKey
      && current.capabilityId === capabilityId && current.decision === decision && current.outcomeMapping === mapping
      && current.reason === reason.trim() && (decision !== 'waived' || normalizeFutureUtc(waiverLocal) === current.waiverExpiresAt);
  }

  function prepare() {
    if (busy || saving || review) return;
    if (!scope.can(PERMISSION) || !scope.stillCurrent()) { status = t('admin.assessment.decision.permission'); return; }
    if (!ALLOWED_RUN_STATES.includes(run.state)) { status = t('admin.assessment.decision.runUnavailable'); return; }
    const capability = selectedCapability;
    if (!capability) { status = t('admin.assessment.decision.capabilityRequired'); return; }
    const trimmedReason = reason.trim();
    const bytes = utf8Bytes(trimmedReason);
    if (bytes < 1 || bytes > 2048) { status = t('admin.assessment.decision.reasonInvalid'); return; }
    const waiverExpiresAt = decision === 'waived' ? normalizeFutureUtc(waiverLocal) : null;
    if (decision === 'waived' && waiverExpiresAt === null) { status = t('admin.assessment.decision.waiverInvalid'); return; }
    const input: DecisionInput = { expectedGeneration: run.generation, capabilityId: capability.id, outcomeMapping: mapping, decision, reason: trimmedReason };
    if (waiverExpiresAt !== null) input.waiverExpiresAt = waiverExpiresAt;
    review = Object.freeze({
      projectId: project.id, projectName: project.name, runId: run.id, generation: run.generation,
      capabilityId: capability.id, capabilityKey: capabilityKey(capability), outcomeMapping: mapping, decision,
      reason: trimmedReason, waiverExpiresAt, input: Object.freeze(input)
    });
    status = '';
  }

  function onClose() { if (busy || saving) return; review = null; status = ''; }

  async function confirm() {
    const current = review;
    if (!current || busy || saving) return;
    if (!scope.can(PERMISSION) || !scope.stillCurrent()) { review = null; status = t('admin.assessment.decision.permission'); return; }
    if (!reviewMatches(current)) { review = null; status = t('admin.assessment.decision.stale'); return; }
    const expiry = current.waiverExpiresAt === null ? Number.NaN : Date.parse(current.waiverExpiresAt);
    if (current.decision === 'waived' && (!Number.isFinite(expiry) || expiry <= Date.now())) { review = null; status = t('admin.assessment.decision.waiverInvalid'); return; }
    saving = true; status = '';
    try {
      const ok = await submit(current.input);
      if (!scope.stillCurrent()) return;
      if (ok) review = null;
      else status = t('admin.assessment.decision.failed');
    } finally {
      saving = false;
    }
  }
</script>

{#snippet impact()}
  <ul class="decision-impact"><li>{t('admin.assessment.decision.impactCapability')}</li><li>{t('admin.assessment.decision.impactClaims')}</li><li>{t('admin.assessment.decision.impactActor')}</li><li>{t('admin.assessment.decision.impactWaiver')}</li></ul>
{/snippet}

{#if scope.can(PERMISSION)}
  {#if allowedRun}
    <form class="decision-form" novalidate onsubmit={(event) => { event.preventDefault(); prepare(); }}>
      <div class="decision-field"><label for={`${uid}-capability`}>{t('admin.assessment.decision.capability')}</label>
        <select id={`${uid}-capability`} bind:value={capabilityId} disabled={locked} required>
          <option value="">{t('admin.assessment.decision.selectCapability')}</option>
          {#each capabilities as capability (capability.id)}<option value={capability.id}>{capability.outcome[$locale === 'zh' ? 'zh' : 'en']} · {capability.id}</option>{/each}
        </select>
      </div>
      <div class="decision-field"><label for={`${uid}-mapping`}>{t('admin.assessment.decision.mapping')}</label>
        <select id={`${uid}-mapping`} bind:value={mapping} disabled={locked}>{#each MAPPINGS as value (value)}<option value={value}>{mappingLabel(value)}</option>{/each}</select></div>
      <div class="decision-field"><label for={`${uid}-decision`}>{t('admin.assessment.decision.decision')}</label>
        <select id={`${uid}-decision`} bind:value={decision} disabled={locked}>{#each DECISIONS as value (value)}<option value={value}>{decisionLabel(value)}</option>{/each}</select></div>
      {#if decision === 'waived'}
        <div class="decision-field"><label for={`${uid}-waiver`}>{t('admin.assessment.decision.waiverExpiry')}</label>
          <input id={`${uid}-waiver`} type="datetime-local" bind:value={waiverLocal} disabled={locked} required aria-invalid={!!waiverLocal && !normalizeFutureUtc(waiverLocal)} aria-describedby={`${uid}-waiver-help`} />
          {#if waiverLocal && !normalizeFutureUtc(waiverLocal)}<p role="alert">{t('admin.assessment.decision.waiverInvalid')}</p>{/if}
          <p id={`${uid}-waiver-help`} class="decision-help">{t('admin.assessment.decision.waiverGuidance')}</p></div>
      {/if}
      <div class="decision-field"><label for={`${uid}-reason`}>{t('admin.assessment.decision.reason')}</label>
        <textarea id={`${uid}-reason`} bind:value={reason} rows="3" disabled={locked} required></textarea></div>
      {#if utf8Bytes(reason.trim()) > 2048}<p role="alert">{t('admin.assessment.decision.reasonInvalid')}</p>{/if}
      {@render impact()}
      {#if status && review === null}<p class="decision-status" role="status" aria-live="polite">{status}</p>{/if}
      <div class="decision-actions"><Button type="submit" disabled={locked || !valid} aria-busy={locked}>{locked ? t('admin.assessment.decision.working') : t('admin.assessment.decision.recordDecision')}</Button></div>
    </form>
  {:else}
    <p class="decision-status" role="status">{t('admin.assessment.decision.runUnavailable')}</p>
  {/if}

  <Dialog open={review !== null} title={t('admin.assessment.decision.confirmDecision')} wide onClose={locked ? undefined : onClose}>
    {#snippet children()}
      {#if review}
        <dl class="decision-review">
          <dt>{t('admin.assessment.decision.projectName')}</dt><dd>{review.projectName}</dd>
          <dt>{t('admin.assessment.decision.projectId')}</dt><dd>{review.projectId}</dd>
          <dt>{t('admin.assessment.decision.runId')}</dt><dd>#{review.runId}</dd>
          <dt>{t('admin.assessment.decision.generation')}</dt><dd>{review.generation}</dd>
          <dt>{t('admin.assessment.decision.mapping')}</dt><dd>{mappingLabel(review.outcomeMapping)} ({review.outcomeMapping})</dd>
          <dt>{t('admin.assessment.decision.capability')}</dt><dd>{review.capabilityId}</dd>
          <dt>{t('admin.assessment.decision.decision')}</dt><dd>{decisionLabel(review.decision)} ({review.decision})</dd>
          <dt>{t('admin.assessment.decision.expiry')}</dt><dd>{review.waiverExpiresAt ?? t('admin.assessment.decision.notApplicable')}</dd>
          <dt>{t('admin.assessment.decision.reason')}</dt><dd>{review.reason}</dd>
        </dl>
        {@render impact()}
        {#if status}<p class="decision-status" role="status" aria-live="polite">{status}</p>{/if}
      {/if}
    {/snippet}
    {#snippet footer()}
      <div class="decision-actions">
        <Button variant="secondary" onclick={onClose} disabled={locked}>{t('admin.assessment.decision.cancel')}</Button>
        <Button onclick={confirm} disabled={locked} aria-busy={locked}>{locked ? t('admin.assessment.decision.working') : t('admin.assessment.decision.confirmDecision')}</Button>
      </div>
    {/snippet}
  </Dialog>
{/if}

<style>
  .decision-form, .decision-field, .decision-impact, .decision-review { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-2); }
  .decision-field label, dt { font-weight: var(--weight-semibold); }
  select, textarea, input { font: inherit; width: 100%; min-width: 0; min-height: var(--control-height); padding: var(--space-2); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); }
  p, ul, dl, dd { margin: 0; font-size: var(--text-sm); color: var(--text-secondary); }
  .decision-impact { padding-inline-start: var(--space-5); margin-block: var(--space-2); }
  dd { overflow-wrap: anywhere; }
  [role="alert"] { color: var(--danger-fg); }
  .decision-actions { display: flex; justify-content: flex-end; gap: var(--space-2); flex-wrap: wrap; }
  select:focus-visible, input:focus-visible, textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  @media (max-width: 767px), (pointer: coarse) {
    select, textarea, input, .decision-actions :global(button) { min-height: var(--touch-target-min); white-space: normal; }
  }

  @media (forced-colors: active) {
    select:focus-visible, input:focus-visible, textarea:focus-visible { outline-color: Highlight; }
  }
</style>
