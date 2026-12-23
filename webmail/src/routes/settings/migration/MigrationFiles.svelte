<svelte:options runes={true} />

<script lang="ts">
  import { Button } from '$lib/components/ui';
  import { t } from '$lib/i18n';
  import { filesProblem } from './migrationChoices';

  interface Props {
    source: 'imap' | 'ews';
    disabled: boolean;
    onStart: (strategy: string, ics: File | null, vcf: File | null) => void;
    onBack: () => void;
  }

  let { source, disabled, onStart, onBack }: Props = $props();

  const uid = $props.id();
  const headingId = `migration-files-heading-${uid}`;
  const icsId = `migration-files-ics-${uid}`;
  const vcfId = `migration-files-vcf-${uid}`;
  const conflictId = `migration-files-conflict-${uid}`;
  const errorId = `migration-files-error-${uid}`;

  let conflictStrategy = $state('skip');
  let ics = $state<File | null>(null);
  let vcf = $state<File | null>(null);
  let issue = $state<'empty' | 'large' | null>(null);
  let icsInput: HTMLInputElement | undefined = $state();
  let vcfInput: HTMLInputElement | undefined = $state();

  $effect(() => {
    if (source !== 'imap') {
      ics = null;
      vcf = null;
      issue = null;
    }
  });

  function focusIssue(): void {
    if (ics !== null && ics.size === 0) {
      icsInput?.focus();
      return;
    }
    if (vcf !== null && vcf.size === 0) {
      vcfInput?.focus();
      return;
    }
    if (ics !== null) {
      icsInput?.focus();
      return;
    }
    vcfInput?.focus();
  }

  function validate(preferred: HTMLInputElement | null): boolean {
    if (source === 'imap' && (ics !== null || vcf !== null)) {
      const problem = filesProblem(ics, vcf);
      if (problem !== null) {
        issue = problem;
        if (preferred) preferred.focus();
        else focusIssue();
        return false;
      }
    }
    issue = null;
    return true;
  }

  function chooseIcs(input: HTMLInputElement): void {
    ics = input.files?.[0] ?? null;
    validate(input);
  }

  function chooseVcf(input: HTMLInputElement): void {
    vcf = input.files?.[0] ?? null;
    validate(input);
  }

  function start(): void {
    if (disabled || !validate(null)) return;
    onStart(conflictStrategy, source === 'imap' ? ics : null, source === 'imap' ? vcf : null);
  }
</script>

<section class="migration-files" aria-labelledby={headingId}>
  <h2 id={headingId}>{t('settings.migration.step_upload.title')}</h2>
  {#if source === 'imap'}
    <div class="migration-field">
      <label class="migration-label" for={icsId}>{t('settings.migration.field.ics')}</label>
      <input bind:this={icsInput} id={icsId} class="sj-input-native migration-file" type="file" accept=".ics" disabled={disabled} aria-invalid={issue !== null ? 'true' : undefined} aria-describedby={issue !== null ? errorId : undefined} onchange={(event) => chooseIcs(event.currentTarget)} />
    </div>
    <div class="migration-field">
      <label class="migration-label" for={vcfId}>{t('settings.migration.field.vcf')}</label>
      <input bind:this={vcfInput} id={vcfId} class="sj-input-native migration-file" type="file" accept=".vcf" disabled={disabled} aria-invalid={issue !== null ? 'true' : undefined} aria-describedby={issue !== null ? errorId : undefined} onchange={(event) => chooseVcf(event.currentTarget)} />
    </div>
  {/if}
  <div class="migration-field">
    <label class="migration-label" for={conflictId}>{t('settings.migration.field.conflict')}</label>
    <select id={conflictId} class="migration-select" bind:value={conflictStrategy} disabled={disabled}>
      <option value="skip">{t('settings.migration.conflict.skip')}</option>
      <option value="overwrite">{t('settings.migration.conflict.overwrite')}</option>
      <option value="rename">{t('settings.migration.conflict.rename')}</option>
    </select>
  </div>
  {#if issue !== null}
    <p id={errorId} class="migration-error" role="alert">{issue === 'empty' ? t('settings.migration.files_empty') : t('settings.migration.files_large')}</p>
  {/if}
  <div class="migration-actions">
    <Button variant="primary" onclick={start} disabled={disabled}>{disabled ? t('settings.migration.starting') : t('settings.migration.start')}</Button>
    <Button variant="secondary" onclick={onBack} disabled={disabled}>{t('settings.migration.back')}</Button>
  </div>
</section>

<style>
  .migration-files { display: flex; flex-direction: column; gap: var(--space-4); min-width: 0; padding: var(--space-4); border: 1px solid var(--border-default); border-radius: var(--radius-sm); background: var(--surface-card); color: var(--text-primary); font-family: var(--font-sans); }
  .migration-files h2 { margin: 0; font-size: var(--text-xl); font-weight: var(--weight-semibold); overflow-wrap: anywhere; }
  .migration-field { display: flex; flex-direction: column; gap: var(--space-1); min-width: 0; }
  .migration-label { color: var(--text-primary); font-size: var(--text-sm); font-weight: var(--weight-medium); overflow-wrap: anywhere; }
  .migration-file, .migration-select { width: 100%; min-width: 0; max-width: 100%; box-sizing: border-box; }
  .migration-file { color: var(--text-primary); font-family: var(--font-sans); font-size: var(--text-sm); }
  .migration-select {
    padding: 0 var(--space-2);
    height: var(--control-height);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    font-family: var(--font-sans);
    font-size: var(--text-sm);
    color: var(--text-primary);
    background: var(--surface-card);
  }
  .migration-file:focus-visible, .migration-select:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .migration-error { margin: 0; color: var(--danger-fg); font-size: var(--text-sm); overflow-wrap: anywhere; }
  .migration-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); }

  @media (max-width: 767px), (pointer: coarse) {
    .migration-actions :global(.sj-btn) { min-height: var(--touch-target-min); white-space: normal; }
    .migration-file, .migration-select { min-height: var(--touch-target-min); }
  }

  @media (forced-colors: active) {
    .migration-files { border-color: CanvasText; background: Canvas; color: CanvasText; }
    .migration-label, .migration-file, .migration-select, .migration-error { color: CanvasText; }
    .migration-file:focus-visible, .migration-select:focus-visible { outline-color: Highlight; }
  }
</style>
