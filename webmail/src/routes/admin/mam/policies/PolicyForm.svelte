<script lang="ts">
  import Button from '$lib/components/ui/Button.svelte';
  import Input from '$lib/components/ui/Input.svelte';
  import type { MAMPolicyListResponse } from '$lib/admin/client';
  import { t } from '$lib/i18n';
  import { parseGroupId, policyProblem } from '../policyFields';
  import { allowedChange, supportedGroup, type PolicyChange } from './policyChanges';

  interface Props {
    scope: 'global' | 'group';
    current: MAMPolicyListResponse;
    disabled: boolean;
    onSave: (change: PolicyChange) => void;
  }

  let { scope, current, disabled, onSave }: Props = $props();

  type Problem = 'keyEmpty' | 'keyLength' | 'keyFormat' | 'valueEmpty' | 'valueLength';

  function problemText(problem: Problem): string {
    if (problem === 'keyEmpty') return t('admin.policy_review.keyEmpty');
    if (problem === 'keyLength') return t('admin.policy_review.keyLength');
    if (problem === 'keyFormat') return t('admin.policy_review.keyFormat');
    if (problem === 'valueEmpty') return t('admin.policy_review.valueEmpty');
    return t('admin.policy_review.valueLength');
  }

  function focusField(id: string): void {
    document.getElementById(id)?.focus();
  }

  let globalKey = $state('');
  let globalValue = $state('');
  let globalKeyError = $state('');
  let globalValueError = $state('');

  function submitGlobal(event: SubmitEvent): void {
    event.preventDefault();
    if (disabled) return;
    globalKeyError = '';
    globalValueError = '';
    let firstInvalid = '';
    const problem = policyProblem(globalKey, globalValue);
    if (problem === 'valueEmpty' || problem === 'valueLength') {
      globalValueError = problemText(problem);
      firstInvalid = 'policy-global-value';
    } else if (problem) {
      globalKeyError = problemText(problem);
      firstInvalid = 'policy-global-key';
    }
    if (firstInvalid) { focusField(firstInvalid); return; }
    const change: PolicyChange = { scope: 'global', action: 'save', key: globalKey, value: globalValue };
    if (!allowedChange(change, current)) {
      globalKeyError = t('admin.policy_review.form_readOnly');
      focusField('policy-global-key');
      return;
    }
    onSave(change);
  }

  let groupType = $state('department');
  let groupId = $state('');
  let groupKey = $state('');
  let groupValue = $state('');
  let typeError = $state('');
  let groupIdError = $state('');
  let groupKeyError = $state('');
  let groupValueError = $state('');

  function submitGroup(event: SubmitEvent): void {
    event.preventDefault();
    if (disabled) return;
    typeError = '';
    groupIdError = '';
    groupKeyError = '';
    groupValueError = '';
    let firstInvalid = '';
    if (!supportedGroup(groupType)) {
      typeError = t('admin.policy_review.form_typeInvalid');
      firstInvalid = 'policy-group-type';
    }
    const parsedId = parseGroupId(groupId);
    if (parsedId === null) {
      groupIdError = t('admin.policy_review.form_groupIdInvalid');
      if (!firstInvalid) firstInvalid = 'policy-group-id';
    }
    const problem = policyProblem(groupKey, groupValue);
    if (problem === 'valueEmpty' || problem === 'valueLength') {
      groupValueError = problemText(problem);
      if (!firstInvalid) firstInvalid = 'policy-group-value';
    } else if (problem) {
      groupKeyError = problemText(problem);
      if (!firstInvalid) firstInvalid = 'policy-group-key';
    }
    if (firstInvalid) { focusField(firstInvalid); return; }
    if (parsedId === null) return;
    const change: PolicyChange = { scope: 'group', groupType, groupId: parsedId, action: 'save', key: groupKey, value: groupValue };
    if (!allowedChange(change, current)) {
      groupKeyError = t('admin.policy_review.form_readOnly');
      focusField('policy-group-key');
      return;
    }
    onSave(change);
  }
</script>

{#if scope === 'global'}
  <form class="policy-form" aria-label={t('admin.policy_review.page_global_heading')} onsubmit={submitGlobal} novalidate>
    <p class="policy-form__help">{t('admin.policy_review.form_valueHelp')}</p>
    <div class="policy-form__grid">
      <Input id="policy-global-key" label={t('admin.policy_review.form_policyKey')}
        bind:value={globalKey} error={globalKeyError} disabled={disabled}
        autocomplete="off" spellcheck={false} class="policy-form__control"
        oninput={() => { globalKeyError = ''; }} />
      <Input id="policy-global-value" label={t('admin.policy_review.form_policyValue')}
        bind:value={globalValue} error={globalValueError} disabled={disabled}
        autocomplete="off" spellcheck={false} class="policy-form__control"
        oninput={() => { globalValueError = ''; }} />
    </div>
    <div class="policy-form__actions">
      <Button type="submit" disabled={disabled} class="policy-form__submit">{t('admin.policy_review.form_saveGlobal')}</Button>
    </div>
  </form>
{:else}
  <form class="policy-form" aria-label={t('admin.policy_review.page_group_heading')} onsubmit={submitGroup} novalidate>
    <p class="policy-form__help">{t('admin.policy_review.form_valueHelp')}</p>
    <p class="policy-form__help">{t('admin.policy_review.form_groupHelp')}</p>
    <div class="policy-form__grid">
      <div class="policy-form__field">
        <label class="policy-form__label" for="policy-group-type">{t('admin.policy_review.form_targetType')}</label>
        <select id="policy-group-type" class="policy-form__select" class:policy-form__select--error={!!typeError}
          bind:value={groupType} disabled={disabled} aria-invalid={typeError ? 'true' : undefined}
          aria-describedby={typeError ? 'policy-group-type-error' : undefined}
          onchange={() => { typeError = ''; }}>
          <option value="department">{t('admin.policy_review.form_typeDepartment')}</option>
          <option value="role">{t('admin.policy_review.form_typeRole')}</option>
          <option value="domain">{t('admin.policy_review.form_typeDomain')}</option>
        </select>
        {#if typeError}
          <span class="policy-form__error" id="policy-group-type-error">{typeError}</span>
        {/if}
      </div>
      <Input id="policy-group-id" label={t('admin.policy_review.form_groupId')} type="text" inputmode="numeric"
        bind:value={groupId} error={groupIdError} disabled={disabled}
        autocomplete="off" spellcheck={false} class="policy-form__control"
        oninput={() => { groupIdError = ''; }} />
      <Input id="policy-group-key" label={t('admin.policy_review.form_policyKey')}
        bind:value={groupKey} error={groupKeyError} disabled={disabled}
        autocomplete="off" spellcheck={false} class="policy-form__control"
        oninput={() => { groupKeyError = ''; }} />
      <Input id="policy-group-value" label={t('admin.policy_review.form_policyValue')}
        bind:value={groupValue} error={groupValueError} disabled={disabled}
        autocomplete="off" spellcheck={false} class="policy-form__control"
        oninput={() => { groupValueError = ''; }} />
    </div>
    <div class="policy-form__actions">
      <Button type="submit" disabled={disabled} class="policy-form__submit">{t('admin.policy_review.form_saveGroup')}</Button>
    </div>
  </form>
{/if}

<style>
  .policy-form { display: flex; flex-direction: column; gap: var(--space-3); min-width: 0; font-family: var(--font-sans); }
  .policy-form__help { margin: 0; color: var(--text-caption); font-size: var(--text-sm); overflow-wrap: anywhere; }
  .policy-form__grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); align-items: start; }
  .policy-form__field { display: flex; flex-direction: column; gap: var(--field-stack-gap); min-width: 0; font-family: var(--font-sans); }
  .policy-form__label { font-size: var(--text-sm); font-weight: var(--weight-medium); color: var(--text-primary); overflow-wrap: anywhere; }
  .policy-form__select { box-sizing: border-box; height: var(--control-height); width: 100%; min-width: 0; padding: 0 calc(var(--space-2) + var(--space-0-5)); font-family: var(--font-sans); font-size: var(--text-sm); color: var(--text-primary); background: var(--surface-card); border: 1px solid var(--border-default); border-radius: var(--radius-sm); transition: border-color var(--duration-fast) var(--ease-out), box-shadow var(--duration-fast) var(--ease-out); }
  .policy-form__select:hover:not(:disabled, :focus) { border-color: var(--border-strong); }
  .policy-form__select:focus-visible { outline: none; border-color: var(--accent); box-shadow: var(--focus-ring); }
  .policy-form__select:disabled { background: var(--surface-sunken); color: var(--text-disabled); cursor: not-allowed; }
  .policy-form__select--error { border-color: var(--danger-solid); }
  .policy-form__select--error:focus-visible { border-color: var(--danger-solid); box-shadow: var(--focus-ring); }
  .policy-form__error { font-size: var(--text-sm); color: var(--danger-fg); overflow-wrap: anywhere; }
  .policy-form__actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: var(--space-2); }

  @media (max-width: 767px) {
    .policy-form__grid { grid-template-columns: minmax(0, 1fr); }
    .policy-form__actions { justify-content: stretch; }
    :global(.policy-form__submit) { width: 100%; }
  }

  @media (max-width: 767px), (pointer: coarse) {
    :global(.policy-form__control), :global(.policy-form__select), :global(.policy-form__submit) { min-height: calc(var(--control-height-lg) + var(--space-1)); }
  }

  @media (max-height: 480px) and (orientation: landscape) {
    .policy-form { gap: var(--space-2); }
    .policy-form__grid { gap: var(--space-2); }
  }

  @media (forced-colors: active) {
    .policy-form__select { border-color: ButtonBorder; background: Canvas; color: CanvasText; }
    .policy-form__select:focus-visible { outline: 2px solid Highlight; outline-offset: 2px; border-color: Highlight; }
    .policy-form__select:disabled { background: Canvas; color: GrayText; border-color: GrayText; }
    .policy-form__error { color: CanvasText; }
  }
</style>
