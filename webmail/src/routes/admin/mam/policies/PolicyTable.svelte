<svelte:options runes={true} />

<script lang='ts'>
  import type { MAMGroupPolicyItem, MAMPolicyItem, MAMPolicyListResponse } from '$lib/admin/client';
  import { Button } from '$lib/components/ui';
  import { localeCode, t } from '$lib/i18n';
  import { validFields, supportedGroup, type PolicyChange } from './policyChanges';

  interface Props {
    scope: 'global' | 'group';
    current: MAMPolicyListResponse;
    canWrite: boolean;
    disabled: boolean;
    onReview: (change: PolicyChange, subject: string) => void;
  }

  let { scope, current, canWrite, disabled, onReview }: Props = $props();

  type TableRow = { id: string; groupType: string; groupId: number | null; policyKey: string; policyValue: string; updatedAt: string };

  function globalRow(policy: MAMPolicyItem): TableRow {
    return {
      id: `global:${policy.policy_key}`,
      groupType: '',
      groupId: null,
      policyKey: policy.policy_key,
      policyValue: policy.policy_value,
      updatedAt: policy.updated_at,
    };
  }

  function groupRow(policy: MAMGroupPolicyItem): TableRow {
    return {
      id: JSON.stringify([policy.group_type, policy.group_id, policy.policy_key]),
      groupType: policy.group_type,
      groupId: policy.group_id,
      policyKey: policy.policy_key,
      policyValue: policy.policy_value,
      updatedAt: policy.updated_at,
    };
  }

  const rows = $derived(scope === 'global' ? current.global.map(globalRow) : current.groups.map(groupRow));

  function reviewChange(row: TableRow): PolicyChange | null {
    if (scope === 'global') {
      if (row.policyValue === '') return null;
      const change: PolicyChange = { scope: 'global', action: 'clear', key: row.policyKey, value: row.policyValue };
      return validFields(change.key, change.value) ? change : null;
    }
    if (row.groupId === null || !supportedGroup(row.groupType)) return null;
    const change: PolicyChange = { scope: 'group', groupType: row.groupType, groupId: row.groupId, action: 'remove', key: row.policyKey, value: row.policyValue };
    return validFields(change.key, change.value) ? change : null;
  }

  function groupTypeLabel(value: string): string {
    if (value === 'department') return t('admin.policy_review.table_group_type_department');
    if (value === 'role') return t('admin.policy_review.table_group_type_role');
    if (value === 'domain') return t('admin.policy_review.table_group_type_domain');
    return value;
  }

  function subjectOf(row: TableRow): string {
    if (scope === 'global') return t('admin.policy_review.table_global_subject');
    const id = row.groupId === null ? '' : String(row.groupId);
    return `${groupTypeLabel(row.groupType)} ${id} · ${t('admin.policy_review.table_name_unavailable')}`;
  }

  function formatDate(value: string): string {
    if (!value) return t('admin.policy_review.table_timestamp_unavailable');
    const instant = Date.parse(value);
    return Number.isNaN(instant)
      ? t('admin.policy_review.table_timestamp_unavailable')
      : new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23' }).format(instant);
  }

  function reviewRow(row: TableRow): void {
    if (!canWrite || disabled) return;
    const change = reviewChange(row);
    if (!change) return;
    onReview(change, subjectOf(row));
  }
</script>

{#if rows.length === 0}
  <p class='empty-state'>
    {scope === 'global'
      ? t('admin.policy_review.table_no_global_policies')
      : t('admin.policy_review.table_no_group_policies')}
  </p>
{:else}
  {#if !canWrite}
    <p class='read-only-note'>{t('admin.policy_review.table_read_only')}</p>
  {/if}
  <!-- The policy table can scroll horizontally on narrow viewports and needs keyboard access. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div
    class='table-scroll'
    role='region'
    aria-label={scope === 'global'
      ? t('admin.policy_review.table_global_table_region')
      : t('admin.policy_review.table_group_table_region')}
    tabindex='0'
  >
    <table class='policy-table'>
      <thead>
        <tr>
          {#if scope === 'group'}
            <th scope='col'>{t('admin.policy_review.table_group_type')}</th>
            <th scope='col'>{t('admin.policy_review.table_group_id')}</th>
          {/if}
          <th scope='col'>{t('admin.policy_review.table_key')}</th>
          <th scope='col'>{t('admin.policy_review.table_value')}</th>
          <th scope='col'>{t('admin.policy_review.table_updated')}</th>
          <th scope='col'>{t('admin.policy_review.table_actions')}</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as row (row.id)}
          {@const change = reviewChange(row)}
          <tr>
            {#if scope === 'group'}
              <td>{groupTypeLabel(row.groupType)}<br /><span class="muted">{t('admin.policy_review.table_name_unavailable')}</span></td>
              <td class='mono'>{row.groupId}</td>
            {/if}
            <td class='mono key-cell'>{row.policyKey}</td>
            <td class='value-cell'>
              {#if row.policyValue === ''}
                <span class='empty-value'>{t('admin.policy_review.table_empty_value_retained')}</span>
              {:else}
                <span class='mono'>{row.policyValue}</span>
              {/if}
            </td>
            <td class='muted'>{formatDate(row.updatedAt)}</td>
            <td class='actions'>
              {#if canWrite && change}
                <Button
                  variant={scope === 'global' ? 'secondary' : 'danger'}
                  size='sm'
                  disabled={disabled}
                  onclick={() => reviewRow(row)}
                  aria-label={`${scope === 'global'
                    ? t('admin.policy_review.table_clear_value')
                    : t('admin.policy_review.table_remove')} ${row.policyKey} · ${subjectOf(row)}`}
                >
                  {scope === 'global'
                    ? t('admin.policy_review.table_clear_value')
                    : t('admin.policy_review.table_remove')}
                </Button>
              {:else if scope === 'global' && row.policyValue === ''}
                <span class='readonly'>{t('admin.policy_review.table_no_action')}</span>
              {:else}
                <span class='readonly'>{t('admin.policy_review.table_row_read_only')}</span>
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<style>
  .key-cell, .value-cell { white-space: pre-wrap; overflow-wrap: anywhere; }
  .policy-table { width: 100%; min-width: 40rem; border-collapse: collapse; color: inherit; background: var(--surface-card); }
  .table-scroll { max-width: 100%; overflow-x: auto; min-width: 0; border: thin solid var(--border-default); border-radius: var(--radius-md); }
  .table-scroll:focus-visible { outline: 2px solid var(--accent); outline-offset: calc(-1 * var(--space-1)); box-shadow: var(--focus-ring); }
  th, td { text-align: start; padding: var(--space-2); border-block-end: thin solid var(--border-default); vertical-align: top; }
  th { font-size: var(--text-sm); white-space: nowrap; }
  th:last-child, td:last-child { border-inline-end: 0; }
  .mono { font-family: var(--font-mono); font-size: var(--text-sm); white-space: pre-wrap; overflow-wrap: anywhere; }
  .key-cell { min-width: 10rem; }
  .value-cell { min-width: 12rem; }
  .muted, .readonly, .empty-value { color: var(--text-secondary); font-size: var(--text-sm); }
  .empty-value { font-style: italic; }
  .empty-state, .read-only-note { margin: 0; padding: var(--space-3); color: var(--text-secondary); font-size: var(--text-sm); }
  .read-only-note { border: thin solid var(--border-default); border-radius: var(--radius-md); background: var(--surface-card); }
  .actions :global(.sj-btn) { white-space: normal; }

  @media (max-width: 48rem), (pointer: coarse) {
    .actions :global(.sj-btn) { min-height: var(--touch-target-min); min-width: var(--touch-target-min); }
  }

  @media (forced-colors: active) {
    .table-scroll, th, td, .read-only-note { border-color: CanvasText; }
    .table-scroll:focus-visible { outline-color: Highlight; }
    .muted, .readonly, .empty-value, .empty-state, .read-only-note { color: CanvasText; }
  }
</style>
