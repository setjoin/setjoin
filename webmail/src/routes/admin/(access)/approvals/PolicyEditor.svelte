<svelte:options runes={true} />

<!--
	PolicyEditor — dialog panel for creating or editing an approval policy.
	Emits onsave with the policy payload or oncancel.
-->

<script lang="ts">
	import { Dialog, Button, Input, Switch, Textarea } from '$lib/components/ui';
	import { normalize, required, maxLength } from '$lib/validation';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';
	import type { ApprovalPolicy, ApprovalConsumerType, ApproverSpec } from '$lib/admin/client';
	import ApproverSpecPicker from './ApproverSpecPicker.svelte';

	interface Props {
		open: boolean;
		/** null = create mode; defined = edit mode. */
		policy: ApprovalPolicy | null;
		consumerType: ApprovalConsumerType;
		onsave?: (data: Omit<ApprovalPolicy, 'id' | 'createdAt' | 'updatedAt' | 'priority'>) => void | Promise<void>;
		oncancel?: () => void;
	}

	let { open, policy, consumerType, onsave, oncancel }: Props = $props();

	// Use $derived to react to prop changes (policy edit vs new)
	// Upper bound per field from the policy HTTP adapter's 1 MiB body
	// limit. The server checks the encoded request size.
	const maxFieldLength = 1 << 20;
	let name = $state('');
	let enabled = $state(true);
	let requiresApproval = $state(true);
	let conditionsStr = $state('{}');
	let approverSpec = $state<ApproverSpec>({ kind: 'default_admin' });
	let nameError = $state('');
	let conditionsError = $state('');
	let saving = $state(false);
	let saveError = $state('');

	$effect(() => {
		if (!open) return;
		name = policy?.name ?? '';
		enabled = policy?.enabled ?? true;
		requiresApproval = policy?.requiresApproval ?? true;
		conditionsStr = policy?.conditions ? JSON.stringify(policy.conditions, null, 2) : '{}';
		approverSpec = policy?.approverSpec ?? { kind: 'default_admin' };
		nameError = '';
		conditionsError = '';
		saveError = '';
	});

	let allowSkip = $derived(consumerType !== 'drive.share' && consumerType !== 'drive.export');

	function validId(value: unknown): boolean {
		return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
	}

	// A legacy root skip has no matching radio. Require an explicit choice
	// before resaving it, rather than silently changing who can approve.
	let validApprover = $derived.by(() => {
		switch (approverSpec.kind) {
			case 'default_admin': return true;
			case 'named': return validId(approverSpec.userId);
			case 'role_group': return validId(approverSpec.roleGroupId);
			case 'manager': return (approverSpec.fallback ?? []).every((step) =>
				step.kind === 'default_admin' || (step.kind === 'skip' && allowSkip) ||
				(step.kind === 'named' && validId(step.userId))
			);
			default: return false;
		}
	});

	const hints: Record<ApprovalConsumerType, string> = {
		'rbac.jit_activation': 'admin.approvals.editor.conditions_empty',
		'mail.group_moderation': 'admin.approvals.editor.conditions_empty',
		'mail.external_send': 'admin.approvals.editor.conditions_mail',
		'guest.invite': 'admin.approvals.editor.conditions_guest',
		'drive.share': 'admin.approvals.editor.conditions_share',
		'drive.export': 'admin.approvals.editor.conditions_export',
	};

	function validCondition(key: string, value: unknown): boolean {
		switch (consumerType) {
			case 'mail.external_send':
				if (key === 'external') return typeof value === 'boolean';
				return key === 'recipient_domain' && typeof value === 'string' && !!value.trim();
			case 'guest.invite':
				if (key === 'host_domain_id') return validId(value);
				return key === 'invited_domain' && typeof value === 'string' && !!value.trim();
			case 'drive.share':
			case 'drive.export':
				if (key === 'space_id') return validId(value);
				if (key === 'classification') return value === 'regular' || value === 'secure' || value === 'gxp';
				return consumerType === 'drive.export' && key === 'action' && (value === 'download' || value === 'print');
			default: return false;
		}
	}

	function readConditions(): Record<string, unknown> | null {
		if (maxLength(maxFieldLength)(conditionsStr)) return null;
		try {
			const parsed = JSON.parse(conditionsStr);
			if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
			// F10 conditions are flat. Count separators outside JSON strings so
			// duplicate keys (including escaped aliases) cannot collapse on save.
			const syntax = conditionsStr.replace(/"(?:\\.|[^"\\])*"/g, '');
			const fields = Object.entries(parsed);
			if (syntax.split(':').length !== fields.length + 1 || /[0-9][.eE]/.test(syntax)) return null;
			return fields.every(([key, value]) => validCondition(key, value)) ? parsed : null;
		} catch {
			return null;
		}
	}

	async function submit() {
		if (saving || !validApprover) return;
		const policyName = normalize(name);
		nameError = required(t('admin.approvals.editor.name_required'))(policyName)
			?? maxLength(maxFieldLength, t('admin.approvals.editor.name_too_long'))(policyName) ?? '';
		const conditions = readConditions();
		conditionsError = conditions ? '' : t('admin.approvals.editor.conditions_invalid');
		if (!conditions || nameError) return;
		saving = true;
		saveError = '';
		try {
			await onsave?.({
				consumerType,
				name: policyName,
				enabled,
				conditions,
				requiresApproval,
				approverSpec,
			});
		} catch (e) {
			saveError = parseError(e).message;
		} finally {
			saving = false;
		}
	}
</script>

<Dialog {open} title={policy ? t('admin.approvals.editor.title_edit') : t('admin.approvals.editor.title_create')} onClose={saving ? undefined : oncancel}>
	<form
		class="pe-form"
		inert={saving}
		aria-busy={saving}
		onsubmit={(e) => {
			e.preventDefault();
			void submit();
		}}
	>
		<!-- Name -->
		<div class="pe-field">
			<Input label={t('admin.approvals.editor.name_label')} bind:value={name} required maxlength={maxFieldLength} />
			{#if nameError}
				<p class="pe-error" role="alert">{nameError}</p>
			{/if}
		</div>

		<!-- Consumer (read-only label) -->
		<div class="pe-field">
			<span class="pe-label">{t('admin.approvals.editor.consumer_label')}</span>
			<span class="pe-readonly">{consumerType}</span>
		</div>

		<!-- Enabled -->
		<div class="pe-field pe-field--row">
			<span class="pe-label">{t('admin.approvals.editor.enabled_label')}</span>
			<Switch aria-label={t('admin.approvals.editor.enabled_label')} bind:checked={enabled} />
		</div>

		<!-- Requires approval -->
		<div class="pe-field pe-field--row">
			<span class="pe-label">{t('admin.approvals.editor.requires_approval_label')}</span>
			<Switch aria-label={t('admin.approvals.editor.requires_approval_label')} bind:checked={requiresApproval} />
		</div>

		<Textarea
			label={t('admin.approvals.editor.conditions_label')}
			rows={4}
			required
			maxlength={maxFieldLength}
			bind:value={conditionsStr}
			hint={t(hints[consumerType])}
			error={conditionsError ? t(hints[consumerType]) : ''}
		/>
		{#if conditionsError}
			<p class="pe-error" role="alert">{conditionsError}</p>
		{/if}

		<!-- Approver spec -->
		<div class="pe-field">
			<ApproverSpecPicker {allowSkip} value={approverSpec} onchange={(spec) => (approverSpec = spec)} />
			{#if !validApprover}
				<p class="pe-error" role="alert">{t('admin.approvals.editor.invalid_approver')}</p>
			{/if}
		</div>

		{#if saveError}
			<p class="pe-error" role="alert">{saveError}</p>
		{/if}
		<div class="pe-actions">
			<Button variant="ghost" type="button" disabled={saving} onclick={oncancel}>{t('admin.approvals.editor.cancel')}</Button>
			<Button variant="primary" type="submit" disabled={saving || !validApprover}>{t('admin.approvals.editor.save')}</Button>
		</div>
	</form>
</Dialog>

<style>
	.pe-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
		min-width: 0;
	}
	.pe-field {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.pe-field--row {
		flex-direction: row;
		align-items: center;
		justify-content: space-between;
	}
	.pe-label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}
	.pe-readonly {
		font-size: var(--text-sm);
		color: var(--text-caption);
		font-family: var(--font-mono);
	}
	.pe-error {
		font-size: var(--text-sm);
		color: var(--danger-fg);
		margin: 0;
	}
	.pe-actions {
		display: flex;
		justify-content: flex-end;
		gap: var(--space-2);
		padding-top: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
</style>
