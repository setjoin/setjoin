<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Input, Select, Textarea, Card, Button, showToast } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import PolicyPreview from './PolicyPreview.svelte';
	import { adminRuleUpdate, type AdminRule } from '$lib/admin/client';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import { createTransportRule, type TransportDraft } from '$lib/admin/policy-replay';

	let { rule, close, saved, onBusyChange, disabled = false }: {
		rule: AdminRule | null;
		close: () => void;
		saved: () => Promise<void>;
		onBusyChange?: (busy: boolean) => void;
		disabled?: boolean;
	} = $props();
	const initial = untrack(() => rule);
	let name = $state(initial?.name ?? '');
	let saving = $state(false);
	$effect(() => {
		onBusyChange?.(saving);
		return () => onBusyChange?.(false);
	});
	let failed = $state(false);
	let dirty = $state(false);
	const guard = useUnsavedGuard(() => dirty);
	const leaf = Array.isArray(initial?.conditions) && initial.conditions.length === 1 ? initial.conditions[0] : null;
	const single = initial?.actions?.length === 1 ? initial.actions[0] : null;
	let conditions = $state(JSON.stringify(initial?.conditions ?? [], null, 2));
	let program = $state(JSON.stringify(initial?.actions ?? [], null, 2));
	const fields = ['subject', 'from_addr', 'sender_domain', 'body', 'list_id', 'to_or_cc'];
	const operators = ['contains', 'equals', 'starts_with', 'matches_regex', 'in_list', 'not_contains', 'not_equals'];
	const actions = ['flag', 'mark_read', 'archive', 'delete', 'mute_thread', 'discard'];
	const simple = leaf && 'field' in leaf && fields.includes(leaf.field) && operators.includes(leaf.op)
		&& typeof leaf.value === 'string' && single && actions.includes(single.type) && !single.params;
	let custom = $state(!!initial && !simple);
	let field = $state(simple ? leaf.field : 'subject');
	let op = $state(simple ? leaf.op : 'contains');
	let value = $state(simple ? String(leaf.value) : '');
	let action = $state(simple ? single.type : 'flag');

	const draft = $derived.by((): TransportDraft | null => {
		if (!custom) return value.trim() ? { conditions: [{ field, op, value }], actions: [{ type: action }] } : null;
		try {
			const parsed: TransportDraft = { conditions: JSON.parse(conditions), actions: JSON.parse(program) };
			return parsed.conditions && typeof parsed.conditions === 'object' && Array.isArray(parsed.actions) ? parsed : null;
		} catch {
			return null;
		}
	});

	function editProgram() {
		conditions = JSON.stringify(draft?.conditions ?? [], null, 2);
		program = JSON.stringify(draft?.actions ?? [{ type: action }], null, 2);
		custom = true;
	}

	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (!draft || !name.trim() || saving || disabled) return;
		saving = true;
		failed = false;
		try {
			if (initial) await adminRuleUpdate(initial.id, { name: name.trim(), ...draft });
			else await createTransportRule(name.trim(), draft);
			dirty = false;
			showToast(t(initial ? 'rules.updated' : 'rules.created'));
			await saved();
			close();
		} catch {
			failed = true;
		} finally {
			saving = false;
		}
	}
</script>

<Card title={t(initial ? 'policyReplay.editRule' : 'policyReplay.newRule')}>
	{#snippet children()}
		<form class="editor" onsubmit={save} oninput={() => { if (!saving && !disabled) { dirty = true; failed = false; } }}>
			<fieldset class="editor" disabled={saving || disabled}>
				<Input label={t('policyReplay.name')} required maxlength={200} bind:value={name} />
				{#if custom}
					<p>{t('policyReplay.jsonHint')}</p>
					<Textarea label={t('policyReplay.jsonConditions')} required rows={6} maxlength={65536} bind:value={conditions} />
					<Textarea label={t('policyReplay.jsonActions')} required rows={4} maxlength={65536} bind:value={program} />
					{#if !draft}<p role="alert">{t('policyReplay.invalid')}</p>{/if}
				{:else}
					<div class="fields">
						<Select label={t('policyReplay.field')} bind:value={field}
							options={fields.map(key => ({ value: key, label: t((['list_id', 'to_or_cc'].includes(key) ? 'policyReplay.' : 'rules.field.') + key) }))} />
						<Select label={t('policyReplay.operator')} bind:value={op}
							options={operators.map(key => ({ value: key, label: t('rules.op.' + key) }))} />
						<Input label={t('policyReplay.text')} required maxlength={1000} bind:value />
						<Select label={t('policyReplay.action')} bind:value={action}
							options={actions.map(key => ({ value: key, label: t((['archive', 'mute_thread', 'discard'].includes(key) ? 'policyReplay.' : 'rules.action.') + key) }))} />
					</div>
					<div><Button type="button" variant="ghost" size="sm" onclick={editProgram}>{t('policyReplay.editProgram')}</Button></div>
				{/if}
				<PolicyPreview {draft} />
				{#if !initial}<p>{t('policyReplay.newDisabled')}</p>{/if}
				{#if failed}<p role="alert">{t('policyReplay.saveFailed')}</p>{/if}
				<div>
					<Button type="submit" size="sm" disabled={!draft || !name.trim() || saving || disabled}>{t('rules.save')}</Button>
					<Button type="button" variant="ghost" size="sm" onclick={close} disabled={saving || disabled}>{t('common.cancel')}</Button>
				</div>
			</fieldset>
		</form>
	{/snippet}
</Card>

<UnsavedGuardDialog {guard} />

<style>
	p { margin: 0; color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
	.editor, .fields { display: grid; gap: var(--space-3); }
	.fields { grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); }
</style>
