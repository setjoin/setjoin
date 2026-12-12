<svelte:options runes={true} />

<script lang="ts">
	import { untrack } from 'svelte';
	import { Button, Input, Select, Switch } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { useUnsavedGuard } from '$lib/composables/unsaved-guard.svelte';
	import UnsavedGuardDialog from '$lib/composables/UnsavedGuardDialog.svelte';
	import type { DlpDraft, DlpPattern } from '$lib/admin/policy-replay';
	import PolicyPreview from './PolicyPreview.svelte';

	let { pattern, canSave, save, close }: {
		pattern?: DlpPattern;
		canSave: boolean;
		save: (draft: DlpPattern) => Promise<void>;
		close: () => void;
	} = $props();
	const initial = untrack(() => pattern);
	const actions: Record<string, DlpDraft['action']> = {
		critical: 'block', high: 'quarantine', medium: 'notify_admin', low: 'warn'
	};
	let name = $state(initial?.name ?? '');
	let regex = $state(initial?.regex ?? '');
	let severity = $state(initial?.severity ?? 'medium');
	let enabled = $state(initial?.enabled ?? true);
	let keywords = $state('');
	let confidence = $state('100');
	let extensions = $state('');
	let size = $state('0');
	let dirty = $state(false);
	let saving = $state(false);
	let failed = $state(false);
	const guard = useUnsavedGuard(() => dirty);

	function terms(text: string): string[] {
		return text.split(',').map(item => item.trim()).filter(Boolean);
	}

	const draft = $derived.by((): DlpDraft | null => {
		const blockedFileTypes = terms(extensions).map(ext => ext.replace(/^\./, ''));
		const regexPatterns = regex.trim() ? [regex] : [];
		const words = terms(keywords);
		const maxAttachmentSize = Number(size);
		const minConfidence = Number(confidence) / 100;
		if (!size || !Number.isSafeInteger(maxAttachmentSize) || maxAttachmentSize < 0
			|| !confidence || !(minConfidence >= 0 && minConfidence <= 1)
			|| !(regexPatterns.length || words.length || blockedFileTypes.length || maxAttachmentSize)) return null;
		return { regexPatterns, keywords: words, minConfidence, blockedFileTypes, maxAttachmentSize, action: actions[severity] };
	});

	async function submit(event: SubmitEvent) {
		event.preventDefault();
		if (!canSave || saving || !name.trim() || !regex.trim()) return;
		saving = true;
		failed = false;
		try {
			await save({ name: name.trim(), regex, severity, enabled });
			dirty = false;
			close();
		} catch {
			failed = true;
		} finally {
			saving = false;
		}
	}
</script>

<form onsubmit={submit} oninput={() => { dirty = true; failed = false; }}>
	<div class="fields">
		<Input type="text" label={t('policyReplay.patternName')} placeholder={t('policyReplay.patternName')} disabled={saving} bind:value={name} />
		<Input type="text" label={t('policyReplay.patternRegex')} placeholder={t('policyReplay.patternRegex')} disabled={saving} mono bind:value={regex} />
		<Select label={t('policyReplay.severity')} disabled={saving} bind:value={severity}
			options={Object.keys(actions).map(key => ({ value: key, label: t('policyReplay.' + key) }))} />
		<Switch checked={enabled} disabled={saving} label={t('admin.common.enabled')} onchange={() => { dirty = true; enabled = !enabled; }} />
	</div>
	<strong>{t('policyReplay.advanced')}</strong>
	<p>{t('policyReplay.hint')}</p>
	<div class="fields">
		<Input type="text" label={t('policyReplay.keywords')} disabled={saving} bind:value={keywords} />
		<Input type="number" min="0" max="100" label={t('policyReplay.confidence')} disabled={saving} bind:value={confidence} />
		<Input type="text" label={t('policyReplay.extensions')} disabled={saving} bind:value={extensions} />
		<Input type="number" min="0" label={t('policyReplay.size')} disabled={saving} bind:value={size} />
	</div>
	<PolicyPreview {draft} />
	{#if failed && canSave}<p role="alert">{t('policyReplay.dlpFailed')}</p>{/if}
	<div>
		<Button type="submit" size="sm" disabled={!canSave || saving || !name.trim() || !regex.trim()}>{t('common.save')}</Button>
		<Button type="button" variant="ghost" size="sm" disabled={saving} onclick={close}>{t('common.cancel')}</Button>
	</div>
</form>

<UnsavedGuardDialog {guard} />

<style>
	form, .fields { display: grid; gap: var(--space-3); }
	form { margin-bottom: var(--space-4); }
	.fields { grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); align-items: center; }
	p { margin: 0; color: var(--text-secondary); }
	[role="alert"] { color: var(--danger-fg); }
</style>
