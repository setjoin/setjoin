<svelte:options runes={true} />

<script lang="ts">
	import { onMount } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Card, Select, Switch, Button, Dialog, Spinner, showToast } from '$lib/components/ui';
	import ReasonPrompt from './ReasonPrompt.svelte';
	import {
		adminFeatureList,
		adminFeatureSet,
		adminGetJitDefaults,
		adminPutJitDefaults,
	} from '$lib/admin/client';
	import { DURATION_PRESETS, splitWindow } from '$lib/admin/jitStatus';
	import { parseError } from '$lib/errors';
	import { t } from '$lib/i18n';

	let loadState = $state<'loading' | 'ready' | 'failed'>('loading');
	let error = $state('');
	let jitEnabled = $state(false);
	let pendingToggle = $state<boolean | null>(null);
	let savingToggle = $state(false);
	let savingDefaults = $state(false);

	let defaultMaxStr = $state('480');
	let defaultRequire = $state(false);

	function fmt(minutes: number): string {
		const w = splitWindow(minutes);
		return t(w.unit === 'hr' ? 'admin.jit.dur_hr' : 'admin.jit.dur_min', { n: String(w.n) });
	}

	let options = $derived(
		[...new SvelteSet<number>([...DURATION_PRESETS, Number(defaultMaxStr)])]
			.sort((a, b) => a - b)
			.map((m) => ({ value: String(m), label: fmt(m) }))
	);

	onMount(async () => {
		try {
			const [features, defaults] = await Promise.all([adminFeatureList(), adminGetJitDefaults()]);
			jitEnabled = features.find((f) => f.key === 'rbac.jit')?.enabled ?? false;
			defaultMaxStr = String(defaults.defaultMaxDurationMinutes);
			defaultRequire = defaults.defaultRequireJustification;
			loadState = 'ready';
		} catch (e) {
			loadState = 'failed';
			error = parseError(e).message;
		}
	});

	// Turning ON dormants every eligible admin; both directions require an audited reason.
	function onToggle(e: Event & { currentTarget: EventTarget & HTMLInputElement }) {
		pendingToggle = e.currentTarget.checked;
	}

	async function apply(reason: string) {
		if (savingToggle || pendingToggle === null) return;
		const enabled = pendingToggle;
		pendingToggle = null;
		savingToggle = true;
		error = '';
		try {
			await adminFeatureSet('rbac.jit', enabled, reason);
			jitEnabled = enabled;
		} catch (e) {
			error = parseError(e).message;
			jitEnabled = !enabled; // revert the optimistic flip
		} finally {
			savingToggle = false;
		}
	}

	function cancelToggle() {
		if (pendingToggle !== null) {
			jitEnabled = !pendingToggle; // revert the optimistic flip
		}
		pendingToggle = null;
	}

	async function saveDefaults() {
		if (savingDefaults || loadState !== 'ready') return;
		savingDefaults = true;
		error = '';
		try {
			await adminPutJitDefaults({
				defaultMaxDurationMinutes: Number(defaultMaxStr),
				defaultRequireJustification: defaultRequire,
			});
			showToast(t('admin.jit.defaults_saved'));
		} catch (e) {
			error = parseError(e).message;
		} finally {
			savingDefaults = false;
		}
	}
</script>

{#if error}<div class="sj-alert-danger" role="alert">{error}</div>{/if}

{#if loadState === 'loading'}
	<div class="jit-settings-loading"><Spinner size={20} label={t('common.loading')} /></div>
{:else if loadState === 'ready'}
	<Card>
		<div class="jit-settings">
			<Switch
				bind:checked={jitEnabled}
				disabled={savingToggle}
				label={t('admin.jit.toggle_label')}
				description={t('admin.jit.toggle_desc')}
				onchange={onToggle}
			/>
		</div>
	</Card>

	<Card>
		<div class="jit-settings">
			<div class="jit-settings-head">
				<strong>{t('admin.jit.defaults_title')}</strong>
				<span class="jit-settings-desc">{t('admin.jit.defaults_desc')}</span>
			</div>
			<Select label={t('admin.jit.policy_max_window')} {options} bind:value={defaultMaxStr} disabled={savingDefaults} />
			<Switch
				checked={defaultRequire}
				disabled={savingDefaults}
				label={t('admin.jit.policy_require_justif')}
				onchange={(e) => (defaultRequire = e.currentTarget.checked)}
			/>
			<div class="jit-settings-actions">
				<Button variant="primary" size="sm" onclick={saveDefaults} disabled={savingDefaults}>
					{savingDefaults ? t('common.loading') : t('admin.jit.defaults_save')}
				</Button>
			</div>
		</div>
	</Card>
{/if}

{#if pendingToggle !== null}
	<Dialog
		open={true}
		title={pendingToggle ? t('admin.jit.toggle_confirm_title') : t('admin.jit.disable_confirm_title')}
		onClose={cancelToggle}
	>
		{#snippet children()}
			<p class="jit-confirm-body">
				{pendingToggle ? t('admin.jit.toggle_confirm_body') : t('admin.jit.disable_confirm_body')}
			</p>
			<ReasonPrompt
				area="rbac"
				submitLabel={pendingToggle ? t('admin.jit.toggle_confirm_cta') : t('admin.jit.disable_confirm_cta')}
				onSubmit={(reason) => void apply(reason)}
				onCancel={cancelToggle}
			/>
		{/snippet}
	</Dialog>
{/if}

<style>
	.jit-settings {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.jit-settings-head {
		display: flex;
		flex-direction: column;
		gap: 2px;
	}
	.jit-settings-head strong {
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.jit-settings-desc {
		font-size: var(--text-xs);
		color: var(--text-tertiary);
	}
	.jit-settings-actions {
		display: flex;
		justify-content: flex-end;
	}
	.jit-settings-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-5);
	}
	.jit-confirm-body {
		margin: 0 0 var(--space-3);
	}
</style>
