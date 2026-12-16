<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Button } from '$lib/components/ui';
	import { formatDateTime, t } from '$lib/i18n';
	import { previewPolicy, type PolicyResult, type PolicyDraft } from '$lib/admin/policy-replay';

	let { draft }: { draft: PolicyDraft | null } = $props();
	let result = $state<PolicyResult>();
	let pending = $state(false);
	let failed = $state(false);
	let request: AbortController | undefined;
	const signals = ['replied', 'marked', 'trusted', 'rescued'] as const;

	function reset() {
		request?.abort();
		pending = false;
		failed = false;
		result = undefined;
	}

	$effect(() => {
		void draft;
		reset();
	});
	onDestroy(reset);

	async function preview() {
		if (!draft || pending) return;
		reset();
		const controller = new AbortController();
		request = controller;
		pending = true;
		try {
			const data = await previewPolicy(draft, controller.signal);
			if (!controller.signal.aborted) result = data;
		} catch {
			if (!controller.signal.aborted) failed = true;
		} finally {
			if (!controller.signal.aborted) pending = false;
		}
	}
</script>

<section aria-label={t('policyReplay.preview')}>
	<p>{t('policyReplay.scope')}</p>
	<Button type="button" variant="secondary" size="sm" onclick={preview} disabled={!draft || pending}>
		{pending ? t('policyReplay.progress') : t('policyReplay.preview')}
	</Button>
	{#if failed}
		<p role="alert">{t('policyReplay.failed')}</p>
	{/if}
	<div role="status" aria-live="polite">
		{#if result}
			<strong>{t('policyReplay.summary', { count: String(result.matchCount), total: String(result.totalScanned) })}</strong>
			<p class:warning={result.hurtCount > 0}>{result.hurtCount === 1 ? t('policyReplay.one') : t('policyReplay.many', { count: String(result.hurtCount) })}</p>
		{/if}
	</div>
	{#if result}
		{#if result.hurtCount}
			<p>{t('policyReplay.explain')}</p>
			<dl>
				{#each signals as key (key)}
					<div><dt>{t('policyReplay.' + key)}</dt><dd>{result.hurtBreakdown[key]}</dd></div>
				{/each}
			</dl>
		{/if}
		{#if 'reasons' in result}
			<dl>
				{#each result.reasons as reason (reason.reasonKind)}
					<div>
						<dt>{t('policyReplay.' + reason.reasonKind)}</dt>
						<dd>{t('policyReplay.byReason', { count: String(reason.matchCount), hurt: String(reason.hurtCount) })}</dd>
					</div>
				{/each}
			</dl>
		{:else}
			{#each [result.sampleMatches, result.hurtMatches] as headers, index (index)}
				{#if headers.length}
					<details>
						<summary>{t(index === 0 ? 'policyReplay.sample' : 'policyReplay.hurtSample')} ({headers.length})</summary>
						<ul>
							{#each headers as header (header.messageId + '/' + header.receivedAt)}
								<li><strong>{header.subject}</strong> <span>{header.fromAddr}</span> <time datetime={header.receivedAt}>{formatDateTime(header.receivedAt)}</time></li>
							{/each}
						</ul>
					</details>
				{/if}
			{/each}
		{/if}
	{/if}
</section>

<style>
	section { display: grid; justify-items: start; gap: var(--space-2); padding-block: var(--space-3); border-block: 1px solid var(--border-subtle); color: var(--text-secondary); font-size: var(--text-sm); }
	p, dl, ul, dd { margin: 0; }
	.warning { color: var(--warning-fg); font-weight: var(--weight-semibold); }
	[role="alert"] { color: var(--danger-fg); }
	dl { display: flex; flex-wrap: wrap; gap: var(--space-4); }
	dd, strong { color: var(--text-primary); font-weight: var(--weight-semibold); }
	details { min-width: 0; width: 100%; }
	summary { cursor: pointer; color: var(--link); }
	ul { padding: 0; list-style: none; }
	li { overflow-wrap: anywhere; display: flex; flex-wrap: wrap; gap: var(--space-2); padding-block: var(--space-2); border-bottom: 1px solid var(--border-subtle); }
	time { margin-inline-start: auto; color: var(--text-caption); }
</style>
