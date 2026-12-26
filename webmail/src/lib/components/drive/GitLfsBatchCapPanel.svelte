<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Aggregate host snapshot. Keep object IDs, repository paths and raw errors with the host. */
	export interface GitLfsBatchCapReport {
		/** Wire entries per batch, before deduplication. */
		maxBatchObjects: number;
		oversizedBatches: number;
		/** QuotaExceeded and InvalidPolicy are independent rejection reasons. */
		quotaExceededBlocks: number;
		invalidPolicyBlocks: number;
		nonBasicTransferRefusals: number;
		invalidOidRejections: number;
	}

	// lfs_pointer::MAX_BATCH_OBJECTS is the protocol ceiling, even for a stricter host limit.
	const MAX_BATCH_OBJECTS = 100;
	const reasons = [
		'oversizedBatches', 'quotaExceededBlocks', 'invalidPolicyBlocks',
		'nonBasicTransferRefusals', 'invalidOidRejections',
	] as const;
	const metrics = ['maxBatchObjects', ...reasons] as const;

	function project(report: GitLfsBatchCapReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| metrics.some(key => !Object.hasOwn(report, key))) return null;
		const { maxBatchObjects, oversizedBatches, quotaExceededBlocks, invalidPolicyBlocks,
			nonBasicTransferRefusals, invalidOidRejections } = report;
		const counts = { maxBatchObjects, oversizedBatches, quotaExceededBlocks, invalidPolicyBlocks,
			nonBasicTransferRefusals, invalidOidRejections };
		if (metrics.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)
			|| maxBatchObjects < 1 || maxBatchObjects > MAX_BATCH_OBJECTS) return null;
		return counts;
	}

	const en = {
		title: 'Git LFS batch limits and quota',
		unavailable: 'Git LFS batch details are unavailable.',
		clear: 'No rejections reported.',
		maxBatchObjects: 'Maximum objects per batch',
		oversizedBatches: 'Batches over the object limit',
		quotaExceededBlocks: 'Requests blocked for exceeding quota',
		invalidPolicyBlocks: 'Requests blocked by an invalid quota policy',
		nonBasicTransferRefusals: 'Non-basic transfers refused',
		invalidOidRejections: 'Invalid object IDs rejected',
		size: 'Split oversized batches into smaller requests.',
		quota: 'Some requests exceeded the quota.',
		policy: 'Ask your administrator to correct the quota policy.',
		transfer: 'Use the basic transfer method.',
		oid: 'Check the rejected object IDs.',
		refresh: 'Refresh batch details',
		pending: 'Refreshing batch details…',
		failed: 'Could not refresh batch details. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git LFS 批次限制与配额',
			unavailable: '暂时无法获取 Git LFS 批次详情。',
			clear: '暂无拒绝记录。',
			maxBatchObjects: '每批对象数上限',
			oversizedBatches: '对象数超限的批次数',
			quotaExceededBlocks: '因超出配额而被拦截的请求数',
			invalidPolicyBlocks: '因配额策略无效而被拦截的请求数',
			nonBasicTransferRefusals: '因未使用 basic 方式而被拒绝的传输次数',
			invalidOidRejections: '被拒绝的无效对象 ID 数',
			size: '请您将超限批次拆分为较小的请求。',
			quota: '部分请求超出了配额。',
			policy: '请您联系管理员修正配额策略。',
			transfer: '请您使用 basic 传输方式。',
			oid: '请您检查被拒绝的对象 ID。',
			refresh: '刷新批次详情',
			pending: '正在刷新批次详情…',
			failed: '无法刷新批次详情，请您重试。',
		},
		de: {
			title: 'Git LFS – Stapelgrenzen und Kontingent',
			unavailable: 'Die Stapeldetails für Git LFS sind nicht verfügbar.',
			clear: 'Keine Ablehnungen gemeldet.',
			maxBatchObjects: 'Maximale Objektzahl pro Stapel',
			oversizedBatches: 'Stapel mit zu vielen Objekten',
			quotaExceededBlocks: 'Wegen überschrittenen Kontingents blockierte Anfragen',
			invalidPolicyBlocks: 'Wegen ungültiger Kontingentrichtlinie blockierte Anfragen',
			nonBasicTransferRefusals: 'Abgelehnte Übertragungen ohne basic',
			invalidOidRejections: 'Abgelehnte ungültige Objekt-IDs',
			size: 'Teilen Sie zu große Stapel in kleinere Anfragen auf.',
			quota: 'Einige Anfragen haben das Kontingent überschritten.',
			policy: 'Bitten Sie Ihre Administration, die Kontingentrichtlinie zu korrigieren.',
			transfer: 'Verwenden Sie das Übertragungsverfahren basic.',
			oid: 'Prüfen Sie die abgelehnten Objekt-IDs.',
			refresh: 'Stapeldetails aktualisieren',
			pending: 'Stapeldetails werden aktualisiert…',
			failed: 'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report = null, onRefresh }: {
		report?: GitLfsBatchCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const view = $derived(project(report));
	const rejected = $derived(view !== null && reasons.some(key => view[key] > 0));
	const rows = $derived(view && metrics.map(key => ({
		key, label: text[key], count: formatCount(view[key]),
	})));

	function formatCount(n: number) {
		return formatNumber(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	// Each snapshot and callback pair owns its feedback. Late settlements only update the old pair.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);
	const busy = $derived(refresh?.state === 'pending');
	const message = $derived(view ? [
		!rejected && text.clear,
		view.oversizedBatches > 0 && text.size,
		view.quotaExceededBlocks > 0 && text.quota,
		view.invalidPolicyBlocks > 0 && text.policy,
		view.nonBasicTransferRefusals > 0 && text.transfer,
		view.invalidOidRejections > 0 && text.oid,
		refresh?.state && text[refresh.state],
	].filter(Boolean).join($locale === 'zh' ? '' : ' ') : text.unavailable);

	async function reload() {
		const current = refresh;
		if (!current || current.state === 'pending' || !onRefresh) return;
		current.state = 'pending';
		try {
			await onRefresh();
			current.state = null;
		} catch {
			current.state = 'failed';
		}
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!refresh && header?.querySelector('button') === document.activeElement) {
			heading.focus();
		}
	});
</script>

<section class="lfs-batch" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-describedby="{uid}-status" aria-busy={busy}
				aria-disabled={busy} onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:lfs-warning={rejected || refresh?.state === 'failed'}>{message}</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.count}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.lfs-batch {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: var(--space-3);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	h2, p, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	p::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	.lfs-warning::before {
		background: var(--danger-solid);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 25ch), 1fr));
		gap: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dl div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
		gap: var(--space-1);
	}
	dt {
		color: var(--text-secondary);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.lfs-batch :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.lfs-batch :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.lfs-batch :global(button.sj-btn[aria-disabled='true']) {
		cursor: wait;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.lfs-batch :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.lfs-batch :global(button.sj-btn[aria-disabled='true']),
		.lfs-batch :global(button.sj-btn[aria-disabled='true']:hover),
		.lfs-batch :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .lfs-batch :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.lfs-batch, dl, .lfs-batch :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.lfs-batch, dt {
			color: CanvasText;
		}
		p::before {
			border: 1px solid CanvasText;
		}
		.lfs-batch :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.lfs-batch :global(button.sj-btn[aria-disabled='true']),
		.lfs-batch :global(button.sj-btn[aria-disabled='true']:hover),
		.lfs-batch :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .lfs-batch :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
