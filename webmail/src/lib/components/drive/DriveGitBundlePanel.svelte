<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Aggregate verifier output only. The host retains the bundle, repo and ref names. */
	export interface DriveGitBundleReport {
		version: 2 | 3;
		objectFormat: 'sha1' | 'sha256';
		verified: boolean;
		prerequisiteCount: number;
		maxPrerequisites: number;
		refCount: number;
		maxRefs: number;
		byteCount: number;
		maxBytes: number;
		rejectedProtectedRefs: number;
	}

	const en = {
		title: 'Git bundle import', refresh: 'Check again', pending: 'Checking the bundle…',
		failed: 'Could not refresh the check. Please try again.',
		unavailable: 'Bundle verification is unavailable.',
		passed: 'Preflight passed.', blocked: 'Import blocked.',
		version: 'Bundle format', format: 'Object format', prerequisites: 'Prerequisites',
		refs: 'Refs', bytes: 'Bundle size in bytes', rejected: 'Rejected protected refs',
		limit: 'Limit', exceeded: 'Limit exceeded',
	};
	const copy = {
		en,
		zh: {
			title: '导入 Git 包', refresh: '重新检查', pending: '正在检查 Git 包…',
			failed: '无法更新检查结果，请您重试。', unavailable: 'Git 包验证结果暂不可用。',
			passed: '预检通过。', blocked: '已阻止导入。',
			version: '包格式', format: '对象格式', prerequisites: '前置提交数',
			refs: '引用数', bytes: '包大小（字节）', rejected: '被拒绝的受保护引用数',
			limit: '上限', exceeded: '超出上限',
		},
		de: {
			title: 'Git-Bundle-Import', refresh: 'Erneut prüfen', pending: 'Das Bundle wird geprüft…',
			failed: 'Die erneute Prüfung ist fehlgeschlagen. Versuchen Sie es erneut.',
			unavailable: 'Die Bundle-Prüfung ist nicht verfügbar.',
			passed: 'Vorprüfung bestanden.', blocked: 'Import blockiert.',
			version: 'Bundle-Format', format: 'Objektformat', prerequisites: 'Vorausgesetzte Commits',
			refs: 'Referenzen', bytes: 'Bundle-Größe in Byte', rejected: 'Abgelehnte geschützte Referenzen',
			limit: 'Obergrenze', exceeded: 'Obergrenze überschritten',
		},
	} satisfies Record<Locale, typeof en>;

	const reportFields = [
		'version', 'objectFormat', 'verified', 'prerequisiteCount', 'maxPrerequisites',
		'refCount', 'maxRefs', 'byteCount', 'maxBytes', 'rejectedProtectedRefs',
	] as const satisfies readonly (keyof DriveGitBundleReport)[];

	function validCount(value: number) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function project(report: DriveGitBundleReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		if (!reportFields.every(field => Object.hasOwn(report, field))) return null;
		const { version, objectFormat, verified, prerequisiteCount, maxPrerequisites,
			refCount, maxRefs, byteCount, maxBytes, rejectedProtectedRefs } = report;
		if ((version !== 2 && version !== 3) || typeof verified !== 'boolean'
			|| typeof objectFormat !== 'string' || objectFormat.length > 16) return null;

		// Never turn a modified identifier into a passing decision. V2 implicitly uses SHA-1.
		const format = objectFormat.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
		if (format !== objectFormat || (format !== 'sha1' && format !== 'sha256')
			|| (version === 2 && format !== 'sha1')) return null;

		const limits = [
			{ key: 'prerequisites', used: prerequisiteCount, max: maxPrerequisites },
			{ key: 'refs', used: refCount, max: maxRefs },
			{ key: 'bytes', used: byteCount, max: maxBytes },
		] as const;
		if (!limits.every(item => validCount(item.used) && validCount(item.max))
			|| !refCount || !maxRefs || !byteCount || !maxBytes
			|| !validCount(rejectedProtectedRefs) || rejectedProtectedRefs > refCount) return null;

		const passed = verified && rejectedProtectedRefs === 0 && limits.every(item => item.used <= item.max);
		return {
			version, format: format === 'sha1' ? 'SHA-1' : 'SHA-256', limits, rejectedProtectedRefs,
			verdict: passed ? 'passed' : 'blocked',
		} as const;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		report: DriveGitBundleReport | null;
		/** The host replaces the report with the new verifier decision. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale));
	const view = $derived(project(report));

	function count(n: number) {
		return number.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Replacing either the report or its callback retires the old request's feedback.
	class Refresh {
		status = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);
	const status = $derived(refresh?.status ?? view?.verdict ?? 'unavailable');

	async function checkAgain() {
		const current = refresh;
		if (!current || current.status === 'pending' || !onRefresh) return;
		current.status = 'pending';
		try {
			await onRefresh();
			current.status = null;
		} catch {
			current.status = 'failed';
		}
	}

	let heading: HTMLHeadingElement;
	let header: HTMLElement;
	$effect.pre(() => {
		if (!refresh && header?.contains(document.activeElement)) heading.focus();
	});
</script>

<section class="git-bundle" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-disabled={status === 'pending'} aria-describedby="{uid}-status"
				onclick={() => void checkAgain()}>
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" data-status={status}>{text[status]}</p>
	{#if view}
		<dl>
			<div><dt>{text.version}</dt><dd><bdi dir="auto">v{view.version}</bdi></dd></div>
			<div><dt>{text.format}</dt><dd><bdi dir="auto">{view.format}</bdi></dd></div>
			{#each view.limits as item (item.key)}
				<div>
					<dt>{text[item.key]}</dt>
					<dd>
						<bdi dir="auto">{count(item.used)}</bdi>
						<span> · {text.limit} <bdi dir="auto">{count(item.max)}</bdi></span>
						{#if item.used > item.max}<strong>{text.exceeded}</strong>{/if}
					</dd>
				</div>
			{/each}
			<div>
				<dt>{text.rejected}</dt>
				<dd class:git-bundle-rejected={view.rejectedProtectedRefs > 0}>
					<bdi dir="auto">{count(view.rejectedProtectedRefs)}</bdi>
				</dd>
			</div>
		</dl>
	{/if}
</section>

<style>
	.git-bundle {
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		font-variant-numeric: tabular-nums;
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
	}
	h2, p, dd, strong {
		font-weight: var(--weight-semibold);
	}
	p {
		margin-top: var(--space-2);
	}
	p::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		margin-inline-end: var(--space-2);
		background: currentcolor;
	}
	[data-status='passed'] {
		color: var(--success-fg);
	}
	[data-status='blocked'], [data-status='failed'], .git-bundle-rejected, strong {
		color: var(--danger-fg);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
		gap: var(--space-3);
		margin-top: var(--space-3);
		padding-top: var(--space-3);
		border-top: 1px solid var(--border-default);
	}
	dt, span {
		color: var(--text-secondary);
		font-weight: var(--weight-regular);
	}
	strong {
		display: block;
	}
	.git-bundle :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.git-bundle :global(button.sj-btn[aria-disabled='true']),
	.git-bundle :global(button.sj-btn[aria-disabled='true']:hover) {
		background: var(--surface-card);
		color: var(--text-caption);
		border-color: var(--border-default);
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.git-bundle :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .git-bundle :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.git-bundle, dl, .git-bundle :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.git-bundle, p[data-status], dt, span, strong, .git-bundle-rejected {
			color: CanvasText;
		}
		p::before {
			border: 1px solid CanvasText;
		}
		.git-bundle :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.git-bundle :global(button.sj-btn[aria-disabled='true']),
		.git-bundle :global(button.sj-btn[aria-disabled='true']:hover) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .git-bundle :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
