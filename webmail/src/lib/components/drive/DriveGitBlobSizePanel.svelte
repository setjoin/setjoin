<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Aggregate snapshot only. Limits are positive, usage and event counts are nonnegative.
	 * Paths and Git object IDs stay with the host. */
	export interface DriveGitBlobSizeReport {
		maxBlobBytes: number;
		lfsRedirectedUploads: number;
		blockedTraversalSymlinks: number;
		repoUsedBytes: number;
		repoQuotaBytes: number;
	}

	const en = {
		title: 'Git blob size and storage',
		unavailable: 'Git blob size information is unavailable.',
		maxBlobBytes: 'Size limit per blob (bytes)',
		lfsRedirectedUploads: 'Oversized uploads redirected to Git LFS',
		blockedTraversalSymlinks: 'Symbolic links blocked for path traversal',
		repoUsedBytes: 'Repository usage (bytes)',
		repoQuotaBytes: 'Repository quota (bytes)',
		remainingBytes: 'Space remaining (bytes)',
		available: 'The repository has space left.',
		full: 'The repository has reached its quota.',
		over: 'The repository exceeds its quota.',
		redirected: 'Oversized uploads were redirected to Git LFS.',
		blocked: 'Symbolic links that point outside the repository were blocked.',
		refresh: 'Refresh storage details',
		pending: 'Refreshing storage details…',
		failed: 'Could not refresh storage details. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git Blob 大小与存储空间',
			unavailable: '暂时无法获取 Git Blob 大小信息。',
			maxBlobBytes: '单个 Blob 大小上限（字节）',
			lfsRedirectedUploads: '已转至 Git LFS 的超限上传数',
			blockedTraversalSymlinks: '因路径遍历被拦截的符号链接数',
			repoUsedBytes: '仓库已用空间（字节）',
			repoQuotaBytes: '仓库配额（字节）',
			remainingBytes: '剩余空间（字节）',
			available: '仓库仍有可用空间。',
			full: '仓库已达到配额上限。',
			over: '仓库用量已超出配额。',
			redirected: '超出大小上限的上传已转至 Git LFS。',
			blocked: '指向仓库外部的符号链接已被拦截。',
			refresh: '刷新存储详情',
			pending: '正在刷新存储详情…',
			failed: '无法刷新存储详情，请您重试。',
		},
		de: {
			title: 'Git-Blob-Größe und Speicherplatz',
			unavailable: 'Angaben zur Git-Blob-Größe sind nicht verfügbar.',
			maxBlobBytes: 'Größenlimit pro Blob (Byte)',
			lfsRedirectedUploads: 'An Git LFS umgeleitete übergroße Uploads',
			blockedTraversalSymlinks: 'Wegen Pfadtraversierung blockierte symbolische Links',
			repoUsedBytes: 'Belegter Speicherplatz im Repository (Byte)',
			repoQuotaBytes: 'Speicherkontingent des Repositorys (Byte)',
			remainingBytes: 'Verbleibender Speicherplatz (Byte)',
			available: 'Im Repository ist noch Speicherplatz verfügbar.',
			full: 'Das Speicherkontingent des Repositorys ist ausgeschöpft.',
			over: 'Das Speicherkontingent des Repositorys ist überschritten.',
			redirected: 'Übergroße Uploads wurden an Git LFS umgeleitet.',
			blocked: 'Symbolische Links auf Ziele außerhalb des Repositorys wurden blockiert.',
			refresh: 'Speicherdetails aktualisieren',
			pending: 'Speicherdetails werden aktualisiert…',
			failed: 'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;

	const fields = [
		'maxBlobBytes', 'lfsRedirectedUploads', 'blockedTraversalSymlinks', 'repoUsedBytes', 'repoQuotaBytes',
	] as const satisfies readonly (keyof DriveGitBlobSizeReport)[];
	const metrics = [...fields, 'remainingBytes'] as const;

	function project(report: DriveGitBlobSizeReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		if (!fields.every(key => Object.hasOwn(report, key))) return null;
		const { maxBlobBytes, lfsRedirectedUploads, blockedTraversalSymlinks, repoUsedBytes, repoQuotaBytes } = report;
		const counts = { maxBlobBytes, lfsRedirectedUploads, blockedTraversalSymlinks, repoUsedBytes, repoQuotaBytes };
		if (fields.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)) return null;
		if (!maxBlobBytes || !repoQuotaBytes) return null;

		// A quota reduction can leave the repository over capacity.
		const free = repoQuotaBytes - repoUsedBytes;
		return {
			...counts,
			remainingBytes: Math.max(0, free),
			quota: free > 0 ? 'available' : free === 0 ? 'full' : 'over',
		} as const;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		report: DriveGitBlobSizeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const view = $derived(project(report));
	const number = $derived(new Intl.NumberFormat($locale));

	function formatCount(n: number) {
		return number.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// A new report or callback gets independent feedback, even if an old request settles later.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);
	const busy = $derived(refresh?.state === 'pending');
	const warning = $derived(refresh?.state === 'failed' ||
		(view !== null && (view.remainingBytes === 0 || view.blockedTraversalSymlinks > 0)));
	const message = $derived(view ? [
		text[view.quota],
		view.lfsRedirectedUploads > 0 && text.redirected,
		view.blockedTraversalSymlinks > 0 && text.blocked,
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

<section class="blob-size" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-describedby="{uid}-status" aria-busy={busy}
				aria-disabled={busy} onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:blob-warning={warning}>
		{message}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{text[key]}</dt>
					<dd><bdi dir="auto">{formatCount(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.blob-size {
		display: grid;
		min-width: 0;
		grid-template-columns: minmax(0, 1fr);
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
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	.blob-warning::before {
		background: var(--danger-solid);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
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
	.blob-size :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.blob-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.blob-size :global(button.sj-btn[aria-disabled='true']) {
		cursor: wait;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.blob-size :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.blob-size :global(button.sj-btn[aria-disabled='true']),
		.blob-size :global(button.sj-btn[aria-disabled='true']:hover),
		.blob-size :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
		}
		h2:focus, .blob-size :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.blob-size, dl, .blob-size :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.blob-size, dt {
			color: CanvasText;
		}
		p::before {
			border: 1px solid CanvasText;
		}
		.blob-size :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.blob-size :global(button.sj-btn[aria-disabled='true']),
		.blob-size :global(button.sj-btn[aria-disabled='true']:hover),
		.blob-size :global(button.sj-btn[aria-disabled='true']:active) {
			color: GrayText;
			background: ButtonFace;
			border-color: GrayText;
		}
		h2:focus, .blob-size :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
