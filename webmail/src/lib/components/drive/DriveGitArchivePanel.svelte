<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Host verdict and aggregate counts only. Count each blocked entry once, by primary reason. */
	export interface DriveGitArchiveStatus {
		decision: 'passed' | 'blocked';
		entryCount: number;
		uncompressedBytes: number;
		maxUncompressedBytes: number;
		blockedSymlinks: number;
		blockedTraversals: number;
	}

	const en = {
		title: 'Git archive preflight',
		unavailable: 'Archive checks are unavailable.',
		passed: 'Archive passed the checks.',
		blocked: 'Archive blocked.',
		overLimit: 'Archive blocked. The uncompressed size exceeds the limit.',
		unsafe: 'Archive blocked. Review the symbolic links and paths before trying again.',
		entryCount: 'Entries',
		uncompressedBytes: 'Uncompressed size (bytes)',
		maxUncompressedBytes: 'Size limit (bytes)',
		blockedSymlinks: 'Blocked symbolic links',
		blockedTraversals: 'Blocked path traversals',
		refresh: 'Refresh results',
		pending: 'Refreshing results…',
		failed: 'Could not refresh results. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 归档预检',
			unavailable: '暂时无法获取归档预检结果。',
			passed: '归档已通过预检。',
			blocked: '归档已被拦截。',
			overLimit: '归档已被拦截。解压后大小超出限制。',
			unsafe: '归档已被拦截。请您检查符号链接和路径后重试。',
			entryCount: '条目数',
			uncompressedBytes: '解压后大小（字节）',
			maxUncompressedBytes: '大小上限（字节）',
			blockedSymlinks: '已拦截的符号链接数',
			blockedTraversals: '已拦截的路径遍历次数',
			refresh: '刷新结果',
			pending: '正在刷新结果…',
			failed: '无法刷新结果，请您重试。',
		},
		de: {
			title: 'Vorprüfung des Git-Archivs',
			unavailable: 'Die Prüfergebnisse sind nicht verfügbar.',
			passed: 'Das Archiv hat die Vorprüfung bestanden.',
			blocked: 'Archiv blockiert.',
			overLimit: 'Archiv blockiert. Die entpackte Größe überschreitet den Grenzwert.',
			unsafe: 'Archiv blockiert. Prüfen Sie die symbolischen Links und Pfade vor dem nächsten Versuch.',
			entryCount: 'Einträge',
			uncompressedBytes: 'Entpackte Größe (Byte)',
			maxUncompressedBytes: 'Größenlimit (Byte)',
			blockedSymlinks: 'Blockierte symbolische Links',
			blockedTraversals: 'Blockierte Pfadtraversierungen',
			refresh: 'Ergebnisse aktualisieren',
			pending: 'Ergebnisse werden aktualisiert…',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;

	const metrics = ['entryCount', 'uncompressedBytes', 'maxUncompressedBytes',
		'blockedSymlinks', 'blockedTraversals'] as const;

	function project(status: DriveGitArchiveStatus | null) {
		if (!status || typeof status !== 'object' || Array.isArray(status)) return null;
		const { decision, entryCount, uncompressedBytes, maxUncompressedBytes,
			blockedSymlinks, blockedTraversals } = status;
		const counts = { entryCount, uncompressedBytes, maxUncompressedBytes, blockedSymlinks, blockedTraversals };
		if (decision !== 'passed' && decision !== 'blocked') return null;
		if (metrics.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)
			|| maxUncompressedBytes === 0 || (entryCount === 0 && uncompressedBytes > 0)
			|| blockedSymlinks > entryCount - blockedTraversals) return null;

		// A host may block for other reasons. Never infer a pass from zero counts.
		const overLimit = uncompressedBytes > maxUncompressedBytes;
		const unsafe = blockedSymlinks > 0 || blockedTraversals > 0;
		if (decision === 'passed' && (overLimit || unsafe)) return null;
		const message = overLimit ? 'overLimit' : unsafe ? 'unsafe' : decision;
		return { counts, decision, message } as const;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { status = null, onRefresh }: {
		status?: DriveGitArchiveStatus | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale, { signDisplay: 'never' }));
	const report = $derived(project(status));

	function formatCount(value: number) {
		return number.format(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
	}

	// Each report and callback pair owns its feedback, including late completions.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(report && typeof onRefresh === 'function' ? new Refresh() : null);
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

<section class="git-archive" aria-labelledby="{uid}-title" lang={$locale}>
	<header bind:this={header}>
		<h2 bind:this={heading} tabindex="-1" id="{uid}-title">{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-disabled={refresh.state === 'pending'} onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" aria-atomic="true">
		<span class="archive-dot" data-decision={report?.decision} aria-hidden="true"></span>
		{report ? text[report.message] : text.unavailable}
		{#if refresh?.state}
			<span class="archive-feedback">{text[refresh.state]}</span>
		{/if}
	</p>
	{#if report}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{text[key]}</dt>
					<dd><bdi dir="auto">{formatCount(report.counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.git-archive {
		display: grid;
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
		flex-wrap: wrap;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
	}
	h2, p, dl, dd {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	.archive-dot {
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		border-radius: var(--radius-full);
		background: var(--text-caption);
		vertical-align: middle;
	}
	.archive-dot[data-decision='passed'] {
		background: var(--success-solid);
	}
	.archive-dot[data-decision='blocked'] {
		background: var(--danger-solid);
	}
	.archive-feedback {
		display: block;
		margin-top: var(--space-1);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 16ch), 1fr));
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
	.git-archive :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.git-archive :global(button.sj-btn[aria-disabled='true']),
	.git-archive :global(button.sj-btn[aria-disabled='true']:hover),
	.git-archive :global(button.sj-btn[aria-disabled='true']:active) {
		background: var(--surface-card);
		color: var(--text-caption);
		border-color: var(--border-default);
		cursor: not-allowed;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.git-archive :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .git-archive :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.git-archive, dl, .git-archive :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.git-archive, dt {
			color: CanvasText;
		}
		.archive-dot {
			border: 1px solid CanvasText;
		}
		.git-archive :global(button.sj-btn[aria-disabled='true']),
		.git-archive :global(button.sj-btn[aria-disabled='true']:hover),
		.git-archive :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .git-archive :global(button.sj-btn:focus-visible) {
			outline: 2px solid Highlight;
			outline-offset: 2px;
			box-shadow: none;
		}
	}
</style>
