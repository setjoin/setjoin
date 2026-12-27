<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const reasons = ['file', 'ext', 'ip', 'traversal'] as const;
	type Reason = (typeof reasons)[number];
	const metrics = ['declarations', 'gitlinks', 'pinned'] as const;

	/** One complete host decision. Supply one finding per affected .gitmodules line, never URLs or paths. */
	export interface DriveGitSubrepoReport {
		decision: 'passed' | 'blocked';
		declarations: number;
		gitlinks: number;
		/** One-to-one matches between declarations and verified gitlink commit pins. */
		pinned: number;
		findings: readonly { line: number; reason: Reason }[];
	}

	const en = {
		title: 'Git submodule pins',
		unavailable: 'The submodule policy report is unavailable.',
		empty: 'No submodules found.',
		passed: 'All submodules are pinned to commits.',
		blocked: 'Submodules blocked by policy.',
		mismatch: 'Check that each .gitmodules entry has a matching gitlink pinned to a commit.',
		declarations: '.gitmodules entries', gitlinks: 'Gitlinks', pinned: 'Verified commit pins',
		findings: 'Blocked entries in .gitmodules', line: 'Line',
		file: 'Local file URL blocked (file://)', ext: 'External command blocked (ext::)',
		ip: 'URL with an IP address blocked', traversal: 'Path traversal refused',
		refresh: 'Refresh report', pending: 'Refreshing report…',
		failed: 'Could not refresh the report. Please try again.',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 子模块提交锁定',
			unavailable: '暂时无法获取子模块策略报告。',
			empty: '未发现子模块。',
			passed: '所有子模块均已锁定到指定提交。',
			blocked: '子模块未通过策略检查。',
			mismatch: '请您确认每个 .gitmodules 条目都有对应的 gitlink，且已锁定到指定提交。',
			declarations: '.gitmodules 条目数', gitlinks: 'Gitlink 数量', pinned: '已验证的提交锁定数',
			findings: '.gitmodules 中被拦截的条目', line: '行号',
			file: '已拦截本地文件网址 (file://)', ext: '已拦截外部命令 (ext::)',
			ip: '已拦截使用 IP 地址的网址', traversal: '已拒绝路径遍历',
			refresh: '刷新报告', pending: '正在刷新报告…',
			failed: '无法刷新报告，请您重试。',
		},
		de: {
			title: 'Commit-Bindung der Git-Submodule',
			unavailable: 'Der Bericht zur Submodulrichtlinie ist nicht verfügbar.',
			empty: 'Keine Submodule gefunden.',
			passed: 'Alle Submodule sind an Commits gebunden.',
			blocked: 'Die Submodule erfüllen die Richtlinie nicht.',
			mismatch: 'Prüfen Sie, ob jeder Eintrag in .gitmodules einen passenden Gitlink mit festem Commit hat.',
			declarations: 'Einträge in .gitmodules', gitlinks: 'Gitlinks', pinned: 'Bestätigte Commit-Bindungen',
			findings: 'Blockierte Einträge in .gitmodules', line: 'Zeile',
			file: 'Lokale Datei-URL blockiert (file://)', ext: 'Externer Befehl blockiert (ext::)',
			ip: 'URL mit IP-Adresse blockiert', traversal: 'Pfadtraversierung abgelehnt',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
		},
	} satisfies Record<Locale, typeof en>;

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, '');
	}

	function project(report: DriveGitSubrepoReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !Object.hasOwn(report, 'decision') || !Object.hasOwn(report, 'findings')
			|| !metrics.every(key => Object.hasOwn(report, key))) return null;
		const { decision, declarations, gitlinks, pinned, findings } = report;
		if (decision !== 'passed' && decision !== 'blocked') return null;
		if (![declarations, gitlinks, pinned].every(n => Number.isSafeInteger(n) && n >= 0)
			|| pinned > declarations || pinned > gitlinks
			|| !Array.isArray(findings) || findings.length > 1024) return null;

		// Only the host can grant a pass. Enforce the Drive guard's 64-submodule limit on passes.
		const mismatch = pinned !== declarations || pinned !== gitlinks;
		if (decision === 'passed' && (mismatch || findings.length || pinned > 64)) return null;

		const lines = new SvelteSet<number>();
		const rows: { line: number; reason: Reason }[] = [];
		for (let i = 0; i < findings.length; i++) {
			if (!Object.hasOwn(findings, i)) return null;
			const finding = findings[i];
			if (!finding || typeof finding !== 'object' || Array.isArray(finding)
				|| !Object.hasOwn(finding, 'line') || !Object.hasOwn(finding, 'reason')) return null;
			const { line, reason } = finding;
			if (!Number.isSafeInteger(line) || line < 1 || lines.has(line)
				|| typeof reason !== 'string' || reason.length > 64) return null;
			const code = clean(reason);
			const known = reasons.find(value => value === code);
			if (!known) return null;
			lines.add(line);
			rows.push({ line, reason: known });
		}
		const message = decision === 'passed' && !pinned ? 'empty' : decision;
		return { decision, message, mismatch, counts: { declarations, gitlinks, pinned }, rows } as const;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report = null, onRefresh }: {
		report?: DriveGitSubrepoReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const text = $derived({ ...copy[$locale], number: new Intl.NumberFormat(localeCode()) });
	const view = $derived(project(report));

	function count(n: number) {
		return clean(text.number.format(n || 0));
	}

	// Replacing either input retires the old request and its feedback together.
	class Refresh {
		state = $state<'pending' | 'failed' | null>(null);
	}
	const refresh = $derived(view && typeof onRefresh === 'function' ? new Refresh() : null);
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
		if (!refresh && header?.querySelector('button') === document.activeElement) heading.focus();
	});
</script>

<section class="subrepo-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{text.title}</h2>
		{#if refresh}
			<Button variant="secondary" aria-disabled={refresh.state === 'pending'}
				aria-busy={refresh.state === 'pending'} aria-describedby="{uid}-status"
				onclick={() => void reload()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden={true} />{/snippet}
				{text.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="subrepo-dot" data-decision={view?.decision} aria-hidden="true"></span>
		{view ? text[view.message] : text.unavailable}
		{#if refresh?.state}<span>{text[refresh.state]}</span>{/if}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{text[key]}</dt>
					<dd><bdi dir="auto">{count(view.counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
		{#if view.mismatch}<p>{text.mismatch}</p>{/if}
		{#if view.rows.length}
			<h3 id="{uid}-findings">{text.findings}</h3>
			<ul aria-labelledby="{uid}-findings">
				{#each view.rows as row (row.line)}
					<li>
						<strong>{text.line} <bdi dir="auto">{count(row.line)}</bdi></strong>
						<bdi dir="auto">{text[row.reason]}</bdi>
					</li>
				{/each}
			</ul>
		{/if}
	{/if}
</section>

<style>
	.subrepo-pin {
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
	header, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
	}
	header {
		justify-content: space-between;
	}
	h2, h3, p, dl, dd, ul {
		margin: 0;
	}
	h2, h3, dd, strong, [role='status'] {
		font-weight: var(--weight-semibold);
	}
	h2 {
		font-size: var(--text-lg);
	}
	h3, dd {
		font-size: var(--text-md);
	}
	.subrepo-dot {
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-1);
		vertical-align: middle;
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	[data-decision='passed'] {
		background: var(--success-solid);
	}
	[data-decision='blocked'] {
		background: var(--danger-solid);
	}
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 18ch), 1fr));
		gap: var(--space-2);
		padding-block: var(--space-3);
		border-block: 1px solid var(--border-default);
	}
	dt, [role='status'] span {
		color: var(--text-secondary);
	}
	dd, strong {
		font-variant-numeric: tabular-nums;
	}
	ul {
		padding: 0;
	}
	li + li {
		margin-top: var(--space-2);
	}
	.subrepo-pin :global(button.sj-btn) {
		min-width: 0;
		max-width: 100%;
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.subrepo-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.subrepo-pin :global(button.sj-btn) {
			border-color: var(--text-caption);
		}
		.subrepo-pin :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: var(--text-primary);
		}
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']),
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']:active) {
			opacity: 0.5;
			background: var(--surface-card);
			border-color: var(--border-default);
			cursor: not-allowed;
		}
		h2:focus, .subrepo-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.subrepo-pin, dl, .subrepo-pin :global(button.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		.subrepo-pin, dt, [role='status'] span {
			color: CanvasText;
		}
		.subrepo-dot {
			border: 1px solid CanvasText;
		}
		.subrepo-pin :global(button.sj-btn:not([aria-disabled='true']):hover) {
			border-color: Highlight;
		}
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']),
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.subrepo-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
			cursor: not-allowed;
		}
		h2:focus, .subrepo-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
