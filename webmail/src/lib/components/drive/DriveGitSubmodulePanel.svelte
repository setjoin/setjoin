<svelte:options runes={true} />

<script module lang="ts">
	import { untrack } from 'svelte';
	import type { Locale } from '$lib/i18n';

	const reasons = ['ext', 'file', 'ssh', 'ip', 'traversal', 'optionInjection'] as const;
	type Reason = (typeof reasons)[number];

	/** Complete host validation result. Supply one-based source lines and codes only. */
	export interface DriveGitSubmoduleReport {
		findings: readonly { line: number; reason: Reason }[];
	}

	const en = {
		title: 'Git submodules',
		unavailable: 'Validation results for .gitmodules are unavailable.',
		empty: 'No blocked submodule URLs in .gitmodules.',
		blocked: 'Blocked submodule URLs',
		hint: 'Check the indicated lines in .gitmodules. URLs are hidden to protect your credentials.',
		review: 'Review .gitmodules',
		line: 'Line',
		ext: 'External command (ext::)',
		file: 'Local file (file://)',
		ssh: 'SSH connection (ssh://)',
		ip: 'IP address',
		traversal: 'Path traversal',
		optionInjection: 'Git option injection',
	};
	const copy = {
		en,
		zh: {
			title: 'Git 子模块',
			unavailable: '暂时无法获取 .gitmodules 的验证结果。',
			empty: '.gitmodules 中没有被拦截的子模块网址。',
			blocked: '已拦截的子模块网址',
			hint: '请检查 .gitmodules 中标出的行。为保护您的凭据，网址已隐藏。',
			review: '查看 .gitmodules',
			line: '行号',
			ext: '外部命令 (ext::)',
			file: '本地文件 (file://)',
			ssh: 'SSH 连接 (ssh://)',
			ip: 'IP 地址',
			traversal: '路径遍历',
			optionInjection: 'Git 选项注入',
		},
		de: {
			title: 'Git-Submodule',
			unavailable: 'Die Prüfergebnisse für .gitmodules sind nicht verfügbar.',
			empty: 'Keine blockierten Submodul-URLs in .gitmodules.',
			blocked: 'Blockierte Submodul-URLs',
			hint: 'Prüfen Sie die angegebenen Zeilen in .gitmodules. Zum Schutz Ihrer Zugangsdaten sind die URLs ausgeblendet.',
			review: '.gitmodules prüfen',
			line: 'Zeile',
			ext: 'Externer Befehl (ext::)',
			file: 'Lokale Datei (file://)',
			ssh: 'SSH-Verbindung (ssh://)',
			ip: 'IP-Adresse',
			traversal: 'Pfadtraversierung',
			optionInjection: 'Einschleusen von Git-Optionen',
		},
	} satisfies Record<Locale, typeof en>;

	// Never interpolate raw URLs, names or diagnostics, even in attributes.
	// One blocked URL per source line. Reject incomplete or ambiguous results as a unit.
	function project(report: DriveGitSubmoduleReport | null) {
		const findings = report?.findings;
		if (!Array.isArray(findings) || findings.length > 1024) return null;
		const lines = untrack(() => new Set<number>());
		const rows: { line: number; reason: Reason }[] = [];
		for (const finding of findings) {
			if (!finding || !Number.isSafeInteger(finding.line) || finding.line < 1
				|| lines.has(finding.line) || typeof finding.reason !== 'string'
				|| finding.reason.length > 64) return null;
			const code = finding.reason.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '');
			const reason = reasons.find(value => value === code);
			if (!reason) return null;
			lines.add(finding.line);
			rows.push({ line: finding.line, reason });
		}
		return rows;
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report = null, onReview, busy = false }: {
		report?: DriveGitSubmoduleReport | null;
		/** The host opens the file for review and owns the busy state. */
		onReview?: () => void;
		busy?: boolean;
	} = $props();

	const uid = $props.id();
	const text = $derived(copy[$locale]);
	const rows = $derived(project(report));
	const showReview = $derived(!!rows?.length && typeof onReview === 'function');
	const canReview = $derived(showReview && busy === false);
	let heading: HTMLHeadingElement;
	let header: HTMLElement;

	$effect.pre(() => {
		if (!canReview && header?.querySelector('button') === document.activeElement) {
			heading.focus();
		}
	});
</script>

<section aria-labelledby="{uid}-title" lang={$locale}>
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{text.title}</h2>
		{#if showReview}
			<Button variant="secondary" disabled={!canReview}
				onclick={() => { if (canReview) onReview?.(); }}>
				{text.review}
			</Button>
		{/if}
	</header>
	<p role="status" aria-atomic="true" class:submodule-blocked={!!rows?.length}>
		{#if !rows}{text.unavailable}
		{:else if !rows.length}{text.empty}
		{:else}{text.blocked} · {rows.length}
		{/if}
	</p>
	{#if rows?.length}
		<p>{text.hint}</p>
		<ul aria-label={text.blocked}>
			{#each rows as row (row.line)}
				<li>
					<strong>{text.line} <bdi dir="auto">{row.line}</bdi></strong>
					<bdi dir="auto">{text[row.reason]}</bdi>
				</li>
			{/each}
		</ul>
	{/if}
</section>

<style>
	section {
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
	header, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	header {
		justify-content: space-between;
	}
	h2, p, ul {
		margin: 0;
	}
	h2 {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
	}
	p {
		color: var(--text-secondary);
	}
	.submodule-blocked {
		color: var(--text-primary);
		font-weight: var(--weight-semibold);
	}
	.submodule-blocked::before {
		content: '';
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--danger-solid);
		vertical-align: middle;
	}
	ul {
		padding: 0;
	}
	li {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-subtle);
	}
	strong {
		font-variant-numeric: tabular-nums;
	}
	header :global(.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		header :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, header :global(.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		section, li, header :global(.sj-btn) {
			border-color: ButtonBorder;
			box-shadow: none;
		}
		section, p, .submodule-blocked {
			color: CanvasText;
		}
		.submodule-blocked::before { border: 1px solid CanvasText; }
		header :global(.sj-btn:disabled) {
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus-visible, header :global(.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
