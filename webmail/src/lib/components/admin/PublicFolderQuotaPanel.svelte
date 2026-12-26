<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'warningFolders', 'prohibitPostFolders', 'nestingDepthAlerts',
		'zeroByteCleanupAllowances', 'deniedAclRequests'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals only. Folder counts and request counts are independent. */
	export type PublicFolderQuotaReport = Readonly<Record<Metric, number>>;

	function snapshot(report: PublicFolderQuotaReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		// Never enumerate the source or copy folder and mailbox metadata.
		const counts = {} as Record<Metric, number>;
		for (const key of metrics) {
			if (!Object.hasOwn(report, key)) return null;
			const n = report[key];
			if (!Number.isSafeInteger(n) || n < 0) return null;
			counts[key] = n || 0;
		}
		return counts;
	}

	const en = {
		title: 'Public folder quotas and nesting depth',
		warningFolders: 'Folders with quota warnings',
		prohibitPostFolders: 'Folders where quotas block new posts',
		nestingDepthAlerts: 'Nesting depth alerts',
		zeroByteCleanupAllowances: 'Zero-byte cleanup requests allowed over quota',
		deniedAclRequests: 'Denied access control list (ACL) requests',
		blocked: 'Some folders cannot accept new posts.',
		warning: 'Some folders reached the quota warning threshold.',
		depth: 'Please review the nesting depth alerts.',
		denied: 'Some ACL requests were denied.',
		quiet: 'No quota warnings, posting blocks, depth alerts or ACL denials reported.',
		unavailable: 'The public folder report is unavailable.',
		refresh: 'Refresh report', pending: 'Refreshing the report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '公用文件夹配额和嵌套深度',
			warningFolders: '收到配额警告的文件夹数',
			prohibitPostFolders: '因配额限制而禁止发帖的文件夹数',
			nestingDepthAlerts: '嵌套深度警报数',
			zeroByteCleanupAllowances: '超出配额后仍获准的零字节清理请求数',
			deniedAclRequests: '被拒绝的访问控制列表（ACL）请求数',
			blocked: '部分文件夹已禁止发帖。',
			warning: '部分文件夹已达到配额警告阈值。',
			depth: '请您查看嵌套深度警报。',
			denied: '部分 ACL 请求被拒绝。',
			quiet: '未报告配额警告、发帖限制、嵌套深度警报或被拒绝的 ACL 请求。',
			unavailable: '公用文件夹报告暂不可用。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。', retry: '请您稍后再试。'
		},
		de: {
			title: 'Kontingente und Verschachtelungstiefe öffentlicher Ordner',
			warningFolders: 'Ordner mit Kontingentwarnungen',
			prohibitPostFolders: 'Ordner mit Veröffentlichungssperre wegen des Kontingents',
			nestingDepthAlerts: 'Warnungen zur Verschachtelungstiefe',
			zeroByteCleanupAllowances: 'Trotz überschrittenem Kontingent erlaubte Bereinigungsanfragen mit null Byte',
			deniedAclRequests: 'Abgelehnte Anfragen zur Zugriffssteuerungsliste (ACL)',
			blocked: 'In einigen Ordnern sind keine neuen Beiträge möglich.',
			warning: 'Einige Ordner haben die Warnschwelle für das Kontingent erreicht.',
			depth: 'Prüfen Sie die Warnungen zur Verschachtelungstiefe.',
			denied: 'Einige ACL-Anfragen wurden abgelehnt.',
			quiet: 'Keine Kontingentwarnungen, Veröffentlichungssperren, Tiefenwarnungen oder ACL-Ablehnungen gemeldet.',
			unavailable: 'Der Bericht zu öffentlichen Ordnern ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren', pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: PublicFolderQuotaReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const separator = $derived($locale === "zh" ? "" : " ");
	const findings = $derived([
		view?.prohibitPostFolders ? copy.blocked : view?.warningFolders ? copy.warning : '',
		view?.nestingDepthAlerts ? copy.depth : '',
		view?.deniedAclRequests ? copy.denied : ''
	].filter(Boolean).join(separator));
	const status = $derived.by(() => {
		if (!view) return copy.unavailable + separator + copy.retry;
		const summary = findings || copy.quiet;
		if (!phase) return summary;
		const feedback = phase === 'failed' ? copy.failed + separator + copy.retry : copy[phase];
		return feedback + separator + summary;
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback on report or callback replacement, before the button can disappear.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			const { run } = started;
			await run();
			if (started === action) phase = 'requested';
		} catch {
			if (started === action) phase = 'failed';
		}
	}
</script>

<section class="public-folder-quota" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="quota-dot" class:quota-warning={!view || phase === 'failed' || findings.length > 0}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.public-folder-quota {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	header, dl > div {
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.quota-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.quota-warning { background: var(--warning-solid); }
	.public-folder-quota :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.public-folder-quota :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.public-folder-quota :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.public-folder-quota :global(button.sj-btn) { border-color: var(--text-caption); }
		.public-folder-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']),
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .public-folder-quota :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.public-folder-quota, .public-folder-quota :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.public-folder-quota, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.quota-dot { border: 1px solid CanvasText; }
		.public-folder-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']),
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.public-folder-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
			opacity: 1;
		}
		h2:focus, .public-folder-quota :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
