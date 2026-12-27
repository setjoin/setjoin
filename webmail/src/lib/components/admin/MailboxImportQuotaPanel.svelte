<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'usage', fields: ['belowWarning', 'warning', 'sendBlocked', 'sendReceiveBlocked'] },
		{ title: 'imports', fields: ['oversizedBlobDenials', 'readOnlyFolderBlocks', 'holdLatchedImports'] }
	] as const;
	type Metric = (typeof groups)[number]['fields'][number];

	/** One authorized scope across JMAP and IMAP. The server assigns each mailbox
	 * to its strictest quota band. Import events are independent of those counts. */
	export type MailboxImportQuotaReport = Readonly<Record<Metric, number>>;

	function snapshot(report: MailboxImportQuotaReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Metric, number>;
			for (const { fields } of groups) {
				for (const key of fields) {
					// A getter can remove a subsequent field. Never fall back to inherited counts.
					if (!Object.hasOwn(report, key)) return null;
					const n = report[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[key] = n || 0;
				}
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'JMAP and IMAP mailbox import quotas',
		usage: 'Mailboxes by quota usage',
		belowWarning: 'Below the warning threshold',
		warning: 'Warning threshold reached',
		sendBlocked: 'Sending blocked',
		sendReceiveBlocked: 'Sending and receiving blocked',
		imports: 'Import denials and holds',
		oversizedBlobDenials: 'Imports denied for oversized blobs',
		readOnlyFolderBlocks: 'Imports blocked by read-only folders',
		holdLatchedImports: 'Imports under a persistent hold',
		limited: 'Some mailboxes have reached a quota limit.',
		nearLimit: 'Some mailboxes have reached the warning threshold.',
		denied: 'Some imports were denied.',
		held: 'Some imports remain on hold.',
		quiet: 'No quota warnings, restrictions, import denials or holds reported.',
		unavailable: 'Import counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JMAP 和 IMAP 邮箱导入配额',
			usage: '按配额使用情况分组的邮箱数',
			belowWarning: '低于警告阈值',
			warning: '已达到警告阈值',
			sendBlocked: '禁止发送',
			sendReceiveBlocked: '禁止收发',
			imports: '导入拒绝和保留情况',
			oversizedBlobDenials: '因数据块过大而拒绝的导入次数',
			readOnlyFolderBlocks: '因文件夹只读而阻止的导入次数',
			holdLatchedImports: '持续受保留措施约束的导入数',
			limited: '部分邮箱已达到配额限制。',
			nearLimit: '部分邮箱已达到警告阈值。',
			denied: '部分导入请求被拒绝。',
			held: '部分导入仍受保留措施约束。',
			quiet: '未报告配额警告、收发限制、导入拒绝或保留情况。',
			unavailable: '暂时无法获取导入统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Postfachkontingente für JMAP- und IMAP-Importe',
			usage: 'Postfächer nach Kontingentauslastung',
			belowWarning: 'Unter der Warnschwelle',
			warning: 'Warnschwelle erreicht',
			sendBlocked: 'Versand gesperrt',
			sendReceiveBlocked: 'Versand und Empfang gesperrt',
			imports: 'Abgelehnte Importe und Aufbewahrung',
			oversizedBlobDenials: 'Wegen zu großer Blobs abgelehnte Importe',
			readOnlyFolderBlocks: 'Durch schreibgeschützte Ordner blockierte Importe',
			holdLatchedImports: 'Importe mit fortbestehender Aufbewahrungspflicht',
			limited: 'Einige Postfächer haben eine Kontingentgrenze erreicht.',
			nearLimit: 'Einige Postfächer haben die Warnschwelle erreicht.',
			denied: 'Einige Importe wurden abgelehnt.',
			held: 'Für einige Importe gilt weiterhin eine Aufbewahrungspflicht.',
			quiet: 'Keine Kontingentwarnungen, Sperren, abgelehnten Importe oder Aufbewahrungspflichten gemeldet.',
			unavailable: 'Die Importstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: MailboxImportQuotaReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const separator = $derived($locale === "zh" ? "" : " ");
	const findings = $derived(counts && [
		counts.sendReceiveBlocked || counts.sendBlocked ? copy.limited : counts.warning && copy.nearLimit,
		(counts.oversizedBlobDenials || counts.readOnlyFolderBlocks) && copy.denied,
		counts.holdLatchedImports && copy.held
	].filter(Boolean).join(separator));
	const status = $derived(counts
		? [findings || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator)
		: copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire old feedback and move focus while the disappearing button is still connected.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			const { run } = current;
			await run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="mailbox-import-quota" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!counts || !!findings || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<div class="groups">
			{#each groups as group (group.title)}
				<div>
					<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
					<dl aria-labelledby="{uid}-{group.title}">
						{#each group.fields as key (key)}
							<div>
								<dt>{copy[key]}</dt>
								<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
							</div>
						{/each}
					</dl>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.mailbox-import-quota {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); padding-block-end: var(--space-2); }
	.groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 36ch), 1fr));
		gap: var(--space-4);
	}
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
	dt { flex: 1 1 18ch; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.mailbox-import-quota :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		border-color: var(--border-hover);
	}
	.mailbox-import-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-import-quota :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']),
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-import-quota :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-import-quota, .mailbox-import-quota :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-import-quota, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-import-quota :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']),
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-import-quota :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-import-quota :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
