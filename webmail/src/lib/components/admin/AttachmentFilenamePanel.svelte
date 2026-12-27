<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const reasons = ['traversalBlocks', 'bidiSpoofingDenials', 'doubleExtensionBlocks', 'reservedNameRefusals'] as const;
	type Reason = (typeof reasons)[number];

	/** Authorized counts by reason. No unique attachment total is implied. */
	export type AttachmentFilenameReport = Readonly<Record<Reason, number>>;

	function snapshot(report: AttachmentFilenameReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			// Read each allowed property once without enumerating any message metadata.
			const rows: { reason: Reason; count: number }[] = [];
			for (const reason of reasons) {
				if (!Object.hasOwn(report, reason)) return null;
				const n = report[reason];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ reason, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Attachment filename blocks',
		traversalBlocks: 'Path traversal',
		bidiSpoofingDenials: 'Bidirectional text spoofing (RTLO and other bidi controls)',
		doubleExtensionBlocks: 'Executable files with double extensions',
		reservedNameRefusals: 'Reserved names',
		blocked: 'Filename checks blocked attachments for the reasons below.',
		empty: 'No filename blocks reported.',
		unavailable: 'The filename report is unavailable.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '附件文件名拦截情况',
			traversalBlocks: '路径遍历',
			bidiSpoofingDenials: '双向文本欺骗（RTLO 等双向控制字符）',
			doubleExtensionBlocks: '带双重扩展名的可执行文件',
			reservedNameRefusals: '保留名称',
			blocked: '文件名检查因以下原因拦截了附件。',
			empty: '暂无因文件名被拦截的附件。',
			unavailable: '暂时无法获取文件名拦截报告。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新。',
			failed: '无法刷新报告。', retry: '请您稍后再试。'
		},
		de: {
			title: 'Wegen des Dateinamens blockierte Anhänge',
			traversalBlocks: 'Pfadmanipulation (Path Traversal)',
			bidiSpoofingDenials: 'Täuschung durch bidirektionale Steuerzeichen (RTLO und weitere Bidi-Zeichen)',
			doubleExtensionBlocks: 'Ausführbare Dateien mit doppelter Dateiendung',
			reservedNameRefusals: 'Reservierte Dateinamen',
			blocked: 'Die Dateinamenprüfung hat Anhänge aus den folgenden Gründen blockiert.',
			empty: 'Keine Blockierungen aufgrund von Dateinamen gemeldet.',
			unavailable: 'Der Bericht zu Dateinamen ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Pass null to withdraw both the counts and the action. */
		report: AttachmentFilenameReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const blocked = $derived(rows?.some(row => row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + space + copy.retry;
		return [blocked ? copy.blocked : copy.empty, phase && copy[phase], phase === 'failed' && copy.retry]
			.filter(Boolean).join(space);
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire the old request and move focus before a withdrawn button disconnects.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="attachment-filename" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="filename-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="filename-dot" class:filename-warning={!rows || blocked || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { reason, count } (reason)}
				<div>
					<dt>{copy[reason]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.attachment-filename {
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
	.filename-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.filename-warning { background: var(--warning-solid); }
	.filename-spinner { display: inline-flex; }
	.attachment-filename :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.attachment-filename :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.attachment-filename :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.attachment-filename :global(button.sj-btn) { border-color: var(--text-caption); }
		.attachment-filename :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.attachment-filename :global(button.sj-btn[aria-disabled='true']),
		.attachment-filename :global(button.sj-btn[aria-disabled='true']:hover),
		.attachment-filename :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .attachment-filename :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.attachment-filename, .attachment-filename :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.attachment-filename, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.filename-dot { border: 1px solid CanvasText; }
		.attachment-filename :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.attachment-filename :global(button.sj-btn[aria-disabled='true']),
		.attachment-filename :global(button.sj-btn[aria-disabled='true']:hover),
		.attachment-filename :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .attachment-filename :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
