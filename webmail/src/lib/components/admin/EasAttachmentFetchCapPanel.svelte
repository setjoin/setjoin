<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'admittedFetches', 'rangeDeniedBlocks', 'quotaExceededDenials', 'wipePendingLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate guard counts for one authorized scope. The server owns admission and wipe state. */
	export type EasAttachmentFetchCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasAttachmentFetchCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can remove a later counter. Check ownership just before reading.
				if (!Object.hasOwn(summary, field)) return null;
				const n = summary[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'ActiveSync GetAttachment limits',
		admittedFetches: { label: 'Admitted fetches' },
		rangeDeniedBlocks: {
			label: 'Fetches blocked by byte range',
			warning: 'Some requested byte ranges were denied.'
		},
		quotaExceededDenials: {
			label: 'Fetches denied for exceeding quota',
			warning: 'Some fetches exceeded the transfer quota.'
		},
		wipePendingLatches: {
			label: 'Active blocks pending remote wipe',
			warning: 'Pending remote wipes still block attachment fetches.'
		},
		empty: 'No attachment fetch activity reported.',
		clear: 'Attachment fetches admitted. No blocks reported.',
		unavailable: 'GetAttachment counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync GetAttachment 附件获取限制',
			admittedFetches: { label: '获准的附件获取请求数' },
			rangeDeniedBlocks: {
				label: '因字节范围受限而拦截的请求数',
				warning: '部分请求的字节范围不被允许。'
			},
			quotaExceededDenials: {
				label: '因超出传输配额而拒绝的请求数',
				warning: '部分请求超出了传输配额。'
			},
			wipePendingLatches: {
				label: '等待远程擦除期间生效的访问限制数',
				warning: '等待远程擦除的设备仍无法获取附件。'
			},
			empty: '暂无附件获取记录。',
			clear: '已有附件获取请求获准。暂无拦截记录。',
			unavailable: '暂时无法获取 GetAttachment 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync – Limits für GetAttachment',
			admittedFetches: { label: 'Zugelassene Abrufe' },
			rangeDeniedBlocks: {
				label: 'Wegen des Bytebereichs gesperrte Abrufe',
				warning: 'Einige angeforderte Bytebereiche wurden abgelehnt.'
			},
			quotaExceededDenials: {
				label: 'Wegen Quotenüberschreitung abgelehnte Abrufe',
				warning: 'Einige Abrufe überschritten das Übertragungskontingent.'
			},
			wipePendingLatches: {
				label: 'Aktive Sperren bei ausstehender Fernlöschung',
				warning: 'Ausstehende Fernlöschungen blockieren weiterhin den Abruf von Anhängen.'
			},
			empty: 'Keine Abrufe von Anhängen gemeldet.',
			clear: 'Abrufe von Anhängen zugelassen. Keine Sperren gemeldet.',
			unavailable: 'Die GetAttachment-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		summary: EasAttachmentFetchCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(summary));
	const action = $derived.by(() => {
		if (!rows) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!rows) return [copy.unavailable];
		const notices: string[] = [];
		for (const { field, count } of rows) {
			if (field !== 'admittedFetches' && count > 0) notices.push(copy[field].warning);
		}
		return notices;
	});
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		const report = warnings.length ? warnings.join(separator)
			: rows?.some(row => row.count > 0) ? copy.clear : copy.empty;
		return phase && rows ? report + separator + copy[phase] : report;
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback on scope or callback changes, before removing a focused action.
		phase = undefined;
		if (!action && header?.contains(document.activeElement) && document.activeElement !== heading) {
			heading.focus();
		}
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="eas-attachment-fetch" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="refresh-icon" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.field)}
				<div>
					<dt>{copy[row.field].label}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.eas-attachment-fetch {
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
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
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
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.eas-attachment-fetch :global(button.sj-btn) {
		box-shadow: none;
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-attachment-fetch :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-attachment-fetch :global(button.sj-btn) { border-color: var(--border-active); }
		.eas-attachment-fetch :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']),
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .eas-attachment-fetch :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-attachment-fetch, .eas-attachment-fetch :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-attachment-fetch, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.eas-attachment-fetch :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']),
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-attachment-fetch :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-attachment-fetch :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
