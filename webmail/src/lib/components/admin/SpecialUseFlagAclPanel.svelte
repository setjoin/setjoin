<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedUpdates', 'conflictDenials', 'disallowedFlagRefusals', 'revokedSessionBlocks'
	] as const;
	type Metric = (typeof metrics)[number];
	/** Authorized RFC 6154 mailbox attribute update totals. Admission does not imply a committed update. */
	export type SpecialUseFlagAclReport = Readonly<Record<Metric, number>>;

	function snapshot(report: SpecialUseFlagAclReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter may have removed a later own property.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IMAP SPECIAL-USE (RFC 6154)',
		admittedUpdates: 'Admitted updates',
		conflictDenials: 'Updates denied for attribute conflicts',
		disallowedFlagRefusals: 'Updates refused for disallowed flags',
		revokedSessionBlocks: 'Updates blocked from revoked sessions',
		quiet: 'No update refusals or blocks reported.',
		warnings: {
			conflictDenials: 'Mailbox attribute conflicts prevented updates.',
			disallowedFlagRefusals: 'Updates with disallowed flags were refused.',
			revokedSessionBlocks: 'Updates from revoked sessions were blocked.'
		},
		unavailable: 'SPECIAL-USE counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'IMAP SPECIAL-USE（RFC 6154）',
			admittedUpdates: '获准的更新次数',
			conflictDenials: '因属性冲突而拒绝的更新次数',
			disallowedFlagRefusals: '因标记不被允许而拒绝的更新次数',
			revokedSessionBlocks: '拦截来自已撤销会话的更新次数',
			quiet: '未报告更新被拒绝或拦截的情况。',
			warnings: {
				conflictDenials: '部分更新因邮箱属性冲突而被拒绝。',
				disallowedFlagRefusals: '部分更新因使用不允许的标记而被拒绝。',
				revokedSessionBlocks: '来自已撤销会话的更新已被拦截。'
			},
			unavailable: '暂时无法获取 SPECIAL-USE 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'IMAP SPECIAL-USE (RFC 6154)',
			admittedUpdates: 'Zugelassene Änderungen',
			conflictDenials: 'Wegen Attributkonflikten abgelehnte Änderungen',
			disallowedFlagRefusals: 'Wegen unzulässiger Flags abgelehnte Änderungen',
			revokedSessionBlocks: 'Blockierte Änderungen aus widerrufenen Sitzungen',
			quiet: 'Keine abgelehnten oder blockierten Änderungen gemeldet.',
			warnings: {
				conflictDenials: 'Konflikte zwischen Postfachattributen verhinderten Änderungen.',
				disallowedFlagRefusals: 'Änderungen mit unzulässigen Flags wurden abgelehnt.',
				revokedSessionBlocks: 'Änderungen aus widerrufenen Sitzungen wurden blockiert.'
			},
			unavailable: 'Die SPECIAL-USE-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws counts and refresh. */
		report: SpecialUseFlagAclReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const counts = $derived(snapshot(report));
	const rows = $derived(counts?.map(({ key, count }) => ({
		key, label: copy[key], value: format(count)
	})));
	const warnings = $derived(counts?.flatMap(({ key, count }) =>
		key !== 'admittedUpdates' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || copy.quiet;
		return phase ? summary + separator + copy[phase] : summary;
	});

	function format(n: number) {
		return formatNumber(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request before the button changes.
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

<section class="special-use-flag-acl" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!rows || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{row.label}</dt>
					<dd><bdi dir="auto">{row.value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.special-use-flag-acl {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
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
	.special-use-flag-acl :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
		border-color: var(--border-hover);
	}
	.special-use-flag-acl :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.special-use-flag-acl :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']),
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']:hover),
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .special-use-flag-acl :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.special-use-flag-acl, .special-use-flag-acl :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.special-use-flag-acl, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.special-use-flag-acl :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']),
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']:hover),
		.special-use-flag-acl :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .special-use-flag-acl :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
