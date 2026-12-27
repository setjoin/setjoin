<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['depthCapDenials', 'nodeCountRefusals', 'staleSyncKeyReplays', 'latchedRemoteWipes'] as const;
	/** Three request counts and the number of enrollments still blocked by remote wipe. */
	export type EasFolderSyncCapSummary = Readonly<Record<(typeof fields)[number], number>>;

	function snapshot(summary: EasFolderSyncCapSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;
			const rows = [];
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
		title: 'ActiveSync FolderSync',
		depthCapDenials: { label: 'Requests denied for folder depth', warning: 'Folder nesting exceeded the depth limit.' },
		nodeCountRefusals: { label: 'Requests denied for folder count', warning: 'The number of folders exceeded the limit.' },
		staleSyncKeyReplays: { label: 'Stale SyncKey replays', warning: 'FolderSync blocked replays of stale SyncKeys.' },
		latchedRemoteWipes: { label: 'Active remote wipe blocks', warning: 'Remote wipes permanently block the affected enrollments.' },
		clear: 'No FolderSync denials, replays or wipe blocks reported.',
		unavailable: 'FolderSync counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync FolderSync',
			depthCapDenials: { label: '因文件夹层级过深而拒绝的请求数', warning: '文件夹嵌套深度超过上限。' },
			nodeCountRefusals: { label: '因文件夹过多而拒绝的请求数', warning: '文件夹数量超过上限。' },
			staleSyncKeyReplays: { label: '过期 SyncKey 重放次数', warning: 'FolderSync 已拦截使用过期 SyncKey 的重放请求。' },
			latchedRemoteWipes: { label: '因远程擦除而持续受限的设备注册数', warning: '远程擦除会永久阻止设备通过受影响的注册信息访问。' },
			clear: '暂无 FolderSync 请求被拒绝、重放或因远程擦除而受限的记录。',
			unavailable: '暂时无法获取 FolderSync 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync FolderSync',
			depthCapDenials: { label: 'Ablehnungen wegen zu tiefer Verschachtelung', warning: 'Die maximale Ordnertiefe wurde überschritten.' },
			nodeCountRefusals: { label: 'Ablehnungen wegen zu vieler Ordner', warning: 'Die maximale Ordnerzahl wurde überschritten.' },
			staleSyncKeyReplays: { label: 'Wiederverwendungen veralteter SyncKeys', warning: 'FolderSync hat die Wiederverwendung veralteter SyncKeys blockiert.' },
			latchedRemoteWipes: { label: 'Aktive Sperren durch Fernlöschung', warning: 'Fernlöschungen sperren die betroffenen Geräteregistrierungen dauerhaft.' },
			clear: 'Keine Ablehnungen, Wiederholungsversuche oder Sperren durch Fernlöschung für FolderSync gemeldet.',
			unavailable: 'Die FolderSync-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		summary: EasFolderSyncCapSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(summary));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(rows
		? rows.filter(row => row.count > 0).map(row => copy[row.field].warning)
		: [copy.unavailable]);
	const status = $derived([
		...(warnings.length ? warnings : [copy.clear]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback on scope or callback changes, before removing a focused action.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="folder-sync" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.pending} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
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
	.folder-sync {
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
	.folder-sync :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.folder-sync :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.folder-sync :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.folder-sync :global(button.sj-btn) { border-color: var(--border-active); }
		.folder-sync :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.folder-sync :global(button.sj-btn[aria-disabled='true']),
		.folder-sync :global(button.sj-btn[aria-disabled='true']:hover),
		.folder-sync :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .folder-sync :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.folder-sync, .folder-sync :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.folder-sync, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.folder-sync :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.folder-sync :global(button.sj-btn[aria-disabled='true']),
		.folder-sync :global(button.sj-btn[aria-disabled='true']:hover),
		.folder-sync :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .folder-sync :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
