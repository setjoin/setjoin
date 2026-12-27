<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['admittedFolders', 'depthLimitBlocks', 'cycleDenials', 'wipePendingLatches'] as const;
	type Field = (typeof fields)[number];

	/** Server aggregates for one authorized scope. Admission does not imply a completed sync. */
	export type EasFolderSyncDepthCapSummary = Readonly<Record<Field, number>>;

	function snapshot(summary: EasFolderSyncDepthCapSummary | null) {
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
		title: 'ActiveSync FolderSync depth limit',
		admittedFolders: { label: 'Admitted folders' },
		depthLimitBlocks: {
			label: 'Depth-limit blocks',
			warning: 'Folder nesting exceeded the depth limit.'
		},
		cycleDenials: {
			label: 'Cycle denials',
			warning: 'FolderSync denied requests because the folder hierarchy contained cycles.'
		},
		wipePendingLatches: {
			label: 'Active blocks pending remote wipe',
			warning: 'Pending remote wipes still block access.'
		},
		empty: 'No FolderSync activity reported.',
		clear: 'Folders admitted. No blocks reported.',
		unavailable: 'FolderSync counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'ActiveSync FolderSync 文件夹深度限制',
			admittedFolders: { label: '获准同步的文件夹数' },
			depthLimitBlocks: {
				label: '因文件夹层级过深被拦截的次数',
				warning: '文件夹嵌套深度超过上限。'
			},
			cycleDenials: {
				label: '因文件夹循环引用被拒绝的次数',
				warning: 'FolderSync 因文件夹存在循环引用而拒绝了请求。'
			},
			wipePendingLatches: {
				label: '等待远程擦除期间生效的访问限制数',
				warning: '待处理的远程擦除请求仍在限制访问。'
			},
			empty: '暂无 FolderSync 活动记录。',
			clear: '已有文件夹获准同步。暂无拦截记录。',
			unavailable: '暂时无法获取 FolderSync 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计信息…', requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'ActiveSync FolderSync – Maximale Ordnertiefe',
			admittedFolders: { label: 'Zugelassene Ordner' },
			depthLimitBlocks: {
				label: 'Sperren wegen zu tiefer Verschachtelung',
				warning: 'Die maximale Ordnertiefe wurde überschritten.'
			},
			cycleDenials: {
				label: 'Ablehnungen wegen zyklischer Verweise',
				warning: 'FolderSync hat Anfragen wegen zyklischer Verweise in der Ordnerstruktur abgelehnt.'
			},
			wipePendingLatches: {
				label: 'Aktive Sperren bei ausstehender Fernlöschung',
				warning: 'Ausstehende Fernlöschungen sperren weiterhin den Zugriff.'
			},
			empty: 'Keine FolderSync-Aktivität gemeldet.',
			clear: 'Ordner zugelassen. Keine Sperren gemeldet.',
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
		summary: EasFolderSyncDepthCapSummary | null;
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
		const notices = [];
		for (const { field, count } of rows) {
			if (field !== 'admittedFolders' && count > 0) notices.push(copy[field].warning);
		}
		return notices;
	});
	const status = $derived.by(() => {
		const parts = [...warnings];
		if (!parts.length) parts.push(rows?.some(row => row.count > 0) ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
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

<section class="eas-folder-sync-depth" lang={$locale} aria-labelledby="{uid}-title">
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
	.eas-folder-sync-depth {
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
	.eas-folder-sync-depth :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.eas-folder-sync-depth :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.eas-folder-sync-depth :global(button.sj-btn) { border-color: var(--border-active); }
		.eas-folder-sync-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']),
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .eas-folder-sync-depth :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.eas-folder-sync-depth, .eas-folder-sync-depth :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.eas-folder-sync-depth, dt, p, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.eas-folder-sync-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']),
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.eas-folder-sync-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .eas-folder-sync-depth :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
