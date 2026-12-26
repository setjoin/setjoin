<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'memberCapHits', 'nestingDepthRejections', 'crossTenantMemberRefusals', 'duplicateMemberBlocks'
	] as const;
	export type ScimGroupMemberCapReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: ScimGroupMemberCapReport | null) {
		// Read only the four authorized counters, once each. Never enumerate directory data.
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			// Unreadable properties must not expose a partial report or exception details.
			return null;
		}
	}

	const en = {
		title: 'SCIM 2.0 group sync',
		memberCapHits: 'Group member limit reached',
		nestingDepthRejections: 'Changes rejected for excessive nesting depth',
		crossTenantMemberRefusals: 'Members refused from other tenants',
		duplicateMemberBlocks: 'Duplicate members blocked',
		blocked: 'Some membership changes were blocked.',
		clear: 'No blocked membership changes reported.',
		unavailable: 'Group sync counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SCIM 2.0 组同步',
			memberCapHits: '达到组成员人数上限的次数',
			nestingDepthRejections: '因嵌套层级过深而拒绝的更改次数',
			crossTenantMemberRefusals: '拒绝添加其他租户成员的次数',
			duplicateMemberBlocks: '阻止重复添加成员的次数',
			blocked: '部分组成员更改已被阻止。',
			clear: '未报告被阻止的组成员更改。',
			unavailable: '暂时无法获取组同步统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'SCIM 2.0: Gruppensynchronisierung',
			memberCapHits: 'Mitgliederlimit der Gruppe erreicht',
			nestingDepthRejections: 'Wegen zu tiefer Verschachtelung abgelehnte Änderungen',
			crossTenantMemberRefusals: 'Abgelehnte Mitglieder aus anderen Mandanten',
			duplicateMemberBlocks: 'Blockierte doppelte Mitgliedschaften',
			blocked: 'Einige Änderungen an Mitgliedschaften wurden blockiert.',
			clear: 'Keine blockierten Änderungen an Mitgliedschaften gemeldet.',
			unavailable: 'Die Zahlen zur Gruppensynchronisierung sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: ScimGroupMemberCapReport | null;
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
	const status = $derived(rows ? [
		blocked ? copy.blocked : copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire old feedback and move focus before a withdrawn action leaves the DOM.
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

<section class="scim-members" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="scim-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="scim-dot" class:warning={!rows || blocked || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.scim-members {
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
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.scim-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.scim-dot.warning { background: var(--warning-solid); }
	.scim-spinner { display: inline-flex; }
	.scim-members :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.scim-members :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.scim-members :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.scim-members :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.scim-members :global(button.sj-btn[aria-disabled='true']),
		.scim-members :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-members :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .scim-members :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.scim-members, .scim-members :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.scim-members, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.scim-dot { border: 1px solid CanvasText; }
		.scim-members :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.scim-members :global(button.sj-btn[aria-disabled='true']),
		.scim-members :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-members :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .scim-members :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
