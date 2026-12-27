<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Authorized aggregates for one case. Replace the report when the case or session changes. */
	export interface EdiscoveryHoldCapReport {
		caseId: number;
		activeHolds: number;
		releasedHolds: number;
		custodians: number;
		custodianLimit: number;
		/** Outstanding approvals, not the number of release requests. */
		pendingReleaseApprovals: number;
		/** Blocked attempts can outlive the holds that prevented deletion. */
		blockedDeletes: number;
	}

	const en = {
		title: 'eDiscovery legal holds', caseId: 'Case', activeHolds: 'Active holds',
		releasedHolds: 'Released holds', pendingReleaseApprovals: 'Pending release approvals',
		blockedDeletes: 'Blocked deletions', custodians: 'Custodians', custodianLimit: 'Custodian limit',
		remaining: 'Remaining custodian slots', full: 'Custodian limit reached.', over: 'Custodian limit exceeded.',
		sod: 'Two different people must approve each hold release.',
		waiting: 'Release approvals are pending.', clear: 'No release approvals are pending.',
		blocked: 'Legal holds blocked attempts to permanently delete items.',
		protected: 'Items under an active hold cannot be permanently deleted.',
		unavailable: 'Hold counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '电子取证案件的诉讼保留', caseId: '案件', activeHolds: '生效中的保留',
			releasedHolds: '已解除的保留', pendingReleaseApprovals: '待完成的保留解除审批',
			blockedDeletes: '已阻止的删除次数', custodians: '数据保管人数', custodianLimit: '数据保管人数上限',
			remaining: '剩余保管人名额', full: '已达到数据保管人数上限。', over: '已超出数据保管人数上限。',
			sod: '每次解除保留均须由两名不同的审批人批准。',
			waiting: '有待完成的解除审批。', clear: '暂无待完成的解除审批。',
			blocked: '诉讼保留已阻止永久删除操作。',
			protected: '保留生效期间，无法永久删除受保留的项目。',
			unavailable: '暂时无法获取保留统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Rechtliche Sperren in eDiscovery', caseId: 'Fall', activeHolds: 'Aktive Sperren',
			releasedHolds: 'Aufgehobene Sperren', pendingReleaseApprovals: 'Ausstehende Genehmigungen zur Aufhebung',
			blockedDeletes: 'Blockierte Löschungen', custodians: 'Datenverantwortliche', custodianLimit: 'Höchstzahl der Datenverantwortlichen',
			remaining: 'Verbleibende Plätze', full: 'Das Kontingent ist ausgeschöpft.', over: 'Das Kontingent ist überschritten.',
			sod: 'Zwei verschiedene Personen müssen die Aufhebung jeder Sperre genehmigen.',
			waiting: 'Genehmigungen stehen aus.', clear: 'Es stehen keine Genehmigungen aus.',
			blocked: 'Rechtliche Sperren haben endgültige Löschungen verhindert.',
			protected: 'Gesperrte Elemente können nicht endgültig gelöscht werden.',
			unavailable: 'Die Sperrstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	const holds = ['activeHolds', 'releasedHolds', 'pendingReleaseApprovals', 'blockedDeletes'] as const;
	const quota = ['custodians', 'custodianLimit'] as const;
	const fields = ['caseId', ...holds, ...quota] as const;
	const groups = [holds, [...quota, 'remaining']] as const;

	function snapshot(report: EdiscoveryHoldCapReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !fields.every(key => Object.hasOwn(report, key))) return null;
		// Project only numeric fields. Extra case data must never reach the DOM or the callback.
		const { caseId, activeHolds, releasedHolds, pendingReleaseApprovals, blockedDeletes,
			custodians, custodianLimit } = report;
		const counts = { activeHolds, releasedHolds, pendingReleaseApprovals, blockedDeletes, custodians, custodianLimit };
		if (!Number.isSafeInteger(caseId) || caseId <= 0
			|| Object.values(counts).some(n => !Number.isSafeInteger(n) || n < 0)
			|| (activeHolds === 0 && pendingReleaseApprovals > 0)) return null;
		return { caseId, ...counts, remaining: Math.max(0, custodianLimit - custodians) };
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		report: EdiscoveryHoldCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'failed' | 'requested'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.pendingReleaseApprovals ? copy.waiting : copy.clear,
		view.blockedDeletes ? copy.blocked : view.activeHolds && copy.protected,
		view.custodians > view.custodianLimit ? copy.over : !view.remaining && copy.full,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, '');
	}

	$effect.pre(() => {
		// Replacing either input retires feedback from the old request.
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

<section class="ediscovery-hold" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<h3><Icon name="Lock" size={16} strokeWidth={1.75} aria-hidden="true" />
			{copy.caseId} <bdi dir="auto">{view.caseId}</bdi>
		</h3>
		{#each groups as group (group[0])}
			<dl>
				{#each group as key (key)}
					<div><dt>{copy[key]}</dt><dd><bdi dir="auto">{format(view[key])}</bdi></dd></div>
				{/each}
			</dl>
		{/each}
		<p>{copy.sod}</p>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:hold-warning={!view || view.pendingReleaseApprovals > 0 || view.blockedDeletes > 0 || !view.remaining || phase === 'failed'}>
		<span class="hold-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.ediscovery-hold {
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
		font-variant-numeric: tabular-nums;
	}
	header, h3 { display: flex; align-items: center; flex-wrap: wrap; gap: var(--space-2); }
	header { justify-content: space-between; }
	h2, h3, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd { font-size: var(--text-xl); font-weight: var(--weight-semibold); }
	.hold-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.hold-warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.hold-warning .hold-dot { background: var(--warning-solid); }
	.ediscovery-hold :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
		border-color: var(--border-hover);
	}
	.ediscovery-hold :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.ediscovery-hold :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ediscovery-hold :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .ediscovery-hold :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ediscovery-hold, .ediscovery-hold :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ediscovery-hold, dt, p, .hold-warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.hold-dot { border: 1px solid CanvasText; }
		.ediscovery-hold :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']),
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']:hover),
		.ediscovery-hold :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			border-color: GrayText;
			color: GrayText;
		}
		h2:focus, .ediscovery-hold :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
