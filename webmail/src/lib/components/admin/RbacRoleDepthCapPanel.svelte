<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'admittedResolutions', 'depthCapDenials', 'cycleRefusals', 'sodMixBlocks'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregates for one scope. Role resolution and policy checks stay on the server. */
	export type RbacRoleDepthCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: RbacRoleDepthCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { field: Field; count: number }[] = [];
			for (const field of fields) {
				// An earlier getter can delete a later field and expose an inherited value.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ field, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'RBAC role hierarchy',
		admittedResolutions: 'Successful role resolutions',
		depthCapDenials: 'Denials for exceeding the depth limit',
		cycleRefusals: 'Refusals due to role cycles',
		sodMixBlocks: 'Blocks due to separation of duties',
		warnings: {
			depthCapDenials: 'Some role hierarchies exceeded the depth limit.',
			cycleRefusals: 'Role resolution stopped at a cycle.',
			sodMixBlocks: 'Separation of duties blocked conflicting role combinations.'
		},
		quiet: 'No blocked role resolutions reported.',
		unavailable: 'Role resolution counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'RBAC 角色层级',
			admittedResolutions: '角色解析成功次数',
			depthCapDenials: '因超出深度上限而拒绝的次数',
			cycleRefusals: '因角色循环继承而拒绝的次数',
			sodMixBlocks: '因职责分离而拦截的次数',
			warnings: {
				depthCapDenials: '部分角色层级超出了深度上限。',
				cycleRefusals: '检测到循环继承，角色解析已停止。',
				sodMixBlocks: '职责分离规则已拦截冲突的角色组合。'
			},
			quiet: '未报告角色解析被拦截的情况。',
			unavailable: '暂时无法获取角色解析统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'RBAC-Rollenhierarchie',
			admittedResolutions: 'Erfolgreiche Rollenauflösungen',
			depthCapDenials: 'Ablehnungen wegen überschrittener Hierarchietiefe',
			cycleRefusals: 'Ablehnungen wegen zyklischer Rollenvererbung',
			sodMixBlocks: 'Sperren aufgrund der Funktionstrennung',
			warnings: {
				depthCapDenials: 'Einige Rollenhierarchien überschritten die zulässige Tiefe.',
				cycleRefusals: 'Ein Zyklus hat die Rollenauflösung gestoppt.',
				sodMixBlocks: 'Die Funktionstrennung hat unvereinbare Rollenkombinationen blockiert.'
			},
			quiet: 'Keine blockierten Rollenauflösungen gemeldet.',
			unavailable: 'Die Zahlen zur Rollenauflösung sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Aktualisierung ist fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: RbacRoleDepthCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));

	// Each report and callback pair owns its feedback, including late completions.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived(view && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!view) return [copy.unavailable];
		const reasons: string[] = [];
		for (const { field, count } of view) {
			if (field !== 'admittedResolutions' && count > 0) reasons.push(copy.warnings[field]);
		}
		return reasons;
	});
	const status = $derived([
		...(warnings.length ? warnings : [copy.quiet]),
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
		current.phase = 'pending';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="rbac-role-depth-cap" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}
							<Spinner size={16} label={copy.pending} />
						{:else}
							<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
						{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { field, count } (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.rbac-role-depth-cap {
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
		border-top: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.rbac-role-depth-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.rbac-role-depth-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.rbac-role-depth-cap :global(button.sj-btn) { border-color: var(--border-active); }
		.rbac-role-depth-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']),
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .rbac-role-depth-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.rbac-role-depth-cap, .rbac-role-depth-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.rbac-role-depth-cap, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.rbac-role-depth-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']),
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.rbac-role-depth-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .rbac-role-depth-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
