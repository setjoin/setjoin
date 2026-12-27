<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'allowedAssignments', 'conflictBlocks', 'expiredWaiverDenials', 'compromisedRoleLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Only authorized totals cross this boundary. Role assignment decisions stay on the server. */
	export type AuthzRoleSodMatrixReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzRoleSodMatrixReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'RBAC role conflict matrix',
		allowedAssignments: 'Allowed assignments',
		conflictBlocks: 'Conflict blocks',
		expiredWaiverDenials: 'Denials for expired waivers',
		compromisedRoleLatches: 'Locks on compromised roles',
		conflict: 'Segregation of duties blocked conflicting role assignments.',
		expired: 'Some assignments were denied because waivers had expired.',
		compromised: 'Compromised roles were locked.',
		clear: 'No blocks, denials or role locks reported.',
		empty: 'No role assignment activity reported.',
		unavailable: 'Role assignment counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'RBAC 角色冲突矩阵',
			allowedAssignments: '获准的角色分配次数',
			conflictBlocks: '因角色冲突而拦截的次数',
			expiredWaiverDenials: '因豁免到期而拒绝的次数',
			compromisedRoleLatches: '受损角色锁定次数',
			conflict: '职责分离规则已拦截存在冲突的角色分配。',
			expired: '部分角色分配因豁免到期而被拒绝。',
			compromised: '已锁定受损角色。',
			clear: '暂无分配被拦截、被拒绝或角色被锁定的记录。',
			empty: '暂无角色分配记录。',
			unavailable: '暂时无法获取角色分配统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'RBAC-Konfliktmatrix für Rollen',
			allowedAssignments: 'Zugelassene Rollenzuweisungen',
			conflictBlocks: 'Blockierungen wegen Rollenkonflikten',
			expiredWaiverDenials: 'Ablehnungen wegen abgelaufener Ausnahmen',
			compromisedRoleLatches: 'Sperren für kompromittierte Rollen',
			conflict: 'Die Funktionstrennung hat widersprüchliche Rollenzuweisungen blockiert.',
			expired: 'Einige Zuweisungen wurden wegen abgelaufener Ausnahmen abgelehnt.',
			compromised: 'Kompromittierte Rollen wurden gesperrt.',
			clear: 'Keine Blockierungen, Ablehnungen oder Rollensperren gemeldet.',
			empty: 'Keine Rollenzuweisungen gemeldet.',
			unavailable: 'Die Statistik zu Rollenzuweisungen ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { formatNumber, locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: AuthzRoleSodMatrixReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const counts = $derived(snapshot(report));
	const rows = $derived(counts && fields.map(field => ({
		field, label: copy[field], value: format(counts[field])
	})));

	// Each report and callback pair owns its feedback, including late completions.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const critical = $derived(!!counts?.compromisedRoleLatches);
	const warning = $derived(!critical && (
		!counts || counts.conflictBlocks > 0 || counts.expiredWaiverDenials > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.conflictBlocks) notices.push(copy.conflict);
		if (counts.expiredWaiverDenials) notices.push(copy.expired);
		if (counts.compromisedRoleLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.allowedAssignments ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return formatNumber(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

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

<section class="role-sod-matrix" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
		<span class="dot" aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { field, label, value } (field)}
				<div>
					<dt>{label}</dt>
					<dd><bdi dir="auto">{value}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.role-sod-matrix {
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	.critical .dot { background: var(--danger-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.role-sod-matrix :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.role-sod-matrix :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.role-sod-matrix :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.role-sod-matrix :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']),
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']:hover),
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .role-sod-matrix :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.role-sod-matrix, .role-sod-matrix :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.role-sod-matrix, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.role-sod-matrix :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']),
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']:hover),
		.role-sod-matrix :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .role-sod-matrix :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
