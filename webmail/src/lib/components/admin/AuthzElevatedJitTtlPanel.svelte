<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'approvedElevations', 'selfApprovalDenials', 'sodConflictBlocks', 'compromisedRoleLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate totals for one authorized scope. The server enforces approvals and expiry. */
	export type AuthzElevatedJitTtlReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzElevatedJitTtlReport | null) {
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
		title: 'Just-in-time (JIT) role elevation',
		policy: 'Elevated privileges expire automatically after the configured time limit (TTL).',
		approvedElevations: 'Approved elevations',
		selfApprovalDenials: 'Self-approval denials',
		sodConflictBlocks: 'Blocks due to separation of duties (SoD) conflicts',
		compromisedRoleLatches: 'Locks on compromised roles',
		denied: 'Self-approval attempts were denied.',
		conflict: 'Conflicting duties blocked elevation requests.',
		compromised: 'Compromised roles remain locked.',
		clear: 'Elevations were approved. No denials, blocks or locks were reported.',
		empty: 'No role elevation activity reported.',
		unavailable: 'Role elevation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '即时角色提权（JIT）',
			policy: '临时特权在设定的有效期（TTL）结束后自动失效。',
			approvedElevations: '获批提权次数',
			selfApprovalDenials: '自行审批被拒次数',
			sodConflictBlocks: '因职责分离（SoD）冲突而被拦截的次数',
			compromisedRoleLatches: '受损角色锁定次数',
			denied: '已拒绝自行审批请求。',
			conflict: '部分提权请求因职责冲突被拦截。',
			compromised: '受损角色仍处于锁定状态。',
			clear: '已有提权请求获批，未报告拒绝、拦截或锁定记录。',
			empty: '暂无角色提权记录。',
			unavailable: '暂时无法获取角色提权统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Just-in-Time-Rechteerhöhung (JIT)',
			policy: 'Erhöhte Rechte erlöschen automatisch nach Ablauf der festgelegten Gültigkeitsdauer (TTL).',
			approvedElevations: 'Genehmigte Rechteerhöhungen',
			selfApprovalDenials: 'Abgelehnte Selbstgenehmigungen',
			sodConflictBlocks: 'Blockierungen wegen Verstößen gegen die Funktionstrennung (SoD)',
			compromisedRoleLatches: 'Sperren für kompromittierte Rollen',
			denied: 'Selbstgenehmigungen wurden abgelehnt.',
			conflict: 'Unvereinbare Aufgaben verhinderten Rechteerhöhungen.',
			compromised: 'Kompromittierte Rollen bleiben gesperrt.',
			clear: 'Rechteerhöhungen wurden genehmigt. Es wurden keine Ablehnungen, Blockierungen oder Sperren gemeldet.',
			empty: 'Keine Aktivitäten zur Rechteerhöhung gemeldet.',
			unavailable: 'Die Statistik zu Rechteerhöhungen ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: AuthzElevatedJitTtlReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const critical = $derived(!!counts?.compromisedRoleLatches);
	const warning = $derived(!critical && (
		!counts || counts.selfApprovalDenials > 0 || counts.sodConflictBlocks > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.selfApprovalDenials) notices.push(copy.denied);
		if (counts.sodConflictBlocks) notices.push(copy.conflict);
		if (counts.compromisedRoleLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.approvedElevations ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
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
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="jit-elevation" lang={$locale} aria-labelledby="{uid}-title">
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
	{#if counts}
		<p>{copy.policy}</p>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
		<span class="dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.jit-elevation {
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
	.jit-elevation :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.jit-elevation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.jit-elevation :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.jit-elevation :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.jit-elevation :global(button.sj-btn[aria-disabled='true']),
		.jit-elevation :global(button.sj-btn[aria-disabled='true']:hover),
		.jit-elevation :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .jit-elevation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.jit-elevation, .jit-elevation :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.jit-elevation, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.jit-elevation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.jit-elevation :global(button.sj-btn[aria-disabled='true']),
		.jit-elevation :global(button.sj-btn[aria-disabled='true']:hover),
		.jit-elevation :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .jit-elevation :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
