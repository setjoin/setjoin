<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'activeActivations', 'routineApiDenials', 'sodRefusals', 'ticketRefusals', 'pendingRotations'
	] as const;
	type Field = (typeof fields)[number];

	/** Independent counts for one authorized scope. Refusal reasons can overlap. */
	export type BreakGlassUseReport = Readonly<Record<Field, number>>;

	function snapshot(report: BreakGlassUseReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const key of fields) {
				// An earlier getter can remove a later counter. Check ownership at each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Break-glass account use',
		activeActivations: 'Emergency activations in effect',
		routineApiDenials: 'Routine API requests denied',
		sodRefusals: 'Requests refused by separation of duties (SoD) checks',
		ticketRefusals: 'Requests refused by ticket checks',
		pendingRotations: 'Pending post-use credential rotations',
		warnings: {
			activeActivations: 'Emergency access is active.',
			routineApiDenials: 'Routine API access was denied.',
			sodRefusals: 'Some requests failed separation of duties checks.',
			ticketRefusals: 'Some requests failed ticket checks.',
			pendingRotations: 'Credential rotation is pending after emergency use.'
		},
		empty: 'No active emergency access, denials, refusals or pending rotations.',
		unavailable: 'Break-glass usage counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '应急账号使用情况',
			activeActivations: '当前生效的应急授权数',
			routineApiDenials: '常规 API 请求被拒次数',
			sodRefusals: '因未通过职责分离（SoD）检查而被拒的申请数',
			ticketRefusals: '因未通过工单检查而被拒的申请数',
			pendingRotations: '使用后待轮换的凭据数',
			warnings: {
				activeActivations: '当前有应急授权生效。',
				routineApiDenials: '有常规 API 请求被拒绝。',
				sodRefusals: '部分申请未通过职责分离检查。',
				ticketRefusals: '部分申请未通过工单检查。',
				pendingRotations: '请您轮换已使用的应急账号的凭据。'
			},
			empty: '当前没有生效的应急授权、被拒的请求或申请，也没有待轮换的凭据。',
			unavailable: '暂时无法获取应急账号使用统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Nutzung von Notfallkonten',
			activeActivations: 'Aktive Notfallfreigaben',
			routineApiDenials: 'Abgewiesene reguläre API-Anfragen',
			sodRefusals: 'Ablehnungen wegen fehlender Funktionstrennung (SoD)',
			ticketRefusals: 'Ablehnungen bei der Ticketprüfung',
			pendingRotations: 'Ausstehende Wechsel der Zugangsdaten nach der Nutzung',
			warnings: {
				activeActivations: 'Der Notfallzugriff ist aktiv.',
				routineApiDenials: 'Reguläre API-Anfragen wurden abgewiesen.',
				sodRefusals: 'Einige Anträge verstießen gegen die Funktionstrennung.',
				ticketRefusals: 'Einige Anträge scheiterten an der Ticketprüfung.',
				pendingRotations: 'Wechseln Sie die Zugangsdaten der verwendeten Notfallkonten.'
			},
			empty: 'Keine aktiven Notfallfreigaben, Ablehnungen oder ausstehenden Wechsel der Zugangsdaten.',
			unavailable: 'Die Nutzungsstatistik für Notfallkonten ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: BreakGlassUseReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(fields.filter(key => view && view[key] > 0));
	const warning = $derived(!view || warnings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const notices = warnings.map(key => copy.warnings[key]);
		if (!notices.length) notices.push(copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback when the report or handler changes, before removing a focused button.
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

<section class="break-glass-use" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="dot" aria-hidden="true" class:warning></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.break-glass-use {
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
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.spinner { display: inline-flex; }
	.break-glass-use :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.break-glass-use :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.break-glass-use :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.break-glass-use :global(button.sj-btn) { border-color: var(--text-caption); }
		.break-glass-use :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.break-glass-use :global(button.sj-btn[aria-disabled='true']),
		.break-glass-use :global(button.sj-btn[aria-disabled='true']:hover),
		.break-glass-use :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .break-glass-use :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.break-glass-use, .break-glass-use :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.break-glass-use, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.break-glass-use :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.break-glass-use :global(button.sj-btn[aria-disabled='true']),
		.break-glass-use :global(button.sj-btn[aria-disabled='true']:hover),
		.break-glass-use :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .break-glass-use :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
