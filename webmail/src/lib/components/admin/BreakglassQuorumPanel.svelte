<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = ['activeElevations', 'quorumDenials', 'cooldownBlocks', 'revokedLatches'] as const;
	type Field = (typeof fields)[number];

	/** Independent counts for one authorized scope. Events and current states can overlap. */
	export type BreakglassQuorumReport = Readonly<Record<Field, number>>;

	function snapshot(report: BreakglassQuorumReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const key of fields) {
				// A getter can delete the next counter. Check ownership immediately before each read.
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
		title: 'Two-person approval for break-glass access',
		activeElevations: 'Active emergency elevations',
		quorumDenials: 'Quorum denials',
		cooldownBlocks: 'Requests blocked during cooldown',
		revokedLatches: 'Revocations still in effect',
		warnings: {
			activeElevations: 'Elevated emergency access is active.',
			quorumDenials: 'Requests were denied because they lacked approval from two different people.',
			cooldownBlocks: 'The cooldown period blocked requests.',
			revokedLatches: 'Revoked access remains blocked.'
		},
		empty: 'No active elevations, quorum denials, cooldown blocks or standing revocations.',
		unavailable: 'Break-glass approval counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '应急提权双人审批',
			activeElevations: '当前生效的应急提权数',
			quorumDenials: '未获双人批准而被拒的申请数',
			cooldownBlocks: '冷却期内被拦截的申请数',
			revokedLatches: '仍然生效的撤销数',
			warnings: {
				activeElevations: '当前有应急提权生效。',
				quorumDenials: '部分申请因未获两人批准而被拒绝。',
				cooldownBlocks: '部分申请在冷却期内被拦截。',
				revokedLatches: '已撤销的权限仍无法使用。'
			},
			empty: '当前没有生效的应急提权或撤销记录，也没有因未获双人批准或处于冷却期而被拒的申请。',
			unavailable: '暂时无法获取应急提权审批统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			title: 'Vier-Augen-Prinzip beim Notfallzugriff',
			activeElevations: 'Aktive Rechteerweiterungen für Notfälle',
			quorumDenials: 'Ablehnungen wegen fehlender Zweitfreigabe',
			cooldownBlocks: 'Während der Wartezeit blockierte Anträge',
			revokedLatches: 'Weiterhin wirksame Widerrufe',
			warnings: {
				activeElevations: 'Erweiterte Notfallrechte sind aktiv.',
				quorumDenials: 'Anträge wurden abgelehnt, weil die Zustimmung zweier Personen fehlte.',
				cooldownBlocks: 'Während der Wartezeit wurden Anträge blockiert.',
				revokedLatches: 'Widerrufene Zugriffe bleiben gesperrt.'
			},
			empty: 'Keine aktiven Rechteerweiterungen, abgelehnten oder blockierten Anträge oder wirksamen Widerrufe.',
			unavailable: 'Die Zahlen zum Notfallzugriff sind nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: BreakglassQuorumReport | null;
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

<section class="breakglass-quorum" lang={$locale} aria-labelledby="{uid}-title">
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
	.breakglass-quorum {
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
	.breakglass-quorum :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.breakglass-quorum :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.breakglass-quorum :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.breakglass-quorum :global(button.sj-btn) { border-color: var(--text-caption); }
		.breakglass-quorum :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']),
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']:hover),
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .breakglass-quorum :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.breakglass-quorum, .breakglass-quorum :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.breakglass-quorum, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.breakglass-quorum :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']),
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']:hover),
		.breakglass-quorum :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .breakglass-quorum :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
