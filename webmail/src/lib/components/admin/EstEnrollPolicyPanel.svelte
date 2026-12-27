<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedEnrollments', 'weakKeyDenials', 'disallowedSanRefusals', 'revokedAccountLatches'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized RFC 7030 totals only. The enrollment guard owns account revocation. */
	export type EstEnrollPolicyReport = Readonly<Record<Metric, number>>;

	function snapshot(report: EstEnrollPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Metric, number> = Object.create(null);
			for (const key of metrics) {
				// Each getter can remove a later field. Never enumerate the rest of the report.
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
		title: 'EST certificate enrollment (RFC 7030)',
		admittedEnrollments: 'Admitted enrollments',
		weakKeyDenials: 'Requests denied for weak keys',
		disallowedSanRefusals: 'Requests refused for disallowed subject alternative names (SANs)',
		revokedAccountLatches: 'Revoked accounts still blocked',
		empty: 'No enrollment activity reported.',
		admitted: 'Enrollment requests were admitted.',
		weak: 'Weak keys were rejected.',
		san: 'Disallowed subject alternative names were rejected.',
		revoked: 'Revoked accounts remain blocked.',
		unavailable: 'EST enrollment counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'EST 证书注册（RFC 7030）',
			admittedEnrollments: '获准的注册次数',
			weakKeyDenials: '因密钥强度不足而被拒绝的请求数',
			disallowedSanRefusals: '因主题备用名称（SAN）不符合策略而被拒绝的请求数',
			revokedAccountLatches: '仍被禁用的已撤销账号数',
			empty: '暂无注册记录。',
			admitted: '已有注册请求获准。',
			weak: '密钥强度不足的请求已被拒绝。',
			san: '主题备用名称不符合策略的请求已被拒绝。',
			revoked: '已撤销的账号仍处于禁用状态。',
			unavailable: '暂时无法获取 EST 注册统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'EST-Zertifikatsregistrierung (RFC 7030)',
			admittedEnrollments: 'Zugelassene Registrierungen',
			weakKeyDenials: 'Wegen schwacher Schlüssel abgelehnte Anträge',
			disallowedSanRefusals: 'Wegen unzulässiger Alternativnamen (SANs) abgelehnte Anträge',
			revokedAccountLatches: 'Weiterhin gesperrte widerrufene Konten',
			empty: 'Keine Registrierungen gemeldet.',
			admitted: 'Registrierungsanträge wurden zugelassen.',
			weak: 'Schwache Schlüssel wurden abgelehnt.',
			san: 'Unzulässige Alternativnamen wurden abgelehnt.',
			revoked: 'Widerrufene Konten bleiben gesperrt.',
			unavailable: 'Die EST-Registrierungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale, localeCode } from '$lib/i18n';

	type Refresh = () => void | Promise<void>;
	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: EstEnrollPolicyReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const counts = $derived(snapshot(report));

	// A late completion can only update the report and callback pair that started it.
	class RefreshAction {
		readonly run: Refresh;
		phase = $state<'pending' | 'requested' | 'failed'>();

		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new RefreshAction(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const warnings = $derived(counts ? [
		counts.weakKeyDenials > 0 && copy.weak,
		counts.disallowedSanRefusals > 0 && copy.san,
		counts.revokedAccountLatches > 0 && copy.revoked
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		const summary = warnings.join(space) || (counts?.admittedEnrollments ? copy.admitted : copy.empty);
		return phase ? summary + space + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Move focus while the outgoing button is still connected.
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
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

<section class="est-enroll" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.est-enroll {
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
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.est-enroll :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.est-enroll :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.est-enroll :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.est-enroll :global(button.sj-btn) { border-color: var(--text-caption); }
		.est-enroll :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.est-enroll :global(button.sj-btn[aria-disabled='true']),
		.est-enroll :global(button.sj-btn[aria-disabled='true']:hover),
		.est-enroll :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .est-enroll :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.est-enroll, .est-enroll :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.est-enroll, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.est-enroll :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.est-enroll :global(button.sj-btn[aria-disabled='true']),
		.est-enroll :global(button.sj-btn[aria-disabled='true']:hover),
		.est-enroll :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .est-enroll :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
