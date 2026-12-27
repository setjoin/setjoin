<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'trustedRelayBoundaryEvaluations', 'forgedBottomInjectionDenials',
		'maxHopDepthRefusals', 'invisibleCharHeaderBlocks'
	] as const;
	type Metric = (typeof metrics)[number];
	export type ReceivedHopTrustReport = Readonly<Record<Metric, number>>;

	function snapshot(report: ReceivedHopTrustReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Never enumerate header metadata. A getter can remove a later own property.
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Relay trust in Received headers',
		trustedRelayBoundaryEvaluations: 'Trusted relay boundary checks',
		forgedBottomInjectionDenials: 'Forged entries rejected at the bottom of the chain',
		maxHopDepthRefusals: 'Chains rejected for exceeding the hop limit',
		invisibleCharHeaderBlocks: 'Headers blocked for invisible characters',
		empty: 'No relay trust activity reported.',
		quiet: 'No rejections or blocks reported.',
		forged: 'Forged entries at the bottom of the chain were rejected.',
		depth: 'Chains exceeding the hop limit were rejected.',
		invisible: 'Headers containing invisible characters were blocked.',
		unavailable: 'The relay trust report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'Received 邮件头的中继信任检查',
			trustedRelayBoundaryEvaluations: '可信中继边界检查次数',
			forgedBottomInjectionDenials: '拒绝在链尾插入伪造记录的次数',
			maxHopDepthRefusals: '因超过跳数上限而拒绝的中继链数',
			invisibleCharHeaderBlocks: '因含有不可见字符而拦截的邮件头数',
			empty: '暂无中继信任检查记录。',
			quiet: '未报告拒绝或拦截事件。',
			forged: '已拒绝在链尾插入伪造记录。',
			depth: '已拒绝超过跳数上限的中继链。',
			invisible: '已拦截含有不可见字符的邮件头。',
			unavailable: '暂时无法获取中继信任报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新报告。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Vertrauensprüfung für Relays in Received-Headern',
			trustedRelayBoundaryEvaluations: 'Prüfungen der Vertrauensgrenze für Relays',
			forgedBottomInjectionDenials: 'Abgewiesene gefälschte Einträge am Ende der Kette',
			maxHopDepthRefusals: 'Wegen Überschreitung des Hop-Limits abgewiesene Ketten',
			invisibleCharHeaderBlocks: 'Wegen unsichtbarer Zeichen blockierte Header',
			empty: 'Keine Aktivität bei der Vertrauensprüfung gemeldet.',
			quiet: 'Keine Ablehnungen oder Blockierungen gemeldet.',
			forged: 'Gefälschte Einträge am Ende der Kette wurden abgewiesen.',
			depth: 'Ketten mit zu vielen Hops wurden abgewiesen.',
			invisible: 'Header mit unsichtbaren Zeichen wurden blockiert.',
			unavailable: 'Der Bericht zur Vertrauensprüfung ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: ReceivedHopTrustReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.forgedBottomInjectionDenials ? copy.forged : '',
		view?.maxHopDepthRefusals ? copy.depth : '',
		view?.invisibleCharHeaderBlocks ? copy.invisible : ''
	].filter(Boolean));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || (view.trustedRelayBoundaryEvaluations ? copy.quiet : copy.empty),
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="received-hop-trust" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.received-hop-trust {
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
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.received-hop-trust :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.received-hop-trust :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.received-hop-trust :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.received-hop-trust :global(button.sj-btn) { border-color: var(--text-caption); }
		.received-hop-trust :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']),
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']:hover),
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .received-hop-trust :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.received-hop-trust, .received-hop-trust :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.received-hop-trust, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.received-hop-trust :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']),
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']:hover),
		.received-hop-trust :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .received-hop-trust :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
