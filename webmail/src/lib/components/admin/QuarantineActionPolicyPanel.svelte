<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const limits = ['releaseCap', 'rejectCap'] as const;
	const denials = ['actionCapDenials', 'malwareReleaseBlocks', 'sodApprovalDenials'] as const;
	const groups = [
		{ title: 'limits', fields: limits },
		{ title: 'protection', fields: [...denials, 'latchedHoldItems'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** One authorized scope. Caps are items per batch. The server owns hold latching. */
	export type QuarantineActionPolicyReport = Readonly<Record<Field, number>>;

	function snapshot(report: QuarantineActionPolicyReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read each allowed value once. Never enumerate or forward message metadata.
			const values = {} as Record<Field, number>;
			for (const { fields } of groups) {
				for (const key of fields) {
					if (!Object.hasOwn(report, key)) return null;
					const n = report[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					values[key] = n || 0;
				}
			}
			return values;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Quarantine action policy',
		limits: 'Maximum items per batch', releaseCap: 'Release', rejectCap: 'Reject',
		protection: 'Quarantine safeguards',
		actionCapDenials: 'Actions denied for exceeding a limit',
		malwareReleaseBlocks: 'Blocked malware releases',
		sodApprovalDenials: 'Approvals denied by separation of duties (SoD)',
		latchedHoldItems: 'Items still protected by a hold',
		policy: 'Malware cannot be released. Requesters cannot approve their own releases.',
		quiet: 'No denials or protected items reported.',
		denied: 'Some actions were denied.', held: 'Holds still prevent permanent deletion.',
		unavailable: 'The quarantine report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '隔离邮件操作策略',
			limits: '每批邮件数量上限', releaseCap: '放行', rejectCap: '拒绝',
			protection: '隔离保护措施',
			actionCapDenials: '因超出上限而被拒绝的操作次数',
			malwareReleaseBlocks: '含恶意软件的邮件被阻止放行的次数',
			sodApprovalDenials: '因职责分离（SoD）而被拒绝的审批次数',
			latchedHoldItems: '仍受保留措施保护的邮件数',
			policy: '含恶意软件的邮件不得放行。申请人不得审批自己的放行申请。',
			quiet: '未报告被拒绝的操作或受保留措施保护的邮件。',
			denied: '部分操作被拒绝。', held: '保留措施仍禁止永久删除受保护的邮件。',
			unavailable: '暂时无法获取隔离报告。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'Richtlinie für Quarantäneaktionen',
			limits: 'Höchstzahl der Nachrichten pro Vorgang', releaseCap: 'Freigeben', rejectCap: 'Ablehnen',
			protection: 'Schutzmaßnahmen in der Quarantäne',
			actionCapDenials: 'Abgelehnte Aktionen wegen Überschreitung des Grenzwerts',
			malwareReleaseBlocks: 'Blockierte Freigaben von Schadsoftware',
			sodApprovalDenials: 'Aufgrund der Funktionstrennung (SoD) verweigerte Genehmigungen',
			latchedHoldItems: 'Weiterhin durch eine Aufbewahrungssperre geschützte Nachrichten',
			policy: 'Schadsoftware darf nicht freigegeben werden. Sie dürfen Ihre eigenen Freigabeanträge nicht genehmigen.',
			quiet: 'Keine abgelehnten Aktionen oder geschützten Nachrichten gemeldet.',
			denied: 'Einige Aktionen wurden abgelehnt.', held: 'Aufbewahrungssperren verhindern weiterhin das endgültige Löschen.',
			unavailable: 'Der Quarantänebericht ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Parent supplies authorized aggregates. Replace on scope changes or withdraw with null. */
		report: QuarantineActionPolicyReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const denied = $derived(view && denials.some(key => view[key] > 0));
	const held = $derived(view && view.latchedHoldItems > 0);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		!denied && !held && copy.quiet,
		denied && copy.denied,
		held && copy.held,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// A new report or callback retires the previous request before the button changes.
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

<section class="quarantine-policy" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || denied || held || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		{#each groups as group (group.title)}
			<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
			<dl aria-labelledby="{uid}-{group.title}">
				{#each group.fields as key (key)}
					<div>
						<dt>{copy[key]}</dt>
						<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/each}
		<p>{copy.policy}</p>
	{/if}
</section>

<style>
	.quarantine-policy {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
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
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-lg);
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
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.quarantine-policy :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		border-color: var(--border-hover);
	}
	.quarantine-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.quarantine-policy :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.quarantine-policy :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']),
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .quarantine-policy :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.quarantine-policy, .quarantine-policy :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.quarantine-policy, dt, p { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.quarantine-policy :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']),
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']:hover),
		.quarantine-policy :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .quarantine-policy :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
