<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['capLimitBlocks', 'unverifiedDomainDenials', 'legalHoldLatches'] as const;
	const fields = ['admittedAliases', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Aggregate proxy-address events for one authorized scope. Restrictions may overlap. */
	export type MailboxAliasLimitPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailboxAliasLimitPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A preceding getter could have removed this own property.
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
		title: 'Mailbox alias limits',
		admittedAliases: 'Admitted aliases',
		capLimitBlocks: 'Additions blocked by the alias limit',
		unverifiedDomainDenials: 'Denials for unverified domains',
		legalHoldLatches: 'Legal hold latches',
		warnings: {
			capLimitBlocks: 'The alias limit blocked additions.',
			unverifiedDomainDenials: 'Aliases on unverified domains were denied.',
			legalHoldLatches: 'Legal hold restrictions took effect.'
		},
		clear: 'No blocks, denials or legal holds reported.',
		unavailable: 'Alias limit counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		refreshing: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '邮箱别名数量限制',
			admittedAliases: '获准添加的别名数',
			capLimitBlocks: '因达到别名上限而拦截的次数',
			unverifiedDomainDenials: '因域名未验证而拒绝的次数',
			legalHoldLatches: '法律保留锁定次数',
			warnings: {
				capLimitBlocks: '部分别名因达到数量上限而无法添加。',
				unverifiedDomainDenials: '已拒绝添加域名未验证的别名。',
				legalHoldLatches: '法律保留限制已生效。'
			},
			clear: '暂无拦截、拒绝或法律保留锁定记录。',
			unavailable: '暂时无法获取邮箱别名限制统计。请您稍后再试。',
			refresh: '刷新统计',
			refreshing: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Aliaslimit für Postfächer',
			admittedAliases: 'Zugelassene Aliase',
			capLimitBlocks: 'Durch das Aliaslimit blockierte Anträge',
			unverifiedDomainDenials: 'Ablehnungen wegen nicht verifizierter Domänen',
			legalHoldLatches: 'Sperren durch rechtliche Aufbewahrungspflichten',
			warnings: {
				capLimitBlocks: 'Das Aliaslimit hat weitere Aliase verhindert.',
				unverifiedDomainDenials: 'Aliase für nicht verifizierte Domänen wurden abgelehnt.',
				legalHoldLatches: 'Rechtliche Aufbewahrungspflichten haben Sperren ausgelöst.'
			},
			clear: 'Keine Ablehnungen, Blockierungen oder Sperren gemeldet.',
			unavailable: 'Die Statistik zum Aliaslimit ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			refreshing: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Aktualisierung fehlgeschlagen. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both counts and refresh. */
		report: MailboxAliasLimitPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'refreshing' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'refreshing');
	const warnings = $derived(view ? guards.filter(key => view[key] > 0).map(key => copy.warnings[key]) : []);
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.clear];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// A new snapshot or callback retires the previous request and its feedback.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="mailbox-alias-limit-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				<span class="refresh-icon" aria-hidden="true">
					{#if busy}
						<Spinner size={16} label={copy.refreshing} />
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				</span>
				{copy.refresh}
			</Button>
		{/if}
	</header>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
</section>

<style>
	.mailbox-alias-limit-pin {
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
		align-items: center;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 22ch), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; align-content: space-between; min-width: 0; }
	dt, p { color: var(--text-secondary); }
	dd {
		font-size: var(--text-xl);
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
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; flex: none; }
	.mailbox-alias-limit-pin :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-alias-limit-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-alias-limit-pin :global(button.sj-btn) { border-color: var(--border-active); }
		.mailbox-alias-limit-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']),
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-alias-limit-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-alias-limit-pin, .mailbox-alias-limit-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-alias-limit-pin, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-alias-limit-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']),
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-alias-limit-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-alias-limit-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
