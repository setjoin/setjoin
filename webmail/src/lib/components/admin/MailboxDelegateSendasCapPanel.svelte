<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const guards = ['capLimitBlocks', 'crossTenantDenials', 'legalHoldLatches'] as const;
	const fields = ['admittedDelegates', ...guards] as const;
	type Field = (typeof fields)[number];

	/** Aggregate SendAs and SendOnBehalf counts for one authorized scope. Restrictions may overlap. */
	export type MailboxDelegateSendasCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: MailboxDelegateSendasCapReport | null) {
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
		title: 'Mailbox delegate limit for Send As and Send on Behalf',
		admittedDelegates: 'Admitted delegates',
		capLimitBlocks: 'Requests blocked at the delegate limit',
		crossTenantDenials: 'Cross-tenant denials',
		legalHoldLatches: 'Legal hold latches',
		warnings: {
			capLimitBlocks: 'The delegate limit blocked requests.',
			crossTenantDenials: 'Cross-tenant delegation requests were denied.',
			legalHoldLatches: 'Legal hold restrictions took effect.'
		},
		empty: 'No delegation activity reported.',
		clear: 'No blocks, denials or legal hold latches reported.',
		unavailable: 'Delegate counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		refreshing: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Refresh failed. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '“以邮箱身份发送”和“代表邮箱发送”的代理人数上限',
			admittedDelegates: '已获准的代理人数',
			capLimitBlocks: '因达到代理人数上限而拦截的请求数',
			crossTenantDenials: '被拒绝的跨租户委托请求数',
			legalHoldLatches: '法律保留锁定次数',
			warnings: {
				capLimitBlocks: '代理人数达到上限，部分请求被拦截。',
				crossTenantDenials: '已拒绝跨租户委托请求。',
				legalHoldLatches: '法律保留限制已生效。'
			},
			empty: '暂无委托活动记录。',
			clear: '暂无拦截、拒绝或法律保留锁定记录。',
			unavailable: '暂时无法获取委托统计数据。请您稍后再试。',
			refresh: '刷新统计',
			refreshing: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '刷新失败。请您重试。'
		},
		de: {
			title: 'Postfachlimit für Stellvertreter mit „Senden als“ und „Senden im Auftrag“',
			admittedDelegates: 'Zugelassene Stellvertreter',
			capLimitBlocks: 'Am Stellvertreterlimit blockierte Anfragen',
			crossTenantDenials: 'Abgelehnte mandantenübergreifende Delegierungen',
			legalHoldLatches: 'Sperren durch rechtliche Aufbewahrungspflichten',
			warnings: {
				capLimitBlocks: 'Das Limit für Stellvertreter hat Anfragen blockiert.',
				crossTenantDenials: 'Mandantenübergreifende Delegierungen wurden abgelehnt.',
				legalHoldLatches: 'Rechtliche Aufbewahrungspflichten haben Sperren ausgelöst.'
			},
			empty: 'Keine Delegierungsaktivität gemeldet.',
			clear: 'Keine Blockierungen, Ablehnungen oder Sperren gemeldet.',
			unavailable: 'Die Delegierungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale } from '$lib/i18n';

	type Refresh = () => void | Promise<void>;
	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws both counts and refresh. */
		report: MailboxDelegateSendasCapReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));

	// Each report and callback pair owns its feedback, including late completions.
	class RefreshAction {
		readonly run: Refresh;
		phase = $state<'refreshing' | 'requested' | 'failed'>();

		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new RefreshAction(run) : null;
	});
	const busy = $derived(action?.phase === 'refreshing');
	const status = $derived.by(() => {
		if (!view) return { warning: true, text: copy.unavailable };
		const parts = guards.filter(key => view[key] > 0).map(key => copy.warnings[key]);
		const phase = action?.phase;
		const warning = parts.length > 0 || phase === 'failed';
		if (!parts.length) parts.push(view.admittedDelegates ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
		return { warning, text: parts.join($locale === "zh" ? "" : " ") };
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
		// Move focus while the outgoing button is still connected.
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		current.phase = 'refreshing';
		try {
			const { run } = current;
			await run();
			current.phase = 'requested';
		} catch {
			current.phase = 'failed';
		}
	}
</script>

<section class="mailbox-delegate-sendas-cap" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={status.warning}>
		<span class="status-dot" aria-hidden="true"></span>{status.text}
	</p>
</section>

<style>
	.mailbox-delegate-sendas-cap {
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
	h2 { min-width: 0; font-size: var(--text-xl); }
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
	.mailbox-delegate-sendas-cap :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mailbox-delegate-sendas-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mailbox-delegate-sendas-cap :global(button.sj-btn) { border-color: var(--border-active); }
		.mailbox-delegate-sendas-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']),
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mailbox-delegate-sendas-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mailbox-delegate-sendas-cap, .mailbox-delegate-sendas-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mailbox-delegate-sendas-cap, dt, p, .warning { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.mailbox-delegate-sendas-cap :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']),
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.mailbox-delegate-sendas-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mailbox-delegate-sendas-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
