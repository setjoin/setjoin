<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warningFields = ['ambiguousTieDenials', 'replayBlocks', 'disabledDomainLatches'] as const;
	const fields = ['verifiedPrimarySignatures', ...warningFields] as const;
	type Field = (typeof fields)[number];

	/** Independent totals for one authorized scope. The server selects the primary signature. */
	export type DkimMultipleSigTieReport = Readonly<Record<Field, number>>;

	function snapshot(report: DkimMultipleSigTieReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Field, number>;
			for (const key of fields) {
				// A getter can remove a later own field. Never fall back to inherited data.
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
		title: 'DKIM primary signature selection',
		verifiedPrimarySignatures: 'Verified primary signatures',
		ambiguousTieDenials: 'Denials due to ambiguous ties',
		replayBlocks: 'Replay blocks',
		disabledDomainLatches: 'Domains locked as disabled',
		warnings: {
			ambiguousTieDenials: 'Unresolved ties prevented primary signature selection.',
			replayBlocks: 'Replay attempts were blocked.',
			disabledDomainLatches: 'Selection remains blocked for disabled domains.'
		},
		clear: 'Primary signatures were verified. No denials or blocks were reported.',
		empty: 'No DKIM activity reported for messages with multiple signatures.',
		unavailable: 'DKIM counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing DKIM counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh DKIM counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 主签名选择',
			verifiedPrimarySignatures: '已验证的主签名数',
			ambiguousTieDenials: '因签名优先级相同而无法选定主签名的次数',
			replayBlocks: '拦截重放攻击的次数',
			disabledDomainLatches: '锁定为停用状态的域名数',
			warnings: {
				ambiguousTieDenials: '部分签名优先级相同，无法选定主签名。',
				replayBlocks: '已拦截重放攻击。',
				disabledDomainLatches: '仍禁止为已停用的域名选择主签名。'
			},
			clear: '主签名已通过验证，未报告拒绝或拦截记录。',
			empty: '暂无多签名邮件的 DKIM 活动记录。',
			unavailable: '暂时无法获取 DKIM 统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新 DKIM 统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新 DKIM 统计数据。请您重试。'
		},
		de: {
			title: 'Auswahl der primären DKIM-Signatur',
			verifiedPrimarySignatures: 'Verifizierte primäre Signaturen',
			ambiguousTieDenials: 'Ablehnungen bei unklarer Rangfolge',
			replayBlocks: 'Blockierte Replay-Versuche',
			disabledDomainLatches: 'Domains mit gesperrtem Status „Deaktiviert“',
			warnings: {
				ambiguousTieDenials: 'Bei Gleichstand konnte keine primäre Signatur ausgewählt werden.',
				replayBlocks: 'Replay-Versuche wurden blockiert.',
				disabledDomainLatches: 'Für deaktivierte Domains bleibt die Auswahl gesperrt.'
			},
			clear: 'Primäre Signaturen wurden verifiziert. Es wurden keine Ablehnungen oder Sperren gemeldet.',
			empty: 'Keine DKIM-Aktivität für Nachrichten mit mehreren Signaturen gemeldet.',
			unavailable: 'Die DKIM-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Die DKIM-Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die DKIM-Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session change. Null withdraws both counts and refresh. */
		report: DkimMultipleSigTieReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	// A new report or callback retires any pending request, even for identical totals.
	const action = $derived.by(() => {
		const run = counts && onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(warningFields.filter(key => counts?.[key]).map(key => copy.warnings[key]));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = warnings.length ? warnings : [counts.verifiedPrimarySignatures ? copy.clear : copy.empty];
		return [...notices, phase && copy[phase]].filter(Boolean).join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback with its inputs and move focus before removing the button.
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

<section class="dkim-multiple-sig-tie" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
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
		class:warning={!counts || warnings.length > 0 || phase === 'failed'}>
		<span class="status-dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dkim-multiple-sig-tie {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	dt, p { color: var(--text-secondary); }
	dl {
		display: grid;
		gap: var(--space-2);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .status-dot { background: var(--warning-solid); }
	.refresh-spinner { display: inline-flex; }
	.dkim-multiple-sig-tie :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-multiple-sig-tie :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-multiple-sig-tie :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']),
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dkim-multiple-sig-tie :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-multiple-sig-tie, .dkim-multiple-sig-tie :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-multiple-sig-tie, dt, p { color: CanvasText; }
		dl { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.dkim-multiple-sig-tie :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']),
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-multiple-sig-tie :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-multiple-sig-tie :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
