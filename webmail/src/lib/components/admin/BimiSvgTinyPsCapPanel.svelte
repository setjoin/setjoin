<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['acceptedLogos', null],
		['profileDenials', 'profile'],
		['vmcMismatchBlocks', 'mismatch'],
		['compromisedDomainLatches', 'compromised']
	] as const;

	/** Authorized totals only. The verifier retains domain, logo and certificate details. */
	export type BimiSvgTinyPsCapReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: BimiSvgTinyPsCapReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, warning] of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, warning: n > 0 ? warning : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'BIMI SVG Tiny-PS checks',
		acceptedLogos: 'Accepted logos',
		profileDenials: 'SVG Tiny-PS profile denials',
		vmcMismatchBlocks: 'VMC mismatch blocks',
		compromisedDomainLatches: 'Lockouts for compromised domains',
		profile: 'Some logos failed the SVG Tiny-PS profile checks.',
		mismatch: 'Some logos were blocked because they did not match the VMC.',
		compromised: 'BIMI was locked for compromised domains.',
		clear: 'Logos accepted. No issues reported.',
		empty: 'No BIMI activity reported.',
		unavailable: 'BIMI counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'BIMI SVG Tiny-PS 检查',
			acceptedLogos: '已接受的标志数',
			profileDenials: '因不符合 SVG Tiny-PS 规范而拒绝的次数',
			vmcMismatchBlocks: '因 VMC 不匹配而拦截的次数',
			compromisedDomainLatches: '受侵害域的锁定次数',
			profile: '部分标志未通过 SVG Tiny-PS 规范检查。',
			mismatch: '部分标志因与 VMC 不匹配而被拦截。',
			compromised: '受侵害域的 BIMI 功能已锁定。',
			clear: '标志已接受，未报告异常。',
			empty: '暂无 BIMI 活动记录。',
			unavailable: '暂时无法获取 BIMI 统计信息。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'BIMI-Prüfungen für SVG Tiny-PS',
			acceptedLogos: 'Akzeptierte Logos',
			profileDenials: 'Ablehnungen wegen Verstößen gegen das SVG-Tiny-PS-Profil',
			vmcMismatchBlocks: 'Sperren wegen VMC-Abweichungen',
			compromisedDomainLatches: 'Sperren für kompromittierte Domains',
			profile: 'Einige Logos entsprachen nicht dem SVG-Tiny-PS-Profil.',
			mismatch: 'Einige Logos wurden gesperrt, weil sie nicht mit dem VMC übereinstimmten.',
			compromised: 'BIMI wurde für kompromittierte Domains gesperrt.',
			clear: 'Logos akzeptiert. Keine Probleme gemeldet.',
			empty: 'Keine BIMI-Aktivität gemeldet.',
			unavailable: 'Die BIMI-Zahlen sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized report when the scope changes. Pass null to withdraw it. */
		report: BimiSvgTinyPsCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(row => row.warning ? [copy[row.warning]] : []) ?? []);
	// A new report or handler retires any in-flight refresh, even if the same handler returns.
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		const summary = warnings.join(separator) || (rows.some(row => row.count > 0) ? copy.clear : copy.empty);
		return phase ? summary + separator + copy[phase] : summary;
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
		// Move focus while the withdrawn button is still connected.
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

<section class="bimi-svg-tiny-ps-cap" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!rows || warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.bimi-svg-tiny-ps-cap {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.status-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(24ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-spinner { display: inline-flex; }
	.bimi-svg-tiny-ps-cap :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.bimi-svg-tiny-ps-cap :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.bimi-svg-tiny-ps-cap :global(button.sj-btn) { border-color: var(--text-caption); }
		.bimi-svg-tiny-ps-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']),
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .bimi-svg-tiny-ps-cap :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.bimi-svg-tiny-ps-cap, .bimi-svg-tiny-ps-cap :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.bimi-svg-tiny-ps-cap, p, dt { color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.bimi-svg-tiny-ps-cap :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']),
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']:hover),
		.bimi-svg-tiny-ps-cap :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .bimi-svg-tiny-ps-cap :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
