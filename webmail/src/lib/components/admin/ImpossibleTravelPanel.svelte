<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'velocityStepUps', 'clockSkewDenials', 'trustedEgressExemptions', 'latchedSessionRevocations'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregate counts for one scope. The server owns the revocation latches. */
	export type ImpossibleTravelReport = Readonly<Record<Field, number>>;

	function snapshot(report: ImpossibleTravelReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const field of fields) {
				// An earlier getter may have removed a later field. Never read inherited data.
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
		title: 'Impossible travel',
		velocityStepUps: 'Step-up challenges for excessive travel speed',
		clockSkewDenials: 'Sign-ins blocked for clock skew',
		trustedEgressExemptions: 'Trusted egress exemptions',
		latchedSessionRevocations: 'Latched session revocations',
		skew: 'Some sign-ins were blocked for clock skew.',
		revoked: 'Revoked sessions remain blocked even on trusted networks.',
		clear: 'No latched session revocations.',
		unavailable: 'The impossible travel report is unavailable. Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '不可能旅行',
			velocityStepUps: '因移动速度异常而要求的额外验证次数',
			clockSkewDenials: '因时钟偏差而被阻止的登录次数',
			trustedEgressExemptions: '受信任网络出口的豁免次数',
			latchedSessionRevocations: '持续生效的会话撤销数',
			skew: '部分登录因时钟偏差被阻止。',
			revoked: '即使使用受信任的网络，已撤销的会话仍无法访问。',
			clear: '当前没有持续生效的会话撤销。',
			unavailable: '暂时无法获取不可能旅行报告。请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。请您重试。'
		},
		de: {
			title: 'Unmögliche Reise',
			velocityStepUps: 'Zusätzliche Prüfungen wegen zu hoher Reisegeschwindigkeit',
			clockSkewDenials: 'Wegen Zeitabweichung blockierte Anmeldungen',
			trustedEgressExemptions: 'Ausnahmen für vertrauenswürdige Netzwerkausgänge',
			latchedSessionRevocations: 'Dauerhaft widerrufene Sitzungen',
			skew: 'Einige Anmeldungen wurden wegen Zeitabweichung blockiert.',
			revoked: 'Widerrufene Sitzungen bleiben auch in vertrauenswürdigen Netzwerken gesperrt.',
			clear: 'Keine dauerhaft widerrufenen Sitzungen.',
			unavailable: 'Der Bericht zu unmöglichen Reisen ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: ImpossibleTravelReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.clockSkewDenials > 0 && copy.skew,
		view.latchedSessionRevocations > 0 ? copy.revoked : copy.clear,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A new report or callback retires the previous request before the DOM changes.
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

<section class="impossible-travel" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="travel-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="travel-dot" aria-hidden="true"
			class:warning={!view || view.clockSkewDenials > 0 || view.latchedSessionRevocations > 0 || phase === 'failed'}></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div><dt>{copy[field]}</dt><dd><bdi dir="auto">{format(view[field])}</bdi></dd></div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.impossible-travel {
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
	.travel-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.travel-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.travel-spinner { display: inline-flex; }
	.impossible-travel :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.impossible-travel :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.impossible-travel :global(button.sj-btn) { border-color: var(--text-caption); }
		.impossible-travel :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.impossible-travel :global(button.sj-btn[aria-disabled='true']),
		.impossible-travel :global(button.sj-btn[aria-disabled='true']:hover),
		.impossible-travel :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .impossible-travel :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.impossible-travel, .impossible-travel :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.impossible-travel, p, dt { color: CanvasText; }
		.travel-dot { border: 1px solid CanvasText; }
		.impossible-travel :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.impossible-travel :global(button.sj-btn[aria-disabled='true']),
		.impossible-travel :global(button.sj-btn[aria-disabled='true']:hover),
		.impossible-travel :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .impossible-travel :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
