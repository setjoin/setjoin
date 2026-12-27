<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'boundProofs', warning: null },
		{ key: 'jtiReplayBlocks', warning: 'replay' },
		{ key: 'thumbprintDenials', warning: 'thumbprint' },
		{ key: 'compromisedSessionLatches', warning: 'compromised' }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. The server owns proof verification and session latches. */
	export type CaTokenBindingPopReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: CaTokenBindingPopReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
				if (warning && n > 0) warnings.push(warning);
			}
			return { rows, warnings };
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Conditional access token binding (PoP/DPoP)',
		boundProofs: 'Bound proofs',
		jtiReplayBlocks: 'Blocked proof ID replays (jti)',
		thumbprintDenials: 'Key thumbprint denials',
		compromisedSessionLatches: 'Compromised sessions still blocked',
		replay: 'Replayed proofs were blocked.',
		thumbprint: 'Requests were denied because key thumbprints did not match.',
		compromised: 'Compromised sessions remain blocked.',
		clear: 'No replays, thumbprint mismatches or compromised sessions reported.',
		unavailable: 'Token binding counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '条件访问令牌绑定（PoP/DPoP）',
			boundProofs: '已绑定的证明数',
			jtiReplayBlocks: '证明 ID 重放拦截次数（jti）',
			thumbprintDenials: '因密钥指纹不匹配而拒绝的请求数',
			compromisedSessionLatches: '仍被锁定的受损会话数',
			replay: '已拦截重放的证明。',
			thumbprint: '部分请求因密钥指纹不匹配而被拒绝。',
			compromised: '受损会话仍处于锁定状态。',
			clear: '未报告证明重放、密钥指纹不匹配或会话受损的情况。',
			unavailable: '暂时无法获取令牌绑定统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Tokenbindung beim bedingten Zugriff (PoP/DPoP)',
			boundProofs: 'Gebundene Nachweise',
			jtiReplayBlocks: 'Blockierte Wiederverwendungen von Nachweis-IDs (jti)',
			thumbprintDenials: 'Ablehnungen wegen abweichender Schlüsselfingerabdrücke',
			compromisedSessionLatches: 'Weiterhin gesperrte kompromittierte Sitzungen',
			replay: 'Wiederverwendete Nachweise wurden blockiert.',
			thumbprint: 'Anfragen wurden wegen abweichender Schlüsselfingerabdrücke abgelehnt.',
			compromised: 'Kompromittierte Sitzungen bleiben gesperrt.',
			clear: 'Keine Wiederverwendungen, abweichenden Schlüsselfingerabdrücke oder kompromittierten Sitzungen gemeldet.',
			unavailable: 'Die Statistik zur Tokenbindung ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Pass null to withdraw the report and action. */
		report: CaTokenBindingPopReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));

	// Late completions only update the request belonging to the old report and callback.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived(view && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const parts = view.warnings.map(key => copy[key]);
		if (!parts.length) parts.push(copy.clear);
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/\p{White_Space}/gu, '')
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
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

<section class="ca-token-binding-pop" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="pop-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="pop-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view.rows as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ca-token-binding-pop {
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
	.pop-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.pop-dot.warning { background: var(--warning-solid); }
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
	.pop-spinner { display: inline-flex; }
	.ca-token-binding-pop :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-token-binding-pop :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-token-binding-pop :global(button.sj-btn) { border-color: var(--text-caption); }
		.ca-token-binding-pop :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']),
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-token-binding-pop :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-token-binding-pop, .ca-token-binding-pop :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-token-binding-pop, p, dt { color: CanvasText; }
		.pop-dot { border: 1px solid CanvasText; }
		.ca-token-binding-pop :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']),
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-token-binding-pop :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-token-binding-pop :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
