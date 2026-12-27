<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'invalidSignatureRejections', 'replayNonceBlocks', 'timestampSkewDenials', 'latchedSecretRotations'
	] as const;
	export type ScimWebhookHmacReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: ScimWebhookHmacReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Project only the authorized counters. Never enumerate webhook data or reread a getter.
			const rows = [];
			for (const key of metrics) {
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0 });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SCIM webhook HMAC verification',
		invalidSignatureRejections: 'Invalid signatures rejected',
		replayNonceBlocks: 'Replays blocked for nonce reuse',
		timestampSkewDenials: 'Requests rejected for timestamp skew',
		latchedSecretRotations: 'Latched secret rotations',
		blocked: 'Some SCIM webhooks were rejected.',
		clear: 'No SCIM webhook rejections reported.',
		rotated: 'Previous secrets remain blocked after rotation.',
		unavailable: 'SCIM webhook counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'SCIM Webhook HMAC 验证',
			invalidSignatureRejections: '因签名无效而拒绝的请求数',
			replayNonceBlocks: '因随机数重复而阻止的重放请求数',
			timestampSkewDenials: '因时间戳偏差过大而拒绝的请求数',
			latchedSecretRotations: '旧密钥持续禁用的轮换次数',
			blocked: '部分 SCIM Webhook 请求已被拒绝。',
			clear: '未报告被拒绝的 SCIM Webhook 请求。',
			rotated: '密钥轮换后，旧密钥仍处于禁用状态。',
			unavailable: '暂时无法获取 SCIM Webhook 统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'HMAC-Prüfung für SCIM-Webhooks',
			invalidSignatureRejections: 'Abgelehnte ungültige Signaturen',
			replayNonceBlocks: 'Blockierte Anfragen mit wiederverwendeter Nonce',
			timestampSkewDenials: 'Wegen Zeitabweichung abgelehnte Anfragen',
			latchedSecretRotations: 'Schlüsselwechsel mit dauerhafter Sperre des alten Schlüssels',
			blocked: 'Einige SCIM-Webhooks wurden abgelehnt.',
			clear: 'Keine abgelehnten SCIM-Webhooks gemeldet.',
			rotated: 'Alte Schlüssel bleiben nach dem Wechsel gesperrt.',
			unavailable: 'Die Zahlen zu SCIM-Webhooks sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zahlen aktualisieren', pending: 'Zahlen werden aktualisiert…', requested: 'Aktualisierung angefordert.',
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
		report: ScimWebhookHmacReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const blocked = $derived(rows?.some(row => row.key !== 'latchedSecretRotations' && row.count > 0));
	const rotated = $derived(rows?.some(row => row.key === 'latchedSecretRotations' && row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(rows ? [
		blocked ? copy.blocked : copy.clear,
		rotated && copy.rotated,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire old feedback and move focus before a withdrawn action leaves the DOM.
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

<section class="scim-hmac" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="scim-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="scim-dot" class:warning={!rows || blocked || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.scim-hmac {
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
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.scim-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.scim-dot.warning { background: var(--warning-solid); }
	.scim-spinner { display: inline-flex; }
	.scim-hmac :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.scim-hmac :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.scim-hmac :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.scim-hmac :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.scim-hmac :global(button.sj-btn[aria-disabled='true']),
		.scim-hmac :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-hmac :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .scim-hmac :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.scim-hmac, .scim-hmac :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.scim-hmac, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.scim-dot { border: 1px solid CanvasText; }
		.scim-hmac :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.scim-hmac :global(button.sj-btn[aria-disabled='true']),
		.scim-hmac :global(button.sj-btn[aria-disabled='true']:hover),
		.scim-hmac :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .scim-hmac :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
