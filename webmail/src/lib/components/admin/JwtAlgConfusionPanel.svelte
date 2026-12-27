<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedTokens', 'noneAlgBlocks', 'hmacDowngradeRefusals', 'compromisedKidLatches'
	] as const;

	/** Authorized totals for one scope. JWT verification and key blocking stay on the server. */
	export type JwtAlgConfusionReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: JwtAlgConfusionReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const key of metrics) {
				// A getter may remove a later property. Check ownership immediately before each read.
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
		title: 'JWT algorithm confusion protection (RFC 8725)',
		verifiedTokens: 'Verified tokens',
		noneAlgBlocks: 'Tokens blocked for alg=none',
		hmacDowngradeRefusals: 'HMAC downgrades refused',
		compromisedKidLatches: 'Compromised key IDs still blocked',
		warnings: {
			noneAlgBlocks: 'Tokens with alg=none were blocked.',
			hmacDowngradeRefusals: 'Downgrades to HMAC were refused.',
			compromisedKidLatches: 'Compromised key IDs remain blocked.'
		},
		quiet: 'No algorithm rejections or key blocks reported.',
		unavailable: 'JWT counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'JWT 算法混淆防护（RFC 8725）',
			verifiedTokens: '验证通过的令牌数',
			noneAlgBlocks: '因 alg=none 被拦截的令牌数',
			hmacDowngradeRefusals: '拒绝降级到 HMAC 的次数',
			compromisedKidLatches: '仍被禁用的泄露密钥 ID 数',
			warnings: {
				noneAlgBlocks: '已拦截使用 alg=none 的令牌。',
				hmacDowngradeRefusals: '已拒绝降级到 HMAC 的请求。',
				compromisedKidLatches: '已泄露的密钥 ID 仍被禁用。'
			},
			quiet: '未报告因算法被拒绝的令牌或被禁用的密钥。',
			unavailable: '暂时无法获取 JWT 统计数据。请您稍后再试。',
			refresh: '刷新统计数据',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Schutz vor JWT-Algorithmusverwechslung (RFC 8725)',
			verifiedTokens: 'Verifizierte Token',
			noneAlgBlocks: 'Wegen alg=none blockierte Token',
			hmacDowngradeRefusals: 'Abgelehnte Downgrades auf HMAC',
			compromisedKidLatches: 'Weiterhin gesperrte IDs kompromittierter Schlüssel',
			warnings: {
				noneAlgBlocks: 'Token mit alg=none wurden blockiert.',
				hmacDowngradeRefusals: 'Downgrades auf HMAC wurden abgelehnt.',
				compromisedKidLatches: 'Die IDs kompromittierter Schlüssel bleiben gesperrt.'
			},
			quiet: 'Keine Ablehnungen wegen des Algorithmus oder Schlüsselsperren gemeldet.',
			unavailable: 'Die JWT-Statistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both the report and its refresh action. */
		report: JwtAlgConfusionReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedTokens' && count > 0 ? [copy.warnings[key]] : []
	) ?? []);

	// Late completions update only the action belonging to the original report and callback.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const request = $derived(rows && typeof onRefresh === 'function' ? new Refresh(onRefresh) : null);
	const phase = $derived(request?.phase);
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!rows) return copy.unavailable;
		const parts = warnings.length ? [...warnings] : [copy.quiet];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		if (!request && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = request;
		if (!current || current.phase === 'pending') return;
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

<section class="jwt-alg-confusion" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="jwt-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="jwt-dot" class:jwt-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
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
	.jwt-alg-confusion {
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
	.jwt-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.jwt-warning { background: var(--warning-solid); }
	.jwt-spinner { display: inline-flex; }
	.jwt-alg-confusion :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.jwt-alg-confusion :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.jwt-alg-confusion :global(button.sj-btn) { border-color: var(--text-caption); }
		.jwt-alg-confusion :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']),
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']:hover),
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .jwt-alg-confusion :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.jwt-alg-confusion, .jwt-alg-confusion :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.jwt-alg-confusion, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.jwt-dot { border: 1px solid CanvasText; }
		.jwt-alg-confusion :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']),
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']:hover),
		.jwt-alg-confusion :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .jwt-alg-confusion :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
