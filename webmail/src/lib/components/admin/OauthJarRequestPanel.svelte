<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedRequests', 'disallowedAlgDenials', 'duplicateParamRefusals', 'jtiReplayBlocks'
	] as const;

	/** Authorized aggregate counts only. The server verifies signed requests and blocks replays. */
	export type OauthJarRequestReport = Readonly<Record<(typeof metrics)[number], number>>;

	function snapshot(report: OauthJarRequestReport | null) {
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
		title: 'OAuth 2.0 JAR signed requests (RFC 9101)',
		verifiedRequests: { label: 'Verified requests' },
		disallowedAlgDenials: {
			label: 'Requests denied for disallowed algorithms (alg)',
			warning: 'Requests with disallowed signing algorithms were denied.'
		},
		duplicateParamRefusals: {
			label: 'Requests refused for duplicate parameters',
			warning: 'Requests with duplicate parameters were refused.'
		},
		jtiReplayBlocks: {
			label: 'Replay blocks (jti)',
			warning: 'Requests with reused JWT IDs were blocked.'
		},
		quiet: 'No JAR request rejections reported.',
		unavailable: 'JAR request counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'OAuth 2.0 JAR 签名请求（RFC 9101）',
			verifiedRequests: { label: '验证通过的请求数' },
			disallowedAlgDenials: {
				label: '因签名算法（alg）不允许而拒绝的请求数',
				warning: '已拒绝使用不允许的签名算法的请求。'
			},
			duplicateParamRefusals: {
				label: '因参数重复而拒绝的请求数',
				warning: '已拒绝包含重复参数的请求。'
			},
			jtiReplayBlocks: {
				label: '重放拦截次数（jti）',
				warning: '已拦截重复使用 JWT ID 的请求。'
			},
			quiet: '未报告被拒绝的 JAR 请求。',
			unavailable: '暂时无法获取 JAR 请求统计数据。请您稍后再试。',
			refresh: '刷新统计数据', pending: '正在刷新统计数据…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Signierte JAR-Anfragen für OAuth 2.0 (RFC 9101)',
			verifiedRequests: { label: 'Erfolgreich geprüfte Anfragen' },
			disallowedAlgDenials: {
				label: 'Ablehnungen wegen unzulässiger Signaturalgorithmen (alg)',
				warning: 'Anfragen mit unzulässigen Signaturalgorithmen wurden abgelehnt.'
			},
			duplicateParamRefusals: {
				label: 'Ablehnungen wegen doppelter Parameter',
				warning: 'Anfragen mit doppelten Parametern wurden abgelehnt.'
			},
			jtiReplayBlocks: {
				label: 'Blockierte Wiederholungen (jti)',
				warning: 'Anfragen mit wiederverwendeten JWT-IDs wurden blockiert.'
			},
			quiet: 'Keine abgelehnten JAR-Anfragen gemeldet.',
			unavailable: 'Die JAR-Zählerstände sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Zählerstände aktualisieren', pending: 'Zählerstände werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zählerstände konnten nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its refresh action. */
		report: OauthJarRequestReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const warnings = $derived(rows?.flatMap(({ key, count }) =>
		key !== 'verifiedRequests' && count > 0 ? [copy[key].warning] : []
	) ?? []);

	// Each report and handler pair owns its feedback, including after a handler is reinstated.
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
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="oauth-jar" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="jar-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p role="status" id="{uid}-status" aria-atomic="true">
		<span class="jar-dot" class:jar-warning={!rows || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.oauth-jar {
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
	.jar-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.jar-warning { background: var(--warning-solid); }
	.jar-spinner { display: inline-flex; }
	.oauth-jar :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.oauth-jar :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.oauth-jar :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.oauth-jar :global(button.sj-btn) { border-color: var(--text-caption); }
		.oauth-jar :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.oauth-jar :global(button.sj-btn[aria-disabled='true']),
		.oauth-jar :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-jar :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .oauth-jar :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.oauth-jar, .oauth-jar :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.oauth-jar, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.jar-dot { border: 1px solid CanvasText; }
		.oauth-jar :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.oauth-jar :global(button.sj-btn[aria-disabled='true']),
		.oauth-jar :global(button.sj-btn[aria-disabled='true']:hover),
		.oauth-jar :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .oauth-jar :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
