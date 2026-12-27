<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counters = [
		'pathLenConstraintDenials', 'crossSignCycleRejections', 'weakHashBlocks', 'weakKeyBlocks',
		'latchedRevokedAnchors'
	] as const;
	type Counter = (typeof counters)[number];

	/** Authorized aggregates for one scope. Only the verifier evaluates chains and latches revocations. */
	export type CaChainDepthReport = Readonly<Record<Counter, number>>;

	function snapshot(report: CaChainDepthReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Counter; count: number }[] = [];
			for (const key of counters) {
				// An earlier getter can remove a later field. Never fall back to inherited counts.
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
		title: 'CA chain depth and security',
		pathLenConstraintDenials: 'Chains exceeding the intermediate CA limit (pathLenConstraint)',
		crossSignCycleRejections: 'Chains rejected for cross-signing cycles',
		weakHashBlocks: 'Chains blocked for weak signature hashes',
		weakKeyBlocks: 'Chains blocked for weak public keys',
		latchedRevokedAnchors: 'Revoked trust anchors still blocked',
		empty: 'No chain denials or revoked trust anchors reported.',
		denied: 'Please review the rejected chains.',
		revoked: 'Revoked trust anchors remain blocked even if the chain changes.',
		unavailable: 'CA chain counts are unavailable.',
		refresh: 'Refresh counts', pending: 'Refreshing CA chain counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh CA chain counts.', retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'CA 证书链深度与安全性',
			pathLenConstraintDenials: '超过中间 CA 数量限制（pathLenConstraint）的证书链数',
			crossSignCycleRejections: '因交叉签名形成循环而被拒绝的证书链数',
			weakHashBlocks: '因签名使用弱哈希算法而被拦截的证书链数',
			weakKeyBlocks: '因公钥强度不足而被拦截的证书链数',
			latchedRevokedAnchors: '仍被阻止的已吊销信任锚数',
			empty: '暂无证书链被拒绝或信任锚被吊销的记录。',
			denied: '请您检查被拒绝的证书链。',
			revoked: '即使证书链发生变化，已吊销的信任锚仍会被阻止。',
			unavailable: '暂时无法获取 CA 证书链统计。',
			refresh: '刷新统计', pending: '正在刷新 CA 证书链统计…', requested: '已请求刷新。',
			failed: '无法刷新 CA 证书链统计。', retry: '请您稍后再试。'
		},
		de: {
			title: 'Tiefe und Sicherheit von CA-Zertifikatsketten',
			pathLenConstraintDenials: 'Ketten mit zu vielen Zwischenzertifizierungsstellen (pathLenConstraint)',
			crossSignCycleRejections: 'Abgelehnte Ketten mit Zyklen durch Kreuzsignaturen',
			weakHashBlocks: 'Gesperrte Ketten wegen schwacher Hashverfahren bei Signaturen',
			weakKeyBlocks: 'Gesperrte Ketten wegen schwacher öffentlicher Schlüssel',
			latchedRevokedAnchors: 'Dauerhaft gesperrte widerrufene Vertrauensanker',
			empty: 'Keine abgelehnten Ketten oder widerrufenen Vertrauensanker gemeldet.',
			denied: 'Prüfen Sie die abgelehnten Zertifikatsketten.',
			revoked: 'Widerrufene Vertrauensanker bleiben auch bei Änderungen der Kette gesperrt.',
			unavailable: 'Die Statistik zu CA-Zertifikatsketten ist nicht verfügbar.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws all counts and the refresh action. */
		report: CaChainDepthReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const rows = $derived(snapshot(report));
	const denied = $derived(rows?.some(row => row.key !== 'latchedRevokedAnchors' && row.count > 0));
	const revoked = $derived(rows?.some(row => row.key === 'latchedRevokedAnchors' && row.count > 0));
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + separator + copy.retry;
		return [
			denied && copy.denied,
			revoked && copy.revoked,
			!denied && !revoked && copy.empty,
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(count: number) {
		return numbers.format(count).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback when either input changes, before a focused action disappears.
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

<section class="ca-chain-depth" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="ca-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="ca-dot" class:ca-warning={!rows || denied || revoked || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if rows}
		<dl>
			{#each rows as row (row.key)}
				<div>
					<dt>{copy[row.key]}</dt>
					<dd><bdi dir="auto">{format(row.count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.ca-chain-depth {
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
	.ca-spinner { display: inline-flex; }
	.ca-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.ca-warning { background: var(--warning-solid); }
	.ca-chain-depth :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.ca-chain-depth :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.ca-chain-depth :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.ca-chain-depth :global(button.sj-btn) { border-color: var(--text-caption); }
		.ca-chain-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']),
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .ca-chain-depth :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.ca-chain-depth, .ca-chain-depth :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.ca-chain-depth, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.ca-dot { border: 1px solid CanvasText; }
		.ca-chain-depth :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']),
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']:hover),
		.ca-chain-depth :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .ca-chain-depth :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
