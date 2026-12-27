<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		{ key: 'rotatedTokens', warning: null },
		{ key: 'replayDetections', warning: 'replayed' },
		{ key: 'revokedFamilies', warning: 'revoked' },
		{ key: 'expiredWindowReclaims', warning: null }
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized totals for one scope. A replay and a family revocation are distinct events. */
	export type SessionRefreshReuseReport = Readonly<Record<Metric['key'], number>>;

	function snapshot(report: SessionRefreshReuseReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			const warnings: NonNullable<Metric['warning']>[] = [];
			for (const { key, warning } of metrics) {
				// A getter can delete a later field. Check ownership just before its only read.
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
		title: 'Refresh token reuse protection',
		rotatedTokens: 'Rotated tokens',
		replayDetections: 'Replay detections',
		revokedFamilies: 'Revoked token families',
		expiredWindowReclaims: 'Expired windows reclaimed',
		replayed: 'Refresh token reuse was detected.',
		revoked: 'Refresh token families were revoked.',
		clear: 'No replays or family revocations reported.',
		unavailable: 'Refresh token counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '刷新令牌重用防护',
			rotatedTokens: '已轮换的令牌数',
			replayDetections: '检测到的重放次数',
			revokedFamilies: '已撤销的令牌族数',
			expiredWindowReclaims: '已回收的过期窗口数',
			replayed: '检测到刷新令牌被重复使用。',
			revoked: '有刷新令牌族被撤销。',
			clear: '未报告令牌重放或令牌族撤销事件。',
			unavailable: '暂时无法获取刷新令牌统计信息。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计信息。',
			failed: '无法刷新统计信息。请您重试。'
		},
		de: {
			title: 'Schutz vor Wiederverwendung von Aktualisierungstoken',
			rotatedTokens: 'Durch Rotation ersetzte Token',
			replayDetections: 'Erkannte Replay-Versuche',
			revokedFamilies: 'Widerrufene Tokenfamilien',
			expiredWindowReclaims: 'Freigegebene abgelaufene Zeitfenster',
			replayed: 'Die Wiederverwendung von Aktualisierungstoken wurde erkannt.',
			revoked: 'Tokenfamilien wurden widerrufen.',
			clear: 'Keine Replay-Versuche oder Widerrufe von Tokenfamilien gemeldet.',
			unavailable: 'Die Tokenstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on session or scope changes. Null withdraws the counts and action. */
		report: SessionRefreshReuseReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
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
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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

<section class="session-refresh-reuse" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if request}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || view.warnings.length > 0 || phase === 'failed'} aria-hidden="true"></span>{status}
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
	.session-refresh-reuse {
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
	.spinner { display: inline-flex; }

	.session-refresh-reuse :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.session-refresh-reuse :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.session-refresh-reuse :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']),
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']:hover),
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .session-refresh-reuse :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.session-refresh-reuse, .session-refresh-reuse :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.session-refresh-reuse, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.session-refresh-reuse :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']),
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']:hover),
		.session-refresh-reuse :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .session-refresh-reuse :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
