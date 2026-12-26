<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Rotations grouped by identical start and end instants in Unix milliseconds. */
	export interface ApiKeyOverlapWindow {
		startsAtMs: number;
		endsAtMs: number;
		count: number;
	}

	/** The server owns expiry policy and terminal revocation, including during overlap. */
	export interface ApiKeyRotationSummary {
		overlapWindows: readonly ApiKeyOverlapWindow[];
		scopeEscalationDenials: number;
		expiringKeys: number;
		revokedKeys: number;
	}

	const metrics = ['expiringKeys', 'scopeEscalationDenials', 'revokedKeys'] as const;
	const en = {
		title: 'API key rotation', windows: 'Overlap windows (UTC)', rotations: 'Rotations',
		expiringKeys: 'Expiring keys', scopeEscalationDenials: 'Scope escalations denied',
		revokedKeys: 'Permanently revoked keys',
		revoked: 'Revoked keys remain blocked even during an overlap window.',
		denied: 'Review requests for broader permissions.',
		expiring: 'Rotate keys that expire soon.',
		overlap: 'Switch clients to the new keys before overlap ends.',
		empty: 'No overlap windows reported.',
		unavailable: 'API key rotation status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'API 密钥轮换', windows: '重叠时段（UTC）', rotations: '轮换次数',
			expiringKeys: '即将过期的密钥数', scopeEscalationDenials: '已拒绝的权限扩大请求数',
			revokedKeys: '已永久撤销的密钥数',
			revoked: '即使在重叠时段内，已撤销的密钥也无法使用。',
			denied: '请您检查扩大权限范围的请求。',
			expiring: '请您在密钥过期前完成轮换。',
			overlap: '请您在重叠时段结束前将客户端切换到新密钥。',
			empty: '暂无重叠时段。',
			unavailable: '暂时无法获取 API 密钥轮换状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'API-Schlüsselrotation', windows: 'Überschneidungszeiträume (UTC)', rotations: 'Rotationen',
			expiringKeys: 'Bald ablaufende Schlüssel', scopeEscalationDenials: 'Abgelehnte Rechteerweiterungen',
			revokedKeys: 'Dauerhaft widerrufene Schlüssel',
			revoked: 'Widerrufene Schlüssel bleiben auch während der Überschneidung gesperrt.',
			denied: 'Prüfen Sie die Anfragen nach erweiterten Berechtigungen.',
			expiring: 'Ersetzen Sie die Schlüssel vor Ablauf ihrer Gültigkeit.',
			overlap: 'Stellen Sie die Clients vor Ende der Überschneidung auf die neuen Schlüssel um.',
			empty: 'Keine Überschneidungszeiträume gemeldet.',
			unavailable: 'Der Status der API-Schlüsselrotation ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function snapshot(summary: ApiKeyRotationSummary | null) {
		try {
			if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null;

			// Check own-property presence at the exact point of each single read.
			const readOwn = <T extends object, K extends keyof T>(obj: T, key: K) =>
				Object.hasOwn(obj, key) ? obj[key] : undefined;
			const overlapWindows = readOwn(summary, 'overlapWindows');
			const counts = {
				expiringKeys: readOwn(summary, 'expiringKeys') as number,
				scopeEscalationDenials: readOwn(summary, 'scopeEscalationDenials') as number,
				revokedKeys: readOwn(summary, 'revokedKeys') as number
			};
			if (metrics.some(key => !Number.isSafeInteger(counts[key]) || counts[key] < 0)
				|| !Array.isArray(overlapWindows)) return null;
			const length = overlapWindows.length;
			if (!Number.isSafeInteger(length) || length < 0 || length > 256) return null;

			const windows: ApiKeyOverlapWindow[] = [];
			for (let i = 0; i < length; i++) {
				if (!Object.hasOwn(overlapWindows, i)) return null;
				const row: ApiKeyOverlapWindow = overlapWindows[i];
				if (!row || typeof row !== 'object' || Array.isArray(row)) return null;
				const startsAtMs = readOwn(row, 'startsAtMs') as number;
				const endsAtMs = readOwn(row, 'endsAtMs') as number;
				const count = readOwn(row, 'count') as number;
				if (!Number.isSafeInteger(startsAtMs) || startsAtMs < 0
					|| !Number.isSafeInteger(endsAtMs) || endsAtMs > 8.64e15 || endsAtMs <= startsAtMs
					|| !Number.isSafeInteger(count) || count < 1) return null;
				windows.push({ startsAtMs: startsAtMs || 0, endsAtMs, count });
			}
			windows.sort((a, b) => a.endsAtMs - b.endsAtMs || a.startsAtMs - b.startsAtMs);
			if (windows.some((row, i) => row.endsAtMs === windows[i - 1]?.endsAtMs
				&& row.startsAtMs === windows[i - 1].startsAtMs)) return null;
			return { counts, windows };
		} catch {
			return null;
		}
	}

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { summary, onRefresh }: {
		/** Replace on scope changes. Null withdraws all data and the refresh action. */
		summary: ApiKeyRotationSummary | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const view = $derived(snapshot(summary));
	const copy = $derived({
		...messages[$locale],
		numbers: new Intl.NumberFormat(localeCode()),
		dates: new Intl.DateTimeFormat(localeCode(), {
			timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric',
			hourCycle: 'h23', hour: '2-digit', minute: '2-digit', second: '2-digit',
			fractionalSecondDigits: view?.windows.some(w => w.startsAtMs % 1000 || w.endsAtMs % 1000) ? 3 : undefined
		})
	});
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.counts.revokedKeys > 0 && copy.revoked,
		view.counts.scopeEscalationDenials > 0 && copy.denied,
		view.counts.expiringKeys > 0 && copy.expiring,
		view.windows.length ? copy.overlap : copy.empty,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	function format(n: number) {
		return clean(copy.numbers.format(n || 0));
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Feedback belongs to this snapshot and callback, independent of locale.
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

<section class="api-key-rotation" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" aria-hidden="true"
			class:warning={!view || phase === 'failed' || metrics.some(key => view.counts[key] > 0)}></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view.counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
		{#if view.windows.length}
			<h3 id="{uid}-windows">{copy.windows}</h3>
			<ul aria-labelledby="{uid}-windows">
				{#each view.windows as row (row.startsAtMs + '-' + row.endsAtMs)}
					<li>
						<bdi dir="auto">{clean(copy.dates.formatRange(row.startsAtMs, row.endsAtMs))}</bdi>
						<span>{copy.rotations} · <bdi dir="auto">{format(row.count)}</bdi></span>
					</li>
				{/each}
			</ul>
		{/if}
	{/if}
</section>

<style>
	.api-key-rotation {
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
		font-variant-numeric: tabular-nums;
		overflow-wrap: anywhere;
	}
	header, li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, p, dl, dd, ul { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); }
	p, dt, li span { color: var(--text-secondary); }
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 20ch), 1fr));
		align-items: end;
		gap: var(--space-3);
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
	}
	dd { font-size: var(--text-2xl); font-weight: var(--weight-semibold); }
	ul { padding: 0; list-style: none; }
	li {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-2);
	}
	.refresh-spinner { display: inline-flex; }
	.api-key-rotation :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
		box-shadow: none;
	}
	.api-key-rotation :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.api-key-rotation :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.api-key-rotation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']),
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']:hover),
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .api-key-rotation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.api-key-rotation, .api-key-rotation :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.api-key-rotation, p, dt, li span { color: CanvasText; }
		dl, li { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.api-key-rotation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']),
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']:hover),
		.api-key-rotation :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .api-key-rotation :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
