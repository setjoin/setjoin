<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const states = ['staged', 'active', 'retiring', 'retired', 'revoked'] as const;
	type State = (typeof states)[number];

	export type DkimRotationSelector = {
		selector: string;
	} & (
		/** Absolute end of dual signing, in Unix milliseconds. */
		| { state: 'retiring'; signUntilMs: number }
		| { state: Exclude<State, 'retiring'>; signUntilMs?: never }
	);

	/** One authorized domain. Only the server decides state and counts refused attempts. */
	export interface DkimRotationReport {
		domain: string;
		selectors: readonly DkimRotationSelector[];
		keyStrengthRefusals: number;
	}

	const en = {
		title: 'DKIM selector rotation', selectors: 'Selectors', refusals: 'Key-strength refusals',
		staged: 'Staged', active: 'Active', retiring: 'Retiring', retired: 'Retired', revoked: 'Revoked',
		overlap: 'Dual-signing time left', ended: 'Dual-signing window ended', day: 'd',
		review: 'Please check the strength of the rejected keys.',
		unavailable: 'DKIM rotation status is unavailable.', empty: 'No selectors recorded.',
		refresh: 'Refresh status', pending: 'Refreshing status…', complete: 'Refresh complete.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 选择器轮换', selectors: '选择器数量', refusals: '因密钥强度不足被拒绝的次数',
			staged: '已暂存', active: '使用中', retiring: '停用中', retired: '已停用', revoked: '已吊销',
			overlap: '双签名剩余时间', ended: '双签名期已结束', day: '天',
			review: '请您检查被拒绝的密钥的强度。',
			unavailable: '暂时无法获取 DKIM 轮换状态。', empty: '暂无选择器记录。',
			refresh: '刷新状态', pending: '正在刷新状态…', complete: '刷新完成。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'DKIM-Selektorrotation', selectors: 'Selektoren', refusals: 'Ablehnungen wegen zu geringer Schlüsselstärke',
			staged: 'Vorbereitet', active: 'Aktiv', retiring: 'Auslaufend', retired: 'Stillgelegt', revoked: 'Widerrufen',
			overlap: 'Verbleibende Zeit für Doppelsignaturen', ended: 'Zeitraum für Doppelsignaturen beendet', day: 'Tg.',
			review: 'Prüfen Sie die Stärke der abgelehnten Schlüssel.',
			unavailable: 'Der DKIM-Rotationsstatus ist nicht verfügbar.', empty: 'Keine Selektoren erfasst.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', complete: 'Aktualisierung abgeschlossen.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/gu, '');
	}

	function dnsName(value: string) {
		if (typeof value !== 'string' || value.length > 253) return null;
		const text = clean(value);
		return text.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
			? text : null;
	}

	// Reject IP literals and malformed A-labels. Numeric selector labels remain valid.
	function validHost(host: string) {
		try {
			// An IDNA dot forces parsers with an ASCII fast path to validate xn-- labels.
			const canonical = new URL('https://' + host.replace('.', '\u3002')).hostname;
			return canonical === host.toLowerCase() && !/^[0-9.]+$/.test(canonical);
		} catch {
			return false;
		}
	}

	function snapshot(report: DkimRotationReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)
			|| !Object.hasOwn(report, 'domain') || !Object.hasOwn(report, 'selectors')
			|| !Object.hasOwn(report, 'keyStrengthRefusals')) return null;
		const domain = dnsName(report.domain);
		const { selectors, keyStrengthRefusals } = report;
		if (!domain?.includes('.') || domain.length > 240 || !validHost(domain)
			|| !Array.isArray(selectors) || selectors.length > 64
			|| !Number.isSafeInteger(keyStrengthRefusals) || keyStrengthRefusals < 0) return null;

		// Match the ledger's DNS label and owner limits, including multi-label selectors.
		// Project only display metadata, never spread or stringify the source objects.
		const rows: DkimRotationSelector[] = [];
		for (let index = 0; index < selectors.length; index++) {
			if (!Object.hasOwn(selectors, index)) return null;
			const row: DkimRotationSelector = selectors[index];
			if (!row || typeof row !== 'object' || Array.isArray(row)
				|| !Object.hasOwn(row, 'selector') || !Object.hasOwn(row, 'state')) return null;
			const selector = dnsName(row.selector);
			if (!selector || selector.length + '._domainkey.'.length + domain.length > 253
				|| !validHost(selector + '.' + domain)
				|| rows.some(other => other.selector.toLowerCase() === selector.toLowerCase())
				|| !states.includes(row.state)) return null;
			if (row.state === 'retiring') {
				if (!Object.hasOwn(row, 'signUntilMs') || !Number.isSafeInteger(row.signUntilMs)
					|| row.signUntilMs <= 0 || row.signUntilMs > 8.64e15) return null;
				rows.push({ selector, state: row.state, signUntilMs: row.signUntilMs });
			} else {
				if (Object.hasOwn(row, 'signUntilMs')) return null;
				if ((row.state === 'active' || row.state === 'staged')
					&& rows.some(other => other.state === row.state)) return null;
				rows.push({ selector, state: row.state });
			}
		}
		rows.sort((a, b) => states.indexOf(a.state) - states.indexOf(b.state));
		return { domain, rows, refusals: keyStrengthRefusals || 0 };
	}

	function countdown(seconds: number, day: string) {
		const days = Math.floor(seconds / 86400);
		const time = [Math.floor(seconds / 3600) % 24, Math.floor(seconds / 60) % 60, seconds % 60]
			.map(part => String(part).padStart(2, '0')).join(':');
		return days ? days + ' ' + day + ' ' + time : time;
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the snapshot when scope changes. Null withdraws both data and actions. */
		report: DkimRotationReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'failed' | 'complete'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		!view.rows.length && copy.empty,
		view.refusals > 0 && copy.review,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);

	let heading: HTMLHeadingElement;
	let header: HTMLElement;
	$effect.pre(() => {
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || busy) return;
		phase = 'pending';
		try {
			await current.run();
			if (current === action) phase = 'complete';
		} catch {
			if (current === action) phase = 'failed';
		}
	}

	let now = $state(Date.now());
	// One wakeup for the next visible change. Elapsed overlap never implies retirement.
	$effect(() => {
		const rows = view?.rows ?? [];
		let timer: ReturnType<typeof setTimeout>;
		function update() {
			const time = Date.now();
			now = time;
			let delay = Infinity;
			for (const row of rows) {
				if (row.state !== 'retiring' || row.signUntilMs <= time) continue;
				delay = Math.min(delay, (row.signUntilMs - time - 1) % 1000 + 1);
			}
			if (delay !== Infinity) timer = setTimeout(update, delay);
		}
		update();
		return () => clearTimeout(timer);
	});
</script>

<section class="dkim-rotation" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 bind:this={heading} id="{uid}-title" tabindex="-1">{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		{#if status}{status}
		{:else if view}{copy.selectors} · <bdi dir="auto">{clean(copy.numbers.format(view.rows.length))}</bdi>{/if}
	</p>
	{#if view}
		<div class="dkim-summary">
			<h3 id="{uid}-domain"><bdi dir="auto">{view.domain}</bdi></h3>
			<span class:dkim-refused={view.refusals > 0}>
				{copy.refusals} · <bdi dir="auto">{clean(copy.numbers.format(view.refusals))}</bdi>
			</span>
		</div>
		{#if view.rows.length}
			<dl aria-labelledby="{uid}-domain">
				{#each view.rows as row, i (row.selector)}
					<div>
						<dt id="{uid}-selector-{i}"><bdi dir="auto">{row.selector}</bdi></dt>
						<dd class="dkim-state" data-state={row.state}>{copy[row.state]}</dd>
						{#if row.state === 'retiring'}
							{@const seconds = Math.ceil((row.signUntilMs - now) / 1000)}
							<dd>
								{#if seconds > 0}
									<span id="{uid}-overlap-{i}">{copy.overlap}</span>
									<span role="timer" aria-live="off" aria-labelledby="{uid}-selector-{i} {uid}-overlap-{i}">
										<bdi dir="auto">{countdown(seconds, copy.day)}</bdi>
									</span>
								{:else}{copy.ended}{/if}
							</dd>
						{/if}
					</div>
				{/each}
			</dl>
		{/if}
	{/if}
</section>

<style>
	.dkim-rotation {
		min-width: 0;
		display: grid;
		grid-template-columns: minmax(0, 1fr);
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
	header, .dkim-summary, dl div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2) var(--space-4);
	}
	header, .dkim-summary { justify-content: space-between; }
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-lg); }
	p, dd { color: var(--text-secondary); }
	.dkim-refused {
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		font-weight: var(--weight-semibold);
	}
	dl div {
		border-top: 1px solid var(--border-default);
		padding-block: var(--space-2);
	}
	dt { flex: 0 1 22ch; font-family: var(--font-mono); }
	.dkim-state { flex: 0 1 16ch; font-weight: var(--weight-medium); }
	.dkim-state::before {
		content: '';
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--text-caption);
	}
	[data-state='staged']::before { background: var(--info-solid); }
	[data-state='active']::before { background: var(--success-solid); }
	[data-state='retiring']::before { background: var(--warning-solid); }
	[data-state='revoked']::before { background: var(--danger-solid); }
	.dkim-rotation :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
		box-shadow: none;
	}
	.dkim-rotation :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-rotation :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-rotation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']),
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-disabled);
			color: var(--text-secondary);
		}
		h2:focus, .dkim-rotation :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-rotation, .dkim-refused, .dkim-rotation :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-rotation, p, dd { color: CanvasText; }
		dl div { border-color: CanvasText; }
		.dkim-state::before { border: 1px solid CanvasText; }
		.dkim-rotation :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']),
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-rotation :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-rotation :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
