<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'verifiedUpgrades', 'injectedPostStarttlsCommandBlocks', 'plaintextAuthRefusals', 'latchedStripAborts'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized SMTP totals only. The server owns downgrade detection and the strip latch. */
	export type StarttlsStripDetectReport = Readonly<Record<Metric, number>>;

	function snapshot(report: StarttlsStripDetectReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = Object.create(null) as Record<Metric, number>;
			for (const key of metrics) {
				// A getter can remove the next field and expose an inherited value.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[key] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'SMTP STARTTLS downgrade detection',
		verifiedUpgrades: 'Verified TLS upgrades',
		injectedPostStarttlsCommandBlocks: 'Injected commands blocked after STARTTLS',
		plaintextAuthRefusals: 'Authentication attempts refused on plaintext connections',
		latchedStripAborts: 'Connections aborted by the STARTTLS stripping latch',
		injection: 'Command injection blocked after STARTTLS.',
		plaintext: 'Authentication refused on plaintext connections.',
		strip: 'Connections aborted because STARTTLS was removed.',
		clear: 'Upgrades verified. No blocks, refusals or aborts reported.',
		quiet: 'No STARTTLS activity reported.',
		unavailable: 'The STARTTLS report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing the report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP STARTTLS 降级检测',
			verifiedUpgrades: '已验证的 TLS 升级次数',
			injectedPostStarttlsCommandBlocks: 'STARTTLS 后拦截的注入命令数',
			plaintextAuthRefusals: '拒绝明文连接上身份验证的次数',
			latchedStripAborts: '因 STARTTLS 剥离保护已锁定而中止的连接数',
			injection: '已拦截 STARTTLS 后的命令注入。',
			plaintext: '已拒绝明文连接上的身份验证。',
			strip: '检测到 STARTTLS 被移除，已中止连接。',
			clear: '升级已通过验证。暂无拦截、拒绝或中止记录。',
			quiet: '暂无 STARTTLS 活动记录。',
			unavailable: '暂时无法获取 STARTTLS 报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Erkennung von STARTTLS-Downgrades bei SMTP',
			verifiedUpgrades: 'Verifizierte TLS-Upgrades',
			injectedPostStarttlsCommandBlocks: 'Nach STARTTLS blockierte eingeschleuste Befehle',
			plaintextAuthRefusals: 'Abgelehnte Anmeldeversuche über unverschlüsselte Verbindungen',
			latchedStripAborts: 'Durch die STARTTLS-Sperre abgebrochene Verbindungen',
			injection: 'Eingeschleuste Befehle nach STARTTLS blockiert.',
			plaintext: 'Anmeldung über unverschlüsselte Verbindungen abgelehnt.',
			strip: 'Verbindungen abgebrochen, weil STARTTLS entfernt wurde.',
			clear: 'Upgrades verifiziert. Keine Blockierungen, Ablehnungen oder Abbrüche gemeldet.',
			quiet: 'Keine STARTTLS-Aktivität gemeldet.',
			unavailable: 'Der STARTTLS-Bericht ist nicht verfügbar.',
			refresh: 'Bericht aktualisieren',
			pending: 'Der Bericht wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace the authorized totals on scope changes or withdraw them with null. */
		report: StarttlsStripDetectReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived([
		view?.injectedPostStarttlsCommandBlocks && copy.injection,
		view?.plaintextAuthRefusals && copy.plaintext,
		view?.latchedStripAborts && copy.strip
	].filter(Boolean));
	const action = $derived.by(() => {
		if (!view) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || (view.verifiedUpgrades ? copy.clear : copy.quiet),
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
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

<section class="starttls-strip" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					<span class="refresh-icon" aria-hidden="true">
						{#if busy}<Spinner size={16} label={copy.pending} />
						{:else}<Icon name="RefreshCw" size={16} strokeWidth={1.75} />{/if}
					</span>
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="status-dot" class:warning={!view || findings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.starttls-strip {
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
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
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
	.refresh-icon { display: inline-flex; }
	.starttls-strip :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.starttls-strip :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.starttls-strip :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.starttls-strip :global(button.sj-btn) { border-color: var(--text-caption); }
		.starttls-strip :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.starttls-strip :global(button.sj-btn[aria-disabled='true']),
		.starttls-strip :global(button.sj-btn[aria-disabled='true']:hover),
		.starttls-strip :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .starttls-strip :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.starttls-strip, .starttls-strip :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.starttls-strip, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.starttls-strip :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.starttls-strip :global(button.sj-btn[aria-disabled='true']),
		.starttls-strip :global(button.sj-btn[aria-disabled='true']:hover),
		.starttls-strip :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .starttls-strip :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
