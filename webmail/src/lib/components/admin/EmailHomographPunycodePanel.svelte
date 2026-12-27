<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		['inspectedHeaders', null],
		['mixedScriptBlocks', 'mixed'],
		['malformedXnDenials', 'malformed'],
		['blockedSenderLatches', 'latched']
	] as const;

	/** Independent aggregates for one authorized scope. Sender blocks can outlast inspections. */
	export type EmailHomographPunycodeReport = Readonly<Record<(typeof metrics)[number][0], number>>;

	function snapshot(report: EmailHomographPunycodeReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows = [];
			for (const [key, finding] of metrics) {
				// A previous getter may have deleted this field, exposing a prototype value.
				if (!Object.hasOwn(report, key)) return null;
				const n = report[key];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				rows.push({ key, count: n || 0, finding: n > 0 ? finding : null });
			}
			return rows;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'IDN homograph and Punycode checks',
		inspectedHeaders: 'Headers inspected',
		mixedScriptBlocks: 'Mixed-script blocks',
		malformedXnDenials: 'Malformed Punycode (xn--) rejections',
		blockedSenderLatches: 'Senders still blocked',
		mixed: 'The server blocked messages that mixed writing systems in a domain name.',
		malformed: 'The server rejected malformed Punycode.',
		latched: 'Sender blocks remain in effect.',
		empty: 'No headers inspected.',
		quiet: 'No blocks or Punycode rejections recorded.',
		unavailable: 'IDN and Punycode counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '国际化域名仿冒与 Punycode 检查',
			inspectedHeaders: '已检查的邮件头数',
			mixedScriptBlocks: '因混用文字系统而拦截的次数',
			malformedXnDenials: '因 xn-- 编码错误而拒绝的次数',
			blockedSenderLatches: '仍被封锁的发件人数',
			mixed: '服务器已拦截域名中混用多种文字系统的邮件。',
			malformed: '服务器已拒绝格式错误的 Punycode 编码。',
			latched: '发件人封锁仍然生效。',
			empty: '尚未检查任何邮件头。',
			quiet: '暂无拦截或因 Punycode 编码错误而拒绝的记录。',
			unavailable: '暂时无法获取国际化域名与 Punycode 检查的统计数据。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Prüfung auf IDN-Homographen und Punycode-Fehler',
			inspectedHeaders: 'Geprüfte Kopfzeilen',
			mixedScriptBlocks: 'Sperren wegen gemischter Schriftsysteme',
			malformedXnDenials: 'Ablehnungen wegen fehlerhaftem Punycode (xn--)',
			blockedSenderLatches: 'Weiterhin gesperrte Absender',
			mixed: 'Der Server hat Nachrichten mit gemischten Schriftsystemen im Domainnamen blockiert.',
			malformed: 'Der Server hat fehlerhaften Punycode abgelehnt.',
			latched: 'Absendersperren bleiben in Kraft.',
			empty: 'Noch keine Kopfzeilen geprüft.',
			quiet: 'Keine Sperren oder Ablehnungen wegen Punycode-Fehlern erfasst.',
			unavailable: 'Die Zahlen zu IDN und Punycode sind nicht verfügbar.',
			refresh: 'Zahlen aktualisieren',
			pending: 'Zahlen werden aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Zahlen konnten nicht aktualisiert werden.',
			retry: 'Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: EmailHomographPunycodeReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const findings = $derived(view?.flatMap(row => row.finding ? [copy[row.finding]] : []) ?? []);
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
			findings.join(separator) || (view.some(row => row.count > 0) ? copy.quiet : copy.empty),
			phase && copy[phase],
			phase === 'failed' && copy.retry
		].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
		phase = undefined;
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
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

<section class="email-homograph-punycode" lang={$locale} aria-labelledby="{uid}-title">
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
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.email-homograph-punycode {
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
	.status-dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { background: var(--warning-solid); }
	.refresh-icon { display: inline-flex; }
	.email-homograph-punycode :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.email-homograph-punycode :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.email-homograph-punycode :global(button.sj-btn) { border-color: var(--text-caption); }
		.email-homograph-punycode :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']),
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']:hover),
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .email-homograph-punycode :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.email-homograph-punycode, .email-homograph-punycode :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.email-homograph-punycode, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.email-homograph-punycode :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']),
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']:hover),
		.email-homograph-punycode :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .email-homograph-punycode :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
