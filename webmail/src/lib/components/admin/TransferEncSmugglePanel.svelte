<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'allowlistDenials', 'duplicateCteBlocks', 'compositePartEncodingRefusals',
		'malformedBase64Rejections', 'malformedQpRejections'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized RFC 2045 counters by reason, not a count of distinct messages. */
	export type TransferEncSmuggleReport = Readonly<Record<Metric, number>>;

	function snapshot(report: TransferEncSmuggleReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can remove a later counter. Never read a fallback or enumerate metadata.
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
		title: 'MIME smuggling protection',
		allowlistDenials: { label: 'Encodings outside the allowlist', warning: 'Unlisted encodings denied.' },
		duplicateCteBlocks: { label: 'Duplicate Content-Transfer-Encoding fields', warning: 'Duplicate encoding fields blocked.' },
		compositePartEncodingRefusals: { label: 'Disallowed encodings on composite parts', warning: 'Composite part encodings refused.' },
		malformedBase64Rejections: { label: 'Malformed Base64', warning: 'Malformed Base64 rejected.' },
		malformedQpRejections: { label: 'Malformed quoted-printable', warning: 'Malformed quoted-printable rejected.' },
		quiet: 'No transfer encoding rejections reported.',
		unavailable: 'The transfer encoding report is unavailable.',
		refresh: 'Refresh report',
		pending: 'Refreshing report…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the report.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'MIME 走私防护',
			allowlistDenials: { label: '许可列表以外的编码', warning: '已拒绝许可列表以外的编码。' },
			duplicateCteBlocks: { label: '重复的 Content-Transfer-Encoding 字段', warning: '已拦截重复的编码字段。' },
			compositePartEncodingRefusals: { label: '复合部分中不允许的编码', warning: '已拒绝复合部分中不允许的编码。' },
			malformedBase64Rejections: { label: '格式错误的 Base64', warning: '已拒绝格式错误的 Base64。' },
			malformedQpRejections: { label: '格式错误的 quoted-printable', warning: '已拒绝格式错误的 quoted-printable。' },
			quiet: '暂无因传输编码被拒绝的记录。',
			unavailable: '暂时无法获取传输编码报告。',
			refresh: '刷新报告',
			pending: '正在刷新报告…',
			requested: '已请求刷新。',
			failed: '无法刷新报告。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Schutz vor MIME-Smuggling',
			allowlistDenials: { label: 'Kodierungen außerhalb der Zulassungsliste', warning: 'Nicht gelistete Kodierungen abgelehnt.' },
			duplicateCteBlocks: { label: 'Doppelte Content-Transfer-Encoding-Felder', warning: 'Doppelte Kodierungsfelder blockiert.' },
			compositePartEncodingRefusals: { label: 'Unzulässige Kodierungen in zusammengesetzten Teilen', warning: 'Kodierungen in zusammengesetzten Teilen abgelehnt.' },
			malformedBase64Rejections: { label: 'Fehlerhaftes Base64', warning: 'Fehlerhaftes Base64 abgelehnt.' },
			malformedQpRejections: { label: 'Fehlerhaftes Quoted-Printable', warning: 'Fehlerhaftes Quoted-Printable abgelehnt.' },
			quiet: 'Keine Ablehnungen wegen der Übertragungskodierung gemeldet.',
			unavailable: 'Der Bericht zur Übertragungskodierung ist nicht verfügbar.',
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
		/** The parent replaces authorized totals on scope changes or withdraws them with null. */
		report: TransferEncSmuggleReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const rows = $derived(snapshot(report));
	const findings = $derived(rows?.filter(row => row.count > 0).map(row => copy[row.key].warning) ?? []);
	const action = $derived(rows && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!rows) return copy.unavailable + separator + copy.retry;
		return [
			findings.join(separator) || copy.quiet,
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

<section class="transfer-enc-smuggle" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<div>
			<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
			<p>Content-Transfer-Encoding (RFC 2045)</p>
		</div>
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
		<span class="status-dot" class:warning={!rows || findings.length > 0 || phase === 'failed'}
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
	.transfer-enc-smuggle {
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
	.transfer-enc-smuggle :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.transfer-enc-smuggle :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.transfer-enc-smuggle :global(button.sj-btn) { border-color: var(--text-caption); }
		.transfer-enc-smuggle :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']),
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']:hover),
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .transfer-enc-smuggle :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.transfer-enc-smuggle, .transfer-enc-smuggle :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.transfer-enc-smuggle, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.transfer-enc-smuggle :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']),
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']:hover),
		.transfer-enc-smuggle :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .transfer-enc-smuggle :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
