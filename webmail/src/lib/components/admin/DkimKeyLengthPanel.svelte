<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const outcomes = [
		'compliantRsa', 'compliantEd25519', 'weakKeyRefusals', 'testFlagDenials', 'emptyPRevocations'
	] as const;
	const groups = [
		{ title: 'selectors', fields: ['totalSelectors', ...outcomes] },
		{ title: 'policy', fields: ['minRsaBits', 'ed25519Bits'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/**
	 * One authorized signing scope. The server assigns one outcome per selector,
	 * keeping empty p= revocations terminal even if the key later reappears.
	 * Refusals and denials count distinct selectors.
	 */
	export type DkimKeyLengthReport = Readonly<Record<Field, number>>;

	function snapshot(report: DkimKeyLengthReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// A getter can remove a later property. Check ownership at each read.
			const values = {} as Record<Field, number>;
			for (const group of groups) {
				for (const field of group.fields) {
					if (!Object.hasOwn(report, field)) return null;
					const n = report[field];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					values[field] = n || 0;
				}
			}

			// Match dkim_selector_guard's history cap and supported key sizes.
			if (values.minRsaBits < 2048 || values.minRsaBits > 8192 || values.ed25519Bits !== 256
				|| values.totalSelectors > 64) return null;
			let remaining = values.totalSelectors;
			for (const field of outcomes) {
				if (values[field] > remaining) return null;
				remaining -= values[field];
			}
			return remaining === 0 ? values : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'DKIM key strength', selectors: 'Selector outcomes', policy: 'Key size requirements',
		totalSelectors: 'Total selectors', compliantRsa: 'Compliant RSA selectors',
		compliantEd25519: 'Compliant Ed25519 selectors', weakKeyRefusals: 'Weak keys refused',
		testFlagDenials: 'Test flag denials (t=y)', emptyPRevocations: 'Permanent revocations (empty p=)',
		minRsaBits: 'Minimum RSA key size (bits)', ed25519Bits: 'Ed25519 key size (bits)',
		empty: 'No selectors recorded.', clear: 'All reported selectors meet the key requirements.',
		weak: 'Please replace weak keys.', test: 'Selectors in test mode cannot sign mail.',
		revoked: 'An empty p= permanently revokes the selector. Please use a new selector.',
		unavailable: 'DKIM key status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 密钥强度', selectors: '选择器检查结果', policy: '密钥长度要求',
			totalSelectors: '选择器总数', compliantRsa: '合规的 RSA 选择器',
			compliantEd25519: '合规的 Ed25519 选择器', weakKeyRefusals: '因密钥过弱被拒绝的选择器',
			testFlagDenials: '因测试标记被拒绝的选择器（t=y）', emptyPRevocations: '永久吊销的选择器（p= 为空）',
			minRsaBits: 'RSA 密钥最小长度（位）', ed25519Bits: 'Ed25519 密钥长度（位）',
			empty: '暂无选择器记录。', clear: '所有已报告的选择器均符合密钥要求。',
			weak: '请您更换强度不足的密钥。', test: '测试模式下的选择器无法用于邮件签名。',
			revoked: 'p= 为空时，选择器将被永久吊销。请您使用新的选择器。',
			unavailable: 'DKIM 密钥状态暂不可用。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'DKIM-Schlüsselstärke', selectors: 'Prüfergebnisse für Selektoren', policy: 'Schlüssellängen',
			totalSelectors: 'Selektoren insgesamt', compliantRsa: 'Konforme RSA-Selektoren',
			compliantEd25519: 'Konforme Ed25519-Selektoren', weakKeyRefusals: 'Abgelehnte schwache Schlüssel',
			testFlagDenials: 'Ablehnungen im Testmodus (t=y)', emptyPRevocations: 'Dauerhafte Widerrufe (leeres p=)',
			minRsaBits: 'RSA-Mindestlänge (Bit)', ed25519Bits: 'Ed25519-Schlüssellänge (Bit)',
			empty: 'Keine Selektoren erfasst.', clear: 'Alle gemeldeten Selektoren erfüllen die Schlüsselanforderungen.',
			weak: 'Ersetzen Sie schwache Schlüssel.', test: 'Selektoren im Testmodus können keine E-Mails signieren.',
			revoked: 'Ein leeres p= widerruft den Selektor dauerhaft. Verwenden Sie einen neuen Selektor.',
			unavailable: 'Der DKIM-Schlüsselstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Null withdraws both counts and refresh. */
		report: DkimKeyLengthReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const space = $derived($locale === "zh" ? "" : " ");
	const warnings = $derived([
		view?.weakKeyRefusals && copy.weak,
		view?.testFlagDenials && copy.test,
		view?.emptyPRevocations && copy.revoked
	].filter(Boolean).join(space));
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const summary = warnings || (view.totalSelectors ? copy.clear : copy.empty);
		return phase ? copy[phase] + space + summary : summary;
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback and move focus before the old button disconnects.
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

<section class="dkim-key-length" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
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
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || phase === 'failed' || !!warnings}>
		<span class="dot" aria-hidden="true"></span>
		{status}
	</p>
	{#if view}
		{#each groups as group (group.title)}
			<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
			<dl aria-labelledby="{uid}-{group.title}">
				{#each group.fields as field (field)}
					<div>
						<dt>{copy[field]}</dt>
						<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
					</div>
				{/each}
			</dl>
		{/each}
	{/if}
</section>

<style>
	.dkim-key-length {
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
	header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
		font-size: var(--text-md);
	}
	p, dt { color: var(--text-secondary); }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div {
		display: grid;
		grid-row: span 2;
		grid-template-rows: subgrid;
		row-gap: var(--space-1);
	}
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.refresh-icon { display: inline-flex; }
	.dkim-key-length :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.dkim-key-length :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-key-length :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-key-length :global(button.sj-btn) { border-color: var(--text-caption); }
		.dkim-key-length :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']),
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .dkim-key-length :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-key-length, .dkim-key-length :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-key-length, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.dot { border: 1px solid CanvasText; }
		.dkim-key-length :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']),
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-key-length :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-key-length :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
