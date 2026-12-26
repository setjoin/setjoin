<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const counts = ['totalSelectors', 'expiringSelectors', 'revokedSelectors', 'dnsMismatches'] as const;
	const policy = ['minRsaBits', 'ed25519Bits', 'ttlSeconds', 'overlapSeconds'] as const;
	const fields = [...counts, ...policy, 'expiryWindowDays'] as const;

	/**
	 * One authorized signing scope. The server counts non-revoked selectors expiring
	 * within the given window. A DNS mismatch can affect a selector in either group.
	 */
	export type DkimSelectorExpiryReport = Readonly<Record<(typeof fields)[number], number>>;

	function snapshot(report: DkimSelectorExpiryReport | null) {
		if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
		// Project only these numbers. Never enumerate or retain extra report fields.
		const values = {} as Record<(typeof fields)[number], number>;
		for (const field of fields) {
			if (!Object.hasOwn(report, field)) return null;
			const n = report[field];
			if (!Number.isSafeInteger(n) || n < 0) return null;
			values[field] = n || 0;
		}

		// Match dkim_selector_guard's signing key, history and DNS overlap limits.
		if (values.minRsaBits < 2048 || values.minRsaBits > 8192 || values.ed25519Bits !== 256
			|| values.ttlSeconds < 1 || values.ttlSeconds > 0x7fff_ffff
			|| values.overlapSeconds < values.ttlSeconds || values.overlapSeconds > 0xffff_ffff
			|| values.expiryWindowDays < 1 || values.totalSelectors > 64
			|| values.expiringSelectors > values.totalSelectors - values.revokedSelectors
			|| values.dnsMismatches > values.totalSelectors) return null;
		return values;
	}

	const en = {
		title: 'DKIM selector expiry', policy: 'Key sizes and rotation',
		totalSelectors: 'Total selectors', expiringSelectors: 'Expiring within',
		revokedSelectors: 'Revoked selectors', dnsMismatches: 'DNS mismatches',
		minRsaBits: 'Minimum RSA key size (bits)', ed25519Bits: 'Ed25519 key size (bits)',
		ttlSeconds: 'DNS record TTL', overlapSeconds: 'Rotation overlap',
		empty: 'No selectors recorded.', clear: 'No upcoming expirations, revocations or DNS mismatches reported.',
		review: 'Please review the DNS mismatches.', rotate: 'Please rotate expiring selectors.',
		revoked: 'Revoked selectors cannot sign mail.',
		unavailable: 'DKIM selector status is unavailable.', later: 'Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'DKIM 选择器到期状态', policy: '密钥长度与轮换',
			totalSelectors: '选择器总数', expiringSelectors: '即将到期的选择器',
			revokedSelectors: '已吊销的选择器', dnsMismatches: 'DNS 记录不匹配数',
			minRsaBits: 'RSA 密钥最小长度（位）', ed25519Bits: 'Ed25519 密钥长度（位）',
			ttlSeconds: 'DNS 记录生存时间（TTL）', overlapSeconds: '轮换重叠期',
			empty: '暂无选择器记录。', clear: '未发现即将到期或已吊销的选择器，也未发现 DNS 记录不匹配。',
			review: '请您检查不匹配的 DNS 记录。', rotate: '请您轮换即将到期的选择器。',
			revoked: '已吊销的选择器无法用于邮件签名。',
			unavailable: 'DKIM 选择器状态暂不可用。', later: '请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新。',
			failed: '无法刷新状态。', retry: '请您重试。'
		},
		de: {
			title: 'Ablauf von DKIM-Selektoren', policy: 'Schlüssellängen und Rotation',
			totalSelectors: 'Selektoren insgesamt', expiringSelectors: 'Ablauf innerhalb von',
			revokedSelectors: 'Widerrufene Selektoren', dnsMismatches: 'DNS-Abweichungen',
			minRsaBits: 'RSA-Mindestlänge (Bit)', ed25519Bits: 'Ed25519-Schlüssellänge (Bit)',
			ttlSeconds: 'TTL des DNS-Eintrags', overlapSeconds: 'Überlappungszeit bei der Rotation',
			empty: 'Keine Selektoren erfasst.', clear: 'Keine bevorstehenden Abläufe, Widerrufe oder DNS-Abweichungen gemeldet.',
			review: 'Prüfen Sie die DNS-Abweichungen.', rotate: 'Ersetzen Sie auslaufende Selektoren.',
			revoked: 'Widerrufene Selektoren können keine E-Mails signieren.',
			unavailable: 'Der DKIM-Selektorstatus ist nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;

	function clean(text: string) {
		return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: DkimSelectorExpiryReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], format: formatter(localeCode()) });
	const space = $derived($locale === "zh" ? "" : " ");
	const view = $derived.by(() => {
		try {
			return snapshot(report);
		} catch {
			// A throwing property must not surface its error or leave old counts visible.
			return null;
		}
	});
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	const warnings = $derived(view ? [
		view.dnsMismatches > 0 && copy.review,
		view.expiringSelectors > 0 && copy.rotate,
		view.revokedSelectors > 0 && copy.revoked
	].filter(Boolean).join(space) : '');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable + space + copy.later;
		const summary = warnings || (view.totalSelectors ? copy.clear : copy.empty);
		const feedback = phase === 'failed' ? copy.failed + space + copy.retry : phase && copy[phase];
		return feedback ? feedback + space + summary : summary;
	});

	function formatter(code: string) {
		const number = new Intl.NumberFormat(code);
		const units = [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]] as const;
		const duration = units.map(([unit, scale]) => ({
			scale, formatter: new Intl.NumberFormat(code, { style: 'unit', unit })
		}));
		return (field: (typeof fields)[number], n: number) => {
			if (field === 'expiryWindowDays') return clean(duration[0].formatter.format(n));
			if (field === 'ttlSeconds' || field === 'overlapSeconds') {
				for (const { scale, formatter } of duration) {
					if (n % scale === 0) return clean(formatter.format(n / scale));
				}
			}
			return clean(number.format(n));
		};
	}

	$effect.pre(() => {
		// Retire feedback on replacement and move focus before the button disconnects.
		phase = undefined;
		if (!action && header?.contains(document.activeElement)) heading.focus();
	});

	async function refresh() {
		const started = action;
		if (!started || busy) return;
		phase = 'pending';
		try {
			const { run } = started;
			await run();
			if (action === started) phase = 'requested';
		} catch {
			if (action === started) phase = 'failed';
		}
	}
</script>

<section class="dkim-expiry" lang={$locale} aria-labelledby="{uid}-title">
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
		<dl>
			{#each counts as field (field)}
				<div>
					<dt>
						{#if field === 'expiringSelectors'}
							{@const horizon = copy.format('expiryWindowDays', view.expiryWindowDays)}
							{#if $locale === 'zh'}{copy.expiringSelectors}（<bdi dir="auto">{horizon}</bdi>内）
							{:else}{copy.expiringSelectors} <bdi dir="auto">{horizon}</bdi>{/if}
						{:else}{copy[field]}{/if}
					</dt>
					<dd><bdi dir="auto">{copy.format(field, view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
		<h3 id="{uid}-policy">{copy.policy}</h3>
		<dl aria-labelledby="{uid}-policy">
			{#each policy as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{copy.format(field, view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.dkim-expiry {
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
		grid-template-columns: repeat(auto-fit, minmax(min(20ch, 100%), 1fr));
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
	.dkim-expiry :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.dkim-expiry :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.dkim-expiry :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.dkim-expiry :global(button.sj-btn) { border-color: var(--text-caption); }
		.dkim-expiry :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']),
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .dkim-expiry :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.dkim-expiry, .dkim-expiry :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.dkim-expiry, p, dt { color: CanvasText; }
		h3 { border-color: ButtonBorder; }
		.dot { border: 1px solid CanvasText; }
		.dkim-expiry :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']),
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']:hover),
		.dkim-expiry :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .dkim-expiry :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
