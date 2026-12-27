<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = [
		'admittedAttempts', 'bucketThrottles', 'ipLockoutTriggers', 'accountLockoutTriggers', 'expiredBucketReclaims'
	] as const;
	type Metric = (typeof metrics)[number];

	/** Event counts for one authorized reporting window. Admission precedes credential verification. */
	export type AuthRateBucketReport = Readonly<Record<Metric, number>>;

	function snapshot(report: AuthRateBucketReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// A getter can remove a later field. Check ownership immediately before each read.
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
		title: 'SMTP AUTH rate limits',
		admittedAttempts: { label: 'Attempts admitted for verification', warning: '' },
		bucketThrottles: {
			label: 'Attempts throttled by rate buckets', warning: 'The rate limit throttled sign-in attempts.'
		},
		ipLockoutTriggers: { label: 'IP lockouts triggered', warning: 'IP lockouts were triggered.' },
		accountLockoutTriggers: { label: 'Account lockouts triggered', warning: 'Account lockouts were triggered.' },
		expiredBucketReclaims: { label: 'Expired buckets reclaimed', warning: '' },
		quiet: 'No throttling or lockouts reported.',
		unavailable: 'SMTP AUTH rate limit counts are unavailable.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts.',
		retry: 'Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: 'SMTP AUTH 速率限制',
			admittedAttempts: { label: '获准进入验证环节的登录尝试次数', warning: '' },
			bucketThrottles: { label: '被限流的登录尝试次数', warning: '部分登录尝试已被限流。' },
			ipLockoutTriggers: { label: '触发 IP 锁定的次数', warning: '已触发 IP 锁定。' },
			accountLockoutTriggers: { label: '触发账户锁定的次数', warning: '已触发账户锁定。' },
			expiredBucketReclaims: { label: '已回收的过期限流桶数', warning: '' },
			quiet: '未报告限流或锁定事件。',
			unavailable: '暂时无法获取 SMTP AUTH 限流统计数据。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。',
			retry: '请您稍后再试。'
		},
		de: {
			title: 'Ratenbegrenzung für SMTP AUTH',
			admittedAttempts: { label: 'Zur Prüfung zugelassene Anmeldeversuche', warning: '' },
			bucketThrottles: {
				label: 'Durch das Ratenlimit gedrosselte Anmeldeversuche',
				warning: 'Das Ratenlimit hat Anmeldeversuche gedrosselt.'
			},
			ipLockoutTriggers: { label: 'Ausgelöste IP-Sperren', warning: 'IP-Sperren wurden ausgelöst.' },
			accountLockoutTriggers: { label: 'Ausgelöste Kontosperren', warning: 'Kontosperren wurden ausgelöst.' },
			expiredBucketReclaims: { label: 'Freigegebene abgelaufene Buckets', warning: '' },
			quiet: 'Keine Drosselungen oder Sperren gemeldet.',
			unavailable: 'Die Statistiken zur Ratenbegrenzung für SMTP AUTH sind nicht verfügbar.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden.',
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
		report: AuthRateBucketReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const warnings = $derived(view?.filter(row => row.count > 0)
		.map(row => copy[row.key].warning).filter(Boolean) ?? []);
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const separator = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + separator + copy.retry;
		return [
			warnings.join(separator) || copy.quiet,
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

<section class="auth-rate-bucket" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={!view || warnings.length > 0 || phase === 'failed'}
			aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<dl>
			{#each view as { key, count } (key)}
				<div>
					<dt>{copy[key].label}</dt>
					<dd><bdi dir="auto">{format(count)}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.auth-rate-bucket {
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
	.auth-rate-bucket :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.auth-rate-bucket :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.auth-rate-bucket :global(button.sj-btn) { border-color: var(--text-caption); }
		.auth-rate-bucket :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']),
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']:hover),
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .auth-rate-bucket :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.auth-rate-bucket, .auth-rate-bucket :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.auth-rate-bucket, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.auth-rate-bucket :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']),
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']:hover),
		.auth-rate-bucket :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .auth-rate-bucket :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
