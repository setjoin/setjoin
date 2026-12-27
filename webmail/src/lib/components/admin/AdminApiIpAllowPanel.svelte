<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['admittedCalls', 'nonCanonicalDenials', 'broadCidrRefusals', 'selfLockoutShields'] as const;
	type Metric = (typeof metrics)[number];

	/** Authorized event counts for one reporting window. */
	export type AdminApiIpAllowReport = Readonly<Record<Metric, number>>;

	function snapshot(report: AdminApiIpAllowReport | null): AdminApiIpAllowReport | null {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Metric, number> = Object.create(null);
			for (const key of metrics) {
				// A getter can delete a later counter and expose an inherited value.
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
		title: 'Admin API CIDR allowlist',
		admittedCalls: 'Admitted calls',
		nonCanonicalDenials: 'Non-canonical entries denied',
		broadCidrRefusals: 'Overly broad CIDR ranges refused',
		selfLockoutShields: 'Self-lockouts prevented',
		nonCanonical: 'The allowlist rejected non-canonical entries.',
		broad: 'The allowlist rejected CIDR ranges that were too broad.',
		lockout: 'The guard prevented administrators from locking themselves out.',
		quiet: 'No rejections or self-lockout risks reported.',
		unavailable: 'Allowlist counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '管理 API 的 CIDR 允许列表',
			admittedCalls: '获准的调用次数',
			nonCanonicalDenials: '因格式不规范而被拒绝的条目数',
			broadCidrRefusals: '因范围过大而被拒绝的 CIDR 网段数',
			selfLockoutShields: '防止管理员自锁的次数',
			nonCanonical: '允许列表已拒绝格式不规范的条目。',
			broad: '允许列表已拒绝范围过大的 CIDR 网段。',
			lockout: '系统已阻止会导致管理员失去自身访问权限的更改。',
			quiet: '暂无拒绝或防止管理员自锁的记录。',
			unavailable: '暂时无法获取允许列表统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'CIDR-Zulassungsliste für die Admin-API',
			admittedCalls: 'Zugelassene Aufrufe',
			nonCanonicalDenials: 'Abgelehnte nicht kanonische Einträge',
			broadCidrRefusals: 'Abgelehnte zu große CIDR-Bereiche',
			selfLockoutShields: 'Verhinderte Selbstaussperrungen',
			nonCanonical: 'Die Zulassungsliste hat nicht kanonische Einträge abgelehnt.',
			broad: 'Die Zulassungsliste hat zu große CIDR-Bereiche abgelehnt.',
			lockout: 'Der Schutz hat verhindert, dass sich Administratoren selbst aussperren.',
			quiet: 'Keine Ablehnungen oder drohenden Selbstaussperrungen gemeldet.',
			unavailable: 'Die Statistik zur Zulassungsliste ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type Refresh = () => void | Promise<void>;
	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: AdminApiIpAllowReport | null;
		onRefresh?: Refresh;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));

	// Each report and callback pair owns its feedback, even if an old request settles later.
	class RefreshAction {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: Refresh;
		constructor(run: Refresh) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new RefreshAction(run) : null;
	});
	const busy = $derived(action?.phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return { text: copy.unavailable, warning: true };
		const lines: string[] = [];
		if (counts.nonCanonicalDenials) lines.push(copy.nonCanonical);
		if (counts.broadCidrRefusals) lines.push(copy.broad);
		if (counts.selfLockoutShields) lines.push(copy.lockout);
		const phase = action?.phase;
		const warning = lines.length > 0 || phase === 'failed';
		if (!lines.length) lines.push(copy.quiet);
		if (phase) lines.push(copy[phase]);
		return { text: lines.join($locale === "zh" ? "" : " "), warning };
	});

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		if (!action && header?.querySelector('button') === document.activeElement) heading.focus();
	});

	async function refresh() {
		const current = action;
		if (!current || current.phase === 'pending') return;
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

<section class="admin-api-ip-allow" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning={status.warning}
			aria-hidden="true"></span>{status.text}
	</p>
	{#if counts}
		<dl>
			{#each metrics as key (key)}
				<div>
					<dt>{copy[key]}</dt>
					<dd><bdi dir="auto">{format(counts[key])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.admin-api-ip-allow {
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
	.admin-api-ip-allow :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		box-shadow: none;
	}
	.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.admin-api-ip-allow :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.admin-api-ip-allow :global(button.sj-btn) { border-color: var(--text-caption); }
		.admin-api-ip-allow :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']),
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .admin-api-ip-allow :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.admin-api-ip-allow, .admin-api-ip-allow :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.admin-api-ip-allow, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.admin-api-ip-allow :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']),
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']:hover),
		.admin-api-ip-allow :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .admin-api-ip-allow :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
