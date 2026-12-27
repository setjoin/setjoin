<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const metrics = ['trackedSubnets', 'tarpitChallenges', 'lockoutCapShields', 'expiredWindowReclaims'] as const;
	type Metric = (typeof metrics)[number];

	/** Current subnet count and guard events for one authorized reporting window. */
	export type PasswordSpraySubnetReport = Readonly<Record<Metric, number>>;

	function snapshot(report: PasswordSpraySubnetReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const rows: { key: Metric; count: number }[] = [];
			for (const key of metrics) {
				// An earlier getter can remove a later own field. Never fall back to the prototype.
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
		title: 'Password spray protection by subnet',
		trackedSubnets: 'Tracked subnets',
		tarpitChallenges: 'Tarpit challenges',
		lockoutCapShields: 'Lockout-cap shields',
		expiredWindowReclaims: 'Expired windows reclaimed',
		challenged: 'The guard issued tarpit challenges.',
		shielded: 'The lockout cap prevented additional lockouts.',
		quiet: 'No tarpit challenges or lockout-cap shields reported.',
		unavailable: 'Password spray counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again later.'
	};
	const messages = {
		en,
		zh: {
			title: '按子网防范密码喷洒攻击',
			trackedSubnets: '正在跟踪的子网数',
			tarpitChallenges: '延迟验证挑战次数',
			lockoutCapShields: '锁定上限保护触发次数',
			expiredWindowReclaims: '已回收的过期时间窗口数',
			challenged: '防护系统已发起延迟验证挑战。',
			shielded: '达到锁定上限后，系统已阻止进一步锁定。',
			quiet: '未报告延迟验证挑战或锁定上限保护事件。',
			unavailable: '暂时无法获取密码喷洒防护统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计数据…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您稍后再试。'
		},
		de: {
			title: 'Schutz vor Passwort-Spraying nach Subnetz',
			trackedSubnets: 'Überwachte Subnetze',
			tarpitChallenges: 'Tarpit-Prüfungen',
			lockoutCapShields: 'Durch das Sperrlimit verhinderte Sperren',
			expiredWindowReclaims: 'Freigegebene abgelaufene Zeitfenster',
			challenged: 'Das System hat Tarpit-Prüfungen ausgelöst.',
			shielded: 'Das Sperrlimit hat weitere Sperren verhindert.',
			quiet: 'Keine Tarpit-Prüfungen oder durch das Sperrlimit verhinderten Sperren gemeldet.',
			unavailable: 'Die Statistik zum Passwort-Spraying ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren',
			pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es später erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope changes. Null withdraws both the counts and the action. */
		report: PasswordSpraySubnetReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');

	// Tracking and window reclamation alone are routine bookkeeping.
	const findings = $derived.by(() => {
		const notes: string[] = [];
		for (const { key, count } of view ?? []) {
			if (count && key === 'tarpitChallenges') notes.push(copy.challenged);
			if (count && key === 'lockoutCapShields') notes.push(copy.shielded);
		}
		return notes;
	});
	const warning = $derived(!view || findings.length > 0 || phase === 'failed');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const separator = $locale === "zh" ? "" : " ";
		return [findings.join(separator) || copy.quiet, phase && copy[phase]].filter(Boolean).join(separator);
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	$effect.pre(() => {
		// Retire feedback with its report or callback before a focused button disappears.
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

<section class="password-spray" lang={$locale} aria-labelledby="{uid}-title">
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
		<span class="status-dot" class:warning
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
	.password-spray {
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
	.password-spray :global(button.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		box-shadow: none;
	}
	.password-spray :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.password-spray :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.password-spray :global(button.sj-btn) { border-color: var(--text-caption); }
		.password-spray :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.password-spray :global(button.sj-btn[aria-disabled='true']),
		.password-spray :global(button.sj-btn[aria-disabled='true']:hover),
		.password-spray :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .password-spray :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.password-spray, .password-spray :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.password-spray, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.status-dot { border: 1px solid CanvasText; }
		.password-spray :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.password-spray :global(button.sj-btn[aria-disabled='true']),
		.password-spray :global(button.sj-btn[aria-disabled='true']:hover),
		.password-spray :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .password-spray :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
