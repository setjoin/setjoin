<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'screenedChecks', 'breachBlockedPasswords', 'outageFailClosedDenials', 'disabledTenantLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate screening events and disabled tenants for one authorized scope. */
	export type PasswordHibpKAnonReport = Readonly<Record<Field, number>>;

	function snapshot(report: PasswordHibpKAnonReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;

			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// A getter can remove a later field. Check ownership immediately before each read.
				if (!Object.hasOwn(report, field)) return null;
				const n = report[field];
				if (!Number.isSafeInteger(n) || n < 0) return null;
				counts[field] = n || 0;
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'HIBP password screening (k-anonymity)',
		screenedChecks: 'Password checks performed',
		breachBlockedPasswords: 'Breached passwords blocked',
		outageFailClosedDenials: 'Requests denied during outages',
		disabledTenantLatches: 'Tenants that remain disabled',
		breach: 'Passwords found in breach data were blocked.',
		outage: 'Requests were denied when screening was unavailable.',
		disabled: 'Some tenants remain disabled.',
		clear: 'No blocked passwords, outage denials or disabled tenants reported.',
		empty: 'No screening activity or disabled tenants reported.',
		unavailable: 'Screening counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'HIBP 密码筛查（k 匿名）',
			screenedChecks: '密码检查次数',
			breachBlockedPasswords: '已拦截的泄露密码数',
			outageFailClosedDenials: '因服务中断而被拒绝的请求数',
			disabledTenantLatches: '仍处于停用状态的租户数',
			breach: '已拦截出现在泄露数据中的密码。',
			outage: '筛查服务不可用时，系统已拒绝相关请求。',
			disabled: '部分租户仍处于停用状态。',
			clear: '未报告密码拦截、因服务中断而拒绝请求或租户停用的情况。',
			empty: '暂无密码筛查或租户停用记录。',
			unavailable: '暂时无法获取筛查统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'HIBP-Passwortprüfung (k-Anonymität)',
			screenedChecks: 'Durchgeführte Passwortprüfungen',
			breachBlockedPasswords: 'Blockierte kompromittierte Passwörter',
			outageFailClosedDenials: 'Bei Ausfällen abgelehnte Anfragen',
			disabledTenantLatches: 'Weiterhin deaktivierte Mandanten',
			breach: 'Passwörter aus bekannten Datenlecks wurden blockiert.',
			outage: 'Bei Ausfällen der Passwortprüfung wurden Anfragen abgelehnt.',
			disabled: 'Einige Mandanten bleiben deaktiviert.',
			clear: 'Keine blockierten Passwörter, ausfallbedingten Ablehnungen oder deaktivierten Mandanten gemeldet.',
			empty: 'Keine Passwortprüfungen oder deaktivierten Mandanten gemeldet.',
			unavailable: 'Die Prüfstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: PasswordHibpKAnonReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? { run } : null;
	});
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!counts) return [copy.unavailable];
		const notices: string[] = [];
		if (counts.breachBlockedPasswords) notices.push(copy.breach);
		if (counts.outageFailClosedDenials) notices.push(copy.outage);
		if (counts.disabledTenantLatches) notices.push(copy.disabled);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.screenedChecks ? copy.clear : copy.empty];
		if (phase && counts) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\p{Zs}\p{Variation_Selector}\u115f\u1160\u3164\uffa0]/gu, '');
	}

	$effect.pre(() => {
		// Retire feedback on report or handler replacement, before a focused button disappears.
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

<section class="password-hibp" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={warnings.length > 0 || phase === 'failed'}>
		<span class="dot" aria-hidden="true"></span>{status}
	</p>
	{#if counts}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(counts[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.password-hibp {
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
	h2, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	p, dt { color: var(--text-secondary); }
	.spinner { display: inline-flex; }
	.dot {
		display: inline-block;
		vertical-align: middle;
		width: var(--space-2);
		height: var(--space-2);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 19ch), 1fr));
		gap: var(--space-3);
		padding-block-start: var(--space-3);
		border-block-start: 1px solid var(--border-default);
	}
	dl div { display: grid; min-width: 0; align-content: space-between; gap: var(--space-1); }
	dd {
		font-variant-numeric: tabular-nums;
		font-weight: var(--weight-semibold);
		font-size: var(--text-xl);
	}
	.password-hibp :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
		box-shadow: none;
	}
	.password-hibp :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.password-hibp :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.password-hibp :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.password-hibp :global(button.sj-btn[aria-disabled='true']),
		.password-hibp :global(button.sj-btn[aria-disabled='true']:hover),
		.password-hibp :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .password-hibp :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.password-hibp, .password-hibp :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.password-hibp, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.password-hibp :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.password-hibp :global(button.sj-btn[aria-disabled='true']),
		.password-hibp :global(button.sj-btn[aria-disabled='true']:hover),
		.password-hibp :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .password-hibp :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
