<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedMatches', 'mismatchDenials', 'fatigueCapBlocks', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Only aggregate counts for one authorized scope. No challenge or account details. */
	export type MfaPushNumberMatchReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaPushNumberMatchReport | null) {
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
		title: 'MFA push number matching',
		verifiedMatches: 'Verified matches',
		mismatchDenials: 'Denials for mismatched numbers',
		fatigueCapBlocks: 'Pushes blocked by the fatigue limit',
		compromisedUserLatches: 'Compromised accounts with push blocked',
		mismatch: 'Requests with mismatched numbers were denied.',
		fatigue: 'The push limit blocked repeated prompts.',
		compromised: 'Push approvals remain blocked for compromised accounts.',
		clear: 'No mismatches or blocks reported.',
		empty: 'No push number matching activity reported.',
		unavailable: 'Push number matching counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '多因素认证推送数字匹配',
			verifiedMatches: '数字匹配成功次数',
			mismatchDenials: '因数字不匹配而拒绝的次数',
			fatigueCapBlocks: '因防疲劳上限而拦截的推送次数',
			compromisedUserLatches: '推送确认已停用的受侵账户数',
			mismatch: '已拒绝数字不匹配的请求。',
			fatigue: '推送次数已达上限，已拦截重复提示。',
			compromised: '受侵账户仍无法通过推送确认登录。',
			clear: '未发现数字不匹配或拦截记录。',
			empty: '暂无推送数字匹配记录。',
			unavailable: '暂时无法获取推送数字匹配统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Zahlenabgleich bei MFA-Push-Anfragen',
			verifiedMatches: 'Bestätigte Übereinstimmungen',
			mismatchDenials: 'Ablehnungen wegen abweichender Zahlen',
			fatigueCapBlocks: 'Durch das Push-Limit blockierte Anfragen',
			compromisedUserLatches: 'Kompromittierte Konten mit Push-Sperre',
			mismatch: 'Anfragen mit abweichenden Zahlen wurden abgelehnt.',
			fatigue: 'Das Push-Limit hat wiederholte Anfragen blockiert.',
			compromised: 'Für kompromittierte Konten bleiben Push-Freigaben gesperrt.',
			clear: 'Keine Abweichungen oder Sperren gemeldet.',
			empty: 'Keine Aktivität beim Zahlenabgleich gemeldet.',
			unavailable: 'Die Statistik zum Zahlenabgleich ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: MfaPushNumberMatchReport | null;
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
	const critical = $derived(!!counts?.compromisedUserLatches);
	const warning = $derived(!counts || !!counts.mismatchDenials || !!counts.fatigueCapBlocks || phase === 'failed');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const parts: string[] = [];
		if (critical) parts.push(copy.compromised);
		if (counts.mismatchDenials) parts.push(copy.mismatch);
		if (counts.fatigueCapBlocks) parts.push(copy.fatigue);
		if (!parts.length) parts.push(counts.verifiedMatches ? copy.clear : copy.empty);
		if (phase) parts.push(copy[phase]);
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

<section class="mfa-push-number-match" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning class:critical>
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
	.mfa-push-number-match {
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
	.warning, .critical { color: var(--text-primary); font-weight: var(--weight-medium); }
	.warning .dot { background: var(--warning-solid); }
	.critical .dot { background: var(--danger-solid); }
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
	.mfa-push-number-match :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
		box-shadow: none;
	}
	.mfa-push-number-match :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-push-number-match :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']),
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-push-number-match :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-push-number-match, .mfa-push-number-match :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-push-number-match, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-push-number-match :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']),
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-push-number-match :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-push-number-match :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
