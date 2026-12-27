<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'bands', fields: ['exhaustedAccounts', 'oneRemaining', 'twoToFourRemaining', 'fiveOrMoreRemaining'] },
		{ title: 'activity', fields: ['activeLockouts', 'replayDenials', 'latchedRegenerations'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** Disjoint account bands for one authorized scope. The server retains regeneration
	 * events independently of current balances and lockouts. */
	export type BackupCodeStatusReport = Readonly<Record<Field, number>>;

	function snapshot(report: BackupCodeStatusReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Read only the allowed totals, once each. Never enumerate the source.
			const counts = {} as Record<Field, number>;
			for (const { fields } of groups) {
				for (const field of fields) {
					if (!Object.hasOwn(report, field)) return null;
					const n = report[field];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[field] = n || 0;
				}
			}
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'MFA backup codes',
		bands: 'Accounts by codes remaining',
		exhaustedAccounts: '0 codes left (exhausted)', oneRemaining: '1 code left',
		twoToFourRemaining: '2–4 codes left', fiveOrMoreRemaining: '5 or more codes left',
		activity: 'Lockouts and events',
		activeLockouts: 'Active lockouts', replayDenials: 'Blocked replays',
		latchedRegenerations: 'Recorded regenerations',
		locked: 'Backup code lockouts are active.', clear: 'No active backup code lockouts.',
		exhausted: 'Some accounts have no backup codes left.',
		unavailable: 'Backup code status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '多因素认证备用码',
			bands: '按剩余备用码数量统计的账户数',
			exhaustedAccounts: '已用完（剩余 0 个）', oneRemaining: '剩余 1 个',
			twoToFourRemaining: '剩余 2–4 个', fiveOrMoreRemaining: '剩余 5 个及以上',
			activity: '锁定和事件',
			activeLockouts: '当前锁定数', replayDenials: '已阻止的重放次数',
			latchedRegenerations: '已记录的重新生成次数',
			locked: '当前有账户的备用码验证已锁定。', clear: '当前没有账户的备用码验证被锁定。',
			exhausted: '部分账户的备用码已用完。',
			unavailable: '暂时无法获取备用码状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新状态。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'MFA-Ersatzcodes',
			bands: 'Konten nach verbleibenden Ersatzcodes',
			exhaustedAccounts: '0 übrig (aufgebraucht)', oneRemaining: '1 übrig',
			twoToFourRemaining: '2–4 übrig', fiveOrMoreRemaining: '5 oder mehr übrig',
			activity: 'Sperren und Ereignisse',
			activeLockouts: 'Aktive Sperren', replayDenials: 'Blockierte Wiederholungen',
			latchedRegenerations: 'Erfasste Neugenerierungen',
			locked: 'Es bestehen Sperren für Ersatzcodes.', clear: 'Keine aktiven Sperren für Ersatzcodes.',
			exhausted: 'Bei einigen Konten sind alle Ersatzcodes aufgebraucht.',
			unavailable: 'Der Status der Ersatzcodes ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Status aktualisieren', pending: 'Status wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Status konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws both the counts and the action. */
		report: BackupCodeStatusReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived(view ? [
		view.activeLockouts ? copy.locked : copy.clear,
		view.exhaustedAccounts > 0 && copy.exhausted,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback with its report or handler, before removing a focused control.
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

<section class="backup-codes" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="backup-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || view.activeLockouts > 0 || view.exhaustedAccounts > 0 || phase === 'failed'}>
		<span class="backup-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="backup-groups">
			{#each groups as group (group.title)}
				<div>
					<h3 id="{uid}-{group.title}">{copy[group.title]}</h3>
					<dl aria-labelledby="{uid}-{group.title}">
						{#each group.fields as key (key)}
							<div>
								<dt>{copy[key]}</dt>
								<dd><bdi dir="auto">{format(view[key])}</bdi></dd>
							</div>
						{/each}
					</dl>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.backup-codes {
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
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3, dd { font-size: var(--text-md); font-weight: var(--weight-semibold); }
	dt, p { color: var(--text-secondary); }
	dd { font-variant-numeric: tabular-nums; }
	.backup-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
		gap: var(--space-4);
	}
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl > div { margin-block-start: var(--space-2); }
	.backup-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .backup-dot { background: var(--warning-solid); }
	.backup-spinner { display: inline-flex; }
	.backup-codes :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}
	.backup-codes :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.backup-codes :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.backup-codes :global(button.sj-btn[aria-disabled='true']),
		.backup-codes :global(button.sj-btn[aria-disabled='true']:hover),
		.backup-codes :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .backup-codes :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.backup-codes, .backup-codes :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.backup-codes, dt, p { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.backup-dot { border: 1px solid CanvasText; }
		.backup-codes :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.backup-codes :global(button.sj-btn[aria-disabled='true']),
		.backup-codes :global(button.sj-btn[aria-disabled='true']:hover),
		.backup-codes :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .backup-codes :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
