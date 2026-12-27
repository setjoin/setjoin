<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'burnedCodes', 'replayRefusalBlocks', 'regenRevocations', 'compromisedUserLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate single-use recovery-code counts for one authorized scope. */
	export type MfaRecoveryCodeCapReport = Readonly<Record<Field, number>>;

	function snapshot(report: MfaRecoveryCodeCapReport | null) {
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
		title: 'MFA recovery codes',
		scope: 'Each recovery code can be used only once.',
		burnedCodes: 'Codes used',
		replayRefusalBlocks: 'Blocked reuse attempts',
		regenRevocations: 'Codes revoked on regeneration',
		compromisedUserLatches: 'Compromised accounts with blocked codes',
		replay: 'Attempts to reuse recovery codes were blocked.',
		revoked: 'Generating new codes revoked previous codes.',
		compromised: 'Recovery codes remain blocked for compromised accounts.',
		clear: 'No blocked attempts, revocations or ongoing restrictions reported.',
		empty: 'No recovery code activity reported.',
		unavailable: 'Recovery code counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '多因素认证恢复码',
			scope: '每个恢复码只能使用一次。',
			burnedCodes: '已使用的恢复码数',
			replayRefusalBlocks: '重复使用被拦截的次数',
			regenRevocations: '重新生成时撤销的恢复码数',
			compromisedUserLatches: '恢复码被禁用的失陷账户数',
			replay: '已拦截重复使用恢复码的尝试。',
			revoked: '重新生成恢复码后，旧恢复码已被撤销。',
			compromised: '失陷账户的恢复码仍处于禁用状态。',
			clear: '未报告重复使用、撤销或账户恢复码禁用事件。',
			empty: '暂无恢复码活动记录。',
			unavailable: '暂时无法获取恢复码统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'MFA-Wiederherstellungscodes',
			scope: 'Jeder Wiederherstellungscode kann nur einmal verwendet werden.',
			burnedCodes: 'Verwendete Codes',
			replayRefusalBlocks: 'Blockierte Mehrfachnutzungen',
			regenRevocations: 'Bei der Neuerstellung widerrufene Codes',
			compromisedUserLatches: 'Kompromittierte Konten mit gesperrten Codes',
			replay: 'Versuche, Codes erneut zu verwenden, wurden blockiert.',
			revoked: 'Beim Erstellen neuer Codes wurden die bisherigen widerrufen.',
			compromised: 'Für kompromittierte Konten bleiben Wiederherstellungscodes gesperrt.',
			clear: 'Keine Mehrfachnutzungen, Widerrufe oder Sperren gemeldet.',
			empty: 'Keine Aktivität mit Wiederherstellungscodes gemeldet.',
			unavailable: 'Die Statistik zu Wiederherstellungscodes ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		report: MfaRecoveryCodeCapReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	// A replaced report or callback gets its own state, even if the previous request is pending.
	class Refresh {
		phase = $state<'pending' | 'requested' | 'failed'>();
		readonly run: () => void | Promise<void>;

		constructor(run: () => void | Promise<void>) {
			this.run = run;
		}
	}
	const action = $derived.by(() => {
		if (!counts) return null;
		const run = onRefresh;
		return typeof run === 'function' ? new Refresh(run) : null;
	});
	const phase = $derived(action?.phase);
	const busy = $derived(phase === 'pending');
	const warnings = $derived.by(() => {
		if (!counts) return [copy.unavailable];
		const notices: string[] = [];
		if (counts.replayRefusalBlocks) notices.push(copy.replay);
		if (counts.regenRevocations) notices.push(copy.revoked);
		if (counts.compromisedUserLatches) notices.push(copy.compromised);
		return notices;
	});
	const status = $derived.by(() => {
		const parts = warnings.length ? [...warnings] : [counts?.burnedCodes ? copy.clear : copy.empty];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Move focus while the disappearing button is still connected.
		if (!action && header?.contains(document.activeElement)) heading.focus();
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

<section class="mfa-recovery-code" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<div>
			<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
			<p>{copy.scope}</p>
		</div>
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
	.mfa-recovery-code {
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
	.mfa-recovery-code :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.mfa-recovery-code :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.mfa-recovery-code :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']),
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .mfa-recovery-code :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mfa-recovery-code, .mfa-recovery-code :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mfa-recovery-code, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.mfa-recovery-code :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']),
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']:hover),
		.mfa-recovery-code :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .mfa-recovery-code :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
