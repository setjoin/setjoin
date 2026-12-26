<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	/** Authorized totals for one scope. Denials count attempts, lockouts and revocations reflect current state. */
	export interface TotpReplayWindowReport {
		replayDenials: number;
		driftWindowViolations: number;
		activeLockouts: number;
		revokedCredentials: number;
	}

	const groups = [
		{ title: 'attempts', fields: ['replayDenials', 'driftWindowViolations'] },
		{ title: 'current', fields: ['activeLockouts', 'revokedCredentials'] }
	] as const;

	function snapshot(report: TotpReplayWindowReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			// Only project complete, own numeric fields. Never forward the source object.
			for (const { fields } of groups) {
				if (!fields.every(key => Object.hasOwn(report, key))) return null;
			}
			const { replayDenials, driftWindowViolations, activeLockouts, revokedCredentials } = report;
			const counts = { replayDenials, driftWindowViolations, activeLockouts, revokedCredentials };
			return Object.values(counts).every(n => Number.isSafeInteger(n) && n >= 0) ? counts : null;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'TOTP replay protection', attempts: 'Blocked attempts', current: 'Current status',
		replayDenials: 'Blocked replays', driftWindowViolations: 'Outside the allowed time window',
		activeLockouts: 'Active lockouts', revokedCredentials: 'Revoked credentials',
		locked: 'TOTP lockouts are active.', clear: 'No active TOTP lockouts.',
		revoked: 'Revoked credentials stay blocked after a lockout ends.',
		unavailable: 'TOTP status is unavailable. Please try again later.',
		refresh: 'Refresh status', pending: 'Refreshing status…', requested: 'Refresh requested.',
		failed: 'Could not refresh the status. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: 'TOTP 防重放保护', attempts: '已阻止的验证尝试', current: '当前状态',
			replayDenials: '已阻止的重放次数', driftWindowViolations: '超出允许时间窗口的次数',
			activeLockouts: '当前锁定数', revokedCredentials: '已撤销的凭据数',
			locked: '当前存在 TOTP 锁定。', clear: '当前没有 TOTP 锁定。',
			revoked: '锁定结束后，已撤销的凭据仍不可使用。',
			unavailable: '暂时无法获取 TOTP 状态。请您稍后再试。',
			refresh: '刷新状态', pending: '正在刷新状态…', requested: '已请求刷新状态。',
			failed: '无法刷新状态。请您重试。'
		},
		de: {
			title: 'TOTP-Wiederholungsschutz', attempts: 'Abgewiesene Versuche', current: 'Aktueller Status',
			replayDenials: 'Blockierte Wiederholungen', driftWindowViolations: 'Außerhalb des zulässigen Zeitfensters',
			activeLockouts: 'Aktive Sperren', revokedCredentials: 'Widerrufene Anmeldedaten',
			locked: 'TOTP-Sperren sind aktiv.', clear: 'Keine aktiven TOTP-Sperren.',
			revoked: 'Widerrufene Anmeldedaten bleiben nach Ablauf einer Sperre ungültig.',
			unavailable: 'Der TOTP-Status ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope or session changes. Pass null to withdraw data and refresh. */
		report: TotpReplayWindowReport | null;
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
		view.revokedCredentials > 0 && copy.revoked,
		phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " ") : copy.unavailable);
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n || 0).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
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
			await current.run();
			if (action === current) phase = 'requested';
		} catch {
			if (action === current) phase = 'failed';
		}
	}
</script>

<section class="totp-replay" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="totp-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || view.activeLockouts > 0 || view.revokedCredentials > 0 || phase === 'failed'}>
		<span class="totp-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="totp-groups">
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
	.totp-replay {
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
	.totp-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 34ch), 1fr));
		gap: var(--space-4);
	}
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl > div { margin-block-start: var(--space-2); }
	.totp-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .totp-dot { background: var(--warning-solid); }
	.totp-spinner { display: inline-flex; }
	.totp-replay :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.totp-replay :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.totp-replay :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.totp-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.totp-replay :global(button.sj-btn[aria-disabled='true']),
		.totp-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
		}
		h2:focus, .totp-replay :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.totp-replay, .totp-replay :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.totp-replay, dt, p { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.totp-dot { border: 1px solid CanvasText; }
		.totp-replay :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.totp-replay :global(button.sj-btn[aria-disabled='true']),
		.totp-replay :global(button.sj-btn[aria-disabled='true']:hover),
		.totp-replay :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .totp-replay :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
