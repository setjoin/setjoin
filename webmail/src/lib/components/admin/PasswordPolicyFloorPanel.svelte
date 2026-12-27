<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'current', fields: ['compliantPolicies', 'belowFloorPolicies', 'breachCheckGaps'] },
		{ title: 'blocked', fields: ['rejectedWeakenAttempts', 'lockoutDisableDenials'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** Authorized totals for one scope. Breach checks cover the same policies as the floor assessment. */
	export type PasswordPolicyFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: PasswordPolicyFloorReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts = {} as Record<Field, number>;
			for (const { fields } of groups) {
				for (const field of fields) {
					// An earlier getter can remove a later field and expose an inherited value.
					if (!Object.hasOwn(report, field)) return null;
					const n = report[field];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					counts[field] = n || 0;
				}
			}
			const assessed = counts.compliantPolicies + counts.belowFloorPolicies;
			if (!Number.isSafeInteger(assessed) || counts.breachCheckGaps > assessed) return null;
			return counts;
		} catch {
			return null;
		}
	}

	const en = {
		title: 'Password policy minimums', current: 'Current policies', blocked: 'Blocked changes',
		compliantPolicies: 'Meet the minimum requirements', belowFloorPolicies: 'Below the minimum requirements',
		breachCheckGaps: 'Missing breached password checks',
		rejectedWeakenAttempts: 'Attempts to weaken password requirements',
		lockoutDisableDenials: 'Attempts to disable account lockout',
		empty: 'No policies were assessed.', clear: 'All assessed policies meet the minimum requirements.',
		below: 'Some policies fall below the minimum requirements.',
		gaps: 'Some policies do not enforce checks for breached passwords.',
		unavailable: 'The password policy report is unavailable.', later: 'Please try again later.',
		refresh: 'Refresh report', pending: 'Refreshing report…', requested: 'Refresh requested.',
		failed: 'Could not refresh the report.', retry: 'Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '密码策略最低要求', current: '当前策略', blocked: '已阻止的更改',
			compliantPolicies: '符合最低要求的策略数', belowFloorPolicies: '低于最低要求的策略数',
			breachCheckGaps: '未强制检查密码是否泄露的策略数',
			rejectedWeakenAttempts: '尝试降低密码要求的次数', lockoutDisableDenials: '尝试停用账户锁定的次数',
			empty: '尚未评估任何策略。', clear: '所有已评估的策略均符合最低要求。',
			below: '部分策略低于最低要求。', gaps: '部分策略未强制检查密码是否泄露。',
			unavailable: '密码策略报告暂不可用。', later: '请您稍后再试。',
			refresh: '刷新报告', pending: '正在刷新报告…', requested: '已请求刷新报告。',
			failed: '无法刷新报告。', retry: '请您重试。'
		},
		de: {
			title: 'Mindestanforderungen für Passwortrichtlinien', current: 'Aktuelle Richtlinien',
			blocked: 'Blockierte Änderungen', compliantPolicies: 'Erfüllen die Mindestanforderungen',
			belowFloorPolicies: 'Unterschreiten die Mindestanforderungen',
			breachCheckGaps: 'Ohne verpflichtende Prüfung auf kompromittierte Passwörter',
			rejectedWeakenAttempts: 'Versuche, die Passwortanforderungen zu senken',
			lockoutDisableDenials: 'Versuche, die Kontosperre zu deaktivieren',
			empty: 'Keine Richtlinien wurden geprüft.', clear: 'Alle geprüften Richtlinien erfüllen die Mindestanforderungen.',
			below: 'Einige Richtlinien unterschreiten die Mindestanforderungen.',
			gaps: 'Einige Richtlinien schreiben keine Prüfung auf kompromittierte Passwörter vor.',
			unavailable: 'Der Bericht zu Passwortrichtlinien ist nicht verfügbar.', later: 'Versuchen Sie es später erneut.',
			refresh: 'Bericht aktualisieren', pending: 'Bericht wird aktualisiert…', requested: 'Aktualisierung angefordert.',
			failed: 'Der Bericht konnte nicht aktualisiert werden.', retry: 'Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope or session changes. Null withdraws the report and its action. */
		report: PasswordPolicyFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		const space = $locale === "zh" ? "" : " ";
		if (!view) return copy.unavailable + space + copy.later;
		const messages = [];
		if (view.belowFloorPolicies) messages.push(copy.below);
		if (view.breachCheckGaps) messages.push(copy.gaps);
		if (!messages.length) messages.push(view.compliantPolicies ? copy.clear : copy.empty);
		if (phase) messages.push(copy[phase]);
		if (phase === 'failed') messages.push(copy.retry);
		return messages.join(space);
	});
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// Retire feedback with its report or handler before removing a focused control.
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
			if (current === action) phase = 'requested';
		} catch {
			if (current === action) phase = 'failed';
		}
	}
</script>

<section class="password-floor" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-busy={busy} aria-disabled={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="floor-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true"
		class:warning={!view || view.belowFloorPolicies > 0 || view.breachCheckGaps > 0 || phase === 'failed'}>
		<span class="floor-dot" aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="floor-groups">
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
	.password-floor {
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
	.floor-groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 38ch), 1fr));
		gap: var(--space-4);
	}
	h3 {
		border-block-start: 1px solid var(--border-default);
		padding-block-start: var(--space-3);
	}
	dl > div { margin-block-start: var(--space-2); }
	.floor-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.warning .floor-dot { background: var(--warning-solid); }
	.floor-spinner { display: inline-flex; }
	.password-floor :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.password-floor :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.password-floor :global(button.sj-btn) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.password-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: var(--border-active);
		}
		.password-floor :global(button.sj-btn[aria-disabled='true']),
		.password-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.password-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .password-floor :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.password-floor, .password-floor :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.password-floor, dt, p { color: CanvasText; }
		h3 { border-color: CanvasText; }
		.floor-dot { border: 1px solid CanvasText; }
		.password-floor :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.password-floor :global(button.sj-btn[aria-disabled='true']),
		.password-floor :global(button.sj-btn[aria-disabled='true']:hover),
		.password-floor :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .password-floor :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
