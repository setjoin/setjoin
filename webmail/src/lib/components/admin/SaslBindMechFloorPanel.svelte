<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const groups = [
		{ title: 'weak', fields: ['digestMd5Denials', 'cramMd5Denials', 'ntlmDenials', 'loginDenials'] },
		{ title: 'other', fields: ['cleartextPlainBlocks', 'anonymousBindRefusals', 'downgradeRejections'] }
	] as const;
	type Field = (typeof groups)[number]['fields'][number];

	/** Independent counts for one authorized reporting window. No per-bind data. */
	export type SaslBindMechFloorReport = Readonly<Record<Field, number>>;

	function snapshot(report: SaslBindMechFloorReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const sections = [];
			let blocked = false;
			for (const { title, fields } of groups) {
				const rows = [];
				for (const key of fields) {
					// A getter can remove a later field. Check ownership immediately before each read.
					if (!Object.hasOwn(report, key)) return null;
					const n = report[key];
					if (!Number.isSafeInteger(n) || n < 0) return null;
					rows.push({ key, count: n || 0 });
					blocked ||= n > 0;
				}
				sections.push({ title, rows });
			}
			return { sections, blocked };
		} catch {
			return null;
		}
	}

	const mechanisms = {
		digestMd5Denials: 'DIGEST-MD5', cramMd5Denials: 'CRAM-MD5',
		ntlmDenials: 'NTLM', loginDenials: 'LOGIN'
	};
	const en = {
		...mechanisms,
		title: 'LDAP SASL bind rejections',
		weak: 'Weak mechanisms denied', other: 'Other bind rejections',
		cleartextPlainBlocks: 'PLAIN over a cleartext connection',
		anonymousBindRefusals: 'Anonymous binds',
		downgradeRejections: 'Downgrade attempts',
		blocked: 'Some bind attempts were blocked.', clear: 'No blocked bind attempts reported.',
		unavailable: 'Bind counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			...mechanisms,
			title: 'LDAP SASL 绑定拒绝统计',
			weak: '被拒绝的弱认证机制', other: '其他绑定拒绝原因',
			cleartextPlainBlocks: '通过明文连接使用 PLAIN',
			anonymousBindRefusals: '匿名绑定',
			downgradeRejections: '降级尝试',
			blocked: '部分绑定尝试已被阻止。', clear: '未报告被阻止的绑定尝试。',
			unavailable: '暂时无法获取绑定统计。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新统计。',
			failed: '无法刷新统计。请您重试。'
		},
		de: {
			...mechanisms,
			title: 'Abgelehnte LDAP-Bindungen mit SASL',
			weak: 'Abgelehnte schwache Mechanismen', other: 'Weitere Ablehnungsgründe',
			cleartextPlainBlocks: 'PLAIN über eine unverschlüsselte Verbindung',
			anonymousBindRefusals: 'Anonyme Bindungen',
			downgradeRejections: 'Downgrade-Versuche',
			blocked: 'Einige Bindungsversuche wurden blockiert.', clear: 'Keine blockierten Bindungsversuche gemeldet.',
			unavailable: 'Die Bindungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
			requested: 'Aktualisierung angefordert.',
			failed: 'Die Statistik konnte nicht aktualisiert werden. Versuchen Sie es erneut.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import Icon from '$lib/components/Icon.svelte';
	import { Button, Spinner } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace on scope change. Pass null to withdraw both the report and its action. */
		report: SaslBindMechFloorReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!view) return copy.unavailable;
		const summary = view.blocked ? copy.blocked : copy.clear;
		return phase ? summary + ($locale === "zh" ? "" : " ") + copy[phase] : summary;
	});

	function format(n: number) {
		return copy.numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	let header: HTMLElement;
	let heading: HTMLHeadingElement;
	$effect.pre(() => {
		// Retire feedback on replacement and move focus before removing a focused action.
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

<section class="sasl-bind" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="sasl-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="sasl-dot" class:warning={!view || view.blocked || phase === 'failed'} aria-hidden="true"></span>{status}
	</p>
	{#if view}
		<div class="groups">
			{#each view.sections as { title, rows } (title)}
				<div>
					<h3 id="{uid}-{title}">{copy[title]}</h3>
					<dl aria-labelledby="{uid}-{title}">
						{#each rows as { key, count } (key)}
							<div>
								<dt>{copy[key]}</dt>
								<dd><bdi dir="auto">{format(count)}</bdi></dd>
							</div>
						{/each}
					</dl>
				</div>
			{/each}
		</div>
	{/if}
</section>

<style>
	.sasl-bind {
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
	h2, h3, p, dl, dd { margin: 0; }
	h2 { font-size: var(--text-xl); }
	h3 { font-size: var(--text-md); margin-block-end: var(--space-2); }
	p, dt { color: var(--text-secondary); }
	.sasl-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.sasl-dot.warning { background: var(--warning-solid); }
	.groups {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(34ch, 100%), 1fr));
		gap: var(--space-4);
	}
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		align-items: center;
		gap: var(--space-2);
	}
	dl > div {
		padding-block: var(--space-2);
		border-block-start: 1px solid var(--border-default);
	}
	dd {
		margin-inline-start: auto;
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.sasl-spinner { display: inline-flex; }
	.sasl-bind :global(button.sj-btn) {
		height: auto;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.sasl-bind :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (forced-colors: none) {
		.sasl-bind :global(button.sj-btn) { border-color: var(--border-active); }
		.sasl-bind :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: var(--text-primary); }
		.sasl-bind :global(button.sj-btn[aria-disabled='true']),
		.sasl-bind :global(button.sj-btn[aria-disabled='true']:hover),
		.sasl-bind :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sasl-bind :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sasl-bind, .sasl-bind :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sasl-bind, p, dt { color: CanvasText; }
		dl > div { border-color: CanvasText; }
		.sasl-dot { border: 1px solid CanvasText; }
		.sasl-bind :global(button.sj-btn:hover:not([aria-disabled='true'])) { border-color: Highlight; }
		.sasl-bind :global(button.sj-btn[aria-disabled='true']),
		.sasl-bind :global(button.sj-btn[aria-disabled='true']:hover),
		.sasl-bind :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sasl-bind :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
