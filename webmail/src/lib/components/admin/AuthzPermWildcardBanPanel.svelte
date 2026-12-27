<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'catalogGrantsAdmitted', 'wildcardDenials', 'unknownKeyBlocks', 'compromisedRoleLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Aggregate totals only. The server owns grant decisions and role locks. */
	export type AuthzPermWildcardBanReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzPermWildcardBanReport | null) {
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
		title: 'Wildcard ban for RBAC permissions',
		catalogGrantsAdmitted: 'Catalog grants admitted',
		wildcardDenials: 'Wildcard denials',
		unknownKeyBlocks: 'Blocks for unknown permission keys',
		compromisedRoleLatches: 'Locks on compromised roles',
		wildcard: 'Grants with wildcard permissions were denied.',
		unknownKey: 'Unknown permission keys blocked some grants.',
		compromised: 'Compromised roles remain locked.',
		clear: 'No denials, blocks or role locks reported.',
		empty: 'No permission grants or restrictions reported.',
		unavailable: 'Permission counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '角色权限（RBAC）禁止使用通配符',
			catalogGrantsAdmitted: '获准授予目录内权限的次数',
			wildcardDenials: '因使用通配符而被拒绝的次数',
			unknownKeyBlocks: '因权限键未知而被拦截的次数',
			compromisedRoleLatches: '受损角色锁定次数',
			wildcard: '已拒绝授予含通配符的权限。',
			unknownKey: '部分授权请求因权限键未知而被拦截。',
			compromised: '受损角色仍处于锁定状态。',
			clear: '暂无授权被拒绝、被拦截或角色被锁定的记录。',
			empty: '暂无权限授予或限制记录。',
			unavailable: '暂时无法获取权限统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Keine Platzhalter in RBAC-Berechtigungen',
			catalogGrantsAdmitted: 'Erteilte Berechtigungen aus dem Katalog',
			wildcardDenials: 'Ablehnungen wegen Platzhaltern',
			unknownKeyBlocks: 'Sperren wegen unbekannter Berechtigungsschlüssel',
			compromisedRoleLatches: 'Sperren für kompromittierte Rollen',
			wildcard: 'Berechtigungsanträge mit Platzhaltern wurden abgelehnt.',
			unknownKey: 'Unbekannte Berechtigungsschlüssel haben einige Anträge blockiert.',
			compromised: 'Kompromittierte Rollen bleiben gesperrt.',
			clear: 'Keine Ablehnungen, Blockierungen oder Rollensperren gemeldet.',
			empty: 'Keine Vergabe oder Einschränkung von Berechtigungen gemeldet.',
			unavailable: 'Die Berechtigungsstatistik ist nicht verfügbar. Versuchen Sie es später erneut.',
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
	import { locale, localeCode } from '$lib/i18n';

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: AuthzPermWildcardBanReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const { copy, numbers } = $derived({
		copy: messages[$locale],
		numbers: new Intl.NumberFormat(localeCode())
	});
	const counts = $derived(snapshot(report));
	// Each report and callback pair owns its feedback, including late completions.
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
	const critical = $derived(!!counts?.compromisedRoleLatches);
	const warning = $derived(!critical && (
		!counts || counts.wildcardDenials > 0 || counts.unknownKeyBlocks > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.wildcardDenials) notices.push(copy.wildcard);
		if (counts.unknownKeyBlocks) notices.push(copy.unknownKey);
		if (counts.compromisedRoleLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.catalogGrantsAdmitted ? copy.clear : copy.empty);
		if (phase) notices.push(copy[phase]);
		return notices.join($locale === "zh" ? "" : " ");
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

<section class="perm-wildcard-ban" lang={$locale} aria-labelledby="{uid}-title">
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
	<p id="{uid}-status" role="status" aria-atomic="true" class:warning class:critical>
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
	.perm-wildcard-ban {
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
	.perm-wildcard-ban :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.perm-wildcard-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.perm-wildcard-ban :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']),
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .perm-wildcard-ban :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.perm-wildcard-ban, .perm-wildcard-ban :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.perm-wildcard-ban, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.perm-wildcard-ban :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']),
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']:hover),
		.perm-wildcard-ban :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .perm-wildcard-ban :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
