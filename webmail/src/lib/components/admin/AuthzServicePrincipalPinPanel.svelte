<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'verifiedWorkloads', 'secretBanDenials', 'scopeMismatchBlocks', 'compromisedPrincipalLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. The server verifies certificate pins and locks compromised principals. */
	export type AuthzServicePrincipalPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: AuthzServicePrincipalPinReport | null) {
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
		title: 'Service principal certificate pinning',
		verifiedWorkloads: 'Verified workloads',
		secretBanDenials: 'Denials for banned client secrets',
		scopeMismatchBlocks: 'Blocks for scope mismatches',
		compromisedPrincipalLatches: 'Locks on compromised service principals',
		secretBan: 'Requests were denied because client secrets are prohibited.',
		mismatch: 'Requests were blocked because their scopes did not match.',
		compromised: 'Compromised service principals remain locked.',
		clear: 'Workloads were verified. No denials, blocks or locks were reported.',
		empty: 'No workload verification or enforcement activity reported.',
		unavailable: 'Certificate pinning counts are unavailable. Please try again later.',
		refresh: 'Refresh counts',
		pending: 'Refreshing counts…',
		requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '服务主体证书固定',
			verifiedWorkloads: '已验证的工作负载数',
			secretBanDenials: '因禁用客户端密码而拒绝的请求数',
			scopeMismatchBlocks: '因授权范围不匹配而拦截的请求数',
			compromisedPrincipalLatches: '受损服务主体锁定次数',
			secretBan: '已禁用客户端密码，相关请求已被拒绝。',
			mismatch: '已拦截授权范围不匹配的请求。',
			compromised: '受损的服务主体仍处于锁定状态。',
			clear: '已有工作负载通过验证，暂无拒绝、拦截或锁定记录。',
			empty: '暂无工作负载验证、拒绝、拦截或锁定记录。',
			unavailable: '暂时无法获取证书固定统计数据。请您稍后再试。',
			refresh: '刷新统计',
			pending: '正在刷新统计…',
			requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Zertifikatbindung für Dienstprinzipale',
			verifiedWorkloads: 'Verifizierte Workloads',
			secretBanDenials: 'Ablehnungen wegen verbotener Clientgeheimnisse',
			scopeMismatchBlocks: 'Blockierungen wegen abweichender Berechtigungsbereiche',
			compromisedPrincipalLatches: 'Sperren für kompromittierte Dienstprinzipale',
			secretBan: 'Anfragen wurden abgelehnt, weil Clientgeheimnisse verboten sind.',
			mismatch: 'Anfragen wurden wegen abweichender Berechtigungsbereiche blockiert.',
			compromised: 'Kompromittierte Dienstprinzipale bleiben gesperrt.',
			clear: 'Workloads wurden verifiziert. Es wurden keine Ablehnungen, Blockierungen oder Sperren gemeldet.',
			empty: 'Keine Prüfungen, Ablehnungen, Blockierungen oder Sperren gemeldet.',
			unavailable: 'Die Statistik zur Zertifikatbindung ist nicht verfügbar. Versuchen Sie es später erneut.',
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

	let { report, onRefresh }: {
		/** Replace when the session or scope changes. Null withdraws the counts and action. */
		report: AuthzServicePrincipalPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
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
	const critical = $derived(Boolean(counts?.compromisedPrincipalLatches));
	const warning = $derived(!critical && (
		!counts || counts.secretBanDenials > 0 || counts.scopeMismatchBlocks > 0 || phase === 'failed'
	));
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const notices = [];
		if (counts.secretBanDenials) notices.push(copy.secretBan);
		if (counts.scopeMismatchBlocks) notices.push(copy.mismatch);
		if (counts.compromisedPrincipalLatches) notices.push(copy.compromised);
		if (!notices.length) notices.push(counts.verifiedWorkloads ? copy.clear : copy.empty);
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
		// Move focus before the focused refresh button leaves the document.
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

<section class="authz-service-principal-pin" lang={$locale} aria-labelledby="{uid}-title">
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
	.authz-service-principal-pin {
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
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 24ch), 1fr));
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
	.authz-service-principal-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--text-caption);
	}
	.authz-service-principal-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--text-primary);
	}
	.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.authz-service-principal-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']),
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .authz-service-principal-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.authz-service-principal-pin, .authz-service-principal-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.authz-service-principal-pin, p, dt, .warning, .critical { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.authz-service-principal-pin :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']),
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.authz-service-principal-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .authz-service-principal-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
