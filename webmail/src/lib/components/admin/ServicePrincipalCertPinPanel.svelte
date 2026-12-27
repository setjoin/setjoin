<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const fields = [
		'pinnedPrincipals', 'secretBanDenials', 'overlapCapRefusals', 'compromisedKeyLatches'
	] as const;
	type Field = (typeof fields)[number];

	/** Authorized aggregate counts for one scope. The server owns key compromise latches. */
	export type ServicePrincipalCertPinReport = Readonly<Record<Field, number>>;

	function snapshot(report: ServicePrincipalCertPinReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// An earlier getter may have removed a later field. Never read inherited data.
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
		pinnedPrincipals: 'Principals with pinned certificates',
		secretBanDenials: 'Client secret denials',
		overlapCapRefusals: 'Certificate overlap limit refusals',
		compromisedKeyLatches: 'Permanently blocked compromised keys',
		empty: 'No pinned principals or blocked activity reported.',
		clear: 'No denials, refusals or compromised keys reported.',
		secret: 'Client secrets were rejected because certificates are required.',
		overlap: 'Certificate rotations were refused at the overlap limit.',
		compromised: 'Compromised keys remain permanently blocked.',
		unavailable: 'Certificate pinning counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh the counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '服务主体证书固定',
			pinnedPrincipals: '已固定证书的服务主体数',
			secretBanDenials: '因禁用客户端密码而拒绝的次数',
			overlapCapRefusals: '因证书重叠达到上限而拒绝的次数',
			compromisedKeyLatches: '已永久禁用的泄露密钥数',
			empty: '暂无固定证书的服务主体或拦截记录。',
			clear: '暂无拒绝请求或密钥泄露的记录。',
			secret: '仅允许使用证书，已拒绝使用客户端密码的请求。',
			overlap: '证书重叠已达上限，部分证书轮换请求被拒绝。',
			compromised: '已泄露的密钥仍处于永久禁用状态。',
			unavailable: '暂时无法获取证书固定统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Zertifikatbindung für Dienstprinzipale',
			pinnedPrincipals: 'Dienstprinzipale mit gebundenen Zertifikaten',
			secretBanDenials: 'Abgelehnte Anmeldungen mit Clientgeheimnis',
			overlapCapRefusals: 'Ablehnungen wegen zu vieler gleichzeitig gültiger Zertifikate',
			compromisedKeyLatches: 'Dauerhaft gesperrte kompromittierte Schlüssel',
			empty: 'Keine Dienstprinzipale mit Zertifikatbindung oder Sperrvorgänge gemeldet.',
			clear: 'Keine Ablehnungen oder kompromittierten Schlüssel gemeldet.',
			secret: 'Clientgeheimnisse wurden abgelehnt, da Zertifikate erforderlich sind.',
			overlap: 'Zertifikatwechsel wurden abgelehnt, weil zu viele Zertifikate gleichzeitig gültig wären.',
			compromised: 'Kompromittierte Schlüssel bleiben dauerhaft gesperrt.',
			unavailable: 'Die Statistik zur Zertifikatbindung ist nicht verfügbar. Versuchen Sie es später erneut.',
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
		/** Replace on scope changes. Null withdraws both the report and its action. */
		report: ServicePrincipalCertPinReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], numbers: new Intl.NumberFormat(localeCode()) });
	const view = $derived(snapshot(report));
	const action = $derived(view && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const warnings = $derived(view ? [
		view.secretBanDenials > 0 && copy.secret,
		view.overlapCapRefusals > 0 && copy.overlap,
		view.compromisedKeyLatches > 0 && copy.compromised
	].filter(Boolean) : [copy.unavailable]);
	const status = $derived([
		...(warnings.length ? warnings : [view?.pinnedPrincipals ? copy.clear : copy.empty]),
		view && phase && copy[phase]
	].filter(Boolean).join($locale === "zh" ? "" : " "));
	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return copy.numbers.format(n)
			.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '')
			.replaceAll("\u034f", "")
			.replace(/[\u115f\u1160\u3164\uffa0]|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu, '');
	}

	$effect.pre(() => {
		// A new report or callback retires the previous request before the DOM changes.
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

<section class="sp-cert-pin" lang={$locale} aria-labelledby="{uid}-title">
	<header bind:this={header}>
		<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
		{#if action}
			<Button variant="secondary" aria-disabled={busy} aria-busy={busy}
				aria-describedby="{uid}-status" onclick={() => void refresh()}>
				{#snippet icon()}
					{#if busy}
						<span class="pin-spinner" aria-hidden="true"><Spinner size={16} label={copy.pending} /></span>
					{:else}
						<Icon name="RefreshCw" size={16} strokeWidth={1.75} aria-hidden="true" />
					{/if}
				{/snippet}
				{copy.refresh}
			</Button>
		{/if}
	</header>
	<p id="{uid}-status" role="status" aria-atomic="true">
		<span class="pin-dot" aria-hidden="true"
			class:warning={warnings.length > 0 || phase === 'failed'}></span>{status}
	</p>
	{#if view}
		<dl>
			{#each fields as field (field)}
				<div>
					<dt>{copy[field]}</dt>
					<dd><bdi dir="auto">{format(view[field])}</bdi></dd>
				</div>
			{/each}
		</dl>
	{/if}
</section>

<style>
	.sp-cert-pin {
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
	.pin-dot {
		display: inline-block;
		vertical-align: middle;
		margin-inline-end: var(--space-2);
		width: var(--space-2);
		height: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--info-solid);
	}
	.pin-dot.warning { background: var(--warning-solid); }
	dl {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(22ch, 100%), 1fr));
		gap: var(--space-3);
	}
	dl div { display: grid; grid-template-rows: 1fr auto; }
	dd {
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		font-variant-numeric: tabular-nums;
	}
	.pin-spinner { display: inline-flex; }
	.sp-cert-pin :global(button.sj-btn) {
		height: auto;
		min-width: var(--control-height);
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
	}
	.sp-cert-pin :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.sp-cert-pin :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.sp-cert-pin :global(button.sj-btn) { border-color: var(--text-caption); }
		.sp-cert-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: var(--text-primary);
		}
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']),
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .sp-cert-pin :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.sp-cert-pin, .sp-cert-pin :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.sp-cert-pin, p, dt { color: CanvasText; }
		.pin-dot { border: 1px solid CanvasText; }
		.sp-cert-pin :global(button.sj-btn:hover:not(:disabled, [aria-disabled='true'])) {
			border-color: Highlight;
		}
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']),
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']:hover),
		.sp-cert-pin :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .sp-cert-pin :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
