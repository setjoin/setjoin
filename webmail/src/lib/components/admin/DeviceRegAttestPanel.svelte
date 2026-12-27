<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const warnings = ['keyFloorRefusals', 'nonceReplayBlocks', 'wipeFencedLatches'] as const;
	const fields = ['attestedDevices', ...warnings] as const;
	type Field = (typeof fields)[number];

	/** Authorized totals for one scope. The server owns attestation and wipe enforcement. */
	export type DeviceRegAttestReport = Readonly<Record<Field, number>>;

	function snapshot(report: DeviceRegAttestReport | null) {
		try {
			if (!report || typeof report !== 'object' || Array.isArray(report)) return null;
			const counts: Record<Field, number> = Object.create(null);
			for (const field of fields) {
				// An earlier getter may remove a later own property and expose an inherited value.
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
		title: 'Device registration attestation',
		attestedDevices: 'Attested devices',
		keyFloorRefusals: 'Refusals for insufficient key strength',
		nonceReplayBlocks: 'Blocked nonce replays',
		wipeFencedLatches: 'Persistent registration blocks after a wipe request',
		warnings: {
			keyFloorRefusals: 'Registrations were refused because the keys were too weak.',
			nonceReplayBlocks: 'Attempts to reuse a nonce were blocked.',
			wipeFencedLatches: 'Registration remains blocked for devices flagged for a wipe.'
		},
		quiet: 'No registration refusals or blocks reported.',
		unavailable: 'Attestation counts are unavailable. Please try again later.',
		refresh: 'Refresh counts', pending: 'Refreshing counts…', requested: 'Refresh requested.',
		failed: 'Could not refresh counts. Please try again.'
	};
	const messages = {
		en,
		zh: {
			title: '设备注册证明',
			attestedDevices: '已通过证明验证的设备数',
			keyFloorRefusals: '因密钥强度不足而拒绝的注册次数',
			nonceReplayBlocks: '随机数重放拦截次数',
			wipeFencedLatches: '擦除请求后仍生效的注册限制数',
			warnings: {
				keyFloorRefusals: '部分密钥未达到注册所需的最低强度，相关注册请求已被拒绝。',
				nonceReplayBlocks: '已拦截重复使用随机数的注册请求。',
				wipeFencedLatches: '已标记为待擦除的设备仍无法注册。'
			},
			quiet: '暂无注册请求被拒绝或拦截的记录。',
			unavailable: '暂时无法获取设备证明统计数据。请您稍后再试。',
			refresh: '刷新统计', pending: '正在刷新统计…', requested: '已请求刷新。',
			failed: '无法刷新统计数据。请您重试。'
		},
		de: {
			title: 'Attestierung bei der Geräteregistrierung',
			attestedDevices: 'Attestierte Geräte',
			keyFloorRefusals: 'Ablehnungen wegen zu geringer Schlüsselstärke',
			nonceReplayBlocks: 'Blockierte Nonce-Wiederholungen',
			wipeFencedLatches: 'Fortbestehende Registrierungssperren nach Löschanforderung',
			warnings: {
				keyFloorRefusals: 'Registrierungen wurden abgelehnt, weil die Schlüssel zu schwach waren.',
				nonceReplayBlocks: 'Registrierungsversuche mit wiederverwendeter Nonce wurden blockiert.',
				wipeFencedLatches: 'Geräte mit Löschanforderung bleiben für die Registrierung gesperrt.'
			},
			quiet: 'Keine abgelehnten oder gesperrten Registrierungen gemeldet.',
			unavailable: 'Die Attestierungsdaten sind nicht verfügbar. Versuchen Sie es später erneut.',
			refresh: 'Statistik aktualisieren', pending: 'Statistik wird aktualisiert…',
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
		/** Replace on scope changes. Null withdraws the counts and refresh action. */
		report: DeviceRegAttestReport | null;
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
	const counts = $derived(snapshot(report));
	const notices = $derived(counts ? warnings.filter(key => counts[key] > 0).map(key => copy.warnings[key]) : []);
	const action = $derived(counts && typeof onRefresh === 'function' ? { run: onRefresh } : null);
	let phase = $state<'pending' | 'requested' | 'failed'>();
	const busy = $derived(phase === 'pending');
	const status = $derived.by(() => {
		if (!counts) return copy.unavailable;
		const parts = notices.length ? [...notices] : [copy.quiet];
		if (phase) parts.push(copy[phase]);
		return parts.join($locale === "zh" ? "" : " ");
	});

	let header: HTMLElement;
	let heading: HTMLHeadingElement;

	function format(n: number) {
		return numbers.format(n).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll("\u034f", "");
	}

	$effect.pre(() => {
		// A replacement snapshot or callback retires the previous request before DOM updates.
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

<section class="device-reg-attest" lang={$locale} aria-labelledby="{uid}-title">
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
		class:warning={!counts || notices.length > 0 || phase === 'failed'}>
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
	.device-reg-attest {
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
	.device-reg-attest :global(button.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		padding-block: var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-hover);
	}
	.device-reg-attest :global(button.sj-btn:hover:not([aria-disabled='true'])) {
		border-color: var(--border-active);
	}
	.device-reg-attest :global(button.sj-btn[aria-disabled='true']) { cursor: wait; }

	@media (pointer: coarse), (max-width: 767px) {
		.device-reg-attest :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']),
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']:hover),
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']:active) {
			background: var(--surface-disabled);
			border-color: var(--border-active);
			color: var(--text-secondary);
			opacity: 1;
		}
		h2:focus, .device-reg-attest :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.device-reg-attest, .device-reg-attest :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.device-reg-attest, p, dt, .warning { color: CanvasText; }
		dl { border-color: CanvasText; }
		.dot { border: 1px solid CanvasText; }
		.device-reg-attest :global(button.sj-btn:hover:not([aria-disabled='true'])) {
			border-color: Highlight;
		}
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']),
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']:hover),
		.device-reg-attest :global(button.sj-btn[aria-disabled='true']:active) {
			background: ButtonFace;
			opacity: 1;
			color: GrayText;
			border-color: GrayText;
		}
		h2:focus, .device-reg-attest :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
