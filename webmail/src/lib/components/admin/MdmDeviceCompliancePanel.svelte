<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const postures = ['compliant', 'grace', 'quarantined', 'revoked'] as const;
	const wipeStates = ['none', 'issued', 'pending', 'acked', 'wiped', 'cancelled'] as const;

	/** The parent supplies a single authorized snapshot. A wipe receipt never changes posture. */
	export interface MdmDeviceCompliance {
		id: number;
		name: string;
		posture: (typeof postures)[number];
		jailbrokenOrRooted: boolean | null;
		encryptionEnabled: boolean | null;
		pinSet: boolean | null;
		/** Absolute Unix milliseconds so re-rendering cannot restart the grace period. */
		graceExpiresAtMs?: number | null;
		/** Only an explicit 'none' means no wipe was requested. */
		wipeStatus: (typeof wipeStates)[number] | null;
	}

	const messages = {
		en: {
			title: 'Mobile device compliance', unavailable: 'Device compliance information is unavailable.',
			compliant: 'Compliant', grace: 'Grace period', quarantined: 'Quarantined', revoked: 'Access revoked',
			remaining: 'Grace period remaining', expired: 'Grace period expired. Please check the latest device status.',
			jailbreak: 'Jailbreak or root access', detected: 'Detected', clear: 'Not detected',
			encryption: 'Device encryption', enabled: 'Enabled', disabled: 'Disabled',
			pin: 'Screen lock PIN', set: 'Set', unset: 'Not set', unknown: 'Unknown',
			wipe: 'Remote wipe', none: 'Not requested', issued: 'Command issued', pending: 'Pending',
			acked: 'Receipt acknowledged. Execution unconfirmed.', wiped: 'Wipe confirmed', cancelled: 'Cancelled',
			refresh: 'Refresh status', refreshing: 'Refreshing status…'
		},
		zh: {
			title: '移动设备合规性', unavailable: '暂时无法获取设备合规信息。',
			compliant: '合规', grace: '宽限期内', quarantined: '已隔离', revoked: '访问权限已撤销',
			remaining: '宽限期剩余时间', expired: '宽限期已结束。请您查看设备的最新状态。',
			jailbreak: '越狱或获取 Root 权限', detected: '已检测到', clear: '未检测到',
			encryption: '设备加密', enabled: '已启用', disabled: '未启用',
			pin: '锁屏 PIN 码', set: '已设置', unset: '未设置', unknown: '未知',
			wipe: '远程擦除', none: '未请求', issued: '命令已发出', pending: '等待处理',
			acked: '设备已确认收到命令，尚未确认执行。', wiped: '已确认擦除', cancelled: '已取消',
			refresh: '刷新状态', refreshing: '正在刷新状态…'
		},
		de: {
			title: 'Konformität des Mobilgeräts', unavailable: 'Die Konformitätsdaten des Geräts sind nicht verfügbar.',
			compliant: 'Konform', grace: 'Übergangsfrist', quarantined: 'In Quarantäne', revoked: 'Zugriff widerrufen',
			remaining: 'Verbleibende Übergangsfrist', expired: 'Die Übergangsfrist ist abgelaufen. Prüfen Sie den aktuellen Gerätestatus.',
			jailbreak: 'Jailbreak oder Root-Zugriff', detected: 'Erkannt', clear: 'Nicht erkannt',
			encryption: 'Geräteverschlüsselung', enabled: 'Aktiviert', disabled: 'Deaktiviert',
			pin: 'PIN für die Bildschirmsperre', set: 'Festgelegt', unset: 'Nicht festgelegt', unknown: 'Unbekannt',
			wipe: 'Fernlöschung', none: 'Nicht angefordert', issued: 'Befehl erteilt', pending: 'Ausstehend',
			acked: 'Empfang bestätigt. Ausführung unbestätigt.', wiped: 'Löschung bestätigt', cancelled: 'Abgebrochen',
			refresh: 'Status aktualisieren', refreshing: 'Status wird aktualisiert…'
		}
	} satisfies Record<Locale, Record<string, string>>;

	function displayName(name: unknown) {
		if (typeof name !== 'string' || name.length > 512) return '';
		return name.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
	}

	function durationFormatter(language: string) {
		const units = [
			['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]
		] as const;
		const formats = units.map(([unit, scale]) => ({
			scale, format: new Intl.NumberFormat(language, { style: 'unit', unit }).format
		}));
		return (seconds: number) => {
			const parts: string[] = [];
			for (const { scale, format } of formats) {
				const value = Math.floor(seconds / scale);
				if (value) parts.push(format(value));
				seconds %= scale;
			}
			return parts.join(' ');
		};
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';

	let { device, onRefresh, refreshing = false }: {
		device: MdmDeviceCompliance | null;
		onRefresh?: (deviceId: number) => void;
		refreshing?: boolean;
	} = $props();

	const uid = $props.id();
	const copy = $derived({ ...messages[$locale], duration: durationFormatter(localeCode()) });
	const name = $derived(displayName(device?.name));
	const refresh = $derived(typeof onRefresh === 'function' ? onRefresh : null);
	const current = $derived(device && name && Number.isSafeInteger(device.id) && device.id > 0
		&& postures.includes(device.posture) ? device : null);
	const deadline = $derived.by(() => {
		const end = current?.posture === 'grace' ? current.graceExpiresAtMs : null;
		return typeof end === 'number' && Number.isSafeInteger(end) && end > 0 && end <= 8.64e15 ? end : null;
	});
	let now = $state(Date.now());
	const seconds = $derived(deadline === null ? null : Math.max(0, Math.ceil((deadline - now) / 1000)));
	let heading: HTMLHeadingElement;
	let actions = $state<HTMLDivElement>();

	// The clock may have stopped at the previous device's expiry.
	$effect.pre(() => {
		if (deadline !== null) now = Date.now();
	});

	$effect(() => {
		const end = deadline;
		if (end === null) return;
		let timeout: ReturnType<typeof setTimeout>;
		const update = () => {
			const time = Date.now();
			now = time;
			const left = end - time;
			// Reschedule even when a 1 ms timeout reads the same clock value.
			if (left > 0) timeout = setTimeout(update, (left - 1) % 1000 + 1);
		};
		update();
		return () => clearTimeout(timeout);
	});

	$effect.pre(() => {
		if ((!current || !refresh || refreshing) && actions?.contains(document.activeElement)) {
			heading.focus();
		}
	});

	function indicator(value: boolean | null, yes: string, no: string) {
		return value === true ? yes : value === false ? no : copy.unknown;
	}
</script>

<section class="mdm-panel" lang={$locale} aria-labelledby="{uid}-title">
	<header>
		<div>
			<h2 id="{uid}-title" tabindex="-1" bind:this={heading}>{copy.title}</h2>
			{#if current}<bdi id="{uid}-name" dir="auto">{name}</bdi>{/if}
		</div>
		<div role="status" aria-atomic="true">
			{#if current}
				<strong class="mdm-posture" data-posture={current.posture}>
					{current.posture === 'grace' && seconds === 0 ? copy.expired : copy[current.posture]}
				</strong>
			{:else}
				{copy.unavailable}
			{/if}
		</div>
	</header>

	{#if current}
		<dl>
			{#if current.posture === 'grace' && seconds !== 0}
				<div>
					<dt id="{uid}-remaining">{copy.remaining}</dt>
					<dd>
						{#if seconds === null}
							{copy.unknown}
						{:else}
							<span role="timer" aria-labelledby="{uid}-remaining" aria-live="off">
								{copy.duration(seconds)}
							</span>
						{/if}
					</dd>
				</div>
			{/if}
			<div>
				<dt>{copy.jailbreak}</dt>
				<dd>{indicator(current.jailbrokenOrRooted, copy.detected, copy.clear)}</dd>
			</div>
			<div>
				<dt>{copy.encryption}</dt>
				<dd>{indicator(current.encryptionEnabled, copy.enabled, copy.disabled)}</dd>
			</div>
			<div>
				<dt>{copy.pin}</dt>
				<dd>{indicator(current.pinSet, copy.set, copy.unset)}</dd>
			</div>
			<div>
				<dt>{copy.wipe}</dt>
				<dd aria-live="polite">
					{current.wipeStatus && wipeStates.includes(current.wipeStatus) ? copy[current.wipeStatus] : copy.unknown}
				</dd>
			</div>
		</dl>
		{#if refresh}
			<div class="mdm-actions" bind:this={actions}>
				<Button variant="secondary" disabled={refreshing} aria-describedby="{uid}-name"
					onclick={() => { if (current && !refreshing) refresh?.(current.id); }}>
					{refreshing ? copy.refreshing : copy.refresh}
				</Button>
			</div>
		{/if}
	{/if}
</section>

<style>
	.mdm-panel {
		display: grid;
		gap: var(--space-4);
		min-width: 0;
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	header, dl > div {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-1) var(--space-3);
	}
	h2, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	bdi, dt { color: var(--text-secondary); }
	dl > div { padding-block: var(--space-2); border-top: 1px solid var(--border-default); }
	dd { font-weight: var(--weight-medium); font-variant-numeric: tabular-nums; }
	.mdm-posture {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
	}
	.mdm-posture::before {
		content: '';
		flex: none;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: var(--danger-fg);
	}
	[data-posture="compliant"] { background: var(--success-bg); }
	[data-posture="compliant"]::before { background: var(--success-fg); }
	[data-posture="grace"] { background: var(--warning-bg); }
	[data-posture="grace"]::before { background: var(--warning-fg); }
	.mdm-actions :global(button.sj-btn) {
		height: auto;
		padding-block: var(--space-1);
		min-height: var(--control-height);
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		border-color: var(--border-active);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.mdm-actions :global(button.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .mdm-actions :global(button.sj-btn:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.mdm-panel, .mdm-posture, .mdm-actions :global(button.sj-btn) {
			border: 1px solid ButtonBorder;
			box-shadow: none;
		}
		.mdm-posture::before { border: 1px solid CanvasText; }
		dl > div { border-color: CanvasText; }
		.mdm-actions :global(button.sj-btn:disabled) { color: GrayText; border-color: GrayText; }
		h2:focus, .mdm-actions :global(button.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
