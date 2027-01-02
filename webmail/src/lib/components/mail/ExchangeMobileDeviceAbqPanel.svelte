<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const states = ['Allowed', 'Blocked', 'Quarantined', 'WipePending', 'Wiped'] as const;

	export interface ExchangeMobileDevice {
		/** Opaque ASCII ID, 1–128 characters. Only the suffix is displayed. */
		deviceId: string;
		clientVersion: string;
		/** ISO 8601 UTC instant, or null if the device has never synced. */
		lastSyncUtc: string | null;
		state: typeof states[number];
	}

	type Command = (deviceId: string) => void | Promise<void>;

	function validSync(value: string | null) {
		if (value === null) return true;
		if (typeof value !== 'string' || value.length > 30 || value.startsWith('0000')) return false;
		const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?Z$/.exec(value);
		if (!match) return false;
		const instant = new SvelteDate(match[1] + 'Z');
		return Number.isFinite(instant.getTime()) && instant.toISOString().startsWith(match[1]);
	}

	function clean(value: string) {
		return value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim();
	}

	function validDevices(list: readonly ExchangeMobileDevice[] | null): list is readonly ExchangeMobileDevice[] {
		if (!Array.isArray(list) || list.length > 500) return false;
		for (const device of list) {
			// Reject ambiguous command targets. Never normalize an ID before dispatch.
			if (typeof device?.deviceId !== 'string' || !/^[a-zA-Z0-9._:-]{1,128}$/.test(device.deviceId)
				|| typeof device.clientVersion !== 'string' || device.clientVersion.length > 128
				|| !clean(device.clientVersion) || !validSync(device.lastSyncUtc)
				|| !states.includes(device.state)) return false;
		}
		return new SvelteSet(list.map(device => device.deviceId)).size === list.length;
	}

	const en = {
		title: 'ActiveSync devices', device: 'Device', version: 'Client version', sync: 'Last sync (UTC)',
		never: 'Never', empty: 'No ActiveSync devices.', unavailable: 'ActiveSync devices are unavailable.',
		Allowed: 'Allowed', Blocked: 'Blocked', Quarantined: 'Quarantined', WipePending: 'Wipe pending', Wiped: 'Wiped',
		allow: 'Allow', block: 'Block', quarantine: 'Quarantine', wipe: 'Remote wipe',
		confirm: 'Wipe this device?', warning: 'This can erase all data on the device. You cannot undo this action.',
		erase: 'Wipe device', busy: 'Sending request…', sent: 'Request sent. Waiting for updated device status.',
		failed: 'Could not confirm the request. Check device status before trying again.'
	};
	const copy = {
		en,
		zh: {
			title: 'ActiveSync 设备', device: '设备', version: '客户端版本', sync: '上次同步时间 (UTC)',
			never: '从未同步', empty: '没有 ActiveSync 设备。', unavailable: '无法获取 ActiveSync 设备列表。',
			Allowed: '已允许', Blocked: '已阻止', Quarantined: '已隔离', WipePending: '等待擦除', Wiped: '已擦除',
			allow: '允许', block: '阻止', quarantine: '隔离', wipe: '远程擦除',
			confirm: '擦除此设备？', warning: '此操作可能会擦除设备上的所有数据，且无法撤销。',
			erase: '擦除设备', busy: '正在发送请求…', sent: '请求已发送，正在等待设备状态更新。',
			failed: '无法确认请求。请先检查设备状态再重试。'
		},
		de: {
			title: 'ActiveSync-Geräte', device: 'Gerät', version: 'Clientversion', sync: 'Letzte Synchronisierung (UTC)',
			never: 'Nie', empty: 'Keine ActiveSync-Geräte.', unavailable: 'ActiveSync-Geräte sind nicht verfügbar.',
			Allowed: 'Zugelassen', Blocked: 'Gesperrt', Quarantined: 'In Quarantäne',
			WipePending: 'Löschung ausstehend', Wiped: 'Gelöscht',
			allow: 'Zulassen', block: 'Sperren', quarantine: 'In Quarantäne verschieben', wipe: 'Fernlöschung',
			confirm: 'Dieses Gerät löschen?', warning: 'Dabei können alle Daten auf dem Gerät gelöscht werden. Dies lässt sich nicht rückgängig machen.',
			erase: 'Gerät löschen', busy: 'Anfrage wird gesendet…', sent: 'Anfrage gesendet. Der Gerätestatus wird aktualisiert.',
			failed: 'Anfrage nicht bestätigt. Prüfen Sie vor einem erneuten Versuch den Gerätestatus.'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Dialog } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';

	// The parent supplies permitted commands, rejects failures and publishes fresh snapshots.
	let { devices, onAllow, onBlock, onQuarantine, onWipe }: {
		/** One mailbox snapshot of at most 500 devices. Null means unavailable. */
		devices: readonly ExchangeMobileDevice[] | null;
		onAllow?: Command;
		onBlock?: Command;
		onQuarantine?: Command;
		onWipe?: Command;
	} = $props();

	const id = $props.id();
	let panel: HTMLElement;
	const text = $derived(copy[$locale]);
	const dateTime = $derived(new Intl.DateTimeFormat($locale, {
		dateStyle: 'medium', timeStyle: 'short', hour12: false, timeZone: 'UTC'
	}));

	function makeRow(device: ExchangeMobileDevice, index: number) {
		const { deviceId, clientVersion, state, lastSyncUtc } = device;
		const row = $state({
			deviceId, state, lastSyncUtc, version: clean(clientVersion), number: index + 1,
			masked: '••••' + (deviceId.length > 4 ? deviceId.slice(-4) : ''),
			status: 'idle' as 'idle' | 'sent' | 'failed'
		});
		return row;
	}
	type Row = ReturnType<typeof makeRow>;

	// Late results belong to the original row. Keep outstanding commands locked across refreshes.
	const snapshot = $derived(devices);
	let cachedSnapshot: readonly ExchangeMobileDevice[] | null | undefined;
	let cachedRows: Row[] | null = null;
	const rows = $derived.by(() => {
		if (snapshot === cachedSnapshot) return cachedRows;
		cachedSnapshot = snapshot;
		cachedRows = validDevices(snapshot) ? snapshot.map(makeRow) : null;
		return cachedRows;
	});
	const pending = new SvelteSet<string>();
	let selection = $state.raw<{ row: Row; command: Command } | null>(null);
	const selected = $derived(selection && selection.command === onWipe && rows?.includes(selection.row)
		? selection.row : null);

	let prevKey: Row | null = null;
	$effect.pre(() => {
		const expired = selection && !selected ? selection.row : null;
		if (prevKey === expired) return;
		prevKey = expired;
		if (!expired) return;
		// Check focus before the dialog unmounts and its trap restores the opener.
		if (panel.querySelector('[role="dialog"]')?.contains(document.activeElement)) {
			void focusDevice(expired.deviceId);
		}
		selection = null;
	});

	async function focusDevice(deviceId: string) {
		await tick();
		const target = rows?.find(current => current.deviceId === deviceId);
		const heading = target && document.getElementById(id + '-device-' + target.number);
		(heading ?? document.getElementById(id + '-title'))?.focus();
	}

	function locked(row: Row) {
		return row.state === 'WipePending' || row.state === 'Wiped'
			|| pending.has(row.deviceId) || row.status === 'sent';
	}

	function requestWipe(row: Row) {
		if (typeof onWipe === 'function' && !locked(row) && rows?.includes(row)) {
			selection = { row, command: onWipe };
		}
	}

	async function send(row: Row, command: Command | undefined) {
		if (typeof command !== 'function' || !rows?.includes(row) || locked(row)) return;
		const device = validDevices(devices) ? devices[row.number - 1] : undefined;
		if (!device || device.deviceId !== row.deviceId || device.state !== row.state
			|| clean(device.clientVersion) !== row.version || device.lastSyncUtc !== row.lastSyncUtc) {
			row.status = 'failed';
			return;
		}
		const actions = document.getElementById(id + '-actions-' + row.number);
		const hadFocus = actions?.contains(document.activeElement);
		pending.add(row.deviceId);
		if (hadFocus) void focusDevice(row.deviceId);
		row.status = 'idle';
		try {
			await command(row.deviceId);
			row.status = 'sent';
		} catch {
			row.status = 'failed';
		} finally {
			pending.delete(row.deviceId);
		}
	}

	function confirmWipe() {
		const row = selected;
		if (!row) return;
		selection = null;
		void send(row, onWipe);
		void focusDevice(row.deviceId);
	}
</script>

<section bind:this={panel} aria-labelledby="{id}-title">
	<h2 id="{id}-title" tabindex="-1">{text.title}</h2>
	{#if !rows}
		<p role="alert">{text.unavailable}</p>
	{:else if !rows.length}
		<p role="status">{text.empty}</p>
	{:else}
		<ul>
			{#each rows as row (row.deviceId)}
				{@const disabled = locked(row)}
				{@const label = id + '-device-' + row.number}
				<li>
					<div class="heading">
						<h3 id={label} tabindex="-1">{text.device} {row.number} <bdi dir="auto">{row.masked}</bdi></h3>
						<span class="state" data-state={row.state}>{text[row.state]}</span>
					</div>
					<dl>
						<div>
							<dt>{text.version}</dt>
							<dd><bdi dir="auto">{row.version}</bdi></dd>
						</div>
						<div>
							<dt>{text.sync}</dt>
							<dd>
								{#if row.lastSyncUtc}
									<time datetime={row.lastSyncUtc}>
										<bdi dir="auto">{dateTime.format(Date.parse(row.lastSyncUtc.slice(0, 19) + 'Z'))}</bdi>
									</time>
								{:else}
									{text.never}
								{/if}
							</dd>
						</div>
					</dl>
					<div class="actions" id="{id}-actions-{row.number}" role="group" aria-labelledby={label} aria-busy={pending.has(row.deviceId)}>
						<Button variant="secondary" disabled={disabled || row.state === 'Allowed' || typeof onAllow !== 'function'}
							aria-describedby={label} onclick={() => void send(row, onAllow)}>{text.allow}</Button>
						<Button variant="secondary" disabled={disabled || row.state === 'Blocked' || typeof onBlock !== 'function'}
							aria-describedby={label} onclick={() => void send(row, onBlock)}>{text.block}</Button>
						{#if typeof onQuarantine === 'function'}
							<Button variant="secondary" disabled={disabled || row.state === 'Quarantined'}
								aria-describedby={label} onclick={() => void send(row, onQuarantine)}>{text.quarantine}</Button>
						{/if}
						<Button variant="ghost" class="wipe" disabled={disabled || typeof onWipe !== 'function'}
							aria-haspopup="dialog" aria-describedby={label} onclick={() => requestWipe(row)}>{text.wipe}</Button>
					</div>
					{#if row.status === 'failed'}
						<p role="alert">{text.failed}</p>
					{:else if pending.has(row.deviceId) || row.status === 'sent'}
						<p role="status">{pending.has(row.deviceId) ? text.busy : text.sent}</p>
					{/if}
				</li>
			{/each}
		</ul>
		{#if selected}
			<Dialog open title={text.confirm} onClose={() => selection = null} focusableBody>
				<p>{text.device} {selected.number} <bdi dir="auto">{selected.masked}</bdi> · <bdi dir="auto">{selected.version}</bdi></p>
				<p>{text.warning}</p>
				{#snippet footer()}
					<Button variant="secondary" onclick={() => selection = null}>{t('common.cancel')}</Button>
					<Button variant="danger" onclick={confirmWipe}>{text.erase}</Button>
				{/snippet}
			</Dialog>
		{/if}
	{/if}
</section>

<style>
	section, li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		min-width: 0;
		overflow-wrap: anywhere;
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	h2, h3, ul, dl, dd, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	h3 bdi { font-family: var(--font-mono); }
	ul { list-style: none; padding: 0; }
	li { padding-block: var(--space-4); border-top: 1px solid var(--border-default); }
	.heading, dl, .actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
	.heading { justify-content: space-between; }
	dl { column-gap: var(--space-6); }
	dl div { min-width: 0; }
	dt, p { color: var(--text-secondary); }
	p + p { margin-top: var(--space-2); }
	[role="alert"], .actions :global(.wipe:enabled:not(:active)) { color: var(--danger-fg); }
	.state { display: inline-flex; align-items: center; gap: var(--space-2); font-weight: var(--weight-medium); }
	.state::before {
		content: '';
		width: var(--space-2);
		height: var(--space-2);
		flex: none;
		border-radius: var(--radius-full);
		background: var(--danger-solid);
	}
	.state[data-state="Allowed"]::before { background: var(--success-solid); }
	.state[data-state="Quarantined"]::before { background: var(--warning-solid); }
	section :global(.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
		padding-block: var(--space-1);
	}
	section :global(.sj-dialog__footer) { flex-wrap: wrap; }

	@media (pointer: coarse), (max-width: 767px) {
		section :global(.sj-btn), section :global(.sj-dialog__close) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		section :global(:is(.sj-btn, .sj-dialog__close):focus-visible), h2:focus-visible, h3:focus-visible {
			outline: var(--space-0-5) solid var(--accent);
			outline-offset: var(--space-0-5);
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		li, section :global(:is(.sj-btn, .sj-dialog__close)) { border-color: ButtonBorder; box-shadow: none; }
		.state::before { border: 1px solid CanvasText; }
		section :global(.sj-btn:disabled) { border-color: GrayText; color: GrayText; }
		section :global(:is(.sj-btn, .sj-dialog__close):focus-visible),
		h2:focus-visible, h3:focus-visible, section :global(.sj-dialog:focus) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
