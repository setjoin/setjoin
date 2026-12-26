<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	export interface AutodiscoverSrvEndpoint {
		target: string;
		port: number;
		priority: number;
		weight: number;
		/** The server checks target scope and the complete address set. Never send addresses here. */
		dnsStatus: 'validated' | 'pending' | 'failed';
	}

	export interface AutodiscoverSrvStatus {
		domain: string;
		endpoints: readonly AutodiscoverSrvEndpoint[];
		pinnedTarget: string | null;
	}

	const messages = {
		en: {
			title: 'Autodiscover SRV records', unavailable: 'DNS status unavailable.',
			invalid: 'Invalid SRV data. Check the DNS records and the pinned endpoint.',
			empty: 'No Autodiscover SRV records found.', list: 'Endpoints in connection order',
			priority: 'Priority', weight: 'Weight', validated: 'DNS validated',
			pending: 'DNS check pending', failed: 'DNS validation failed',
			blocked: 'All endpoints must pass DNS validation before you can change the pin.',
			pin: 'Pin endpoint', unpin: 'Unpin endpoint', pinned: 'Pinned',
			saving: 'Updating the pin…', sent: 'Change requested. Refresh the status to confirm.',
			error: 'Change unconfirmed. Refresh the status before trying again.'
		},
		zh: {
			title: 'Autodiscover SRV 记录', unavailable: '暂时无法获取 DNS 状态。',
			invalid: 'SRV 数据无效。请您检查 DNS 记录和已固定的端点。',
			empty: '未找到 Autodiscover SRV 记录。', list: '按连接顺序排列的端点',
			priority: '优先级', weight: '权重', validated: 'DNS 验证通过',
			pending: '等待 DNS 验证', failed: 'DNS 验证失败',
			blocked: '所有端点均通过 DNS 验证后，您才能更改固定设置。',
			pin: '固定端点', unpin: '取消固定', pinned: '已固定',
			saving: '正在更新固定设置…', sent: '已提交更改请求。请您刷新状态以确认。',
			error: '无法确认更改。请您刷新状态后再试。'
		},
		de: {
			title: 'SRV-Einträge für Autodiscover', unavailable: 'DNS-Status nicht verfügbar.',
			invalid: 'Ungültige SRV-Daten. Prüfen Sie die DNS-Einträge und den festgelegten Endpunkt.',
			empty: 'Keine SRV-Einträge für Autodiscover gefunden.', list: 'Endpunkte in Verbindungsreihenfolge',
			priority: 'Priorität', weight: 'Gewichtung', validated: 'DNS bestätigt',
			pending: 'DNS-Prüfung ausstehend', failed: 'DNS-Prüfung fehlgeschlagen',
			blocked: 'Sie können die Festlegung erst ändern, wenn alle Endpunkte die DNS-Prüfung bestanden haben.',
			pin: 'Endpunkt festlegen', unpin: 'Festlegung aufheben', pinned: 'Festgelegt',
			saving: 'Festlegung wird aktualisiert…', sent: 'Änderung angefordert. Aktualisieren Sie den Status zur Bestätigung.',
			error: 'Änderung unbestätigt. Aktualisieren Sie den Status vor einem erneuten Versuch.'
		}
	} satisfies Record<Locale, Record<string, string>>;

	const prefix = '_autodiscover._tcp.';

	function hostname(value: string): string | null {
		if (typeof value !== 'string' || value.length > 254) return null;
		const clean = value.replace(/[\p{Cc}\p{Cf}]/gu, '');
		// Never turn a tainted identifier into a different, actionable host.
		if (clean !== value || !/^[a-zA-Z0-9.-]+$/.test(clean)) return null;
		const host = clean.toLowerCase().replace(/\.$/, '');
		if (host.length > 253 || !/\.[a-z]{2,63}$/.test(host)
			|| /\.(alt|arpa|corp|example|home|internal|intranet|invalid|lan|local|localdomain|onion|private|test)$/.test(host)
			|| /\d{1,3}(?:\.\d{1,3}){3}/.test(host)) return null;
		for (const label of host.split('.')) {
			if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')
				|| ['localhost', 'metadata', 'instance-data'].includes(label)) return null;
		}
		return host;
	}

	function uint16(value: number) {
		return Number.isInteger(value) && value >= 0 && value <= 65535;
	}

	// Match http-wire's autodiscover_srv_lookup ordering, including ties and repeated targets.
	function rank(a: AutodiscoverSrvEndpoint, b: AutodiscoverSrvEndpoint) {
		return a.priority - b.priority || b.weight - a.weight
			|| (a.target < b.target ? -1 : a.target > b.target ? 1 : 0);
	}

	function snapshot(status: AutodiscoverSrvStatus | null) {
		if (!status || !Array.isArray(status.endpoints)) return null;
		const domain = hostname(status.domain);
		const { endpoints, pinnedTarget } = status;
		if (!domain || prefix.length + domain.length > 253 || endpoints.length > 32) return null;
		const rows: AutodiscoverSrvEndpoint[] = [];
		for (const item of endpoints) {
			if (item?.port !== 443 || !uint16(item.priority) || !uint16(item.weight)) return null;
			const target = hostname(item.target);
			const { priority, weight, dnsStatus } = item;
			if (!target || !['validated', 'pending', 'failed'].includes(dnsStatus)) return null;
			const index = rows.findIndex(row => row.target === target);
			const row = { target, priority, weight, port: 443, dnsStatus };
			if (index === -1) rows.push(row);
			else if (rows[index].dnsStatus !== dnsStatus) return null;
			else if (rank(row, rows[index]) < 0) rows[index] = row;
		}
		const pinned = pinnedTarget === null ? null : hostname(pinnedTarget);
		if (pinnedTarget !== null && !rows.some(row => row.target === pinned)) return null;
		return { domain, pinned, rows: rows.sort(rank) };
	}
</script>

<script lang="ts">
	import { Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	type Change = (target: string) => void | Promise<void>;
	let { status, busy = false, onPin, onUnpin }: {
		/** Replace after a change. Only the parent can confirm a pin against fresh DNS evidence. */
		status: AutodiscoverSrvStatus | null;
		busy?: boolean;
		onPin?: Change;
		onUnpin?: Change;
	} = $props();

	const uid = $props.id();
	const copy = $derived(messages[$locale]);
	const view = $derived(snapshot(status));
	const blocked = $derived(view?.rows.some(row => row.dnsStatus !== 'validated'));
	let panel: HTMLElement;
	let heading: HTMLHeadingElement;
	let operation = $state.raw<{ source: NonNullable<typeof view>; result: 'saving' | 'sent' | 'error' }>();
	const result = $derived(operation?.result);
	const disabled = $derived(busy !== false || blocked || !!result);
	const rows = $derived(view?.rows.map(row => {
		const pinned = view?.pinned === row.target;
		const change = pinned ? onUnpin : onPin;
		return { ...row, pinned, change, key: (pinned ? 'unpin:' : 'pin:') + row.target };
	}) ?? []);

	// Only a snapshot received after settlement can confirm a same-domain write.
	$effect.pre(() => {
		if (operation && operation.source !== view
			&& (operation.result !== 'saving' || operation.source.domain !== view?.domain)) {
			operation = undefined;
		}
	});

	$effect.pre(() => {
		const enabled = disabled ? [] : rows.filter(row => typeof row.change === 'function');
		const active = document.activeElement;
		if (active instanceof HTMLButtonElement && panel?.contains(active)
			&& !enabled.some(row => row.key === active.dataset.srvAction)) {
			heading.focus();
		}
	});

	async function request(row: (typeof rows)[number]) {
		if (!view || disabled || !rows.includes(row) || typeof row.change !== 'function') return;
		const current = { source: view, result: 'saving' } as const;
		operation = current;
		let outcome: 'sent' | 'error';
		try {
			await row.change(row.target);
			outcome = 'sent';
		} catch {
			outcome = 'error';
		}
		if (operation === current && view?.domain === current.source.domain) {
			operation = { source: view, result: outcome };
		}
	}
</script>

<section class="srv-panel" lang={$locale} bind:this={panel} aria-labelledby="{uid}-title">
	<h2 id="{uid}-title" bind:this={heading} tabindex="-1">{copy.title}</h2>
	{#if !view}
		<p role="alert">{status == null ? copy.unavailable : copy.invalid}</p>
	{:else}
		<code><bdi dir="auto">{prefix}{view.domain}</bdi></code>
		<p id="{uid}-status" role="status">
			{#if result}{copy[result]}{:else if !rows.length}{copy.empty}{:else if blocked}{copy.blocked}{/if}
		</p>
		{#if rows.length}
			<ol aria-label={copy.list}>
				{#each rows as row, index (row.target)}
					<li>
						<div class="srv-row">
							<div class="srv-details">
								<strong id="{uid}-host-{index}"><bdi dir="auto">https://{row.target}:443/autodiscover/autodiscover.xml</bdi></strong>
								<div class="srv-meta">
									<span>{copy.priority} {row.priority}</span>
									<span>{copy.weight} {row.weight}</span>
									<span class="srv-state" class:srv-valid={row.dnsStatus === 'validated'}
										class:srv-failed={row.dnsStatus === 'failed'}>{copy[row.dnsStatus]}</span>
									{#if row.pinned}<span class="srv-state srv-pinned">{copy.pinned}</span>{/if}
								</div>
							</div>
							{#if typeof row.change === 'function'}
								<Button variant="secondary" data-srv-action={row.key} {disabled}
									aria-labelledby="{uid}-action-{index} {uid}-host-{index}"
									aria-describedby="{uid}-status" onclick={() => void request(row)}>
									<span id="{uid}-action-{index}">{row.pinned ? copy.unpin : copy.pin}</span>
								</Button>
							{/if}
						</div>
					</li>
				{/each}
			</ol>
		{/if}
	{/if}
</section>

<style>
	.srv-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		padding: var(--space-4);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	h2, p, ol { margin: 0; }
	h2 { font-size: var(--text-xl); margin-bottom: var(--space-3); }
	code { font-family: var(--font-mono); }
	code + p:not(:empty), ol { margin-top: var(--space-3); }
	ol { padding-inline-start: var(--space-6); }
	li { padding-block: var(--space-3); border-top: 1px solid var(--border-default); }
	li::marker { font-weight: var(--weight-semibold); }
	.srv-row, .srv-meta, .srv-state {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.srv-row { justify-content: space-between; }
	.srv-details { min-width: 0; }
	.srv-meta {
		margin-top: var(--space-2);
		color: var(--text-secondary);
		font-variant-numeric: tabular-nums;
	}
	.srv-state {
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.srv-state::before {
		content: '';
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		border-radius: var(--radius-full);
		background: currentcolor;
	}
	.srv-valid { color: var(--success-fg); background: var(--success-bg); }
	.srv-failed { color: var(--danger-fg); background: var(--danger-bg); }
	.srv-pinned { color: var(--accent-fg-on-subtle); background: var(--accent-subtle); }
	.srv-panel :global(button) {
		min-height: var(--control-height);
		height: auto;
		padding-block: var(--space-1);
		white-space: normal;
		max-width: 100%;
	}

	@media (pointer: coarse), (max-width: 767px) {
		.srv-panel :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus, .srv-panel :global(button:focus-visible) {
			outline: none;
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		.srv-panel, li, .srv-panel :global(button) { border-color: ButtonBorder; box-shadow: none; }
		.srv-state { border: 1px solid CanvasText; color: CanvasText; }
		.srv-state::before { border: 1px solid CanvasText; }
		.srv-panel :global(button:disabled) { border-color: GrayText; color: GrayText; opacity: 1; }
		h2:focus, .srv-panel :global(button:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
