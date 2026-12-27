<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import type { Locale } from '$lib/i18n';

	const states = ['Active', 'Disabled', 'Unprovisioned'] as const;
	const holds = ['None', 'Litigation', 'Discovery'] as const;

	/** Authorized display data. Quotas are logical limits, independent of allocated capacity. */
	export interface ExchangeArchiveMailbox {
		mailboxId: string;
		displayName: string;
		state: typeof states[number];
		primaryUsedBytes: number;
		primaryQuotaBytes: number;
		archiveUsedBytes: number;
		archiveQuotaBytes: number;
		/** Inclusive usage trigger supplied by the parent. Null means auto-expand is off. */
		autoExpandThresholdBytes: number | null;
		/** Null means unknown, distinct from a confirmed absence of a hold. */
		hold: typeof holds[number] | null;
		retentionPolicy: string | null;
	}

	function clean(value: string) {
		return typeof value === 'string' && value.length <= 256
			? value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').trim() : '';
	}

	function validBytes(value: number, minimum = 0) {
		return Number.isSafeInteger(value) && value >= minimum;
	}

	function snapshot(archives: readonly ExchangeArchiveMailbox[] | null) {
		if (!Array.isArray(archives) || archives.length > 500) return null;
		const ids = new SvelteSet<string>();
		const rows: ExchangeArchiveMailbox[] = [];
		for (const row of archives) {
			if (typeof row?.mailboxId !== 'string' || !/^[\w.:-]{1,128}$/.test(row.mailboxId)
				|| ids.has(row.mailboxId) || !states.includes(row.state)
				|| (row.hold !== null && !holds.includes(row.hold))
				|| !validBytes(row.primaryUsedBytes) || !validBytes(row.primaryQuotaBytes, 1)
				|| !validBytes(row.archiveUsedBytes) || !validBytes(row.archiveQuotaBytes, 1)
				|| (row.state === 'Unprovisioned' && row.archiveUsedBytes !== 0)
				|| (row.autoExpandThresholdBytes !== null
					&& (row.state !== 'Active' || !validBytes(row.autoExpandThresholdBytes, 1)))) return null;
			const displayName = clean(row.displayName);
			const retentionPolicy = row.retentionPolicy === null ? null : clean(row.retentionPolicy);
			if (!displayName || retentionPolicy === '') return null;
			ids.add(row.mailboxId);
			const { mailboxId, state, primaryUsedBytes, primaryQuotaBytes, archiveUsedBytes,
				archiveQuotaBytes, autoExpandThresholdBytes, hold } = row;
			rows.push({ mailboxId, displayName, state, primaryUsedBytes, primaryQuotaBytes,
				archiveUsedBytes, archiveQuotaBytes, autoExpandThresholdBytes, hold, retentionPolicy });
		}
		return rows;
	}

	const en = {
		title: 'In-Place Archive', unavailable: 'Archive status is unavailable. Please try again later.',
		empty: 'No archive mailboxes.', refresh: 'Refresh status', busy: 'Refreshing archive status…',
		failed: 'Could not refresh archive status. Please try again.',
		Active: 'Active', Disabled: 'Disabled', Unprovisioned: 'Not provisioned',
		primary: 'Primary mailbox', archive: 'Archive mailbox', full: 'Quota reached', over: 'Quota exceeded',
		expand: 'Auto-expand', off: 'Off', threshold: 'On · Usage threshold', reached: 'Threshold reached',
		None: 'No hold', Litigation: 'Litigation hold', Discovery: 'eDiscovery hold', unknown: 'Hold status unknown',
		policy: 'Retention policy', unassigned: 'Not assigned'
	};
	const copy = {
		en,
		zh: {
			title: '就地存档', unavailable: '暂时无法获取存档状态。请您稍后重试。',
			empty: '没有存档邮箱。', refresh: '刷新状态', busy: '正在刷新存档状态…',
			failed: '无法刷新存档状态。请您重试。',
			Active: '已启用', Disabled: '已禁用', Unprovisioned: '尚未预配',
			primary: '主邮箱', archive: '存档邮箱', full: '已达到配额上限', over: '已超出配额',
			expand: '自动扩容', off: '已关闭', threshold: '已开启 · 已用空间阈值', reached: '已达到阈值',
			None: '未设置保留', Litigation: '诉讼保留', Discovery: '电子数据展示保留', unknown: '保留状态未知',
			policy: '保留策略', unassigned: '未分配'
		},
		de: {
			title: 'In-Situ-Archiv', unavailable: 'Der Archivstatus ist nicht verfügbar. Versuchen Sie es später erneut.',
			empty: 'Keine Archivpostfächer vorhanden.', refresh: 'Status aktualisieren', busy: 'Archivstatus wird aktualisiert…',
			failed: 'Der Archivstatus konnte nicht aktualisiert werden. Versuchen Sie es erneut.',
			Active: 'Aktiv', Disabled: 'Deaktiviert', Unprovisioned: 'Nicht bereitgestellt',
			primary: 'Primäres Postfach', archive: 'Archivpostfach', full: 'Kontingent erreicht', over: 'Kontingent überschritten',
			expand: 'Automatische Erweiterung', off: 'Aus', threshold: 'Ein · Schwellenwert für die Belegung', reached: 'Schwellenwert erreicht',
			None: 'Keine Sperre', Litigation: 'Beweissicherungsverfahren', Discovery: 'eDiscovery-Sperre', unknown: 'Sperrstatus unbekannt',
			policy: 'Aufbewahrungsrichtlinie', unassigned: 'Nicht zugewiesen'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { archives, onRefresh }: {
		archives: readonly ExchangeArchiveMailbox[] | null;
		/** Publish a new snapshot on success and reject on failure. */
		onRefresh?: () => void | Promise<void>;
	} = $props();

	const id = $props.id();
	const text = $derived(copy[$locale]);
	const number = $derived(new Intl.NumberFormat($locale, { maximumFractionDigits: 2 }));
	const rows = $derived(snapshot(archives));
	// Replacing the snapshot or callback retires the old request and its feedback.
	const refresh = $derived(rows && typeof onRefresh === 'function' ? refreshControl(onRefresh) : null);
	let heading: HTMLHeadingElement;
	let header: HTMLElement;

	$effect.pre(() => {
		if (!refresh && header?.contains(document.activeElement)) heading.focus();
	});

	function refreshControl(request: () => void | Promise<void>) {
		let status = $state<'idle' | 'busy' | 'failed'>('idle');
		async function run() {
			if (status === 'busy') return;
			status = 'busy';
			try {
				await request();
				status = 'idle';
			} catch {
				status = 'failed';
			}
		}
		return { run, get status() { return status; } };
	}

	function size(bytes: number) {
		const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
		let unit = 0;
		while (bytes >= 1024 && unit < units.length - 1) {
			bytes /= 1024;
			unit++;
		}
		return number.format(bytes) + ' ' + units[unit];
	}
</script>

{#snippet quota(owner: string, label: string, used: number, limit: number)}
	{@const total = size(used) + ' / ' + size(limit)}
	<div class="quota">
		<div class="line">
			<span>{label}</span>
			<bdi dir="auto">{total}</bdi>
		</div>
		<meter aria-label={label} aria-describedby={owner} min="0" max={limit}
			value={String(Math.min(used, limit))} aria-valuetext={total}></meter>
		{#if used >= limit}
			<strong>{used > limit ? text.over : text.full}</strong>
		{/if}
	</div>
{/snippet}

<section aria-labelledby="{id}-title" lang={$locale}>
	<header bind:this={header}>
		<div class="line">
			<h2 bind:this={heading} id="{id}-title" tabindex="-1">{text.title}</h2>
			{#if refresh}
				<Button variant="secondary" aria-disabled={refresh.status === 'busy'} onclick={() => void refresh?.run()}>{text.refresh}</Button>
			{/if}
		</div>
		<p role="status">{refresh?.status === 'busy' ? text.busy : rows?.length === 0 ? text.empty : ''}</p>
	</header>
	{#if !rows}
		<p role="alert">{text.unavailable}</p>
	{:else}
		{#if refresh?.status === 'failed'}
			<p role="alert">{text.failed}</p>
		{/if}
		{#if rows.length}
			<ul>
				{#each rows as row, index (row.mailboxId)}
					{@const owner = id + '-mailbox-' + index}
					{@const threshold = row.autoExpandThresholdBytes}
					<li>
						<div class="line">
							<h3 id={owner}><bdi dir="auto">{row.displayName}</bdi></h3>
							<div class="badges">
								<Badge dot variant={row.state === 'Active' ? 'success' : 'info'} label={text[row.state]} />
								<Badge dot variant={row.hold === 'None' ? 'info' : 'warning'} label={text[row.hold ?? 'unknown']} />
							</div>
						</div>
						<div class="quotas">
							{@render quota(owner, text.primary, row.primaryUsedBytes, row.primaryQuotaBytes)}
							{@render quota(owner, text.archive, row.archiveUsedBytes, row.archiveQuotaBytes)}
						</div>
						<dl>
							<div>
								<dt>{text.expand}</dt>
								<dd>
									{#if threshold === null}
										{text.off}
									{:else}
										{text.threshold} <bdi dir="auto">{size(threshold)}</bdi>
										{#if row.archiveUsedBytes >= threshold}
											<strong>{text.reached}</strong>
										{/if}
									{/if}
								</dd>
							</div>
							<div>
								<dt>{text.policy}</dt>
								<dd>
									{#if row.retentionPolicy}
										<bdi class="policy" dir="auto">{row.retentionPolicy}</bdi>
									{:else}
										{text.unassigned}
									{/if}
								</dd>
							</div>
						</dl>
					</li>
				{/each}
			</ul>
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
	header p:not(:empty) { margin-top: var(--space-3); }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	ul { padding: 0; list-style: none; }
	li { padding-block: var(--space-4); border-top: 1px solid var(--border-default); }
	.line, dl, .quotas, .badges { display: flex; flex-wrap: wrap; align-items: baseline; gap: var(--space-2); }
	.line { justify-content: space-between; }
	dl, .quotas { column-gap: var(--space-6); }
	dl > div, .quota { min-width: 0; flex: 1 1 28ch; }
	dt, p { color: var(--text-secondary); }
	strong, [role="alert"] { color: var(--danger-fg); }
	strong { display: block; }
	.quota bdi { font-variant-numeric: tabular-nums; }
	meter { display: block; width: 100%; height: var(--space-4); accent-color: var(--accent); }
	.policy {
		display: inline-block;
		max-width: 100%;
		padding: var(--space-0-5) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}
	section :global(.badge), section :global(.sj-btn) {
		height: auto;
		white-space: normal;
		max-width: 100%;
		padding-block: var(--space-1);
		font-size: var(--text-sm);
	}
	section :global(.sj-btn) { min-height: var(--control-height); }
	section :global(.sj-btn[aria-disabled="true"]) { cursor: wait; color: var(--text-secondary); }

	@media (pointer: coarse), (max-width: 767px) {
		section :global(.sj-btn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: none) {
		h2:focus-visible, section :global(.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid var(--accent);
			outline-offset: var(--space-0-5);
			box-shadow: var(--focus-ring);
		}
	}

	@media (forced-colors: active) {
		li, section :global(.sj-btn) { border-color: ButtonBorder; box-shadow: none; }
		.policy, meter, section :global(.badge) { border: 1px solid CanvasText; }
		section :global(.sj-btn[aria-disabled="true"]) { color: GrayText; border-color: GrayText; }
		h2:focus-visible, section :global(.sj-btn:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
