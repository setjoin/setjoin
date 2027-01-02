<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Lot and serial selection',
		hint: 'Please pick the stock that expires first (FEFO). Expiry dates include the full UTC day.',
		lot: 'Lot', serial: 'Serial number', expiry: 'Expiry (UTC)', available: 'Available',
		recommended: 'Recommended', selected: 'Selected for picking', select: 'Select',
		empty: 'No stock to display.',
		revoked: 'Access revoked.',
		invalid: 'Please check the lot and serial numbers. Each must be present and unique.',
		none: 'No stock is eligible for picking.',
		expired: 'Expired', invalidExpiry: 'Invalid expiry date',
		unavailable: 'Out of stock', invalidQuantity: 'Invalid quantity',
	};

	const messages = {
		en,
		zh: {
			title: '选择批次或序列号',
			hint: '请您优先拣选最早到期的库存（FEFO）。有效期截至到期日当天结束（UTC）。',
			lot: '批号', serial: '序列号', expiry: '到期日（UTC）', available: '可用数量',
			recommended: '建议优先拣选', selected: '已选定拣选对象', select: '选择',
			empty: '暂无库存记录。',
			revoked: '访问权限已撤销。',
			invalid: '请您核对批号和序列号，确保各项编号完整且不重复。',
			none: '没有可拣选的库存。',
			expired: '已过期', invalidExpiry: '到期日无效',
			unavailable: '无库存', invalidQuantity: '数量无效',
		},
		de: {
			title: 'Chargen und Seriennummern auswählen',
			hint: 'Kommissionieren Sie zuerst den Bestand mit dem frühesten Verfallsdatum (FEFO). Die Ware ist bis zum Ende des Verfallstags (UTC) gültig.',
			lot: 'Charge', serial: 'Seriennummer', expiry: 'Verfallsdatum (UTC)', available: 'Verfügbar',
			recommended: 'Empfohlen', selected: 'Zur Kommissionierung ausgewählt', select: 'Auswählen',
			empty: 'Keine Bestände vorhanden.',
			revoked: 'Zugriff entzogen.',
			invalid: 'Prüfen Sie bitte, ob alle Chargen- und Seriennummern vorhanden und eindeutig sind.',
			none: 'Kein Bestand zur Kommissionierung verfügbar.',
			expired: 'Abgelaufen', invalidExpiry: 'Ungültiges Verfallsdatum',
			unavailable: 'Nicht vorrätig', invalidQuantity: 'Ungültige Menge',
		},
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { SvelteDate } from 'svelte/reactivity';
	import { Badge, Button, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import {
		scopedLots, stockScope, type LotChoice, type StockRecord, type StockScope, type TrackedStock,
	} from './lotExpiry';

	interface Props {
		/** The host supplies the effective ERP capability and current session scope. */
		enabled?: boolean;
		activeCompanyId?: string | null;
		identityId?: string | null;
		stock?: readonly StockRecord[];
		/** Local selection only. The inventory reducer must validate the actual stock movement. */
		onPick?: (item: TrackedStock) => void;
	}

	let { enabled = false, activeCompanyId, identityId, stock = [], onPick }: Props = $props();
	const uid = $props.id();
	const text = $derived({
		...messages[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'long' }),
		quantity: new Intl.NumberFormat(localeCode(), { maximumSignificantDigits: 17 }),
	});

	let checkedAt = $state.raw(new SvelteDate(Date.now()));
	let selected = $state.raw<{ scope: StockScope; row: LotChoice } | null>(null);
	const scope = $derived(stockScope(enabled, activeCompanyId, identityId));
	const inventory = $derived(scope && scopedLots(stock, scope, checkedAt.toISOString().slice(0, 10)));
	const choices = $derived(inventory?.choices);
	const revokedCount = $derived(inventory?.revokedCount ?? 0);
	const first = $derived(choices?.[0]?.blocked === null ? choices[0] : null);
	const picked = $derived(selected && selected.scope === scope ? eligibleChoice(selected.row) : undefined);

	function eligibleChoice(row: LotChoice) {
		return choices?.find(current => current.stock === row.stock && current.key === row.key && !current.blocked);
	}

	$effect.pre(() => {
		if (selected && !picked) selected = null;
	});

	$effect(() => {
		if (!scope) return;
		let timer: number;
		function refresh() {
			const now = Date.now();
			checkedAt = new SvelteDate(now);
			const midnight = new SvelteDate(now).setUTCHours(24, 0, 0, 0);
			timer = window.setTimeout(refresh, Math.max(1, midnight - Date.now()));
		}
		refresh();
		return () => window.clearTimeout(timer);
	});

	function pick(row: LotChoice) {
		const item = row.stock;
		// Recheck retained stock on every pick. Reservations can change within the same UTC day.
		checkedAt = new SvelteDate(Date.now());
		if (!scope || item.companyId !== scope.companyId || item.identityId !== scope.identityId ||
			item.revoked !== false || picked?.stock === item) return;
		if (!eligibleChoice(row)) return;
		selected = { scope, row };
		onPick?.(item);
	}
</script>

{#if scope}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<p>{text.hint}</p>
			<p class="status" role="status" aria-live="polite" aria-atomic="true">
				{#if !choices}
					{text.invalid}
				{:else if !choices.length && !revokedCount}
					{text.empty}
				{:else if !first}
					{text.none}
				{:else}
					{@const current = picked ?? first}
					<strong>{picked ? text.selected : text.recommended}</strong>
					· {text[current.stock.tracking]} <bdi>{current.stock.number}</bdi>
					{#if current.expiry !== null}
						· {text.expiry} {text.date.format(current.expiry)}
					{/if}
				{/if}
			</p>
			{#if choices?.length || revokedCount}
				<ol>
					{#each choices ?? [] as row, index (JSON.stringify([scope, row.key]))}
						{@const item = row.stock}
						{@const available = row.stock.available}
						{@const name = text[item.tracking] + ' ' + item.number}
						{@const description = uid + '-stock-' + index}
						<li>
							<div class="details">
								<strong>{text[item.tracking]} <bdi>{item.number}</bdi></strong>
								<div id={description}>
									{#if row.expiry !== null}
										<span>{text.expiry} <time datetime={item.expiresOn}>{text.date.format(row.expiry)}</time></span>
									{/if}
									{#if Number.isFinite(available)}
										<span>{text.available} {text.quantity.format(available)}</span>
									{/if}
								</div>
							</div>
							{#if row.blocked}
								<span id={description + '-state'}><Badge dot variant="danger" label={text[row.blocked]} /></span>
							{:else if row === first}
								<Badge dot variant="accent" label={text.recommended} />
							{/if}
							<Button
								variant={row === (picked ?? first) ? 'primary' : 'secondary'}
								aria-label={text.select + ' ' + name}
								aria-describedby={row.blocked ? description + ' ' + description + '-state' : description}
								aria-pressed={row === picked}
								disabled={row.blocked !== null}
								onclick={() => pick(row)}
							>{text.select}</Button>
						</li>
					{/each}
					{#each Array(revokedCount) as _, index (index)}
						<li>{text.revoked}</li>
					{/each}
				</ol>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}

	p, ol { margin: 0; }
	p, .details span { color: var(--text-secondary); }

	.status {
		margin-block-start: var(--space-2);
		padding: var(--space-3);
		background: var(--surface-sunken);
		color: var(--text-primary);
		border-radius: var(--radius-sm);
	}

	ol {
		padding: 0;
		list-style: none;
	}

	li {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
		padding-block: var(--space-3);
		border-block-end: thin solid var(--border-default);
	}

	.details { min-width: 0; margin-inline-end: auto; }

	.details div {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1) var(--space-3);
	}

	bdi { font-family: var(--font-mono); }
	li :global(.badge) { font-size: var(--text-sm); }
	li :global(button[aria-pressed='true']) { text-decoration: underline; }
</style>
