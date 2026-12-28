<svelte:options runes={true} />

<script lang="ts">
	import JournalVoucher from '$lib/components/erp/double-entry/JournalVoucher.svelte';
	import type { Voucher } from '$lib/components/erp/double-entry/voucher';
	import FiscalPeriods from '$lib/components/erp/fiscal-periods/FiscalPeriods.svelte';
	import type { FiscalPeriod, FxSnapshot } from '$lib/components/erp/fiscal-periods/validator';
	import { Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	let { data = { enabled: false } }: { data?: { enabled?: unknown } } = $props();

	const labels = $derived({
		en: { title: 'Accounting preview', chart: 'Chart of accounts', cash: 'Cash', revenue: 'Sales revenue' },
		zh: { title: '会计预览', chart: '会计科目表', cash: '库存现金', revenue: '主营业务收入' },
		de: { title: 'Buchhaltungsvorschau', chart: 'Kontenplan', cash: 'Kasse', revenue: 'Umsatzerlöse' }
	}[$locale]);

	// Both local previews share the same synthetic company and identity.
	const companyId = 'preview-company';
	const actorId = 'preview-reviewer';
	const company = { status: 'active', companyId, identityId: actorId } as const;
	const membership = { companyId, actorId, revoked: false };
	const accounts = { cash: '1001', revenue: '6001' };
	const voucher: Voucher = {
		companyId, reference: 'JV-001', date: '2026-01-15', currency: 'CNY', status: 'draft',
		lines: [
			{ account: accounts.cash, debit: '12500', credit: '' },
			{ account: accounts.revenue, debit: '', credit: '12500' }
		]
	};
	const period: FiscalPeriod = {
		companyId, id: '2026-01', start: '2026-01-01', end: '2026-01-31', state: 'open'
	};
	const fx: FxSnapshot = {
		companyId, baseCurrency: voucher.currency, requiredCurrencies: [], rates: [],
		asOf: period.end + 'T23:59:59Z', maxAgeMs: 0
	};
</script>

{#if data?.enabled === true}
	<div class="accounting" lang={$locale}>
		<h1>{labels.title}</h1>
		<Card title={labels.chart}>
			<dl>
				<dt>{accounts.cash}</dt>
				<dd>{labels.cash}</dd>
				<dt>{accounts.revenue}</dt>
				<dd>{labels.revenue}</dd>
			</dl>
		</Card>
		<JournalVoucher enabled {company} {voucher} />
		<FiscalPeriods enabled activeCompanyId={companyId} {actorId} {membership} {period} {fx} canReopen />
	</div>
{/if}

<style>
	.accounting {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		align-content: start;
		gap: var(--space-4);
		width: 100%;
		max-width: 120ch;
		height: 100%;
		margin-inline: auto;
		padding: var(--space-4);
		overflow: auto;
		color: var(--text-primary);
	}

	h1 { margin: 0; font-size: var(--text-2xl); }

	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: var(--space-2) var(--space-4);
		margin: 0;
	}

	dt { font-variant-numeric: tabular-nums; }
	dd { margin: 0; overflow-wrap: anywhere; }
</style>
