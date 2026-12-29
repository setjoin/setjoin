<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import {
		AccountingError, type createV031AccountingClient, type FiscalPeriodTransitionRequest
	} from '$lib/api/erp/v031Accounting';
	import JournalVoucher from '$lib/components/erp/double-entry/JournalVoucher.svelte';
	import type { Voucher } from '$lib/components/erp/double-entry/voucher';
	import FiscalPeriods from '$lib/components/erp/fiscal-periods/FiscalPeriods.svelte';
	import { copy } from '$lib/components/erp/fiscal-periods/copy';
	import {
		canAccessPeriod, validPeriod, type CompanyScope, type FiscalPeriod, type FxSnapshot
	} from '$lib/components/erp/fiscal-periods/validator';
	import { Button, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';

	interface AccountingSnapshot {
		tenantId: string;
		actorId: string;
		period: FiscalPeriod;
		fx?: FxSnapshot;
		voucher?: Voucher;
		accounts?: { cash: string; revenue: string };
	}

	interface PageData extends CompanyScope {
		enabled?: unknown;
		tenantId?: string;
		snapshot?: AccountingSnapshot | null;
		liveClient?: Pick<ReturnType<typeof createV031AccountingClient>, 'fiscalPeriodTransition'>;
	}

	let { data = { enabled: false } }: { data?: PageData } = $props();
	const fiscal = $derived(copy[$locale]);

	function own<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
		// Track key presence on reactive props without evaluating an accessor.
		if (!source || typeof source !== 'object' || !(key in source)) return undefined;
		const desc = Object.getOwnPropertyDescriptor(source, key);
		return desc && Object.prototype.hasOwnProperty.call(desc, 'value') ? desc.value : undefined;
	}

	function hasFields<T extends object>(record: T | undefined, ...keys: (keyof T)[]): record is T {
		return !!record && keys.every(key => own(record, key) !== undefined);
	}

	// Preview components iterate these arrays and read each row directly.
	function hasItems<T>(items: readonly T[], valid: (item: T) => boolean): boolean {
		if (!Array.isArray(items) || Object.getPrototypeOf(items) !== Array.prototype) return false;
		for (let i = 0; i < items.length; i++) {
			const item = own(items, i);
			if (item === undefined || !valid(item)) return false;
		}
		return true;
	}

	const enabled = $derived(own(data, 'enabled') === true);
	const client = $derived(enabled ? own(data, 'liveClient') : undefined);
	const tenantId = $derived(enabled ? own(data, 'tenantId') : undefined);
	// V031 has no access probe. Keep denials for this mount across client and snapshot refreshes.
	const deniedScopes = new SvelteSet<string>();

	const labels = $derived({
		en: {
			title: 'Accounting preview', chart: 'Chart of accounts', cash: 'Cash', revenue: 'Sales revenue',
			live: 'Live accounting', company: 'Company', pending: 'Submitting period change…',
			success: 'Closing started.', error: 'Could not confirm the change. Check the period before retrying.',
			stale: 'Accounting unavailable. Check your company and access.'
		},
		zh: {
			title: '会计预览', chart: '会计科目表', cash: '库存现金', revenue: '主营业务收入',
			live: '实时会计', company: '公司', pending: '正在提交会计期间更改…',
			success: '已开始结账。', error: '无法确认更改。请先核对会计期间，再重试。',
			stale: '会计信息不可用。请检查当前公司和访问权限。'
		},
		de: {
			title: 'Buchhaltungsvorschau', chart: 'Kontenplan', cash: 'Kasse', revenue: 'Umsatzerlöse',
			live: 'Live-Buchhaltung', company: 'Unternehmen', pending: 'Abschluss wird gestartet…',
			success: 'Abschluss gestartet.', error: 'Änderung unbestätigt. Vor erneutem Versuch die Periode prüfen.',
			stale: 'Buchhaltung nicht verfügbar. Bitte Unternehmen und Zugriffsrechte prüfen.'
		}
	}[$locale]);

	// Both local previews share the same synthetic company and identity.
	const companyId = 'preview-company';
	const actorId = 'preview-reviewer';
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
	const demo = { accounts, voucher, period, fx, actorId, membership, scopeKey: null };

	// Current membership comes from the host, independently of retained records.
	const view = $derived.by(() => {
		if (!enabled) return null;
		const snapshot = own(data, 'snapshot');
		const activeCompanyId = own(data, 'activeCompanyId');
		const actorId = own(data, 'actorId');
		const membership = own(data, 'membership');
		if (!client && snapshot === undefined && tenantId === undefined &&
			activeCompanyId === undefined && actorId === undefined && membership === undefined) {
			return demo;
		}
		if (!snapshot || typeof tenantId !== 'string' || !tenantId || !actorId ||
			own(snapshot, 'tenantId') !== tenantId || own(snapshot, 'actorId') !== actorId ||
			!hasFields(membership, 'companyId', 'actorId', 'revoked') ||
			(client && typeof own(client, 'fiscalPeriodTransition') !== 'function')) return null;

		const period = own(snapshot, 'period');
		const fx = own(snapshot, 'fx');
		if (!hasFields(period, 'companyId', 'id', 'start', 'end', 'state') ||
			(fx && !hasFields(fx, 'companyId', 'baseCurrency', 'requiredCurrencies', 'rates', 'asOf', 'maxAgeMs')) ||
			!canAccessPeriod({ activeCompanyId, actorId, membership }, period, fx) || !validPeriod(period)) return null;

		const scopeKey = JSON.stringify([tenantId, actorId, activeCompanyId]);
		if (deniedScopes.has(scopeKey)) return null;

		const voucher = own(snapshot, 'voucher');
		const accounts = own(snapshot, 'accounts');
		if (voucher && (!hasFields(voucher, 'companyId', 'reference', 'date', 'currency', 'status', 'lines') ||
			voucher.companyId !== activeCompanyId)) return null;
		if (!client) {
			if (accounts && !hasFields(accounts, 'cash', 'revenue')) return null;
			if (voucher && !hasItems(voucher.lines, line => hasFields(line, 'account', 'debit', 'credit'))) return null;
			if (fx && (!hasItems(fx.rates, rate => hasFields(rate, 'currency', 'rate', 'quotedAt')) ||
				!hasItems(fx.requiredCurrencies, currency => typeof currency === 'string'))) return null;
		}
		return { scopeKey, actorId, membership, period, fx, voucher, accounts };
	});

	// A chart refresh must not reseed the draft for the same immutable voucher.
	const previewVoucher = $derived(view?.voucher);

	function hasChartCodes({ cash, revenue }: NonNullable<AccountingSnapshot['accounts']>) {
		return typeof cash === 'string' && !!cash.trim() &&
			typeof revenue === 'string' && !!revenue.trim() && cash !== revenue;
	}

	// Equivalent refreshes keep the submission lock. Losing access ends this lifetime
	// even if the same company and period are subsequently selected again.
	const context = $derived(view && client ? JSON.stringify([
		view.scopeKey, view.period.id, view.period.state
	]) : null);
	let status = $state<'idle' | 'pending' | 'success' | 'error' | 'stale'>('idle');
	let lifetime: AbortSignal;
	$effect.pre(() => {
		void context;
		void client;
		lifetime = getAbortSignal();
		status = 'idle';
	});

	// V031 only provides commands. Never mutate on mount or send preview values.
	async function startClosing() {
		const sender = client;
		const send = own(sender, 'fiscalPeriodTransition');
		if (!sender || typeof send !== 'function' || !context || !tenantId || !view?.scopeKey ||
			view.period.state !== 'open' || (status !== 'idle' && status !== 'error')) return;
		const scopeKey = view.scopeKey;
		const source = context;
		const signal = lifetime;
		const stillCurrent = () => !signal.aborted && client === sender && context === source;
		const request: FiscalPeriodTransitionRequest = {
			tenantId, companyId: view.period.companyId, periodId: view.period.id, state: 'closing'
		};
		status = 'pending';
		try {
			await send.call(sender, request, { enabled: true, signal, stillCurrent });
			if (stillCurrent()) status = 'success';
		} catch (error) {
			if (!stillCurrent()) return;
			if (error instanceof AccountingError && [401, 403].includes(error.problem.status)) {
				deniedScopes.add(scopeKey);
				return;
			}
			status = error instanceof DOMException && error.name === 'AbortError' ? 'stale' : 'error';
		}
	}
</script>

{#if enabled}
	<div class="accounting" lang={$locale}>
		<h1>{client ? labels.live : labels.title}</h1>
		{#if !view || status === 'stale'}
			<p role="status">{labels.stale}</p>
		{:else if client}
			<Card title={fiscal.title}>
				<p>{labels.company} <bdi>{view.period.companyId}</bdi> · <bdi>{view.period.id}</bdi>
					· {view.period.start} – {view.period.end}</p>
				{#if status === 'error'}
					<p role="alert">{labels.error}</p>
				{:else}
					<p role="status">{status === 'idle' ? fiscal.state[view.period.state] : labels[status]}</p>
				{/if}
				{#if view.period.state === 'open'}
					<Button disabled={status === 'pending' || status === 'success'} onclick={() => void startClosing()}>
						{fiscal.action.open}
					</Button>
				{/if}
			</Card>
		{:else}
			{@const company = { status: 'active', companyId: view.period.companyId, identityId: view.actorId } as const}
			{#if view.accounts && hasChartCodes(view.accounts)}
				<Card title={labels.chart}>
					<dl>
						<dt>{view.accounts.cash}</dt>
						<dd>{labels.cash}</dd>
						<dt>{view.accounts.revenue}</dt>
						<dd>{labels.revenue}</dd>
					</dl>
				</Card>
			{/if}
			{#key tenantId}
				<JournalVoucher enabled {company} voucher={previewVoucher} />
				<FiscalPeriods enabled activeCompanyId={company.companyId} actorId={view.actorId}
					membership={view.membership} period={view.period} fx={view.fx} canReopen={view === demo} />
			{/key}
		{/if}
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
