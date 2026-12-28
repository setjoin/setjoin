<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Customer invoice preview',
		unavailable: 'This preview is unavailable.',
		dispatch: 'MailSet dispatch',
		ready: 'Ready',
		blocked: 'Blocked',
		notice: 'This preview does not send or queue the invoice.',
		invoice: 'Please select a customer invoice.',
		issueDate: 'Please check the invoice date.',
		amount: 'Please check the invoice total and currency.',
		terms: 'Please check the due dates and ensure the installments cover the full invoice amount.',
		recipient: 'Please provide a valid recipient email address.',
		taxId: 'Please provide the customer’s tax ID.',
		schedule: 'Payment schedule',
		issued: 'Invoice date',
		due: 'Due date',
		share: 'Share',
		installment: 'Amount due',
		total: 'Invoice total'
	};

	const copy = {
		en,
		zh: {
			title: '客户发票预览',
			unavailable: '此预览暂不可用。',
			dispatch: '通过 MailSet 发送',
			ready: '可发送',
			blocked: '暂无法发送',
			notice: '预览不会发送发票，也不会将其加入发送队列。',
			invoice: '请您选择一张客户发票。',
			issueDate: '请您核对开票日期。',
			amount: '请您核对发票总额和币种。',
			terms: '请您核对各期到期日，并确认各期金额合计与发票总额一致。',
			recipient: '请您提供有效的收件人邮箱地址。',
			taxId: '请您提供客户的纳税人识别号。',
			schedule: '付款计划',
			issued: '开票日期',
			due: '到期日',
			share: '占比',
			installment: '应付金额',
			total: '发票总额'
		},
		de: {
			title: 'Vorschau der Kundenrechnung',
			unavailable: 'Diese Vorschau ist nicht verfügbar.',
			dispatch: 'Versand über MailSet',
			ready: 'Bereit',
			blocked: 'Gesperrt',
			notice: 'Die Vorschau versendet die Rechnung nicht und stellt sie auch nicht in die Warteschlange.',
			invoice: 'Bitte wählen Sie eine Kundenrechnung aus.',
			issueDate: 'Bitte prüfen Sie das Rechnungsdatum.',
			amount: 'Bitte prüfen Sie den Rechnungsbetrag und die Währung.',
			terms: 'Bitte prüfen Sie die Fälligkeiten und stellen Sie sicher, dass die Raten den Gesamtbetrag abdecken.',
			recipient: 'Bitte geben Sie eine gültige E-Mail-Adresse des Empfängers an.',
			taxId: 'Bitte geben Sie die Steuernummer des Kunden an.',
			schedule: 'Zahlungsplan',
			issued: 'Rechnungsdatum',
			due: 'Fällig am',
			share: 'Anteil',
			installment: 'Fälliger Betrag',
			total: 'Rechnungsbetrag'
		}
	} satisfies Record<Locale, typeof en>;

	// Keep cents exact even when converting the full balance to a float would lose a cent.
	function money(formatter: Intl.NumberFormat, minor: number): string {
		const cents = String(minor % 100).padStart(2, '0');
		return formatter.formatToParts(BigInt(minor) / BigInt(100))
			.map((part) => part.type === 'fraction' ? cents : part.value).join('');
	}
</script>

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale, localeCode } from '$lib/i18n';
	import { validateCustomerInvoice, type CustomerInvoice } from './customerInvoice';

	let { enabled = false, activeCompanyId, revoked, invoice }: {
		enabled?: boolean;
		/** Current session scope and access must update independently of a retained invoice. */
		activeCompanyId?: string | null;
		revoked?: boolean;
		invoice?: CustomerInvoice | null;
	} = $props();

	const preview = $derived.by(() => {
		if (enabled !== true || revoked !== false
			|| typeof activeCompanyId !== 'string' || !activeCompanyId.trim()
			|| (invoice != null && invoice.companyId !== activeCompanyId)) return null;
		return validateCustomerInvoice(invoice);
	});
	const text = $derived({
		...copy[$locale],
		date: new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' }),
		percent: new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 2 })
	});
	const currency = $derived.by(() => {
		void $locale;
		if (!preview?.schedule || !invoice) return null;
		return new Intl.NumberFormat(localeCode(), {
			style: 'currency', currency: invoice.currency, currencyDisplay: 'code'
		});
	});
</script>

{#if enabled === true}
	<section lang={$locale} aria-label={text.title}>
		<Card title={text.title}>
			<div role="status" aria-live="polite" aria-atomic="true">
				{#if preview}
					<div class="dispatch">
						<strong>{text.dispatch}</strong>
						<Badge dot variant={preview.ready ? 'success' : 'warning'}
							label={preview.ready ? text.ready : text.blocked} />
					</div>
					{#if preview.blockers.length}
						<ul>
							{#each preview.blockers as reason (reason)}
								<li>{text[reason]}</li>
							{/each}
						</ul>
					{/if}
				{:else}
					{text.unavailable}
				{/if}
			</div>
			{#if preview}
				<p>{text.notice}</p>
			{/if}

			{#if preview?.schedule && invoice && currency}
				<table>
					<caption>
						<strong>{text.schedule}</strong>
						<span>{text.issued} <time datetime={invoice.issueDate}>{text.date.format(Date.parse(invoice.issueDate))}</time></span>
					</caption>
					<thead>
						<tr>
							<th scope="col">{text.due}</th>
							<th scope="col">{text.share}</th>
							<th scope="col">{text.installment}</th>
						</tr>
					</thead>
					<tbody>
						{#each preview.schedule as row (row.dueDate)}
							<tr>
								<th scope="row">
									<time datetime={row.dueDate}>{text.date.format(Date.parse(row.dueDate))}</time>
								</th>
								<td>{text.percent.format(row.shareBps / 10_000)}</td>
								<td>{money(currency, row.amountMinor)}</td>
							</tr>
						{/each}
					</tbody>
					<tfoot>
						<tr>
							<th scope="row" colspan="2">{text.total}</th>
							<td>{money(currency, invoice.totalMinor)}</td>
						</tr>
					</tfoot>
				</table>
			{/if}
		</Card>
	</section>
{/if}

<style>
	section {
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	.dispatch {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	strong, tfoot {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
	}

	ul {
		margin: var(--space-2) 0;
		padding-inline-start: var(--space-4);
	}

	p, caption span {
		display: block;
		margin: var(--space-1) 0 0;
		color: var(--text-secondary);
	}

	table {
		width: 100%;
		margin-block-start: var(--space-5);
		border-collapse: collapse;
		font-variant-numeric: tabular-nums;
	}

	caption, th:first-child {
		text-align: start;
	}

	caption {
		padding-block-end: var(--space-2);
	}

	th, td {
		padding-block: var(--space-2);
		border-bottom: 1px solid var(--border-subtle);
		text-align: end;
		font-weight: inherit;
	}

	th:not(:last-child), td:not(:last-child) {
		padding-inline-end: var(--space-3);
	}

	thead {
		font-weight: var(--weight-medium);
		color: var(--text-secondary);
	}

	tfoot th, tfoot td {
		border: 0;
		padding-block-end: 0;
	}
</style>
