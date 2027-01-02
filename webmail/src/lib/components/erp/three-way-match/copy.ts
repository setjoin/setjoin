import type { Locale } from '$lib/i18n';
import type { LineResult, MatchResult } from './threeWayMatch';

interface Copy {
	title: string;
	table: string;
	bill: string;
	order: string;
	receipt: string;
	tolerance: string;
	columns: Record<'lineId' | 'ordered' | 'received' | 'billed' | 'orderPrice' | 'billPrice' | 'result', string>;
	line: Record<LineResult, string>;
	status: Record<MatchResult, string>;
	request: string;
	requested: string;
	unconfirmed: string;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Three-way match',
		table: 'Line quantities and unit prices',
		bill: 'Vendor bill',
		order: 'Purchase order',
		receipt: 'Receipt',
		tolerance: 'Unit price tolerance',
		columns: {
			lineId: 'PO line', ordered: 'Ordered', received: 'Received', billed: 'Billed',
			orderPrice: 'PO unit price', billPrice: 'Billed unit price', result: 'Result'
		},
		line: { matched: 'Matched', quantity: 'Quantity mismatch', price: 'Outside tolerance', both: 'Quantity and price mismatch' },
		status: {
			unavailable: 'This information is unavailable.',
			matched: 'All lines match. The bill is eligible for payment release.',
			quantity: 'Payment blocked. Please reconcile the ordered, received and billed quantities.',
			price: 'Payment blocked. Please review unit prices outside the permitted tolerance.',
			both: 'Payment blocked. Please review the quantities and unit prices.',
			invalid: 'Payment blocked. Please check the document details and unit prices.',
			documents: 'Payment blocked. Please verify the purchase order, vendor and currency.',
			lines: 'Payment blocked. Please check for missing or duplicate lines and invalid quantities.',
			tolerance: 'Payment blocked. Please specify a tolerance of 0 to 10,000 whole basis points.'
		},
		request: 'Request payment release',
		requested: 'Payment release requested. No payment has been made.',
		unconfirmed: 'Payment release request unconfirmed. Check the bill status before trying again.'
	},
	zh: {
		title: '三单匹配',
		table: '明细行数量和单价',
		bill: '供应商发票',
		order: '采购订单',
		receipt: '收货单',
		tolerance: '单价允许偏差',
		columns: {
			lineId: '订单行', ordered: '订购数量', received: '收货数量', billed: '开票数量',
			orderPrice: '订单单价', billPrice: '发票单价', result: '匹配结果'
		},
		line: { matched: '匹配', quantity: '数量不符', price: '单价超出允许偏差', both: '数量和单价均不符' },
		status: {
			unavailable: '此信息不可用。',
			matched: '所有明细均匹配。您可以申请付款放行。',
			quantity: '付款已暂停。请您核对订购、收货和开票数量。',
			price: '付款已暂停。请您核对超出允许偏差的单价。',
			both: '付款已暂停。请您核对数量和单价。',
			invalid: '付款已暂停。请您检查单据信息和单价。',
			documents: '付款已暂停。请您核对采购订单、供应商和币种。',
			lines: '付款已暂停。请您检查是否有缺失或重复的明细行，或无效的数量。',
			tolerance: '付款已暂停。请您将允许偏差设为 0 至 10,000 之间的整数基点。'
		},
		request: '申请付款放行',
		requested: '已申请付款放行。尚未付款。',
		unconfirmed: '无法确认付款放行申请。请先核对发票状态再重试。'
	},
	de: {
		title: 'Drei-Wege-Abgleich',
		table: 'Mengen und Stückpreise je Position',
		bill: 'Lieferantenrechnung',
		order: 'Bestellung',
		receipt: 'Wareneingang',
		tolerance: 'Stückpreistoleranz',
		columns: {
			lineId: 'Bestellposition', ordered: 'Bestellt', received: 'Erhalten', billed: 'Berechnet',
			orderPrice: 'Stückpreis laut Bestellung', billPrice: 'Stückpreis laut Rechnung', result: 'Ergebnis'
		},
		line: { matched: 'Stimmt überein', quantity: 'Mengenabweichung', price: 'Außerhalb der Toleranz', both: 'Mengen- und Preisabweichung' },
		status: {
			unavailable: 'Diese Informationen sind nicht verfügbar.',
			matched: 'Alle Positionen stimmen überein. Sie können die Zahlungsfreigabe beantragen.',
			quantity: 'Zahlung gesperrt. Bitte gleichen Sie die bestellten, erhaltenen und berechneten Mengen ab.',
			price: 'Zahlung gesperrt. Bitte prüfen Sie die Stückpreise außerhalb der Toleranz.',
			both: 'Zahlung gesperrt. Bitte prüfen Sie die Mengen und Stückpreise.',
			invalid: 'Zahlung gesperrt. Bitte prüfen Sie die Belegdaten und Stückpreise.',
			documents: 'Zahlung gesperrt. Bitte prüfen Sie Bestellung, Lieferant und Währung.',
			lines: 'Zahlung gesperrt. Bitte prüfen Sie die Belege auf fehlende oder doppelte Positionen und ungültige Mengen.',
			tolerance: 'Zahlung gesperrt. Bitte geben Sie 0 bis 10.000 ganze Basispunkte als Toleranz an.'
		},
		request: 'Zahlungsfreigabe beantragen',
		requested: 'Zahlungsfreigabe beantragt. Es wurde keine Zahlung ausgeführt.',
		unconfirmed: 'Antrag auf Zahlungsfreigabe unbestätigt. Prüfen Sie vor einem erneuten Versuch den Rechnungsstatus.'
	}
};
