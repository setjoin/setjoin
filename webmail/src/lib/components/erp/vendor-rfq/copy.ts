import type { Locale } from '$lib/i18n';
import type { BidStatus } from './vendorRfq';

const en = {
	title: 'Request for quotation',
	unavailable: 'The request is unavailable. Please check the active company and request details.',
	revoked: 'Access has been revoked.',
	guidance: 'Please review each bid. No contract is awarded automatically.',
	asOf: 'Evaluated on',
	search: 'Filter vendors by name, ID or contact',
	directory: 'Vendor directory and catalog prices',
	evaluation: 'Bid evaluation',
	vendor: 'Vendor',
	contact: 'Contact',
	catalog: 'Catalog unit price',
	bid: 'Quoted unit price',
	delta: 'Difference per unit vs. catalog',
	total: 'Bid total',
	lead: 'Lead time (days)',
	through: 'Valid through (UTC)',
	state: 'Status',
	empty: 'There are no vendors for this request.',
	noMatch: 'No vendors match. Please change your search.',
	summary: (shown: string, total: string, current: string) =>
		`Vendors shown: ${shown} of ${total}. Bids available for review: ${current}.`,
	reasons: {
		current: 'Current', missing: 'No price provided', inactive: 'Inactive vendor',
		incomplete: 'Incomplete or invalid', mismatch: 'Terms do not match',
		future: 'Not yet valid', expired: 'Expired', superseded: 'Outdated revision'
	} satisfies Record<BidStatus, string>
};

export const copy = {
	en,
	zh: {
		title: '询价单',
		unavailable: '无法显示询价单。请您核对当前公司和询价单信息。',
		revoked: '访问权限已撤销。',
		guidance: '请您逐一审核报价。系统不会自动定标。',
		asOf: '评估日期',
		search: '按供应商名称、编号或联系人筛选',
		directory: '供应商名录与目录价格',
		evaluation: '报价评估',
		vendor: '供应商',
		contact: '联系人',
		catalog: '目录单价',
		bid: '报价单价',
		delta: '与目录单价之差',
		total: '报价总额',
		lead: '交货期（天）',
		through: '有效期至（UTC）',
		state: '状态',
		empty: '此询价单暂无供应商。',
		noMatch: '未找到匹配的供应商。请您调整搜索条件。',
		summary: (shown, total, current) => `共 ${total} 家供应商，显示 ${shown} 家。可审核的报价有 ${current} 份。`,
		reasons: {
			current: '有效', missing: '未提供价格', inactive: '供应商已停用',
			incomplete: '信息不完整或无效', mismatch: '条件不符',
			future: '尚未生效', expired: '已过期', superseded: '询价单版本已过期'
		}
	},
	de: {
		title: 'Angebotsanfrage',
		unavailable: 'Die Anfrage ist nicht verfügbar. Bitte prüfen Sie das aktive Unternehmen und die Anfragedaten.',
		revoked: 'Der Zugriff wurde entzogen.',
		guidance: 'Bitte prüfen Sie jedes Angebot. Der Zuschlag erfolgt nicht automatisch.',
		asOf: 'Stichtag',
		search: 'Lieferanten nach Name, ID oder Kontakt filtern',
		directory: 'Lieferantenverzeichnis und Katalogpreise',
		evaluation: 'Angebotsbewertung',
		vendor: 'Lieferant',
		contact: 'Kontakt',
		catalog: 'Katalogpreis pro Einheit',
		bid: 'Angebotspreis pro Einheit',
		delta: 'Differenz zum Katalogpreis pro Einheit',
		total: 'Angebotssumme',
		lead: 'Lieferzeit (Tage)',
		through: 'Gültig bis (UTC)',
		state: 'Status',
		empty: 'Für diese Anfrage sind keine Lieferanten hinterlegt.',
		noMatch: 'Keine passenden Lieferanten. Bitte ändern Sie Ihre Suche.',
		summary: (shown, total, current) =>
			`Angezeigte Lieferanten: ${shown} von ${total}. Angebote zur Prüfung: ${current}.`,
		reasons: {
			current: 'Gültig', missing: 'Keine Preisangabe', inactive: 'Inaktiver Lieferant',
			incomplete: 'Unvollständig oder ungültig', mismatch: 'Abweichende Konditionen',
			future: 'Noch nicht gültig', expired: 'Abgelaufen', superseded: 'Veraltete Version'
		}
	}
} satisfies Record<Locale, typeof en>;
