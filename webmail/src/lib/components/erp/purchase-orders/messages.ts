import type { Locale } from '$lib/i18n';

interface Messages {
	title: string;
	preview: string;
	cap: string;
	asOf: string;
	total: string;
	matrix: (app: string) => string;
	upTo: (amount: string) => string;
	unavailable: string;
	empty: string;
	invalidAmount: string;
	revoked: string;
	invalidPolicy: string;
	selfApproval: string;
	overBudget: (excess: string) => string;
	approvals: (reviewer: string, remaining: string) => string;
}

export const messages: Record<Locale, Messages> = {
	en: {
		title: 'Purchase order budget',
		preview: 'Preview only. No order or approval request will be sent.',
		cap: 'Budget cap',
		asOf: 'Budget as of',
		total: 'Order total',
		matrix: (app) => `Review levels in ${app}`,
		upTo: (amount) => `Up to ${amount}`,
		unavailable: 'Requester cannot approve',
		empty: 'Please enter the order total to see who must approve it.',
		invalidAmount: 'Please enter a positive amount with up to two decimal places and no grouping separators.',
		revoked: 'This preview is unavailable.',
		invalidPolicy: 'The budget or approval rules are unavailable. Please contact your administrator.',
		selfApproval: 'The requester cannot approve this order. Please ask for an independent reviewer.',
		overBudget: (excess) => `The order exceeds the budget cap by ${excess}. Please reduce the total.`,
		approvals: (reviewer, remaining) => `Approval required from ${reviewer}. This order would leave ${remaining} in the budget.`
	},
	zh: {
		title: '采购订单预算',
		preview: '此处仅供预览，不会发送订单或提交审批申请。',
		cap: '预算上限',
		asOf: '预算更新时间',
		total: '订单总额',
		matrix: (app) => `“${app}”中的审批层级`,
		upTo: (amount) => `不超过 ${amount}`,
		unavailable: '申请人不能自行审批',
		empty: '请您输入订单总额以查看审批人。',
		invalidAmount: '请您输入大于零的金额，最多保留两位小数，不要使用千位分隔符。',
		revoked: '此预览不可用。',
		invalidPolicy: '预算或审批规则不可用。请您联系管理员。',
		selfApproval: '申请人不能审批自己的订单。请您联系管理员另行指定审批人。',
		overBudget: (excess) => `订单总额超出预算上限 ${excess}。请您降低订单总额。`,
		approvals: (reviewer, remaining) => `此订单须由${reviewer}审批。下单后剩余预算为 ${remaining}。`
	},
	de: {
		title: 'Budget für die Bestellung',
		preview: 'Nur Vorschau. Es wird weder eine Bestellung noch ein Genehmigungsantrag versendet.',
		cap: 'Budgetobergrenze',
		asOf: 'Budgetstand',
		total: 'Bestellsumme',
		matrix: (app) => `Freigabestufen in „${app}“`,
		upTo: (amount) => `Bis einschließlich ${amount}`,
		unavailable: 'Keine Selbstgenehmigung',
		empty: 'Geben Sie bitte die Bestellsumme ein, um die zuständige Person zu sehen.',
		invalidAmount: 'Geben Sie bitte einen positiven Betrag mit höchstens zwei Nachkommastellen ohne Tausendertrennzeichen ein.',
		revoked: 'Diese Vorschau ist nicht verfügbar.',
		invalidPolicy: 'Das Budget oder die Genehmigungsregeln sind nicht verfügbar. Bitte wenden Sie sich an Ihre Administration.',
		selfApproval: 'Die antragstellende Person darf die eigene Bestellung nicht genehmigen. Bitten Sie um eine unabhängige Prüfung.',
		overBudget: (excess) => `Die Bestellung überschreitet das Budget um ${excess}. Bitte reduzieren Sie die Bestellsumme.`,
		approvals: (reviewer, remaining) => `Genehmigung durch ${reviewer} erforderlich. Nach der Bestellung verbleiben ${remaining}.`
	}
};
