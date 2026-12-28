import { localeCode, type Locale } from '$lib/i18n';

const en = {
	title: 'Sales quotation',
	unavailable: 'This quotation is unavailable.',
	priceListLabel: 'Price list',
	inclusive: 'Tax included',
	exclusive: 'Tax excluded',
	validUntil: 'Valid through',
	line: 'Line',
	productLabel: 'Product',
	unit: 'Unit price',
	quantityLabel: 'Quantity',
	discountLabel: 'Discount (%)',
	add: 'Add line',
	remove: 'Remove line',
	list: 'List amount',
	discountAmount: 'Discount',
	net: 'Net amount',
	tax: 'Tax',
	total: 'Total including tax',
	limit: 'Discount limit per line',
	withinLimit: 'No discount approval is required.',
	required: 'Please request a discount review in Approvals.',
	pending: 'The discount request is pending in Approvals.',
	applied: 'Approvals has applied the discount.',
	denied: 'Approvals declined the discount. Please revise the quotation.',
	request: 'Request approval',
	requesting: 'Opening Approvals…',
	requested: 'Please check the request in Approvals.',
	failed: 'The request could not be confirmed. Please check Approvals before retrying.',
	quotation: 'Please check the quotation details, dates and discount limit.',
	priceList: 'No valid price list is available for this quotation.',
	empty: 'Please add a line.',
	product: 'Please select a product from this price list.',
	quantity: 'Please enter a positive whole number of up to 18 digits.',
	discount: 'Please enter 0 to 100 with up to two decimal places.'
};

export const messages = {
	en,
	zh: {
		title: '销售报价',
		unavailable: '此报价不可用。',
		priceListLabel: '价目表',
		inclusive: '含税',
		exclusive: '未税',
		validUntil: '有效期至',
		line: '报价行',
		productLabel: '产品',
		unit: '单价',
		quantityLabel: '数量',
		discountLabel: '折扣率（%）',
		add: '添加报价行',
		remove: '移除报价行',
		list: '原价合计',
		discountAmount: '折扣金额',
		net: '未税金额',
		tax: '税额',
		total: '含税总额',
		limit: '每行折扣上限',
		withinLimit: '此折扣无需审批。',
		required: '请您在“流程”中申请折扣审批。',
		pending: '“流程”正在处理您的折扣申请。',
		applied: '“流程”已核准并应用此折扣。',
		denied: '折扣申请已被驳回。请您修改报价。',
		request: '申请审批',
		requesting: '正在打开“流程”…',
		requested: '请您在“流程”中查看申请。',
		failed: '无法确认申请状态。重试前请您先查看“流程”。',
		quotation: '请您核对报价信息、日期和折扣上限。',
		priceList: '此报价没有可用的有效价目表。',
		empty: '请您添加报价行。',
		product: '请您选择价目表中的产品。',
		quantity: '请您输入不超过 18 位的正整数。',
		discount: '请您输入 0 到 100 之间的数值，最多保留两位小数。'
	},
	de: {
		title: 'Verkaufsangebot',
		unavailable: 'Dieses Angebot ist nicht verfügbar.',
		priceListLabel: 'Preisliste',
		inclusive: 'Inklusive Steuer',
		exclusive: 'Zuzüglich Steuer',
		validUntil: 'Gültig bis',
		line: 'Position',
		productLabel: 'Produkt',
		unit: 'Stückpreis',
		quantityLabel: 'Menge',
		discountLabel: 'Rabatt (%)',
		add: 'Position hinzufügen',
		remove: 'Position entfernen',
		list: 'Listenpreis gesamt',
		discountAmount: 'Rabatt',
		net: 'Nettobetrag',
		tax: 'Steuer',
		total: 'Bruttobetrag',
		limit: 'Rabattgrenze je Position',
		withinLimit: 'Für diesen Rabatt ist keine Genehmigung erforderlich.',
		required: 'Bitte beantragen Sie die Rabattfreigabe unter „Genehmigungen“.',
		pending: 'Ihr Rabattantrag wird unter „Genehmigungen“ bearbeitet.',
		applied: 'Der genehmigte Rabatt wurde angewendet.',
		denied: 'Der Rabatt wurde abgelehnt. Bitte überarbeiten Sie das Angebot.',
		request: 'Freigabe beantragen',
		requesting: '„Genehmigungen“ wird geöffnet…',
		requested: 'Bitte prüfen Sie den Antrag unter „Genehmigungen“.',
		failed: 'Der Antrag konnte nicht bestätigt werden. Bitte prüfen Sie vor einem erneuten Versuch „Genehmigungen“.',
		quotation: 'Bitte prüfen Sie die Angebotsdaten, die Gültigkeit und die Rabattgrenze.',
		priceList: 'Für dieses Angebot ist keine gültige Preisliste verfügbar.',
		empty: 'Bitte fügen Sie eine Position hinzu.',
		product: 'Bitte wählen Sie ein Produkt aus der Preisliste aus.',
		quantity: 'Bitte geben Sie eine positive ganze Zahl mit höchstens 18 Stellen ein.',
		discount: 'Bitte geben Sie einen Wert von 0 bis 100 mit höchstens zwei Nachkommastellen ein.'
	}
} satisfies Record<Locale, typeof en>;

// Keep even very large amounts exact. Intl supplies grouping, placement, decimal
// separator and currency precision. Only the fractional digits need replacing.
export function quotationFormat(currency: string) {
	const money = new Intl.NumberFormat(localeCode(), { style: 'currency', currency, currencyDisplay: 'code' });
	const digits = money.resolvedOptions().maximumFractionDigits ?? 0;
	const scale = 10n ** BigInt(digits);
	const percent = new Intl.NumberFormat(localeCode(), { style: 'percent', maximumFractionDigits: 2 });
	const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
	return {
		amount(minor: bigint) {
			const fraction = (minor % scale).toString().padStart(digits, '0');
			return money.formatToParts(minor / scale)
				.map(part => part.type === 'fraction' ? fraction : part.value).join('');
		},
		rate: (bps: number) => percent.format(bps / 10_000),
		day: (iso: string) => date.format(Date.parse(iso))
	};
}
