import type { VoucherExtraction } from './voucher';

export const voucher: VoucherExtraction = {
	scopeKey: 'session-a',
	extractionId: 'scan-17',
	access: 'readable',
	fileName: 'receipt-17.pdf',
	sha256: 'ab'.repeat(32),
	fields: {
		supplier: { value: 'Sample Supplies', confidenceBps: 9800 },
		reference: { value: 'V-17', confidenceBps: 9700 },
		date: { value: '2024-02-29', confidenceBps: 9900 },
		currency: { value: 'EUR', confidenceBps: 10000 },
		total: { value: '147.50', confidenceBps: 9000 },
	},
};
