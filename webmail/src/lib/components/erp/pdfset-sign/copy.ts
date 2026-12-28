import type { Locale } from '$lib/i18n';
import type { EnvelopePreview } from './envelope';

type Copy = Record<EnvelopePreview['state'], string> & {
	title: string;
	order: string;
	signed: string;
	next: string;
	waiting: string;
	preserved: string;
	preview: string;
};

export const copy = {
	en: {
		title: 'PdfSet signature preview',
		order: 'Signing order',
		signed: 'Signed',
		next: 'Next',
		waiting: 'Waiting',
		pending: 'Next to sign',
		complete: 'All signers have signed.',
		preserved: 'Read-only PDF. The restored file matches the signed PDF in size and SHA-256 digest.',
		preview: 'You can review the signing order here. This preview cannot send requests or sign the PDF.',
		unavailable: 'This envelope is unavailable.',
		invalidOrder: 'Please check the signing order and signature times.',
		unverified: 'The PDF version or its signed bytes could not be verified. Please check the file in PdfSet.'
	},
	zh: {
		title: '版集电子签名预览',
		order: '签署顺序',
		signed: '已签署',
		next: '下一位',
		waiting: '等待中',
		pending: '下一位签署人',
		complete: '所有签署人均已签署。',
		preserved: '此 PDF 为只读文件。还原后的文件与已签署的 PDF 大小相同，SHA-256 摘要一致。',
		preview: '您可以在此查看签署顺序。预览模式下无法发送签署请求或签署 PDF。',
		unavailable: '此签署信封不可用。',
		invalidOrder: '请您核对签署顺序和签署时间。',
		unverified: '无法验证 PDF 版本或已签署文件的字节是否完整。请您在版集中核对文件。'
	},
	de: {
		title: 'PdfSet-Signaturvorschau',
		order: 'Reihenfolge der Unterschriften',
		signed: 'Unterzeichnet',
		next: 'Als Nächstes',
		waiting: 'Ausstehend',
		pending: 'Als Nächstes unterzeichnet',
		complete: 'Alle Beteiligten haben unterzeichnet.',
		preserved: 'Schreibgeschütztes PDF. Größe und SHA-256-Prüfsumme der wiederhergestellten Datei stimmen mit dem signierten PDF überein.',
		preview: 'Hier können Sie die Reihenfolge prüfen. In der Vorschau können Sie keine Anfragen senden oder das PDF unterzeichnen.',
		unavailable: 'Dieser Signaturumschlag ist nicht verfügbar.',
		invalidOrder: 'Bitte prüfen Sie die Reihenfolge und die Zeitpunkte der Unterschriften.',
		unverified: 'Die PDF-Version oder die signierten Bytes konnten nicht bestätigt werden. Bitte prüfen Sie die Datei in PdfSet.'
	}
} satisfies Record<Locale, Copy>;
