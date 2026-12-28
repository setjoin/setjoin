import type { Locale } from '$lib/i18n';
import type { PdfAdmissionState } from './admission';

interface Copy {
	title: string;
	admission: Record<PdfAdmissionState['admission'], string>;
	rejected: string;
	audit: string;
	redaction: Record<PdfAdmissionState['redaction'], string>;
	blocked: string;
	readOnly: string;
	passed: string;
	signed: string;
	encrypted: string;
	preserved: string;
	unverified: string;
}

export const copy = {
	en: {
		title: 'PDF safety check',
		admission: { SafeEditable: 'Editable', ReadOnly: 'Read-only', Rejected: 'Rejected' },
		rejected: 'You can’t open or edit this PDF. Check your access and the file in Drive.',
		audit: 'Redaction audit',
		redaction: {
			none: 'Unverified',
			pending_true_burn: 'Audit required',
			verified_zero_text: 'Passed',
			rejected_faux_overlay: 'Failed'
		},
		blocked: 'You can’t save or export until this copy passes the audit. Remove the text permanently. A cover can leave it readable.',
		readOnly: 'You can’t save or export a redacted copy of this read-only PDF.',
		passed: 'The audit found no faux redactions or recoverable text in the redacted areas of this copy.',
		signed: 'Signed PDF',
		encrypted: 'Envelope encrypted',
		preserved: 'The encrypted envelope preserves every byte of the PDF, including the signature.',
		unverified: 'We couldn’t confirm that the envelope is encrypted and the signature bytes are unchanged.'
	},
	zh: {
		title: 'PDF 安全检查',
		admission: { SafeEditable: '可编辑', ReadOnly: '只读', Rejected: '已拒绝' },
		rejected: '您无法打开或编辑此 PDF。请在云盘中检查文件和访问权限。',
		audit: '脱敏审计',
		redaction: {
			none: '未验证',
			pending_true_burn: '需要审计',
			verified_zero_text: '已通过',
			rejected_faux_overlay: '未通过'
		},
		blocked: '此副本通过审计后，您才能保存或导出。请永久移除敏感文字。仅用色块遮盖的文字仍可恢复。',
		readOnly: '此 PDF 为只读，您无法保存或导出脱敏副本。',
		passed: '审计确认此副本的脱敏区域内没有伪脱敏或可恢复的文字。',
		signed: '已签名的 PDF',
		encrypted: '已使用信封加密',
		preserved: '加密信封原样保留了 PDF 的所有字节，包括签名字节。',
		unverified: '尚无法确认外层信封是否已加密、签名字节是否原样保留。'
	},
	de: {
		title: 'PDF-Sicherheitsprüfung',
		admission: { SafeEditable: 'Bearbeitbar', ReadOnly: 'Schreibgeschützt', Rejected: 'Abgelehnt' },
		rejected: 'Sie können diese PDF-Datei weder öffnen noch bearbeiten. Prüfen Sie die Datei und Ihre Zugriffsrechte in Drive.',
		audit: 'Prüfung der Schwärzung',
		redaction: {
			none: 'Ungeprüft',
			pending_true_burn: 'Prüfung erforderlich',
			verified_zero_text: 'Bestanden',
			rejected_faux_overlay: 'Fehlgeschlagen'
		},
		blocked: 'Sie können diese Kopie erst nach bestandener Prüfung speichern oder exportieren. Entfernen Sie den Text dauerhaft. Verdeckter Text lässt sich oft wiederherstellen.',
		readOnly: 'Diese PDF-Datei ist schreibgeschützt. Sie können keine geschwärzte Kopie speichern oder exportieren.',
		passed: 'Die Prüfung ergab weder Scheinschwärzungen noch wiederherstellbaren Text in den geschwärzten Bereichen dieser Kopie.',
		signed: 'Signierte PDF-Datei',
		encrypted: 'Hülle verschlüsselt',
		preserved: 'Die verschlüsselte Hülle bewahrt jedes Byte der PDF-Datei einschließlich der Signatur.',
		unverified: 'Es ist unklar, ob die Hülle verschlüsselt ist und die Signaturbytes unverändert sind.'
	}
} satisfies Record<Locale, Copy>;
