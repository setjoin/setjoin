import type { Locale } from '$lib/i18n';
import type { PdfCommand, RedactionStatus } from './types';

interface PdfLabels extends Record<PdfCommand | RedactionStatus, string> {
	phase: string;
	banner: string;
	toolbar: string;
	rail: string;
	page: string;
	position: string;
	rotation: string;
	deleted: string;
	restore: string;
	shortcuts: string;
	verification: string;
	safety: string;
}

export const pdfLabels: Record<Locale, PdfLabels> = {
	en: {
		phase: 'Phase A · DOM shell',
		banner: 'Try the controls on sample pages. Changes stay in this tab. PDF rendering arrives in Phase B with the WASM viewer (#1521).',
		toolbar: 'Page actions',
		rail: 'Sample pages',
		page: 'Source page',
		position: 'Position',
		rotation: 'Rotation',
		deleted: 'Deleted',
		moveEarlier: 'Move earlier',
		moveLater: 'Move later',
		rotate: 'Rotate 90° clockwise',
		toggleDelete: 'Delete page',
		restore: 'Restore page',
		undo: 'Undo',
		redo: 'Redo',
		shortcuts: 'On a page, use the arrow keys to select, Shift + ↑ or ↓ to move, R to rotate and Delete to remove or restore.',
		verification: '0 faux redactions required',
		safety: 'Covering text leaves it recoverable. Verification requires permanent removal and a passing audit.',
		none: 'Unverified',
		pending_true_burn: 'Removal pending verification',
		verified_zero_text: 'Verified · No recoverable text',
		rejected_faux_overlay: 'Rejected · unsafe redaction'
	},
	zh: {
		phase: '阶段 A · DOM 界面',
		banner: '可使用示例页面试用操作。更改仅在当前标签页生效。阶段 B 将通过 WASM 查看器渲染 PDF（#1521）。',
		toolbar: '页面操作',
		rail: '示例页面',
		page: '原始页码',
		position: '当前位置',
		rotation: '旋转角度',
		deleted: '已删除',
		moveEarlier: '前移',
		moveLater: '后移',
		rotate: '顺时针旋转 90°',
		toggleDelete: '删除页面',
		restore: '恢复页面',
		undo: '撤销',
		redo: '重做',
		shortcuts: '聚焦页面后，用方向键选择，Shift + ↑ 或 ↓ 移动，R 旋转，Delete 删除或恢复。',
		verification: '要求零伪脱敏',
		safety: '遮盖的文字仍可恢复。只有永久移除内容并通过审计后才能确认脱敏。',
		none: '未验证',
		pending_true_burn: '等待验证永久移除结果',
		verified_zero_text: '已验证 · 无可恢复文字',
		rejected_faux_overlay: '已拒绝 · 脱敏不安全'
	},
	de: {
		phase: 'Phase A · DOM-Oberfläche',
		banner: 'Probieren Sie die Funktionen an Beispielseiten aus. Änderungen gelten nur in diesem Tab. In Phase B zeigt der WASM-Viewer PDFs an (#1521).',
		toolbar: 'Seitenaktionen',
		rail: 'Beispielseiten',
		page: 'Originalseite',
		position: 'Position',
		rotation: 'Drehung',
		deleted: 'Gelöscht',
		moveEarlier: 'Nach vorne',
		moveLater: 'Nach hinten',
		rotate: '90° im Uhrzeigersinn drehen',
		toggleDelete: 'Seite löschen',
		restore: 'Seite wiederherstellen',
		undo: 'Rückgängig',
		redo: 'Wiederholen',
		shortcuts: 'Mit den Pfeiltasten wählen, mit Umschalt + ↑ oder ↓ verschieben, mit R drehen und mit Entf löschen oder wiederherstellen.',
		verification: 'Keine Scheinschwärzungen erlaubt',
		safety: 'Verdeckter Text bleibt lesbar. Die Prüfung erfordert eine dauerhafte Entfernung und ein erfolgreiches Audit.',
		none: 'Ungeprüft',
		pending_true_burn: 'Prüfung der Entfernung ausstehend',
		verified_zero_text: 'Geprüft · kein Text wiederherstellbar',
		rejected_faux_overlay: 'Abgelehnt · unsichere Schwärzung'
	}
};
