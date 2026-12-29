import { SvelteSet } from 'svelte/reactivity';
import { listVersions } from '$lib/drive/api';
import type { Locale } from '$lib/i18n';
import { OfficeApiError, type OpenVersion } from '$lib/office/nativeOfficeApi';

export type Protection = 'protected' | 'clear' | 'unknown';
const revokedCodes = ['BZ139', 'BZ140', 'BZ321', 'BZ323', 'BZ324', 'revoked', 'access_revoked', 'session_revoked'];

export function isDriveRevocation(error: unknown) {
	const { status, code } = (error ?? {}) as { status?: number; code?: string };
	return status === 401 || status === 403 || status === 404 || status === 410 ||
		(typeof code === 'string' && revokedCodes.includes(code));
}

// Drive reports retention per version. A missing field is not an explicit release.
export async function readProtection(pin: OpenVersion, signal: AbortSignal): Promise<Protection> {
	signal.throwIfAborted();
	const versions = await listVersions(pin.nodeId).catch((error: unknown) => {
		if (isDriveRevocation(error)) throw new OfficeApiError('revoked');
		return [];
	});
	signal.throwIfAborted();
	if (!Array.isArray(versions)) return 'unknown';
	const matches = versions.filter(row => row?.id === pin.versionId);
	if (matches.length !== 1) return 'unknown';
	const row = matches[0];
	const flags = [row.deleteProtected, row.legalHoldActive, row.wormActive, row.effectiveDeleteProtected];
	if (flags.includes(true)) return 'protected';
	if (pin.family === 'xlsx' && row.branchId !== null) return 'unknown';
	return flags.every(flag => flag === false) ? 'clear' : 'unknown';
}

export function uniqueRelationshipIds(links: Iterable<Element>) {
	const ids = new SvelteSet<string>();
	for (const link of links) {
		const id = link.getAttribute('Id');
		if (!id || /\s/.test(id) || ids.has(id)) return false;
		ids.add(id);
	}
	return true;
}

// Verify only the bounded XML bytes actually read by the preview.
const crcTable = Uint32Array.from({ length: 256 }, (_, byte) => {
	let value = byte;
	for (let bit = 0; bit < 8; bit++) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0);
	return value;
});

export function validPartHeader(view: DataView, entry: number, local: number, stop: number, directory: number) {
	const flags = view.getUint16(entry + 8, true);
	if (stop > directory || (flags & 1) || view.getUint16(entry + 34, true) !== 0 ||
		view.getUint32(local, true) !== 0x04034b50 || view.getUint16(local + 6, true) !== flags ||
		view.getUint16(local + 8, true) !== view.getUint16(entry + 10, true)) return false;
	const descriptor = (flags & 8) !== 0;
	function matches(at: number, allowZero = false) {
		for (let i = 0; i < 12; i += 4) {
			const value = view.getUint32(at + i, true);
			if (allowZero && value === 0) continue;
			if (value !== view.getUint32(entry + 16 + i, true)) return false;
		}
		return true;
	}
	// Only a data descriptor permits placeholder CRC and sizes in the local header.
	if (!matches(local + 14, descriptor)) return false;
	return !descriptor || (stop + 12 <= directory && matches(stop)) ||
		(stop + 16 <= directory && view.getUint32(stop, true) === 0x08074b50 && matches(stop + 4));
}

export function validPart(data: Uint8Array, checksum: number) {
	let crc = 0xffffffff;
	for (const byte of data) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 0xff];
	return ((crc ^ 0xffffffff) >>> 0) === checksum;
}

export const compatibility = {
	en: {
		protected: 'Delete-Protected Version.',
		unknown: 'Version protection is unknown.',
		unsupported: 'This file contains unsupported objects.',
		unreadable: 'Some document parts are damaged or unsupported.',
		blocked: 'You cannot overwrite the original.',
		print: 'PDF export uses the entire workbook. Check the print area before printing.',
		savedArea: 'PDF export may ignore the saved print area. Check the entire workbook before printing.',
		stale: 'Formula results may be out of date.',
		recalculated: 'Recalculation completed. Check the results before printing.',
		presenter: 'Presenter isolation is unverified. Check the audience view before sharing.',
		transitions: 'This text preview skips slide transitions.',
		fidelity: 'Transition fidelity is unverified.'
	},
	zh: {
		protected: '此版本受删除保护。',
		unknown: '无法确认版本保护状态。',
		unsupported: '此文件包含不支持的对象。',
		unreadable: '部分文档内容已损坏或不受支持。',
		blocked: '无法覆盖原文件。',
		print: 'PDF 导出包含整个工作簿。打印前请检查打印区域。',
		savedArea: '导出 PDF 时可能会忽略已保存的打印区域。打印前请检查整个工作簿。',
		stale: '公式结果可能已过期。',
		recalculated: '重新计算已完成。打印前请检查结果。',
		presenter: '尚未验证演示者视图是否与观众隔离。共享前请检查观众视图。',
		transitions: '此文本预览会跳过幻灯片切换效果。',
		fidelity: '尚未验证切换效果的保真度。'
	},
	de: {
		protected: 'Diese Version ist löschgeschützt.',
		unknown: 'Der Versionsschutz ist unbekannt.',
		unsupported: 'Diese Datei enthält nicht unterstützte Objekte.',
		unreadable: 'Teile der Datei sind beschädigt oder werden nicht unterstützt.',
		blocked: 'Sie können das Original nicht überschreiben.',
		print: 'Der PDF-Export umfasst die gesamte Arbeitsmappe. Prüfen Sie vor dem Drucken den Druckbereich.',
		savedArea: 'Der PDF-Export kann den gespeicherten Druckbereich ignorieren. Prüfen Sie die gesamte Arbeitsmappe.',
		stale: 'Formelergebnisse können veraltet sein.',
		recalculated: 'Neuberechnung abgeschlossen. Prüfen Sie die Ergebnisse vor dem Drucken.',
		presenter: 'Die Trennung der Referentenansicht ist ungeprüft. Prüfen Sie die Publikumsansicht vor der Freigabe.',
		transitions: 'Diese Textvorschau überspringt Folienübergänge.',
		fidelity: 'Die Wiedergabetreue der Übergänge ist ungeprüft.'
	}
} satisfies Record<Locale, Record<string, string>>;

export function overwriteBlock(locale: Locale, protection: Protection, objects: 'unsupported' | 'unreadable' | null) {
	if (protection === 'clear' && objects === null) return null;
	const copy = compatibility[locale];
	const messages = [
		protection === 'clear' ? '' : copy[protection],
		objects ? copy[objects] : '',
		copy.blocked
	];
	return messages.filter(Boolean).join(locale === 'zh' ? '' : ' ');
}
