import { dialog } from 'electron';
import type { RootDialogs } from './windowsRoot.js';
import type { TrayLocale } from './service.js';

export const spacePickerLabel = { en: 'Sync an internal space…', de: 'Internen Bereich synchronisieren…', zh: '同步内部空间…' };

const labels = {
	en: {
		choose: 'Choose an empty folder', confirm: 'Accept and sync', cancel: 'Cancel',
		required: 'Required', free: 'Available', missing: 'Shortfall', affected: 'Files that do not fit',
		excluded: 'Excluded', blocked: 'Cannot use this folder or space',
		warning: 'Downloaded plaintext copies cannot be recalled remotely.',
		failure: 'Check the account, permissions and folder. Choose an empty folder outside other sync roots.',
	},
	zh: {
		choose: '选择空文件夹', confirm: '接受风险并同步', cancel: '取消',
		required: '所需空间', free: '可用空间', missing: '缺少空间', affected: '空间不足影响的文件',
		excluded: '已排除', blocked: '无法使用此文件夹或空间',
		warning: '已下载的明文副本无法远程收回。',
		failure: '请核对账户、权限和目录，选择其他同步根之外的空文件夹。',
	},
	de: {
		choose: 'Leeren Ordner auswählen', confirm: 'Akzeptieren und synchronisieren', cancel: 'Abbrechen',
		required: 'Benötigt', free: 'Verfügbar', missing: 'Fehlend', affected: 'Dateien ohne Platz',
		excluded: 'Ausgeschlossen', blocked: 'Ordner oder Bereich nicht verfügbar',
		warning: 'Heruntergeladene Klartextkopien können nicht zurückgerufen werden.',
		failure: 'Konto, Rechte und Ordner prüfen. Leeren Ordner außerhalb anderer Synchronisierungen wählen.',
	},
};

export function rootDialogs(locale: TrayLocale): RootDialogs {
	const t = labels[locale];
	const bytes = (n: number | null) => n === null ? '?' : n.toLocaleString(locale) + ' B';
	return {
		async choose(space) {
			const result = await dialog.showOpenDialog({
				title: t.choose + ' — ' + space.name + ' (#' + space.id + ')',
				properties: ['openDirectory'],
			});
			return result.canceled ? undefined : result.filePaths[0];
		},
		async review(space, decision) {
			const { storage, binding, ok } = decision;
			const detail = [
				binding && binding.serverOrigin + ' / ' + binding.accountId,
				decision.targetPath,
				t.required + '  ' + bytes(storage.requiredBytes),
				t.free + '  ' + bytes(storage.freeBytes),
				storage.shortfallBytes && t.missing + '  ' + bytes(storage.shortfallBytes),
				storage.affectedFiles.length && t.affected,
				...storage.affectedFiles.map((file) => file.relPath + '  ' + bytes(file.bytes)),
				decision.excluded.length && t.excluded,
				...decision.excluded.map((file) => (file.relPath ?? file.name) + ' (' + file.reason + ')'),
				...decision.blockers.map((blocker) => blocker.code),
				ok ? t.warning : t.blocked,
			].filter(Boolean).join('\n');
			const result = await dialog.showMessageBox({
				type: ok ? 'question' : 'warning', message: space.name + ' (#' + space.id + ')', detail,
				buttons: ok ? [t.cancel, t.confirm] : [t.cancel], cancelId: 0, defaultId: 0,
			});
			return ok && result.response === 1;
		},
		async failed() {
			await dialog.showMessageBox({ type: 'warning', message: t.blocked, detail: t.failure });
		},
	};
}
