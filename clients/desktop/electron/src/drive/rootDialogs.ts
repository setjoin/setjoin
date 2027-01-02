import { dialog } from 'electron';
import type { ExcludedReason, RootSelectionBlockerCode } from '../../../../../webmail/src/lib/drive/sync/rootSelection.js';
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

// Preflight details are diagnostic text. Translate the stable codes for members.
const reasons: Record<TrayLocale, Record<RootSelectionBlockerCode | ExcludedReason, string>> = {
	en: {
		'invalid-manager-id': 'Cannot identify this SetJoin installation.',
		'invalid-server-origin': 'The server address is invalid.',
		'invalid-identity': 'Cannot identify the account or space.',
		'space-not-regular': 'Only regular internal spaces can sync to a folder.',
		'root-capabilities-unconfirmed': 'Cannot verify permissions for this space.',
		'download-not-confirmed': 'No download permission could be verified.',
		'snapshot-integrity': 'Cannot verify the file list. Try again.',
		'size-unconfirmed': 'Required storage unknown',
		'ancestor-unconfirmed': 'Parent folder unavailable or unverified',
		'capacity-unknown': 'Cannot determine free disk space.',
		'capacity-shortfall': 'Not enough disk space for all files.',
		'name-collision': 'Some names refer to the same path on Windows.',
		'target-path-invalid': 'Choose a valid folder path.',
		'target-path-unresolved': 'Cannot verify the folder location.',
		'target-reparse-point': 'Choose a folder without links or junctions in its path.',
		'target-volume-root': 'Choose a folder inside the drive or network share.',
		'protected-path': 'Choose a folder outside protected locations.',
		'root-registry-invalid': 'Cannot verify existing sync locations.',
		'target-not-directory': 'Choose a folder.',
		'target-contents-unconfirmed': 'Cannot verify the folder contents.',
		'target-not-empty': 'This folder contains files or folders. Choose an empty folder.',
		'root-marker-invalid': 'Cannot verify the sync marker in this folder.',
		'root-bound-to-other-identity': 'This folder belongs to another server, account or space.',
		'root-managed-by-other-manager': 'Another SetJoin installation manages this folder.',
		'other-sync-manager': 'Choose a folder that no other app syncs.',
		'nested-root': 'Choose a folder that neither contains nor sits inside another sync folder.',
		'deleted': 'Deleted',
		'traverse-only': 'Path access only',
		'download-not-granted': 'No download permission',
		'capabilities-unconfirmed': 'File permissions unknown',
		'no-content': 'No content to download',
		'content-unconfirmed': 'Cannot verify file contents',
		'unsafe-local-name': 'Name not valid on Windows',
		'selective-sync': 'Excluded by selective sync',
		'reserved-local-name': 'Name reserved for sync',
	},
	zh: {
		'invalid-manager-id': '无法识别此 SetJoin 安装。',
		'invalid-server-origin': '服务器地址无效。',
		'invalid-identity': '无法识别账户或空间。',
		'space-not-regular': '只有普通内部空间可以同步到文件夹。',
		'root-capabilities-unconfirmed': '无法确认此空间的权限。',
		'download-not-confirmed': '未能确认任何下载权限。',
		'snapshot-integrity': '无法确认文件列表，请重试。',
		'size-unconfirmed': '无法确认所需空间',
		'ancestor-unconfirmed': '无法访问或确认上级文件夹',
		'capacity-unknown': '无法确定磁盘可用空间。',
		'capacity-shortfall': '磁盘空间不足，无法容纳所有文件。',
		'name-collision': '部分名称在 Windows 上对应同一路径。',
		'target-path-invalid': '请选择有效的文件夹路径。',
		'target-path-unresolved': '无法确认文件夹位置。',
		'target-reparse-point': '请选择路径中不含链接或联接点的文件夹。',
		'target-volume-root': '请选择磁盘或共享目录下的子文件夹。',
		'protected-path': '请选择受保护目录之外的文件夹。',
		'root-registry-invalid': '无法确认现有同步目录。',
		'target-not-directory': '请选择文件夹。',
		'target-contents-unconfirmed': '无法确认文件夹内容。',
		'target-not-empty': '此文件夹非空，请选择空文件夹。',
		'root-marker-invalid': '无法确认此文件夹中的同步标记。',
		'root-bound-to-other-identity': '此文件夹已关联其他服务器、账户或空间。',
		'root-managed-by-other-manager': '此文件夹由另一套 SetJoin 管理。',
		'other-sync-manager': '请选择未由其他应用同步的文件夹。',
		'nested-root': '所选文件夹不能包含其他同步文件夹，也不能位于其中。',
		'deleted': '已删除',
		'traverse-only': '仅可通过此路径访问下级项目',
		'download-not-granted': '无下载权限',
		'capabilities-unconfirmed': '无法确认文件权限',
		'no-content': '无可下载内容',
		'content-unconfirmed': '无法确认文件内容',
		'unsafe-local-name': '名称在 Windows 上无效',
		'selective-sync': '已在选择性同步中排除',
		'reserved-local-name': '同步服务保留名称',
	},
	de: {
		'invalid-manager-id': 'Diese SetJoin-Installation lässt sich nicht identifizieren.',
		'invalid-server-origin': 'Die Serveradresse ist ungültig.',
		'invalid-identity': 'Konto oder Bereich nicht erkennbar.',
		'space-not-regular': 'Nur reguläre interne Bereiche lassen sich mit einem Ordner synchronisieren.',
		'root-capabilities-unconfirmed': 'Die Berechtigungen für diesen Bereich lassen sich nicht prüfen.',
		'download-not-confirmed': 'Es ließ sich keine Downloadberechtigung bestätigen.',
		'snapshot-integrity': 'Die Dateiliste lässt sich nicht prüfen. Bitte erneut versuchen.',
		'size-unconfirmed': 'Speicherbedarf unbekannt',
		'ancestor-unconfirmed': 'Übergeordneter Ordner nicht verfügbar oder nicht geprüft',
		'capacity-unknown': 'Der freie Speicherplatz lässt sich nicht ermitteln.',
		'capacity-shortfall': 'Der Speicherplatz reicht nicht für alle Dateien.',
		'name-collision': 'Einige Namen ergeben unter Windows denselben Pfad.',
		'target-path-invalid': 'Einen gültigen Ordnerpfad wählen.',
		'target-path-unresolved': 'Der Ordnerpfad lässt sich nicht bestätigen.',
		'target-reparse-point': 'Einen Ordner ohne Verknüpfungen oder Abzweigungen im Pfad wählen.',
		'target-volume-root': 'Einen Unterordner auf dem Laufwerk oder der Netzwerkfreigabe wählen.',
		'protected-path': 'Einen Ordner außerhalb geschützter Verzeichnisse wählen.',
		'root-registry-invalid': 'Bestehende Synchronisierungsordner lassen sich nicht prüfen.',
		'target-not-directory': 'Einen Ordner wählen.',
		'target-contents-unconfirmed': 'Der Ordnerinhalt lässt sich nicht prüfen.',
		'target-not-empty': 'Dieser Ordner ist nicht leer. Einen leeren Ordner wählen.',
		'root-marker-invalid': 'Die Synchronisierungsmarkierung in diesem Ordner lässt sich nicht prüfen.',
		'root-bound-to-other-identity': 'Dieser Ordner gehört zu einem anderen Server, Konto oder Bereich.',
		'root-managed-by-other-manager': 'Eine andere SetJoin-Installation verwaltet diesen Ordner.',
		'other-sync-manager': 'Einen Ordner wählen, den keine andere App synchronisiert.',
		'nested-root': 'Dieser Ordner darf weder in einem anderen Sync-Ordner liegen noch einen enthalten.',
		'deleted': 'Gelöscht',
		'traverse-only': 'Nur zum Durchqueren freigegeben',
		'download-not-granted': 'Keine Downloadberechtigung',
		'capabilities-unconfirmed': 'Dateiberechtigungen unbekannt',
		'no-content': 'Kein Inhalt zum Herunterladen',
		'content-unconfirmed': 'Dateiinhalt nicht überprüfbar',
		'unsafe-local-name': 'Ungültiger Name unter Windows',
		'selective-sync': 'Durch selektive Synchronisierung ausgeschlossen',
		'reserved-local-name': 'Für die Synchronisierung reservierter Name',
	},
};

export function rootDialogs(locale: TrayLocale): RootDialogs {
	const t = labels[locale];
	const reason = reasons[locale];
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
				...decision.excluded.map((file) => (file.relPath ?? file.name) + ' (' + reason[file.reason] + ')'),
				...decision.blockers.map((blocker) => reason[blocker.code]),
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
