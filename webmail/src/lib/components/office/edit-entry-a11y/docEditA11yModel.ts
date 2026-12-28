import type { Locale } from '$lib/i18n';

const apps = ['WordSet', 'GridSet', 'SlideSet', 'PdfSet'] as const;
export type DocEditAction = 'view' | 'edit' | 'handoff';
export type DriveHandoff = 'idle' | 'pending' | 'complete' | 'failed';

/** The host supplies the current admission and handoff for this exact DriveSet version. */
export interface DocEditEntry {
	readonly app: (typeof apps)[number];
	readonly title: string;
	readonly baseVersionId: number;
	readonly admission: 'SafeEditable' | 'ReadOnly' | 'Rejected';
	readonly offlineDraft?: boolean;
	readonly handoff?: DriveHandoff;
}

interface Copy {
	actions: string;
	view: string;
	edit: string;
	handoff: string;
	editable: string;
	locked: string;
	offline: string;
	version: Record<DriveHandoff, (id: number) => string>;
}

const copy: Record<Locale, Copy> = {
	en: {
		actions: 'Document actions',
		view: 'View',
		edit: 'Edit',
		handoff: 'Send version to DriveSet',
		editable: 'Editable.',
		locked: 'Read-only. Editing is locked.',
		offline: 'Offline draft. Changes haven’t synced to DriveSet.',
		version: {
			idle: id => `DriveSet version ${id}.`,
			pending: id => `Sending version ${id} to DriveSet.`,
			complete: id => `Version ${id} sent to DriveSet.`,
			failed: id => `Couldn’t send version ${id} to DriveSet.`
		}
	},
	zh: {
		actions: '文档操作',
		view: '查看',
		edit: '编辑',
		handoff: '将版本发送到 DriveSet',
		editable: '可编辑。',
		locked: '只读。编辑已锁定。',
		offline: '离线草稿。更改尚未同步到 DriveSet。',
		version: {
			idle: id => `DriveSet 版本 ${id}。`,
			pending: id => `正在将版本 ${id} 发送到 DriveSet。`,
			complete: id => `版本 ${id} 已发送到 DriveSet。`,
			failed: id => `无法将版本 ${id} 发送到 DriveSet。`
		}
	},
	de: {
		actions: 'Dokumentaktionen',
		view: 'Ansehen',
		edit: 'Bearbeiten',
		handoff: 'Version an DriveSet senden',
		editable: 'Bearbeitbar.',
		locked: 'Schreibgeschützt. Die Bearbeitung ist gesperrt.',
		offline: 'Offline-Entwurf. Änderungen wurden noch nicht mit DriveSet synchronisiert.',
		version: {
			idle: id => `DriveSet-Version ${id}.`,
			pending: id => `Version ${id} wird an DriveSet gesendet.`,
			complete: id => `Version ${id} wurde an DriveSet gesendet.`,
			failed: id => `Version ${id} konnte nicht an DriveSet gesendet werden.`
		}
	}
};

/** Presentation only. A request never changes the pin or implies a successful handoff. */
export function docEditA11yModel(entry: DocEditEntry | null, featureEnabled = false, locale: Locale = 'en') {
	if (featureEnabled !== true || !entry || !apps.includes(entry.app) ||
		(entry.admission !== 'SafeEditable' && entry.admission !== 'ReadOnly') ||
		!Number.isSafeInteger(entry.baseVersionId) || entry.baseVersionId < 1 ||
		typeof entry.title !== 'string' || !entry.title.trim()) return null;

	const { app, title, baseVersionId, offlineDraft = false, handoff = 'idle' } = entry;
	const labels = copy[locale];
	if (typeof offlineDraft !== 'boolean' || typeof handoff !== 'string' ||
		!Object.hasOwn(labels.version, handoff)) return null;

	const name = `${app} · ${title.trim()}`;
	const locked = entry.admission === 'ReadOnly';
	const canSend = !locked && !offlineDraft && (handoff === 'idle' || handoff === 'failed');
	const status = [
		locked ? labels.locked : labels.editable,
		offlineDraft && labels.offline,
		handoff !== 'failed' && labels.version[handoff](baseVersionId)
	].filter(Boolean).join(' ');

	function action(id: DocEditAction, disabled: boolean) {
		return { id, disabled, label: labels[id], ariaLabel: `${labels[id]} · ${name}` };
	}

	return {
		name, baseVersionId, status,
		warning: locked || offlineDraft,
		error: handoff === 'failed' ? labels.version.failed(baseVersionId) : null,
		toolbar: `${labels.actions} · ${name}`,
		actions: [action('view', false), action('edit', locked), action('handoff', !canSend)]
	};
}

/** Normalize vertical navigation for the shared toolbar helper. Leave IME and shortcuts alone. */
export function docEditKey(event: KeyboardEvent) {
	if (event.isComposing || event.defaultPrevented || event.ctrlKey || event.altKey ||
		event.metaKey || event.shiftKey) return null;
	switch (event.key) {
		case 'ArrowUp': return 'ArrowLeft';
		case 'ArrowDown': return 'ArrowRight';
		case 'ArrowLeft':
		case 'ArrowRight':
		case 'Home':
		case 'End': return event.key;
		case 'Enter':
		case ' ': return 'activate';
		default: return null;
	}
}
