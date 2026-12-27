import type { IconName } from '$lib/components/Icon.svelte';
import type { AppId, EffectiveCapabilitiesPayload } from '$lib/types/jmap';

interface SuiteEntry {
	readonly id: string;
	readonly name: `${string}Set`;
	readonly formalZh: string;
	readonly shortZh: string;
	readonly icon: IconName;
	readonly appId: AppId | 'pdf' | null;
}

/** ARCH-048 presentation order. Only navConfig owns routable shell destinations. */
export const SUITE_TEN_APPS = [
	{ id: 'mail', name: 'MailSet', formalZh: '合集邮件', shortZh: '邮件', icon: 'Inbox', appId: 'mail' },
	{ id: 'word', name: 'WordSet', formalZh: '合集文档', shortZh: '文档', icon: 'FileText', appId: null },
	{ id: 'grid', name: 'GridSet', formalZh: '合集表格', shortZh: '表格', icon: 'Table2', appId: null },
	{ id: 'slide', name: 'SlideSet', formalZh: '合集演示', shortZh: '演示', icon: 'Presentation', appId: null },
	{ id: 'pdf', name: 'PdfSet', formalZh: '合集 PDF', shortZh: 'PDF', icon: 'FileSearch', appId: 'pdf' },
	{ id: 'note', name: 'NoteSet', formalZh: '合集笔记', shortZh: '笔记', icon: 'StickyNote', appId: 'notes' },
	{ id: 'drive', name: 'DriveSet', formalZh: '合集云盘', shortZh: '云盘', icon: 'HardDrive', appId: 'drive' },
	{ id: 'meet', name: 'MeetSet', formalZh: '合集会议', shortZh: '会议', icon: 'Video', appId: 'meet' },
	{ id: 'migrate', name: 'MigrateSet', formalZh: '合集迁移', shortZh: '迁移', icon: 'ArrowRightLeft', appId: null },
	{ id: 'flow', name: 'FlowSet', formalZh: '合集流程', shortZh: '流程', icon: 'Workflow', appId: 'approvals' },
] as const satisfies readonly SuiteEntry[];

export type SuiteApp = (typeof SUITE_TEN_APPS)[number];
type SuiteCapability = Extract<SuiteApp['appId'], AppId>;
type SliceId = Extract<SuiteApp, { appId: null }>['id'];

export function suiteIcon(appId: SuiteCapability): IconName {
	return SUITE_TEN_APPS.find((app) => app.appId === appId)!.icon;
}

/** Use the raw discovery map so an explicit PDF grant survives AppId filtering.
 * Only slices without their own app capability take an effective feature flag. */
export function visibleSuiteApps(
	enabledApps: Readonly<EffectiveCapabilitiesPayload['apps'] & { pdf?: boolean }> | null | undefined,
	featureFlags: Readonly<Partial<Record<SliceId, boolean>>> = {},
): SuiteApp[] {
	if (!enabledApps) return [];
	return SUITE_TEN_APPS.filter((app) => app.appId === null
		? Object.hasOwn(featureFlags, app.id) && featureFlags[app.id] === true
		: Object.hasOwn(enabledApps, app.appId) && enabledApps[app.appId] === true);
}
