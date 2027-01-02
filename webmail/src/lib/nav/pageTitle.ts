import { t } from '$lib/i18n';
import { CONSOLES } from '$lib/admin/consoles';
import { RAIL_APPS } from './navConfig';

// Only static catalog labels enter browser history. A pathname can select a
// task, never provide the title, even on a dynamic or unrecognized URL.
const labels = new Map<string, string>([
	['/', 'login.title'],
	['/settings', 'app.settings'],
	['/office/word', 'drive.office.docx'],
	['/office/excel', 'drive.office.xlsx'],
	['/office/powerpoint', 'drive.office.pptx'],
	['/admin/updates/server', 'shell.page.admin_server_updates'],
	['/admin/identity/sources/new', 'shell.page.admin_identity_source_new'],
	['/admin/conditional-access/simulate', 'shell.page.admin_conditional_access_simulator'],
	['/admin/conditional-access/why', 'shell.page.admin_conditional_access_explanation'],
]);

// Derive regular keys once from this fixed list. Never transform a supplied
// URL into a translation key, even when its spelling resembles a known path.
for (const path of [
	'/admin/abq-quarantine',
	'/admin/autodiscover-srv',
	'/admin/chat/federation-allowlist',
	'/admin/compliance/dlp-policies',
	'/admin/compliance/journaling',
	'/admin/compliance/recoverable-quotas',
	'/admin/conditional-access/auth-strengths',
	'/admin/conditional-access/coverage',
	'/admin/conditional-access/named-locations',
	'/admin/conditional-access/templates',
	'/admin/dane-tlsa',
	'/admin/directory/address-book-policies',
	'/admin/directory/guests',
	'/admin/dkim-rotation',
	'/admin/dlp-rule-priority',
	'/admin/ediscovery-hold',
	'/admin/exchange-migration',
	'/admin/extensions/governance',
	'/admin/federation-policy',
	'/admin/guest-federation',
	'/admin/hybrid-coexistence',
	'/admin/identity/audit',
	'/admin/identity/conflicts',
	'/admin/identity/people',
	'/admin/identity/sources',
	'/admin/identity/transitions',
	'/admin/journal-envelope',
	'/admin/mail/accepted-domains',
	'/admin/mailflow-loop-depth',
	'/admin/mdm-compliance',
	'/admin/migration/preflight',
	'/admin/mta-sts-cache',
	'/admin/oof-loop-guard',
	'/admin/public-folders',
	'/admin/require-tls',
	'/admin/retention-holds',
	'/admin/security/agent-grants',
	'/admin/security/audit-log',
	'/admin/security/auth-profiles',
	'/admin/security/certificates',
	'/admin/spam-verdict-floor',
	'/admin/supervision-review',
	'/admin/system/recovery-status',
	'/admin/system/release-lineage',
	'/admin/system/sidecars',
	'/admin/system/workloads',
	'/admin/transport-dlp',
	'/admin/webhook-security',
	'/agent/oauth/authorize',
	'/apps',
	'/blocked',
	'/book/confirm',
	'/calendar/resource-booking',
	'/calendar/resources',
	'/calendar/room-conflicts',
	'/directory',
	'/drive/conflicts',
	'/drive/git',
	'/drive/git-archive',
	'/drive/git-blob-size',
	'/drive/git-bundle',
	'/drive/git-notes-policy',
	'/drive/git-push-cert',
	'/drive/git-reflog',
	'/drive/git-submodule-policy',
	'/drive/git-subrepo',
	'/drive/git-tag-gpg',
	'/drive/shared',
	'/drive/versions',
	'/erp/accounting',
	'/erp/banking',
	'/erp/compliance-cn',
	'/erp/hr-expenses',
	'/erp/inventory',
	'/erp/manufacturing',
	'/erp/operations',
	'/erp/purchasing',
	'/erp/sales',
	'/erp/shell',
	'/guest-invite/accept',
	'/meet/breakout-rooms',
	'/meet/breakout-timer',
	'/meet/caption-sync',
	'/meet/recording-watermark',
	'/meet/recordings',
	'/notes/canvas',
	'/notes/imports',
	'/notes/search-index',
	'/notes/section-locks',
	'/office/addin-approval',
	'/office/excel/pivot-cache',
	'/office/excel/print-area',
	'/office/excel/security-scan',
	'/office/excel/sparkline-budget',
	'/office/excel/validation',
	'/office/grid/calc',
	'/office/handoff',
	'/office/powerpoint/presenter-isolation',
	'/office/powerpoint/slides',
	'/office/slides/show',
	'/office/word/comment-anchor',
	'/office/word/comments',
	'/office/word/macro-refusal',
	'/office/word/outline',
	'/office/word/styles-part',
	'/office/word/table-safety',
	'/quarantine',
	'/recover',
	'/security-event',
	'/settings/about',
	'/settings/appearance',
	'/settings/approval-delegation',
	'/settings/archive-mailbox',
	'/settings/auto-forward-loop',
	'/settings/automatic-replies',
	'/settings/booking',
	'/settings/calendar-freebusy',
	'/settings/connected-agents',
	'/settings/impersonation-policy',
	'/settings/language',
	'/settings/mail-sharing',
	'/settings/migration',
	'/settings/mobile-devices',
	'/settings/notifications',
	'/settings/online-archive-search',
	'/settings/oof-schedule',
	'/settings/privacy',
	'/settings/quick-steps',
	'/settings/rules',
	'/settings/security',
	'/settings/sessions',
	'/settings/shared-sendas',
	'/settings/sharing',
	'/settings/signatures',
	'/settings/storage',
	'/settings/templates',
	'/setup',
	'/tasks/my-day-planner',
]) {
	labels.set(path, 'shell.page.' + path.slice(1).replace(/[-/]/g, '_'));
}
for (const app of RAIL_APPS) labels.set(app.path, 'app.' + app.id);
for (const console of CONSOLES) {
	for (const item of console.items) labels.set(item.path, item.label);
}

const details: [RegExp, string][] = [
	[/^\/book\/[^/]+$/, 'shell.page.book'],
	[/^\/meet\/join\/[^/]+$/, 'shell.page.meet_join'],
	[/^\/agent\/confirm\/[^/]+$/, 'shell.page.agent_confirm'],
	[/^\/admin\/mam\/devices\/[^/]+$/, 'shell.page.admin_mam_device_details'],
	[/^\/admin\/identity\/people\/[^/]+$/, 'shell.page.admin_identity_person_details'],
	[/^\/admin\/identity\/sources\/[^/]+$/, 'shell.page.admin_identity_source_details'],
	[/^\/admin\/identity\/conflicts\/[^/]+$/, 'shell.page.admin_identity_conflict_details'],
	[/^\/admin\/identity\/transitions\/[^/]+$/, 'shell.page.admin_identity_transition_details'],
];

export function pageTitle(pathname: string, errorStatus = 0): string {
	if (errorStatus) return t(errorStatus === 404 ? 'errors.not_found.title' : 'errors.route.title') + ' · Setjoin';
	const path = pathname.replace(/\/+$/, '') || '/';
	if (path === '/pdf') return 'PdfSet / ' + t('suite.app.pdf.formal') + ' · Setjoin';
	const key = labels.get(path) ?? details.find(([pattern]) => pattern.test(path))?.[1];
	if (!key) return t('shell.view_unknown');
	if (key === 'shell.page.settings_about') return t(key);
	const area = path === '/admin' || path.startsWith('/admin/') ? ' · ' + t('app.admin') : '';
	return (t(key) + area + ' · Setjoin').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '').replaceAll('\u034f', '');
}

export function homeLabelFor(href: string): string {
	switch (href) {
		case '/inbox':
			return t('errors.go_to_inbox');
		case '/calendar':
			return t('shell.error_go_to_calendar');
		case '/contacts':
			return t('shell.error_go_to_contacts');
		case '/tasks':
			return t('shell.error_go_to_tasks');
		case '/notes':
			return t('shell.error_go_to_notes');
		case '/approvals':
			return t('shell.error_go_to_approvals');
		case '/drive':
			return t('shell.error_go_to_drive');
		case '/chat':
			return t('shell.error_go_to_chat');
		case '/meet':
			return t('shell.error_go_to_meet');
		default:
			return t('shell.error_go_to_apps');
	}
}
