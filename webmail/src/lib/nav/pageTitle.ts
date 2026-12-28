import { t } from '$lib/i18n';
import { CONSOLES } from '$lib/admin/consoles';
import { RAIL_APPS } from './navConfig';

// Only static catalog labels enter browser history. A pathname can select a
// task, never provide the title, even on a dynamic or unrecognized URL.
const labels = new Map<string, string>([
	['/', 'login.title'],
	['/settings', 'app.settings'],
	['/apps', 'shell.page.apps'],
	['/blocked', 'shell.page.blocked'],
	['/directory', 'shell.page.directory'],
	['/office/word', 'drive.office.docx'],
	['/office/excel', 'drive.office.xlsx'],
	['/office/powerpoint', 'drive.office.pptx'],
	['/quarantine', 'shell.page.quarantine'],
	['/recover', 'shell.page.recover'],
	['/security-event', 'shell.page.security_event'],
	['/setup', 'shell.page.setup'],
	['/guest-invite/accept', 'shell.page.guest_invite_accept'],
	['/book/confirm', 'shell.page.book_confirm'],
	['/agent/oauth/authorize', 'shell.page.agent_oauth_authorize'],
	['/settings/about', 'shell.page.settings_about'],
	['/settings/appearance', 'shell.page.settings_appearance'],
	['/settings/approval-delegation', 'shell.page.settings_approval_delegation'],
	['/settings/automatic-replies', 'shell.page.settings_automatic_replies'],
	['/settings/booking', 'shell.page.settings_booking'],
	['/settings/connected-agents', 'shell.page.settings_connected_agents'],
	['/settings/language', 'shell.page.settings_language'],
	['/settings/migration', 'shell.page.settings_migration'],
	['/settings/notifications', 'shell.page.settings_notifications'],
	['/settings/privacy', 'shell.page.settings_privacy'],
	['/settings/quick-steps', 'shell.page.settings_quick_steps'],
	['/settings/rules', 'shell.page.settings_rules'],
	['/settings/security', 'shell.page.settings_security'],
	['/settings/sharing', 'shell.page.settings_sharing'],
	['/settings/signatures', 'shell.page.settings_signatures'],
	['/settings/storage', 'shell.page.settings_storage'],
	['/settings/templates', 'shell.page.settings_templates'],
	['/admin/exchange-migration', 'shell.page.admin_exchange_migration'],
	['/drive/versions', 'shell.page.drive_versions'],
	['/notes/imports', 'shell.page.notes_imports'],
	['/admin/retention-holds', 'shell.page.admin_retention_holds'],
	['/drive/git', 'shell.page.drive_git'],
	['/settings/mail-sharing', 'shell.page.settings_mail_sharing'],
	['/calendar/resources', 'shell.page.calendar_resources'],
	['/meet/recordings', 'shell.page.meet_recordings'],
	['/drive/conflicts', 'shell.page.drive_conflicts'],
	['/admin/supervision-review', 'shell.page.admin_supervision_review'],
	['/settings/oof-schedule', 'shell.page.settings_oof_schedule'],
	['/office/excel/validation', 'shell.page.office_excel_validation'],
	['/office/powerpoint/slides', 'shell.page.office_powerpoint_slides'],
	['/meet/breakout-rooms', 'shell.page.meet_breakout_rooms'],
	['/settings/impersonation-policy', 'shell.page.settings_impersonation_policy'],
	['/admin/public-folders', 'shell.page.admin_public_folders'],
	['/office/word/comments', 'shell.page.office_word_comments'],
	['/settings/mobile-devices', 'shell.page.settings_mobile_devices'],
	['/settings/archive-mailbox', 'shell.page.settings_archive_mailbox'],
	['/admin/hybrid-coexistence', 'shell.page.admin_hybrid_coexistence'],
	['/drive/git-reflog', 'shell.page.drive_git_reflog'],
	['/meet/recording-watermark', 'shell.page.meet_recording_watermark'],
	['/settings/calendar-freebusy', 'shell.page.settings_calendar_freebusy'],
	['/admin/federation-policy', 'shell.page.admin_federation_policy'],
	['/notes/section-locks', 'shell.page.notes_section_locks'],
	['/admin/dane-tlsa', 'shell.page.admin_dane_tlsa'],
	['/calendar/room-conflicts', 'shell.page.calendar_room_conflicts'],
	['/admin/webhook-security', 'shell.page.admin_webhook_security'],
	['/notes/search-index', 'shell.page.notes_search_index'],
	['/office/excel/security-scan', 'shell.page.office_excel_security_scan'],
	['/admin/autodiscover-srv', 'shell.page.admin_autodiscover_srv'],
	['/admin/mdm-compliance', 'shell.page.admin_mdm_compliance'],
	['/drive/git-push-cert', 'shell.page.drive_git_push_cert'],
	['/office/powerpoint/presenter-isolation', 'shell.page.office_powerpoint_presenter_isolation'],
	['/admin/transport-dlp', 'shell.page.admin_transport_dlp'],
	['/meet/breakout-timer', 'shell.page.meet_breakout_timer'],
	['/office/word/macro-refusal', 'shell.page.office_word_macro_refusal'],
	['/admin/journal-envelope', 'shell.page.admin_journal_envelope'],
	['/admin/mta-sts-cache', 'shell.page.admin_mta_sts_cache'],
	['/meet/caption-sync', 'shell.page.meet_caption_sync'],
	['/admin/guest-federation', 'shell.page.admin_guest_federation'],
	['/admin/require-tls', 'shell.page.admin_require_tls'],
	['/admin/dkim-rotation', 'shell.page.admin_dkim_rotation'],
	['/admin/ediscovery-hold', 'shell.page.admin_ediscovery_hold'],
	['/settings/shared-sendas', 'shell.page.settings_shared_sendas'],
	['/admin/mailflow-loop-depth', 'shell.page.admin_mailflow_loop_depth'],
	['/admin/spam-verdict-floor', 'shell.page.admin_spam_verdict_floor'],
	['/drive/git-notes-policy', 'shell.page.drive_git_notes_policy'],
	['/office/excel/sparkline-budget', 'shell.page.office_excel_sparkline_budget'],
	['/admin/oof-loop-guard', 'shell.page.admin_oof_loop_guard'],
	['/admin/dlp-rule-priority', 'shell.page.admin_dlp_rule_priority'],
	['/settings/auto-forward-loop', 'shell.page.settings_auto_forward_loop'],
	['/calendar/resource-booking', 'shell.page.calendar_resource_booking'],
	['/drive/git-submodule-policy', 'shell.page.drive_git_submodule_policy'],
	['/admin/abq-quarantine', 'shell.page.admin_abq_quarantine'],
	['/drive/git-archive', 'shell.page.drive_git_archive'],
	['/drive/git-bundle', 'shell.page.drive_git_bundle'],
	['/drive/git-subrepo', 'shell.page.drive_git_subrepo'],
	['/office/excel/pivot-cache', 'shell.page.office_excel_pivot_cache'],
	['/office/word/comment-anchor', 'shell.page.office_word_comment_anchor'],
	['/office/word/styles-part', 'shell.page.office_word_styles_part'],
	['/drive/git-tag-gpg', 'shell.page.drive_git_tag_gpg'],
	['/drive/git-blob-size', 'shell.page.drive_git_blob_size'],
	['/office/excel/print-area', 'shell.page.office_excel_print_area'],
	['/settings/online-archive-search', 'shell.page.settings_online_archive_search'],
	['/office/addin-approval', 'shell.page.office_addin_approval'],
	['/office/word/table-safety', 'shell.page.office_word_table_safety'],
	['/tasks/my-day-planner', 'shell.page.tasks_my_day_planner'],
	['/drive/shared', 'shell.page.drive_shared'],
	['/admin/mail/accepted-domains', 'shell.page.admin_mail_accepted_domains'],
	['/admin/directory/address-book-policies', 'shell.page.admin_directory_address_book_policies'],
	['/admin/compliance/journaling', 'shell.page.admin_compliance_journaling'],
	['/admin/compliance/recoverable-quotas', 'shell.page.admin_compliance_recoverable_quotas'],
	['/admin/system/sidecars', 'shell.page.admin_system_sidecars'],
	['/notes/canvas', 'shell.page.notes_canvas'],
	['/admin/migration/preflight', 'shell.page.admin_migration_preflight'],
	['/admin/extensions/governance', 'shell.page.admin_extensions_governance'],
	['/admin/system/recovery-status', 'shell.page.admin_system_recovery_status'],
	['/admin/system/workloads', 'shell.page.admin_system_workloads'],
	['/admin/security/auth-profiles', 'shell.page.admin_security_auth_profiles'],
	['/admin/security/certificates', 'shell.page.admin_security_certificates'],
	['/admin/compliance/dlp-policies', 'shell.page.admin_compliance_dlp_policies'],
	['/admin/directory/guests', 'shell.page.admin_directory_guests'],
	['/admin/chat/federation-allowlist', 'shell.page.admin_chat_federation_allowlist'],
	['/admin/security/agent-grants', 'shell.page.admin_security_agent_grants'],
	['/admin/system/release-lineage', 'shell.page.admin_system_release_lineage'],
	['/admin/security/audit-log', 'shell.page.admin_security_audit_log'],
	['/settings/sessions', 'shell.page.settings_sessions'],
	['/office/grid/calc', 'shell.page.office_grid_calc'],
	['/office/handoff', 'shell.page.office_handoff'],
	['/office/slides/show', 'shell.page.office_slides_show'],
	['/office/word/outline', 'shell.page.office_word_outline'],
	['/erp/shell', 'shell.page.erp_shell'],
	['/erp/accounting', 'shell.page.erp_accounting'],
	['/erp/sales', 'shell.page.erp_sales'],
	['/erp/purchasing', 'shell.page.erp_purchasing'],
	['/erp/inventory', 'shell.page.erp_inventory'],
	['/erp/manufacturing', 'shell.page.erp_manufacturing'],
	['/erp/hr-expenses', 'shell.page.erp_hr_expenses'],
	['/erp/compliance-cn', 'shell.page.erp_compliance_cn'],
	['/erp/banking', 'shell.page.erp_banking'],
	['/erp/operations', 'shell.page.erp_operations'],
	['/admin/updates/server', 'shell.page.admin_server_updates'],
	['/admin/identity/audit', 'shell.page.admin_identity_audit'],
	['/admin/identity/conflicts', 'shell.page.admin_identity_conflicts'],
	['/admin/identity/people', 'shell.page.admin_identity_people'],
	['/admin/identity/sources', 'shell.page.admin_identity_sources'],
	['/admin/identity/transitions', 'shell.page.admin_identity_transitions'],
	['/admin/identity/sources/new', 'shell.page.admin_identity_source_new'],
	['/admin/conditional-access/auth-strengths', 'shell.page.admin_conditional_access_auth_strengths'],
	['/admin/conditional-access/coverage', 'shell.page.admin_conditional_access_coverage'],
	['/admin/conditional-access/named-locations', 'shell.page.admin_conditional_access_named_locations'],
	['/admin/conditional-access/simulate', 'shell.page.admin_conditional_access_simulator'],
	['/admin/conditional-access/templates', 'shell.page.admin_conditional_access_templates'],
	['/admin/conditional-access/why', 'shell.page.admin_conditional_access_explanation'],
]);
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
	if (path === '/pdf') return 'PdfSet / 版集 · Setjoin';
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
