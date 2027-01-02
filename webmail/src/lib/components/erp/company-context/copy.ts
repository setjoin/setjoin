import type { Locale } from '$lib/i18n';
import type { CompanyRole } from './companyTx';

interface Copy {
	company: string;
	roles: string;
	role: Record<CompanyRole, string>;
	select: string;
	unavailable: string;
	stale: string;
	denied: string;
	report: string;
	restricted: string;
	readOnly: string;
	current: (name: string, roles: string) => string;
	consolidating: (active: string, target: string) => string;
	checked: string;
}

export const messages: Record<Locale, Copy> = {
	en: {
		company: 'Active company',
		roles: 'Your roles',
		role: { cfo: 'CFO', sales: 'Sales', group_consolidation: 'Group Consolidation' },
		select: 'Please select an active company.',
		unavailable: 'You have no active company memberships. Please contact your administrator.',
		stale: 'Company memberships are out of date. Refresh the page to check access.',
		denied: 'Access denied. Please select an available company.',
		report: 'Company to view',
		restricted: 'To view another company, you need the Group Consolidation role in the active company.',
		readOnly: 'Read only',
		current: (name, roles) => `You are working in ${name} as ${roles}.`,
		consolidating: (active, target) => `You are viewing ${target} from ${active} with Group Consolidation.`,
		checked: 'Memberships checked',
	},
	zh: {
		company: '当前公司',
		roles: '您的角色',
		role: { cfo: '首席财务官', sales: '销售人员', group_consolidation: '集团合并报表' },
		select: '请选择您要使用的公司。',
		unavailable: '您目前没有可用的公司。请联系管理员。',
		stale: '公司成员资格信息已过期。请刷新页面以核验访问权限。',
		denied: '您无权访问所选公司。请重新选择可用的公司。',
		report: '要查看的公司',
		restricted: '如需查看其他公司，您必须在当前公司拥有“集团合并报表”角色。',
		readOnly: '只读',
		current: (name, roles) => `您在${name}的角色为${roles}。`,
		consolidating: (active, target) => `您正在使用${active}的“集团合并报表”角色查看${target}。`,
		checked: '成员资格核验时间',
	},
	de: {
		company: 'Aktives Unternehmen',
		roles: 'Ihre Rollen',
		role: { cfo: 'Finanzleitung', sales: 'Vertrieb', group_consolidation: 'Konzernkonsolidierung' },
		select: 'Bitte wählen Sie ein aktives Unternehmen aus.',
		unavailable: 'Ihnen ist kein aktives Unternehmen zugeordnet. Bitte wenden Sie sich an Ihre Administration.',
		stale: 'Die Unternehmenszuordnungen sind veraltet. Laden Sie die Seite neu, um den Zugriff zu prüfen.',
		denied: 'Zugriff verweigert. Bitte wählen Sie ein verfügbares Unternehmen aus.',
		report: 'Angezeigtes Unternehmen',
		restricted: 'Für die Ansicht anderer Unternehmen benötigen Sie im aktiven Unternehmen die Rolle „Konzernkonsolidierung“.',
		readOnly: 'Nur Lesezugriff',
		current: (name, roles) => `Sie arbeiten bei ${name} in der Rolle „${roles}“.`,
		consolidating: (active, target) => `Sie sehen ${target} über die Konzernkonsolidierung von ${active}.`,
		checked: 'Mitgliedschaften geprüft am',
	},
};
