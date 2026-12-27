import { t } from '$lib/i18n';

export type Section = 'overview' | 'sources' | 'people' | 'conflicts' | 'transitions' | 'audit';

export function identitySections(): Array<{ id: Section; label: string; href: string }> {
	return [
		{ id: 'overview', label: t('identity.console.overview'), href: '/admin/identity?section=overview' },
		{ id: 'sources', label: t('identity.console.sources'), href: '/admin/identity/sources' },
		{ id: 'people', label: t('identity.console.people'), href: '/admin/identity/people' },
		{ id: 'conflicts', label: t('identity.console.conflicts'), href: '/admin/identity/conflicts' },
		{ id: 'transitions', label: t('identity.console.transitions'), href: '/admin/identity/transitions' },
		{ id: 'audit', label: t('identity.console.audit'), href: '/admin/identity/audit' },
	];
}
