import { derived } from 'svelte/store';
import { locale, t } from '$lib/i18n';
import type { TemplateSource } from '$lib/mail/organizationTemplates';
import { escapeHTML } from '$lib/sanitize';
import { jmapSession } from './session';

// The catalog is part of the reviewed client build. Personal Quick Parts
// cannot publish organization templates or override them by name.
export const organizationTemplates = derived(
	[jmapSession, locale],
	([session]): readonly TemplateSource[] => {
		if (import.meta.env.VITE_ORG_MAIL_TEMPLATES !== 'true' || session?.isGuest ||
			session?.effectiveCapabilities?.apps?.mail !== true) return [];

		const organization = session.branding?.name.trim() || t('orgTemplates.team');
		const signature = t('orgTemplates.regards') + '\n' + organization;
		return [
			{
				id: 'followUp',
				name: t('orgTemplates.followUp'),
				html: '<h2>' + escapeHTML(t('orgTemplates.nextSteps')) + '</h2>' +
					'<p>' + escapeHTML(t('orgTemplates.thanks')) + '<br>' +
					escapeHTML(t('orgTemplates.followUpBody')) + '</p>',
				fontFamily: 'Arial, sans-serif',
				signature,
			},
			{
				id: 'confirmation',
				name: t('orgTemplates.confirmation'),
				html: '<h2>' + escapeHTML(t('orgTemplates.received')) + '</h2>' +
					'<p>' + escapeHTML(t('orgTemplates.confirmationBody')) + '</p>',
				fontFamily: 'Georgia, serif',
				signature,
			},
		];
	},
);
