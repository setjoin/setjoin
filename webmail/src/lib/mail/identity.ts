import { t } from '$lib/i18n';

export type MailIdentityKind = 'primary' | 'shared' | 'alias' | 'delegate' | 'behalf';

// An address can identify several authorized senders. Keep the mailbox and
// the opaque From token in the key even when the displayed address matches.
export function mailIdentity(kind: MailIdentityKind, id: string, email: string, token = '') {
	const title = t('mail_scope.' + kind);
	return {
		key: JSON.stringify([kind, id, token, email]),
		title,
		label: id ? t('mail_scope.label', { kind: title, id, email }) : [title, email].join(' · ')
	};
}
