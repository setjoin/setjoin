/** Host-owned session and selected mailbox. Labels are for display only. */
export interface MailAccess {
	generation: number;
	mailboxId: string;
	mailbox: string | null;
	impersonating: boolean;
	delegated: boolean;
}

export type MailActionKind = 'standard' | 'destructive' | 'export';

export interface ExitRequest {
	generation: number;
	mailboxId: string;
	reset: 'sign-out' | 'primary-mailbox';
}

// An impersonating admin can also be viewing a delegated mailbox.
export function bannerMode(access: MailAccess) {
	if (access.impersonating) return 'impersonation';
	if (access.delegated) return 'delegation';
	return null;
}

/** Additional UI restriction for buttons and shortcuts. Never grants mailbox rights. */
export function actionDisabled(access: MailAccess, kind: MailActionKind, disabled = false) {
	return disabled || (kind !== 'standard' && access.impersonating !== false);
}

export function exitRequest(
	mode: ReturnType<typeof bannerMode>,
	generation: number,
	mailboxId: string,
): ExitRequest | null {
	if (!mode) return null;
	return {
		generation,
		mailboxId,
		reset: mode === 'impersonation' ? 'sign-out' : 'primary-mailbox',
	};
}
