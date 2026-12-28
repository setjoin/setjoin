/** One member's scoped mailbox row from shared-sendas discovery. */
export interface SharedMailboxSnapshot {
	readonly name: string;
	readonly fullAccess: boolean;
	readonly sendAs: boolean;
	readonly sendOnBehalf: boolean;
	readonly messageCopyForSentAsEnabled?: boolean | null;
	readonly messageCopyForSendOnBehalfEnabled?: boolean | null;
	readonly legacy?: boolean;
	readonly revoked?: boolean;
}

function flag(mailbox: SharedMailboxSnapshot, key: Exclude<keyof SharedMailboxSnapshot, 'name'>) {
	const value = Object.hasOwn(mailbox, key) ? mailbox[key] : null;
	return typeof value === 'boolean' ? value : null;
}

// V025 flags describe settings only. The server resolves final Sent placement.
function copyState(enabled: boolean | null): 'on' | 'off' | 'unknown' {
	if (enabled === null) return 'unknown';
	return enabled ? 'on' : 'off';
}

export function delegationPreview(mailbox: SharedMailboxSnapshot | null) {
	if (!mailbox || typeof mailbox !== 'object' || Array.isArray(mailbox)
		|| (mailbox.revoked !== undefined && mailbox.revoked !== false)
		|| !Object.hasOwn(mailbox, 'name') || typeof mailbox.name !== 'string'
		|| !mailbox.name.trim() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u034f]/u.test(mailbox.name)) return null;

	const fullAccess = flag(mailbox, 'fullAccess');
	const sendAs = flag(mailbox, 'sendAs');
	const sendOnBehalf = flag(mailbox, 'sendOnBehalf');
	if (fullAccess === null || sendAs === null || sendOnBehalf === null) return null;

	return {
		name: mailbox.name,
		legacy: flag(mailbox, 'legacy') === true,
		permissions: [
			{ key: 'fullAccess', granted: fullAccess, sentCopy: null },
			{
				key: 'sendAs', granted: sendAs,
				sentCopy: copyState(flag(mailbox, 'messageCopyForSentAsEnabled'))
			},
			{
				key: 'sendOnBehalf', granted: sendOnBehalf,
				sentCopy: copyState(flag(mailbox, 'messageCopyForSendOnBehalfEnabled'))
			}
		] as const
	};
}
