export const sendModes = ['sendAs', 'sendOnBehalf'] as const;
export const permissions = ['fullAccess', ...sendModes] as const;
export const destinations = ['shared_only', 'delegate_only', 'both'] as const;

type SendMode = (typeof sendModes)[number];
type Permission = (typeof permissions)[number];
type Destination = (typeof destinations)[number];

export interface DelegationState {
	grants: Record<Permission, boolean>;
	destination: Destination;
	copyToDelegator: Record<SendMode, boolean>;
}

/** A fresh hypothetical mailbox, never a snapshot of the current user's grants. */
export function createPreview(): DelegationState {
	return {
		grants: { fullAccess: false, sendAs: false, sendOnBehalf: false },
		destination: 'both',
		copyToDelegator: { sendAs: true, sendOnBehalf: true }
	};
}

// EX13-05 mirrors mail_sent_policy for display only. A disabled copy flag
// cannot redirect a shared-only copy to a private mailbox.
function placement(destination: Destination, copyEnabled: boolean): Destination | 'blocked' {
	if (copyEnabled) return destination;
	return destination === 'shared_only' ? 'blocked' : 'delegate_only';
}

export function previewDelegation(state: DelegationState) {
	return {
		canManage: state.grants.fullAccess,
		sending: sendModes.map((mode) => {
			const policy = placement(state.destination, state.copyToDelegator[mode]);
			const granted = state.grants[mode];
			return {
				mode,
				granted,
				policy,
				canSend: granted && policy !== 'blocked'
			};
		})
	};
}
