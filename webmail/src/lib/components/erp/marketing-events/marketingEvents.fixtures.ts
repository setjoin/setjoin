import type { Campaign, PreviewContext, Scope, Scoped } from './marketingEvents';

export const context: PreviewContext = {
	tenantId: 'tenant-a',
	companyId: 'company-a',
	identityKey: 'session-a',
	canPreview: true
};

export function snapshot({ tenantId, companyId, identityKey }: Scope = context) {
	const scope = { tenantId, companyId, identityKey, revoked: false } as const;
	return {
		...scope,
		id: 'spring',
		mail: { ...scope, id: 'mail-1', subject: 'Your workshop invitation' },
		event: {
			...scope,
			id: 'event-1',
			title: 'Spring workshop',
			start: '2031-04-02T00:15:00Z',
			registrationOpen: true,
			seatsRemaining: 3
		},
		recipients: [
			{ ...scope, id: 'a', displayName: 'Alex', consent: 'granted', registered: false },
			{ ...scope, id: 'b', displayName: 'Blair', consent: 'withdrawn', registered: false }
		]
	} satisfies Scoped<Campaign>;
}
