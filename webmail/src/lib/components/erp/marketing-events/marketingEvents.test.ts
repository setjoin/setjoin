import { describe, expect, it } from 'vitest';
import { context, snapshot } from './marketingEvents.fixtures';
import { validateSelection, visibleCampaign } from './marketingEvents';

describe('CompanyTx campaign projection', () => {
	it('requires an effective capability and the same tenant, company and identity', () => {
		const data = snapshot();
		expect(visibleCampaign(undefined, data)).toBeNull();
		expect(visibleCampaign(context)).toBeNull();
		expect(visibleCampaign({ ...context, canPreview: false }, data)).toBeNull();
		for (const key of ['tenantId', 'companyId', 'identityKey'] as const) {
			const blank = { ...context, [key]: ' ' };
			expect(visibleCampaign(blank, snapshot(blank))).toBeNull();
			expect(visibleCampaign({ ...context, [key]: 'other' }, data)).toBeNull();
			expect(visibleCampaign(context, {
				...data, event: { ...data.event, [key]: 'other' }
			})).toBeNull();
			expect(visibleCampaign(context, {
				...data, mail: { ...data.mail, [key]: 'other' }
			})).toBeNull();
			expect(visibleCampaign(context, {
				...data, recipients: [{ ...data.recipients[0], [key]: 'other' }]
			})).toBeNull();
		}
	});

	it('returns no partial data for campaign, mail, event or contact tombstones', () => {
		const data = snapshot();
		const tombstone = { revoked: true } as const;
		expect(visibleCampaign(context, tombstone)).toBeNull();
		expect(visibleCampaign(context, { ...data, mail: tombstone })).toBeNull();
		expect(visibleCampaign(context, { ...data, event: tombstone })).toBeNull();
		expect(visibleCampaign(context, {
			...data, recipients: [...data.recipients, tombstone]
		})).toBeNull();
	});

	it('rejects ambiguous contacts and incomplete native references', () => {
		const data = snapshot();
		const [first, second] = data.recipients;
		expect(visibleCampaign(context, {
			...data, recipients: [first, { ...second, id: first.id }]
		})).toBeNull();
		expect(visibleCampaign(context, { ...data, mail: { ...data.mail, id: '' } })).toBeNull();
		expect(visibleCampaign(context, { ...data, event: { ...data.event, id: ' ' } })).toBeNull();
	});

	it.each(['invalid', '2031-04-02T00:15:00', '2031-02-29T00:00:00Z', '2031-04-02T24:00:00Z'])(
		'rejects an ambiguous or impossible UTC start (%s)', (start) => {
			const data = snapshot();
			expect(visibleCampaign(context, { ...data, event: { ...data.event, start } })).toBeNull();
		}
	);

	it.each([-1, 0.5, NaN, Infinity])('rejects invalid seat counts (%s)', (seatsRemaining) => {
		const data = snapshot();
		expect(visibleCampaign(context, {
			...data, event: { ...data.event, seatsRemaining }
		})).toBeNull();
	});
});

describe('campaign preview selection', () => {
	it('requires a currently visible contact', () => {
		expect(validateSelection(null, 'a')).toBeNull();
		const campaign = visibleCampaign(context, snapshot());
		expect(validateSelection(campaign, '')).toBeNull();
		expect(validateSelection(campaign, 'removed')).toBeNull();
	});

	it('returns only native ids for a consenting recipient and leaves the input unchanged', () => {
		const data = snapshot();
		expect(validateSelection(visibleCampaign(context, data), 'a')).toEqual({
			consent: 'granted',
			blocked: null,
			invitation: { kind: 'MailSet', campaignId: 'spring', contactId: 'a', emailId: 'mail-1' },
			registration: { kind: 'Calendar', campaignId: 'spring', contactId: 'a', eventId: 'event-1' }
		});
		expect(data).toEqual(snapshot());
	});

	it.each(['unknown', 'withdrawn', 'suppressed'] as const)(
		'blocks invitations for %s consent without coupling registration to marketing', (consent) => {
			const data = snapshot();
			const campaign = visibleCampaign(context, {
				...data, recipients: [{ ...data.recipients[0], consent }]
			});
			expect(validateSelection(campaign, 'a')).toEqual({
				consent, blocked: null, invitation: null,
				registration: { kind: 'Calendar', campaignId: 'spring', contactId: 'a', eventId: 'event-1' }
			});
		}
	);

	it('prevents duplicate registration and invitations to full or closed events', () => {
		const data = snapshot();
		const blocked = { invitation: null, registration: null };
		const registered = visibleCampaign(context, {
			...data, recipients: [{ ...data.recipients[0], registered: true }]
		});
		expect(validateSelection(registered, 'a')).toMatchObject({ ...blocked, blocked: 'registered' });
		const full = visibleCampaign(context, { ...data, event: { ...data.event, seatsRemaining: 0 } });
		expect(validateSelection(full, 'a')).toMatchObject({ ...blocked, blocked: 'full' });
		const closed = visibleCampaign(context, {
			...data, event: { ...data.event, registrationOpen: false }
		});
		expect(validateSelection(closed, 'a')).toMatchObject({ ...blocked, blocked: 'closed' });
	});
});
