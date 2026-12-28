import { describe, expect, it } from 'vitest';
import { projectFreeBusy, requestVisibility, type FreeBusyStatus, type Visibility } from './freeBusyPrivacy';

const event = {
	status: 'Busy', privacy: 'public',
	subject: 'Planning', location: 'Studio', attendees: ['Lee', 'Ari'],
	id: 'internal', notes: 'Draft agenda', organizer: 'Morgan'
} as const;
const local = { sameTenant: true, grant: 'Full' } as const;
const limited = { status: 'Busy', subject: 'Planning', location: 'Studio' };

describe('free/busy projection', () => {
	it.each(['Free', 'Busy', 'Tentative', 'OOF'] as const)('projects only %s by default', status => {
		const source = { ...event, status };
		expect(projectFreeBusy(source)).toStrictEqual({ status });
		expect(projectFreeBusy(source, undefined, local)).toStrictEqual({ status });
	});

	it.each(['', 'Unknown', 'Busy: Planning', 'toString'])('omits unrecognized status %s', status => {
		expect(projectFreeBusy({ ...event, status: status as FreeBusyStatus }, 'Full', local)).toBeNull();
	});

	it.each([
		null, undefined,
		{ sameTenant: true, grant: 'None' },
		{ sameTenant: true, grant: 'BusyOnly' },
		{ sameTenant: false, grant: 'Limited' },
		{ sameTenant: false, grant: 'Full' }
	] as const)('never reads hidden fields for restricted viewer %#', viewer => {
		const hidden = {
			...event,
			get subject(): never { throw new Error('read subject'); },
			get location(): never { throw new Error('read location'); },
			get attendees(): never { throw new Error('read attendees'); }
		};
		for (const level of ['BusyOnly', 'Limited', 'Full'] as const) {
			expect(projectFreeBusy(hidden, level, viewer)).toStrictEqual({ status: 'Busy' });
		}
	});

	it('requires explicit same-tenant, public-event and known visibility values', () => {
		for (const privacy of ['private', 'secret', undefined] as const) {
			expect(projectFreeBusy({ ...event, privacy }, 'Full', local)).toStrictEqual({ status: 'Busy' });
		}
		const invalid = { sameTenant: 'true' as unknown as boolean, grant: 'Full' } as const;
		expect(projectFreeBusy(event, 'Full', invalid)).toStrictEqual({ status: 'Busy' });
		expect(projectFreeBusy(event, 'Private' as Visibility, local)).toStrictEqual({ status: 'Busy' });
		expect(projectFreeBusy(event, 'Full', { ...local, grant: 'Unknown' as Visibility }))
			.toStrictEqual({ status: 'Busy' });
	});

	it('caps details at both the requested level and the current grant', () => {
		expect(projectFreeBusy(event, 'Limited', local)).toStrictEqual(limited);
		const full = projectFreeBusy(event, 'Full', local);
		expect(full).toStrictEqual({ ...limited, attendees: ['Lee', 'Ari'] });
		expect(full?.attendees).not.toBe(event.attendees);
		expect(projectFreeBusy(event, 'Full', { ...local, grant: 'Limited' })).toStrictEqual(limited);
		expect(projectFreeBusy(event, 'Full', { ...local, grant: 'None' })).toStrictEqual({ status: 'Busy' });
	});
});

describe('visibility changes', () => {
	it.each([
		['BusyOnly', 'Limited'], ['BusyOnly', 'Full'], ['Limited', 'Full']
	] as const)('holds %s until the warning for %s is confirmed', (current, pending) => {
		expect(requestVisibility(current, pending)).toStrictEqual({ current, pending });
	});

	it.each([
		['Full', 'Full'], ['Full', 'Limited'], ['Full', 'BusyOnly'],
		['Limited', 'Limited'], ['Limited', 'BusyOnly'], ['BusyOnly', 'BusyOnly']
	] as const)('applies %s to %s immediately', (current, requested) => {
		expect(requestVisibility(current, requested)).toStrictEqual({ current: requested, pending: null });
	});

	it('resets an unsupported choice to status only', () => {
		expect(requestVisibility('Full', 'Private')).toStrictEqual({ current: 'BusyOnly', pending: null });
	});
});
