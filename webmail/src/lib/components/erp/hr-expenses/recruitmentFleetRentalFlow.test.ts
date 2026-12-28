import { describe, expect, it } from 'vitest';
import { first, policy, second, third } from '../approvals-policy/fixtures';
import { validatePolicy, type ActivePolicy } from '../approvals-policy/policy';
import {
	validateBooking, visibleSchedule, type Booking, type ScheduleSnapshot
} from '../fleet-rental/schedule';
import {
	projectReviews, validateReview, type PreviewInput, type ReviewRecord
} from '../recruitment-appraisal/review';
import { appraisal, candidate, scope } from '../recruitment-appraisal/review.fixtures';
import { validateExpenseClaim, type ExpenseContext } from './expenseClaim';

const company = { tenantId: scope.tenantId, companyId: scope.companyId };
const session = { ...company, identityId: scope.viewerId };
const reviews = { enabled: true, scope, records: [candidate, appraisal] };
const maintenance: Booking = {
	assetId: 'van', kind: 'maintenance',
	startUtc: '2028-02-29T08:00Z', endUtc: '2028-02-29T10:00Z'
};
const fleet: ScheduleSnapshot = {
	state: 'available', scope: session, bookings: [maintenance],
	assets: [{ id: 'van', name: 'Van' }, { id: 'car', name: 'Car' }]
};

const reviewer = { id: scope.viewerId, name: 'Team manager' };
const lead = { ...first, approvers: [...first.approvers, reviewer] };
const finance = { ...second, approvers: [...second.approvers, reviewer] };
const routing = { ...session, canPreview: true };
const rentalPolicy: ActivePolicy = {
	...policy, ...session, requestId: 'rental-1', subject: 'Interview transport',
	tiers: [lead, finance, third]
};

describe('Recruitment and appraisal assignments (#1983)', () => {
	it('keeps feedback and stage proposals separate when both record kinds reuse an ID', () => {
		const input: PreviewInput = {
			...reviews, records: [candidate, { ...appraisal, id: candidate.id, revision: candidate.revision }]
		};
		const [application, review] = projectReviews(input).rows;
		const draft = {
			key: application.key, nextStage: 'interview', audience: 'hiringTeam', text: '  Invite panel  '
		};
		expect(validateReview(input, draft)).toStrictEqual({
			ok: true, intent: {
				kind: 'candidate', id: candidate.id, revision: candidate.revision, nextStage: 'interview',
				feedback: { audience: 'hiringTeam', text: 'Invite panel' }
			}
		});
		const completion = { ...draft, key: review.key, nextStage: 'completed', text: 'Discuss goals' };
		expect(validateReview(input, completion)).toEqual({ ok: false, error: 'invalidAudience' });
		expect(validateReview(input, { ...completion, audience: 'managers' })).toStrictEqual({
			ok: true, intent: {
				kind: 'appraisal', id: candidate.id, revision: candidate.revision, nextStage: 'completed',
				feedback: { audience: 'managers', text: 'Discuss goals' }
			}
		});
		expect(validateReview(input, { ...draft, nextStage: 'completed' }))
			.toEqual({ ok: false, error: 'invalidStage' });
	});

	it('requires a fresh manager draft after the employee submits a self-review', () => {
		const self: ReviewRecord = {
			...appraisal, viewerId: appraisal.employeeId, role: 'employee', stage: 'selfReview',
			revision: appraisal.revision - 1
		};
		const input = { ...reviews, scope: { ...scope, viewerId: self.viewerId }, records: [self] };
		const [row] = projectReviews(input).rows;
		expect(row.feedback).toEqual([{ audience: 'shared', text: 'Delivered the accessibility plan.' }]);
		const draft = { key: row.key, nextStage: 'managerReview', audience: 'shared', text: '' };
		expect(validateReview(input, draft)).toStrictEqual({
			ok: true, intent: {
				kind: 'appraisal', id: appraisal.id, revision: self.revision, nextStage: 'managerReview'
			}
		});
		const completion = { ...draft, nextStage: 'completed' };
		expect(validateReview(input, completion)).toEqual({ ok: false, error: 'invalidStage' });
		expect(validateReview(reviews, completion)).toEqual({ ok: false, error: 'unavailable' });
		const [, manager] = projectReviews(reviews).rows;
		expect(validateReview(reviews, { ...completion, key: manager.key })).toStrictEqual({
			ok: true, intent: {
				kind: 'appraisal', id: appraisal.id, revision: appraisal.revision, nextStage: 'completed'
			}
		});
	});
});

describe('Interview transport and rental approvals (#1984, #1985)', () => {
	it('checks both ends of an overnight rental against maintenance on the same vehicle', () => {
		const [application, review] = projectReviews(reviews).rows;
		const schedule = visibleSchedule(session, 'schedule', fleet);
		if (!schedule) throw new Error('Expected a visible fleet schedule');
		const { assets, bookings } = schedule;
		const rental: Booking = {
			assetId: 'van', kind: 'rental',
			startUtc: `${application.dueDate}T10:00Z`, endUtc: `${review.dueDate}T08:00Z`
		};
		expect(validateBooking(rental, assets, bookings)).toBeNull();
		const early = { ...rental, startUtc: `${application.dueDate}T09:59:59Z` };
		expect(validateBooking(early, assets, bookings)).toBe('overlap');
		expect(validateBooking({ ...early, assetId: 'car' }, assets, bookings)).toBeNull();

		const next = { ...maintenance, startUtc: rental.endUtc, endUtc: `${review.dueDate}T09:00Z` };
		const occupied = [...bookings, rental];
		expect(validateBooking(next, assets, occupied)).toBeNull();
		expect(validateBooking({ ...next, startUtc: `${review.dueDate}T07:59:59Z` }, assets, occupied))
			.toBe('overlap');
	});

	it('routes the rental claim at the finance floor only to distinct, eligible signers', () => {
		const receipt = { fileId: 'van-hire', sha256: 'ab'.repeat(32) };
		const expenses: ExpenseContext = {
			...company, requesterId: rentalPolicy.requesterId, canSubmit: true,
			receipts: [{ ...company, ...receipt, name: 'Rental receipt', available: true }],
			approvers: [{ ...company, userId: reviewer.id, name: reviewer.name, canApprove: true }]
		};
		const result = validateExpenseClaim(expenses, {
			purpose: rentalPolicy.subject, expenseDate: candidate.dueDate, amount: '500,00',
			currency: 'EUR', receipt, approverId: reviewer.id
		});
		if (!result.ok) throw new Error(result.issue);
		const { amountMinor, currency, approverId } = result.claim;
		expect(amountMinor).toBe(finance.thresholdMinor);
		const request = { ...rentalPolicy, amountMinor, currency };
		expect(validatePolicy(routing, request, [approverId])).toMatchObject({
			outcome: 'missing', preview: null
		});
		expect(validatePolicy(routing, request, [approverId, approverId])).toMatchObject({
			outcome: 'repeated', preview: null
		});
		expect(validatePolicy(routing, request, [approverId, expenses.requesterId])).toMatchObject({
			outcome: 'self', preview: null
		});
		const choices = [approverId, 'b'];
		const ready = validatePolicy(routing, request, choices);
		if (ready.state !== 'visible') throw new Error(ready.state);
		expect(ready.preview).toStrictEqual({
			requestId: 'rental-1', revision: request.revision,
			assignments: [{ tierId: 'lead', approverId: reviewer.id }, { tierId: 'finance', approverId: 'b' }]
		});

		// The expense grant survives, but the lead tier no longer lists the manager.
		const replacement = { ...request, revision: 'r2', tiers: [first, finance, third] };
		expect(validatePolicy(routing, replacement, choices)).toMatchObject({
			outcome: 'ineligible', preview: null
		});
		expect(validatePolicy(routing, replacement, ['a', 'b'])).toMatchObject({
			outcome: 'ready', preview: {
				requestId: 'rental-1', revision: 'r2',
				assignments: [{ tierId: 'lead', approverId: 'a' }, { tierId: 'finance', approverId: 'b' }]
			}
		});
	});

	it('withdraws revoked references even while the viewer retains the same company grants', () => {
		const [application] = projectReviews(reviews).rows;
		const draft = { key: application.key, nextStage: 'interview', audience: '', text: '' };
		const redacted: PreviewInput = {
			...reviews, records: [{ ...candidate, feedback: [{ access: 'revoked' }] }, appraisal]
		};
		expect(projectReviews(redacted).rows[0]).toMatchObject({ feedbackRevoked: true, feedback: [] });
		expect(validateReview(redacted, draft)).toEqual({ ok: false, error: 'unavailable' });
		expect(visibleSchedule(session, 'schedule', { state: 'revoked' })).toBeNull();

		// The board is above the rental amount, but its access still gates the entire chain.
		const choices = [reviewer.id, 'b'];
		expect(validatePolicy(routing, rentalPolicy, choices)).toMatchObject({ outcome: 'ready' });
		expect(validatePolicy(routing, {
			...rentalPolicy, tiers: [lead, finance, { ...third, access: 'revoked' }]
		}, choices)).toStrictEqual({ state: 'unavailable' });
	});

	it.each([
		{ ...session, tenantId: 'tenant-b' },
		{ ...session, companyId: 'company-b' },
		{ ...session, identityId: 'viewer-b' }
	])('drops old snapshots for $tenantId / $companyId / $identityId', (next) => {
		const [application] = projectReviews(reviews).rows;
		const binding = { tenantId: next.tenantId, companyId: next.companyId, viewerId: next.identityId };
		const switched = { ...reviews, scope: { ...scope, ...binding } };
		expect(projectReviews(switched).rows).toEqual([]);
		expect(visibleSchedule(next, 'schedule', fleet)).toBeNull();
		expect(validatePolicy({ ...routing, ...next }, rentalPolicy, [reviewer.id, 'b']))
			.toStrictEqual({ state: 'unavailable' });

		const refreshed = { ...switched, records: [{ ...candidate, ...binding }] };
		const [current] = projectReviews(refreshed).rows;
		const draft = { key: application.key, nextStage: 'interview', audience: '', text: '' };
		expect(validateReview(refreshed, draft)).toEqual({ ok: false, error: 'unavailable' });
		expect(validateReview(refreshed, { ...draft, key: current.key })).toMatchObject({
			ok: true, intent: { kind: 'candidate', nextStage: 'interview' }
		});
	});
});
