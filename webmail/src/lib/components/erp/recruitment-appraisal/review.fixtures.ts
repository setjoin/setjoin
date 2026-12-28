import type { Audience, Feedback, ReviewRecord, ReviewScope } from './review';

const binding = { tenantId: 'tenant-a', companyId: 'company-a', viewerId: 'viewer-a' };

export const scope: ReviewScope = {
	...binding,
	access: 'granted',
	capabilities: ['recruiter', 'interviewer', 'manager', 'employee', 'changeStage', 'giveFeedback']
};

function note(audience: Audience, text: string, authorId = 'viewer-b'): Feedback {
	return { access: 'granted', authorId, audience, text };
}

export const candidate = {
	...binding,
	access: 'granted',
	id: 'application-a',
	revision: 4,
	kind: 'candidate',
	role: 'recruiter',
	name: 'Alex Taylor',
	position: 'Service designer',
	stage: 'screening',
	dueDate: '2028-02-29',
	feedback: [
		note('hiringTeam', 'Discuss the portfolio.'),
		note('recruiters', 'Check availability.'),
		note('private', 'My interview outline.', binding.viewerId),
		note('private', 'Another reviewer’s outline.')
	]
} satisfies ReviewRecord;

export const appraisal = {
	...binding,
	access: 'granted',
	id: 'review-a',
	revision: 7,
	kind: 'appraisal',
	role: 'manager',
	employeeId: 'employee-b',
	name: 'Robin Chen',
	cycle: '2027 annual review',
	stage: 'managerReview',
	dueDate: '2028-03-01',
	feedback: [
		note('shared', 'Delivered the accessibility plan.'),
		note('managers', 'Discuss next year’s budget.'),
		note('private', 'Private reflection.')
	]
} satisfies ReviewRecord;
