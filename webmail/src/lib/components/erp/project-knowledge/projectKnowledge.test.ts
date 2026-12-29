import { describe, expect, it } from 'vitest';
import {
	validateBinding, validateProjectKnowledge, type ProjectKnowledge
} from './projectKnowledge';

const scope = { tenantId: 'tenant-a', companyId: 'company-a' };
const tx = { ...scope, identityKey: 'member-a', canBind: true };
const project = { ...scope, id: 'launch', title: 'Launch', access: 'granted' } as const;
const page = { ...scope, id: 'brief', title: 'Brief', access: 'granted' } as const;
const milestone = {
	...scope, projectId: project.id, id: 'review', title: 'Review',
	access: 'granted', dueDate: '2028-02-29', pageId: null
} as const;
const snapshot: ProjectKnowledge = { project, milestones: [milestone], pages: [page] };

describe('Project knowledge projection', () => {
	it('requires an identity, the active company and an explicitly readable project', () => {
		expect(validateProjectKnowledge(null, snapshot)).toBeNull();
		expect(validateProjectKnowledge(tx, null)).toBeNull();
		for (const other of [
			{ ...tx, identityKey: ' ' },
			{ ...tx, companyId: 'company-b' },
			{ ...tx, tenantId: 'tenant-b' },
			{ ...tx, tenantId: '' }
		]) {
			expect(validateProjectKnowledge(other, snapshot)).toBeNull();
		}
		expect(validateProjectKnowledge(tx, {
			...snapshot, project: { ...project, access: 'revoked' }
		})).toBeNull();
	});

	it('does not join IDs across tenants, companies or projects', () => {
		const view = validateProjectKnowledge(tx, {
			project,
			milestones: [
				{ ...milestone, companyId: 'company-b' },
				{ ...milestone, tenantId: 'tenant-b' },
				{ ...milestone, projectId: 'elsewhere' },
				{ ...milestone, pageId: page.id }
			],
			pages: [{ ...page, tenantId: 'tenant-b' }, { ...page, companyId: 'company-b' }]
		});
		expect(view?.milestones).toEqual([{
			kind: 'milestone', id: 'review', title: 'Review', dueDate: '2028-02-29',
			page: { kind: 'unavailable' }
		}]);
		expect(view?.choices).toEqual([]);
	});

	it('gives missing, revoked, malformed and ambiguous references the same opaque result', () => {
		const revoked = { ...page, access: 'revoked', body: 'hidden' } as const;
		for (const pages of [[], [revoked], [{ ...page, title: ' ' }], [page, revoked], [revoked, page]]) {
			const view = validateProjectKnowledge(tx, {
				project, milestones: [{ ...milestone, pageId: page.id }], pages
			});
			expect(view?.milestones).toEqual([{
				kind: 'milestone', id: 'review', title: 'Review', dueDate: '2028-02-29',
				page: { kind: 'unavailable' }
			}]);
			expect(view?.choices).toEqual([]);
			expect(JSON.stringify(view)).not.toMatch(/brief|hidden|revoked/i);
			expect(validateBinding(view, milestone.id, page.id)).toBeNull();
		}
	});

	it('accepts redacted inputs without requiring protected metadata', () => {
		const view = validateProjectKnowledge(tx, {
			project,
			milestones: [
				{ ...scope, id: 'hidden', projectId: project.id, access: 'revoked' },
				{ ...scope, id: 'start', projectId: project.id, title: 'Start',
					access: 'granted', dueDate: '2028-02-01' }
			],
			pages: [{ ...scope, id: 'restricted', access: 'revoked' }, page]
		});
		expect(view?.milestones).toEqual([
			{ kind: 'unavailable' },
			{ kind: 'milestone', id: 'start', title: 'Start', dueDate: '2028-02-01',
				page: { kind: 'unavailable' } }
		]);
		expect(validateBinding(view, 'start', page.id)).toBeNull();
		expect(JSON.stringify(view)).not.toMatch(/hidden|restricted/);
	});

	it('drops protected milestone fields and rejects impossible UTC calendar days', () => {
		for (const row of [
			{ ...milestone, access: 'revoked' } as const,
			{ ...milestone, dueDate: '2028-13-01' },
			{ ...milestone, dueDate: '2027-02-29' },
			{ ...milestone, dueDate: '2028-02-29T00:00:00Z' },
			{ ...milestone, id: ' ' }
		]) {
			const view = validateProjectKnowledge(tx, { ...snapshot, milestones: [row] });
			expect(view?.milestones).toEqual([{ kind: 'unavailable' }]);
			expect(validateBinding(view, row.id, page.id)).toBeNull();
		}
		expect(validateProjectKnowledge(tx, {
			...snapshot, milestones: [milestone, milestone]
		})).toBeNull();
	});

	it('keeps year zero opaque and allows the first valid calendar year', () => {
		const view = validateProjectKnowledge(tx, {
			...snapshot,
			milestones: [
				{ ...milestone, dueDate: '0000-01-01' },
				{ ...milestone, id: 'first', dueDate: '0001-01-01' }
			]
		});
		expect(view?.milestones).toStrictEqual([
			{ kind: 'unavailable' },
			{ kind: 'milestone', id: 'first', title: 'Review', dueDate: '0001-01-01', page: null }
		]);
		expect(validateBinding(view, milestone.id, page.id)).toBeNull();
		expect(validateBinding(view, 'first', page.id)).toStrictEqual({
			projectId: project.id, milestoneId: 'first', pageId: page.id
		});
	});

	it('allows existing links in read-only mode without exposing the page picker', () => {
		const confidential = { ...page, body: 'hidden' };
		const view = validateProjectKnowledge({ ...tx, canBind: false }, {
			project,
			milestones: [milestone, { ...milestone, id: 'next', pageId: page.id }],
			pages: [confidential, { ...page, id: 'other', title: 'Other' }]
		});
		expect(view?.milestones[1]).toMatchObject({ page: { id: 'brief', title: 'Brief' } });
		expect(view?.choices).toEqual([]);
		expect(JSON.stringify(view)).not.toMatch(/hidden|other/i);
		expect(validateBinding(view, milestone.id, page.id)).toBeNull();
	});

	it('returns only the three current IDs for a new link without changing its inputs', () => {
		const view = validateProjectKnowledge(tx, {
			...snapshot,
			milestones: [
				milestone, { ...milestone, id: 'bound', pageId: page.id },
				{ ...milestone, id: 'missing', pageId: 'gone' }
			]
		});
		const before = JSON.stringify(view);
		expect(validateBinding(view, 'review', 'brief')).toEqual({
			projectId: 'launch', milestoneId: 'review', pageId: 'brief'
		});
		for (const id of ['bound', 'missing', 'unknown', '']) {
			expect(validateBinding(view, id, page.id)).toBeNull();
		}
		expect(validateBinding(view, 'review', 'gone')).toBeNull();
		expect(validateBinding(null, 'review', 'brief')).toBeNull();
		expect(JSON.stringify(view)).toBe(before);
		expect(milestone.pageId).toBeNull();
	});
});
