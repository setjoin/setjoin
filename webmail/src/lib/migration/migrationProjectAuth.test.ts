import { describe, expect, it } from 'vitest';
import {
	cancelMigrationProject,
	createMigrationProject,
	reviewMigrationInventory,
	type InventoryGrant,
	type InventoryResult,
	type InventoryView,
} from './migrationProjectAuth';

const now = Date.parse('2024-06-15T12:00:00Z');
const expiresAtMs = Date.parse('2024-06-16T00:00:00Z');
const actor = { id: 'admin-1', organizationId: 'org-1', isOrganizationAdmin: true } as const;
const request = { projectId: 'project-1', sourceId: 'source-1', organizationId: 'org-1', actor } as const;

function activeProject(sourceId: string = request.sourceId, projectId: string = request.projectId) {
	const project = createMigrationProject({ ...request, enabled: true, sourceId, projectId });
	if (project.status !== 'active') throw new Error('Expected an active synthetic project');
	return project;
}

const project = activeProject();
const files: InventoryGrant = {
	kind: 'inventory', project, scope: 'files', grantId: 'grant-1', status: 'active',
	expiresAtMs, coveredObjectIds: ['file-1', 'file-2'],
};
const teams: InventoryGrant = {
	...files, scope: 'teams', grantId: 'grant-2', coveredObjectIds: ['team-1'],
};
const result: InventoryResult = {
	project, scope: 'files', grantId: files.grantId, complete: true, objectIds: ['file-1'],
};

function expectBlocked(view: InventoryView, status: InventoryView['status']) {
	expect(view).toMatchObject({
		status, coveredObjectIds: [], inventoriedObjectIds: [], targetWrites: false,
	});
	expect(Object.isFrozen(view)).toBe(true);
}

describe('H01 synthetic migration project', () => {
	it('defaults off and refuses an existing grant while disabled', () => {
		const off = createMigrationProject(request);
		expect(off).toEqual({ status: 'disabled', targetWrites: false });
		expectBlocked(reviewMigrationInventory(off, 'files', now, files, result), 'disabled');
	});

	it('requires an administrator of the selected organization and records the owner', () => {
		for (const candidate of [
			{ ...actor, isOrganizationAdmin: false },
			{ ...actor, organizationId: 'org-2' },
		]) {
			const denied = createMigrationProject({ ...request, enabled: true, actor: candidate });
			expect(denied.status).toBe('denied');
			expectBlocked(reviewMigrationInventory(denied, 'files', now, files, result), 'denied');
		}
		expect(project).toEqual({
			status: 'active', projectId: 'project-1', sourceId: 'source-1',
			organizationId: 'org-1', ownerId: 'admin-1', targetWrites: false,
		});
		expect(Object.isFrozen(project)).toBe(true);
	});

	it('rejects ambiguous project, organization, source and owner identifiers', () => {
		for (const override of [
			{ projectId: '' }, { sourceId: 'source\n1' }, { actor: { ...actor, id: ' ' } },
			{ organizationId: '*', actor: { ...actor, organizationId: '*' } },
		]) {
			expect(createMigrationProject({ ...request, enabled: true, ...override }).status).toBe('invalid');
		}
	});

	it('denies frozen project copies even when the grant and result bind to the copy', () => {
		for (const override of [
			{}, { projectId: '' }, { sourceId: 'source\n1' }, { organizationId: '*' }, { ownerId: ' ' },
		]) {
			const copy = Object.freeze({ ...project, ...override });
			const view = reviewMigrationInventory(
				copy, 'files', now, { ...files, project: copy }, { ...result, project: copy },
			);
			expectBlocked(view, 'denied');
			expect(view.expiresAtMs).toBeNull();
		}
	});

	it('never inherits mailbox authority, desktop sign-in or the other inventory scope', () => {
		expectBlocked(reviewMigrationInventory(project, 'files', now), 'denied');
		for (const kind of ['mailbox', 'desktop-session'] as const) {
			expectBlocked(reviewMigrationInventory(project, 'files', now, { kind }, result), 'denied');
		}
		expectBlocked(reviewMigrationInventory(project, 'teams', now, files), 'denied');
		expectBlocked(reviewMigrationInventory(project, 'files', now, teams), 'denied');
		const teamResult: InventoryResult = {
			project, scope: 'teams', grantId: teams.grantId, objectIds: ['team-1'], complete: true,
		};
		expect(reviewMigrationInventory(project, 'teams', now, teams, teamResult)).toEqual({
			status: 'complete', scope: 'teams', expiresAtMs, coveredObjectIds: ['team-1'],
			inventoriedObjectIds: ['team-1'], targetWrites: false,
		});
	});

	it('distinguishes pending, partial, confirmed empty and completed inventory from coverage', () => {
		expect(reviewMigrationInventory(project, 'files', now, files)).toMatchObject({
			status: 'incomplete', coveredObjectIds: ['file-1', 'file-2'], inventoriedObjectIds: [],
		});
		const partial = { ...result, complete: false };
		expect(reviewMigrationInventory(project, 'files', now, files, partial)).toMatchObject({
			status: 'incomplete', inventoriedObjectIds: ['file-1'], targetWrites: false,
		});
		const none = { ...result, objectIds: [] };
		expect(reviewMigrationInventory(project, 'files', now, files, none)).toMatchObject({
			status: 'empty', coveredObjectIds: ['file-1', 'file-2'], inventoriedObjectIds: [],
		});
		expect(reviewMigrationInventory(project, 'files', now, files, result)).toEqual({
			status: 'complete', scope: 'files', expiresAtMs, coveredObjectIds: ['file-1', 'file-2'],
			inventoriedObjectIds: ['file-1'], targetWrites: false,
		});
	});

	it('denies missing or malformed coverage before reporting expiry', () => {
		for (const coveredObjectIds of [[], ['*'], ['file-1', ''], ['file-1', 'file-1']]) {
			const grant = { ...files, coveredObjectIds };
			for (const time of [now, expiresAtMs, expiresAtMs + 1]) {
				const view = reviewMigrationInventory(project, 'files', time, grant, result);
				expectBlocked(view, 'denied');
				expect(view.expiresAtMs).toBeNull();
			}
		}
	});

	it('rejects an entire mixed or malformed result', () => {
		const mixed = { ...result, objectIds: ['file-1', 'file-3'] };
		expect(reviewMigrationInventory(project, 'files', now, files, mixed)).toMatchObject({
			status: 'out-of-scope', inventoriedObjectIds: [], targetWrites: false,
		});
		const duplicate = { ...result, objectIds: ['file-1', 'file-1'] };
		expect(reviewMigrationInventory(project, 'files', now, files, duplicate)).toMatchObject({
			status: 'invalid', inventoriedObjectIds: [],
		});
	});

	it('hides cached objects at the expiry instant, on revocation and on invalid clocks', () => {
		expect(reviewMigrationInventory(project, 'files', expiresAtMs - 1, files, result).status)
			.toBe('complete');
		for (const time of [expiresAtMs, expiresAtMs + 1]) {
			const expired = reviewMigrationInventory(project, 'files', time, files, result);
			expectBlocked(expired, 'expired');
			expect(expired.expiresAtMs).toBe(expiresAtMs);
		}
		const revoked: InventoryGrant = { ...files, status: 'revoked' };
		expectBlocked(reviewMigrationInventory(project, 'files', now, revoked, result), 'revoked');
		for (const time of [NaN, Infinity, -1, 1.5]) {
			expectBlocked(reviewMigrationInventory(project, 'files', time, files, result), 'invalid');
			const grant = { ...files, expiresAtMs: time };
			expectBlocked(reviewMigrationInventory(project, 'files', now, grant, result), 'invalid');
		}
	});

	it('discards old grants and late results after cancellation, replacement and source round trips', () => {
		const cancelled = cancelMigrationProject(project);
		expectBlocked(reviewMigrationInventory(cancelled, 'files', now, files, result), 'cancelled');
		expect(Object.isFrozen(cancelled)).toBe(true);
		for (const next of [activeProject('source-2'), activeProject(), activeProject('source-1', 'project-2')]) {
			expectBlocked(reviewMigrationInventory(next, 'files', now, files, result), 'denied');
			const fresh = { ...files, project: next };
			expect(reviewMigrationInventory(next, 'files', now, fresh, result)).toMatchObject({
				status: 'stale', inventoriedObjectIds: [],
			});
		}
	});

	it('checks both grant and scope before accepting a result in the same project', () => {
		const renewed = { ...files, grantId: 'grant-3' };
		const wrongScope: InventoryResult = { ...result, scope: 'teams' };
		for (const view of [
			reviewMigrationInventory(project, 'files', now, renewed, result),
			reviewMigrationInventory(project, 'files', now, files, wrongScope),
		]) {
			expect(view).toMatchObject({ status: 'stale', inventoriedObjectIds: [], targetWrites: false });
		}
	});

	it('freezes detached coverage and inventory snapshots without freezing fixture arrays', () => {
		const coveredObjectIds = ['file-1'];
		const objectIds = ['file-1'];
		const view = reviewMigrationInventory(
			project, 'files', now, { ...files, coveredObjectIds }, { ...result, objectIds },
		);
		coveredObjectIds.push('file-2');
		objectIds.pop();
		expect(view.coveredObjectIds).toEqual(['file-1']);
		expect(view.inventoriedObjectIds).toEqual(['file-1']);
		expect(Object.isFrozen(view)).toBe(true);
		expect(Object.isFrozen(view.coveredObjectIds)).toBe(true);
		expect(Object.isFrozen(view.inventoriedObjectIds)).toBe(true);
	});
});
