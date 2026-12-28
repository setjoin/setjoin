import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ProjectKnowledgePreview from '../project-knowledge/ProjectKnowledgePreview.svelte';
import type { ProjectKnowledge } from '../project-knowledge/projectKnowledge';
import SuiteBindingsPanel from './SuiteBindingsPanel.svelte';
import {
	suiteApps, validateSuiteBindings,
	type BindingChange, type ErpRecord, type SuiteApp, type SuiteReference,
} from './suiteBindings';

const scope = { tenantId: '1', companyId: '2' };
const record = {
	...scope, recordId: 'project-7', access: 'granted', canManage: true,
} as const satisfies ErpRecord;
const appLabels = {
	MailSet: 'Mail', DriveSet: 'Drive', Calendar: 'Calendar',
	Chat: 'Chat', Approvals: 'Approvals', PdfSet: 'PDF',
} satisfies Record<SuiteApp, string>;

const binding = {
	...scope, recordId: record.recordId, itemId: 'item-3', access: 'granted',
	label: 'Release checklist', updatedAt: '2026-12-28T09:15:00Z', linked: true,
} as const;

// Host snapshots can contain application names outside the panel's typed registry.
function expectPanelTombstone(raw: unknown) {
	expect(validateSuiteBindings(true, record, [raw as SuiteReference])).toStrictEqual({
		kind: 'ready', canManage: true, rows: [{ kind: 'tombstone' }],
	});
}

afterEach(() => cleanup());

describe('ERP native suite revocation (#1936)', () => {
	it('accepts only ratified panel names and rejects suffixed aliases', () => {
		expect([...suiteApps].sort()).toEqual(Object.keys(appLabels).sort());
		for (const app of ['Calendar', 'Chat', 'Approvals'] as const) {
			expectPanelTombstone({ ...binding, app: `${app}Set` });
		}
	});

	it.each(suiteApps)('immediately hides a revoked %s item and preserves its peer in another app', async app => {
		const item = { ...binding, app } satisfies SuiteReference;
		const peer = {
			...binding, app: app === 'MailSet' ? 'DriveSet' : 'MailSet',
			label: 'Delivery schedule', updatedAt: '2026-12-28T10:30:00Z', linked: false,
		} satisfies SuiteReference;
		const onChange = vi.fn<(change: BindingChange) => void>();
		const props = { enabled: true, record, onChange };
		const { container, rerender } = render(SuiteBindingsPanel, { ...props, references: [item, peer] });
		const unlink = screen.getByRole('button', { name: `Unlink · ${appLabels[app]} · ${item.label}` });
		await fireEvent.click(unlink);
		expect(onChange.mock.calls).toEqual([[{
			recordId: record.recordId, app, itemId: item.itemId, action: 'unlink',
		}]]);
		expect(unlink).toBeVisible();
		onChange.mockClear();

		const revoked = { ...item, access: 'revoked' } as const;
		expectPanelTombstone(revoked);
		await rerender({ ...props, references: [revoked, peer] });
		expect(screen.getByRole('status')).toHaveTextContent('Linked (0) · Available (1) · Unavailable (1)');
		const [hidden, available] = screen.getAllByRole('listitem');
		expect(hidden).toHaveTextContent(/^Item unavailable$/);
		expect(hidden.querySelector('button, a, time, [aria-label], [title]')).toBeNull();
		expect(unlink).not.toBeInTheDocument();
		for (const value of [item.label, item.updatedAt, item.itemId, appLabels[app]]) {
			expect(container.innerHTML).not.toContain(value);
		}
		expect(available).toHaveTextContent(peer.label);
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button'));
		expect(onChange.mock.calls).toEqual([[{
			recordId: record.recordId, app: peer.app, itemId: peer.itemId, action: 'link',
		}]]);

		// A stale grant for either item cannot restore access to a revoked ERP record.
		await rerender({ ...props, record: { access: 'revoked' }, references: [item, peer] });
		expect(screen.getByRole('status')).toHaveTextContent('You cannot view references');
		expect(screen.queryByRole('list')).toBeNull();
		expect(container.innerHTML).not.toContain(item.label);
		expect(container.innerHTML).not.toContain(peer.label);
		expect(onChange).toHaveBeenCalledTimes(1);
	});

	it('removes the NoteSet page on revocation while keeping its readable milestone', async () => {
		// NoteSet links are presented by project knowledge, outside the panel's SuiteApp union.
		const tx = { ...scope, identityKey: 'member-1', canBind: true };
		const page = { ...scope, id: 'page-5', title: 'Launch notes', access: 'granted' } as const;
		const snapshot = {
			project: { ...scope, id: record.recordId, title: 'Release', access: 'granted' },
			milestones: [{
				...scope, projectId: record.recordId, id: 'review', title: 'Final review',
				access: 'granted', dueDate: '2026-12-29', pageId: page.id,
			}],
			pages: [page],
		} satisfies ProjectKnowledge;
		const { container, rerender } = render(ProjectKnowledgePreview, { enabled: true, tx, snapshot });
		expect(screen.getByText(page.title)).toBeVisible();
		const note = { ...binding, app: 'NoteSet', itemId: page.id, label: page.title };
		expectPanelTombstone(note);

		const revoked = { ...page, access: 'revoked' } as const;
		await rerender({ snapshot: { ...snapshot, pages: [revoked] } });
		expect(screen.getByText('Final review')).toBeVisible();
		expect(screen.getByText('Unavailable')).toBeVisible();
		expect(container.innerHTML).not.toContain(page.title);
		expect(container.innerHTML).not.toContain(page.id);

		expectPanelTombstone({ ...note, access: 'revoked' });
	});
});
