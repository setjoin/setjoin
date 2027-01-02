import { act, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import AddinApprovalCatalogPanel, { type AddinCatalogEntry } from './AddinApprovalCatalogPanel.svelte';

const pending: AddinCatalogEntry = {
	id: 'brief', name: 'Brief writer', version: '2.1', hosts: ['word', 'pptx'],
	scopes: ['document.read', 'content.send'], status: 'pending', usesAI: true, externalData: false
};
const approved: AddinCatalogEntry = {
	id: 'ledger', name: 'Ledger sync', version: '1.0', hosts: ['excel'],
	scopes: ['document.write'], status: 'approved', usesAI: false, externalData: true
};
const revoked: AddinCatalogEntry = {
	id: 'sorter', name: 'Mail sorter', version: '3', hosts: ['mail'],
	scopes: ['mail.read'], status: 'revoked', usesAI: false, externalData: false
};
const blocked: AddinCatalogEntry = {
	...pending, id: 'draft', name: 'Draft helper', status: 'blocked', scopes: ['document.read']
};
const unsupported: AddinCatalogEntry = {
	...revoked, id: 'legacy', name: 'Legacy tools', hosts: ['unsupported'], status: 'pending'
};
const addins = [pending, approved, revoked, blocked, unsupported];

function button(name: string) {
	return screen.getByRole('button', { name });
}

function row(name: string) {
	return within(screen.getByRole('article', { name }));
}

describe('AddinApprovalCatalogPanel', () => {
	it('pairs host support, permissions and data warnings with the correct add-in', () => {
		render(AddinApprovalCatalogPanel, { addins });
		const brief = row(pending.name);
		expect(brief.getByText('Word')).toBeInTheDocument();
		expect(brief.getByText('PowerPoint')).toBeInTheDocument();
		expect(brief.getByText('Pending')).toBeInTheDocument();
		expect(brief.getByText('document.read')).toBeInTheDocument();
		expect(brief.getByText('content.send')).toBeInTheDocument();
		expect(brief.getByText('AI may send data outside your organization')).toBeInTheDocument();
		expect(row(approved.name).getByText('Excel')).toBeInTheDocument();
		expect(row(approved.name).getByText('Approved')).toBeInTheDocument();
		expect(row(approved.name).getByText('May send data outside your organization')).toBeInTheDocument();
		expect(row(revoked.name).getByText('Mail')).toBeInTheDocument();
		expect(row(revoked.name).getByText('Revoked')).toBeInTheDocument();
		expect(row(revoked.name).queryByText(/outside|uses AI/i)).toBeNull();
		expect(row(blocked.name).getByText('Blocked')).toBeInTheDocument();
		expect(row(blocked.name).getByText('Uses AI to process data')).toBeInTheDocument();
		expect(row(unsupported.name).getByText('Unsupported')).toBeInTheDocument();
	});

	it('combines trimmed search with status, announces counts and restores search focus on reset', async () => {
		render(AddinApprovalCatalogPanel, { addins });
		const search = screen.getByRole('searchbox', { name: 'Search add-ins' });
		const filter = screen.getByRole('combobox', { name: 'Approval status' });
		await fireEvent.input(search, { target: { value: '  DOCUMENT.read ' } });
		expect(screen.getByText('2 of 5 add-ins')).toHaveAttribute('role', 'status');
		await fireEvent.change(filter, { target: { value: 'pending' } });
		expect(screen.getAllByRole('article')).toHaveLength(1);
		expect(screen.getByRole('heading', { name: pending.name })).toBeInTheDocument();
		await fireEvent.input(search, { target: { value: 'Ledger' } });
		expect(screen.getByText('No add-ins match these filters.')).toBeInTheDocument();
		await fireEvent.click(button('Clear filters'));
		expect(search).toHaveFocus();
		expect(search).toHaveValue('');
		expect(filter).toHaveValue('all');
		expect(screen.getAllByRole('article')).toHaveLength(5);
		await fireEvent.input(search, { target: { value: 'powerpoint' } });
		expect(screen.getAllByRole('article')).toHaveLength(2);
		expect(screen.getByRole('article', { name: pending.name })).toBeInTheDocument();
		expect(screen.getByRole('article', { name: blocked.name })).toBeInTheDocument();
	});

	it('distinguishes an empty catalog from a filtered result', () => {
		render(AddinApprovalCatalogPanel, { addins: [] });
		expect(screen.getByText('No add-ins in this catalog.')).toBeInTheDocument();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('requires both admin access and a decision handler', async () => {
		const onDecision = vi.fn(() => true);
		const { rerender } = render(AddinApprovalCatalogPanel, { addins, onDecision });
		expect(screen.getByText(/Only administrators/)).toBeInTheDocument();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ addins, isAdmin: true, onDecision: undefined });
		expect(screen.getByText('Approval controls are unavailable.')).toBeInTheDocument();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('requires explicit admin and decision booleans', async () => {
		const onDecision = vi.fn(() => 'false' as unknown as boolean);
		const { rerender } = render(AddinApprovalCatalogPanel, {
			addins: [pending], isAdmin: 'false' as unknown as boolean, onDecision
		});
		expect(screen.getByText('Only administrators can approve or revoke add-ins.')).toBeInTheDocument();
		expect(screen.queryByText('Approval controls are unavailable.')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ isAdmin: true });
		await fireEvent.click(button('Approve Brief writer'));
		await fireEvent.click(button('Confirm approval'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save');
		expect(screen.queryByText('Approved Brief writer.')).toBeNull();
	});

	it('blocks incomplete permission lists and keeps repeated scopes visible for revocation', async () => {
		const scopes = [...pending.scopes];
		Reflect.deleteProperty(scopes, 0);
		render(AddinApprovalCatalogPanel, {
			addins: [{ ...pending, scopes }, { ...revoked, scopes: [' '] },
				{ ...approved, scopes: ['document.write', 'document.write'] }],
			isAdmin: true, onDecision: () => true
		});
		expect(row(pending.name).queryByRole('button')).toBeNull();
		expect(row(revoked.name).queryByRole('button')).toBeNull();
		await fireEvent.click(button('Revoke Ledger sync'));
		expect(within(screen.getByRole('dialog')).getAllByText('document.write')).toHaveLength(2);
	});

	it('blocks approval when a host is missing and keeps revocation available during search', async () => {
		const hosts = [...pending.hosts];
		Reflect.deleteProperty(hosts, 1);
		hosts.length = 3;
		render(AddinApprovalCatalogPanel, {
			addins: [{ ...pending, hosts }, { ...approved, hosts }], isAdmin: true, onDecision: () => true
		});
		expect(row(pending.name).queryByRole('button')).toBeNull();
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'unsupported' } });
		expect(row(pending.name).getAllByText('Unsupported')).toHaveLength(2);
		expect(button('Revoke Ledger sync')).toBeEnabled();
	});

	it('blocks unsupported approvals and policy blocks while allowing withdrawal of existing access', () => {
		const oldGrant: AddinCatalogEntry = { ...approved, hosts: ['unsupported'] };
		render(AddinApprovalCatalogPanel, {
			addins: [blocked, unsupported, oldGrant, revoked], isAdmin: true, onDecision: () => true
		});
		expect(row(blocked.name).queryByRole('button')).toBeNull();
		expect(row(unsupported.name).queryByRole('button')).toBeNull();
		expect(button('Revoke Ledger sync')).toBeEnabled();
		expect(button('Approve Mail sorter')).toBeEnabled();
	});

	it.each(['other', 'constructor'])('treats an unknown host %s as unsupported even alongside Word', async host => {
		const hosts: AddinCatalogEntry['hosts'] = ['word', host as AddinCatalogEntry['hosts'][number]];
		render(AddinApprovalCatalogPanel, {
			addins: [{ ...pending, hosts }, { ...approved, hosts }], isAdmin: true, onDecision: () => true
		});
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'unsupported' } });
		expect(row(pending.name).getByText('Unsupported')).toBeInTheDocument();
		expect(row(pending.name).queryByRole('button')).toBeNull();
		expect(button('Revoke Ledger sync')).toBeEnabled();
	});

	it('traps keyboard focus and cancels without submitting on Escape or Cancel', async () => {
		const onDecision = vi.fn(() => true);
		render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		const trigger = button('Approve Brief writer');
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = screen.getByRole('dialog', { name: 'Approve add-in?' });
		expect(dialog).toHaveFocus();
		const controls = within(dialog).getAllByRole('button');
		button('Confirm approval').focus();
		await fireEvent.keyDown(document, { key: 'Tab' });
		expect(controls[0]).toHaveFocus();
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(trigger).toHaveFocus();
		await fireEvent.click(button('Revoke Ledger sync'));
		await fireEvent.click(button('Cancel'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('reviews the exact permissions and waits for the parent to publish a new status', async () => {
		const onDecision = vi.fn(() => true);
		const { rerender } = render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		await fireEvent.click(button('Approve Brief writer'));
		const dialog = within(screen.getByRole('dialog'));
		expect(dialog.getByText('Brief writer · v2.1')).toBeInTheDocument();
		expect(dialog.getByText('content.send')).toBeInTheDocument();
		expect(dialog.getByText(/AI may send data/)).toBeInTheDocument();
		expect(onDecision).not.toHaveBeenCalled();
		await fireEvent.click(button('Confirm approval'));
		expect(onDecision).toHaveBeenCalledExactlyOnceWith(pending, 'approve');
		expect(row(pending.name).getByText('Pending')).toBeInTheDocument();
		await rerender({ addins: [{ ...pending, status: 'approved' }], isAdmin: true, onDecision });
		expect(row(pending.name).getByText('Approved')).toBeInTheDocument();
		expect(button('Revoke Brief writer')).toBeEnabled();
	});

	it('rejects stale confirmations after a same-ID replacement or loss of admin access', async () => {
		const onDecision = vi.fn(() => true);
		const { rerender } = render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		await fireEvent.click(button('Approve Brief writer'));
		const replacement = [{ ...pending, scopes: ['document.write'] }];
		await rerender({ addins: replacement, isAdmin: true, onDecision });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText(/details changed/)).toBeInTheDocument();
		await fireEvent.click(button('Approve Brief writer'));
		await rerender({ addins: replacement, isAdmin: false, onDecision });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(onDecision).not.toHaveBeenCalled();
	});

	it('submits a confirmed revocation once and prevents overlapping decisions', async () => {
		let finish!: (accepted: boolean) => void;
		const result = new Promise<boolean>(resolve => { finish = resolve; });
		const onDecision = vi.fn(() => result);
		render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		await fireEvent.click(button('Revoke Ledger sync'));
		expect(screen.getByRole('dialog')).toHaveAccessibleName('Revoke access?');
		expect(onDecision).not.toHaveBeenCalled();
		await fireEvent.click(button('Confirm revocation'));
		expect(screen.getByText('Saving decision for Ledger sync…')).toBeInTheDocument();
		expect(button('Revoke Ledger sync')).toBeDisabled();
		expect(button('Approve Brief writer')).toBeDisabled();
		await fireEvent.click(button('Approve Brief writer'));
		expect(screen.queryByRole('dialog')).toBeNull();
		finish(true);
		expect(await screen.findByText('Revoked access for Ledger sync.')).toBeInTheDocument();
		expect(button('Approve Brief writer')).toBeEnabled();
		expect(onDecision).toHaveBeenCalledExactlyOnceWith(approved, 'revoke');
	});

	it('discards late approval feedback when scopes change under the same ID and version', async () => {
		const result = Promise.withResolvers<boolean>();
		const { rerender } = render(AddinApprovalCatalogPanel, {
			addins, isAdmin: true, onDecision: () => result.promise
		});
		await fireEvent.click(button('Approve Brief writer'));
		await fireEvent.click(button('Confirm approval'));
		await rerender({ addins: [{ ...pending, scopes: ['document.write'] }] });
		expect(button('Approve Brief writer')).toBeDisabled();
		await act(() => result.resolve(true));
		expect(screen.queryByText('Approved Brief writer.')).toBeNull();
		expect(button('Approve Brief writer')).toBeEnabled();
	});

	it.each(['blocked', 'revoked'] as const)('discards a late approval when the catalog changes to %s', async status => {
		const result = Promise.withResolvers<boolean>();
		const { rerender } = render(AddinApprovalCatalogPanel, {
			addins, isAdmin: true, onDecision: () => result.promise
		});
		await fireEvent.click(button('Approve Brief writer'));
		await fireEvent.click(button('Confirm approval'));
		await rerender({ addins: [{ ...pending, status }] });
		expect(screen.queryByText('Saving decision for Brief writer…')).toBeNull();
		await act(() => result.resolve(true));
		expect(screen.queryByText('Approved Brief writer.')).toBeNull();
	});

	it('drops approval feedback when a published grant is withdrawn before completion', async () => {
		const result = Promise.withResolvers<boolean>();
		const { rerender } = render(AddinApprovalCatalogPanel, {
			addins: [revoked], isAdmin: true, onDecision: () => result.promise
		});
		await fireEvent.click(button('Approve Mail sorter'));
		await fireEvent.click(button('Confirm approval'));
		await rerender({ addins: [{ ...revoked, status: 'approved' }] });
		expect(screen.getByText('Saving decision for Mail sorter…')).toBeInTheDocument();
		await rerender({ addins: [revoked] });
		await act(() => result.resolve(true));
		expect(screen.queryByText('Approved Mail sorter.')).toBeNull();
		expect(button('Approve Mail sorter')).toBeEnabled();
	});

	it('discards an in-flight result when the reviewed catalog is removed', async () => {
		let finish!: (accepted: boolean) => void;
		const result = new Promise<boolean>(resolve => { finish = resolve; });
		const onDecision = () => result;
		const { rerender } = render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		await fireEvent.click(button('Approve Brief writer'));
		await fireEvent.click(button('Confirm approval'));
		await rerender({ addins: [], isAdmin: false, onDecision });
		expect(screen.queryByText(/Brief writer/)).toBeNull();
		await act(() => finish(true));
		expect(screen.queryByText(/Brief writer/)).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('keeps failures generic and requires confirmation again for retry', async () => {
		const onDecision = vi.fn<() => Promise<boolean>>()
			.mockRejectedValueOnce(new Error('Private error detail'))
			.mockResolvedValueOnce(false)
			.mockResolvedValueOnce(true);
		render(AddinApprovalCatalogPanel, { addins, isAdmin: true, onDecision });
		for (const attempt of [1, 2]) {
			await fireEvent.click(button('Approve Mail sorter'));
			await fireEvent.click(button('Confirm approval'));
			expect(await screen.findByRole('alert')).toHaveTextContent(/Could not save/);
			expect(screen.queryByText(/Private error detail/)).toBeNull();
			expect(onDecision).toHaveBeenCalledTimes(attempt);
		}
		await fireEvent.click(button('Approve Mail sorter'));
		expect(screen.queryByRole('alert')).toBeNull();
		await fireEvent.click(button('Confirm approval'));
		expect(await screen.findByText('Approved Mail sorter.')).toBeInTheDocument();
	});
});
