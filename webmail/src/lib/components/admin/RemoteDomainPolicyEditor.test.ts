import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import Editor, {
	type AcceptedDomain,
	type DomainConfiguration,
	type RemoteDomainPolicy
} from './RemoteDomainPolicyEditor.svelte';

const accepted: AcceptedDomain = { domain: 'mail.example.org', domainType: 'authoritative' };
const remote: RemoteDomainPolicy = {
	domainPattern: '*.partner.example',
	allowedOofType: 'external',
	tnefMode: 'never',
	autoForwardEnabled: false,
	autoReplyEnabled: true,
	deliveryReportEnabled: true,
	ndrEnabled: false
};

const button = (name: string) => screen.getByRole('button', { name });
const domainField = () => screen.getByRole('textbox');
const enterDomain = (value: string) => fireEvent.input(domainField(), { target: { value } });
const save = () => fireEvent.click(button('Save changes'));

describe('RemoteDomainPolicyEditor', () => {
	it('filters both named tables and announces counts without losing hidden entries', async () => {
		render(Editor, { initialAcceptedDomains: [accepted], initialRemotePolicies: [remote] });
		const inbound = within(screen.getByRole('table', { name: 'Accepted domains' }));
		const outbound = within(screen.getByRole('table', { name: 'Remote domain policies' }));
		expect(inbound.getByRole('columnheader', { name: 'Domain type' })).toBeInTheDocument();
		expect(outbound.getByRole('columnheader', { name: 'Actions' })).toBeInTheDocument();
		const search = screen.getByRole('searchbox', { name: 'Search domains and patterns' });
		await fireEvent.input(search, { target: { value: ' PARTNER ' } });
		expect(inbound.getByText('No matching domains.')).toBeInTheDocument();
		expect(outbound.getByRole('rowheader')).toHaveTextContent(remote.domainPattern);
		expect(screen.getByRole('status')).toHaveTextContent('0 accepted · 1 remote');
		await fireEvent.input(search, { target: { value: '' } });
		expect(inbound.getByRole('rowheader')).toHaveTextContent(accepted.domain);
		expect(screen.getByRole('status')).toHaveTextContent('1 accepted · 1 remote');
	});

	it('normalizes accepted domains and updates the selected relay while filtered', async () => {
		const onSave = vi.fn();
		render(Editor, { initialAcceptedDomains: [accepted], initialRemotePolicies: [remote], onSave });
		await fireEvent.click(button('Add accepted domain'));
		expect(domainField()).toHaveFocus();
		expect(screen.getByRole('combobox')).toHaveValue('authoritative');
		await enterDomain(' Relay.EXAMPLE.org ');
		await fireEvent.change(screen.getByLabelText('Domain type'), { target: { value: 'internal_relay' } });
		await save();
		expect(screen.getByRole('cell', { name: 'Internal relay' })).toBeInTheDocument();
		await fireEvent.input(screen.getByRole('searchbox'), { target: { value: 'relay' } });
		await fireEvent.click(button('Edit relay.example.org'));
		await enterDomain('outbound.example.org');
		await fireEvent.change(screen.getByLabelText('Domain type'), { target: { value: 'external_relay' } });
		await save();
		expect(onSave).toHaveBeenLastCalledWith({
			acceptedDomains: [accepted, { domain: 'outbound.example.org', domainType: 'external_relay' }],
			remotePolicies: [remote]
		});
		expect(screen.getByRole('searchbox')).toHaveValue('');
		expect(screen.getByRole('cell', { name: 'External relay' })).toBeInTheDocument();
		expect(screen.queryByText('relay.example.org')).not.toBeInTheDocument();
	});

	it('rejects malformed hosts, wildcards on accepted domains and case-insensitive duplicates', async () => {
		const onSave = vi.fn();
		render(Editor, { initialAcceptedDomains: [accepted], onSave });
		await fireEvent.click(button('Add accepted domain'));
		for (const invalid of [
			'', '*', '*.example.org', 'localhost', 'a..org', '.example.org', 'example.org.',
			'-bad.org', 'bad-.org', 'a_b.org', 'a b.org', 'name@example.org', 'https://example.org',
			'example.org:25', '192.0.2.1', 'a'.repeat(64) + '.org', 'abc.'.repeat(63) + 'org'
		]) {
			await enterDomain(invalid);
			await save();
			expect(screen.getByRole('alert')).toHaveTextContent('Enter a full domain');
			expect(domainField()).toHaveAttribute('aria-invalid', 'true');
			expect(domainField()).toHaveFocus();
		}
		await enterDomain('MAIL.EXAMPLE.ORG');
		await save();
		expect(screen.getByRole('alert')).toHaveTextContent('already accepted');
		expect(onSave).not.toHaveBeenCalled();
	});

	it('saves a subdomain policy and independently edits reply, formatting and report settings', async () => {
		const onSave = vi.fn();
		render(Editor, { onSave });
		await fireEvent.click(button('Add remote policy'));
		await enterDomain('*.Partner.Example');
		const replies = screen.getByLabelText('Allowed out-of-office replies');
		expect(replies).toHaveValue('none');
		expect(screen.getByLabelText('TNEF (rich text)')).toHaveValue('inherit');
		await fireEvent.change(replies, { target: { value: 'external' } });
		await fireEvent.change(screen.getByLabelText('TNEF (rich text)'), { target: { value: 'never' } });
		await fireEvent.click(screen.getByLabelText('Auto-reply'));
		await fireEvent.click(screen.getByLabelText('Delivery reports'));
		await save();
		expect(onSave).toHaveBeenCalledWith({ acceptedDomains: [], remotePolicies: [remote] });

		await fireEvent.click(button('Edit *.partner.example'));
		expect(screen.getByLabelText('Auto-reply')).toBeChecked();
		expect(screen.getByLabelText('Auto-forward')).not.toBeChecked();
		await fireEvent.change(screen.getByLabelText('Allowed out-of-office replies'), {
			target: { value: 'internal_only' }
		});
		await fireEvent.change(screen.getByLabelText('TNEF (rich text)'), { target: { value: 'always' } });
		await fireEvent.click(screen.getByLabelText('Auto-forward'));
		await fireEvent.click(screen.getByLabelText('Non-delivery reports (NDR)'));
		await save();
		expect(onSave).toHaveBeenLastCalledWith({
			acceptedDomains: [],
			remotePolicies: [{
				...remote, allowedOofType: 'internal_only', tnefMode: 'always',
				autoForwardEnabled: true, ndrEnabled: true
			}]
		});
		expect(screen.getByRole('cell', { name: 'Internal only' })).toBeInTheDocument();
		expect(screen.getAllByRole('cell', { name: 'On' })).toHaveLength(4);
	});

	it('accepts exact and catch-all policies but blocks misplaced wildcards and duplicate edits', async () => {
		render(Editor, { initialAcceptedDomains: [accepted], initialRemotePolicies: [remote] });
		await fireEvent.click(button('Add remote policy'));
		for (const invalid of ['*example.org', 'a.*.org', '*.*.example.org', '*.', '*.org', '*.a..org']) {
			await enterDomain(invalid);
			await save();
			expect(screen.getByRole('alert')).toHaveTextContent('Enter a domain');
		}
		await enterDomain(accepted.domain);
		await save();
		const policies = within(screen.getByRole('table', { name: 'Remote domain policies' }));
		await fireEvent.click(policies.getByRole('button', { name: 'Edit mail.example.org' }));
		await enterDomain('*.PARTNER.EXAMPLE');
		await save();
		expect(screen.getByRole('alert')).toHaveTextContent('already has a policy');
		await enterDomain('*');
		await fireEvent.change(screen.getByLabelText('Allowed out-of-office replies'), {
			target: { value: 'external_legacy' }
		});
		await save();
		expect(policies.getByRole('rowheader', { name: '*' })).toBeInTheDocument();
		expect(policies.getByRole('cell', { name: 'External and legacy' })).toBeInTheDocument();
	});

	it('discards draft changes on Escape and restores the opener', async () => {
		const onSave = vi.fn();
		render(Editor, { initialRemotePolicies: [remote], onSave });
		const edit = button('Edit *.partner.example');
		edit.focus();
		await fireEvent.click(edit);
		const close = within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' });
		button('Save changes').focus();
		await fireEvent.keyDown(button('Save changes'), { key: 'Tab' });
		expect(close).toHaveFocus();
		await fireEvent.keyDown(close, { key: 'Tab', shiftKey: true });
		expect(button('Save changes')).toHaveFocus();
		await fireEvent.click(screen.getByLabelText('Auto-forward'));
		await enterDomain('*');
		await fireEvent.keyDown(domainField(), { key: 'Escape' });
		expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
		expect(edit).toHaveFocus();
		await fireEvent.click(edit);
		expect(domainField()).toHaveValue(remote.domainPattern);
		expect(screen.getByLabelText('Auto-forward')).not.toBeChecked();
		expect(onSave).not.toHaveBeenCalled();
	});

	it.each([
		[accepted.domain, 'accepted domain'],
		[remote.domainPattern, 'remote policy']
	])('requires confirmation before removing %s', async (domain, kind) => {
		const onSave = vi.fn();
		render(Editor, { initialAcceptedDomains: [accepted], initialRemotePolicies: [remote], onSave });
		const remove = button(`Remove ${domain}`);
		remove.focus();
		await fireEvent.click(remove);
		const dialog = screen.getByRole('dialog', { name: `Remove ${kind}` });
		expect(dialog).toHaveTextContent(domain);
		expect(button('Cancel')).toHaveFocus();
		await fireEvent.click(button('Cancel'));
		expect(remove).toHaveFocus();
		expect(onSave).not.toHaveBeenCalled();
		await fireEvent.click(remove);
		await fireEvent.click(button('Confirm removal'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith({
			acceptedDomains: domain === accepted.domain ? [] : [accepted],
			remotePolicies: domain === remote.domainPattern ? [] : [remote]
		});
		expect(remove).not.toBeInTheDocument();
		expect(screen.getByRole('searchbox')).toHaveFocus();
	});

	it('blocks duplicate submissions and preserves a failed draft for explicit retry', async () => {
		let rejectSave!: () => void;
		const pending = new Promise<void>((_, reject) => { rejectSave = reject; });
		const onSave = vi.fn<(next: DomainConfiguration) => Promise<void>>()
			.mockReturnValueOnce(pending).mockResolvedValue(undefined);
		render(Editor, { onSave });
		await fireEvent.click(button('Add accepted domain'));
		await enterDomain('mail.example.org');
		await save();
		expect(button('Saving…')).toBeDisabled();
		await fireEvent.click(button('Saving…'));
		await fireEvent.keyDown(document, { key: 'Escape' });
		expect(onSave).toHaveBeenCalledTimes(1);
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		rejectSave();
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Could not save'));
		expect(domainField()).toHaveValue('mail.example.org');
		expect(screen.queryByRole('rowheader')).not.toBeInTheDocument();
		await save();
		expect(onSave).toHaveBeenCalledTimes(2);
		expect(screen.getByRole('rowheader')).toHaveTextContent('mail.example.org');
	});
});
