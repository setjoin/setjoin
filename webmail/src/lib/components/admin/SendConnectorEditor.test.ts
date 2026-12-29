import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { describe, expect, it, vi } from 'vitest';
import Editor, { type SendConnector } from './SendConnectorEditor.svelte';

function connector(): SendConnector {
	return {
		name: 'Outbound',
		enabled: true,
		addressSpaces: ['example.org'],
		routingMode: 'direct_mx',
		smartHost: '',
		tlsMode: 'opportunistic',
		maxMessageSizeMiB: 25,
	};
}

const button = (name: string) => screen.getByRole('button', { name });
const field = (label: string) => screen.getByLabelText(label);
const input = (label: string, value: string) => fireEvent.input(field(label), { target: { value } });
const select = (label: string, value: string) => fireEvent.change(field(label), { target: { value } });
const save = () => fireEvent.click(button('Save changes'));
const spaceLabel = 'New address space';
const sizeLabel = 'Max message size (MiB)';
const hostLabel = 'Smart host (host:port)';

describe('SendConnectorEditor', () => {
	it('creates a disabled connector by default and adds an address space with Enter', async () => {
		const onsave = vi.fn();
		render(Editor, { onsave });
		expect(screen.getByRole('switch')).not.toBeChecked();
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
		await input('Connector name', '  Outbound  ');
		await input(spaceLabel, ' EXAMPLE.ORG ');
		await fireEvent.keyDown(field(spaceLabel), { key: 'Enter' });
		expect(field(spaceLabel)).toHaveValue('');
		expect(field(spaceLabel)).toHaveFocus();
		expect(onsave).not.toHaveBeenCalled();
		await save();
		expect(onsave).toHaveBeenCalledWith({ ...connector(), enabled: false });
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Connector saved.'));
		expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
	});

	it('edits routing, wildcard domains, TLS, size and enabled state without mutating the parent', async () => {
		const original = connector();
		const onsave = vi.fn();
		render(Editor, { connector: original, onsave });
		await fireEvent.click(screen.getByRole('switch'));
		await fireEvent.click(button('Remove example.org'));
		expect(field(spaceLabel)).toHaveFocus();
		for (const space of ['*.Example.com', '*']) {
			await input(spaceLabel, space);
			await fireEvent.click(button('Add'));
		}
		await select('Routing mode', 'smart_host');
		await input(hostLabel, ' Relay.Example.com:587 ');
		await select('TLS mode', 'required');
		await input(sizeLabel, '150');
		await save();
		expect(onsave).toHaveBeenCalledWith({
			...original, enabled: false, addressSpaces: ['*.example.com', '*'],
			routingMode: 'smart_host', smartHost: 'relay.example.com:587',
			tlsMode: 'required', maxMessageSizeMiB: 150,
		});
		expect(original).toEqual(connector());
		await input(sizeLabel, '1');
		await fireEvent.click(button('Cancel'));
		expect(field(sizeLabel)).toHaveValue(150);
	});

	it('keeps the form clean when the pending address space is only whitespace', async () => {
		render(Editor, { connector: connector(), onsave: vi.fn() });
		await input(spaceLabel, '   ');
		expect(screen.getByRole('status')).not.toHaveTextContent('Unsaved changes');
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
	});

	it('rejects malformed and duplicate address spaces and keeps unadded text visible', async () => {
		const onsave = vi.fn();
		render(Editor, { connector: connector(), onsave });
		for (const value of ['', 'a..org', '-a.org', 'a-.org', '*example.org', 'foo.*.org',
			'a@b.org', 'a_b.org', 'a'.repeat(64) + '.org', 'example.org.', 'EXAMPLE.ORG']) {
			await input(spaceLabel, value);
			await fireEvent.click(button('Add'));
			expect(screen.getByRole('alert')).toHaveTextContent(/Enter a domain|already in the list/);
			expect(field(spaceLabel)).toHaveAttribute('aria-invalid', 'true');
			expect(field(spaceLabel)).toHaveFocus();
		}
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		await input(spaceLabel, 'example.net');
		await save();
		expect(screen.getByRole('alert')).toHaveTextContent('Add or clear');
		expect(field(spaceLabel)).toHaveValue('example.net');
		expect(onsave).not.toHaveBeenCalled();
	});

	it('focuses the first invalid field and requires a name and at least one domain', async () => {
		const onsave = vi.fn();
		render(Editor, { connector: connector(), onsave });
		await input('Connector name', '   ');
		await fireEvent.click(button('Remove example.org'));
		await save();
		expect(field('Connector name')).toHaveFocus();
		expect(field('Connector name')).toHaveAccessibleDescription('Enter a connector name.');
		await input('Connector name', 'Outbound');
		await save();
		expect(field(spaceLabel)).toHaveFocus();
		expect(screen.getByRole('alert')).toHaveTextContent('Add at least one address space');
		expect(onsave).not.toHaveBeenCalled();
	});

	it('blocks missing or invalid smart hosts and drops a stale relay on direct delivery', async () => {
		const onsave = vi.fn();
		render(Editor, { connector: connector(), onsave });
		await select('Routing mode', 'smart_host');
		for (const host of ['', 'relay.example.org', 'relay..org:25', 'smtp://relay.example.org:25',
			'*.example.org:25', 'relay.example.org:0', 'relay.example.org:65536',
			'relay.example.org:2.5', 'relay.example.org:25/path', '[::::]:25', '[relay]@example.org:25']) {
			await input(hostLabel, host);
			await save();
			expect(screen.getByRole('alert')).toHaveTextContent('host and port');
			expect(field(hostLabel)).toHaveFocus();
		}
		expect(onsave).not.toHaveBeenCalled();
		await select('Routing mode', 'direct_mx');
		expect(screen.queryByLabelText(hostLabel)).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
		await select('TLS mode', 'dane');
		await save();
		expect(onsave).toHaveBeenCalledWith({ ...connector(), tlsMode: 'dane' });
	});

	it.each(['192.0.2.1:1', '[2001:db8::1]:65535'])('accepts the smart host %s', async (endpoint) => {
		const onsave = vi.fn();
		render(Editor, { connector: connector(), onsave });
		await select('Routing mode', 'smart_host');
		await input(hostLabel, endpoint);
		await save();
		expect(onsave).toHaveBeenCalledWith({
			...connector(), routingMode: 'smart_host', smartHost: endpoint,
		});
	});

	it('requires whole MiB and accepts the minimum with MTA-STS', async () => {
		const onsave = vi.fn();
		render(Editor, { connector: connector(), onsave });
		for (const size of ['', '0', '-1', '1.5', '151']) {
			await input(sizeLabel, size);
			await save();
			expect(field(sizeLabel)).toHaveFocus();
			expect(screen.getByRole('alert')).toHaveTextContent('1 to 150 MiB');
		}
		expect(onsave).not.toHaveBeenCalled();
		await input(sizeLabel, '1');
		await select('TLS mode', 'mtasts');
		await save();
		expect(onsave).toHaveBeenCalledWith({ ...connector(), tlsMode: 'mtasts', maxMessageSizeMiB: 1 });
	});

	it('resets the whole draft on Escape and returns focus to the connector name', async () => {
		const oncancel = vi.fn();
		const onsave = vi.fn();
		render(Editor, { connector: connector(), oncancel, onsave });
		await fireEvent.click(button('Remove example.org'));
		await select('Routing mode', 'smart_host');
		await input(spaceLabel, 'unfinished');
		await fireEvent.keyDown(field(spaceLabel), { key: 'Escape' });
		expect(oncancel).toHaveBeenCalledTimes(1);
		expect(button('Remove example.org')).toBeInTheDocument();
		expect(field('Routing mode')).toHaveValue('direct_mx');
		expect(field(spaceLabel)).toHaveValue('');
		expect(field('Connector name')).toHaveFocus();
		expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
		expect(onsave).not.toHaveBeenCalled();
	});

	it('discards unsaved edits when access becomes read only and blocks submission', async () => {
		const onsave = vi.fn();
		const { rerender } = render(Editor, { connector: connector(), onsave });
		await input('Connector name', 'Unsaved');
		await rerender({ readOnly: true });
		expect(screen.getByText('Read only')).toBeVisible();
		expect(field('Connector name')).toHaveValue('Outbound');
		for (const label of ['Connector name', 'Enabled', 'Routing mode', 'TLS mode', sizeLabel]) {
			expect(field(label)).toBeDisabled();
		}
		expect(screen.queryByRole('button')).toBeNull();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onsave).not.toHaveBeenCalled();
	});

	it('locks pending writes, keeps the draft on failure and allows retry without exposing error details', async () => {
		let rejectSave!: () => void;
		const pending = new Promise<void>((_, reject) => {
			rejectSave = () => reject(new Error('private detail'));
		});
		const onsave = vi.fn().mockReturnValueOnce(pending);
		render(Editor, { connector: connector(), onsave });
		await input('Connector name', 'Updated');
		await save();
		expect(button('Save changes')).toBeDisabled();
		expect(button('Cancel')).toBeDisabled();
		expect(field('Connector name')).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onsave).toHaveBeenCalledTimes(1);
		rejectSave();
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save');
		expect(screen.queryByText(/private detail/)).toBeNull();
		expect(field('Connector name')).toHaveValue('Updated');
		await save();
		expect(onsave).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it.each(['during', 'after'])('keeps confirmation and focus when the parent updates %s onsave', async (timing) => {
		let submitted!: SendConnector;
		const onsave = async (value: SendConnector) => {
			submitted = { ...value, addressSpaces: [...value.addressSpaces] };
			if (timing === 'during') await rerender({ connector: submitted });
		};
		const { rerender } = render(Editor, { connector: connector(), onsave });
		await input('Connector name', '  Updated  ');
		field(sizeLabel).focus();
		await save();
		if (timing === 'after') await rerender({ connector: submitted });
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Connector saved.'));
		expect(field('Connector name')).toHaveValue('Updated');
		expect(field('Connector name')).toHaveFocus();
		expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull();
	});

	it('keeps a pending edit locked when the parent repeats the original connector', async () => {
		const pending = Promise.withResolvers<void>();
		const onsave = vi.fn(() => pending.promise);
		const { rerender } = render(Editor, { connector: connector(), onsave });
		await input('Connector name', 'Updated');
		await save();
		await rerender({ connector: connector() });
		expect(field('Connector name')).toHaveValue('Updated');
		expect(field('Connector name')).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onsave).toHaveBeenCalledOnce();
		pending.resolve();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Connector saved.'));
	});

	it('ignores a late completion after the parent opens another connector', async () => {
		let finish!: () => void;
		const pending = new Promise<void>((resolve) => { finish = resolve; });
		const onsave = vi.fn(() => pending);
		const { rerender } = render(Editor, { connector: connector(), onsave });
		await input('Connector name', 'First');
		await save();
		await rerender({ connector: { ...connector(), name: 'Second' } });
		await input('Connector name', 'Second draft');
		finish();
		await pending;
		expect(field('Connector name')).toHaveValue('Second draft');
		expect(screen.getByRole('status')).toHaveTextContent('Unsaved changes');
		expect(button('Save changes')).toBeEnabled();
	});
});
