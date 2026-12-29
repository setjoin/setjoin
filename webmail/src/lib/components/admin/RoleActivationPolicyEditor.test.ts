import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';

const api = vi.hoisted(() => ({ policy: vi.fn(), defaults: vi.fn(), save: vi.fn() }));
vi.mock('$lib/admin/client', () => ({
	adminGetActivationPolicy: api.policy,
	adminGetJitDefaults: api.defaults,
	adminPutActivationPolicy: api.save,
}));
import Editor from './RoleActivationPolicyEditor.svelte';

describe('RoleActivationPolicyEditor', () => {
	beforeEach(() => {
		vi.clearAllMocks();
		api.policy.mockResolvedValue({ maxDurationMinutes: 120, requireJustification: false });
		api.defaults.mockResolvedValue({ defaultMaxDurationMinutes: 480, defaultRequireJustification: true });
		api.save.mockResolvedValue({});
	});

	it('loads inherited policy context and persists explicit limits', async () => {
		render(Editor, { roleId: 17 });
		await waitFor(() => expect(screen.getByRole('combobox')).toHaveValue('120'));
		expect(screen.getByText(/8 h, justification required/)).toBeInTheDocument();
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: '60' } });
		await fireEvent.click(screen.getByRole('switch'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
		await waitFor(() => expect(api.save).toHaveBeenCalledWith(17, { maxDurationMinutes: 60, requireJustification: true }));
	});

	it('blocks default policy writes after a failed read and keeps the loaded draft on save failure', async () => {
		api.policy.mockRejectedValueOnce(new Error('policy unavailable'));
		render(Editor, { roleId: 18 });
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('policy unavailable'));
		expect(screen.queryByRole('button', { name: 'Save policy' })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(await screen.findByRole('combobox')).toHaveValue('120');
		expect(api.save).not.toHaveBeenCalled();
		api.save.mockRejectedValueOnce(new Error('policy conflict'));
		await fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
		await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('policy conflict'));
		expect(screen.getByRole('combobox')).toHaveValue('120');
		expect(screen.getByRole('button', { name: 'Save policy' })).toBeEnabled();
	});

	it('does not offer a save when the justification requirement is missing', async () => {
		api.policy.mockResolvedValueOnce({ maxDurationMinutes: 120 });
		render(Editor, { roleId: 17 });
		await screen.findByRole('alert');
		expect(screen.queryByRole('button', { name: 'Save policy' })).toBeNull();
		expect(api.save).not.toHaveBeenCalled();
	});

	it('ignores a late read after switching roles', async () => {
		const first = Promise.withResolvers<{ maxDurationMinutes: number; requireJustification: boolean }>();
		api.policy.mockReturnValueOnce(first.promise);
		const view = render(Editor, { roleId: 17 });
		await waitFor(() => expect(api.policy).toHaveBeenCalledWith(17));
		await view.rerender({ roleId: 18 });
		expect(await screen.findByRole('combobox')).toHaveValue('120');
		first.resolve({ maxDurationMinutes: 60, requireJustification: true });
		await first.promise;
		await tick();
		expect(screen.getByRole('combobox')).toHaveValue('120');
		expect(screen.getByRole('switch')).not.toBeChecked();
	});

	it('does not report a previous role’s save failure or unlock the current save', async () => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		api.save.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const view = render(Editor, { roleId: 17 });
		await fireEvent.click(await screen.findByRole('button', { name: 'Save policy' }));
		await view.rerender({ roleId: 18 });
		await fireEvent.click(await screen.findByRole('button', { name: 'Save policy' }));
		expect(api.save).toHaveBeenCalledTimes(2);
		first.reject(new Error('previous role conflict'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('combobox')).toBeDisabled();
		second.resolve();
		expect(await screen.findByRole('button', { name: 'Save policy' })).toBeEnabled();
	});

	it('accepts one policy write even before the disabled button renders', async () => {
		const pending = Promise.withResolvers<void>();
		api.save.mockReturnValueOnce(pending.promise);
		render(Editor, { roleId: 17 });
		const save = await screen.findByRole('button', { name: 'Save policy' });
		save.click();
		save.click();
		expect(api.save).toHaveBeenCalledOnce();
		await waitFor(() => expect(screen.getByRole('combobox')).toBeDisabled());
		expect(screen.getByRole('switch')).toBeDisabled();
		pending.resolve();
		expect(await screen.findByRole('button', { name: 'Save policy' })).toBeEnabled();
	});
});
