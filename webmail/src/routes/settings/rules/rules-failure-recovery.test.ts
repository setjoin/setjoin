import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { clearToasts, toasts } from '$lib/components/ui';
import { EdgeProblemError } from '$lib/edge/client';
import RulesPage from './+page.svelte';

const api = vi.hoisted(() => ({
	listRules: vi.fn(),
	replayRule: vi.fn(),
	updateRule: vi.fn(),
	createRule: vi.fn()
}));

vi.mock('$lib/api/rules', () => api);
vi.mock('$app/navigation', () => ({ beforeNavigate: vi.fn(), goto: vi.fn() }));
vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable({ url: new URL('https://example.test/settings/rules') }) };
});

const original = {
	name: 'Archive receipts',
	enabled: true,
	priority: 10,
	runOn: 'server',
	conditions: [{ field: 'subject', op: 'contains', value: 'receipt' }],
	actions: [{ type: 'archive' }],
	stopProcessing: false
};
const edited = {
	...original,
	name: 'Flag invoices',
	conditions: [{ field: 'subject', op: 'contains', value: 'invoice' }],
	actions: [{ type: 'flag' }]
};

async function editRule() {
	render(RulesPage);
	await fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }));
	await fireEvent.input(screen.getByLabelText('Name'), { target: { value: edited.name } });
	await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'invoice' } });
	await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'flag' } });
	const save = screen.getByRole('button', { name: 'Save rule' });
	await waitFor(() => expect(save).toBeEnabled());
	expect(api.replayRule).toHaveBeenLastCalledWith(
		{ conditions: edited.conditions, actions: edited.actions }, expect.any(AbortSignal)
	);
	return save;
}

function expectUnsavedDraft() {
	expect(screen.getByLabelText('Name')).toHaveValue(edited.name);
	expect(screen.getByPlaceholderText('Value')).toHaveValue('invoice');
	expect(screen.getByLabelText('Action')).toHaveValue('flag');
	expect(api.listRules).toHaveBeenCalledTimes(1);
	expect(api.createRule).not.toHaveBeenCalled();
	expect(toasts).toHaveLength(0);
}

describe('rule editor failure recovery', () => {
	beforeEach(() => {
		vi.resetAllMocks();
		api.listRules.mockResolvedValue([{ id: 7, ...original }]);
		api.replayRule.mockResolvedValue({
			totalScanned: 0, matchCount: 0, sampleMatches: [],
			hurtCount: 0, hurtMatches: [], suggestedException: null
		});
	});

	afterEach(() => {
		clearToasts();
	});

	it('rejects invalid priorities and preserves the full numeric value on save', async () => {
		const save = await editRule();
		const priority = screen.getByRole('spinbutton');
		for (const value of ['', '1.5', '9007199254740993']) {
			await fireEvent.input(priority, { target: { value } });
			expect(save).toBeDisabled();
			await fireEvent.click(save);
			expect(api.updateRule).not.toHaveBeenCalled();
		}
		await fireEvent.input(priority, { target: { value: '1e2' } });
		expect(save).toBeEnabled();
		await fireEvent.click(save);
		expect(api.updateRule).toHaveBeenCalledExactlyOnceWith(7, { ...edited, priority: 100 });
	});

	it('submits rapid clicks once and keeps edits locked against resubmission after an ambiguous failure', async () => {
		const write = Promise.withResolvers<void>();
		api.updateRule.mockReturnValue(write.promise);
		const save = await editRule();
		// Both clicks arrive before Svelte flushes the disabled state.
		save.click();
		save.click();
		await waitFor(() => expect(save).toBeDisabled());
		expect(api.updateRule).toHaveBeenCalledExactlyOnceWith(7, edited);
		expect(toasts).toHaveLength(0);

		write.reject(new TypeError('Failed to fetch'));
		expect(await screen.findByRole('alert')).toHaveTextContent(/confirm whether the rule was saved/i);
		expectUnsavedDraft();
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();
		expect(api.updateRule).toHaveBeenCalledTimes(1);
	});

	it('shows the preview fallback and preserves a refused edit until an explicit retry succeeds', async () => {
		api.replayRule.mockRejectedValue(new EdgeProblemError({ status: 403, title: 'Preview denied' }));
		api.updateRule
			.mockRejectedValueOnce(new EdgeProblemError({ status: 422, title: 'Rule rejected' }))
			.mockResolvedValueOnce(undefined);
		const save = await editRule();
		expect(screen.getByText(/Preview unavailable/)).toBeVisible();
		expect(api.updateRule).not.toHaveBeenCalled();
		expectUnsavedDraft();

		await fireEvent.click(save);
		expect(await screen.findByRole('alert')).toHaveTextContent('Rule rejected');
		expect(api.updateRule).toHaveBeenCalledExactlyOnceWith(7, edited);
		expectUnsavedDraft();
		expect(save).toBeEnabled();

		api.listRules.mockResolvedValueOnce([{ id: 7, ...edited }]);
		await fireEvent.click(save);
		expect(await screen.findByRole('switch', { name: edited.name })).toBeEnabled();
		expect(api.updateRule).toHaveBeenCalledTimes(2);
		expect(api.updateRule).toHaveBeenLastCalledWith(7, edited);
		expect(screen.queryByRole('alert')).not.toBeInTheDocument();
		expect(toasts.map((toast) => toast.message)).toEqual(['Rule saved']);
	});
});
