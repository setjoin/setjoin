import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { Toast, toasts, clearToasts } from '$lib/components/ui';

const api = vi.hoisted(() => ({
	listRules: vi.fn(),
	replayRule: vi.fn(),
	createRule: vi.fn(),
	updateRule: vi.fn(),
	deleteRule: vi.fn(),
	applyRuleRetro: vi.fn(),
	getApplyStatus: vi.fn(),
}));

const nav = vi.hoisted(() => ({
	callbacks: [] as Array<(arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void>,
	beforeNavigate: vi.fn((cb: (arg: { cancel: () => void; to: { url: URL } | null; type: string }) => void) => {
		nav.callbacks.push(cb);
	}),
	goto: vi.fn(async () => {}),
}));

vi.mock('$lib/api/rules', () => api);
vi.mock('$app/navigation', () => ({ beforeNavigate: nav.beforeNavigate, goto: nav.goto }));
vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return {
		page: readable({ url: new URL('http://localhost/settings/rules') }),
	};
});

import RulesPage from './+page.svelte';

const sampleRule = {
	id: 7,
	name: 'Archive receipts',
	enabled: true,
	priority: 10,
	runOn: 'server' as const,
	conditions: [{ field: 'subject', op: 'contains', value: 'receipt' }],
	actions: [{ type: 'move_to', params: { folder: 'Archive' } }],
	stopProcessing: false,
};

describe('/settings/rules', () => {
	beforeEach(() => {
		clearToasts();
		vi.clearAllMocks();
		nav.callbacks.length = 0;
		api.listRules.mockResolvedValue([sampleRule]);
		api.replayRule.mockResolvedValue({
			totalScanned: 0, matchCount: 0, sampleMatches: [], hurtCount: 0, hurtMatches: [], suggestedException: null
		});
		api.deleteRule.mockResolvedValue(undefined);
		api.createRule.mockResolvedValue(8);
	});

	afterEach(() => {
		clearToasts();
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it('shows live sweep progress beyond two minutes and polls until completion', async () => {
		api.applyRuleRetro.mockResolvedValue({ actionId: 'sweep-7', status: 'queued' });
		api.getApplyStatus.mockResolvedValue({ status: 'processing', processed: 200, totalEstimate: 405 });
		const { unmount } = render(RulesPage);
		await screen.findByText(sampleRule.name);
		vi.useFakeTimers();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply to existing mail' }));
		await vi.advanceTimersByTimeAsync(250);
		expect(api.replayRule).toHaveBeenCalledWith({
			conditions: sampleRule.conditions, actions: sampleRule.actions
		}, expect.any(AbortSignal));
		await fireEvent.click(screen.getByRole('button', { name: 'Apply now' }));
		await vi.advanceTimersByTimeAsync(122_500);
		expect(screen.getByRole('status')).toHaveTextContent('Processed 200 / 405 messages');
		expect(api.getApplyStatus.mock.calls.length).toBeGreaterThan(48);

		api.getApplyStatus.mockResolvedValue({ status: 'done', processed: 405, totalEstimate: 405 });
		await vi.advanceTimersByTimeAsync(2_500);
		expect(screen.getByRole('status')).toHaveTextContent('Checked 405 messages.');
		const calls = api.getApplyStatus.mock.calls.length;
		await vi.advanceTimersByTimeAsync(10_000);
		expect(api.getApplyStatus).toHaveBeenCalledTimes(calls);
		unmount();
	});

	it('lets the owner stop and delete an advanced forward without reauthoring it', async () => {
		api.listRules.mockResolvedValue([{ ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }, { type: 'discard' }] }]);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('switch'));
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledWith(7, { enabled: false }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));
		expect(toasts.find(item => item.message === 'Rule deleted')?.actionLabel).toBeUndefined();
	});

	it('previews and sweeps only organizer actions without editing a mixed rule', async () => {
		const actions = [
			{ type: 'add_header', params: { value: 'X-Filed: yes' } },
			{ type: 'archive' },
			{ type: 'bcc', params: { address: 'archive@example.test' } },
			{ type: 'mark_read' }
		];
		api.listRules.mockResolvedValue([{ ...sampleRule, actions }]);
		api.applyRuleRetro.mockResolvedValue({ actionId: 'mixed', status: 'queued' });
		api.getApplyStatus.mockResolvedValue({ status: 'done', processed: 2 });
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply to existing mail' }));
		const apply = screen.getByRole('button', { name: 'Apply now' });
		await waitFor(() => expect(apply).toBeEnabled());
		expect(api.replayRule).toHaveBeenCalledWith({
			conditions: sampleRule.conditions, actions: [{ type: 'archive' }, { type: 'mark_read' }]
		}, expect.any(AbortSignal));
		await fireEvent.click(apply);
		expect(api.applyRuleRetro).toHaveBeenCalledWith(7, '90d', expect.any(AbortSignal));
		expect(await screen.findByText('Checked 2 messages.')).toBeVisible();
		expect(api.updateRule).not.toHaveBeenCalled();
	});

	it.each([{ enabled: false, runOn: 'server' }, { enabled: true, runOn: 'client' }])(
		'does not offer a sweep when the worker skips a mixed rule ($runOn, enabled $enabled)',
		async (flags) => {
			api.listRules.mockResolvedValue([{ ...sampleRule, ...flags, actions: [
				{ type: 'add_header', params: { value: 'X-Filed: yes' } }, { type: 'archive' }
			] }]);
			render(RulesPage);
			await screen.findByText(sampleRule.name);
			expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).not.toBeInTheDocument();
			expect(api.replayRule).not.toHaveBeenCalled();
		}
	);

	it('keeps Undo available while an unsaved draft is open and retries after closing it', async () => {
		api.listRules.mockResolvedValueOnce([sampleRule]).mockResolvedValueOnce([]);
		render(RulesPage);
		render(Toast);
		const remove = await screen.findByRole('button', { name: 'Delete rule' });
		vi.useFakeTimers();
		await fireEvent.click(remove);
		await vi.advanceTimersByTimeAsync(1);
		const undo = screen.getByRole('button', { name: 'Undo' });
		await fireEvent.click(screen.getByRole('button', { name: 'New rule' }));
		const name = screen.getByRole('textbox', { name: 'Name' });
		await fireEvent.input(name, { target: { value: 'Draft in progress' } });
		await fireEvent.click(undo);
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getByRole('alert')).toHaveTextContent('Finish the current change, then try Undo again.');
		await vi.advanceTimersByTimeAsync(60_000);
		expect(name).toHaveValue('Draft in progress');
		expect(api.createRule).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
		await vi.advanceTimersByTimeAsync(1);
		expect(screen.getByText('Rule restored')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Undo' })).not.toBeInTheDocument();
		expect(api.createRule).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ name: sampleRule.name }));
	});

	it('invalidates a blocked Undo when leaving the rule editor', async () => {
		const page = render(RulesPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(toasts.find(item => item.actionLabel === 'Undo')).toBeDefined());
		await fireEvent.click(screen.getByRole('button', { name: 'New rule' }));
		await toasts.find(item => item.actionLabel === 'Undo')!.onAction!();
		const blocked = toasts.find(item => item.actionLabel === 'Undo');
		expect(blocked?.durationMs).toBe(0);
		page.unmount();
		expect(toasts.some(item => item.actionLabel === 'Undo')).toBe(false);
		await blocked!.onAction!();
		expect(api.createRule).not.toHaveBeenCalled();
	});

	it('shows and restores a nested rule without flattening it into editor rows', async () => {
		const conditions = {
			operator: 'OR',
			conditions: [
				...sampleRule.conditions,
				{ operator: 'NOT', conditions: [
					{ field: 'spam_score', op: 'gt', value: 5.5 },
					{ field: 'has_attachments', op: 'is_true' }
				] }
			]
		};
		api.listRules.mockResolvedValue([{ ...sampleRule, conditions }]);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		expect(screen.getByText(/OR NOT \(Spam score greater than 5\.5\)/, { selector: '.sj-rules-item__summary' })).toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('switch'));
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledWith(7, { enabled: false }));
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(toasts.find(item => item.message === 'Rule deleted')?.onAction).toBeTypeOf('function'));
		await toasts.find(item => item.message === 'Rule deleted')!.onAction!();
		expect(api.createRule).toHaveBeenCalledWith(expect.objectContaining({ conditions }));
	});

	it.each([
		{ conditions: Array(21).fill({ field: 'subject', op: 'equals', value: 'draft' }) },
		{ conditions: [{ field: 'subject', op: 'equals', value: '界'.repeat(5500) }] },
		{ name: '界'.repeat(67) },
	])('omits Undo for stored programs over the personal write limits', async (fields) => {
		const rule = { ...sampleRule, ...fields };
		api.listRules.mockResolvedValue([rule]);
		render(RulesPage);
		await screen.findByText(rule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(toasts.find(item => item.message === 'Rule deleted')).toBeDefined());
		expect(toasts.find(item => item.message === 'Rule deleted')!.onAction).toBeUndefined();
	});

	it('restores raw condition arrays the flat editor cannot edit', async () => {
		const conditions = [{ operator: 'OR', conditions: sampleRule.conditions }];
		api.listRules.mockResolvedValue([{ ...sampleRule, conditions }]);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(toasts.find(item => item.message === 'Rule deleted')?.onAction).toBeTypeOf('function'));
		await toasts.find(item => item.message === 'Rule deleted')!.onAction!();
		expect(api.createRule).toHaveBeenCalledWith(expect.objectContaining({ conditions, actions: sampleRule.actions }));
	});

	it('deletes a rule directly with act-then-undo toast (never window.confirm)', async () => {
		const confirmSpy = vi.spyOn(window, 'confirm').mockImplementation(() => {
			throw new Error('window.confirm must not be called');
		});

		render(RulesPage);
		await waitFor(() => expect(screen.getByText('Archive receipts')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));
		expect(confirmSpy).not.toHaveBeenCalled();

		const undoToast = toasts.find((item) => item.message === 'Rule deleted');
		expect(undoToast?.actionLabel).toBe('Undo');
		expect(undoToast?.onAction).toBeTypeOf('function');

		await undoToast!.onAction!();
		expect(api.createRule).toHaveBeenCalledWith({
			name: 'Archive receipts',
			enabled: true,
			priority: 10,
			runOn: 'server',
			conditions: [{ field: 'subject', op: 'contains', value: 'receipt' }],
			actions: [{ type: 'move_to', params: { folder: 'Archive' } }],
			stopProcessing: false,
		});
	});

	it('guards dirty rule edits via useUnsavedGuard Dialog', async () => {
		render(RulesPage);
		await waitFor(() => expect(screen.getByText('Archive receipts')).toBeInTheDocument());

		await fireEvent.click(screen.getByRole('button', { name: 'New rule' }));
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Unsaved draft' } });

		const cancel = vi.fn();
		nav.callbacks[0]({
			cancel,
			to: { url: new URL('/settings', window.location.origin) },
			type: 'link',
		});
		expect(cancel).toHaveBeenCalledTimes(1);
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard changes' }));
		await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/settings'));
	});
});
