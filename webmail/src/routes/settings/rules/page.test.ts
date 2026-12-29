import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { Toast, toasts, clearToasts } from '$lib/components/ui';
import { EdgeProblemError } from '$lib/edge/client';
import { t } from '$lib/i18n';
import { user } from '$lib/stores/auth';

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
		user.set(null);
		vi.useRealTimers();
		vi.unstubAllGlobals();
	});

	it.each([
		{ rules: [{ ...sampleRule, id: null }] },
		{ rules: [{ ...sampleRule, id: Number.MAX_SAFE_INTEGER + 1 }] },
		{ rules: [{ ...sampleRule, name: null }] },
		{ rules: [{ ...sampleRule, enabled: 'false' }] },
		{ rules: [{ ...sampleRule, stopProcessing: 'false' }] },
		{ rules: [{ ...sampleRule, priority: Number.MAX_SAFE_INTEGER + 1 }] },
		{ rules: [{ ...sampleRule, runOn: 'unknown' }] },
		{ rules: [sampleRule, { ...sampleRule, name: 'Another rule' }] }
	])('blocks malformed rule records until a fresh read %#', async ({ rules }) => {
		api.listRules.mockResolvedValueOnce(rules);
		render(RulesPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(t('rules.readFailed'));
		expect(screen.getByTestId('rules-new-btn')).toBeDisabled();
		expect(screen.queryByRole('switch')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).toBeNull();
		await fireEvent.click(screen.getByTestId('rules-retry-btn'));
		expect(await screen.findByRole('switch', { name: sampleRule.name })).toBeEnabled();
		expect(api.createRule).not.toHaveBeenCalled();
		expect(api.updateRule).not.toHaveBeenCalled();
	});

	it.each([
		{ status: 'done' },
		{ status: 'done', processed: -1 },
		{ status: 'done', processed: '4' },
		{ status: 'done', processed: 4, truncated: 'false' },
		{ status: 'processing', processed: 1, totalEstimate: 1.5 },
		{ processed: 4 }
	])('stops polling without announcing success for a malformed sweep receipt %#', async receipt => {
		api.applyRuleRetro.mockResolvedValue({ actionId: 'sweep-7', status: 'queued' });
		api.getApplyStatus.mockResolvedValue(receipt);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		vi.useFakeTimers();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply to existing mail' }));
		await vi.advanceTimersByTimeAsync(250);
		await fireEvent.click(screen.getByRole('button', { name: 'Apply now' }));
		await vi.advanceTimersByTimeAsync(5_000);
		expect(screen.getByRole('status')).toHaveTextContent(t('rules.applyFailed'));
		expect(api.getApplyStatus).toHaveBeenCalledTimes(1);
		expect(toasts).toHaveLength(0);
	});

	it.each([{}, { actionId: '  ' }])('does not poll a sweep without a usable action ID %#', async receipt => {
		api.applyRuleRetro.mockResolvedValueOnce(receipt);
		api.getApplyStatus.mockResolvedValue({ status: 'done', processed: 4 });
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		vi.useFakeTimers();
		await fireEvent.click(screen.getByRole('button', { name: 'Apply to existing mail' }));
		await vi.advanceTimersByTimeAsync(250);
		await fireEvent.click(screen.getByRole('button', { name: 'Apply now' }));
		await vi.advanceTimersByTimeAsync(5_000);
		expect(api.applyRuleRetro).toHaveBeenCalledOnce();
		expect(api.getApplyStatus).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent(t('rules.applyFailed'));
		expect(toasts).toHaveLength(0);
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

	it('confirms before deleting an advanced forward without reauthoring it', async () => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }, { type: 'discard' }] };
		api.listRules
			.mockResolvedValueOnce([forwardRule])
			.mockResolvedValueOnce([forwardRule])
			.mockResolvedValueOnce([]);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).not.toBeInTheDocument();
		const forwardSwitch = screen.getByRole('switch', { name: sampleRule.name });
		const enabledReason = document.getElementById(forwardSwitch.getAttribute('aria-describedby') ?? '');
		expect(enabledReason).not.toBeNull();
		expect(enabledReason).toHaveTextContent(t('rules.readOnlyReasonDelivery'));
		await fireEvent.click(screen.getByRole('switch'));
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledWith(7, { enabled: false }));

		const trigger = screen.getByTestId('rule-delete-7');
		trigger.focus();
		await fireEvent.click(trigger);
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(t('rules.deleteConfirm', { name: sampleRule.name }));
		expect(dialog).toHaveTextContent(sampleRule.name);
		expect(dialog).toHaveTextContent(t('rules.deleteReasonDelivery'));
		expect(dialog).toHaveTextContent(t('rules.deleteImpact'));
		expect(dialog).toHaveTextContent(/cannot be undone/i);
		expect(api.deleteRule).not.toHaveBeenCalled();

		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.deleteRule).not.toHaveBeenCalled();
		expect(screen.getByText(sampleRule.name)).toBeInTheDocument();
		await waitFor(() => expect(trigger).toHaveFocus());

		await fireEvent.click(trigger);
		const confirmDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(confirmDialog).getByRole('button', { name: t('rules.delete') }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));
		await waitFor(() => expect(screen.queryByText(sampleRule.name)).not.toBeInTheDocument());
		expect(toasts.find(item => item.message === 'Rule deleted')?.actionLabel).toBeUndefined();
		expect(api.createRule).not.toHaveBeenCalled();
		await waitFor(() => expect(screen.getByTestId('rules-new-btn')).toHaveFocus());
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

	it.each([false, 'XOR'])('keeps an invalid nested operator %j read-only without guessing AND', async operator => {
		const conditions = [{ operator: 'OR', conditions: [{ operator, conditions: sampleRule.conditions }] }];
		api.listRules.mockResolvedValueOnce([{ ...sampleRule, enabled: false, conditions }]);
		render(RulesPage);
		expect(await screen.findByRole('switch', { name: sampleRule.name })).toBeDisabled();
		expect(screen.getByText(/"operator"/, { selector: '.sj-rules-item__summary' })).toHaveTextContent(String(operator));
		expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).toBeNull();
		await fireEvent.click(screen.getByTestId('rule-delete-7'));
		expect(await screen.findByRole('dialog')).toHaveTextContent(t('rules.deleteReasonStored'));
		expect(api.deleteRule).not.toHaveBeenCalled();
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
	])('requires confirmation and offers no Undo for stored programs over the personal write limits', async (fields) => {
		const rule = { ...sampleRule, ...fields };
		api.listRules.mockResolvedValueOnce([rule]).mockResolvedValueOnce([]);
		render(RulesPage);
		await screen.findByText(rule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveTextContent(rule.name);
		expect(dialog).toHaveTextContent(t('rules.deleteReasonLimits'));
		expect(api.deleteRule).not.toHaveBeenCalled();
		expect(toasts.find(item => item.message === 'Rule deleted')).toBeUndefined();
		await fireEvent.click(within(dialog).getByRole('button', { name: t('rules.delete') }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));
		await waitFor(() => expect(toasts.find(item => item.message === 'Rule deleted')).toBeDefined());
		expect(toasts.find(item => item.message === 'Rule deleted')!.onAction).toBeUndefined();
	});

	it('explains when a stored program cannot be recreated and keeps it until confirmed', async () => {
		const fallback = t('rules.unnamed_fallback', { id: String(sampleRule.id) });
		api.listRules.mockResolvedValue([{ ...sampleRule, name: '   ' }]);
		render(RulesPage);
		const ruleSwitch = await screen.findByRole('switch', { name: fallback });
		expect(ruleSwitch).toBeInTheDocument();
		expect(screen.getByText(fallback)).toBeInTheDocument();
		await screen.findByTestId('rule-delete-7');
		await fireEvent.click(screen.getByTestId('rule-delete-7'));
		const dialog = await screen.findByRole('dialog');
		expect(dialog).toHaveAccessibleName(t('rules.deleteConfirm', { name: fallback }));
		expect(dialog).toHaveTextContent(fallback);
		expect(dialog).toHaveTextContent(t('rules.deleteReasonStored'));
		expect(dialog).toHaveTextContent(t('rules.deleteImpact'));
		expect(api.deleteRule).not.toHaveBeenCalled();
		await fireEvent.click(within(dialog).getByRole('button', { name: /cancel/i }));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(api.deleteRule).not.toHaveBeenCalled();
		expect(screen.getByTestId('rule-delete-7')).toBeInTheDocument();
	});

	it('keeps an irreversible rule and reports the error when deletion fails, then deletes on retry', async () => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		api.listRules.mockResolvedValueOnce([forwardRule]).mockResolvedValueOnce([]);
		api.deleteRule
			.mockRejectedValueOnce(new EdgeProblemError({ status: 409, title: 'Conflict', detail: 'Rule changed; reload and try again.' }))
			.mockResolvedValueOnce(undefined);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledTimes(1));
		const alert = await within(dialog).findByRole('alert');
		expect(alert).toHaveTextContent('Rule changed; reload and try again.');
		expect(screen.getByRole('dialog')).toBeInTheDocument();
		expect(screen.getByText(sampleRule.name)).toBeInTheDocument();
		await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete rule' }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		expect(screen.queryByText(sampleRule.name)).not.toBeInTheDocument();
		expect(api.createRule).not.toHaveBeenCalled();
	});

	it('bails out of an in-flight confirmed delete after an account switch without clearing the new account dialog or stealing focus', async () => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		const nextAccountRule = { ...sampleRule, id: 9, name: 'Next account rule', actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		let resolveDelete!: () => void;
		api.deleteRule.mockReturnValueOnce(new Promise<void>((resolve) => { resolveDelete = resolve; }));
		api.listRules
			.mockResolvedValueOnce([forwardRule])
			.mockResolvedValueOnce([nextAccountRule]);
		api.updateRule.mockRejectedValueOnce(new Error('503'));
		render(RulesPage);
		await screen.findByText(forwardRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const firstDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(firstDialog).getByRole('button', { name: t('rules.delete') }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));

		user.set({ email: 'bob@example.test', userId: 2, isAdmin: false, hasMailbox: true });
		await screen.findByText(nextAccountRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const nextDialog = await screen.findByRole('dialog');
		await fireEvent.click(screen.getByRole('switch', { name: nextAccountRule.name }));
		await screen.findByTestId('rules-retry-btn');
		expect(nextDialog).toBeInTheDocument();
		const cancel = within(nextDialog).getByTestId('rule-delete-cancel-btn');
		cancel.focus();
		expect(cancel).toHaveFocus();

		resolveDelete();
		await new Promise((r) => setTimeout(r, 0));
		expect(screen.getByRole('dialog')).toBe(nextDialog);
		expect(cancel).toHaveFocus();
	});

	it('preserves the new account delete error when an old account delete settles after switching', async () => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		const nextAccountRule = { ...sampleRule, id: 9, name: 'Next account rule', actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		let resolveDelete!: () => void;
		api.deleteRule
			.mockReturnValueOnce(new Promise<void>((resolve) => { resolveDelete = resolve; }))
			.mockRejectedValueOnce(new EdgeProblemError({ status: 409, title: 'Conflict', detail: 'Rule changed; reload and try again.' }));
		api.listRules
			.mockResolvedValueOnce([forwardRule])
			.mockResolvedValueOnce([nextAccountRule])
			.mockResolvedValueOnce([nextAccountRule]);
		render(RulesPage);
		await screen.findByText(forwardRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const firstDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(firstDialog).getByRole('button', { name: t('rules.delete') }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledWith(7));

		user.set({ email: 'bob@example.test', userId: 2, isAdmin: false, hasMailbox: true });
		await screen.findByText(nextAccountRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const nextDialog = await screen.findByRole('dialog');
		await fireEvent.click(within(nextDialog).getByRole('button', { name: t('rules.delete') }));
		const nextError = await within(nextDialog).findByRole('alert');
		expect(nextError).toHaveTextContent('Rule changed; reload and try again.');
		await fireEvent.click(screen.getByRole('switch', { name: nextAccountRule.name }));
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledWith(9, { enabled: false }));
		await waitFor(() => expect(screen.getByText(nextAccountRule.name)).toBeInTheDocument());
		const cancel = within(nextDialog).getByTestId('rule-delete-cancel-btn');
		cancel.focus();
		expect(cancel).toHaveFocus();

		resolveDelete();
		await new Promise((r) => setTimeout(r, 0));
		expect(screen.getByRole('dialog')).toBe(nextDialog);
		expect(within(nextDialog).getByRole('alert')).toHaveTextContent('Rule changed; reload and try again.');
		expect(cancel).toHaveFocus();
	});

	it.each([
		{ label: '5xx', failure: new EdgeProblemError({ status: 503, title: 'Unavailable', detail: 'Try later.' }) },
		{ label: 'network', failure: new TypeError('Failed to fetch') },
	])('closes the delete dialog and keeps the error alert with retry after a $label delete failure', async ({ failure }) => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }] };
		api.listRules.mockResolvedValue([forwardRule]);
		api.deleteRule.mockRejectedValueOnce(failure);
		render(RulesPage);
		await screen.findByText(sampleRule.name);
		await fireEvent.click(screen.getByRole('button', { name: 'Delete rule' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: t('rules.delete') }));
		await waitFor(() => expect(api.deleteRule).toHaveBeenCalledTimes(1));

		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
		const alert = screen.getByRole('alert');
		expect(alert).toHaveTextContent(t('rules.readFailed'));
		const retry = screen.getByRole('button', { name: t('common.retry') });
		expect(retry).toBeVisible();
		await waitFor(() => expect(retry).toHaveFocus());

		await fireEvent.click(retry);
		await waitFor(() => expect(api.listRules).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
		expect(await screen.findByText(sampleRule.name)).toBeInTheDocument();
	});

	it('focuses Retry when the list fails after a confirmed delete and retries only the read', async () => {
		const forwardRule = { ...sampleRule, actions: [{ type: 'forward_to', params: { address: 'desk@example.test' } }] };
		api.listRules.mockResolvedValueOnce([forwardRule]).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce([]);
		render(RulesPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByRole('button', { name: t('rules.delete') }));
		const retry = await screen.findByTestId('rules-retry-btn');
		await waitFor(() => expect(retry).toHaveFocus());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(t('rules.readFailed'));
		await fireEvent.click(retry);
		expect(await screen.findByText(t('rules.empty'))).toBeVisible();
		expect(api.listRules).toHaveBeenCalledTimes(3);
		expect(api.deleteRule).toHaveBeenCalledExactlyOnceWith(sampleRule.id);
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

	it.each(['list_id', 'to_or_cc'] as const)(
		'offers only the 7 text operators on %s, resolves incompatible operators when switching fields, and blocks blank operands (#846)',
		async (headerField) => {
			api.replayRule.mockResolvedValue({
				totalScanned: 12,
				matchCount: 1,
				sampleMatches: [{ messageId: 91, receivedAt: '2026-12-10T10:00:00Z', fromAddr: 'list@example.test', subject: 'List digest' }],
				hurtCount: 0,
				hurtMatches: [],
				suggestedException: null,
			});
			api.listRules
				.mockResolvedValueOnce([])
				.mockResolvedValue([
					{
						id: 19,
						name: 'Filter header',
						enabled: true,
						priority: 5,
						runOn: 'server' as const,
						conditions: [{ field: headerField, op: 'equals', value: 'announce@lists.example' }],
						actions: [{ type: 'archive' }],
						stopProcessing: false,
					},
				]);
			render(RulesPage);
			await screen.findByText('No rules yet. Create one to sort mail automatically.');
			await fireEvent.click(screen.getByRole('button', { name: 'New rule' }));
			await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Filter header' } });

			const fieldSelect = screen.getByLabelText('Condition field') as HTMLSelectElement;
			const opSelect = screen.getByLabelText('Comparison') as HTMLSelectElement;
			expect(Array.from(fieldSelect.options).map((o) => ({ value: o.value, text: o.text }))).toEqual(
				expect.arrayContaining([
					{ value: 'list_id', text: 'Mailing list ID' },
					{ value: 'to_or_cc', text: 'To or Cc' },
				])
			);

			// Unrelated field still offers numeric / boolean comparisons.
			await fireEvent.change(fieldSelect, { target: { value: 'size_bytes' } });
			await fireEvent.change(opSelect, { target: { value: 'gt_bytes' } });
			expect(Array.from(opSelect.options).map((o) => o.value)).toEqual(
				expect.arrayContaining(['gt', 'lt', 'gt_bytes', 'lt_bytes', 'is_true'])
			);

			const allowedHeaderOps = ['contains', 'not_contains', 'equals', 'not_equals', 'starts_with', 'matches_regex', 'in_list'];

			// Switching from incompatible `gt_bytes` to header field must resolve `op` to `'contains'`.
			await fireEvent.change(fieldSelect, { target: { value: headerField } });
			expect(Array.from(opSelect.options).map((o) => o.value).sort()).toEqual([...allowedHeaderOps].sort());
			expect(opSelect.value).toBe('contains');

			// Switching from `is_true` (boolean) to header field must also resolve `op` to `'contains'` and restore value input.
			await fireEvent.change(fieldSelect, { target: { value: 'has_attachments' } });
			await fireEvent.change(opSelect, { target: { value: 'is_true' } });
			expect(screen.queryByPlaceholderText('Value')).not.toBeInTheDocument();
			await fireEvent.change(fieldSelect, { target: { value: headerField } });
			expect(Array.from(opSelect.options).map((o) => o.value).sort()).toEqual([...allowedHeaderOps].sort());
			expect(opSelect.value).toBe('contains');
			expect(screen.getByPlaceholderText('Value')).toBeInTheDocument();

			await fireEvent.change(opSelect, { target: { value: 'equals' } });
			const valueInput = screen.getByPlaceholderText('Value') as HTMLInputElement;
			await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'archive' } });

			// Whitespace-only header operand must neither trigger replay nor submit save.
			await fireEvent.input(valueInput, { target: { value: '   ' } });
			await new Promise((r) => setTimeout(r, 300));
			expect(api.replayRule).not.toHaveBeenCalled();
			expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();

			await fireEvent.input(valueInput, { target: { value: 'announce@lists.example' } });
			await waitFor(() => expect(api.replayRule).toHaveBeenCalledWith({
				conditions: [{ field: headerField, op: 'equals', value: 'announce@lists.example' }],
				actions: [{ type: 'archive' }],
			}, expect.any(AbortSignal)));

			await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
			await waitFor(() => expect(api.createRule).toHaveBeenCalledWith(expect.objectContaining({
				name: 'Filter header',
				conditions: [{ field: headerField, op: 'equals', value: 'announce@lists.example' }],
				actions: [{ type: 'archive' }],
			})));

			await fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }));
			expect((screen.getByLabelText('Condition field') as HTMLSelectElement).value).toBe(headerField);
			expect((screen.getByLabelText('Comparison') as HTMLSelectElement).value).toBe('equals');
			expect((screen.getByPlaceholderText('Value') as HTMLInputElement).value).toBe('announce@lists.example');
		}
	);

	it('preserves unrelated conditions and NOT protected exception when editing a header condition (#846)', async () => {
		const exception = { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] };
		const savedConditions = [
			{ field: 'list_id', op: 'equals', value: 'eng@lists.example' },
			{ field: 'subject', op: 'contains', value: 'Release' },
			exception,
		];
		api.listRules.mockResolvedValue([{
			...sampleRule,
			id: 29,
			name: 'List release mail',
			conditions: savedConditions,
			actions: [{ type: 'archive' }],
		}]);
		api.replayRule.mockResolvedValue({
			totalScanned: 5, matchCount: 1, sampleMatches: [], hurtCount: 0, hurtMatches: [], suggestedException: null
		});
		render(RulesPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }));
		const values = screen.getAllByPlaceholderText('Value') as HTMLInputElement[];
		await fireEvent.input(values[0], { target: { value: 'platform@lists.example' } });
		await waitFor(() => expect(api.replayRule).toHaveBeenCalledWith({
			conditions: [
				{ field: 'list_id', op: 'equals', value: 'platform@lists.example' },
				{ field: 'subject', op: 'contains', value: 'Release' },
				exception,
			],
			actions: [{ type: 'archive' }],
		}, expect.any(AbortSignal)));
		await fireEvent.click(screen.getByRole('button', { name: 'Save rule' }));
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledWith(29, expect.objectContaining({
			conditions: [
				{ field: 'list_id', op: 'equals', value: 'platform@lists.example' },
				{ field: 'subject', op: 'contains', value: 'Release' },
				exception,
			],
		})));
	});
	it('keeps action order and unrelated details stable when one action changes type', async () => {
		const exception = { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] };
		const conditions = [
			{ field: 'list_id', op: 'equals', value: '  digest@example.test  ' },
			{ field: 'has_attachments', op: 'is_true' },
			exception,
		];
		const rule = {
			id: 71,
			name: 'Route audit mail',
			enabled: false,
			priority: 42,
			runOn: 'both' as const,
			conditions,
			actions: [
				{ type: 'move_to', params: { folder: 'Archive' } },
				{ type: 'categorize', params: { category: 'Receipts' } },
				{ type: 'archive' },
				{ type: 'move_to', params: { folder: '  Keep  ' } },
			],
			stopProcessing: true,
		};
		const savedActions = [
			{ type: 'categorize', params: { category: 'Triaged' } },
			{ type: 'categorize', params: { category: 'Receipts' } },
			{ type: 'archive' },
			{ type: 'move_to', params: { folder: '  Keep  ' } },
		];
		api.listRules.mockResolvedValueOnce([rule]).mockResolvedValueOnce([{ ...rule, actions: savedActions }]);
		render(RulesPage);
		await fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }));

		await fireEvent.change(screen.getAllByLabelText('Action')[0], { target: { value: 'categorize' } });
		expect((screen.getAllByLabelText('Action') as HTMLSelectElement[]).map((select) => select.value)).toEqual([
			'categorize', 'categorize', 'archive', 'move_to'
		]);
		const categories = screen.getAllByLabelText('Label') as HTMLInputElement[];
		expect(categories).toHaveLength(2);
		expect(categories[0]).toHaveValue('');
		expect(categories[1]).toHaveValue('Receipts');
		expect(screen.getByLabelText('Folder or tag name')).toHaveValue('  Keep  ');

		await fireEvent.input(categories[0], { target: { value: 'Triaged' } });
		const expectedProgram = { conditions, actions: savedActions };
		await waitFor(() => expect(api.replayRule).toHaveBeenCalledWith(expectedProgram, expect.any(AbortSignal)));
		const save = screen.getByRole('button', { name: 'Save rule' });
		await waitFor(() => expect(save).toBeEnabled());
		await fireEvent.click(save);
		const expectedInput = {
			name: rule.name,
			enabled: false,
			priority: 42,
			runOn: 'both' as const,
			stopProcessing: true,
			conditions,
			actions: savedActions,
		};
		await waitFor(() => expect(api.updateRule).toHaveBeenCalledExactlyOnceWith(71, expectedInput));
		await waitFor(() => expect(toasts.find((item) => item.message === 'Rule saved')).toBeDefined());
	});

	// ── T35-2: rule switches name their rule + state; read-only rules explain why ──

	it('names each rule switch by its rule and exposes the current enabled state (T35-2)', async () => {
		api.listRules.mockResolvedValue([
			{ ...sampleRule, id: 7, name: 'Archive receipts', enabled: true },
			{ ...sampleRule, id: 8, name: 'Flag invoices', enabled: false, actions: [{ type: 'flag' }] },
		]);
		render(RulesPage);

		const archive = await screen.findByRole('switch', { name: 'Archive receipts' });
		const flag = screen.getByRole('switch', { name: 'Flag invoices' });
		expect(archive).not.toBe(flag);
		expect(archive).toHaveAttribute('aria-checked', 'true');
		expect(flag).toHaveAttribute('aria-checked', 'false');
		expect(archive).toBeEnabled();
		expect(flag).toBeEnabled();
	});

	it('explains why a disabled forwarding rule cannot be enabled and keeps its raw program readable (T35-2)', async () => {
		const forwardRule = {
			...sampleRule,
			id: 41,
			name: 'Forward invoices',
			enabled: false,
			actions: [{ type: 'forward_to', params: { address: 'desk@internal' } }],
		};
		api.listRules.mockResolvedValue([forwardRule]);
		render(RulesPage);

		const sw = await screen.findByRole('switch', { name: 'Forward invoices' });
		expect(sw).toBeDisabled();
		expect(sw).toHaveAttribute('aria-checked', 'false');
		const describedBy = sw.getAttribute('aria-describedby');
		expect(describedBy).toBeTruthy();
		const reason = document.getElementById(describedBy!);
		expect(reason).not.toBeNull();
		expect(reason).toBeVisible();
		expect(reason).toHaveTextContent(t('rules.readOnlyReasonDeliveryOff'));
		expect(reason).toHaveTextContent(/turned on/i);
		expect(reason).toHaveTextContent(/delivery actions/i);
		expect(reason).toHaveTextContent(/administrator/i);
		// User-facing copy must not leak internal action/condition classification.
		expect(reason).not.toHaveTextContent(/forward_to|add_header|redirect|bcc|canAuthorActions/);

		// The stored program stays inspectable as raw read-only text.
		const details = screen.getByText(t('rules.readOnlyDetails')).closest('details');
		expect(details).not.toBeNull();
		expect(details).not.toHaveAttribute('open');
		expect(details).toHaveTextContent('"type": "forward_to"');
		expect(details).toHaveTextContent('"address": "desk@internal"');
		expect(details?.querySelector('pre')).not.toBeNull();

		// Clicking the permanently disabled switch must not attempt an update.
		await fireEvent.click(sw);
		expect(api.updateRule).not.toHaveBeenCalled();
	});

	it('explains why a nested rule is read-only while keeping its stored program inspectable (T35-2)', async () => {
		const conditions = [{ operator: 'OR', conditions: sampleRule.conditions }];
		api.listRules.mockResolvedValue([{ ...sampleRule, id: 42, name: 'Nested rule', conditions }]);
		render(RulesPage);

		const sw = await screen.findByRole('switch', { name: 'Nested rule' });
		expect(sw).toBeEnabled();
		const describedBy = sw.getAttribute('aria-describedby');
		expect(describedBy).toBeTruthy();
		const reason = document.getElementById(describedBy!);
		expect(reason).not.toBeNull();
		expect(reason).toBeVisible();
		expect(reason).toHaveTextContent(t('rules.readOnlyReasonComplex'));
		expect(reason).not.toHaveTextContent(/operator|canEdit|unknown/i);
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();

		const details = screen.getByText(t('rules.readOnlyDetails')).closest('details');
		expect(details).not.toBeNull();
		expect(details).toHaveTextContent('"operator": "OR"');
		expect(details).toHaveTextContent('"field": "subject"');
		expect(details?.querySelector('pre')).not.toBeNull();
	});
});
