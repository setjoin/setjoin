import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { clearToasts } from '$lib/components/ui';
import { setLocale, t } from '$lib/i18n';
import { authGeneration, user } from '$lib/stores/auth';
import RulesPage from './+page.svelte';

vi.mock('$app/stores', async () => {
	const { readable } = await import('svelte/store');
	return { page: readable({ url: new URL('http://localhost/settings/rules') }) };
});

const rule = {
	id: 7, mailboxId: 501, name: 'File invoices', enabled: true, priority: 12, runOn: 'server',
	conditions: [{ field: 'subject', op: 'matches_regex', value: ' Invoice ' }],
	actions: [{ type: 'move_to', params: { folder: 'Receipts' } }],
	stopProcessing: false, isTransportRule: false
};
const sample = {
	messageId: 77, receivedAt: '2026-01-11T15:00:00Z', fromAddr: 'a@example.test', subject: 'July invoice'
};
const protectedMail = {
	...sample, messageId: 76, subject: 'August invoice', reasons: ['replied', 'marked']
};
const exception = { operator: 'NOT', conditions: [{ field: 'protected', op: 'is_true' }] };
const warning = {
	totalScanned: 48, matchCount: 2, sampleMatches: [sample, protectedMail],
	hurtCount: 1, hurtMatches: [protectedMail], suggestedException: exception
};

function openRules(
	items: unknown[] = [rule],
	replay: (body: unknown, signal: AbortSignal) => Response | Promise<Response> = () => Response.json(warning),
	write?: () => Promise<Response>,
	list = () => Response.json(items)
) {
	const previews: unknown[] = [];
	const writes: Array<{ method: string; url: string; body: unknown }> = [];
	vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
		if (url === '/api/settings/rules-list') return list();
		const body: unknown = JSON.parse(String(init.body));
		if (init.method === 'POST' && url === '/api/settings/rules/replay') {
			previews.push(body);
			return replay(body, init.signal!);
		}
		writes.push({ method: init.method!, url, body });
		if (write) return write();
		return init.method === 'POST' ? Response.json({ id: 8 }, { status: 201 }) : new Response(null, { status: 204 });
	});
	const view = render(RulesPage);
	return { previews, writes, ...view };
}

async function click(name: string) {
	const button = await screen.findByRole('button', { name });
	await waitFor(() => expect(button).toBeEnabled());
	await fireEvent.click(button);
}

describe('Settings → Rules live preview', () => {
	beforeEach(() => clearToasts());
	afterEach(() => {
		vi.useRealTimers();
		setLocale('en');
		clearToasts();
		vi.unstubAllGlobals();
		user.set(null);
		authGeneration.set(0);
	});

	it('never previews or saves a discard rule with a blank operand, including a second AND row', async () => {
		const { previews, writes } = openRules([]);
		await click('New rule');
		vi.useFakeTimers();
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Discard notices' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'discard' } });
		const save = screen.getByRole('button', { name: 'Save rule' });
		const input = screen.getByPlaceholderText('Value');
		expect(input).toBeRequired();
		expect(input).toHaveAttribute('aria-invalid', 'true');
		await vi.advanceTimersByTimeAsync(300);
		expect(save).toBeDisabled();
		await fireEvent.input(input, { target: { value: ' \t\u00a0\u3000' } });
		for (const op of ['contains', 'not_contains', 'starts_with', 'equals', 'not_equals', 'matches_regex',
			'in_list', 'gt', 'lt', 'gt_bytes', 'lt_bytes']) {
			await fireEvent.change(screen.getByLabelText('Comparison'), { target: { value: op } });
			await vi.advanceTimersByTimeAsync(300);
			expect(save).toBeDisabled();
			expect(previews).toEqual([]);
		}
		await fireEvent.change(screen.getByLabelText('Comparison'), { target: { value: 'contains' } });
		await fireEvent.input(input, { target: { value: '界'.repeat(5500) } });
		await vi.advanceTimersByTimeAsync(300);
		expect(save).toBeDisabled();
		await fireEvent.input(input, { target: { value: 'notice' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Add condition' }));
		await vi.advanceTimersByTimeAsync(300);
		expect(save).toBeDisabled();
		expect(screen.getAllByPlaceholderText('Value')[1]).toHaveAttribute('aria-invalid', 'true');
		await fireEvent.click(save);
		expect(previews).toEqual([]);
		expect(writes).toEqual([]);
	});

	it('requires a fresh All mail choice after removing the last condition, even with an exception', async () => {
		const conditions = [{ field: 'has_attachments', op: 'is_true' }, exception];
		const actions = [{ type: 'discard' }];
		const { previews, writes } = openRules([{ ...rule, conditions, actions }]);
		await click('Edit rule');
		expect(await screen.findByText('2 matches in 48 recent messages')).toBeVisible();
		expect(previews).toEqual([{ conditions, actions }]);
		const save = screen.getByRole('button', { name: 'Save rule' });
		await fireEvent.click(screen.getAllByRole('button', { name: 'Remove' })[0]);
		expect(save).toBeDisabled();
		expect(screen.queryByText('2 matches in 48 recent messages')).not.toBeInTheDocument();
		expect(screen.getByRole('checkbox', { name: 'All mail' })).not.toBeChecked();
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			expect(await screen.findByText(t('policyReplay.invalid'))).toBeVisible();
			expect(screen.getByRole('checkbox', { name: t('rules.applyWindow.all') })).not.toBeChecked();
		}
		await fireEvent.click(screen.getByRole('checkbox', { name: 'All mail' }));
		await waitFor(() => expect(save).toBeEnabled());
		expect(previews).toEqual([{ conditions, actions }, { conditions: [exception], actions }]);
		await click('Add condition');
		await fireEvent.click(screen.getAllByRole('button', { name: 'Remove' })[0]);
		expect(screen.getByRole('checkbox', { name: 'All mail' })).not.toBeChecked();
		await click('Exclude protected');
		expect(save).toBeDisabled();
		expect(writes).toEqual([]);
		await fireEvent.click(screen.getByRole('checkbox', { name: 'All mail' }));
		await click('Save rule');
		expect(previews.at(-1)).toEqual({ conditions: [], actions });
		await waitFor(() => expect(writes).toEqual([{
			method: 'PUT', url: '/api/settings/rules/7', body: expect.objectContaining({ conditions: [], actions })
		}]));
	});

	it('cannot reuse a preview on a same-turn edit or after clearing and canceling a pending edit', async () => {
		const pending = Promise.withResolvers<Response>();
		const signals: AbortSignal[] = [];
		const { previews, writes } = openRules([rule], (_body, signal) => {
			signals.push(signal);
			return signals.length === 2 ? pending.promise : Response.json(warning);
		});
		await click('Edit rule');
		expect(await screen.findByText('2 matches in 48 recent messages')).toBeVisible();
		const value = screen.getByPlaceholderText('Value') as HTMLInputElement;
		const save = screen.getByRole('button', { name: 'Save rule' });
		value.value = 'changed';
		value.dispatchEvent(new Event('input', { bubbles: true }));
		save.click();
		await waitFor(() => expect(signals).toHaveLength(2));
		await fireEvent.input(value, { target: { value: '  ' } });
		expect(signals[1].aborted).toBe(true);
		pending.resolve(Response.json(warning));
		expect(save).toBeDisabled();
		await click('Cancel');
		await click('Edit rule');
		expect(screen.getByPlaceholderText('Value')).toHaveValue(' Invoice ');
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();
		expect(screen.queryByText(/would be hidden/)).not.toBeInTheDocument();
		expect(previews).toHaveLength(2);
		expect(writes).toEqual([]);
	});

	it('previews edits with significant regex whitespace and still allows an intentional save', async () => {
		const { previews, writes } = openRules();
		await click('Edit rule');
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: ' invoice ' } });
		expect(await screen.findByText('2 matches in 48 recent messages')).toBeVisible();
		expect(screen.getByText('July invoice')).toBeInTheDocument();
		expect(screen.getByText(/1 protected message would be hidden/)).toBeVisible();
		expect(screen.getByText(/Replied to/)).toBeVisible();
		expect(screen.getByText(/Flagged or pinned/)).toBeVisible();
		const conditions = [{ field: 'subject', op: 'matches_regex', value: ' invoice ' }];
		expect(previews).toEqual([{ conditions, actions: rule.actions }]);
		expect(writes).toEqual([]);
		await click('Save rule');
		await waitFor(() => expect(writes).toEqual([{
			method: 'PUT', url: '/api/settings/rules/7',
			body: expect.objectContaining({ conditions, actions: rule.actions })
		}]));
	});

	it('narrows a new archive rule once, replays it, and preserves the exception on reopen', async () => {
		const saved: unknown[] = [];
		const { previews, writes } = openRules(saved, (body) => {
			const program = body as { conditions: unknown[] };
			return Response.json(program.conditions.length === 1 ? warning : {
				totalScanned: 48, matchCount: 1, sampleMatches: [sample],
				hurtCount: 0, hurtMatches: [], suggestedException: null
			});
		});
		await click('New rule');
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'File receipts' } });
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'invoice' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'archive' } });
		await click('Exclude protected');
		expect(await screen.findByText('1 match in 48 recent messages')).toBeVisible();
		expect(screen.queryByText(/would be hidden/)).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'Exclude protected' })).toHaveAttribute('aria-pressed', 'true');
		const conditions = [{ field: 'subject', op: 'contains', value: 'invoice' }, exception];
		const actions = [{ type: 'archive' }];
		expect(previews.at(-1)).toEqual({ conditions, actions });
		expect(writes).toEqual([]);
		saved.push({ ...rule, conditions, actions, name: 'File receipts' });
		await click('Save rule');
		await click('Edit rule');
		expect(screen.getByRole('button', { name: 'Exclude protected' })).toHaveAttribute('aria-pressed', 'true');
		expect(await screen.findByText('1 match in 48 recent messages')).toBeVisible();
		await click('Save rule');
		await waitFor(() => expect(writes).toEqual([
			{ method: 'POST', url: '/api/settings/rules', body: expect.objectContaining({ conditions, actions }) },
			{ method: 'PUT', url: '/api/settings/rules/7', body: expect.objectContaining({ conditions, actions }) }
		]));
	});

	it('warns on mixed sweeps without offering a conditions edit the server rejects', async () => {
		const { previews, writes } = openRules([{ ...rule, actions: [
			{ type: 'add_header', params: { value: 'X-Filed: yes' } }, { type: 'archive' }
		] }]);
		await click('Apply to existing mail');
		expect(await screen.findByText('1 protected message would be hidden.')).toBeVisible();
		expect(previews).toEqual([{ conditions: rule.conditions, actions: [{ type: 'archive' }] }]);
		expect(screen.queryByRole('button', { name: 'Exclude protected' })).not.toBeInTheDocument();
		expect(screen.getByText(/This sweep only organizes mail/)).toBeVisible();
		expect(screen.getByRole('button', { name: 'Apply now' })).toBeEnabled();
		expect(writes).toEqual([]);
	});

	it.each([{ value: '  ' }, {}])('blocks an incomplete stored OR branch (%j), but still allows disabling it', async operand => {
		const conditions = { operator: 'OR', conditions: [
			{ field: 'has_attachments', op: 'is_true' },
			{ operator: 'AND', conditions: [
				{ field: 'spam_score', op: 'gt', value: 0 },
				{ field: 'from_addr', op: 'starts_with', ...operand }
			] }
		] };
		const stored = { ...rule, conditions, actions: [{ type: 'discard' }] };
		const { previews, writes } = openRules([stored], undefined, async () => {
			stored.enabled = false;
			return new Response(null, { status: 204 });
		});
		const toggle = await screen.findByRole('switch', { name: stored.name });
		expect(toggle).toBeChecked();
		expect(toggle).toBeEnabled();
		expect(screen.queryByRole('button', { name: 'Apply to existing mail' })).not.toBeInTheDocument();
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		await fireEvent.click(toggle);
		// The native switch unchecks immediately. Wait for the confirming list read to unlock row actions.
		await waitFor(() => expect(screen.getByRole('button', { name: 'Delete rule' })).toBeEnabled());
		const reloaded = screen.getByRole('switch', { name: stored.name });
		expect(reloaded).not.toBeChecked();
		expect(reloaded).toBeDisabled();
		await click('Delete rule');
		expect(screen.getByRole('dialog')).toHaveTextContent(t('rules.deleteReasonStored'));
		await click('Cancel');
		expect(previews).toEqual([]);
		expect(writes).toEqual([{ method: 'PUT', url: '/api/settings/rules/7', body: { enabled: false } }]);
	});

	it('requires explicit All mail when removing the sole protected exception from a sweep draft', async () => {
		const { previews, writes } = openRules([{ ...rule, conditions: [exception] }]);
		await click('Apply to existing mail');
		expect(await screen.findByText('2 matches in 48 recent messages')).toBeVisible();
		await click('Exclude protected');
		const save = screen.getByRole('button', { name: 'Save rule' });
		expect(save).toBeDisabled();
		const allMail = screen.getByRole('checkbox', { name: 'All mail' });
		expect(allMail).not.toBeChecked();
		expect(previews).toEqual([{ conditions: [exception], actions: rule.actions }]);
		expect(writes).toEqual([]);
		await fireEvent.click(allMail);
		await click('Save rule');
		expect(previews.at(-1)).toEqual({ conditions: [], actions: rule.actions });
		await waitFor(() => expect(writes).toEqual([{
			method: 'PUT', url: '/api/settings/rules/7', body: { conditions: [] }
		}]));
	});

	it('previews the saved sweep and narrows a deep program without applying or flattening it', async () => {
		let nested: unknown = { field: 'spam_score', op: 'gt', value: 3.5 };
		for (const operator of ['AND', 'OR', 'NOT', 'AND', 'OR', 'AND', 'NOT', 'OR']) {
			nested = { operator, conditions: [nested, ...rule.conditions] };
		}
		const { previews, writes } = openRules([{ ...rule, conditions: nested }], (body) => {
			return Response.json(Array.isArray((body as { conditions: unknown }).conditions)
				? { totalScanned: 48, matchCount: 0, sampleMatches: [], hurtCount: 0, hurtMatches: [], suggestedException: null }
				: warning);
		});
		await click('Apply to existing mail');
		await click('Exclude protected');
		expect(await screen.findByText('0 matches in 48 recent messages')).toBeVisible();
		expect(previews).toEqual([
			{ conditions: nested, actions: rule.actions },
			{ conditions: [nested, exception], actions: rule.actions }
		]);
		expect(writes).toEqual([]);
		expect(screen.queryByRole('button', { name: 'Apply now' })).not.toBeInTheDocument();
		await click('Save rule');
		await waitFor(() => expect(writes).toEqual([{
			method: 'PUT', url: '/api/settings/rules/7', body: { conditions: [nested, exception] }
		}]));
	});

	it.each([
		{ label: '20 nodes', conditions: Array(19).fill(rule.conditions[0]) },
		{ label: '16 KiB', conditions: [{ ...rule.conditions[0], value: '文'.repeat(5430) }] }
	])('preserves the draft when the exception would exceed $label', async ({ conditions }) => {
		const { previews, writes } = openRules([{ ...rule, conditions }]);
		await click('Edit rule');
		expect(await screen.findByRole('button', { name: 'Exclude protected' })).toBeDisabled();
		expect(screen.getByText(/Simplify the conditions/)).toBeVisible();
		expect(previews).toEqual([{ conditions, actions: rule.actions }]);
		expect(writes).toEqual([]);
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeEnabled();
	});

	it.each(['an account switch', 'same-account reauthentication'])('abandons late previews and private drafts after %s', async change => {
		user.set({ userId: 77, email: 'first@example.test', isAdmin: false, hasMailbox: true });
		const slow = Promise.withResolvers<Response>();
		const signals: AbortSignal[] = [];
		const items = [rule];
		openRules(items, (_body, signal) => {
			signals.push(signal);
			return slow.promise;
		});
		await click('Edit rule');
		await waitFor(() => expect(signals).toHaveLength(1));
		items.splice(0);
		if (change === 'an account switch') user.set({ userId: 78, email: 'second@example.test', isAdmin: false, hasMailbox: true });
		else authGeneration.update(n => n + 1);
		await waitFor(() => expect(signals[0].aborted).toBe(true));
		slow.resolve(Response.json(warning));
		expect(await screen.findByText(/No rules yet/)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Save rule' })).not.toBeInTheDocument();
		expect(screen.queryByText(/would be hidden/)).not.toBeInTheDocument();
	});

	it('blocks duplicate saves while pending and ignores completion after changing accounts', async () => {
		const slow = Promise.withResolvers<Response>();
		const items = [rule];
		const { writes } = openRules(items, undefined, () => slow.promise);
		await click('Edit rule');
		expect(await screen.findByText('2 matches in 48 recent messages')).toBeVisible();
		await click('Save rule');
		await waitFor(() => expect(writes).toHaveLength(1));
		expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		expect(screen.getByLabelText('Name')).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled();
		items.splice(0);
		user.set({ userId: 702, email: 'later@example.test', isAdmin: false, hasMailbox: true });
		await screen.findByText(/No rules yet/);
		await click('New rule');
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Later draft' } });
		slow.resolve(new Response(null, { status: 204 }));
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'test' } });
		expect(screen.getByLabelText('Name')).toHaveValue('Later draft');
		expect(writes).toHaveLength(1);
	});

	it.each([
		{ open: 'Edit rule', submit: 'Save rule' },
		{ open: 'Apply to existing mail', submit: 'Apply now' }
	])('waits for live preview before $submit and makes failed checks advisory', async ({ open, submit }) => {
		const slow = Promise.withResolvers<Response>();
		const { previews, writes } = openRules([rule], () => slow.promise);
		await click(open);
		const button = screen.getByRole('button', { name: submit });
		expect(button).toBeDisabled();
		await waitFor(() => expect(previews).toHaveLength(1));
		expect(button).toBeDisabled();
		slow.resolve(Response.json({ status: 503 }, { status: 503 }));
		expect(await screen.findByText(/Preview unavailable/)).toBeVisible();
		expect(button).toBeEnabled();
		expect(writes).toHaveLength(0);
	});

	it('hides changed previews, ignores stale completion and checks only complete drafts', async () => {
		const first = Promise.withResolvers<Response>();
		const next = Promise.withResolvers<Response>();
		const signals: AbortSignal[] = [];
		const { previews } = openRules([], (_body, signal) => {
			signals.push(signal);
			return signals.length === 1 ? first.promise : next.promise;
		});
		await click('New rule');
		const button = screen.getByRole('button', { name: 'Save rule' });
		expect(screen.getByText(/Finish setting up the action/)).toBeVisible();
		expect(button).toBeDisabled();
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'invoice' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'archive' } });
		await waitFor(() => expect(previews).toHaveLength(1));
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'updated' } });
		expect(signals[0].aborted).toBe(true);
		first.resolve(Response.json(warning));
		await waitFor(() => expect(previews).toHaveLength(2));
		expect(screen.queryByText(/would be hidden/)).not.toBeInTheDocument();
		expect(button).toBeDisabled();
		next.resolve(Response.json({ ...warning, matchCount: 0, hurtCount: 0,
			hurtMatches: [], sampleMatches: [], suggestedException: null }));
		expect(await screen.findByText('0 matches in 48 recent messages')).toBeVisible();
		expect(button).toBeEnabled();
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'delete' } });
		expect(button).toBeDisabled();
		expect(screen.queryByText('0 matches in 48 recent messages')).not.toBeInTheDocument();
	});

	it.each([() => Response.json({ status: 503 }, { status: 503 }),
		() => Response.json([{ ...rule, conditions: undefined }])])(
		'keeps unavailable rules separate from an empty list and retries the read', async (failure) => {
			let loaded = false;
			openRules([], undefined, undefined, () => loaded ? Response.json([rule]) : failure());
			expect(await screen.findByRole('alert')).toBeVisible();
			expect(screen.queryByText(/No rules yet/)).not.toBeInTheDocument();
			expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
			loaded = true;
			await click('Retry');
			expect(await screen.findByText(rule.name)).toBeVisible();
		});

	it('never re-enables stale row actions after the confirming read fails', async () => {
		let reads = 0;
		const { writes } = openRules([], undefined, undefined, () => ++reads === 1 ? Response.json([rule])
			: Response.json({ status: 503 }, { status: 503 }));
		await click('Edit rule');
		await click('Save rule');
		expect(await screen.findByRole('alert')).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Edit rule' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
		expect(writes).toHaveLength(1);
	});

	it('retains the draft and requires resync instead of resubmitting an uncertain create', async () => {
		const items: unknown[] = [];
		const { writes } = openRules(items, undefined, async () => {
			items.push(rule);
			throw new TypeError('connection closed after commit');
		});
		await click('New rule');
		await fireEvent.input(screen.getByLabelText('Name'), { target: { value: rule.name } });
		await fireEvent.input(screen.getByPlaceholderText('Value'), { target: { value: 'invoice' } });
		await fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'archive' } });
		await click('Save rule');
		expect(await screen.findByRole('alert')).toHaveTextContent(/couldn’t confirm/i);
		expect(screen.getByLabelText('Name')).toHaveValue(rule.name);
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeDisabled();
		await click('Cancel');
		expect(await screen.findByText(rule.name)).toBeVisible();
		expect(writes).toHaveLength(1);
	});

	it('keeps an editable draft after a known validation rejection', async () => {
		const { writes } = openRules([rule], undefined, async () =>
			Response.json({ status: 400, detail: 'Invalid expression' }, { status: 400 }));
		await click('Edit rule');
		await click('Save rule');
		expect(await screen.findByRole('alert')).toHaveTextContent('Invalid expression');
		expect(screen.getByPlaceholderText('Value')).toHaveValue(' Invoice ');
		expect(screen.getByRole('button', { name: 'Save rule' })).toBeEnabled();
		expect(writes).toHaveLength(1);
		const value = screen.getByPlaceholderText('Value') as HTMLInputElement;
		const save = screen.getByRole('button', { name: 'Save rule' });
		value.value = '   ';
		value.dispatchEvent(new Event('input', { bubbles: true }));
		save.click();
		await waitFor(() => expect(save).toBeDisabled());
		expect(value).toHaveAttribute('aria-invalid', 'true');
		expect(writes).toHaveLength(1);
	});

	it('rejects a malformed exception and retries the same draft without trusting server-supplied flags', async () => {
		let calls = 0;
		const { writes, previews } = openRules([rule], () => {
			if (++calls === 1) return Response.json({
				...warning, suggestedException: { operator: 'NOT',
					conditions: [{ field: 'protected', op: 'is_true', value: true }] }
			});
			return Response.json({
				...warning, hurtMatches: [{ ...protectedMail, reasons: ['trusted', 'rescued'] }]
			});
		});
		await click('Edit rule');
		expect(await screen.findByText(/Preview unavailable/)).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Exclude protected' })).not.toBeInTheDocument();
		await click('Retry');
		expect(await screen.findByText(/Safe sender or contact/)).toBeVisible();
		expect(screen.getByText(/Previously rescued message or sender/)).toBeVisible();
		expect(previews).toEqual(Array(2).fill({ conditions: rule.conditions, actions: rule.actions }));
		expect(writes).toHaveLength(0);
	});

	it('requires a fresh read after a lost sweep edit before permitting a job', async () => {
		const records = [{ ...rule, conditions: [...rule.conditions] as unknown[] }];
		const { writes } = openRules(records, () => Response.json(warning), async () => {
			records[0].conditions.push(exception);
			throw new TypeError('response lost');
		});
		await click('Apply to existing mail');
		await click('Exclude protected');
		await click('Save rule');
		expect(await screen.findByRole('alert')).toHaveTextContent(/couldn’t confirm/i);
		expect(screen.getByRole('button', { name: 'Exclude protected' })).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Apply now' })).not.toBeInTheDocument();
		expect(screen.getByRole('button', { name: 'New rule' })).toBeDisabled();
		await click('Cancel');
		await click('Edit rule');
		expect(screen.getByRole('button', { name: 'Exclude protected' })).toHaveAttribute('aria-pressed', 'true');
		expect(writes).toHaveLength(1);
	});
});
