import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { V034RequestError, type createV034Phase2Client, type V034Request } from '$lib/api/erp/v034Phase2';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';

type Prepare = ReturnType<typeof createV034Phase2Client>['payrollRunPrepare'];
const network = vi.fn<typeof fetch>();
const prepare = vi.fn<Prepare>();
const session = { identityId: 'member', scopeKey: 'session', capabilityKey: 'grant' };
const request: V034Request<'erp_payroll_run_prepare'> = {
	tenantId: '12', companyId: '9007199254740993', periodStart: '2026-01-01', periodEnd: '2026-01-31',
	grossMinor: 10000n, socialMinor: 1000, taxMinor: 500, netMinor: 8500n
};
const data = {
	enabled: true,
	liveClient: { payrollRunPrepare: prepare },
	payroll: { ...session, request, idempotencyKey: 'run-jan' },
	context: {
		tenantId: request.tenantId, companyId: request.companyId, requesterId: session.identityId,
		canSubmit: true, receipts: [], approvers: []
	},
	scope: { ...session, companyId: request.companyId },
	snapshot: { scopeKey: session.scopeKey, employees: [] }
};
const panel = () => within(screen.getByRole('region', { name: 'Payroll' }));
const button = () => panel().getByRole('button', { name: 'Prepare payroll run' });
const directory = () => within(screen.getByRole('region', { name: 'Employee directory' }));
const employee = {
	id: 'lead', name: 'Toni Lin', jobTitle: 'Team lead', department: 'Design',
	managerId: null, availableDays: 5, timeOff: []
};

beforeEach(() => {
	setLocale('en');
	prepare.mockReset();
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('HR expenses live client', () => {
	it('stays empty and makes no calls without literal opt-in, even with a complete action', async () => {
		const { container, rerender } = render(Page, { props: {} });
		for (const enabled of [undefined, false, 1, 'true']) {
			await rerender({ data: { ...data, enabled } });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(prepare).not.toHaveBeenCalled();
	});

	it('tracks in-place changes to an own data flag through the proxy read', async () => {
		const flags = new SvelteMap([['enabled', true]]);
		class HostData { enabled = true; }
		const input = new Proxy(new HostData(), {
			get(target, key, receiver) {
				return key === 'enabled' ? flags.get(key) : Reflect.get(target, key, receiver);
			}
		});
		const { container } = render(Page, { props: { data: input } });
		expect(screen.getByRole('region', { name: 'Project timesheet' })).toBeVisible();
		flags.set('enabled', false);
		await tick();
		expect(container.childElementCount).toBe(0);
	});

	it('tracks an absent flag becoming an own data property without reading the inherited getter', async () => {
		const read = vi.fn(() => { throw new Error('unexpected flag read'); });
		class HostData { get enabled(): boolean { return read(); } }
		const version = new SvelteMap([['keys', 0]]);
		const input = new Proxy(new HostData(), {
			ownKeys(target) {
				version.get('keys');
				return Reflect.ownKeys(target);
			}
		});
		const { container } = render(Page, { props: { data: input } });
		expect(container.childElementCount).toBe(0);
		Object.defineProperty(input, 'enabled', { value: true, enumerable: true });
		version.set('keys', 1);
		await tick();
		expect(screen.getByRole('region', { name: 'Project timesheet' })).toBeVisible();
		expect(read).not.toHaveBeenCalled();
	});

	it('never evaluates inherited flags or accessors to decide whether to opt in', async () => {
		const flag = vi.fn(() => true);
		const unexpected = vi.fn(() => { throw new Error('unexpected input read'); });
		const prototype = Object.defineProperties({}, {
			enabled: { get: unexpected }, liveClient: { get: unexpected }
		});
		const { container, rerender } = render(Page, { props: {} });
		for (const input of [
			Object.create(data),
			Object.create(Object.defineProperty({ ...data }, 'enabled', { get: flag })),
			Object.create(prototype),
			Object.defineProperty({ ...data }, 'enabled', { get: unexpected }),
			Object.defineProperty({ enabled: false }, 'liveClient', { get: unexpected })
		]) {
			await rerender({ data: input });
			expect(container.childElementCount).toBe(0);
			expect(container.textContent).toBe('');
		}
		expect(flag).not.toHaveBeenCalled();
		expect(unexpected).not.toHaveBeenCalled();
		expect(prepare).not.toHaveBeenCalled();
	});

	it('ignores inherited and accessor inputs even with an own opt-in', async () => {
		const read = vi.fn(() => { throw new Error('unexpected input read'); });
		const fields = ['liveClient', 'payroll', 'snapshot', 'context', 'scope', 'project'];
		const getters = Object.fromEntries(fields.map(key => [key, { get: read }]));
		const prototype = Object.defineProperties({}, getters);
		const { rerender } = render(Page, { props: { data: Object.create(prototype, { enabled: { value: true } }) } });
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(screen.getByText('Expense claims are unavailable for this company.')).toBeVisible();
		expect(screen.getByText('No project is available.')).toBeVisible();

		await rerender({ data: Object.create(prototype, {
			enabled: { value: true }, liveClient: { value: data.liveClient }
		}) });
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data: Object.defineProperties({ enabled: true }, getters) });
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		const inherited = (key: string) => Object.create(Object.defineProperty({}, key, { get: read }));
		await rerender({ data: {
			...data, liveClient: inherited('payrollRunPrepare'), snapshot: inherited('scopeKey'),
			context: inherited('tenantId'), scope: inherited('companyId')
		} });
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		await rerender({ data: { ...data, payroll: { ...data.payroll, request: inherited('tenantId') } } });
		expect(panel().queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId'])('withholds payroll when matching %s values exceed signed i64', key => {
		const input = { ...request, [key]: '9223372036854775808' };
		const { tenantId, companyId } = input;
		render(Page, { props: { data: {
			...data, context: { ...data.context, tenantId, companyId }, scope: { ...data.scope, companyId },
			payroll: { ...data.payroll, request: input }
		} } });
		expect(panel().queryByRole('button')).toBeNull();
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each(['periodStart', 'periodEnd'])('withholds payroll without coercing a malformed %s', key => {
		const read = vi.fn(() => { throw new Error('Unexpected date conversion'); });
		const input = { ...request, [key]: { [Symbol.toPrimitive]: read } };
		render(Page, { props: { data: { ...data, payroll: { ...data.payroll, request: input } } } });
		expect(panel().queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each(['periodStart', 'netMinor'])('withholds payroll without reading an accessor for %s', key => {
		const read = vi.fn(() => { throw new Error('unexpected request read'); });
		const input = Object.defineProperty({ ...request }, key, { enumerable: true, get: read });
		render(Page, { props: { data: { ...data, payroll: { ...data.payroll, request: input } } } });
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		expect(read).not.toHaveBeenCalled();
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each([{ scopeKey: 1 }, { capabilityKey: false }, { idempotencyKey: ' ' }])(
		'withholds payroll for malformed grant or retry keys %j', change => {
			const payroll = Object.assign({ ...data.payroll }, change);
			render(Page, { props: { data: { ...data, payroll } } });
			expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
			expect(panel().queryByRole('button')).toBeNull();
			expect(prepare).not.toHaveBeenCalled();
		}
	);

	it('sends only payroll fields without reading unrelated request properties', async () => {
		prepare.mockResolvedValueOnce('709');
		const read = vi.fn(() => { throw new Error('unexpected request read'); });
		const input = Object.defineProperty({ ...request, extra: 'ignored' }, 'other', { enumerable: true, get: read });
		render(Page, { props: { data: { ...data, payroll: { ...data.payroll, request: input } } } });
		await fireEvent.click(button());
		expect(read).not.toHaveBeenCalled();
		expect(prepare).toHaveBeenCalledTimes(1);
		expect(prepare.mock.calls[0][0]).toStrictEqual(request);
	});

	it('sends only the scoped request on click, prevents duplicates and clears the receipt on revocation', async () => {
		const response = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(response.promise);
		const { rerender } = render(Page, { props: { data } });
		expect(prepare).not.toHaveBeenCalled();
		await fireEvent.click(button());
		expect(panel().getByRole('status')).toHaveTextContent('Preparing payroll');
		await rerender({ data: {
			...data, liveClient: { ...data.liveClient }, context: { ...data.context }, scope: { ...data.scope },
			payroll: { ...data.payroll, request: { ...request } }
		} });
		expect(button()).toBeDisabled();
		await fireEvent.click(button());
		expect(prepare).toHaveBeenCalledExactlyOnceWith(request, {
			enabled: true, idempotencyKey: 'run-jan', signal: expect.any(AbortSignal), stillCurrent: expect.any(Function)
		});
		const options = prepare.mock.calls[0][1];
		expect(options?.stillCurrent?.()).toBe(true);
		response.resolve('709');
		await response.promise;
		await tick();
		await rerender({ data });
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 709');
		expect(button()).toBeDisabled();

		await rerender({ data: { ...data, context: { ...data.context, canSubmit: false } } });
		expect(options?.signal?.aborted).toBe(true);
		expect(options?.stillCurrent?.()).toBe(false);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().queryByText(/709|2026-01/)).toBeNull();
	});

	it('keeps the pending and prepared run locked across equivalent monetary representations', async () => {
		const response = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(response.promise);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(button());
		const options = prepare.mock.calls[0][1];
		const equivalent = { ...request, grossMinor: 10000, socialMinor: 1000n, taxMinor: 500n, netMinor: 8500 };
		await rerender({ data: { ...data, payroll: { ...data.payroll, request: equivalent } } });
		expect(options?.signal?.aborted).toBe(false);
		expect(options?.stillCurrent?.()).toBe(true);
		expect(button()).toBeDisabled();
		await fireEvent.click(button());
		expect(prepare).toHaveBeenCalledOnce();
		response.resolve('709');
		await response.promise;
		await tick();
		await rerender({ data });
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 709');
		expect(button()).toBeDisabled();
	});

	it.each(['grossMinor', 'socialMinor', 'taxMinor', 'netMinor'] as const)(
		'withholds payroll for a malformed or inexact %s', async field => {
			const { rerender } = render(Page, { props: { data } });
			expect(button()).toBeEnabled();
			for (const value of [
				NaN, Infinity, 0.5, Number.MAX_SAFE_INTEGER + 1, null, false, {}, -9223372036854775809n, 9223372036854775808n
			]) {
				const input = { ...request };
				Reflect.set(input, field, value);
				await rerender({ data: { ...data, payroll: { ...data.payroll, request: input } } });
				expect(panel().queryByRole('button')).toBeNull();
				expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
			}
			for (const value of [-9223372036854775808n, 9223372036854775807n]) {
				const input = { ...request, [field]: value };
				await rerender({ data: { ...data, payroll: { ...data.payroll, request: input } } });
				expect(button()).toBeEnabled();
			}
			expect(prepare).not.toHaveBeenCalled();
		}
	);

	it('retires a prepared run when large amounts change by one minor unit', async () => {
		const payroll = (grossMinor: bigint) => ({
			...data.payroll, request: { ...request, grossMinor, netMinor: grossMinor - 1500n }
		});
		prepare.mockResolvedValueOnce('709');
		const { rerender } = render(Page, { props: { data: { ...data, payroll: payroll(9007199254742492n) } } });
		await fireEvent.click(button());
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 709');
		expect(button()).toBeDisabled();
		await rerender({ data: { ...data, payroll: payroll(9007199254742493n) } });
		expect(prepare.mock.calls[0][1]?.signal?.aborted).toBe(true);
		expect(panel().queryByText(/709/)).toBeNull();
		expect(button()).toBeEnabled();
	});

	it('keeps payroll unconfirmed when the run ID is blank', async () => {
		prepare.mockResolvedValueOnce(' ');
		render(Page, { props: { data } });
		await fireEvent.click(button());
		expect(panel().getByRole('alert')).toHaveTextContent('Payroll preparation could not be confirmed');
		expect(panel().queryByText(/Payroll run prepared/)).toBeNull();
		expect(button()).toBeEnabled();
	});

	it.each([
		new V034RequestError({ cause: { status: 403 } }), { status: 401 }, { status: 403 }
	])('redacts errors, reuses the request key on retry and withdraws the action on denial (%s)', async denial => {
		prepare.mockRejectedValueOnce(new Error('internal detail'))
			.mockRejectedValueOnce(denial);
		const { rerender } = render(Page, { props: { data } });
		await fireEvent.click(button());
		expect(panel().getByRole('alert')).toHaveTextContent('Payroll preparation could not be confirmed');
		expect(screen.queryByText(/internal detail/)).toBeNull();
		await fireEvent.click(button());
		expect(prepare).toHaveBeenLastCalledWith(request, expect.objectContaining({ idempotencyKey: 'run-jan' }));
		expect(prepare.mock.calls[1][1]?.stillCurrent?.()).toBe(false);
		expect(panel().queryByRole('alert')).toBeNull();
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		await rerender({ data: { ...data, liveClient: { ...data.liveClient } } });
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data: { ...data, payroll: { ...data.payroll, request: { ...request } } } });
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		await rerender({ data: { ...data, payroll: { ...data.payroll, request: { ...request, netMinor: 8500 } } } });
		expect(panel().queryByRole('button')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		const liveClient = { payrollRunPrepare: vi.fn<Prepare>() };
		await rerender({ data: { ...data, liveClient } });
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data: {
			...data, liveClient, scope: { ...data.scope, capabilityKey: 'renewed' },
			payroll: { ...data.payroll, capabilityKey: 'renewed' }
		} });
		expect(button()).toBeEnabled();
		expect(liveClient.payrollRunPrepare).not.toHaveBeenCalled();
	});

	it('clears retained employees, leave and payroll on company switch and ignores a late success', async () => {
		const old = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(old.promise).mockResolvedValueOnce('812');
		const original = { ...data, snapshot: { ...data.snapshot, employees: [employee] } };
		const { rerender } = render(Page, { props: { data: original } });
		const select = () => directory().getByRole('combobox', { name: 'Employee' });
		await fireEvent.change(select(), { target: { value: employee.id } });
		await fireEvent.input(directory().getByLabelText('First day off'), { target: { value: '2026-01-05' } });
		await fireEvent.input(directory().getByLabelText('Last day off'), { target: { value: '2026-01-06' } });
		expect(directory().getByText(employee.name)).toBeVisible();
		expect(directory().getByRole('status')).toHaveTextContent('This would use 2 days');
		await fireEvent.click(button());
		const options = prepare.mock.calls[0][1];
		await rerender({ data: {
			...original, context: { ...data.context, companyId: '23' }, scope: { ...data.scope, companyId: '23' }
		} });
		expect(options?.signal?.aborted).toBe(true);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll is unavailable');
		expect(panel().queryByRole('button')).toBeNull();
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(directory().queryByText(/Toni Lin/)).toBeNull();
		expect(directory().queryByRole('combobox')).toBeNull();
		expect(directory().queryByLabelText('First day off')).toBeNull();
		expect(directory().queryByLabelText('Last day off')).toBeNull();

		await rerender({ data: original });
		expect(select()).toHaveValue('');
		await fireEvent.change(select(), { target: { value: employee.id } });
		expect(directory().getByLabelText('First day off')).toHaveValue('');
		expect(directory().getByLabelText('Last day off')).toHaveValue('');
		await fireEvent.click(button());
		old.resolve('711');
		await old.promise;
		await tick();
		expect(options?.stillCurrent?.()).toBe(false);
		expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 812');
	});

	it.each([
		{ first: 'context.companyId', change: { context: { ...data.context, companyId: '23' } } },
		{ first: 'scope.companyId', change: { scope: { ...data.scope, companyId: '23' } } },
		{ first: 'context.requesterId', change: { context: { ...data.context, requesterId: 'other' } } },
		{ first: 'scope.identityId', change: { scope: { ...data.scope, identityId: 'other' } } }
	])('clears both preview drafts when $first changes first', async ({ change }) => {
		const project = {
			id: 'project', name: 'Planning',
			tasks: [{ available: true, id: 'review', projectId: 'project', title: 'Review plan' }]
		} as const;
		const original = { ...data, project };
		const { rerender } = render(Page, { props: { data: original } });
		await fireEvent.input(screen.getByLabelText('Business purpose'), { target: { value: 'Travel' } });
		await fireEvent.change(screen.getByLabelText('NoteSet task'), { target: { value: 'review' } });
		await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: '7.5' } });
		expect(screen.getByLabelText('Business purpose')).toHaveValue('Travel');
		expect(screen.getByLabelText('NoteSet task')).toHaveValue('review');
		expect(screen.getByLabelText('Hours worked')).toHaveValue('7.5');

		await rerender({ data: { ...original, ...change } });
		expect(screen.getByText('Expense claims are unavailable for this company.')).toBeVisible();
		expect(screen.getByText('No project is available.')).toBeVisible();
		expect(screen.queryByText(project.name)).toBeNull();
		expect(screen.queryByLabelText('Business purpose')).toBeNull();
		expect(screen.queryByLabelText('NoteSet task')).toBeNull();
		expect(screen.queryByLabelText('Hours worked')).toBeNull();

		// Even rolling back to the original scope must not restore either draft.
		await rerender({ data: original });
		expect(screen.getByLabelText('Business purpose')).toHaveValue('');
		expect(screen.getByLabelText('NoteSet task')).toHaveValue('');
		expect(screen.getByLabelText('Hours worked')).toHaveValue('');
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each(['scopeKey', 'capabilityKey'] as const)('drops the expense draft when %s rotates for the same member', async key => {
		const { rerender } = render(Page, { props: { data } });
		const purpose = () => screen.getByLabelText('Business purpose');
		await fireEvent.input(purpose(), { target: { value: 'Travel' } });
		await rerender({ data: { ...data, scope: { ...data.scope } } });
		expect(purpose()).toHaveValue('Travel');
		await rerender({ data: {
			...data, scope: { ...data.scope, [key]: 'next' }, payroll: { ...data.payroll, [key]: 'next' }
		} });
		expect(purpose()).toHaveValue('');
		expect(prepare).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId'] as const)('withdraws retained project and task records on a matching %s switch', async key => {
		const task = { available: true, id: 'review', projectId: 'project', title: 'Review plan' } as const;
		const project = { id: 'project', name: 'Planning', tasks: [task] };
		const local = { enabled: true, scope: data.scope, context: data.context, project };
		const { rerender } = render(Page, { props: { data: local } });
		expect(screen.getByText(project.name)).toBeVisible();
		await fireEvent.change(screen.getByLabelText('NoteSet task'), { target: { value: task.id } });
		await fireEvent.input(screen.getByLabelText('Hours worked'), { target: { value: '7.5' } });
		expect(screen.getByLabelText('Hours worked')).toHaveValue('7.5');
		const context = { ...data.context, [key]: '23' };
		const next = { ...local, context, scope: { ...local.scope, companyId: context.companyId } };
		await rerender({ data: next });
		expect(screen.queryByText(project.name)).toBeNull();
		expect(screen.queryByLabelText('Hours worked')).toBeNull();
		await rerender({ data: { ...next, project: { ...project, tasks: [task] } } });
		expect(screen.queryByText(project.name)).toBeNull();
		await rerender({ data: { ...next, project: { ...project, tasks: [{ ...task }] } } });
		expect(screen.getByText(project.name)).toBeVisible();
		expect(screen.getByLabelText('Hours worked')).toHaveValue('');
	});

	it('does not bind tasks added to a retained project while another company is active', async () => {
		const { proxy } = await vi.importActual<{ proxy<T extends object>(value: T): T }>('svelte/internal/client');
		const task = { available: true, id: 'review', projectId: 'project', title: 'Review plan' } as const;
		const project = proxy({ id: 'project', name: 'Planning', tasks: [] as (typeof task)[] });
		const local = { enabled: true, scope: data.scope, context: data.context, project };
		const { rerender } = render(Page, { props: { data: local } });
		expect(screen.getByText(project.name)).toBeVisible();

		const switched = {
			...local, scope: { ...local.scope, companyId: '23' }, context: { ...local.context, companyId: '23' }
		};
		await rerender({ data: switched });
		project.tasks.push(task);
		await tick();
		expect(screen.queryByText(project.name)).toBeNull();

		await rerender({ data: local });
		await fireEvent.change(screen.getByLabelText('NoteSet task'), { target: { value: task.id } });
		expect(screen.getByLabelText('NoteSet task')).toHaveValue(task.id);
		await rerender({ data: { ...switched, project: { ...project, tasks: [task] } } });
		expect(screen.queryByText(project.name)).toBeNull();
	});

	it('leaves a fresh project and unseen task unbound when a later task belongs to another tenant', async () => {
		const task = { available: true, id: 'review', projectId: 'project', title: 'Review plan' } as const;
		const project = { id: 'project', name: 'Planning', tasks: [task] };
		const local = { enabled: true, scope: data.scope, context: data.context, project };
		const { rerender } = render(Page, { props: { data: local } });
		expect(screen.getByText(project.name)).toBeVisible();

		const unseen = { ...task, id: 'draft', title: 'Draft plan' };
		const mixed = { ...project, tasks: [unseen, task] };
		const next = { ...local, context: { ...local.context, tenantId: '23' } };
		await rerender({ data: { ...next, project: mixed } });
		expect(screen.queryByText(project.name)).toBeNull();

		await rerender({ data: { ...local, project: mixed } });
		await fireEvent.change(screen.getByLabelText('NoteSet task'), { target: { value: unseen.id } });
		expect(screen.getByLabelText('NoteSet task')).toHaveValue(unseen.id);
		await rerender({ data: { ...next, project: { ...project, tasks: [unseen] } } });
		expect(screen.queryByText(project.name)).toBeNull();
	});

	it('withholds directory and timesheet data when a grant key cannot be serialized', () => {
		const scope = { ...data.scope };
		Reflect.set(scope, 'scopeKey', 42n);
		render(Page, { props: { data: { ...data, scope, project: { id: 'project', name: 'Planning', tasks: [] } } } });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(screen.getByText('No project is available.')).toBeVisible();
		expect(panel().queryByRole('button')).toBeNull();
		expect(prepare).not.toHaveBeenCalled();
	});

	it('rejects a copied directory in local preview until the new company supplies a fresh key', async () => {
		const snapshot = { scopeKey: 'directory-a', employees: [employee] };
		const local = { enabled: true, context: data.context, snapshot };
		const { rerender } = render(Page, { props: { data: local } });
		expect(directory().getByRole('option', { name: /Toni Lin/ })).toBeInTheDocument();

		const switched = { ...local, context: { ...local.context, companyId: '23' }, snapshot: { ...snapshot } };
		await rerender({ data: switched });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(directory().queryByText(/Toni Lin/)).toBeNull();

		await rerender({ data: {
			...switched, snapshot: { scopeKey: 'directory-b', employees: [{ ...employee, name: 'Kai Hart' }] }
		} });
		expect(directory().getByRole('option', { name: /Kai Hart/ })).toBeInTheDocument();
		expect(directory().queryByText(/Toni Lin/)).toBeNull();
		expect(prepare).not.toHaveBeenCalled();
	});

	it('does not bind unseen employees from a stale directory to the new company', async () => {
		const local = { enabled: true, context: data.context, snapshot: { scopeKey: 'directory-a', employees: [] } };
		const { rerender } = render(Page, { props: { data: local } });
		expect(directory().getByText('There are no employees to display.')).toBeVisible();

		const snapshot = { ...local.snapshot, employees: [employee] };
		const switched = { ...local, context: { ...local.context, companyId: '23' }, snapshot };
		await rerender({ data: switched });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');

		await rerender({ data: { ...local, snapshot } });
		expect(directory().getByRole('option', { name: /Toni Lin/ })).toBeInTheDocument();
		await rerender({ data: { ...switched, snapshot: { ...snapshot, scopeKey: 'directory-b' } } });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(directory().queryByText(/Toni Lin/)).toBeNull();
	});

	it('leaves a fresh directory key and unseen employee unbound when a later row belongs to another company', async () => {
		const local = { enabled: true, context: data.context, snapshot: { scopeKey: 'directory-a', employees: [employee] } };
		const { rerender } = render(Page, { props: { data: local } });
		expect(directory().getByRole('option', { name: /Toni Lin/ })).toBeInTheDocument();

		const unseen = { ...employee, id: 'designer', name: 'Kai Hart' };
		const snapshot = { scopeKey: 'new-directory', employees: [unseen, employee] };
		const next = { ...local, context: { ...local.context, companyId: '23' } };
		await rerender({ data: { ...next, snapshot } });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');

		await rerender({ data: { ...local, snapshot } });
		expect(directory().getByRole('option', { name: /Kai Hart/ })).toBeInTheDocument();
		await rerender({ data: { ...next, snapshot: { scopeKey: 'directory-b', employees: [unseen] } } });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
	});

	it.each(['tenantId', 'companyId'] as const)('rejects retained employees under a fresh directory key after a %s switch', async key => {
		const local = { enabled: true, context: data.context, snapshot: { scopeKey: 'directory-a', employees: [employee] } };
		const { rerender } = render(Page, { props: { data: local } });
		expect(directory().getByRole('option', { name: /Toni Lin/ })).toBeInTheDocument();
		const next = {
			...local, context: { ...data.context, [key]: '23' },
			snapshot: { scopeKey: 'directory-b', employees: [...local.snapshot.employees] }
		};
		await rerender({ data: next });
		expect(directory().getByRole('status')).toHaveTextContent('The directory is unavailable');
		expect(directory().queryByText(/Toni Lin/)).toBeNull();
		await rerender({ data: {
			...next, snapshot: { ...next.snapshot, employees: [{ ...employee, name: 'Kai Hart' }] }
		} });
		expect(directory().getByRole('option', { name: /Kai Hart/ })).toBeInTheDocument();
	});

	it.each(['identityId', 'scopeKey', 'capabilityKey'] as const)(
		'aborts pending payroll and ignores a late receipt when matching %s values change in place',
		async (key) => {
			// Keep each host object stable and make only the rotating field reactive.
			class HostFields {}
			function tracked<T extends object>(fields: T, field: keyof T) {
				const value = new SvelteMap([[field, fields[field]]]);
				return new Proxy(Object.assign(new HostFields(), fields), {
					get(target, prop, receiver) {
						return prop === field ? value.get(field) : Reflect.get(target, prop, receiver);
					},
					set(target, prop, next) {
						if (prop === field) value.set(field, next);
						return Reflect.set(target, prop, next);
					}
				});
			}
			const payroll = tracked(data.payroll, key);
			const scope = tracked(data.scope, key);
			const context = tracked(data.context, 'requesterId');
			const old = Promise.withResolvers<string>();
			prepare.mockReturnValueOnce(old.promise).mockResolvedValueOnce('812');
			render(Page, { props: { data: { ...data, payroll, scope, context } } });
			await fireEvent.click(button());
			const options = prepare.mock.calls[0][1];
			expect(options?.stillCurrent?.()).toBe(true);
			expect(button()).toBeDisabled();

			scope[key] = 'changed';
			payroll[key] = 'changed';
			if (key === 'identityId') context.requesterId = 'changed';
			await tick();
			expect(options?.signal?.aborted).toBe(true);
			expect(options?.stillCurrent?.()).toBe(false);
			expect(button()).toBeEnabled();

			await fireEvent.click(button());
			expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 812');
			old.resolve('711');
			await old.promise;
			await tick();
			expect(panel().getByRole('status')).toHaveTextContent('Payroll run prepared · 812');
			expect(panel().queryByText(/711/)).toBeNull();
		}
	);

	it('drops late failures after a grant change and aborts pending work on disable', async () => {
		const first = Promise.withResolvers<string>();
		const second = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const { container, rerender } = render(Page, { props: { data } });
		await fireEvent.click(button());
		await rerender({ data: { ...data, scope: { ...data.scope, capabilityKey: 'changed' } } });
		expect(prepare.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		expect(panel().queryByRole('button')).toBeNull();
		await rerender({ data });
		await fireEvent.click(button());
		first.reject(new Error('late failure'));
		await tick();
		expect(panel().queryByRole('alert')).toBeNull();
		expect(panel().getByRole('status')).toHaveTextContent('Preparing payroll');
		await rerender({ data: { ...data, enabled: false } });
		expect(prepare.mock.calls[1][1]?.signal?.aborted).toBe(true);
		expect(container.childElementCount).toBe(0);
		second.resolve('713');
		await second.promise;
		await rerender({ data });
		expect(panel().queryByText(/713/)).toBeNull();
		expect(button()).toBeEnabled();
	});

	it('keeps the snapshot local and ignores pending work when the client is withdrawn', async () => {
		const local = { ...data, liveClient: null };
		const { rerender } = render(Page, { props: { data: local } });
		expect(screen.getByText('There are no employees to display.')).toBeVisible();
		expect(screen.getByLabelText('Business purpose')).toBeVisible();
		expect(screen.getByRole('region', { name: 'Project timesheet' })).toBeVisible();
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(prepare).not.toHaveBeenCalled();

		const response = Promise.withResolvers<string>();
		prepare.mockReturnValueOnce(response.promise);
		await rerender({ data });
		await fireEvent.click(button());
		await rerender({ data: local });
		expect(prepare.mock.calls[0][1]?.signal?.aborted).toBe(true);
		response.resolve('714');
		await response.promise;
		await tick();
		expect(screen.queryByRole('region', { name: 'Payroll' })).toBeNull();
		expect(screen.getByText('There are no employees to display.')).toBeVisible();
	});
});
