import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, {
	type HybridBatch,
	type HybridPlan,
	type MxCutoverRequest,
	type StartBatchRequest
} from './ExchangeHybridCoexistencePanel.svelte';
import source from './ExchangeHybridCoexistencePanel.svelte?raw';

const plan: HybridPlan = {
	domain: 'mail.example.org', revision: 7, mxFlipAfter: 1, mxTarget: 'exchange',
	mailFlow: 'healthy', freeBusy: 'healthy'
};
const pilot: HybridBatch = { id: 'p', name: 'Pilot', wave: 1, mailboxCount: 12, phase: 'completed' };
const staff: HybridBatch = { id: 's', name: 'Staff', wave: 2, mailboxCount: 1400, phase: 'ready' };
const batches = [pilot, staff];

function setup(changes: Partial<HybridPlan> = {}, rows: readonly HybridBatch[] | null = batches) {
	const onStartBatch = vi.fn<(request: StartBatchRequest) => Promise<void>>().mockResolvedValue(undefined);
	const onMxCutover = vi.fn<(request: MxCutoverRequest) => Promise<void>>().mockResolvedValue(undefined);
	const view = render(Panel, { props: { batches: rows, plan: { ...plan, ...changes }, onStartBatch, onMxCutover } });
	return { ...view, onStartBatch, onMxCutover };
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

function review() {
	return button('Review MX cutover');
}

async function typeDomain(value = plan.domain) {
	await fireEvent.input(screen.getByRole('textbox'), { target: { value } });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Hybrid migration readiness', () => {
	it('distinguishes unavailable and empty batches and hides stale evidence and actions', async () => {
		const { rerender } = setup({}, null);
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText(plan.domain)).toBeNull();
		await rerender({ batches: [] });
		expect(screen.getByRole('status')).toHaveTextContent('No migration batches');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('shows ordered waves, isolated names, localized counts and a separate health result for each bridge', () => {
		setup({ freeBusy: 'degraded' }, [pilot, { ...staff, name: '\u202eSta\u0000ff\u2069\u0085<team>' }]);
		const list = within(screen.getByRole('list', { name: 'Migration waves' }));
		const rows = list.getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(/Wave 1.*Pilot.*12.*Completed/);
		expect(rows[1]).toHaveTextContent(/Wave 2.*Staff<team>.*1,400.*Ready/);
		expect(list.getByText('Staff<team>', { selector: 'bdi' })).toHaveAttribute('dir', 'auto');
		expect(screen.getByText(plan.domain, { selector: 'bdi' })).toHaveAttribute('dir', 'auto');
		expect(screen.getByText('Mail flow').parentElement).toHaveTextContent('Healthy');
		expect(screen.getByText('Free/busy bridge').parentElement).toHaveTextContent('Degraded');
	});

	it('keeps the status dot visible when forced colors suppress its background', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const forced = Array.from(sheet.cssRules).find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const dot = Array.from(forced?.cssRules ?? []).find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.indicator::before');
		expect(dot?.style.border).toBe('1px solid canvastext');
	});

	it('requires a valid plan and explicit action callbacks', async () => {
		const { rerender } = render(Panel, { props: { batches, plan } });
		expect(review()).toBeDisabled();
		expect(screen.queryByRole('button', { name: /Start wave/ })).toBeNull();
		await rerender({ plan: null, onMxCutover: vi.fn() });
		expect(review()).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('missing or inconsistent');
	});

	it.each(['mailFlow', 'freeBusy'] as const)('fails closed for unhealthy or absent %s evidence', async (key) => {
		const { rerender, onMxCutover, onStartBatch } = setup();
		for (const value of ['degraded', 'down', 'unknown', undefined, 'unexpected']) {
			const unhealthy = { ...plan, [key]: value };
			await rerender({ plan: unhealthy });
			expect(review()).toBeDisabled();
			await fireEvent.click(review());
			expect(screen.queryByRole('dialog')).toBeNull();
			await rerender({ plan: { ...unhealthy, mxFlipAfter: 2 } });
			expect(button('Start wave 2')).toBeDisabled();
			await fireEvent.click(button('Start wave 2'));
		}
		expect(onMxCutover).not.toHaveBeenCalled();
		expect(onStartBatch).not.toHaveBeenCalled();
	});

	it('rejects malformed batches, duplicated IDs, gaps and out-of-order progress', async () => {
		const { rerender } = setup();
		for (const rows of [
			[staff], [pilot, { ...staff, id: pilot.id }], [{ ...pilot, id: 'x\u200f' }],
			[pilot, { ...staff, id: 'a\u2028b' }], [pilot, { ...staff, id: 'a\u2029b' }],
			[{ ...pilot, name: '\u202e ' }], [{ ...pilot, mailboxCount: 0 }], [{ ...pilot, mailboxCount: 1.5 }],
			[{ ...pilot, mailboxCount: NaN }], [pilot, { ...staff, mailboxCount: 50_000 }],
			[{ ...pilot, phase: 'planned' as const }, { ...staff, phase: 'completed' as const }],
			[{ ...pilot, phase: 'ready' as const }, { ...staff, phase: 'migrating' as const }],
			new Array<HybridBatch>(1), new Array<HybridBatch>(1001)
		]) {
			await rerender({ batches: rows });
			expect(screen.getByRole('status')).toHaveTextContent('Check the batch order');
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('rejects invalid checkpoints and inconsistent placement on either side of the boundary', async () => {
		const { rerender } = setup();
		for (const change of [
			{ domain: 'bad\u202e.example' }, { domain: 'a..example' }, { revision: -1 },
			{ revision: Number.MAX_SAFE_INTEGER + 1 }, { mxFlipAfter: -1 }, { mxFlipAfter: 0 },
			{ mxFlipAfter: 1.2 }, { mxFlipAfter: 3 }, { mxFlipAfter: 2, mxTarget: 'setjoin' as const }
		]) {
			await rerender({ plan: { ...plan, ...change } });
			expect(review()).toBeDisabled();
			expect(button('Start wave 2')).toBeDisabled();
		}
		await rerender({ plan, batches: [pilot, { ...staff, phase: 'migrating' }] });
		expect(review()).toBeDisabled();
	});

	it('starts only the next ready wave once and waits for authoritative progress', async () => {
		const { onStartBatch, rerender } = setup({ mxFlipAfter: 2 });
		expect(review()).toBeDisabled();
		const start = button('Start wave 2');
		start.focus();
		start.click();
		start.click();
		await tick();
		expect(onStartBatch).toHaveBeenCalledExactlyOnceWith({
			domain: plan.domain, revision: 7, wave: 2, batchId: 's'
		});
		expect(start).toBeDisabled();
		expect(screen.getByRole('status')).toHaveFocus();
		expect(review()).toBeDisabled();
		await rerender({ batches: [pilot, { ...staff, phase: 'completed' }] });
		expect(review()).toBeDisabled();
		await rerender({ plan: { ...plan, revision: 8, mxFlipAfter: 2 } });
		expect(review()).toBeEnabled();
	});

	it.each(['planned', 'migrating', 'blocked'] as const)('does not skip a %s wave', (phase) => {
		setup({ mxFlipAfter: 2 }, [{ ...pilot, phase }, staff]);
		expect(button('Start wave 1')).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Start wave 2' })).toBeNull();
		expect(review()).toBeDisabled();
	});

	it('resumes waves only after Setjoin is the confirmed MX target', async () => {
		const { rerender } = setup();
		expect(button('Start wave 2')).toBeDisabled();
		expect(review()).toBeEnabled();
		await rerender({ plan: { ...plan, mxTarget: 'setjoin' } });
		expect(review()).toBeDisabled();
		expect(button('Start wave 2')).toBeEnabled();
	});

	it('supports a cutover scheduled before the first wave without treating an empty plan as ready', async () => {
		const { rerender } = setup({ mxFlipAfter: 0 }, [{ ...pilot, phase: 'ready' }]);
		expect(screen.getByText(/before the first wave/)).toBeInTheDocument();
		expect(review()).toBeEnabled();
		expect(button('Start wave 1')).toBeDisabled();
		await rerender({ batches: [] });
		expect(screen.queryByRole('button')).toBeNull();
	});
});

describe('Focus during live updates outside the dialog', () => {
	it.each([
		['Start wave 2', 2, { batches: null }],
		['Start wave 2', 2, { onStartBatch: undefined }],
		['Review MX cutover', 1, { batches: [] }],
		['Review MX cutover', 1, { batches: [staff] }]
	] as const)('moves focus to status when %s disappears (boundary %i, update %o)', async (name, mxFlipAfter, update) => {
		const { rerender } = setup({ mxFlipAfter });
		const action = button(name);
		action.focus();
		expect(action).toHaveFocus();
		await rerender(update);
		expect(action).not.toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveFocus();
	});

	it.each([
		['Start wave 2', 2, { plan: { ...plan, mxFlipAfter: 2, mailFlow: 'degraded' } }],
		['Start wave 2', 2, { plan }],
		['Review MX cutover', 1, { plan: { ...plan, freeBusy: 'down' } }],
		['Review MX cutover', 1, { plan: { ...plan, mxTarget: 'setjoin' } }],
		['Review MX cutover', 1, { onMxCutover: undefined }]
	] as const)('moves focus to status when %s becomes disabled (boundary %i, update %o)', async (name, mxFlipAfter, update) => {
		const { rerender } = setup({ mxFlipAfter });
		const action = button(name);
		action.focus();
		expect(action).toHaveFocus();
		await rerender(update);
		expect(action).toBeDisabled();
		expect(screen.getByRole('status')).toHaveFocus();
	});

	it('leaves focus on an enabled action when its sibling disappears', async () => {
		const { rerender } = setup();
		review().focus();
		await rerender({ batches: [pilot] });
		expect(review()).toHaveFocus();
	});

	it('leaves focus in another panel when this panel loses its actions', async () => {
		const { rerender } = setup();
		const other = setup();
		const opener = within(other.container).getByRole('button', { name: 'Review MX cutover' });
		opener.focus();
		await rerender({ batches: null });
		expect(opener).toHaveFocus();
	});
});

describe('Irreversible MX cutover', () => {
	it('requires the exact reviewed domain and suppresses duplicate requests through a poll', async () => {
		const { onMxCutover, rerender } = setup();
		let resolve!: () => void;
		onMxCutover.mockReturnValueOnce(new Promise<void>(done => { resolve = done; }));
		await fireEvent.click(review());
		const dialog = screen.getByRole('dialog', { name: 'Confirm MX cutover' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('irreversible');
		const confirm = within(dialog).getByRole('button', { name: 'Confirm MX cutover' });
		expect(confirm).toBeDisabled();
		await typeDomain('other.example.org');
		expect(confirm).toBeDisabled();
		await fireEvent.click(confirm);
		expect(onMxCutover).not.toHaveBeenCalled();
		await typeDomain();
		confirm.click();
		confirm.click();
		await tick();
		expect(onMxCutover).toHaveBeenCalledExactlyOnceWith({ domain: plan.domain, revision: 7, mxFlipAfter: 1 });
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('status')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Submitting');
		await rerender({ batches: [...batches], plan: { ...plan, revision: 8 } });
		expect(review()).toBeDisabled();
		resolve();
		expect(await screen.findByText(/Request submitted/)).toBeInTheDocument();
		expect(review()).toBeDisabled();
		expect(button('Start wave 2')).toBeDisabled();
		await rerender({ plan: { ...plan, revision: 9, mxTarget: 'setjoin' } });
		expect(button('Start wave 2')).toBeEnabled();
	});

	it('rejects delayed wave and MX actions before the first local request', async () => {
		const switched = { ...plan, mxTarget: 'setjoin' as const };
		const { rerender, onStartBatch, onMxCutover } = setup(
			{ ...switched, revision: 9 }, [pilot, { ...staff, phase: 'migrating' }]
		);
		await rerender({ plan: { ...plan, domain: 'other.example.org' }, batches });
		expect(review()).toBeEnabled();

		await rerender({ plan: { ...switched, domain: plan.domain.toUpperCase(), revision: 8 } });
		const start = button('Start wave 2');
		expect(start).toBeDisabled();
		await fireEvent.click(start);
		expect(onStartBatch).not.toHaveBeenCalled();
		await rerender({ plan });
		expect(review()).toBeDisabled();
		await fireEvent.click(review());
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onMxCutover).not.toHaveBeenCalled();

		await rerender({ plan: { ...switched, revision: 10 } });
		expect(button('Start wave 2')).toBeEnabled();
	});

	it('retires older MX and wave actions when a newer plan arrives without batches', async () => {
		const { rerender, onStartBatch, onMxCutover } = setup();
		const switched = { ...plan, mxTarget: 'setjoin' as const, revision: 9 };
		await rerender({ plan: switched, batches: null });
		expect(screen.queryByRole('button')).toBeNull();

		await rerender({ plan, batches });
		expect(review()).toBeDisabled();
		await fireEvent.click(review());
		expect(screen.queryByRole('dialog')).toBeNull();
		await rerender({ plan: { ...switched, revision: 8 } });
		const start = button('Start wave 2');
		expect(start).toBeDisabled();
		await fireEvent.click(start);
		expect(onStartBatch).not.toHaveBeenCalled();
		expect(onMxCutover).not.toHaveBeenCalled();

		await rerender({ plan: switched });
		expect(start).toBeEnabled();
	});

	it('does not restart a migrating wave from a delayed post-cutover revision', async () => {
		const { onMxCutover, onStartBatch, rerender } = setup();
		let resolve!: () => void;
		onMxCutover.mockReturnValueOnce(new Promise<void>(done => { resolve = done; }));
		await fireEvent.click(review());
		await typeDomain();
		await fireEvent.click(button('Confirm MX cutover'));
		const switched = { ...plan, mxTarget: 'setjoin' as const };
		const migrating = [pilot, { ...staff, phase: 'migrating' as const }];
		await rerender({ plan: { ...switched, revision: 9 }, batches: migrating });
		await rerender({ plan: { ...plan, domain: 'other.example.org' }, batches });
		resolve();
		await tick();
		expect(review()).toBeEnabled();

		await rerender({ plan: { ...switched, revision: 8 } });
		expect(button('Start wave 2')).toBeDisabled();
		await rerender({ plan: { ...switched, revision: 10 } });
		expect(button('Start wave 2')).toBeEnabled();
		await rerender({ plan: { ...switched, revision: 11 }, batches: migrating });
		await rerender({ plan: { ...switched, revision: 10 }, batches });
		const start = button('Start wave 2');
		expect(start).toBeDisabled();
		await fireEvent.click(start);
		expect(onStartBatch).not.toHaveBeenCalled();
		await rerender({ plan: { ...switched, revision: 12 } });
		expect(button('Start wave 2')).toBeEnabled();
	});

	it('restores the opener on Escape and cancel and forgets the typed domain', async () => {
		const { onMxCutover } = setup();
		await fireEvent.click(review());
		await typeDomain();
		await fireEvent.keyDown(screen.getByRole('textbox'), { key: 'Escape' });
		expect(review()).toHaveFocus();
		await fireEvent.click(review());
		expect(screen.getByRole('textbox')).toHaveValue('');
		await fireEvent.click(button('Cancel'));
		expect(review()).toHaveFocus();
		expect(onMxCutover).not.toHaveBeenCalled();
	});

	it('withdraws stale confirmations and preserves focus even when the opener disappears', async () => {
		const { onMxCutover, rerender } = setup({ revision: plan.revision - 1 });
		for (const update of [
			{ plan }, { plan: { ...plan, domain: 'other.example.org' } },
			{ plan: { ...plan, mailFlow: 'down' as const } }, { onMxCutover: undefined },
			{ batches: [pilot, { ...staff, mailboxCount: 500 }] }, { batches: null }
		]) {
			await fireEvent.click(review());
			await typeDomain();
			await rerender(update);
			expect(screen.queryByRole('dialog')).toBeNull();
			const opener = screen.queryByRole('button', { name: 'Review MX cutover' });
			expect(opener?.matches(':enabled') ? opener : screen.getByRole('status')).toHaveFocus();
			await rerender({ plan, batches, onMxCutover });
			expect(screen.queryByRole('dialog')).toBeNull();
		}
		expect(onMxCutover).not.toHaveBeenCalled();
	});

	it('does not leak rejected request details or retry an uncertain write', async () => {
		const { onMxCutover, rerender } = setup();
		let reject!: (reason: Error) => void;
		onMxCutover.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(review());
		await typeDomain();
		await fireEvent.click(button('Confirm MX cutover'));
		await rerender({ plan: { ...plan, revision: 8 } });
		reject(new Error('private detail'));
		expect(await screen.findByText(/Request unconfirmed/)).toHaveFocus();
		expect(screen.queryByText(/private detail/)).toBeNull();
		await rerender({ plan: { ...plan, revision: 8 } });
		expect(review()).toBeDisabled();
		await rerender({ plan: { ...plan, revision: 9 } });
		expect(review()).toBeEnabled();
		expect(onMxCutover).toHaveBeenCalledTimes(1);
	});

	it('requires a newer revision after a pending MX poll with unavailable batches and a failed request', async () => {
		const { onMxCutover, rerender } = setup();
		let reject!: () => void;
		onMxCutover.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(review());
		await typeDomain();
		await fireEvent.click(button('Confirm MX cutover'));
		await rerender({ plan: { ...plan, revision: 8 }, batches: null });
		reject();
		await tick();

		await rerender({ batches });
		expect(screen.getByRole('status')).toHaveTextContent('Request unconfirmed');
		expect(review()).toBeDisabled();
		await rerender({ plan: { ...plan, revision: 9 } });
		expect(review()).toBeEnabled();
		expect(onMxCutover).toHaveBeenCalledTimes(1);
	});

	it('keeps a late failure out of another domain and does not take focus back', async () => {
		const { onStartBatch, rerender } = setup({ mxFlipAfter: 2 });
		let reject!: () => void;
		onStartBatch.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(button('Start wave 2'));
		await rerender({ plan: { ...plan, domain: 'other.example.org' } });
		review().focus();
		reject();
		await tick();
		expect(review()).toHaveFocus();
		expect(review()).toBeEnabled();
		expect(screen.getByRole('status')).toHaveTextContent('Review the domain');
	});

	it('keeps pending and submitted waves isolated across domain switches and DNS casing', async () => {
		const first = { ...plan, mxFlipAfter: 2 };
		const second = { ...first, domain: 'other.example.org' };
		const { onStartBatch, rerender } = setup(first);
		let resolve!: () => void;
		onStartBatch.mockReturnValueOnce(new Promise<void>((done) => { resolve = done; }));
		const start = button('Start wave 2');
		await fireEvent.click(start);
		await rerender({ plan: { ...first, domain: first.domain.toUpperCase() } });
		expect(start).toBeDisabled();
		await rerender({ plan: second });
		expect(start).toBeEnabled();
		await fireEvent.click(start);
		await rerender({ plan: first });
		expect(screen.getByRole('status')).toHaveTextContent('Submitting');
		expect(start).toBeDisabled();
		resolve();
		expect(await screen.findByText(/Request submitted/)).toBeInTheDocument();
		await rerender({ plan: { ...second, revision: 8 } });
		expect(start).toBeDisabled();
		expect(onStartBatch).toHaveBeenCalledTimes(2);
	});

	it('requires a revision newer than every poll seen before a failure on another domain', async () => {
		const { onMxCutover, rerender } = setup();
		let reject!: () => void;
		onMxCutover.mockReturnValueOnce(new Promise<void>((_, fail) => { reject = fail; }));
		await fireEvent.click(review());
		await typeDomain();
		await fireEvent.click(button('Confirm MX cutover'));
		await rerender({ plan: { ...plan, revision: 9 } });
		await rerender({ plan: { ...plan, domain: 'other.example.org' } });
		reject();
		await tick();
		expect(review()).toBeEnabled();
		for (const revision of [9, 8, 6]) {
			await rerender({ plan: { ...plan, revision } });
			expect(screen.getByRole('status')).toHaveTextContent('Request unconfirmed');
			expect(review()).toBeDisabled();
		}
		await rerender({ plan: { ...plan, revision: 10 } });
		expect(review()).toBeEnabled();
		expect(onMxCutover).toHaveBeenCalledTimes(1);
	});

	it('switches an open review and the wave list between formal Chinese and German', async () => {
		setup();
		await fireEvent.click(review());
		setLocale('zh');
		await tick();
		expect(screen.getByRole('dialog', { name: '确认切换 MX' })).toHaveTextContent(/您.*不可撤销/);
		expect(screen.getByRole('list', { name: '迁移批次' })).toHaveTextContent('已就绪');
		setLocale('de');
		await tick();
		expect(screen.getByRole('dialog', { name: 'MX-Umschaltung bestätigen' })).toHaveTextContent(/Sie.*unumkehrbar/);
		expect(screen.getByRole('list', { name: 'Migrationswellen' })).toHaveTextContent('1.400');
	});
});
