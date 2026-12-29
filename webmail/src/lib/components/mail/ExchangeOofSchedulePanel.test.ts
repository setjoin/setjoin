import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import ExchangeOofSchedulePanel, { type ExchangeOofSettings } from './ExchangeOofSchedulePanel.svelte';
import panelSource from './ExchangeOofSchedulePanel.svelte?raw';

const off: ExchangeOofSettings = {
	state: 'Disabled', startUtc: null, endUtc: null,
	internalReply: '', externalAudience: 'None', externalReply: ''
};
const enabled: ExchangeOofSettings = {
	...off, state: 'Enabled', internalReply: 'Ask my team.',
	externalAudience: 'Known', externalReply: 'I am away.'
};
const scheduled: ExchangeOofSettings = {
	...enabled, state: 'Scheduled',
	startUtc: '2028-02-29T13:15:10Z', endUtc: '2028-03-01T13:15:10Z'
};

function mountPanel(settings: ExchangeOofSettings | null) {
	const onChange = vi.fn<(change: ExchangeOofSettings) => Promise<void>>().mockResolvedValue(undefined);
	return { ...render(ExchangeOofSchedulePanel, { settings, onChange }), onChange };
}

const mode = () => screen.getByRole('combobox', { name: 'When to send replies' });
const audience = () => screen.getByRole('combobox', { name: 'Reply to people outside my organization' });
const internal = () => screen.getByRole('textbox', { name: 'Reply to people inside my organization' });
const external = () => screen.getByRole('textbox', { name: 'Reply to external senders' });
const start = () => screen.getByLabelText('Start (UTC)');
const end = () => screen.getByLabelText('End (UTC)');
const save = () => screen.getByRole('button', { name: 'Save' });
const select = (control: HTMLElement, value: string) => fireEvent.change(control, { target: { value } });
const input = (control: HTMLElement, value: string) => fireEvent.input(control, { target: { value } });

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ExchangeOofSchedulePanel', () => {
	it('wraps the save label, sizes all touch controls and keeps ordinary borders out of forced colors', () => {
		mountPanel(scheduled);
		expect(screen.getByRole('form')).toHaveClass('oof-form');
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.oof-form :global(button)');
		expect(button?.style.height).toBe('auto');
		expect(button?.style.minHeight).toBe('var(--control-height)');
		expect(button?.style.whiteSpace).toBe('normal');
		function styles(query: string) {
			const media = rules.find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === query);
			return Array.from(media?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		}
		const controls = (state = '') => `.oof-form :global(:is(input, select, textarea, button)${state})`;
		const touch = styles('(pointer: coarse), (max-width: 767px)').find(rule => rule.selectorText === controls());
		expect(touch?.style.minWidth).toBe('var(--touch-target-min)');
		expect(touch?.style.minHeight).toBe('var(--touch-target-min)');
		const normal = styles('(forced-colors: none)');
		expect(normal.some(rule => rule.style.borderColor === 'var(--border-hover)')).toBe(true);
		const forced = styles('(forced-colors: active)');
		expect(forced.some(rule => rule.style.borderColor === 'buttonborder')).toBe(true);
		const focus = forced.find(rule => rule.selectorText === controls(':focus-visible'));
		expect(focus?.style.outlineColor).toBe('highlight');
		expect(focus?.style.borderColor).toBe('highlight');
		const disabled = forced.find(rule => rule.selectorText === controls(':disabled'));
		expect(disabled?.style.color).toBe('graytext');
		expect(disabled?.style.borderColor).toBe('graytext');
	});

	it('removes the entire editor when settings become unavailable and forgets the draft', async () => {
		const { rerender, onChange } = mountPanel(enabled);
		await input(internal(), 'Unsaved');
		await rerender({ settings: null, onChange });
		expect(screen.getByRole('status')).toHaveTextContent('Automatic reply settings are unavailable.');
		expect(screen.queryByRole('form')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ settings: enabled, onChange });
		expect(internal()).toHaveValue(enabled.internalReply);
		expect(save()).toBeDisabled();
		expect(onChange).not.toHaveBeenCalled();
	});

	it.each([
		{ state: 'Unknown' }, { externalAudience: 'Everyone' }, { internalReply: null },
		{ externalReply: '界'.repeat(21846) }, { startUtc: null }, { endUtc: null },
		{ startUtc: null, endUtc: null }, { startUtc: '2027-02-29T00:00:00Z' },
		{ startUtc: '0000-01-01T00:00:00Z' }, { startUtc: '2028-02-28T24:00:00Z' },
		{ startUtc: '2028-02-29T09:00:00' }, { startUtc: '2028-02-29T09:00:00+01:00' },
		{ startUtc: '2028-02-29T09:00:00.1234567890Z' },
		{ endUtc: '2028-02-29T13:15:10.000Z' }, { endUtc: '2028-02-29T13:15:09Z' }
	])('blocks malformed snapshot %# without substituting defaults', invalid => {
		const { onChange } = mountPanel({ ...scheduled, ...invalid } as ExchangeOofSettings);
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('form')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
	});

	it('requires write access and a callback, even for direct submit events', async () => {
		const { rerender } = render(ExchangeOofSchedulePanel, { settings: scheduled });
		expect(screen.getByRole('status')).toHaveTextContent(/cannot change/);
		expect(mode()).toBeDisabled();
		expect(screen.queryByRole('button')).toBeNull();
		const onChange = vi.fn();
		await rerender({ settings: scheduled, readOnly: true, onChange });
		for (const control of [mode(), start(), end(), internal(), external(), audience()]) {
			expect(control).toBeDisabled();
		}
		await fireEvent.submit(screen.getByRole('form'));
		expect(onChange).not.toHaveBeenCalled();
	});

	it('uses formal Chinese for the read-only notice', () => {
		setLocale('zh');
		render(ExchangeOofSchedulePanel, { settings: enabled, readOnly: true });
		expect(screen.getByRole('status')).toHaveTextContent('您只能查看这些设置，无法更改。');
	});

	it('discards unsaved changes when edit access is revoked', async () => {
		const { onChange, rerender } = mountPanel(enabled);
		await select(audience(), 'All');
		await input(external(), 'Unsaved public reply');
		await rerender({ settings: enabled, onChange, readOnly: true });
		expect(audience()).toHaveValue('Known');
		expect(external()).toHaveValue(enabled.externalReply);
		await rerender({ settings: enabled, onChange, readOnly: false });
		expect(save()).toBeDisabled();
		await fireEvent.submit(screen.getByRole('form'));
		expect(onChange).not.toHaveBeenCalled();
	});

	it('enables internal replies only on explicit save and renders reply content as text', async () => {
		const { onChange, container } = mountPanel(off);
		expect(mode()).toHaveValue('Disabled');
		expect(screen.queryByRole('textbox')).toBeNull();
		await select(mode(), 'Enabled');
		expect(audience()).toHaveValue('None');
		await input(internal(), '   ');
		expect(internal()).toHaveAccessibleDescription('Enter a reply.');
		expect(save()).toBeDisabled();
		const message = 'Out of office\n<strong>Ask the team.</strong>';
		await input(internal(), message);
		expect(container.querySelector('strong')).toBeNull();
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ ...off, state: 'Enabled', internalReply: message });
		expect(screen.getByRole('status')).toHaveTextContent('Automatic replies saved');
		expect(save()).toBeDisabled();
		expect(off.internalReply).toBe('');
	});

	it('validates both UTC fields and strict ordering before emitting UTC seconds', async () => {
		const { onChange } = mountPanel(enabled);
		await select(mode(), 'Scheduled');
		expect(start()).toBeRequired();
		expect(end()).toBeRequired();
		expect(start()).toHaveAccessibleDescription(/valid date and time in UTC/);
		expect(save()).toBeDisabled();
		await input(start(), '2028-02-29T23:59');
		expect(save()).toBeDisabled();
		for (const value of ['2028-02-29T23:58', '2028-02-29T23:59']) {
			await input(end(), value);
			expect(end()).toHaveAttribute('aria-invalid', 'true');
			expect(end()).toHaveAccessibleDescription('Choose an end time after the start time.');
			expect(save()).toBeDisabled();
			await fireEvent.submit(screen.getByRole('form'));
		}
		expect(onChange).not.toHaveBeenCalled();
		await input(end(), '2028-03-01T00:00:05');
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({
			...enabled, state: 'Scheduled', startUtc: '2028-02-29T23:59:00Z', endUtc: '2028-03-01T00:00:05Z'
		});
	});

	it('keeps sub-millisecond precision when only the message changes', async () => {
		const exact = {
			...scheduled, startUtc: '2028-02-29T13:15:10.000000001Z', endUtc: '2028-02-29T13:15:10.000000002Z'
		};
		const { onChange } = mountPanel(exact);
		expect(start()).toHaveAccessibleDescription(exact.startUtc);
		expect(end()).toHaveAccessibleDescription(exact.endUtc);
		await input(internal(), 'New internal reply');
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ ...exact, internalReply: 'New internal reply' });
	});

	it.each(['Known', 'All'] as const)('requires a separate reply for %s', async externalAudience => {
		const initial = { ...enabled, externalAudience: 'None' as const, externalReply: '' };
		const { onChange } = mountPanel(initial);
		await select(audience(), externalAudience);
		expect(external()).toHaveValue('');
		await input(external(), '\n ');
		expect(external()).toHaveAccessibleDescription('Enter a reply.');
		expect(save()).toBeDisabled();
		await input(external(), '  ' + initial.internalReply);
		expect(external()).toHaveAccessibleDescription('Write a separate reply for external senders.');
		await fireEvent.submit(screen.getByRole('form'));
		expect(onChange).not.toHaveBeenCalled();
		await input(external(), 'Public reply');
		expect(internal()).toHaveValue(initial.internalReply);
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ ...initial, externalAudience, externalReply: 'Public reply' });
	});

	it('requires a fresh external opt-in after loading or selecting Off', async () => {
		mountPanel({ ...enabled, state: 'Disabled' });
		await select(mode(), 'Enabled');
		expect(audience()).toHaveValue('None');
		await select(audience(), 'All');
		expect(external()).toHaveValue('');
		await input(external(), 'Public reply');
		await select(mode(), 'Disabled');
		await select(mode(), 'Enabled');
		expect(audience()).toHaveValue('None');
		expect(screen.queryByLabelText('Reply to external senders')).toBeNull();
	});

	it('offers a safe correction for an active audience with no external template', async () => {
		const { onChange } = mountPanel({ ...enabled, externalReply: '' });
		expect(audience()).toHaveValue('None');
		expect(screen.getByRole('status')).toHaveTextContent(/External replies are currently enabled/);
		expect(onChange).not.toHaveBeenCalled();
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ ...enabled, externalAudience: 'None', externalReply: '' });
		expect(screen.queryByText(/External replies are currently enabled/)).toBeNull();
	});

	it('omits inactive dates and never sends hidden draft text', async () => {
		const { onChange } = mountPanel(scheduled);
		await input(external(), 'Do not send');
		await select(audience(), 'None');
		expect(screen.queryByLabelText('Reply to external senders')).toBeNull();
		await select(mode(), 'Enabled');
		expect(screen.queryByLabelText('Start (UTC)')).toBeNull();
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({ ...enabled, externalAudience: 'None', externalReply: '' });
		await select(mode(), 'Disabled');
		await fireEvent.click(save());
		expect(onChange).toHaveBeenLastCalledWith(off);
	});

	it('allows switching off even with invalid drafts and does not revive them after save', async () => {
		const { onChange } = mountPanel(scheduled);
		await input(end(), '');
		await select(audience(), 'All');
		await input(external(), '');
		expect(save()).toBeDisabled();
		await select(mode(), 'Disabled');
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith(off);
		await select(mode(), 'Scheduled');
		expect(start()).toHaveValue('');
		expect(audience()).toHaveValue('None');
		expect(internal()).toHaveValue('');
		expect(save()).toBeDisabled();
	});

	it('bounds each reply independently by UTF-8 bytes', async () => {
		const { onChange } = mountPanel(enabled);
		const prefix = '界'.repeat(21845);
		for (const [field, limit] of [[internal(), prefix + 'a'], [external(), prefix + 'b']] as const) {
			expect(field).toHaveAttribute('maxlength', '65536');
			await input(field, limit + 'a');
			expect(field).toHaveAccessibleDescription(/64 KiB/);
			expect(save()).toBeDisabled();
			await input(field, limit);
			expect(save()).toBeEnabled();
		}
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledExactlyOnceWith({
			...enabled, internalReply: prefix + 'a', externalReply: prefix + 'b'
		});
	});

	it('blocks duplicate submissions and allows retry after a safe localized error', async () => {
		const { onChange } = mountPanel(enabled);
		const pending = Promise.withResolvers<void>();
		onChange.mockReturnValueOnce(pending.promise);
		await input(internal(), 'Keep this draft');
		const form = screen.getByRole('form');
		await fireEvent.submit(form);
		expect(form).toHaveAttribute('aria-busy', 'true');
		expect(internal()).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled();
		await fireEvent.submit(form);
		expect(onChange).toHaveBeenCalledTimes(1);
		pending.reject(new Error('private failure details'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not save your automatic replies. Try again.');
		expect(screen.queryByText(/private failure/)).toBeNull();
		expect(internal()).toHaveValue('Keep this draft');
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('does not restore an external audience withdrawn in place while editing', async () => {
		const settings = { ...enabled };
		const { onChange, rerender } = mountPanel(settings);
		await input(internal(), 'New internal reply');
		settings.externalAudience = 'None';
		settings.externalReply = '';
		await fireEvent.click(save());
		expect(onChange).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
		expect(screen.queryByRole('form')).toBeNull();
		await rerender({ settings: { ...settings } });
		expect(audience()).toHaveValue('None');
		expect(save()).toBeDisabled();
	});

	it('retires the original snapshot after the host confirms a change in place', async () => {
		const settings: ExchangeOofSettings = { ...enabled, externalAudience: 'None', externalReply: '' };
		const original = { ...settings };
		const { onChange } = mountPanel(settings);
		onChange.mockImplementationOnce(async change => { Object.assign(settings, change); });
		await select(audience(), 'Known');
		await input(external(), enabled.externalReply);
		await fireEvent.click(save());
		expect(settings).toEqual(enabled);
		await input(internal(), 'New internal reply');
		Object.assign(settings, original);
		await fireEvent.click(save());
		expect(onChange).toHaveBeenCalledOnce();
		expect(screen.getByRole('status')).toHaveTextContent(/unavailable/);
	});

	it('keeps edits and the pending save when only the write callback changes', async () => {
		const { onChange, rerender } = mountPanel(enabled);
		const pending = Promise.withResolvers<void>();
		const saveDraft = vi.fn<(change: ExchangeOofSettings) => Promise<void>>(() => pending.promise);
		await input(internal(), 'Keep this draft');
		await rerender({ onChange: saveDraft });
		expect(internal()).toHaveValue('Keep this draft');
		await fireEvent.click(save());
		expect(saveDraft).toHaveBeenCalledExactlyOnceWith({ ...enabled, internalReply: 'Keep this draft' });
		await rerender({ onChange });
		expect(internal()).toBeDisabled();
		expect(internal()).toHaveValue('Keep this draft');
		await fireEvent.submit(screen.getByRole('form'));
		expect(onChange).not.toHaveBeenCalled();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(internal()).toBeEnabled();
		expect(save()).toBeDisabled();
	});

	it('isolates a replacement snapshot from a late callback failure', async () => {
		const { onChange, rerender } = mountPanel(enabled);
		const pending = Promise.withResolvers<void>();
		onChange.mockReturnValueOnce(pending.promise);
		await input(internal(), 'Previous draft');
		await fireEvent.click(save());
		await rerender({ settings: scheduled, onChange });
		expect(internal()).toHaveValue(scheduled.internalReply);
		expect(mode()).toBeEnabled();
		pending.reject(new Error('Previous failure'));
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(save()).toBeDisabled();
	});

	it('keeps labels unique across instances and preserves a draft through live locale changes', async () => {
		mountPanel(scheduled);
		mountPanel(scheduled);
		const [first, second] = screen.getAllByRole('form');
		const field = within(second).getByLabelText('Reply to external senders');
		await input(field, 'My draft');
		expect(within(first).getByLabelText('Reply to external senders')).toHaveValue(enabled.externalReply);
		setLocale('zh');
		await tick();
		expect(within(second).getByLabelText('回复外部发件人')).toHaveValue('My draft');
		expect(within(second).getByLabelText('开始时间 (UTC)')).toBeRequired();
		expect(within(second).getByRole('button', { name: '保存' })).toBeEnabled();
		setLocale('de');
		await tick();
		expect(within(second).getByLabelText('Antwort an externe Absender')).toHaveValue('My draft');
		expect(within(second).getByLabelText('Beginn (UTC)')).toBeRequired();
		expect(within(second).getByRole('button', { name: 'Speichern' })).toBeEnabled();
	});
});
