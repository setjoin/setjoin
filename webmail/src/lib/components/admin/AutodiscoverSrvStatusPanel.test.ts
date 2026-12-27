import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import panelSource from './AutodiscoverSrvStatusPanel.svelte?raw';
import Panel, {
	type AutodiscoverSrvEndpoint, type AutodiscoverSrvStatus
} from './AutodiscoverSrvStatusPanel.svelte';

const endpoint: AutodiscoverSrvEndpoint = {
	target: 'mail.example.org', port: 443, priority: 10, weight: 20, dnsStatus: 'validated'
};
const backup = { ...endpoint, target: 'backup.example.org', priority: 20 };
const status: AutodiscoverSrvStatus = {
	domain: 'example.org', endpoints: [endpoint, backup], pinnedTarget: null
};

function pin() {
	return screen.getByRole('button', { name: /^Pin endpoint .*mail\.example\.org/ });
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Autodiscover SRV discovery', () => {
	it('keeps wrapped actions padded and preserves focus and status dots in forced colors', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(panelSource.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		const button = rules.find((rule): rule is CSSStyleRule =>
			rule instanceof CSSStyleRule && rule.selectorText === '.srv-panel :global(button)');
		expect(button?.style).toMatchObject({
			height: 'auto', whiteSpace: 'normal', paddingBlock: 'var(--space-1)'
		});
		const forced = rules.find((rule): rule is CSSMediaRule =>
			rule instanceof CSSMediaRule && rule.conditionText === '(forced-colors: active)');
		const styles = Array.from(forced?.cssRules ?? []).filter(rule => rule instanceof CSSStyleRule);
		expect(styles.find(rule => rule.selectorText === '.srv-state::before')?.style.border)
			.toBe('1px solid canvastext');
		for (const selector of ['h2:focus', '.srv-panel :global(button:focus-visible)']) {
			const focus = styles.find(rule => rule.selectorText.split(', ').includes(selector));
			expect(focus?.style).toMatchObject({ outline: 'var(--space-0-5) solid Highlight', boxShadow: 'none' });
		}
	});

	it('ranks by priority, descending weight and canonical name, keeping the best duplicate', () => {
		const first = { ...endpoint, target: 'FIRST.example.org.', priority: 0, weight: 0 };
		const high = { ...endpoint, target: 'high.example.org', weight: 65535 };
		const tie = { ...endpoint, target: 'a.example.org' };
		const endpoints = Object.freeze([
			backup, endpoint, high, tie, first, { ...backup, target: 'MAIL.EXAMPLE.ORG.' }
		]);
		render(Panel, { props: { status: { ...status, domain: 'EXAMPLE.ORG.', endpoints } } });
		expect(screen.getByText('_autodiscover._tcp.example.org')).toHaveAttribute('dir', 'auto');
		const list = screen.getByRole('list', { name: 'Endpoints in connection order' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows.map(row => row.querySelector('bdi[dir="auto"]')?.textContent)).toEqual(
			['first', 'high', 'a', 'mail', 'backup'].map(name =>
				'https://' + name + '.example.org:443/autodiscover/autodiscover.xml')
		);
		expect(rows[3]).toHaveTextContent('Priority 10');
		expect(rows[1]).toHaveTextContent('Weight 65535');
		expect(screen.getAllByText('DNS validated')).toHaveLength(5);
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('distinguishes a missing snapshot from an empty answer without offering actions', async () => {
		const view = render(Panel, { props: { status: null, onPin: vi.fn() } });
		expect(screen.getByRole('alert')).toHaveTextContent('DNS status unavailable');
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ status: { ...status, endpoints: [] } });
		expect(screen.getByRole('status')).toHaveTextContent('No Autodiscover SRV records');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withholds the whole answer for invalid ranks, ports, bounds or inconsistent evidence', async () => {
		const view = render(Panel, { props: { status, onPin: vi.fn() } });
		for (const invalid of [
			{ endpoints: [endpoint, { ...backup, port: 80 }] },
			{ endpoints: [{ ...endpoint, port: 8443 }] },
			{ endpoints: [{ ...endpoint, priority: -1 }] },
			{ endpoints: [{ ...endpoint, priority: 65536 }] },
			{ endpoints: [{ ...endpoint, weight: 1.5 }] },
			{ endpoints: [{ ...endpoint, weight: Number.NaN }] },
			{ endpoints: [{ ...endpoint, dnsStatus: 'unknown' }] },
			{ endpoints: [endpoint, { ...endpoint, dnsStatus: 'failed' }] },
			{ endpoints: Array.from({ length: 33 }, () => endpoint) },
			{ endpoints: [null] }, { endpoints: null }, { pinnedTarget: undefined },
			{ pinnedTarget: 'missing.example.org' }, { domain: 'a'.repeat(64) + '.org' }
		]) {
			await view.rerender({ status: { ...status, ...invalid } as AutodiscoverSrvStatus });
			expect(screen.getByRole('alert')).toHaveTextContent('Invalid SRV data');
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
	});

	it('never exposes address answers, malformed hosts, bidi controls or raw diagnostics', async () => {
		const address = '192.0.2.17';
		const extra = { ...endpoint, addresses: [address], diagnostic: 'resolver details' };
		const view = render(Panel, { props: { status: { ...status, endpoints: [extra] }, onPin: vi.fn() } });
		expect(view.container.innerHTML).not.toContain(address);
		expect(view.container.innerHTML).not.toContain(extra.diagnostic);
		for (const target of [
			address, 'host' + address + '.example.org', '[2001:db8::1]', '0xC0000211', 'server.internal',
			'localhost.example.org', 'https://mail.example.org', 'mail.example.org/path',
			'mail\u202e.example.org', 'mail\u2066.example.org', 'mail\u0000.example.org'
		]) {
			await view.rerender({ status: { ...status, endpoints: [backup, { ...endpoint, target }] } });
			expect(view.container.innerHTML).not.toContain(target);
			expect(view.container.innerHTML).not.toMatch(/\p{Bidi_Control}/u);
			expect(view.container.innerHTML).not.toContain('\u0000');
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.getByRole('alert')).toHaveTextContent('Invalid SRV data');
		}
		await view.rerender({ status: { ...status, domain: address } });
		expect(view.container.innerHTML).not.toContain(address);
		expect(screen.queryByRole('list')).toBeNull();
	});

	it.each(['pending', 'failed'] as const)('blocks every pin change while one check is %s', async dnsStatus => {
		const change = vi.fn();
		render(Panel, { props: {
			status: { ...status, pinnedTarget: endpoint.target, endpoints: [endpoint, { ...backup, dnsStatus }] },
			onPin: change, onUnpin: change
		} });
		expect(screen.getByText(dnsStatus === 'pending' ? 'DNS check pending' : 'DNS validation failed')).toBeVisible();
		expect(screen.getByRole('status')).toHaveTextContent('All endpoints must pass');
		const buttons = screen.getAllByRole('button');
		expect(buttons).toHaveLength(2);
		for (const button of buttons) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(change).not.toHaveBeenCalled();
	});
});

describe('Endpoint pinning', () => {
	it.each([
		['pin', 'Change requested'],
		['unpin', 'Change unconfirmed']
	] as const)('keeps the %s result until the first poll after settlement', async (action, message) => {
		const pending = Promise.withResolvers<void>();
		const change = vi.fn(() => pending.promise);
		const initial = { ...status, pinnedTarget: action === 'pin' ? null : endpoint.target };
		const { rerender } = render(Panel, { props: { status: initial, onPin: change, onUnpin: change } });
		const live = screen.getByRole('status');
		await fireEvent.click(action === 'pin' ? pin() : screen.getByRole('button', { name: /^Unpin endpoint/ }));
		await rerender({ status: { domain: 'EXAMPLE.ORG.', endpoints: [], pinnedTarget: null } });
		expect(screen.getByRole('status')).toBe(live);
		expect(live).toHaveTextContent('Updating');
		await rerender({ status: { ...initial, endpoints: [endpoint] } });
		expect(live).toHaveTextContent('Updating');
		expect(screen.getByRole('button')).toBeDisabled();
		if (action === 'pin') pending.resolve();
		else pending.reject(new Error('private diagnostics'));
		expect(await screen.findByText(message, { exact: false })).toBe(live);
		expect(live).not.toHaveTextContent('private diagnostics');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(change).toHaveBeenCalledExactlyOnceWith(endpoint.target);
		await rerender({ status: { ...initial, endpoints: [endpoint] } });
		expect(live).toBeEmptyDOMElement();
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('discards an outstanding result when leaving and returning to a domain', async () => {
		const pending = Promise.withResolvers<void>();
		const { rerender } = render(Panel, { props: { status, onPin: () => pending.promise } });
		await fireEvent.click(pin());
		await rerender({ status: { ...status, domain: 'example.net' } });
		expect(pin()).toBeEnabled();
		await rerender({ status });
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(pin()).toBeEnabled();
	});

	it('sends only the canonical host, prevents duplicate writes and waits for a confirmed pin', async () => {
		let finish!: () => void;
		const onPin = vi.fn(() => new Promise<void>(resolve => { finish = resolve; }));
		const onUnpin = vi.fn();
		const view = render(Panel, { props: {
			status: { ...status, endpoints: [{ ...endpoint, target: 'MAIL.EXAMPLE.ORG.' }, backup] },
			onPin, onUnpin
		} });
		const button = pin();
		button.focus();
		await fireEvent.click(button);
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Updating');
		for (const action of screen.getAllByRole('button')) {
			expect(action).toBeDisabled();
			await fireEvent.click(action);
		}
		expect(onPin.mock.calls).toEqual([[endpoint.target]]);
		finish();
		expect(await screen.findByText(/Change requested/)).toHaveRole('status');
		expect(screen.queryByText('Pinned')).toBeNull();
		expect(pin()).toBeDisabled();

		await view.rerender({ status: { ...status, pinnedTarget: 'MAIL.example.org.' } });
		const unpin = screen.getByRole('button', { name: /^Unpin endpoint .*mail\.example\.org/ });
		expect(screen.getByText('Pinned')).toBeVisible();
		await fireEvent.click(unpin);
		expect(onUnpin.mock.calls).toEqual([[endpoint.target]]);
		expect(screen.getByText('Pinned')).toBeVisible();
		await view.rerender({ status });
		expect(screen.queryByText('Pinned')).toBeNull();
		expect(pin()).toBeEnabled();
	});

	it('hides rejected callback details and ignores late results after replacement', async () => {
		let reject!: (error: Error) => void;
		const onPin = vi.fn(() => new Promise<void>((_, fail) => { reject = fail; }));
		const view = render(Panel, { props: { status, onPin } });
		await fireEvent.click(pin());
		reject(new Error('private diagnostics'));
		expect(await screen.findByText(/Change unconfirmed/)).toHaveRole('status');
		expect(view.container.innerHTML).not.toContain('private diagnostics');
		expect(pin()).toBeDisabled();
		await view.rerender({ status: { ...status } });
		await fireEvent.click(pin());
		await view.rerender({ status: { ...status, endpoints: [endpoint] } });
		expect(pin()).toBeDisabled();
		await fireEvent.click(pin());
		expect(onPin).toHaveBeenCalledTimes(2);
		await view.rerender({ status: null });
		reject(new Error('stale'));
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('DNS status unavailable');
		expect(screen.queryByRole('status')).toBeNull();
	});

	it('moves focus before disabling or removing the focused action and leaves other focus alone', async () => {
		const onPin = vi.fn();
		const view = render(Panel, { props: { status, onPin } });
		const heading = screen.getByRole('heading');
		const focused = pin();
		const beforeBlur: boolean[] = [];
		focused.addEventListener('blur', () => {
			beforeBlur.push(focused.isConnected && !focused.hasAttribute('disabled'));
		});
		focused.focus();
		await view.rerender({ busy: true });
		expect(beforeBlur).toEqual([true]);
		expect(heading).toHaveFocus();
		await view.rerender({ busy: false });
		pin().focus();
		await view.rerender({ status: { ...status, endpoints: [endpoint] } });
		expect(pin()).toHaveFocus();
		await view.rerender({ onPin: undefined });
		expect(beforeBlur).toEqual([true, true]);
		expect(heading).toHaveFocus();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ onPin });
		pin().focus();
		await view.rerender({ status: null });
		expect(heading).toHaveFocus();
		const other = render(Panel, { props: { status, onPin } });
		const outside = within(other.container).getAllByRole('button')[0];
		outside.focus();
		await view.rerender({ status, busy: true });
		expect(outside).toHaveFocus();
	});

	it('updates formal Chinese and German copy in place', async () => {
		const view = render(Panel, { props: { status, onPin: vi.fn() } });
		const region = screen.getByRole('region');
		expect(region).toHaveAttribute('lang', 'en');
		const button = pin();
		button.focus();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(button).toHaveAccessibleName(/^固定端点/);
		expect(screen.getByRole('list')).toHaveAccessibleName('按连接顺序排列的端点');
		expect(button).toHaveFocus();
		await view.rerender({ status: { ...status, endpoints: [{ ...endpoint, dnsStatus: 'failed' }] } });
		expect(screen.getByRole('status')).toHaveTextContent('所有端点均通过 DNS 验证后，您才能更改固定设置。');
		expect(screen.getByText('DNS 验证失败')).toBeVisible();
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(screen.getByRole('status')).toHaveTextContent('Sie können');
		expect(screen.getByText('DNS-Prüfung fehlgeschlagen')).toBeVisible();
		expect(screen.getByRole('button', { name: /^Endpunkt festlegen/ })).toBeDisabled();
		setLocale('zh');
		await view.rerender({ status: { ...status, endpoints: [], pinnedTarget: endpoint.target } });
		expect(screen.getByRole('alert')).toHaveTextContent('请您检查 DNS 记录和已固定的端点。');
	});
});
