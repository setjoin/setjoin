import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, {
	type AddressBookPolicy, type MailboxQuota, type ReceiveConnector
} from './ExchangeAbpReceivePanel.svelte';

const policy: AddressBookPolicy = {
	id: 'north', name: 'North division', gal: 'North GAL', oab: 'Offline North',
	roomList: 'North rooms', addressLists: ['North staff', 'North partners']
};
const connector: ReceiveConnector = {
	name: 'Frontend', bindings: ['0.0.0.0:25', '[2001:db8::1]:587'],
	maxMessageSizeMiB: 25, maxRecipients: 1500, authMechanisms: ['Tls', 'Integrated']
};
const quota: MailboxQuota = {
	issueWarningMiB: 1024, prohibitSendMiB: 2048, prohibitSendReceiveMiB: 3072
};
const snapshot = {
	assignedAbpId: policy.id, policies: [policy], connectors: [connector], quota
};

function region(name: string) {
	return within(screen.getByRole('region', { name }));
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('Address book segmentation', () => {
	it('shows only the assigned segment and withdraws every detail when the assignment changes', async () => {
		const other = { ...policy, id: 'south', name: 'South division', gal: 'South GAL' };
		const view = render(Panel, { props: { ...snapshot, policies: [other, policy] } });
		const abp = region('Address book policy (ABP)');
		const details = [policy.name, policy.gal, policy.oab, policy.roomList, ...policy.addressLists];
		for (const value of details) expect(abp.getByText(value)).toBeVisible();
		expect(screen.queryByText(/South/)).toBeNull();
		expect(screen.queryByRole('alert')).toBeNull();

		await view.rerender({ assignedAbpId: null });
		expect(abp.getByRole('alert')).toHaveTextContent('No ABP assigned');
		for (const value of details) expect(screen.queryByText(value)).toBeNull();
		expect(screen.getByText(connector.name)).toBeVisible();
		expect(screen.getByText('1,024 MiB')).toBeVisible();

		await view.rerender({ assignedAbpId: other.id });
		expect(abp.getByText(other.gal)).toBeVisible();
		expect(abp.queryByText(policy.gal)).toBeNull();
		expect(abp.queryByRole('alert')).toBeNull();
	});

	it('never falls back to the first policy, including during a refresh', async () => {
		const view = render(Panel, { props: snapshot });
		for (const policies of [
			[], [{ ...policy, id: 'NORTH' }], [policy, { ...policy, gal: 'Conflicting GAL' }],
			[{ ...policy, gal: ' ' }], [{ ...policy, oab: '' }], [{ ...policy, roomList: '' }],
			[{ ...policy, addressLists: [] }], [{ ...policy, addressLists: ['North staff', ' '] }]
		]) {
			await view.rerender({ policies });
			expect(screen.getByRole('alert')).toHaveTextContent('Directory details are hidden');
			expect(screen.queryByText(/North|Conflicting/)).toBeNull();
		}
		await view.rerender({ assignedAbpId: ' ', policies: [{ ...policy, id: ' ' }] });
		expect(screen.getByRole('alert')).toHaveTextContent('No ABP assigned');
		expect(screen.queryByText(policy.gal)).toBeNull();
	});

	it('explicitly reports unavailable data without inventing defaults', () => {
		render(Panel);
		expect(region('Address book policy (ABP)').getByRole('alert')).toHaveTextContent('No ABP assigned');
		expect(region('Receive connectors').getByRole('status')).toHaveTextContent('No receive connector data');
		expect(region('Mailbox quota').getByRole('alert')).toHaveTextContent('unavailable');
		expect(screen.queryByRole('definition')).toBeNull();
	});
});

describe('Receive connectors', () => {
	it('keeps native disclosures independent and focusable with IPv4 and IPv6 bindings', async () => {
		const second = { ...connector, name: 'Submission', bindings: ['[::]:65535'], maxRecipients: 50 };
		render(Panel, { props: { ...snapshot, connectors: [connector, second] } });
		const section = region('Receive connectors');
		for (const value of [...connector.bindings, ...connector.authMechanisms, '25 MiB', '1,500']) {
			expect(section.getAllByText(value)[0]).toBeVisible();
		}
		expect(section.queryByText('Check connector settings')).toBeNull();
		const summary = section.getByText(connector.name).closest('summary')!;
		summary.focus();
		expect(summary).toHaveFocus();
		await fireEvent.click(summary);
		expect(section.getByText(connector.bindings[0])).not.toBeVisible();
		expect(section.getByText(second.bindings[0])).toBeVisible();
		expect(section.getByText('50')).toBeVisible();
		expect(summary).toHaveFocus();
	});

	it.each([
		'host:25', '256.0.0.1:25', '1.2.3:25', '127.0.0.1:0', '127.0.0.1:00025',
		'[::]:0587', '[::]:65536', '[:::]:25', '::1:25'
	])(
		'flags malformed binding %s even alongside a valid endpoint', (binding) => {
			const bad = { ...connector, bindings: [connector.bindings[0], binding] };
			render(Panel, { props: { ...snapshot, connectors: [bad] } });
			expect(screen.getByText('Check connector settings')).toBeVisible();
			expect(screen.getByText(binding).closest('li')).toHaveTextContent('Invalid or missing');
			const valid = screen.getByText(connector.bindings[0]);
			expect(valid).toBeVisible();
			expect(valid.closest('li')).not.toHaveTextContent('Invalid or missing');
		}
	);

	it('flags missing settings and invalid numeric limits without affecting other connectors', () => {
		const bad = { ...connector, name: 'Relay', bindings: [], authMechanisms: [' '],
			maxRecipients: 0.5, maxMessageSizeMiB: -1 };
		render(Panel, { props: { ...snapshot, connectors: [bad, connector] } });
		expect(screen.getAllByText('Invalid or missing')).toHaveLength(4);
		expect(screen.getByText('Check connector settings').parentElement).toHaveTextContent('Relay');
		expect(screen.getByText('1,500')).toBeVisible();
	});
});

describe('Mailbox quota', () => {
	it('checks both adjacent limits, retains the reported values and accepts coincident limits', async () => {
		const view = render(Panel, { props: snapshot });
		const section = region('Mailbox quota');
		for (const value of ['1,024 MiB', '2,048 MiB', '3,072 MiB']) expect(section.getByText(value)).toBeVisible();
		for (const prohibitSendMiB of [900, 4000]) {
			await view.rerender({ quota: { ...quota, prohibitSendMiB } });
			expect(section.getByRole('alert')).toHaveTextContent('must not exceed');
			expect(section.getByText('Prohibit sending').nextElementSibling).toHaveTextContent(
				prohibitSendMiB === 900 ? '900 MiB' : '4,000 MiB'
			);
		}
		await view.rerender({ quota: { ...quota, prohibitSendMiB: 1024 } });
		expect(section.queryByRole('alert')).toBeNull();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'rejects %s instead of rounding or defaulting it', (issueWarningMiB) => {
			render(Panel, { props: { ...snapshot, quota: { ...quota, issueWarningMiB } } });
			expect(screen.getByRole('alert')).toHaveTextContent('positive whole number');
			expect(screen.getByText('Issue warning').nextElementSibling).toHaveTextContent('Invalid or missing');
		}
	);
});

it('updates labels, warnings and number grouping in place when the locale changes', async () => {
	render(Panel, { props: { ...snapshot, assignedAbpId: null } });
	const summary = screen.getByText(connector.name).closest('summary')!;
	summary.focus();
	setLocale('de');
	await tick();
	expect(region('Adressbuchrichtlinie (ABP)').getByRole('alert')).toHaveTextContent('Keine ABP zugewiesen');
	expect(region('Empfangsconnectors').getByText('1.500')).toBeVisible();
	expect(region('Postfachkontingent').getByText('1.024 MiB')).toBeVisible();
	setLocale('zh');
	await tick();
	expect(region('地址簿策略 (ABP)').getByRole('alert')).toHaveTextContent('未分配 ABP');
	expect(region('接收连接器').getByText('1,500')).toBeVisible();
	expect(region('邮箱配额').getByText('1,024 MiB')).toBeVisible();
	expect(summary).toHaveFocus();
});
