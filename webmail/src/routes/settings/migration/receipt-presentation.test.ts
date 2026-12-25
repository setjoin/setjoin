import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/svelte/svelte5';
import { renderAsUser, resetStores } from '$lib/test-utils';
import type { LatestReceipt } from './latestReceipt';
import type { Action } from './migrationChoices';
import MigrationReceipt from './MigrationReceipt.svelte';

type Receipt = Exclude<LatestReceipt, { status: 'none' }>;

function makeReceipt(
	status: Receipt['status'],
	sources: Receipt['sources'],
	progress: Receipt['progress'],
	id = '42',
): Receipt {
	return { projection: 'latest', status, id, sources, progress };
}

const connectorCases: Array<[string, Receipt['sources'], RegExp]> = [
	['connector-only source', ['ews', 'm365'], /^connector$/i],
	['unknown source', [], /^connector$/i],
];

const fetchMock = vi.fn();

async function mount(receipt: Receipt, disabled = false) {
	const onControl = vi.fn((_action: Action) => {});
	const onAnother = vi.fn(() => {});
	const onRefresh = vi.fn(() => {});
	await renderAsUser(
		MigrationReceipt,
		{ receipt, disabled, onControl, onAnother, onRefresh },
		{ isAdmin: false, userId: 71, accountType: 'member' },
	);
	return { onControl, onAnother, onRefresh };
}

function category(name: RegExp): HTMLElement {
	const heading = screen.getByRole('heading', { name });
	const group = heading.parentElement;
	if (!group) throw new Error('Missing receipt category');
	return group;
}

beforeEach(() => {
	resetStores();
	fetchMock.mockReset();
	vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
	expect(document.body.textContent ?? '').not.toMatch(/%|items_done|items_failed|ics\.imported|vcf\.skipped|error_log/);
	expect(fetchMock).not.toHaveBeenCalled();
	vi.unstubAllGlobals();
});

describe('MigrationReceipt presentation', () => {
	it('groups counts by heading and contains them in each category', async () => {
		await mount(
			makeReceipt('completed', ['imap', 'ics', 'vcf'], {
				connector: { imported: 2, items_done: 5, items_failed: 3 },
				ics: { imported: 4, skipped: 2 },
				vcf: { imported: 6, skipped: 0 },
			}),
		);
		const mail = category(/^mail$/i);
		expect(mail).toHaveTextContent(/imported\s+2/i);
		expect(mail).toHaveTextContent(/processed\s+5/i);
		expect(mail).toHaveTextContent(/failed\s+3/i);
		expect(mail).toHaveTextContent(/skip.*unknown/i);
		const calendar = category(/^calendar$/i);
		expect(calendar).toHaveTextContent(/imported\s+4/i);
		expect(calendar).toHaveTextContent(/skipped\s+2/i);
		const contacts = category(/^contacts$/i);
		expect(contacts).toHaveTextContent(/imported\s+6/i);
		expect(contacts).toHaveTextContent(/skipped\s+0/i);
	});

	it('shows calendar counts alone without mail aggregation', async () => {
		await mount(makeReceipt('completed', ['ics'], { ics: { imported: 8, skipped: 2 } }));
		const calendar = category(/^calendar$/i);
		expect(calendar).toHaveTextContent(/imported\s+8/i);
		expect(calendar).toHaveTextContent(/skipped\s+2/i);
		expect(screen.queryByRole('heading', { name: /^mail$/i })).toBeNull();
		expect(screen.queryByText(/mail\s+imported/i)).toBeNull();
	});

	it('marks absent counters unknown without inventing mail counts', async () => {
		await mount(makeReceipt('importing', ['imap', 'ics'], { ics: { imported: 8 } }));
		const mail = category(/^mail$/i);
		expect(mail).toHaveTextContent(/unknown/i);
		expect(mail).not.toHaveTextContent(/imported\s+8/i);
		const calendar = category(/^calendar$/i);
		expect(calendar).toHaveTextContent(/imported\s+8/i);
		expect(calendar).toHaveTextContent(/unknown/i);
		expect(calendar).not.toHaveTextContent(/skipped\s+0/i);
	});

	it.each(connectorCases)('keeps %s counts out of mail', async (_label, sources, heading) => {
		await mount(
			makeReceipt('importing', sources, {
				connector: { imported: 7, items_done: 9, items_failed: 2 },
			}),
		);
		expect(screen.queryByRole('heading', { name: /^mail$/i })).toBeNull();
		const group = category(heading);
		expect(group).toHaveTextContent(/reported imported\s+7/i);
		expect(group).toHaveTextContent(/processed\s+9/i);
		expect(group).toHaveTextContent(/failed\s+2/i);
		expect(group).toHaveTextContent(/split.*unknown/i);
		expect(group).toHaveTextContent(/skip.*unknown/i);
	});

	it('offers resume, cancel and refresh when paused', async () => {
		const callbacks = await mount(makeReceipt('paused', ['ics'], { ics: { imported: 4, skipped: 2 } }));
		expect(screen.queryByRole('button', { name: /^pause migration$/i })).toBeNull();
		expect(screen.queryByRole('button', { name: /^start another migration$/i })).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: /^resume migration$/i }));
		await fireEvent.click(screen.getByRole('button', { name: /^cancel migration$/i }));
		await fireEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
		expect(callbacks.onControl).toHaveBeenNthCalledWith(1, 'resume');
		expect(callbacks.onControl).toHaveBeenNthCalledWith(2, 'cancel');
		expect(callbacks.onRefresh).toHaveBeenCalledTimes(1);
		expect(callbacks.onAnother).not.toHaveBeenCalled();
	});

	it.each(['completed', 'failed', 'cancelled'] as const)(
		'offers only another read for terminal %s',
		async (status) => {
			const callbacks = await mount(makeReceipt(status, ['ics'], { ics: { imported: 4, skipped: 2 } }));
			expect(screen.queryByRole('button', { name: /^pause migration$/i })).toBeNull();
			expect(screen.queryByRole('button', { name: /^resume migration$/i })).toBeNull();
			expect(screen.queryByRole('button', { name: /^cancel migration$/i })).toBeNull();
			await fireEvent.click(screen.getByRole('button', { name: /^start another migration$/i }));
			expect(callbacks.onAnother).toHaveBeenCalledTimes(1);
			expect(callbacks.onControl).not.toHaveBeenCalled();
		},
	);

	it('disables controls and ignores disabled clicks', async () => {
		const callbacks = await mount(
			makeReceipt('paused', ['ics'], { ics: { imported: 4, skipped: 2 } }),
			true,
		);
		const controls = [
			screen.getByRole('button', { name: /^resume migration$/i }),
			screen.getByRole('button', { name: /^cancel migration$/i }),
			screen.getByRole('button', { name: /^refresh$/i }),
		];
		for (const control of controls) {
			expect(control).toBeDisabled();
			await fireEvent.click(control);
		}
		expect(callbacks.onControl).not.toHaveBeenCalled();
		expect(callbacks.onRefresh).not.toHaveBeenCalled();
	});

	it('renders supported mail-only connector counts under mail', async () => {
		await mount(
			makeReceipt('importing', ['imap'], {
				connector: { imported: 2, items_done: 5, items_failed: 3 },
			}),
		);
		const mail = category(/^mail$/i);
		expect(mail).toHaveTextContent(/imported\s+2/i);
		expect(mail).toHaveTextContent(/skip.*unknown/i);
		expect(mail).toHaveTextContent(/processed\s+5/i);
		expect(mail).toHaveTextContent(/failed\s+3/i);
		expect(screen.queryByRole('heading', { name: /^connector$/i })).toBeNull();
	});

	it('keeps missing connector fields unknown under mail', async () => {
		await mount(makeReceipt('importing', ['imap'], { connector: { imported: 3 } }));
		const mail = category(/^mail$/i);
		expect(mail).toHaveTextContent(/imported\s+3/i);
		expect(mail).toHaveTextContent(/skip.*unknown/i);
		expect(mail).toHaveTextContent(/processed.*unknown/i);
		expect(mail).toHaveTextContent(/failed.*unknown/i);
	});

	it('shows connector-only counts without an empty category list', async () => {
		await mount(
			makeReceipt('importing', ['ews'], {
				connector: { imported: 7, items_done: 9, items_failed: 2 },
			}),
		);
		expect(screen.queryByRole('heading', { name: /^mail$/i })).toBeNull();
		expect(screen.getAllByRole('list')).toHaveLength(1);
		const connector = category(/^connector$/i);
		expect(connector).toHaveTextContent(/reported imported\s+7/i);
		expect(connector).toHaveTextContent(/processed\s+9/i);
		expect(connector).toHaveTextContent(/failed\s+2/i);
		expect(connector).toHaveTextContent(/split.*unknown/i);
		expect(connector).toHaveTextContent(/skip.*unknown/i);
	});

	it('shows unknown connector counters without an empty category list when counters are absent', async () => {
		await mount(makeReceipt('importing', ['m365'], {}));
		expect(screen.queryByRole('heading', { name: /^mail$/i })).toBeNull();
		expect(screen.getAllByRole('list')).toHaveLength(1);
		const connector = category(/^connector$/i);
		expect(connector).toHaveTextContent(/reported.*unknown/i);
		expect(connector).toHaveTextContent(/processed.*unknown/i);
		expect(connector).toHaveTextContent(/failed.*unknown/i);
		expect(connector).toHaveTextContent(/skip.*unknown/i);
	});

	it('reports unavailable sources and counts without an empty category list', async () => {
		await mount(makeReceipt('importing', [], {}));
		expect(screen.getByText(/^source unavailable$/i)).toBeVisible();
		expect(screen.getByText(/^item counts unavailable$/i)).toBeVisible();
		expect(screen.queryByRole('heading', { name: /^(mail|calendar|contacts|connector)$/i })).toBeNull();
		expect(screen.queryAllByRole('list')).toHaveLength(0);
	});
});
