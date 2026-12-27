import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import Panel, { type RecoverableItems, type RetentionPolicyTag } from './RetentionHoldPolicyPanel.svelte';

const tags: RetentionPolicyTag[] = [
	{ id: 'a', name: 'Archive', type: 'DPT', action: 'MoveToArchive', retentionDays: 365 },
	{ id: 'b', name: 'Junk', type: 'RPT', action: 'DeleteAndAllowRecovery', retentionDays: 1 },
	{ id: 'c', name: 'Short term', type: 'Personal', action: 'PermanentlyDelete', retentionDays: 30 }
];
const recoverableItems: RecoverableItems = {
	quotaBytes: 8192,
	folderBytes: { Deletions: 1536, Versions: 1024, Purges: 512, DiscoveryHolds: 0 }
};
const holds = { LitigationHold: true, InPlaceHold: false };
const snapshot = { tags, holds, recoverableItems };

function row(name: string) {
	const summary = screen.getByText(name).closest('summary');
	if (!summary) throw new Error(`Missing disclosure for ${name}`);
	return summary;
}

function holdStatus() {
	return within(screen.getByRole('region', { name: 'Mailbox holds' })).getByRole('status');
}

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('MRM retention policy tags', () => {
	it.each([
		{ reason: 'non-array', value: { length: 0 } },
		{ reason: 'missing row', value: [tags[0], null] },
		{ reason: 'blank ID', value: [{ ...tags[0], id: ' ' }] },
		{ reason: 'duplicate ID', value: [tags[0], { ...tags[1], id: tags[0].id }] },
		{ reason: 'unknown type', value: [tags[0], { ...tags[1], type: 'Other' }] },
		{ reason: 'unknown action', value: [tags[0], { ...tags[1], action: 'Other' }] },
		{ reason: 'wrong enum on disabled tag', value: [{ ...tags[0], action: 'DPT', retentionDays: null }] }
	])('withdraws the tag list and announces unavailable for $reason', async ({ value }) => {
		const { rerender } = render(Panel, { props: snapshot });
		const region = screen.getByRole('region', { name: 'MRM retention policy tags' });
		await rerender({ tags: value as unknown as RetentionPolicyTag[] });
		expect(within(region).getByRole('status')).toHaveTextContent('Data unavailable');
		expect(region.querySelector('details')).toBeNull();
		expect(holdStatus()).toHaveTextContent('Permanent deletion is blocked');
		expect(screen.getByRole('meter', { name: 'Shared quota' })).toBeVisible();
	});

	it('pairs each scope with its configured action and period, including disabled tags', async () => {
		const view = render(Panel, { props: snapshot });
		expect(row('Archive')).toHaveTextContent('DPT Archive Move to archive 365 days');
		expect(row('Junk')).toHaveTextContent('RPT Junk Delete and allow recovery 1 day');
		expect(row('Short term')).toHaveTextContent('Personal Short term Permanently delete 30 days');
		await fireEvent.click(row('Short term'));
		expect(screen.getByText(/takes precedence/)).toBeVisible();

		const tag = { ...tags[0], action: 'MarkAsPastRetentionLimit' as const };
		await view.rerender({ tags: [tag] });
		expect(row('Archive')).toHaveTextContent('Mark as past retention limit');
		expect(screen.queryByText('Short term')).toBeNull();
		await view.rerender({ tags: [{ ...tag, retentionDays: null }] });
		expect(row('Archive')).toHaveTextContent('Disabled');
		expect(row('Archive')).not.toHaveTextContent(/365|Mark as/);
		await view.rerender({ tags: [{ ...tag, retentionDays: 0 }] });
		expect(row('Archive')).toHaveTextContent('Data unavailable');
		await view.rerender({ tags: [] });
		expect(screen.getByText('No retention tags assigned.')).toBeVisible();
	});

	it.each([
		['Archive', 'Junk', 'Short term'],
		['Deletions', 'Versions', 'DiscoveryHolds']
	])('keeps arrow and boundary keys within the group starting at %s', async (first, second, last) => {
		render(Panel, { props: snapshot });
		row(first).focus();
		expect(row(first)).toHaveFocus();
		await fireEvent.keyDown(row(first), { key: 'ArrowDown' });
		expect(row(second)).toHaveFocus();
		await fireEvent.keyDown(row(second), { key: 'ArrowUp' });
		expect(row(first)).toHaveFocus();
		await fireEvent.keyDown(row(first), { key: 'End' });
		expect(row(last)).toHaveFocus();
		await fireEvent.keyDown(row(last), { key: 'ArrowDown' });
		expect(row(last)).toHaveFocus();
		await fireEvent.keyDown(row(last), { key: 'Home' });
		expect(row(first)).toHaveFocus();
		expect(await fireEvent.keyDown(row(first), { key: 'Tab' })).toBe(true);
		expect(await fireEvent.keyDown(row(first), { key: 'Enter' })).toBe(true);
	});
});

describe('Mailbox holds', () => {
	it.each([[true, false], [false, true], [true, true], [false, false]])(
		'shows a lock only on active holds (litigation %s, in-place %s)', (litigation, inPlace) => {
			render(Panel, { props: { ...snapshot, holds: { LitigationHold: litigation, InPlaceHold: inPlace } } });
			const badges = within(holdStatus()).getAllByRole('listitem');
			expect(badges).toHaveLength(2);
			for (const [index, active] of [litigation, inPlace].entries()) {
				expect(badges[index]).toHaveTextContent(index === 0 ? 'Litigation hold' : 'In-Place Hold');
				expect(badges[index]).toHaveTextContent(active ? 'Active' : 'Inactive');
				expect(Boolean(badges[index].querySelector('svg[aria-hidden="true"]'))).toBe(active);
			}
			expect(holdStatus().textContent?.includes('Permanent deletion is blocked')).toBe(litigation || inPlace);
		}
	);

	it('distinguishes missing data from inactive holds and withdraws stale mailbox details', async () => {
		const view = render(Panel, { props: snapshot });
		await view.rerender({ holds: { InPlaceHold: true } });
		expect(holdStatus()).toHaveTextContent('Unknown');
		expect(holdStatus()).toHaveTextContent('Permanent deletion is blocked');
		await view.rerender({ holds: null, tags: null, recoverableItems: null });
		expect(within(holdStatus()).getAllByText('Unknown')).toHaveLength(2);
		expect(holdStatus()).not.toHaveTextContent(/Inactive|blocked/);
		expect(screen.queryByText('Archive')).toBeNull();
		expect(screen.queryByText('No retention tags assigned.')).toBeNull();
		expect(screen.queryByRole('meter')).toBeNull();
		expect(row('Versions')).toHaveTextContent('Data unavailable');
	});
});

describe('Recoverable Items', () => {
	it('uses the shared limit for the sum and all four subfolder meters', async () => {
		render(Panel, { props: snapshot });
		const meter = screen.getByRole('meter', { name: 'Shared quota' });
		expect(meter).toHaveAttribute('value', '3072');
		expect(meter).toHaveAttribute('max', '8192');
		expect(meter).toHaveAttribute('aria-valuetext', '3 KiB / 8 KiB');
		expect(screen.getByText('37.5%')).toBeVisible();
		for (const [folder, bytes] of Object.entries(recoverableItems.folderBytes)) {
			await fireEvent.click(row(folder));
			const part = screen.getByRole('meter', { name: `${folder} · Share of quota` });
			expect(part).toBeVisible();
			expect(part).toHaveAttribute('value', String(bytes));
			expect(part).toHaveAttribute('max', '8192');
		}
		expect(row('DiscoveryHolds')).toHaveTextContent('0 B');
	});

	it('keeps actual usage visible when the meter reaches its maximum', async () => {
		const view = render(Panel, { props: { recoverableItems: { ...recoverableItems, quotaBytes: 3072 } } });
		expect(screen.getByText('Quota reached')).toBeVisible();
		await view.rerender({ recoverableItems: { ...recoverableItems, quotaBytes: 1024 } });
		expect(screen.getByText('Quota exceeded')).toBeVisible();
		expect(screen.getByText('300%')).toBeVisible();
		const meter = screen.getByRole('meter', { name: 'Shared quota' });
		expect(meter).toHaveAttribute('aria-valuetext', '3 KiB / 1 KiB');
		expect(meter).toHaveAttribute('value', '1024');
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
		'withholds the meter for invalid quota %s', (quotaBytes) => {
			render(Panel, { props: { recoverableItems: { ...recoverableItems, quotaBytes } } });
			expect(screen.queryByRole('meter')).toBeNull();
			expect(row('Versions')).toHaveTextContent('1 KiB');
		}
	);

	it.each([-1, NaN, Number.MAX_SAFE_INTEGER])('never presents a partial or unsafe sum for %s', (Purges) => {
		const folderBytes = { ...recoverableItems.folderBytes, Purges };
		render(Panel, { props: { recoverableItems: { ...recoverableItems, folderBytes } } });
		expect(screen.queryByRole('meter')).toBeNull();
		expect(screen.getByRole('region', { name: 'Recoverable Items' })).toHaveTextContent('Data unavailable');
	});
});

it('switches language and number formatting in place without losing focus', async () => {
	render(Panel, { props: snapshot });
	const focused = row('Deletions');
	focused.focus();
	setLocale('de');
	await tick();
	expect(screen.getByRole('heading', { name: 'MRM-Aufbewahrungstags' })).toBeVisible();
	expect(screen.getByText(/endgültige Löschen blockiert/)).toBeVisible();
	expect(row('Junk')).toHaveTextContent('1 Tag');
	expect(row('Löschungen')).toHaveTextContent('1,5 KiB');
	expect(focused).toHaveFocus();
	setLocale('zh');
	await tick();
	expect(screen.getByRole('heading', { name: '可恢复的项目' })).toBeVisible();
	expect(screen.getByText(/禁止永久删除/)).toBeVisible();
	expect(row('Archive')).toHaveTextContent(/移至存档.*365\s*天/);
	expect(row('已删除项目')).toHaveTextContent('1.5 KiB');
	expect(focused).toHaveFocus();
});
