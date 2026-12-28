import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import ArchiveSearch from './ArchiveSearch.svelte';
import { pageSize, searchMailbox, type SearchScope, type SearchSession } from './archiveSearch';
import { copy } from './copy';

const owner = { userId: 'member', accountId: 'work', primaryMailboxId: 'main', generation: 1 };

function mailbox(scope: SearchScope, subject: string, label: string) {
	const source = {
		...owner, scope, mailboxId: scope === 'primary' ? 'main' : 'vault',
		retentionId: 'policy-id', revision: 'v1', canRead: true, canRestore: false
	};
	const row = {
		...source, id: 'same-id', subject, text: 'Project update', receivedOn: '2025-04-01',
		held: false, redacted: false
	};
	return {
		source,
		batch: {
			...source, rows: [row],
			retentionTags: new Map([[row.id, { label, canRead: true }]])
		}
	};
}

const primary = mailbox('primary', 'Current plan', 'One year');
const archive = mailbox('online-archive', 'Earlier plan', 'Seven years');
const session = { ...owner, mailboxes: { primary, 'online-archive': archive } } satisfies SearchSession;
const many = {
	...session,
	mailboxes: {
		...session.mailboxes,
		primary: {
			...primary,
			batch: {
				...primary.batch,
				rows: Array.from({ length: pageSize + 1 }, (_, index) => ({
					...primary.batch.rows[0], id: String(index).padStart(2, '0'), subject: 'Plan ' + index
				}))
			}
		}
	}
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('searchMailbox', () => {
	it('matches only readable mail from the selected snapshot before projecting tags or counts', () => {
		const row = archive.batch.rows[0];
		const rows = [
			row, primary.batch.rows[0], { ...row, id: 'held', held: true },
			{ ...row, id: 'hidden', redacted: true }, { ...row, id: 'denied', canRead: false },
			{ ...row, id: 'foreign', accountId: 'other' }, { ...row, id: 'stale', retentionId: 'old' }
		];
		const data = {
			...owner, mailboxes: { 'online-archive': { ...archive, batch: { ...archive.batch, rows } } }
		};
		expect(searchMailbox(data, 'online-archive', ' UPDATE ')).toEqual({
			total: 1, nextCursor: null,
			hits: [{
				id: row.id, subject: row.subject, receivedOn: row.receivedOn,
				snippet: row.text, retentionTag: 'Seven years'
			}]
		});
		expect(searchMailbox(data, 'primary', 'plan')).toBeNull();
		expect(searchMailbox(data, 'online-archive', 'Seven years')).toBeNull();
	});

	it('does not disclose missing, stale, cross-scope or unreadable data', () => {
		for (const unavailable of [
			{ ...archive, source: null },
			{ ...archive, batch: null },
			{ ...archive, source: { ...archive.source, canRead: false } },
			{ ...archive, source: { ...archive.source, scope: 'storage-tier' as const } },
			{ ...archive, batch: { ...archive.batch, revision: 'v0' } },
			{ ...archive, batch: { ...archive.batch, generation: 0 } },
			{ ...archive, batch: { ...archive.batch, rows: [] } },
			primary
		]) {
			const data = { ...owner, mailboxes: { primary, 'online-archive': unavailable } };
			expect(searchMailbox(data, 'online-archive', 'plan')).toBeNull();
		}
		expect(searchMailbox(null, 'primary', 'plan')).toBeNull();
		expect(searchMailbox(session, 'primary', '   ')).toBeNull();
	});

	it('omits unavailable and malformed tag labels without hiding a readable message', () => {
		for (const tag of [
			{ label: 'Confidential', canRead: false },
			{ label: '   ', canRead: true },
			{ label: 'A\u202eB', canRead: true },
			{ label: 'a'.repeat(257), canRead: true }
		]) {
			const batch = { ...primary.batch, retentionTags: new Map([['same-id', tag]]) };
			const data = { ...owner, mailboxes: { primary: { ...primary, batch } } };
			expect(searchMailbox(data, 'primary', 'plan')?.hits[0]).toMatchObject({
				subject: 'Current plan', retentionTag: null
			});
		}
	});
});

const query = () => screen.getByRole('searchbox');
const scope = () => screen.getByRole('combobox');
const status = () => screen.getByRole('status');
const search = (value: string) => fireEvent.input(query(), { target: { value } });
const select = (value: SearchScope) => fireEvent.change(scope(), { target: { value } });

describe('ArchiveSearch', () => {
	it('keeps the query but replaces messages and retention tags when changing scope', async () => {
		const { container } = render(ArchiveSearch, { session });
		expect(scope()).toHaveAccessibleName('Search in');
		expect(scope()).toHaveValue('primary');
		expect(query()).toHaveAccessibleName('Subject or message text');
		expect(query()).toHaveAttribute('aria-describedby', status().id);
		expect(status()).toBeEmptyDOMElement();
		await search('plan');
		expect(screen.getByText('Current plan')).toBeVisible();
		expect(screen.getByText('One year')).toBeVisible();
		await select('online-archive');
		expect(query()).toHaveValue('plan');
		expect(screen.getByText('Earlier plan')).toBeVisible();
		expect(screen.getByText('Seven years')).toBeVisible();
		expect(container).not.toHaveTextContent(/Current plan|One year|policy-id|same-id/);
		await search('');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByText('Retention tag')).toBeNull();
	});

	it('uses one empty state and the same choices for no matches, revocation and absent discovery', async () => {
		const { rerender } = render(ArchiveSearch, { session });
		await select('online-archive');
		await search('current');
		expect(status()).toHaveTextContent(copy.en.empty);
		await search('plan');
		expect(screen.getByText('Seven years')).toBeVisible();
		const revoked = { ...archive, source: { ...archive.source, canRead: false } };
		for (const mailboxes of [{ primary, 'online-archive': revoked }, { primary }]) {
			await rerender({ session: { ...owner, mailboxes } });
			expect(status().textContent?.trim()).toBe(copy.en.empty);
			expect(screen.getAllByRole('option')).toHaveLength(2);
			expect(scope()).toHaveValue('online-archive');
			expect(screen.queryByRole('list')).toBeNull();
			expect(screen.queryByText('Seven years')).toBeNull();
			expect(screen.queryByRole('navigation')).toBeNull();
		}
	});

	it('resets pagination on filtering and clears the query on an identity change', async () => {
		const { rerender } = render(ArchiveSearch, { session: many });
		await search('plan');
		await fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
		expect(screen.getByText('Plan ' + pageSize)).toBeVisible();
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByRole('button', { name: 'Next page' })).toBeDisabled();
		await fireEvent.click(screen.getByRole('button', { name: 'Previous page' }));
		expect(screen.getByText('Plan 0')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
		await search('Plan 1');
		expect(screen.queryByRole('navigation')).toBeNull();
		expect(screen.getByText('Plan 1')).toBeVisible();
		await search('plan');
		await fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
		await select('online-archive');
		expect(screen.getByText('Earlier plan')).toBeVisible();
		await rerender({ session: { ...session, generation: 2 } });
		expect(query()).toHaveValue('');
		expect(scope()).toHaveValue('primary');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it('removes a revoked tag while keeping the readable hit and the current filter', async () => {
		const { rerender } = render(ArchiveSearch, { session });
		await search('plan');
		expect(screen.getByText('One year')).toBeVisible();
		const batch = {
			...primary.batch,
			retentionTags: new Map([['same-id', { label: 'One year', canRead: false }]])
		};
		await rerender({ session: { ...owner, mailboxes: { primary: { ...primary, batch } } } });
		expect(screen.getByText('Current plan')).toBeVisible();
		expect(screen.queryByText('One year')).toBeNull();
		expect(screen.queryByText('Retention tag')).toBeNull();
	});

	it('updates labels and formal guidance in place without interpreting tag markup', async () => {
		const tagged = mailbox('primary', '', '<b>Review</b>');
		render(ArchiveSearch, { session: { ...owner, mailboxes: { primary: tagged } } });
		await search('project');
		expect(screen.getByText('<b>Review</b>')).toBeVisible();
		for (const language of ['zh', 'de'] as const) {
			setLocale(language);
			await tick();
			expect(scope()).toHaveAccessibleName(copy[language].scope);
			expect(screen.getByText(copy[language].noSubject)).toBeVisible();
			expect(screen.getByText(copy[language].retention)).toBeVisible();
			await search('missing');
			expect(status()).toHaveTextContent(language === 'zh' ? '您' : 'Sie');
			await search('project');
		}
	});
});
