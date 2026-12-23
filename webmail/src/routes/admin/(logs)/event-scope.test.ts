import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { authenticated, authInitializing, user } from '$lib/stores/auth';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { resetStores } from '$lib/test-utils';
import { downloadBlob } from '$lib/utils/downloadBlob';
import Audit from './audit/+page.svelte';
import Threats from './threats/+page.svelte';

// Keep the real pages, store projections, admin adapters and HTTP handler.
// Only the network boundary and the final local file handoff are replaced.
vi.mock('$lib/utils/downloadBlob', () => ({ downloadBlob: vi.fn() }));

const audit = '/api/admin/audit';
const verify = audit + '/verify';
const auditFile = audit + '/csv';
const threat = '/api/admin/threat/';
const calls: URL[] = [];
const unexpected: string[] = [];
const handoff = vi.mocked(downloadBlob);
const openWindow = vi.fn();

function grant(permissions: string[] | undefined, consoles = ['logs'], userId = 11) {
	const email = 'reviewer-' + userId + '@example.test';
	user.set({ userId, email, accountType: 'member', isAdmin: true, hasMailbox: true });
	authenticated.set(true);
	authInitializing.set(false);
	jmapSession.set({
		username: email, state: 'fixture', accounts: {}, primaryAccounts: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '',
		capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles, permissions } } }
	});
	sessionResolved.set(true);
}

function wire(reply: (url: URL) => Response | Promise<Response> | undefined) {
	vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const raw = input instanceof Request ? input.url : String(input);
		const url = new URL(raw, 'https://app.example.test');
		calls.push(url);
		if (url.origin !== 'https://app.example.test' || !raw.startsWith('/api/admin/') ||
			(init?.method ?? 'GET') !== 'GET' || init?.cache !== 'no-store' || init?.credentials !== 'include') {
			unexpected.push('Unexpected request or transport options');
			return Response.json({}, { status: 403 });
		}
		if (url.pathname === audit + '/policy') return Response.json({ level: 'lean', reasonRequiredAreas: [] });
		const response = await reply(url);
		if (response) return response;
		unexpected.push('Unexpected administrative read');
		return Response.json({}, { status: 404 });
	}));
}

function requests(path: string) {
	return calls.filter(url => url.pathname === path);
}

function button(name: string | RegExp) {
	return screen.getByRole('button', { name });
}

function rowWith(text: string) {
	const row = screen.getAllByRole('row').find(el => el.textContent?.includes(text));
	expect(row, 'A matching event must appear inside an actual table row').toBeDefined();
	return row!;
}

function cell(row: HTMLElement, heading: RegExp) {
	const heads = within(row.closest('table')!).getAllByRole('columnheader');
	const index = heads.findIndex(head => heading.test((head.textContent ?? '').trim()));
	expect(index, 'Missing column ' + heading).toBeGreaterThanOrEqual(0);
	expect(heads[index]).toHaveAccessibleName(heading);
	return within(row).getAllByRole('cell')[index];
}

beforeEach(() => {
	resetStores();
	setLocale('en');
	calls.length = 0;
	unexpected.length = 0;
	handoff.mockReset();
	openWindow.mockReset();
	vi.stubGlobal('open', openWindow);
	vi.stubGlobal('location', { origin: 'https://app.example.test', protocol: 'https:', href: '/' });
	grant(['audit.read', 'audit.export']);
	wire(() => undefined);
});

afterEach(() => {
	cleanup();
	resetStores();
	sessionResolved.set(false);
	vi.unstubAllGlobals();
	expect(openWindow).not.toHaveBeenCalled();
	expect(unexpected).toEqual([]);
});

function event(id: number) {
	return {
		id, occurredAt: '2026-05-16T12:40:' + String(id % 60).padStart(2, '0') + 'Z',
		userId: 19, userEmail: 'review-' + id + '@example.test', ip: '192.0.2.27',
		action: 'account.update', targetType: 'account', targetId: 3800 + id, notes: 'Batch ' + id
	};
}

function verdict(id: number, valid = true) {
	const { occurredAt, action } = event(id);
	return { id, valid, occurredAt, action };
}

function auditRows() {
	return Response.json({ items: [event(7), event(5)], total: 2 });
}

const auditHeading = 'ID,Timestamp,User,IP,Action,Target Type,Target ID,Notes';
const auditCsv = auditHeading + '\n8,2026-05-16T12:40:08Z,system,,account.update,account,3808,"Unfiltered, first"\n' +
	'7,2026-05-16T12:40:07Z,review-7@example.test,192.0.2.27,account.update,account,3807,"quoted ""note""\ncontinued"\n';
function csv(body: string) {
	return new Response(body, { headers: { 'Content-Type': 'text/csv; charset=utf-8' } });
}

describe('audit review through the administrative transport', () => {
	async function runVerification() {
		await waitFor(() => expect(button(/verify integrity/i)).toBeEnabled());
		await fireEvent.click(button(/verify integrity/i));
		await waitFor(() => expect(requests(verify)).toHaveLength(1));
		expect(Object.fromEntries(requests(verify)[0].searchParams)).toEqual({ from_id: '5', to_id: '7' });
	}

	it('renders server values in the correct cells with fixed newest-first order and optional change details', async () => {
		const first = { ...event(7), beforeState: { level: 'before-value' }, afterState: { level: '<em>after-value</em>' } };
		const second = { id: 5, occurredAt: event(5).occurredAt, userEmail: 'system', action: 'policy.apply', ip: '' };
		wire(url => url.pathname === audit ? Response.json({ items: [first, second], total: 2 }) : undefined);
		render(Audit);
		await screen.findByText(first.action);
		const row = rowWith(first.action);
		expect(cell(row, /actor/i)).toHaveTextContent(first.userEmail);
		expect(cell(row, /\bip\b/i)).toHaveTextContent(first.ip);
		expect(cell(row, /time/i)).toHaveTextContent(/2026/);
		expect(cell(row, /time/i)).toHaveTextContent(/\d{1,2}:\d{2}:\d{2}/);
		expect(cell(row, /time/i)).toHaveTextContent(/UTC|GMT|\b[A-Z]{3,5}\b|[+-]\d\d:\d\d/);
		expect(cell(row, /target/i)).toHaveTextContent(/account.*3807/i);
		expect(cell(row, /detail|note/i)).toHaveTextContent(first.notes);
		expect(cell(row, /proto/i)).toHaveTextContent(/not recorded/i);
		expect(row).not.toHaveTextContent(/\bhttp\b/i);
		const system = rowWith(second.action);
		expect(cell(system, /actor/i)).toHaveTextContent(/system/i);
		for (const heading of [/target/i, /detail|note/i, /proto/i, /\bip\b/i]) {
			expect(cell(system, heading)).toHaveTextContent(/not recorded/i);
		}
		const table = within(screen.getByRole('table'));
		for (const head of table.getAllByRole('columnheader')) {
			expect(within(head).queryByRole('button')).toBeNull();
			expect(head).not.toHaveAttribute('aria-sort');
		}
		expect(screen.getByText(/newest first/i)).toBeVisible();
		expect(requests(audit)).toHaveLength(1);
		expect(Object.fromEntries(requests(audit)[0].searchParams)).toEqual({ limit: '50', offset: '0' });
		expect(within(row).queryByText(/before-value/)?.closest('details')?.open ?? false).toBe(false);
		await fireEvent.click(within(row).getByText(/show changes|before and after/i));
		expect(within(row).getByText(/before-value/)).toBeVisible();
		expect(within(row).getByText(/<em>after-value<\/em>/)).toBeVisible();
		expect(row.querySelector('em')).toBeNull();
	});

	it('pages the applied audit text and exact action without sending sort parameters', async () => {
		wire(url => {
			if (url.pathname !== audit) return;
			const offset = Number(url.searchParams.get('offset'));
			return Response.json({
				items: Array.from({ length: offset ? 1 : 50 }, (_, i) => event(51 - i - offset)), total: 51
			});
		});
		render(Audit);
		await screen.findByRole('table');
		const query = screen.getByRole('textbox', { name: /search|filter events/i });
		const action = screen.getByRole('textbox', { name: /action/i });
		await fireEvent.input(query, { target: { value: 'Batch' } });
		await fireEvent.input(action, { target: { value: 'account.update' } });
		await waitFor(() => expect(requests(audit).at(-1)?.searchParams.get('action')).toBe('account.update'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Next page' }));
		expect(await screen.findByText('review-1@example.test')).toBeVisible();
		expect(Object.fromEntries(requests(audit).at(-1)!.searchParams)).toEqual({
			q: 'Batch', action: 'account.update', limit: '50', offset: '50'
		});
		await fireEvent.input(query, { target: { value: 'Batch 3' } });
		await waitFor(() => expect(requests(audit).at(-1)?.searchParams.get('q')).toBe('Batch 3'));
		expect(requests(audit).at(-1)?.searchParams.get('offset')).toBe('0');
	});

	it.each([{ items: null }, { items: [] }])('recognizes only a confirmed empty audit result ($#)', async ({ items }) => {
		wire(url => url.pathname === audit ? Response.json({ items, total: 0 }) : undefined);
		render(Audit);
		expect(await screen.findByText(/no audit entries/i)).toBeVisible();
		expect(button(/verify integrity/i)).toBeDisabled();
		expect(requests(verify)).toHaveLength(0);
	});

	it('keeps the previous page identifiable after malformed replacement data and retries that exact read', async () => {
		wire(url => {
			if (url.pathname !== audit) return;
			if (!url.searchParams.get('q')) return auditRows();
			if (requests(audit).filter(u => u.searchParams.has('q')).length === 1) return Response.json({ items: null });
			return Response.json({ items: [event(4)], total: 1 });
		});
		render(Audit);
		await screen.findByRole('table');
		await fireEvent.input(screen.getByRole('textbox', { name: /search|filter events/i }), { target: { value: 'Batch 4' } });
		const retry = await screen.findByRole('button', { name: /retry/i });
		expect(rowWith('Batch 7')).toBeVisible();
		expect(screen.queryByText(/no audit entries/i)).toBeNull();
		await fireEvent.click(retry);
		expect(await screen.findByText('Batch 4')).toBeVisible();
		const reads = requests(audit).slice(-2);
		expect(reads[0].search).toBe(reads[1].search);
		expect(reads[1].searchParams.get('q')).toBe('Batch 4');
		expect(screen.queryByText('Batch 7')).toBeNull();
	});

	it.each([
		['null chain', null],
		['empty chain', []],
		['gap', [verdict(5), verdict(7)]],
		['missing displayed event', [verdict(5), verdict(6)]],
		['duplicate', [verdict(5), verdict(6), verdict(6), verdict(7)]],
		['other action', [verdict(5), verdict(6), { ...verdict(7), action: 'different' }]],
		['other time', [verdict(5), verdict(6), { ...verdict(7), occurredAt: event(4).occurredAt }]],
		['outside range', [verdict(5), verdict(6), verdict(7), verdict(8)]],
		['string verdict', [verdict(5), { ...verdict(6), valid: 'true' }, verdict(7)]],
		['unsafe identity', [verdict(5), { ...verdict(6), id: Number.MAX_SAFE_INTEGER + 1 }, verdict(7)]]
	])('withholds full-range success on %s', async (_label, chain) => {
		wire(url => url.pathname === audit ? auditRows() : url.pathname === verify ? Response.json({ chain }) : undefined);
		render(Audit);
		await runVerification();
		await waitFor(() => expect(screen.queryByText(/verifying rows/i)).toBeNull());
		expect(screen.queryByText(/chain intact|all .*verified/i)).toBeNull();
		expect(screen.getByText(/no verification (?:records|evidence)|incomplete|could not confirm|insufficient coverage/i)).toBeVisible();
		expect(screen.getByRole('table')).toBeVisible();
	});

	it('credits a complete inclusive range and keeps the filtered page distinct from the verified range', async () => {
		wire(url => url.pathname === audit ? auditRows() : url.pathname === verify
			? Response.json({ chain: [verdict(7), verdict(5), verdict(6)] }) : undefined);
		render(Audit);
		await runVerification();
		expect(await screen.findByText(/chain intact/i)).toHaveTextContent(/5.*7/);
		expect(screen.getByText(/outside.*filter|not .*match.*filter/i)).toBeVisible();
		expect(screen.getAllByLabelText(/^valid$/i)).toHaveLength(2);
		expect(screen.queryByText('Batch 6')).toBeNull();
	});

	it('does not discard the page on a failed verify and handles an intervening failure without guessing its cause', async () => {
		wire(url => {
			if (url.pathname === audit) return auditRows();
			if (url.pathname !== verify) return;
			if (requests(verify).length === 1) return Response.json({}, { status: 503 });
			return Response.json({ chain: [verdict(5), verdict(6, false), verdict(7)] });
		});
		render(Audit);
		await runVerification();
		const retry = await screen.findByRole('button', { name: /retry/i });
		expect(rowWith('Batch 7')).toBeVisible();
		const count = requests(audit).length;
		await fireEvent.click(retry);
		const invalidBanner = await screen.findByRole('alert');
		expect(invalidBanner).toHaveTextContent(/verification failed/i);
		expect(invalidBanner).toHaveTextContent(/row 6\b/i);
		expect(invalidBanner).not.toHaveTextContent(/incomplete|could not be confirmed/i);
		expect(requests(verify)).toHaveLength(2);
		expect(requests(verify)[1].search).toBe(requests(verify)[0].search);
		expect(requests(audit)).toHaveLength(count);
		expect(screen.queryByText(/tamper detected|cannot be trusted/i)).toBeNull();
	});

	it('reports a complete range with an invalid row as verification failure, not insufficient coverage', async () => {
		wire(url => url.pathname === audit ? auditRows() : url.pathname === verify
			? Response.json({ chain: [verdict(5), verdict(6, false), verdict(7)] }) : undefined);
		render(Audit);
		await runVerification();
		await waitFor(() => expect(screen.queryByText(/verifying rows/i)).toBeNull());
		const banner = screen.getByRole('alert');
		expect(banner).toHaveTextContent(/verification failed/i);
		expect(banner).toHaveTextContent(/row 6\b/i);
		expect(banner).toHaveTextContent(/full range was covered/i);
		expect(banner).not.toHaveTextContent(/incomplete|could not be confirmed/i);
		expect(screen.getByRole('table')).toBeVisible();
		expect(rowWith('Batch 7')).toBeVisible();
		expect(screen.queryByText(/tamper detected/i)).toBeNull();
	});

	it.each(['ordinary', 'evidence'])('explains the fixed organization-wide file before %s export, then hands off exact bytes once', async (context) => {
		wire(url => {
			if (url.pathname === audit) return auditRows();
			if (url.pathname === verify) return Response.json({ chain: [verdict(5), verdict(6), verdict(7, false)] });
			if (url.pathname === auditFile) return csv(auditCsv);
		});
		render(Audit);
		await screen.findByRole('table');
		if (context === 'evidence') await runVerification();
		const trigger = await screen.findByRole('button', { name: context === 'evidence' ? /export evidence/i : /^export csv$/i });
		await fireEvent.click(trigger);
		expect(requests(auditFile)).toHaveLength(0);
		expect(handoff).not.toHaveBeenCalled();
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(/10,?000/);
		expect(dialog).toHaveTextContent(/organization/i);
		expect(dialog).toHaveTextContent(/unfiltered|ignores filters|filters do not apply/i);
		expect(dialog).toHaveTextContent(/newest|latest/i);
		expect(dialog).toHaveTextContent(/2.*loaded|loaded.*2/i);
		if (context === 'evidence') expect(dialog).toHaveTextContent(/5.*7/);
		const prepare = within(dialog).getByRole('button', { name: /prepare/i });
		prepare.click();
		prepare.click();
		const save = await within(dialog).findByRole('button', { name: /download/i });
		expect(requests(auditFile)).toHaveLength(1);
		expect(requests(auditFile)[0].search).toBe('');
		expect(dialog).toHaveTextContent(/2 (?:records|rows|entries)/i);
		expect(handoff).not.toHaveBeenCalled();
		await fireEvent.click(save);
		expect(handoff).toHaveBeenCalledTimes(1);
		expect(await handoff.mock.calls[0][0].text()).toBe(auditCsv);
	});
});

const views = [
	{ slug: 'attempts', label: 'Attempts', defaultOrder: 'occurred_at' },
	{ slug: 'lockouts', label: 'Lockouts', defaultOrder: 'locked_until' },
	{ slug: 'feed-blocks', label: 'Feed blocks', defaultOrder: 'added_at' },
	{ slug: 'rate-counters', label: 'Rate counters', defaultOrder: 'count' }
] as const;
type View = typeof views[number]['slug'];

const orders: { view: View; sort: string; heading: RegExp }[] = [
	{ view: 'attempts', sort: 'occurred_at', heading: /^time$/i },
	{ view: 'attempts', sort: 'source_ip', heading: /^source(?: ip)?$/i },
	{ view: 'attempts', sort: 'outcome', heading: /^(?:action|outcome)$/i },
	{ view: 'lockouts', sort: 'locked_until', heading: /locked until/i },
	{ view: 'lockouts', sort: 'failed_count', heading: /failed (?:count|attempts)|failures/i },
	{ view: 'lockouts', sort: 'updated_at', heading: /updated/i },
	{ view: 'feed-blocks', sort: 'added_at', heading: /added/i },
	{ view: 'feed-blocks', sort: 'source', heading: /^source$/i },
	{ view: 'rate-counters', sort: 'count', heading: /^count$/i },
	{ view: 'rate-counters', sort: 'window_start', heading: /window start/i },
	{ view: 'rate-counters', sort: 'blocked_until', heading: /blocked until/i }
];

const stamp = (second: number) => '2026-05-16T12:40:' + second + 'Z';
function source(view: View, n: number) {
	switch (view) {
		case 'attempts': return '198.51.100.' + n;
		case 'lockouts': return 'Lockout-' + n;
		case 'feed-blocks': return '192.0.2.' + n + '/32';
		case 'rate-counters': return 'Window-' + n;
	}
}

function attempt(n: number, outcome: string) {
	return {
		sourceIp: source('attempts', n), targetUsername: 'sample-' + n + '@example.test',
		occurredAt: stamp(n), protocol: 'imap', outcome,
		failureReason: 'rule-' + n, geoCountry: 'DE'
	};
}

function threatRow(view: View, n: number) {
	switch (view) {
		case 'attempts': return attempt(n, 'decision-' + n);
		case 'lockouts': return {
			lockoutKey: source(view, n), failedCount: 100 + n,
			lockedUntil: stamp(n + 1), escalationLevel: 2, updatedAt: stamp(n)
		};
		case 'feed-blocks': return { cidr: source(view, n), source: 'fixture-' + n, addedAt: stamp(n) };
		case 'rate-counters': return { key: source(view, n), count: 200 + n, windowStart: stamp(n), blockedUntil: stamp(n + 2) };
	}
}

function rowsFor(url: URL, rows: unknown[], total = rows.length) {
	return Response.json({
		rows, total, limit: Number(url.searchParams.get('limit')), offset: Number(url.searchParams.get('offset'))
	});
}

function orderedPage(url: URL) {
	const tab = views.find(v => url.pathname === threat + v.slug);
	if (!tab) return;
	// Each of the service sort keys increases with n. Pagination is done on
	// the wire so a client-only resort cannot pass by rearranging one page.
	const descending = url.searchParams.get('dir') === 'desc';
	const offset = Number(url.searchParams.get('offset'));
	const numbers = Array.from({ length: 26 }, (_, i) => descending ? 35 - i : 10 + i);
	return rowsFor(url, numbers.slice(offset, offset + 25).map(n => threatRow(tab.slug, n)), numbers.length);
}

async function selectView(view: View) {
	await screen.findByRole('table');
	if (view === 'attempts') return;
	const tab = views.find(item => item.slug === view)!;
	await fireEvent.click(screen.getByRole('tab', { name: tab.label }));
	await waitFor(() => expect(requests(threat + view)).toHaveLength(1));
	await screen.findByRole('table');
}

function sortingButton(pattern: RegExp) {
	const table = screen.getByRole('table');
	return within(table).getByRole('button', { name: pattern });
}

const threatHeading = 'source_ip,target_username,protocol,outcome,failure_reason,geo_country,occurred_at';
const threatCsv = threatHeading + '\n' + Array.from({ length: 500 }, (_, i) => {
	const n = Math.min(10 + i, 59);
	return source('attempts', n) + ',sample-' + (10 + i) + '@example.test,imap,blocked,"locked, retry",DE,' + stamp(n) + '\n';
}).join('');

describe('threat views through the administrative transport', () => {
	it.each(views)('maps $slug from its own response instead of inventing an attempts result', async ({ slug, defaultOrder }) => {
		wire(orderedPage);
		render(Threats);
		await selectView(slug);
		const query = requests(threat + slug)[0].searchParams;
		expect(query.get('sort')).toBe(defaultOrder);
		expect(query.get('dir')).toBe('desc');
		expect(query.get('since')).toBe(slug === 'attempts' ? '1h' : null);
		expect(query.has('risk')).toBe(false);
		const row = rowWith(source(slug, 35));
		expect(row).toHaveTextContent(/\d{1,2}:\d{2}:\d{2}/);
		expect(row).not.toHaveTextContent(/\ballow\b|\bsuccess\b/i);
		if (slug === 'attempts') {
			expect(row).toHaveTextContent('decision-35');
			expect(row).toHaveTextContent('sample-35@example.test');
			expect(row).toHaveTextContent('imap');
			expect(row).toHaveTextContent('rule-35');
			expect(row).toHaveTextContent('DE');
			expect(within(row).queryByText(/low/i)).toBeNull();
		} else {
			expect(screen.queryByRole('radio', { name: 'High' })).toBeNull();
			expect(screen.queryByText(/last 1h/i)).toBeNull();
			if (slug === 'lockouts') {
				expect(cell(row, /failed|failures/i)).toHaveTextContent('135');
				expect(cell(row, /escalation/i)).toHaveTextContent('2');
				expect(cell(row, /locked until/i)).toHaveTextContent(/:36\b/);
				expect(cell(row, /updated/i)).toHaveTextContent(/:35\b/);
			} else if (slug === 'feed-blocks') {
				expect(cell(row, /source/i)).toHaveTextContent('fixture-35');
			} else {
				expect(cell(row, /^count$/i)).toHaveTextContent('235');
				expect(cell(row, /window start/i)).toHaveTextContent(/:35\b/);
				expect(cell(row, /blocked until/i)).toHaveTextContent(/:37\b/);
			}
		}
		const heads = within(screen.getByRole('table')).getAllByRole('columnheader');
		expect(heads.filter(head => within(head).queryByRole('button'))).toHaveLength(orders.filter(o => o.view === slug).length);
		expect(within(screen.getByRole('table')).queryByRole('button', { name: /service|protocol/i })).toBeNull();
	});

	it.each(orders)('retains server ordering for both directions of $view / $sort across pages', async ({ view, sort, heading }) => {
		wire(orderedPage);
		render(Threats);
		await selectView(view);
		for (const dir of ['asc', 'desc']) {
			await fireEvent.click(sortingButton(heading));
			await waitFor(() => {
				const query = requests(threat + view).at(-1)!.searchParams;
				expect(query.get('sort')).toBe(sort);
				expect(query.get('dir')).toBe(dir);
				expect(query.get('offset')).toBe('0');
			});
			const firstRow = () => within(screen.getByRole('table')).getAllByRole('row')[1];
			const ariaSort = dir === 'asc' ? 'ascending' : 'descending';
			await waitFor(() => expect(firstRow()).toHaveTextContent(source(view, dir === 'asc' ? 10 : 35)));
			expect(sortingButton(heading).closest('th')).toHaveAttribute('aria-sort', ariaSort);
			await fireEvent.click(button('Next page'));
			await waitFor(() => expect(firstRow()).toHaveTextContent(source(view, dir === 'asc' ? 35 : 10)));
			expect(sortingButton(heading).closest('th')).toHaveAttribute('aria-sort', ariaSort);
			expect(Object.fromEntries(requests(threat + view).at(-1)!.searchParams)).toEqual({
				limit: '25', offset: '25', sort, dir, ...(view === 'attempts' ? { since: '1h' } : {})
			});
		}
	});

	it('refines only known outcomes on this page, disables CSV, and keeps a locally empty page navigable', async () => {
		wire(url => {
			if (url.pathname !== threat + 'attempts') return;
			if (url.searchParams.get('offset') === '25') return rowsFor(url, [attempt(36, 'blocked')], 26);
			return rowsFor(url, Array.from({ length: 25 }, (_, i) =>
				attempt(10 + i, i === 0 ? 'success' : i === 1 ? 'new-outcome' : 'challenged')), 26);
		});
		render(Threats);
		await screen.findByRole('table');
		await fireEvent.click(screen.getByRole('radio', { name: 'Low' }));
		expect(await screen.findByText(source('attempts', 10))).toBeVisible();
		expect(screen.queryByText(source('attempts', 11))).toBeNull();
		expect(screen.getByText(/this page|current page/i)).toBeVisible();
		expect(screen.getByText(/1 shown.*25 loaded.*26 (?:matching|results)/i)).toBeVisible();
		expect(button(/^export csv$/i)).toBeDisabled();
		await fireEvent.click(screen.getByRole('radio', { name: 'High' }));
		expect(screen.queryByText(source('attempts', 10))).toBeNull();
		expect(screen.getByText(/0 shown.*25 loaded.*26 (?:matching|results)/i)).toBeVisible();
		expect(button('Next page')).toBeEnabled();
		await fireEvent.click(button('Next page'));
		expect(await screen.findByText(source('attempts', 36))).toBeVisible();
		for (const url of requests(threat + 'attempts')) {
			expect(url.searchParams.has('risk')).toBe(false);
			expect(url.searchParams.has('format')).toBe(false);
			expect(url.searchParams.get('since')).toBe('1h');
		}
	});

	it('discloses a capped first-page file and preserves the applied search and order on the authenticated CSV request', async () => {
		grant(['audit.read']);
		wire(url => {
			if (url.pathname !== threat + 'attempts') return;
			if (url.searchParams.get('format') === 'csv') return csv(threatCsv);
			const offset = Number(url.searchParams.get('offset'));
			return rowsFor(url, Array.from({ length: 25 }, (_, i) => attempt(10 + i + offset, 'blocked')), 702);
		});
		render(Threats);
		await screen.findByRole('table');
		await fireEvent.input(screen.getByRole('textbox', { name: /search|filter/i }), { target: { value: 'sample-' } });
		await waitFor(() => expect(requests(threat + 'attempts').at(-1)?.searchParams.get('q')).toBe('sample-'));
		await screen.findByText(source('attempts', 10));
		await fireEvent.click(sortingButton(/^source(?: ip)?$/i));
		await waitFor(() => expect(requests(threat + 'attempts').at(-1)?.searchParams.get('sort')).toBe('source_ip'));
		await fireEvent.click(button('Next page'));
		await screen.findByText(source('attempts', 35));
		await fireEvent.click(button('Export CSV'));
		const dialog = screen.getByRole('dialog');
		expect(dialog).toHaveTextContent(/500/);
		expect(dialog).toHaveTextContent(/702/);
		expect(dialog).toHaveTextContent('sample-');
		expect(dialog).toHaveTextContent(/first|offset 0/i);
		expect(calls.some(c => c.searchParams.has('format'))).toBe(false);
		await fireEvent.click(within(dialog).getByRole('button', { name: /prepare/i }));
		const save = await within(dialog).findByRole('button', { name: /download/i });
		const files = calls.filter(c => c.searchParams.has('format'));
		expect(files).toHaveLength(1);
		expect(files[0].pathname).toBe(threat + 'attempts');
		expect(dialog).toHaveTextContent(/500 (?:records|rows|entries)/i);
		expect(Object.fromEntries(files[0].searchParams)).toEqual({
			format: 'csv', limit: '500', offset: '0', q: 'sample-', since: '1h', sort: 'source_ip', dir: 'asc'
		});
		expect(handoff).not.toHaveBeenCalled();
		await fireEvent.click(save);
		expect(handoff).toHaveBeenCalledTimes(1);
		expect(await handoff.mock.calls[0][0].text()).toBe(threatCsv);
	});
});

describe('review boundaries', () => {
	const targets = [
		{ name: 'audit', path: audit, label: 'Batch 7' },
		{ name: 'threats', path: threat + 'attempts', label: '198.51.100.10' }
	];

	function mount(path: string) {
		if (path === audit) return render(Audit);
		return render(Threats);
	}

	function listing(url: URL) {
		if (url.pathname === audit) return auditRows();
		if (url.pathname === threat + 'attempts') return rowsFor(url, [attempt(10, 'blocked')]);
	}

	it.each(targets)('waits for logs and an explicit read grant before loading $name, then clears on revocation', async ({ path, label }) => {
		wire(listing);
		grant(undefined);
		mount(path);
		await tick();
		expect(requests(path)).toHaveLength(0);
		grant(['audit.read'], ['system']);
		await tick();
		expect(requests(path)).toHaveLength(0);
		grant(['audit.read']);
		await waitFor(() => expect(rowWith(label)).toBeVisible());
		if (path === audit) {
			const file = screen.queryByRole('button', { name: /^export csv$/i });
			expect(file === null || file.hasAttribute('disabled')).toBe(true);
		}
		grant(['audit.export']);
		await tick();
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByText(label)).toBeNull();
		expect(requests(path)).toHaveLength(1);
		expect(handoff).not.toHaveBeenCalled();
	});

	it.each(targets)('retires delayed $name results and failures even when the first identity returns', async ({ path }) => {
		const old = Promise.withResolvers<Response>();
		const intermediate = Promise.withResolvers<Response>();
		wire(url => {
			if (url.pathname !== path) return;
			const index = requests(path).length;
			if (index === 1) return old.promise;
			if (index === 2) return intermediate.promise;
			return listing(url);
		});
		mount(path);
		await waitFor(() => expect(requests(path)).toHaveLength(1));
		grant(['audit.read', 'audit.export'], ['logs'], 12);
		await waitFor(() => expect(requests(path)).toHaveLength(2));
		grant(['audit.read', 'audit.export']);
		await screen.findByRole('table');
		const current = screen.getByRole('table').textContent;
		old.resolve(path === audit ? Response.json({ items: [event(49)], total: 1 })
			: rowsFor(requests(path)[0], [attempt(49, 'blocked')]));
		intermediate.resolve(Response.json({}, { status: 503 }));
		await Promise.all([old.promise, intermediate.promise]);
		await tick();
		expect(screen.getByRole('table').textContent).toBe(current);
		expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
		expect(requests(path)).toHaveLength(3);
		expect(handoff).not.toHaveBeenCalled();
	});

	it.each([401, 403])('keeps the audit list and filters on a %i verification refusal and retries inline', async (status) => {
		wire(url => {
			if (url.pathname === audit) return auditRows();
			if (url.pathname === verify) {
				return requests(verify).length === 1
					? Response.json({}, { status })
					: Response.json({ chain: [verdict(5), verdict(6), verdict(7)] });
			}
		});
		render(Audit);
		await waitFor(() => expect(button(/verify integrity/i)).toBeEnabled());
		await fireEvent.click(button(/verify integrity/i));
		const banner = await screen.findByRole('alert');
		expect(banner).toHaveTextContent(/verification (?:was )?denied/i);
		expect(rowWith('Batch 7')).toBeVisible();
		expect(screen.getByRole('table')).toBeVisible();
		expect(screen.getByText(/newest first/i)).toBeVisible();
		expect(requests(audit)).toHaveLength(1);
		expect(requests(verify)).toHaveLength(1);
		expect(requests(auditFile)).toHaveLength(0);
		expect(handoff).not.toHaveBeenCalled();
		await fireEvent.click(within(banner).getByRole('button', { name: /retry/i }));
		expect(await screen.findByText(/chain intact/i)).toBeVisible();
		expect(requests(verify)).toHaveLength(2);
		expect(requests(verify)[1].search).toBe(requests(verify)[0].search);
		expect(requests(audit)).toHaveLength(1);
		expect(rowWith('Batch 7')).toBeVisible();
		if (status === 401) expect(window.location.href).toBe('/login');
	});

	it('keeps an independently authorized list when only the file grant is refused', async () => {
		wire(url => {
			if (url.pathname === audit) return auditRows();
			if (url.pathname === auditFile) return Response.json({}, { status: 403 });
		});
		render(Audit);
		await screen.findByRole('table');
		await fireEvent.click(button('Export CSV'));
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /prepare/i }));
		await waitFor(() => expect(requests(auditFile)).toHaveLength(1));
		expect(await screen.findByText(/not permitted|no permission|access denied|not authorized|export denied/i)).toBeVisible();
		expect(rowWith('Batch 7')).toBeVisible();
		expect(handoff).not.toHaveBeenCalled();
		expect(requests(auditFile)).toHaveLength(1);
	});

	it('cancels before preparing a file and drops a prepared file when export access changes', async () => {
		wire(url => url.pathname === audit ? auditRows() : url.pathname === auditFile ? csv(auditCsv) : undefined);
		render(Audit);
		await screen.findByRole('table');
		const trigger = button('Export CSV');
		trigger.focus();
		await fireEvent.click(trigger);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
		await waitFor(() => expect(trigger).toHaveFocus());
		expect(requests(auditFile)).toHaveLength(0);
		await fireEvent.click(trigger);
		await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: /prepare/i }));
		const prepared = await screen.findByRole('button', { name: /download/i });
		grant(['audit.read']);
		await tick();
		expect(prepared).not.toBeInTheDocument();
		grant(['audit.read', 'audit.export']);
		await tick();
		expect(screen.queryByRole('button', { name: /download/i })).toBeNull();
		expect(requests(auditFile)).toHaveLength(1);
		expect(handoff).not.toHaveBeenCalled();
	});

	it.each([
		['wrong media type', () => new Response(auditCsv, { headers: { 'Content-Type': 'text/html' } })],
		['wrong header', () => csv(threatCsv)],
		['short record', () => csv(auditHeading + '\n1,2\n')],
		['unfinished quote', () => csv(auditHeading + '\n1,2,3,4,5,6,7,"end\n')],
		['network error', () => Promise.reject(new TypeError('offline'))]
	] as const)('does not offer a %s as evidence and retries only the failed preparation', async (_name, reply) => {
		wire(url => {
			if (url.pathname === audit) return auditRows();
			if (url.pathname === auditFile) return requests(auditFile).length === 1 ? reply() : csv(auditHeading + '\n');
		});
		render(Audit);
		await screen.findByRole('table');
		const count = requests(audit).length;
		await fireEvent.click(button('Export CSV'));
		const dialog = within(screen.getByRole('dialog'));
		await fireEvent.click(dialog.getByRole('button', { name: /prepare/i }));
		const retry = await dialog.findByRole('button', { name: /retry/i });
		expect(dialog.queryByRole('button', { name: /download/i })).toBeNull();
		expect(rowWith('Batch 7')).toBeVisible();
		expect(handoff).not.toHaveBeenCalled();
		await fireEvent.click(retry);
		expect(await dialog.findByText(/\b0 (?:records|rows|entries)/i)).toBeVisible();
		expect(requests(auditFile)).toHaveLength(2);
		expect(requests(audit)).toHaveLength(count);
		expect(handoff).not.toHaveBeenCalled();
	});
});
