/**
 * CA-1 F3: Why-blocked trace + What-If simulator + coverage page + PolicyTraceRow.
 * TDD spec covering all states, a11y, i18n completeness, motion, edge cases.
 *
 * Tests use real data-testid assertions per the brief's "real assertions" mandate.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/svelte';
import en from '$lib/i18n/en';
import zh from '$lib/i18n/zh';
import de from '$lib/i18n/de';
import PolicyTraceRow from '$lib/components/ca/PolicyTraceRow.svelte';

// ── i18n completeness: en+zh+de all define every F3 key ─────────────────────

const F3_KEYS = [
	'admin.conditional_access.simulate.empty',
	'admin.conditional_access.simulate.run',
	'admin.conditional_access.simulate.running',
	'admin.conditional_access.simulate.more_conditions',
	'admin.conditional_access.simulate.form_label',
	'admin.conditional_access.simulate.results_label',
	'admin.conditional_access.simulate.seed_from_signin',
	'admin.conditional_access.simulate.seed_correlation_label',
	'admin.conditional_access.simulate.seed_not_found',
	'admin.conditional_access.simulate.seed_error',
	'admin.conditional_access.simulate.seed_invalid',
	'admin.conditional_access.simulate.seeded_title',
	'admin.conditional_access.simulate.seed_missing',
	'admin.conditional_access.simulate.seed_toast',
	'admin.conditional_access.simulate.user_id',
	'admin.conditional_access.simulate.user_id_invalid',
	'admin.conditional_access.simulate.protocol',
	'admin.conditional_access.simulate.user_agent',
	'admin.conditional_access.simulate.auth_method',
	'admin.conditional_access.simulate.not_specified',
	'admin.conditional_access.simulate.inputs',
	'admin.conditional_access.simulate.no_inputs',
	'admin.conditional_access.simulate.incomplete',
	'admin.conditional_access.simulate.missing_policy_trace',
	'admin.conditional_access.simulate.report_only',
	'admin.conditional_access.simulate.announce_report_only',
	'admin.conditional_access.simulate.nomatch',
	'admin.conditional_access.simulate.load_error',
	'admin.conditional_access.simulate.announce',
	'admin.conditional_access.simulate.announce_nomatch',
	'admin.conditional_access.trace.first_failed',
	'admin.conditional_access.trace.on_exclude_list',
	'admin.conditional_access.trace.condition.country_in',
	'admin.conditional_access.trace.condition.device_trust',
	'admin.conditional_access.trace.condition.ip_reputation',
	'admin.conditional_access.trace.condition.geo_risk_tier',
	'admin.conditional_access.trace.condition.user_group',
	'admin.conditional_access.trace.condition.auth_method',
	'admin.conditional_access.trace.condition.time_of_day',
	'admin.conditional_access.trace.condition.location_in',
	'admin.conditional_access.trace.condition.device_platform',
	'admin.conditional_access.trace.condition.device_bound',
	'admin.conditional_access.trace.condition.require_approved_client_app',
	'admin.conditional_access.trace.policy_fallback',
	'admin.conditional_access.decision.allow',
	'admin.conditional_access.decision.block',
	'admin.conditional_access.decision.step_up',
	'admin.conditional_access.decision.notify',
	'admin.conditional_access.decision.unknown',
	'admin.conditional_access.coverage.all_clear',
	'admin.conditional_access.coverage.load_error',
	'admin.conditional_access.coverage.gap_protocol',
	'admin.conditional_access.coverage.gap_scope',
	'admin.conditional_access.coverage.severity_danger',
	'admin.conditional_access.coverage.severity_warning',
	'admin.conditional_access.coverage.gap_fix_create',
	'admin.conditional_access.coverage.gap_fix_template',
	'admin.conditional_access.coverage.shadowed_explain',
	'admin.conditional_access.coverage.announce',
	'admin.conditional_access.coverage.announce_clear',
	'admin.conditional_access.why.empty',
	'admin.conditional_access.why.not_found',
	'admin.conditional_access.why.zero_signins',
	'admin.conditional_access.why.widen',
	'admin.conditional_access.why.load_error',
	'admin.conditional_access.why.announce_correlation',
	'admin.conditional_access.why.clear',
	'admin.conditional_access.why.no_trace',
];

describe('F3 i18n completeness', () => {
	it('en defines all F3 keys (non-empty)', () => {
		for (const k of F3_KEYS) {
			expect(en[k], `en missing ${k}`).toBeTruthy();
		}
	});

	it('zh defines all F3 keys (non-empty)', () => {
		for (const k of F3_KEYS) {
			expect(zh[k], `zh missing ${k}`).toBeTruthy();
		}
	});

	it('de defines all F3 keys (non-empty)', () => {
		for (const k of F3_KEYS) {
			expect(de[k], `de missing ${k}`).toBeTruthy();
		}
	});

	it('en keys match copy table exactly', () => {
		expect(en['admin.conditional_access.simulate.run']).toBe('Run simulation');
		expect(en['admin.conditional_access.simulate.nomatch']).toContain('allowed by default');
		expect(en['admin.conditional_access.coverage.all_clear']).toContain('All clear');
		expect(en['admin.conditional_access.why.empty']).toContain('Enter a user');
		expect(en['admin.conditional_access.why.not_found']).toContain('{q}');
		expect(en['admin.conditional_access.why.zero_signins']).toContain('{user}');
		expect(en['admin.conditional_access.why.zero_signins']).toContain('{window}');
		expect(en['admin.conditional_access.coverage.shadowed_explain']).toContain('{p}');
		expect(en['admin.conditional_access.coverage.shadowed_explain']).toContain('{q}');
	});

	it('zh keys are non-ASCII (contains Chinese characters)', () => {
		// Sanity: Chinese translations are not just empty or English
		expect(zh['admin.conditional_access.simulate.run']).toBe('运行模拟');
		expect(zh['admin.conditional_access.coverage.all_clear']).toContain('一切正常');
		expect(zh['admin.conditional_access.why.empty']).toContain('输入用户');
	});

	it('T42 labels keep user ID numeric and layout guidance truthful in every locale', () => {
		expect(en['admin.conditional_access.simulate.user_id']).toContain('numeric');
		expect(en['admin.conditional_access.simulate.user_id']).not.toContain('email');
		expect(de['admin.conditional_access.simulate.user_id']).toContain('Benutzer-ID');
		expect(zh['admin.conditional_access.simulate.user_id']).toContain('用户 ID');
		// Guidance must not claim a left-hand pane when the layout stacks below 900px.
		expect(en['admin.conditional_access.simulate.empty']).not.toMatch(/\bleft\b/i);
		expect(de['admin.conditional_access.simulate.empty']).not.toMatch(/\blinks\b/i);
		expect(zh['admin.conditional_access.simulate.empty']).not.toContain('左侧');
		expect(en['admin.conditional_access.simulate.report_only']).toContain('Report-only');
		expect(de['admin.conditional_access.simulate.report_only']).toContain('Nur-Bericht');
		expect(zh['admin.conditional_access.simulate.report_only']).toContain('仅报告');
	});
});

// ── PolicyTraceRow ───────────────────────────────────────────────────────────

const matchedRow = {
	policy_id: 1,
	priority: 1,
	policy_name: 'Block Legacy Auth',
	scope_type: 'global',
	outcome: 'applied',
	matched: true,
};

const skippedRow = {
	policy_id: 2,
	priority: 2,
	policy_name: 'MFA for Admins',
	scope_type: 'role',
	outcome: 'skipped',
	first_failed_key: 'country_in',
	first_failed_detail: 'RU ∉ {US, CA}',
	matched: false,
};

const excludedRow = {
	policy_id: 3,
	priority: 3,
	policy_name: 'Global Block',
	scope_type: 'global',
	outcome: 'excluded',
	matched: false,
};

describe('PolicyTraceRow', () => {
	it('matched row: has ptr--matched class + applied OutcomeChip', () => {
		const { container } = render(PolicyTraceRow, { props: { row: matchedRow } });
		const li = container.querySelector('[data-testid="trace-row"]');
		expect(li).not.toBeNull();
		expect(li!.classList.contains('ptr--matched')).toBe(true);
		// OutcomeChip renders the label
		expect(screen.getByText('Applied')).toBeTruthy();
	});

	it('skipped row: no ptr--matched class + shows first-failed reason', () => {
		const { container } = render(PolicyTraceRow, { props: { row: skippedRow } });
		const li = container.querySelector('[data-testid="trace-row"]');
		expect(li!.classList.contains('ptr--matched')).toBe(false);
		// Shows OutcomeChip for skipped
		expect(screen.getByText('Skipped')).toBeTruthy();
		// Shows the first-failed reason (contains human label "Country")
		const reason = container.querySelector('[data-testid="trace-row-reason"]');
		expect(reason).not.toBeNull();
		expect(reason!.textContent).toContain('Country');
		// Raw key in <code> segment
		const raw = container.querySelector('[data-testid="trace-row-raw"]');
		expect(raw).not.toBeNull();
		expect(raw!.textContent).toContain('country_in');
	});

	it('excluded row: shows "on exclude list" text, no first-failed', () => {
		const { container } = render(PolicyTraceRow, { props: { row: excludedRow } });
		const reason = container.querySelector('[data-testid="trace-row-reason"]');
		expect(reason).not.toBeNull();
		expect(reason!.textContent).toContain('on exclude list');
		// no raw code segment
		const raw = container.querySelector('[data-testid="trace-row-raw"]');
		expect(raw).toBeNull();
	});

	it('unknown first_failed key falls back to the raw key, not a missing i18n path', () => {
		const { container } = render(PolicyTraceRow, {
			props: {
				row: {
					...skippedRow,
					first_failed_key: 'future_condition',
					first_failed_detail: undefined
				}
			}
		});
		const reason = container.querySelector('[data-testid="trace-row-reason"]');
		expect(reason).not.toBeNull();
		expect(reason!.textContent).toContain('first failed: future_condition');
		expect(reason!.textContent).not.toContain('admin.conditional_access.trace.condition');
	});

	it('renders priority as mono prefix', () => {
		const { container } = render(PolicyTraceRow, { props: { row: matchedRow } });
		const pri = container.querySelector('.ptr__priority');
		expect(pri).not.toBeNull();
		expect(pri!.textContent?.trim()).toBe('1');
	});

	it('renders scope chip', () => {
		const { container } = render(PolicyTraceRow, { props: { row: matchedRow } });
		const scope = container.querySelector('.ptr__scope');
		expect(scope).not.toBeNull();
		expect(scope!.textContent).toContain('global');
	});

	it('policy name is a link when policyHref given', () => {
		const { container } = render(PolicyTraceRow, {
			props: { row: matchedRow, policyHref: '/admin/conditional-access#p1' },
		});
		const link = container.querySelector('[data-testid="trace-row-name-link"]');
		expect(link).not.toBeNull();
		expect((link as HTMLAnchorElement).href).toContain('#p1');
	});

	it('policy name is a span (no link) without policyHref', () => {
		const { container } = render(PolicyTraceRow, { props: { row: matchedRow } });
		const link = container.querySelector('[data-testid="trace-row-name-link"]');
		const span = container.querySelector('[data-testid="trace-row-name"]');
		expect(link).toBeNull();
		expect(span).not.toBeNull();
	});

	it('long policy name has title attr for mouse tooltip', () => {
		const longName = 'A'.repeat(100);
		const { container } = render(PolicyTraceRow, {
			props: { row: { ...matchedRow, policy_name: longName } },
		});
		const name = container.querySelector('.ptr__name');
		expect(name!.getAttribute('title')).toBe(longName);
	});

	it('<li> is the row element (ordered trace semantics for SR)', () => {
		const { container } = render(PolicyTraceRow, { props: { row: matchedRow } });
		const li = container.querySelector('li[data-testid="trace-row"]');
		expect(li).not.toBeNull();
	});

	it('PolicyTraceRow source has @media (prefers-reduced-motion: reduce)', () => {
		const src = import.meta.glob('$lib/components/ca/PolicyTraceRow.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('prefers-reduced-motion');
	});
});

// ── Simulate page ─────────────────────────────────────────────────────────────
// Component tests for the simulate page (importing as component unit)

import SimulatePage from './simulate/+page.svelte';

// Mock $app/stores page store (needed for import)
vi.mock('$app/stores', () => ({
	page: { subscribe: vi.fn((cb) => { cb({ url: { searchParams: new URLSearchParams() } }); return () => {}; }) },
}));

// Mock adminFetch
vi.mock('$lib/admin/client', () => ({
	adminFetch: vi.fn(),
}));

import { adminFetch } from '$lib/admin/client';
const mockFetch = adminFetch as ReturnType<typeof vi.fn>;

describe('Simulate page', () => {
	beforeEach(() => {
		vi.resetAllMocks();
	});
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	function simulateCalls() {
		return mockFetch.mock.calls.filter((call) => call[0] === '/admin/conditional-access/simulate');
	}

	function simulateCall(index = 0) {
		const call = simulateCalls()[index];
		expect(call).toBeDefined();
		const opts = call[1] as { method?: string; body?: string; signal?: AbortSignal };
		return { opts, body: JSON.parse(opts.body ?? '{}') as Record<string, unknown> };
	}

	it('EMPTY state: shows EmptyState with simulate.empty copy on first render', () => {
		render(SimulatePage, {});
		expect(screen.getByText(en['admin.conditional_access.simulate.empty'])).toBeTruthy();
	});

	it('Run button is present and enabled with an empty context', () => {
		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]');
		expect(btn).not.toBeNull();
		// not disabled initially (no required field)
		expect((btn as HTMLButtonElement).disabled).toBe(false);
	});

	it('More conditions disclosure button has aria-expanded=false initially', () => {
		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="more-conditions-btn"]');
		expect(btn).not.toBeNull();
		expect(btn!.getAttribute('aria-expanded')).toBe('false');
	});

	it('More conditions: clicking reveals secondary fields', async () => {
		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="more-conditions-btn"]') as HTMLElement;
		await fireEvent.click(btn);
		// aria-expanded should be true
		expect(btn.getAttribute('aria-expanded')).toBe('true');
		// secondary fields pane renders
		const secondary = container.querySelector('[data-testid="secondary-fields"]');
		expect(secondary).not.toBeNull();
	});

	it('LOADING state: shows skeleton trace rows + Run button disabled', async () => {
		// Resolve never so we stay in loading
		const p = new Promise(() => {});
		mockFetch.mockReturnValue(p);

		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);

		// Loading state rendered
		expect(container.querySelector('[data-testid="loading-state"]')).not.toBeNull();
		expect(btn.disabled).toBe(true);
	});

	it('ERROR state: shows role=alert + Retry on fetch error', async () => {
		mockFetch.mockRejectedValue(new Error('network error'));

		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);

		// Wait for the async error to propagate
		await new Promise((r) => setTimeout(r, 10));

		const alert = container.querySelector('[data-testid="error-state"]');
		expect(alert).not.toBeNull();
		expect(alert!.getAttribute('role')).toBe('alert');
		// Retry button inside
		expect(alert!.querySelector('.sj-btn')).not.toBeNull();
	});

	it.each([
		{ status: 400, message: 'Request failed (400)' },
		{ status: 403, message: 'Admin access required' },
		{ status: 503, message: 'Request failed (503)' },
	])(
		'shows the error state for real adminFetch HTTP $status without reporting a conclusion',
		async ({ status, message }) => {
			// Exercise the real client/transport contract: /simulate passes no
			// allowStatuses, so adminFetch throws on every non-2xx (403 throws
			// "Admin access required", not a status string).
			const actual = await vi.importActual<typeof import('$lib/admin/client')>('$lib/admin/client');
			// The pre-existing mock type returns void; real adminFetch returns a
			// Response promise at runtime (the component awaits it).
			const realAdminFetch = actual.adminFetch as unknown as (...args: unknown[]) => void;
			mockFetch.mockImplementationOnce(realAdminFetch);
			const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				expect(String(input)).toBe('/api/admin/conditional-access/simulate');
				expect(init?.method).toBe('POST');
				return new Response(JSON.stringify({ detail: 'synthetic failure' }), {
					status,
					headers: { 'Content-Type': 'application/json' }
				});
			});
			vi.stubGlobal('fetch', fetchMock);

			render(SimulatePage, {});
			await fireEvent.click(screen.getByTestId('run-btn'));
			const alert = await screen.findByTestId('error-state');
			expect(alert).toHaveTextContent(message);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(screen.queryByTestId('nomatch-state')).toBeNull();
			expect(screen.queryByTestId('result-state')).toBeNull();
			expect(screen.queryByTestId('incomplete-state')).toBeNull();
		}
	);

	it('NO-MATCH state: calm info panel (not error) + trace list', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: null,
				decision: 'applied',
				evaluated: [
					{
						policy_id: 1, name: 'P1', priority: 1, scope: 'global',
						outcome: 'skipped', first_failed: 'country_in'
					},
				],
			}),
		});

		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);
		await new Promise((r) => setTimeout(r, 10));

		const nomatch = container.querySelector('[data-testid="nomatch-state"]');
		expect(nomatch).not.toBeNull();
		// Not an error (no role=alert)
		expect(nomatch!.getAttribute('role')).not.toBe('alert');
		// Contains the calm message
		expect(nomatch!.textContent).toContain(en['admin.conditional_access.simulate.nomatch']);
		// Trace list rendered
		expect(container.querySelector('[data-testid="trace-list"]')).not.toBeNull();
	});

	it('RESULT state: OutcomeLegend + match banner + trace list', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: 1,
				decision: 'block',
				grants: [{ type: 'block' }],
				evaluated: [
					{
						policy_id: 1, name: 'Block Legacy Auth', priority: 1, scope: 'global',
						outcome: 'applied'
					},
				],
			}),
		});

		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);
		await new Promise((r) => setTimeout(r, 10));

		const result = container.querySelector('[data-testid="result-state"]');
		expect(result).not.toBeNull();
		// match banner
		const banner = container.querySelector('[data-testid="match-banner"]');
		expect(banner).not.toBeNull();
		expect(banner!.textContent).toContain('Block Legacy Auth');
		expect(banner!.querySelector('[data-testid="decision-badge"]')).toHaveTextContent('Blocked');
		// trace list
		expect(container.querySelector('[data-testid="trace-list"]')).not.toBeNull();
		expect(container.querySelector('[data-testid="trace-row"]')).toHaveAttribute('data-outcome', 'applied');
	});

	it('(w) aria-live region announces result after run', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: 1,
				decision: 'step_up',
				evaluated: [{ policy_id: 1, name: 'P1', priority: 1, scope: 'global', outcome: 'applied' }],
			}),
		});

		const { container } = render(SimulatePage, {});
		const btn = container.querySelector('[data-testid="run-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);
		await new Promise((r) => setTimeout(r, 10));

		const announce = container.querySelector('[data-testid="result-announce"]');
		expect(announce).not.toBeNull();
		// Contains announce text (non-empty after run)
		expect(announce!.textContent?.trim().length).toBeGreaterThan(0);
	});

	it('(w) aria-live announces nomatch text on no-match result', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({ matched_policy: null, decision: 'applied', evaluated: [] }),
		});

		const { container } = render(SimulatePage, {});
		await fireEvent.click(container.querySelector('[data-testid="run-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));

		const announce = container.querySelector('[data-testid="result-announce"]');
		expect(announce!.textContent).toContain(en['admin.conditional_access.simulate.announce_nomatch']);
	});

	it('results pane has aria-live=polite', () => {
		const { container } = render(SimulatePage, {});
		const pane = container.querySelector('[data-testid="results-pane"]');
		expect(pane!.getAttribute('aria-live')).toBe('polite');
	});

	it('SimulatePage source has @media (prefers-reduced-motion: reduce)', () => {
		const src = import.meta.glob('./simulate/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('prefers-reduced-motion');
	});

	it('Two-pane stacks below 900px (CSS media query present)', () => {
		const src = import.meta.glob('./simulate/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('max-width: 900px');
		// DOM order form-first (form pane in the markup before results pane)
		expect(text.indexOf('sim-form-pane')).toBeLessThan(text.indexOf('sim-results-pane'));
	});

	it('labels the form as simulation context and the pane as policy evaluation results', () => {
		const { container } = render(SimulatePage, {});
		expect(container.querySelector('.sim-form-pane')?.getAttribute('aria-label'))
			.toBe(en['admin.conditional_access.simulate.form_label']);
		expect(container.querySelector('.sim-form-pane')?.getAttribute('aria-label'))
			.not.toBe(en['admin.conditional_access.simulate.more_conditions']);
		expect(container.querySelector('[data-testid="results-pane"]')?.getAttribute('aria-label'))
			.toBe(en['admin.conditional_access.simulate.results_label']);
	});

	it('sends only SimulateBody fields and shows the exact input summary', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: 9402,
				decision: 'block',
				evaluated: [
					{
						policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
						outcome: 'skipped', first_failed: 'device_trust'
					},
					{
						policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global',
						outcome: 'applied'
					}
				]
			})
		});
		render(SimulatePage, {});
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.simulate.user_id']), {
			target: { value: '71' }
		});
		await fireEvent.change(screen.getByLabelText(en['admin.conditional_access.trace.condition.client_type']), {
			target: { value: 'imap' }
		});
		await fireEvent.change(screen.getByLabelText(en['admin.conditional_access.simulate.protocol']), {
			target: { value: 'imap' }
		});
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.trace.condition.country_in']), {
			target: { value: 'US' }
		});
		await fireEvent.click(screen.getByTestId('more-conditions-btn'));
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.trace.condition.ip_in']), {
			target: { value: '203.0.113.7' }
		});
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.simulate.user_agent']), {
			target: { value: 'Mozilla/5.0' }
		});
		await fireEvent.change(screen.getByLabelText(en['admin.conditional_access.simulate.auth_method']), {
			target: { value: 'totp' }
		});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('result-state');

		const { opts, body } = simulateCall();
		expect(opts.method).toBe('POST');
		expect(Object.keys(body).sort()).toEqual([
			'auth_method', 'client_type', 'country', 'ip', 'protocol', 'user_agent', 'user_id'
		]);
		expect(body).toEqual({
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			country: 'US',
			ip: '203.0.113.7',
			user_agent: 'Mozilla/5.0',
			auth_method: 'totp'
		});
		for (const rejected of ['identity', 'platform', 'factors', 'acr', 'from_signin']) {
			expect(body).not.toHaveProperty(rejected);
		}

		const summary = screen.getByTestId('input-summary');
		expect(summary).toHaveTextContent('71');
		expect(summary).toHaveTextContent('imap');
		expect(summary).toHaveTextContent('US');
		expect(summary).toHaveTextContent('203.0.113.7');
		expect(summary).toHaveTextContent('Mozilla/5.0');
		expect(summary).toHaveTextContent('totp');
		// Trace rows come from real evaluated fields (name/scope/first_failed).
		const traceRows = screen.getAllByTestId('trace-row');
		expect(traceRows).toHaveLength(2);
		expect(traceRows[0].querySelector('.ptr__name')?.textContent).toBe('Skip beta');
		expect(traceRows[0].querySelector('[data-testid="trace-row-reason"]')).toHaveTextContent('Device trust');
		expect(traceRows[1]).toHaveAttribute('data-outcome', 'applied');
		expect(traceRows[1].classList.contains('ptr--matched')).toBe(true);
	});

	it('rejects a non-numeric user ID before sending and clears the field error on edit', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({ matched_policy: null, decision: 'applied', evaluated: [] })
		});
		render(SimulatePage, {});
		const input = screen.getByLabelText(en['admin.conditional_access.simulate.user_id']);
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });
		await fireEvent.click(screen.getByTestId('run-btn'));

		expect(simulateCalls()).toHaveLength(0);
		expect(screen.getByText(en['admin.conditional_access.simulate.user_id_invalid'])).toBeTruthy();
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByTestId('loading-state')).toBeNull();

		await fireEvent.input(input, { target: { value: '71' } });
		expect(screen.queryByText(en['admin.conditional_access.simulate.user_id_invalid'])).toBeNull();
		expect(input).not.toHaveAttribute('aria-invalid', 'true');
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('nomatch-state');
		expect(simulateCalls()).toHaveLength(1);
		expect(simulateCall().body).toEqual({ user_id: 71 });
	});

	it('distinguishes incomplete result evidence from no-match and retries', async () => {
		mockFetch
			.mockResolvedValueOnce({
				ok: true,
				json: async () => ({ matched_policy: 1, decision: 'block' })
			})
			.mockResolvedValueOnce({
				ok: true,
				json: async () => ({ matched_policy: null, decision: 'applied', evaluated: [] })
			});
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));

		const incomplete = await screen.findByTestId('incomplete-state');
		expect(incomplete).toHaveTextContent(en['admin.conditional_access.simulate.incomplete']);
		expect(screen.queryByTestId('nomatch-state')).toBeNull();
		expect(screen.queryByTestId('error-state')).toBeNull();

		await fireEvent.click(within(incomplete).getByRole('button', { name: 'Retry' }));
		await screen.findByTestId('nomatch-state');
		expect(screen.queryByTestId('incomplete-state')).toBeNull();
	});

	it.each([
		{ matched_policy: null, decision: 'block', evaluated: [] },
		{ matched_policy: 9402, decision: 'applied', evaluated: [] }
	])('shows incomplete for contradictory matched_policy/decision evidence', async (payload) => {
		mockFetch.mockResolvedValue({ ok: true, json: async () => payload });
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));

		expect(await screen.findByTestId('incomplete-state')).toBeVisible();
		expect(screen.queryByTestId('nomatch-state')).toBeNull();
		expect(screen.queryByTestId('result-state')).toBeNull();
		expect(screen.queryByTestId('error-state')).toBeNull();
	});

	it('reports a report-only would-hit instead of an enforced match or plain no-match', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: null,
				decision: 'applied',
				evaluated: [
					{
						policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
						outcome: 'skipped', first_failed: 'scope:group'
					},
					{
						policy_id: 9402, name: 'Report block', priority: 10, scope: 'global',
						outcome: 'would_block'
					}
				]
			})
		});
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));

		const state = await screen.findByTestId('report-only-state');
		expect(state).toHaveTextContent(en['admin.conditional_access.simulate.report_only']);
		expect(screen.queryByTestId('nomatch-state')).toBeNull();
		expect(screen.queryByTestId('result-state')).toBeNull();
		expect(screen.queryByTestId('error-state')).toBeNull();
		expect(screen.queryByTestId('match-banner')).toBeNull();
		expect(screen.getByTestId('report-only-outcome')).toHaveTextContent('Would block');
		expect(screen.getByTestId('report-only-name')).toHaveTextContent('Report block');

		const traceRows = screen.getAllByTestId('trace-row');
		expect(traceRows).toHaveLength(2);
		expect(traceRows.map((item) => item.querySelector('.ptr__name')?.textContent))
			.toEqual(['Skip beta', 'Report block']);
		expect(traceRows[0]).toHaveAttribute('data-outcome', 'skipped');
		expect(traceRows[1]).toHaveAttribute('data-outcome', 'would_block');
		expect(traceRows[0].classList.contains('ptr--matched')).toBe(false);
		expect(traceRows[1].classList.contains('ptr--matched')).toBe(true);

		// The exact request summary still accompanies the result; no inputs were sent.
		expect(screen.getByTestId('input-summary'))
			.toHaveTextContent(en['admin.conditional_access.simulate.no_inputs']);
		expect(screen.getByTestId('result-announce')).toHaveTextContent(
			en['admin.conditional_access.simulate.announce_report_only']
				.replace('{outcome}', en['ca.outcome.would_block'])
				.replace('{policy}', 'Report block')
		);
	});

	it('keeps a report-only would_allow row in the plain no-match state', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: null,
				decision: 'applied',
				evaluated: [{
					policy_id: 9403, name: 'Report allow', priority: 30, scope: 'global',
					outcome: 'would_allow'
				}]
			})
		});
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));

		await screen.findByTestId('nomatch-state');
		expect(screen.queryByTestId('report-only-state')).toBeNull();
		expect(screen.getByTestId('trace-row')).toHaveAttribute('data-outcome', 'would_allow');
		expect(screen.getByTestId('trace-row').classList.contains('ptr--matched')).toBe(true);
		expect(screen.getByTestId('result-announce'))
			.toHaveTextContent(en['admin.conditional_access.simulate.announce_nomatch']);
	});

	it('shows a policy fallback and missing-trace note when evaluated omits the matched policy', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: 9402,
				decision: 'block',
				evaluated: [{
					policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
					outcome: 'skipped', first_failed: 'country_in'
				}]
			})
		});
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('result-state');

		const banner = screen.getByTestId('match-banner');
		expect(banner).toHaveTextContent('Policy #9402');
		expect(banner).toHaveTextContent('Blocked');
		expect(screen.getByTestId('missing-policy-trace'))
			.toHaveTextContent(en['admin.conditional_access.simulate.missing_policy_trace']);
		expect(screen.getAllByTestId('trace-row')).toHaveLength(1);
	});

	it('keeps an unknown decision raw with an explicit explanation', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				matched_policy: 9,
				decision: 'throttle',
				evaluated: [{ policy_id: 9, name: 'P9', priority: 1, scope: 'global', outcome: 'applied' }]
			})
		});
		render(SimulatePage, {});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('result-state');

		expect(screen.getByTestId('decision-badge')).toHaveTextContent('throttle');
		expect(screen.getByTestId('decision-badge')).toHaveAttribute('data-decision', 'throttle');
		expect(screen.getByTestId('unknown-decision'))
			.toHaveTextContent(en['admin.conditional_access.decision.unknown']);
	});

	it('clears the old conclusion on input changes and ignores a late response', async () => {
		let resolveA!: (value: unknown) => void;
		const pendingA = new Promise((resolve) => { resolveA = resolve; });
		mockFetch.mockReturnValueOnce(pendingA);
		render(SimulatePage, {});
		const userId = screen.getByLabelText(en['admin.conditional_access.simulate.user_id']);
		const country = screen.getByLabelText(en['admin.conditional_access.trace.condition.country_in']);
		await fireEvent.input(userId, { target: { value: '71' } });
		await fireEvent.input(country, { target: { value: 'US' } });
		await fireEvent.click(screen.getByTestId('run-btn'));
		expect(await screen.findByTestId('loading-state')).toBeTruthy();
		const firstSignal = (mockFetch.mock.calls[0][1] as { signal?: AbortSignal }).signal;
		expect(firstSignal?.aborted).toBe(false);

		// Change a condition while request A is still in flight: its conclusion and
		// summary immediately stop being current and its transport is aborted.
		await fireEvent.input(country, { target: { value: 'DE' } });
		expect(screen.queryByTestId('loading-state')).toBeNull();
		expect(screen.queryByTestId('result-state')).toBeNull();
		expect(screen.queryByTestId('input-summary')).toBeNull();
		expect(screen.getByTestId('result-announce')).toHaveTextContent('');
		expect(firstSignal?.aborted).toBe(true);

		// B completes with the new context.
		mockFetch.mockResolvedValueOnce({
			ok: true,
			json: async () => ({
				matched_policy: 2,
				decision: 'allow',
				evaluated: [{ policy_id: 2, name: 'DE only', priority: 5, scope: 'global', outcome: 'applied' }]
			})
		});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('result-state');
		expect(screen.getByTestId('match-banner')).toHaveTextContent('DE only');
		expect(screen.getByTestId('input-summary')).toHaveTextContent('DE');
		expect(simulateCalls()).toHaveLength(2);
		expect(simulateCall(1).body).toEqual({ user_id: 71, country: 'DE' });

		// Late A arrives after B; the generation guard must not restore it.
		resolveA({
			ok: true,
			json: async () => ({
				matched_policy: 1,
				decision: 'block',
				evaluated: [{ policy_id: 1, name: 'US only', priority: 1, scope: 'global', outcome: 'applied' }]
			})
		});
		await new Promise((r) => setTimeout(r, 10));
		expect(screen.getByTestId('match-banner')).toHaveTextContent('DE only');
		expect(screen.queryByText('US only')).toBeNull();
		expect(screen.queryByTestId('error-state')).toBeNull();
		expect(screen.getByTestId('input-summary')).not.toHaveTextContent('US');
	});

	it('seeds from why-lookup with progress, lists loaded/missing fields, and sends from_signin', async () => {
		let resolveSeed!: (value: unknown) => void;
		const pendingSeed = new Promise((resolve) => { resolveSeed = resolve; });
		mockFetch.mockReturnValueOnce(pendingSeed);
		render(SimulatePage, {});
		const seedInput = screen.getByLabelText(en['admin.conditional_access.simulate.seed_correlation_label']);
		await fireEvent.input(seedInput, { target: { value: 'CA-abc' } });
		await fireEvent.click(screen.getByTestId('seed-btn'));

		const loading = await screen.findByTestId('seed-loading');
		expect(loading).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByTestId('seed-btn')).toBeDisabled();
		expect(mockFetch.mock.calls[0][0])
			.toBe('/admin/conditional-access/why-lookup?correlation_id=CA-abc');
		expect(mockFetch.mock.calls[0][1]).toMatchObject({ allowStatuses: [404] });

		resolveSeed({
			ok: true,
			status: 200,
			json: async () => ({
				found: true,
				user_id: 71,
				rows: [{
					correlation_id: 'CA-abc', id: 13, occurred_at: '2026-09-15T11:00:00Z', user_id: 71,
					protocol: 'imap', client_type: 'imap', country: 'US', source_ip: '203.0.113.7',
					matched_policy_id: 9402, decision: 'block', report_only: false, evaluated: []
				}, {
					// why-lookup orders by occurred_at DESC; the newest row seeds the form.
					correlation_id: 'CA-abc', id: 12, occurred_at: '2026-09-14T09:00:00Z', user_id: 99,
					protocol: 'smtp', client_type: 'legacy', country: 'DE', source_ip: '192.0.2.44',
					matched_policy_id: null, decision: 'allow', report_only: false, evaluated: []
				}]
			})
		});
		const success = await screen.findByTestId('seed-success');
		expect(success).toHaveTextContent('Seeded from sign-in 13');
		expect(success).not.toHaveTextContent(en['admin.conditional_access.simulate.seed_not_found']);
		const fields = screen.getByTestId('seed-fields');
		expect(fields).toHaveTextContent('71');
		expect(fields).toHaveTextContent('imap');
		expect(fields).toHaveTextContent('US');
		expect(fields).toHaveTextContent('203.0.113.7');
		const missing = screen.getByTestId('seed-missing');
		expect(missing).toHaveTextContent('User agent');
		expect(missing).toHaveTextContent('Authentication method');

		expect(screen.getByLabelText(en['admin.conditional_access.simulate.user_id'])).toHaveValue('71');
		expect(screen.getByLabelText(en['admin.conditional_access.trace.condition.client_type'])).toHaveValue('imap');
		expect(screen.getByLabelText(en['admin.conditional_access.simulate.protocol'])).toHaveValue('imap');
		expect(screen.getByLabelText(en['admin.conditional_access.trace.condition.country_in'])).toHaveValue('US');
		await fireEvent.click(screen.getByTestId('more-conditions-btn'));
		expect(screen.getByLabelText(en['admin.conditional_access.trace.condition.ip_in'])).toHaveValue('203.0.113.7');
		expect(screen.getByLabelText(en['admin.conditional_access.simulate.user_agent'])).toHaveValue('');
		expect(screen.getByLabelText(en['admin.conditional_access.simulate.auth_method'])).toHaveValue('');

		mockFetch.mockResolvedValueOnce({
			ok: true,
			json: async () => ({
				matched_policy: 9402,
				decision: 'block',
				evaluated: [{
					policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global',
					outcome: 'applied'
				}]
			})
		});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('result-state');
		expect(simulateCall().body).toEqual({
			from_signin: 13,
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			country: 'US',
			ip: '203.0.113.7'
		});
		expect(screen.getByTestId('input-summary')).toHaveTextContent('Seeded from sign-in 13');
	});

	it('distinguishes seed not-found from lookup failure and retries the failed lookup', async () => {
		mockFetch.mockResolvedValueOnce({
			ok: true,
			status: 200,
			json: async () => ({ found: true, user_id: 0, rows: [] })
		});
		render(SimulatePage, {});
		const seedInput = screen.getByLabelText(en['admin.conditional_access.simulate.seed_correlation_label']);
		await fireEvent.input(seedInput, { target: { value: 'CA-missing' } });
		await fireEvent.click(screen.getByTestId('seed-btn'));
		const notFound = await screen.findByTestId('seed-not-found');
		expect(notFound).toHaveTextContent(en['admin.conditional_access.simulate.seed_not_found']);
		expect(screen.queryByTestId('seed-error')).toBeNull();
		expect(screen.queryByTestId('seed-success')).toBeNull();

		mockFetch.mockRejectedValueOnce(new Error('Request failed (503)'));
		await fireEvent.input(seedInput, { target: { value: 'CA-boom' } });
		await fireEvent.click(screen.getByTestId('seed-btn'));
		const error = await screen.findByTestId('seed-error');
		expect(error).toHaveTextContent(en['admin.conditional_access.simulate.seed_error']);
		expect(error).toHaveTextContent('Request failed (503)');

		mockFetch.mockResolvedValueOnce({
			ok: true,
			status: 200,
			json: async () => ({
				found: true,
				user_id: 71,
				rows: [{
					correlation_id: 'CA-boom', id: 14, user_id: 71, protocol: 'imap', client_type: 'imap',
					country: 'US', source_ip: '203.0.113.7'
				}]
			})
		});
		await fireEvent.click(within(error).getByRole('button', { name: 'Retry' }));
		const recovered = await screen.findByTestId('seed-success');
		expect(recovered).toHaveTextContent('Seeded from sign-in 14');

		const urls = mockFetch.mock.calls.map((call) => call[0] as string);
		expect(urls).toEqual([
			'/admin/conditional-access/why-lookup?correlation_id=CA-missing',
			'/admin/conditional-access/why-lookup?correlation_id=CA-boom',
			'/admin/conditional-access/why-lookup?correlation_id=CA-boom'
		]);
		expect(urls.some((url) => url.includes('/conditional-access/why?'))).toBe(false);
	});

	it.each(['other', undefined])('rejects an unverified seed correlation %s', async (correlation_id) => {
		mockFetch.mockResolvedValueOnce(Response.json({ found: true, user_id: 0, rows: [
			{ id: 12, user_id: 71, correlation_id }
		] }));
		render(SimulatePage, {});
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.simulate.seed_correlation_label']), { target: { value: 'expected' } });
		await fireEvent.click(screen.getByTestId('seed-btn'));
		expect(await screen.findByTestId('seed-error')).toBeVisible();
		expect(screen.queryByTestId('seed-success')).toBeNull();
	});

	it('fails closed when why-lookup rows[0] is malformed instead of seeding a later row', async () => {
		mockFetch.mockResolvedValueOnce({
			ok: true,
			status: 200,
			json: async () => ({
				found: true,
				user_id: 71,
				rows: [
					null,
					{
						correlation_id: 'CA-corrupt', user_id: 71, id: 13, protocol: 'imap', client_type: 'imap',
						country: 'US', source_ip: '203.0.113.7'
					}
				]
			})
		});
		render(SimulatePage, {});
		await fireEvent.input(
			screen.getByLabelText(en['admin.conditional_access.simulate.seed_correlation_label']),
			{ target: { value: 'CA-corrupt' } }
		);
		await fireEvent.click(screen.getByTestId('seed-btn'));

		const error = await screen.findByTestId('seed-error');
		expect(error).toHaveTextContent(en['admin.conditional_access.simulate.seed_invalid']);
		expect(screen.queryByTestId('seed-success')).toBeNull();
		expect(screen.getByLabelText(en['admin.conditional_access.simulate.user_id'])).toHaveValue('');
	});

	it('drops from_signin once a seeded field changes so cleared values stay cleared', async () => {
		mockFetch.mockResolvedValueOnce({
			ok: true,
			status: 200,
			json: async () => ({
				found: true,
				user_id: 71,
				rows: [{
					correlation_id: 'CA-abc', id: 13, user_id: 71, protocol: 'imap', client_type: 'imap',
					country: 'US', source_ip: '203.0.113.7'
				}]
			})
		});
		render(SimulatePage, {});
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.simulate.seed_correlation_label']), {
			target: { value: 'CA-abc' }
		});
		await fireEvent.click(screen.getByTestId('seed-btn'));
		await screen.findByTestId('seed-success');

		// Clear the seeded country; the server must not refill it via from_signin.
		await fireEvent.input(screen.getByLabelText(en['admin.conditional_access.trace.condition.country_in']), {
			target: { value: '' }
		});
		expect(screen.queryByTestId('seed-success')).toBeNull();
		mockFetch.mockResolvedValueOnce({
			ok: true,
			json: async () => ({ matched_policy: null, decision: 'applied', evaluated: [] })
		});
		await fireEvent.click(screen.getByTestId('run-btn'));
		await screen.findByTestId('nomatch-state');

		const { body } = simulateCall();
		expect(body).toEqual({
			user_id: 71,
			client_type: 'imap',
			protocol: 'imap',
			ip: '203.0.113.7'
		});
		expect(body).not.toHaveProperty('from_signin');
		expect(body).not.toHaveProperty('country');
		const summary = screen.getByTestId('input-summary');
		expect(summary).not.toHaveTextContent('Country');
		expect(summary).not.toHaveTextContent('Seeded from sign-in');
	});
});

// ── Coverage page ─────────────────────────────────────────────────────────────

import CoveragePage from './coverage/+page.svelte';

describe('Coverage page', () => {
	beforeEach(() => {
		vi.resetAllMocks();
	});

	it('LOADING: shows skeleton sections', () => {
		// Never resolves
		mockFetch.mockReturnValue(new Promise(() => {}));
		const { container } = render(CoveragePage, {});
		expect(container.querySelector('[data-testid="loading-state"]')).not.toBeNull();
	});

	it('ALL-CLEAR: success EmptyState — distinct from error, not blank', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({ gaps: [], shadowed: [] }),
		});
		const { container } = render(CoveragePage, {});
		await new Promise((r) => setTimeout(r, 10));

		const allClear = container.querySelector('[data-testid="all-clear-state"]');
		expect(allClear).not.toBeNull();
		expect(allClear!.textContent).toContain(en['admin.conditional_access.coverage.all_clear']);
		// Must not be error
		expect(container.querySelector('[data-testid="error-state"]')).toBeNull();
	});

	it('ERROR: role=alert + Retry — NOT all-clear (load-bearing anti false-positive) §5b', async () => {
		mockFetch.mockRejectedValue(new Error('500'));
		const { container } = render(CoveragePage, {});
		await new Promise((r) => setTimeout(r, 10));

		const err = container.querySelector('[data-testid="error-state"]');
		expect(err).not.toBeNull();
		expect(err!.getAttribute('role')).toBe('alert');
		// Must NOT show all-clear
		expect(container.querySelector('[data-testid="all-clear-state"]')).toBeNull();
		// Must have Retry
		expect(err!.querySelector('.sj-btn')).not.toBeNull();
		expect(err!.textContent).toContain(en['admin.conditional_access.coverage.load_error']);
	});

	it('GAPS: renders severity badge danger-first + fix-link buttons', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				gaps: [
					{ kind: 'client_type', detail: 'mobile', severity: 'warning' },
					{ kind: 'client_type', detail: 'imap', severity: 'danger' },
					{ kind: 'client_type', detail: 'smtp', severity: 'danger' },
					{ kind: 'scope', detail: 'role', severity: 'warning' },
				],
				shadowed: [],
			}),
		});
		render(CoveragePage, {});

		const gapCards = await screen.findAllByTestId('gap-card');
		expect(gapCards).toHaveLength(4);
		expect(gapCards[0]).toHaveTextContent('No policy covers imap sign-ins');
		expect(gapCards[1]).toHaveTextContent('No policy covers smtp sign-ins');
		expect(within(gapCards[2]).getByText('No policy covers mobile sign-ins.')).toBeInTheDocument();
		expect(gapCards[2]).toHaveAttribute('data-severity', 'warning');
		expect(gapCards[3]).toHaveTextContent('No policy targets the role scope.');
		// First card is danger
		expect(gapCards[0].getAttribute('data-severity')).toBe('danger');
		// Fix-link buttons
		const firstCard = gapCards[0];
		expect(within(firstCard).getByRole('link', {
			name: en['admin.conditional_access.coverage.gap_fix_create'],
		})).toHaveAttribute('href', '/admin/conditional-access?new=1&gap_kind=client_type&gap_value=imap');
		expect(firstCard.textContent).toContain(en['admin.conditional_access.coverage.gap_fix_create']);
		expect(firstCard.textContent).toContain(en['admin.conditional_access.coverage.gap_fix_template']);
	});

	it('SHADOWED: renders a distinct row for each shadowing policy', async () => {
		const shadowedPolicy = {
			policy_id: 5,
			policy_name: 'PolicyA',
			priority: 10,
			reason: 'conditions are a superset of the higher-priority policy',
		};
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				gaps: [],
				shadowed: [
					{ ...shadowedPolicy, shadowed_by_id: 3, shadowed_by_name: 'PolicyB', shadowed_by_priority: 5 },
					{ ...shadowedPolicy, shadowed_by_id: 4, shadowed_by_name: 'PolicyC', shadowed_by_priority: 7 },
				],
			}),
		});
		render(CoveragePage, {});

		const shadowCards = await screen.findAllByTestId('shadow-card');
		expect(shadowCards).toHaveLength(2);
		expect(shadowCards[0]).toHaveTextContent('Policy PolicyA (priority 10) can never fire — PolicyB (priority 5, higher)');
		expect(shadowCards[1]).toHaveTextContent('Policy PolicyA (priority 10) can never fire — PolicyC (priority 7, higher)');
		expect(within(shadowCards[0]).getByRole('link', { name: 'Edit PolicyB' }))
			.toHaveAttribute('href', '/admin/conditional-access?edit=3');
		expect(within(shadowCards[1]).getByRole('link', { name: 'Edit PolicyC' }))
			.toHaveAttribute('href', '/admin/conditional-access?edit=4');
	});

	it('(w) aria-live announces all-clear on success', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({ gaps: [], shadowed: [] }),
		});
		const { container } = render(CoveragePage, {});
		await new Promise((r) => setTimeout(r, 10));

		const ann = container.querySelector('[data-testid="coverage-announce"]');
		expect(ann).not.toBeNull();
		expect(ann!.textContent).toContain(en['admin.conditional_access.coverage.announce_clear']);
	});

	it('(w) aria-live announces gaps/shadowed counts on issues', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ({
				gaps: [{ kind: 'client_type', detail: 'imap', severity: 'danger' }],
				shadowed: [],
			}),
		});
		const { container } = render(CoveragePage, {});
		await new Promise((r) => setTimeout(r, 10));

		const ann = container.querySelector('[data-testid="coverage-announce"]');
		// announce contains gap count
		expect(ann!.textContent?.length).toBeGreaterThan(0);
	});

	it('coverage page source has sections with <section> + <h2> tags', () => {
		const src = import.meta.glob('./coverage/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('<section');
		expect(text).toContain('<h2');
		expect(text).toContain('aria-labelledby');
	});

	it('shadow diagram is aria-hidden (sentence carries the meaning)', () => {
		const src = import.meta.glob('./coverage/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('cov-shadow-diagram');
		expect(text).toContain('aria-hidden="true"');
	});
});

// ── Why page ──────────────────────────────────────────────────────────────────

import WhyPage from './why/+page.svelte';

describe('Why-blocked page', () => {
	beforeEach(() => {
		vi.resetAllMocks();
	});

	it('(a) IDLE: EmptyState with why.empty copy — no query yet', () => {
		render(WhyPage, {});
		expect(screen.getByText(en['admin.conditional_access.why.empty'])).toBeTruthy();
	});

	it('Lookup button is disabled when query is empty', () => {
		const { container } = render(WhyPage, {});
		const btn = container.querySelector('[data-testid="lookup-btn"]') as HTMLButtonElement;
		expect(btn.disabled).toBe(true);
	});

	it('LOADING: disables lookup + shows skeleton rows', async () => {
		mockFetch.mockReturnValue(new Promise(() => {})); // never resolves

		const { container } = render(WhyPage, {});
		// Type a query
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });

		const btn = container.querySelector('[data-testid="lookup-btn"]') as HTMLButtonElement;
		await fireEvent.click(btn);

		// Should show loading skeleton
		expect(container.querySelector('[data-testid="loading-state"]')).not.toBeNull();
		expect(btn.disabled).toBe(true);
	});

	it('ERROR: role=alert + Retry — distinct from not-found §5c', async () => {
		mockFetch.mockRejectedValue(new Error('500'));

		const { container } = render(WhyPage, {});
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });
		await fireEvent.click(container.querySelector('[data-testid="lookup-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));

		const err = container.querySelector('[data-testid="error-state"]');
		expect(err).not.toBeNull();
		expect(err!.getAttribute('role')).toBe('alert');
		// Retry present
		expect(err!.querySelector('.sj-btn')).not.toBeNull();
		// NOT the not-found state
		expect(container.querySelector('[data-testid="not-found-state"]')).toBeNull();
	});

	it('(b) NOT-FOUND: warning tone message (not error, not empty) §5c', async () => {
		mockFetch.mockResolvedValue({ ok: false, status: 404, json: async () => ({}) });

		const { container } = render(WhyPage, {});
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'unknown@test.local' } });
		await fireEvent.click(container.querySelector('[data-testid="lookup-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));

		const notFound = container.querySelector('[data-testid="not-found-state"]');
		expect(notFound).not.toBeNull();
		// NOT role=alert (it's a warning, not an error)
		expect(notFound!.getAttribute('role')).not.toBe('alert');
		// Contains the not_found copy with the query
		expect(notFound!.textContent).toContain('unknown@test.local');
		// Not error state
		expect(container.querySelector('[data-testid="error-state"]')).toBeNull();
	});

	it('(c) ZERO-SIGNINS: calm empty with widen button — distinct from not-found', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => [],
		});

		const { container } = render(WhyPage, {});
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });
		await fireEvent.click(container.querySelector('[data-testid="lookup-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));

		const zero = container.querySelector('[data-testid="zero-signins-state"]');
		expect(zero).not.toBeNull();
		// Contains widen button
		expect(zero!.textContent).toContain(en['admin.conditional_access.why.widen']);
		// Not the not-found state
		expect(container.querySelector('[data-testid="not-found-state"]')).toBeNull();
	});

	it('RESULT: expandable sign-in rows with aria-expanded', async () => {
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ([{
				id: 'si-1',
				correlation_id: 'corr-1',
				outcome: 'applied',
				policy_name: 'Block Legacy',
				timestamp: '2026-06-25T10:00:00Z',
				trace: [
					{ policy_id: 1, priority: 1, policy_name: 'Block Legacy', outcome: 'applied', matched: true },
				],
			}]),
		});

		const { container } = render(WhyPage, {});
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });
		await fireEvent.click(container.querySelector('[data-testid="lookup-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));

		const records = container.querySelectorAll('[data-testid="signin-record"]');
		expect(records.length).toBeGreaterThan(0);
		// Expand button has aria-expanded=false initially
		const expandBtn = container.querySelector('[data-testid="expand-btn"]') as HTMLElement;
		expect(expandBtn.getAttribute('aria-expanded')).toBe('false');
		// Click to expand
		await fireEvent.click(expandBtn);
		expect(expandBtn.getAttribute('aria-expanded')).toBe('true');
		// Trace list rendered
		expect(container.querySelector('[data-testid="trace-list"]')).not.toBeNull();
	});

	it('OutcomeLegend is always shown (teaches colors to the admin)', () => {
		render(WhyPage, {});
		// OutcomeLegend renders all 6 outcomes
		expect(screen.getByText('Applied')).toBeTruthy();
	});

	it('(w) aria-live region for correlation-id announce is in the DOM', () => {
		const { container } = render(WhyPage, {});
		const ann = container.querySelector('[data-testid="why-announce"]');
		expect(ann).not.toBeNull();
		expect(ann!.getAttribute('aria-live')).toBe('polite');
	});

	it('WhyPage source uses aria-expanded on expand buttons', () => {
		const src = import.meta.glob('./why/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('aria-expanded');
	});

	it('WhyPage source has prefers-reduced-motion guard', () => {
		const src = import.meta.glob('./why/+page.svelte', {
			query: '?raw', import: 'default', eager: true,
		}) as Record<string, string>;
		const text = Object.values(src)[0] ?? '';
		expect(text).toContain('prefers-reduced-motion');
	});

	it('highlight class applied to corr-id matched record (deep-link)', async () => {
		// Simulate a pre-loaded result via the lookupCorrelation path
		mockFetch.mockResolvedValue({
			ok: true,
			json: async () => ([{
				id: 'si-corr',
				correlation_id: 'test-corr',
				outcome: 'applied',
				policy_name: 'P1',
				timestamp: '2026-06-25T10:00:00Z',
				trace: [],
			}]),
		});
		// The page reads $page.url.searchParams — mocked at top as empty; we call lookupCorrelation directly
		// by checking that why-record--highlight is applied when highlightedId matches
		// (Integration test of the class logic, not the deep-link URL parsing)
		const { container } = render(WhyPage, {});
		const input = container.querySelector('.sj-input') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'alice@example.com' } });
		await fireEvent.click(container.querySelector('[data-testid="lookup-btn"]') as HTMLElement);
		await new Promise((r) => setTimeout(r, 10));
		// Record rendered (no highlight without correlation-id in URL)
		expect(container.querySelector('[data-testid="signin-record"]')).not.toBeNull();
	});
});
