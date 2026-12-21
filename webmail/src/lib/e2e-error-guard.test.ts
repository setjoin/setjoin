import { describe, expect, it } from 'vitest';
import { createErrorGuard, isStaticAssetUrl } from '../../e2e/fixtures/error-guard';

describe('e2e fail-closed error guard', () => {
	it('passes cleanly when no faults occur and no rules are declared', () => {
		const guard = createErrorGuard();
		guard.onResponse({ status: 200, url: 'http://localhost:8080/inbox', method: 'GET' });
		guard.onConsole({ type: 'log', text: 'ready' });
		guard.onConsole({ type: 'warning', text: 'deprecated' });
		expect(() => guard.assertClean()).not.toThrow();
	});

	it('rejects rules with blank or missing reasons', () => {
		const guard = createErrorGuard();
		expect(() => guard.allow({ reason: '', pageerror: /boom/ })).toThrow(/reason/i);
		expect(() => guard.allow({ reason: '   ', consoleError: /oops/ })).toThrow(/reason/i);
	});

	it('rejects rules without any matcher', () => {
		const guard = createErrorGuard();
		expect(() => guard.allow({ reason: 'no matcher specified' })).toThrow(/matcher/i);
	});

	it('fails on uncaught pageerror unless matched by a pageerror rule', () => {
		const failing = createErrorGuard();
		failing.onPageError(new Error('Uncaught TypeError: cannot read properties of undefined'));
		expect(() => failing.assertClean()).toThrow(/pageerror/i);

		const allowed = createErrorGuard();
		allowed.allow({
			reason: 'Intentional uncaught exception probe',
			pageerror: /cannot read properties/i,
		});
		allowed.onPageError(new Error('Uncaught TypeError: cannot read properties of undefined'));
		expect(() => allowed.assertClean()).not.toThrow();
	});

	it('keeps approval failures fatal without printing the emailed action', () => {
		const guard = createErrorGuard();
		const url = 'http://localhost/approvals/email/synthetic-claims.synthetic-signature==';
		guard.onResponse({ status: 503, url, method: 'POST' });
		guard.onRequestFailed({ url, method: 'GET', errorText: 'connection failed' });
		guard.onConsole({ type: 'error', text: 'bad link', locationUrl: url });
		guard.onPageError(new Error('cannot fetch ' + url));
		expect(guard.getViolations()).toHaveLength(4);
		for (const fault of guard.getViolations()) {
			expect(fault.message).toContain('/approvals/email/[redacted]');
			expect(fault.message).not.toContain('synthetic-');
		}
		expect(() => guard.assertClean()).toThrow('POST http://localhost/approvals/email/[redacted] -> HTTP 503');

		const allowed = createErrorGuard();
		allowed.allow({ reason: 'test link', http: { method: 'GET', url, status: 400 } });
		expect(() => allowed.assertClean()).toThrow('url=http://localhost/approvals/email/[redacted]');
		allowed.onResponse({ status: 400, method: 'GET', url });
		expect(() => allowed.assertClean()).not.toThrow();
	});

	it('fails on HTTP >= 500 responses and 404s for static build assets', () => {
		const guard500 = createErrorGuard();
		guard500.onResponse({ status: 500, url: 'http://localhost:8080/api/mail', method: 'POST' });
		expect(() => guard500.assertClean()).toThrow(/500/);

		const guard503 = createErrorGuard();
		guard503.onResponse({ status: 503, url: 'http://localhost:8080/api/admin/storage/status', method: 'GET' });
		expect(() => guard503.assertClean()).toThrow(/503/);

		for (const assetUrl of [
			'http://localhost:8080/_app/immutable/entry/app.js',
			'http://localhost:8080/assets/chunk.js?v=1',
			'http://localhost:8080/assets/theme.css',
			'http://localhost:8080/fonts/ibm-plex-sans-400.woff2',
		]) {
			expect(isStaticAssetUrl(assetUrl)).toBe(true);
			const assetGuard = createErrorGuard();
			assetGuard.onResponse({ status: 404, url: assetUrl, method: 'GET' });
			expect(() => assetGuard.assertClean()).toThrow(/404/);
		}

		// Non-asset 404 response by itself is not an HTTP fault
		const api404Guard = createErrorGuard();
		api404Guard.onResponse({ status: 404, url: 'http://localhost:8080/api/missing', method: 'GET' });
		expect(() => api404Guard.assertClean()).not.toThrow();
	});

	it('correlates matched HTTP statuses so Chromium synthetic console lines do not double-fail', () => {
		const guard = createErrorGuard();
		guard.allow({
			reason: 'Storage status returns 503 when Seaweed is unconfigured',
			http: { status: 503, url: /\/api\/admin\/storage\/status$/ },
		});
		guard.onResponse({
			status: 503,
			url: 'http://localhost:8080/api/admin/storage/status',
			method: 'GET',
		});
		guard.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 503 (Service Unavailable)',
			locationUrl: 'http://localhost:8080/api/admin/storage/status',
		});
		expect(() => guard.assertClean()).not.toThrow();
	});

	it('correlates matched 4xx HTTP rules with Chromium synthetic console lines', () => {
		const guard = createErrorGuard();
		guard.allow({
			reason: 'Stale slot conflict returns 409',
			http: { status: 409, url: /\/api\/public\/booking\/.*\/book$/ },
		});
		guard.onResponse({
			status: 409,
			url: 'http://localhost:8080/api/public/booking/slot-1/book',
			method: 'POST',
		});
		guard.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 409 (Conflict)',
			locationUrl: 'http://localhost:8080/api/public/booking/slot-1/book',
		});
		expect(() => guard.assertClean()).not.toThrow();
	});

	it('allows 401 synthetic console errors only for standard unauthenticated bootstrap probes', () => {
		for (const probeUrl of [
			'http://localhost:8080/auth/me',
			'http://localhost:8080/.well-known/jmap',
			'http://localhost:8080/jmap/session?foo=1',
		]) {
			const guard = createErrorGuard();
			guard.onResponse({ status: 401, url: probeUrl, method: 'GET' });
			guard.onConsole({
				type: 'error',
				text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
				locationUrl: probeUrl,
			});
			expect(() => guard.assertClean()).not.toThrow();
		}

		// Non-bootstrap 401 (e.g. /auth/login) must still fail unless explicitly allowed
		const login401 = createErrorGuard();
		login401.onResponse({ status: 401, url: 'http://localhost:8080/auth/login', method: 'POST' });
		login401.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
			locationUrl: 'http://localhost:8080/auth/login',
		});
		expect(() => login401.assertClean()).toThrow(/console/i);
	});

	it('consumes bootstrap 401 allowance 1-to-1 and fails closed on a second unrelated 401 console error', () => {
		// Case 1: /auth/me 401 + 1 correlated console error (with locationUrl) consumes the allowance,
		// so a subsequent unrelated 401 console error without locationUrl fails closed.
		const afterLocated = createErrorGuard();
		afterLocated.onResponse({ status: 401, url: 'http://localhost:8080/auth/me', method: 'GET' });
		afterLocated.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
			locationUrl: 'http://localhost:8080/auth/me',
		});
		expect(() => afterLocated.assertClean()).not.toThrow();

		afterLocated.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
		});
		expect(() => afterLocated.assertClean()).toThrow(/console/i);

		// Case 2: /auth/me 401 + 1 unlocated console error consumes the allowance,
		// so a second unlocated 401 console error fails closed.
		const afterUnlocated = createErrorGuard();
		afterUnlocated.onResponse({ status: 401, url: 'http://localhost:8080/auth/me', method: 'GET' });
		afterUnlocated.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
		});
		expect(() => afterUnlocated.assertClean()).not.toThrow();

		afterUnlocated.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
		});
		expect(() => afterUnlocated.assertClean()).toThrow(/console/i);

		// Case 3: /auth/me 401 followed by a 401 console error with a non-bootstrap locationUrl fails closed.
		const nonBootstrapLocation = createErrorGuard();
		nonBootstrapLocation.onResponse({ status: 401, url: 'http://localhost:8080/auth/me', method: 'GET' });
		nonBootstrapLocation.onConsole({
			type: 'error',
			text: 'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
			locationUrl: 'http://localhost:8080/api/private',
		});
		expect(() => nonBootstrapLocation.assertClean()).toThrow(/console/i);
	});

	it('fails on unexpected console.error unless matched by a consoleError rule', () => {
		const failing = createErrorGuard();
		failing.onConsole({ type: 'error', text: 'Svelte hydration mismatch' });
		expect(() => failing.assertClean()).toThrow(/Svelte hydration mismatch/);

		const allowed = createErrorGuard();
		allowed.allow({
			reason: 'Expected console warning during fault test',
			consoleError: /expected offline failure/,
		});
		allowed.onConsole({ type: 'error', text: 'expected offline failure in store' });
		expect(() => allowed.assertClean()).not.toThrow();
	});

	it('counts only unexpected static asset network changes and keeps every fault', () => {
		const guard = createErrorGuard();
		const failure = { method: 'GET', errorText: 'net::ERR_NETWORK_CHANGED' };
		guard.onRequestFailed({ ...failure, url: '/_app/immutable/chunk.js' });
		expect(() => guard.assertClean()).toThrow(/1 static asset request failed with net::ERR_NETWORK_CHANGED/);
		guard.onRequestFailed({ ...failure, url: '/theme.css?v=2' });
		guard.onRequestFailed({ ...failure, url: '/api/session' });
		guard.onRequestFailed({ ...failure, url: '/other.js', errorText: 'net::ERR_CONNECTION_RESET' });

		expect(guard.getViolations()).toHaveLength(4);
		expect(() => guard.assertClean({ testPassed: false })).toThrow(
			/2 static asset requests failed with net::ERR_NETWORK_CHANGED/,
		);
		expect(() => guard.assertClean()).toThrow(/other\.js.*ERR_CONNECTION_RESET/);
	});

	it('does not attribute a connection reset to an expected network change', () => {
		const guard = createErrorGuard();
		guard.allow({
			reason: 'Synthetic network transition',
			requestFailed: { url: /expected\.js$/, errorText: 'net::ERR_NETWORK_CHANGED' },
		});
		guard.onRequestFailed({ method: 'GET', url: '/expected.js', errorText: 'net::ERR_NETWORK_CHANGED' });
		guard.onRequestFailed({ method: 'GET', url: '/other.js', errorText: 'net::ERR_CONNECTION_RESET' });

		expect(() => guard.assertClean()).toThrow(/ERR_CONNECTION_RESET/);
		expect(() => guard.assertClean()).not.toThrow(/ERR_NETWORK_CHANGED/);
	});

	it('filters net::ERR_ABORTED on non-static-asset requests, fails on static-asset aborts and other requestfailed events', () => {
		const navAbort = createErrorGuard();
		navAbort.onRequestFailed({
			url: 'http://localhost:8080/api/slow',
			method: 'GET',
			errorText: 'net::ERR_ABORTED',
		});
		expect(() => navAbort.assertClean()).not.toThrow();

		const assetAbort = createErrorGuard();
		assetAbort.onRequestFailed({
			url: 'http://localhost:8080/_app/immutable/chunks/123.js',
			method: 'GET',
			errorText: 'net::ERR_ABORTED',
		});
		expect(() => assetAbort.assertClean()).toThrow(/ERR_ABORTED/);

		const offlineFail = createErrorGuard();
		offlineFail.onRequestFailed({
			url: 'http://localhost:8080/api/public/booking/s/slots?from=1',
			method: 'GET',
			errorText: 'net::ERR_INTERNET_DISCONNECTED',
		});
		expect(() => offlineFail.assertClean()).toThrow(/ERR_INTERNET_DISCONNECTED/);

		const matchedFail = createErrorGuard();
		matchedFail.allow({
			reason: 'Aborted slot fetch test',
			requestFailed: { url: /\/slots/, errorText: 'net::ERR_INTERNET_DISCONNECTED' },
		});
		matchedFail.onRequestFailed({
			url: 'http://localhost:8080/api/public/booking/s/slots?from=1',
			method: 'GET',
			errorText: 'net::ERR_INTERNET_DISCONNECTED',
		});
		expect(() => matchedFail.assertClean()).not.toThrow();
	});

	it('fails closed on unused expected-error rules when test body passed, and skips unused check when test body failed', () => {
		const unused = createErrorGuard();
		unused.allow({
			reason: 'Should have triggered a 500',
			http: { status: 500, url: /\/api\/boom/ },
		});
		expect(() => unused.assertClean({ testPassed: true })).toThrow(/unused/i);

		// When the test body already failed, unused rules do not mask the real failure
		expect(() => unused.assertClean({ testPassed: false })).not.toThrow();

		// When both an unexpected violation occurred AND test body failed, violations still surface
		unused.onPageError(new Error('root crash'));
		expect(() => unused.assertClean({ testPassed: false })).toThrow(/root crash/);
	});

	it('tracks hit counts accurately across multiple rules', () => {
		const guard = createErrorGuard();
		const [r1, r2] = guard.allow(
			{ reason: 'First 500', http: { status: 500, url: /\/a$/ } },
			{ reason: 'Second 500', http: { status: 500, url: /\/b$/ } },
		);
		guard.onResponse({ status: 500, url: 'http://localhost:8080/a', method: 'GET' });
		expect(r1.hitCount).toBe(1);
		expect(r2.hitCount).toBe(0);
		expect(() => guard.assertClean()).toThrow(/Second 500/);

		guard.onResponse({ status: 500, url: 'http://localhost:8080/b', method: 'GET' });
		expect(r2.hitCount).toBe(1);
		expect(() => guard.assertClean()).not.toThrow();
	});
});
