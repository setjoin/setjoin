export interface ExpectedHttpMatcher {
	status?: number | ((status: number) => boolean);
	url?: string | RegExp;
	method?: string;
}

export interface ExpectedRequestFailedMatcher {
	url?: string | RegExp;
	method?: string;
	errorText?: string | RegExp;
}

export interface ExpectedErrorRule {
	reason: string;
	pageerror?: string | RegExp;
	consoleError?: string | RegExp;
	http?: ExpectedHttpMatcher;
	requestFailed?: ExpectedRequestFailedMatcher;
}

export interface TrackedExpectedErrorRule {
	rule: ExpectedErrorRule;
	hitCount: number;
}

export interface ErrorGuardViolation {
	kind: 'pageerror' | 'console' | 'http' | 'requestfailed';
	message: string;
}

export interface ResponseEvent {
	status: number;
	url: string;
	method: string;
}

export interface RequestFailedEvent {
	url: string;
	method: string;
	errorText: string;
}

export interface ConsoleEvent {
	type: string;
	text: string;
	locationUrl?: string;
}

export interface ErrorGuard {
	allow(...rules: ExpectedErrorRule[]): TrackedExpectedErrorRule[];
	onPageError(error: Error | string): void;
	onResponse(event: ResponseEvent): void;
	onRequestFailed(event: RequestFailedEvent): void;
	onConsole(event: ConsoleEvent): void;
	getViolations(): readonly ErrorGuardViolation[];
	getRules(): readonly TrackedExpectedErrorRule[];
	assertClean(options?: { testPassed?: boolean }): void;
}

const BOOTSTRAP_PROBE_RE = /\/(auth\/me|\.well-known\/jmap|jmap\/session)(\?|$)/;
const SYNTHETIC_RESOURCE_ERROR_RE =
	/^Failed to load resource: the server responded with a status of (\d{3})\b/;

/** Return true for built static asset URLs whose 404/abort must fail closed. */
export function isStaticAssetUrl(rawUrl: string): boolean {
	let pathname: string;
	try {
		pathname = new URL(rawUrl, 'http://localhost').pathname;
	} catch {
		pathname = rawUrl.split(/[?#]/, 1)[0] ?? rawUrl;
	}
	return pathname.includes('/_app/') || /\.(?:js|css|woff2)$/i.test(pathname);
}

function matchesPattern(pattern: string | RegExp | undefined, value: string): boolean {
	if (pattern === undefined) return true;
	if (typeof pattern === 'string') return value.includes(pattern);
	if (pattern.global || pattern.sticky) pattern.lastIndex = 0;
	return pattern.test(value);
}

function matchesMethod(expected: string | undefined, actual: string): boolean {
	if (expected === undefined) return true;
	return expected.toUpperCase() === actual.toUpperCase();
}

function matchesHttpRule(rule: ExpectedHttpMatcher, event: ResponseEvent): boolean {
	if (
		rule.status !== undefined &&
		(typeof rule.status === 'function'
			? !rule.status(event.status)
			: rule.status !== event.status)
	) {
		return false;
	}
	if (!matchesPattern(rule.url, event.url)) return false;
	if (!matchesMethod(rule.method, event.method)) return false;
	return true;
}

function matchesRequestFailedRule(
	rule: ExpectedRequestFailedMatcher,
	event: RequestFailedEvent,
): boolean {
	if (!matchesPattern(rule.url, event.url)) return false;
	if (!matchesMethod(rule.method, event.method)) return false;
	if (!matchesPattern(rule.errorText, event.errorText)) return false;
	return true;
}

function validateRule(rule: ExpectedErrorRule): void {
	if (typeof rule.reason !== 'string' || rule.reason.trim().length === 0) {
		throw new Error('allowExpectedErrors rule requires a non-empty reason');
	}
	const hasMatcher =
		rule.pageerror !== undefined ||
		rule.consoleError !== undefined ||
		rule.http !== undefined ||
		rule.requestFailed !== undefined;
	if (!hasMatcher) {
		throw new Error(
			`allowExpectedErrors rule "${rule.reason}" must define at least one matcher (pageerror, consoleError, http, or requestFailed)`,
		);
	}
}

// Match the original event. Diagnostics must never print an approval capability.
function redactApprovalLink(message: string): string {
	return message.replace(/\/approvals\/email\/[\w=.%-]+/g, '/approvals/email/[redacted]');
}

function describeRule(rule: ExpectedErrorRule): string {
	const parts: string[] = [];
	if (rule.pageerror !== undefined) parts.push(`pageerror=${String(rule.pageerror)}`);
	if (rule.consoleError !== undefined) parts.push(`consoleError=${String(rule.consoleError)}`);
	if (rule.http !== undefined) {
		const httpParts = [
			rule.http.status !== undefined ? `status=${String(rule.http.status)}` : '',
			rule.http.method ? `method=${rule.http.method}` : '',
			rule.http.url !== undefined ? `url=${String(rule.http.url)}` : '',
		].filter(Boolean);
		parts.push(`http(${httpParts.join(', ')})`);
	}
	if (rule.requestFailed !== undefined) {
		const rfParts = [
			rule.requestFailed.method ? `method=${rule.requestFailed.method}` : '',
			rule.requestFailed.url !== undefined ? `url=${String(rule.requestFailed.url)}` : '',
			rule.requestFailed.errorText !== undefined
				? `errorText=${String(rule.requestFailed.errorText)}`
				: '',
		].filter(Boolean);
		parts.push(`requestFailed(${rfParts.join(', ')})`);
	}
	return `[${parts.join(' ')}] reason="${rule.reason}"`;
}

/**
 * Create a per-test fail-closed fault tracker for Playwright page events.
 * Pure and runtime-agnostic so unit tests and browser fixtures share one contract.
 */
export function createErrorGuard(): ErrorGuard {
	const trackedRules: TrackedExpectedErrorRule[] = [];
	const violations: ErrorGuardViolation[] = [];
	const record = ({ kind, message }: ErrorGuardViolation) => {
		violations.push({ kind, message: redactApprovalLink(message) });
	};
	const matchedHttpStatuses = new Set<number>();
	let pendingBootstrap401ConsoleErrors = 0;
	let networkChangedAssets = 0;

	function findAndHitRule(predicate: (rule: ExpectedErrorRule) => boolean): boolean {
		const candidates = trackedRules.filter((entry) => predicate(entry.rule));
		if (candidates.length === 0) return false;
		const target = candidates.find((entry) => entry.hitCount === 0) ?? candidates[0];
		target.hitCount += 1;
		return true;
	}

	return {
		allow(...rules: ExpectedErrorRule[]): TrackedExpectedErrorRule[] {
			const added: TrackedExpectedErrorRule[] = [];
			for (const rule of rules) {
				validateRule(rule);
				const entry: TrackedExpectedErrorRule = { rule, hitCount: 0 };
				trackedRules.push(entry);
				added.push(entry);
			}
			return added;
		},

		onPageError(error: Error | string): void {
			const message = error instanceof Error ? error.message : String(error);
			const fullText = error instanceof Error ? (error.stack ?? error.message) : String(error);
			const matched = findAndHitRule(
				(rule) =>
					rule.pageerror !== undefined &&
					(matchesPattern(rule.pageerror, message) || matchesPattern(rule.pageerror, fullText)),
			);
			if (!matched) {
				record({ kind: 'pageerror', message });
			}
		},

		onResponse(event: ResponseEvent): void {
			if (event.status === 401 && BOOTSTRAP_PROBE_RE.test(event.url)) {
				pendingBootstrap401ConsoleErrors += 1;
			}
			if (event.status >= 400) {
				const matched = findAndHitRule(
					(rule) => rule.http !== undefined && matchesHttpRule(rule.http, event),
				);
				if (matched) {
					matchedHttpStatuses.add(event.status);
					return;
				}
			}
			if (event.status >= 500) {
				record({
					kind: 'http',
					message: `${event.method.toUpperCase()} ${event.url} -> HTTP ${event.status}`,
				});
				return;
			}
			if (event.status === 404 && isStaticAssetUrl(event.url)) {
				record({
					kind: 'http',
					message: `${event.method.toUpperCase()} ${event.url} -> HTTP 404 (static asset)`,
				});
			}
		},

		onRequestFailed(event: RequestFailedEvent): void {
			const matched = findAndHitRule(
				(rule) =>
					rule.requestFailed !== undefined && matchesRequestFailedRule(rule.requestFailed, event),
			);
			if (matched) return;

			if (event.errorText === 'net::ERR_ABORTED' && !isStaticAssetUrl(event.url)) {
				return;
			}
			if (event.errorText === 'net::ERR_NETWORK_CHANGED' && isStaticAssetUrl(event.url)) {
				networkChangedAssets++;
			}
			record({
				kind: 'requestfailed',
				message: `${event.method.toUpperCase()} ${event.url} (${event.errorText})`,
			});
		},

		onConsole(event: ConsoleEvent): void {
			if (event.type !== 'error') return;

			const matched = findAndHitRule(
				(rule) =>
					rule.consoleError !== undefined && matchesPattern(rule.consoleError, event.text),
			);
			if (matched) return;

			const syntheticMatch = SYNTHETIC_RESOURCE_ERROR_RE.exec(event.text);
			if (syntheticMatch) {
				const status = Number(syntheticMatch[1]);
				if (matchedHttpStatuses.has(status)) return;
				if (status === 401) {
					if (event.locationUrl) {
						if (BOOTSTRAP_PROBE_RE.test(event.locationUrl)) {
							if (pendingBootstrap401ConsoleErrors > 0) {
								pendingBootstrap401ConsoleErrors -= 1;
							}
							return;
						}
					} else if (pendingBootstrap401ConsoleErrors > 0) {
						pendingBootstrap401ConsoleErrors -= 1;
						return;
					}
				}
			}

			record({
				kind: 'console',
				message: event.locationUrl ? `${event.text} [${event.locationUrl}]` : event.text,
			});
		},

		getViolations(): readonly ErrorGuardViolation[] {
			return violations;
		},

		getRules(): readonly TrackedExpectedErrorRule[] {
			return trackedRules;
		},

		assertClean(options: { testPassed?: boolean } = {}): void {
			const testPassed = options.testPassed ?? true;
			if (violations.length > 0) {
				const lines = violations.map((v, i) => `  ${i + 1}. [${v.kind}] ${v.message}`);
				if (networkChangedAssets > 0) {
					const label = networkChangedAssets === 1 ? 'request' : 'requests';
					lines.unshift(
						`${networkChangedAssets} static asset ${label} failed with net::ERR_NETWORK_CHANGED. Check host network events during the run.`,
					);
				}
				throw new Error(
					`E2E fail-closed error guard detected ${violations.length} unexpected browser fault(s):\n${lines.join('\n')}`,
				);
			}
			if (testPassed) {
				const unused = trackedRules.filter((entry) => entry.hitCount === 0);
				if (unused.length > 0) {
					const lines = unused.map((entry, i) => `  ${i + 1}. ${redactApprovalLink(describeRule(entry.rule))}`);
					throw new Error(
						`E2E fail-closed error guard detected ${unused.length} unused expected-error rule(s) (stale allowance):\n${lines.join('\n')}`,
					);
				}
			}
		},
	};
}
