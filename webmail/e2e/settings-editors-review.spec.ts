import { expect, test, type Locator, type Page } from './fixtures/test';
import AxeBuilder from '@axe-core/playwright';

/**
 * #905 browser review: real Chromium against the built SPA with route-mocked
 * settings envelopes. Covers T65 (German welcome-email long copy at 320/390/768/1280,
 * keyboard insertion, reachable actions, test-save-discard receipts) and T34/T35
 * (quick steps, templates, read-only rules, signatures) at narrow widths with
 * touch and keyboard. No backend, database or real mail is required.
 */

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'];
// The review asks for serious/critical failures; moderate findings in shared
// primitives are outside this task's scope.
const FAILING_IMPACTS = new Set(['critical', 'serious']);
const TOUCH_MIN = 44;
const TOUCH_EPSILON = 0.5;

interface WelcomeLocale {
	subject: string;
	body_text: string;
	body_html: string;
}

interface WelcomeConfig {
	enabled: boolean;
	default_locale: string;
	locales: Record<string, WelcomeLocale>;
}

interface QuickStepFixture {
	id: string;
	name: string;
	icon: string;
	position: number;
	actions: Array<{ type: string; params?: Record<string, string> }>;
}

interface TemplateFixture {
	id: string;
	name: string;
	subject: string;
	bodyHtml: string;
}

interface RuleFixture {
	id: number;
	name: string;
	enabled: boolean;
	priority: number;
	runOn: 'server' | 'client' | 'both';
	stopProcessing: boolean;
	conditions: unknown;
	actions: unknown[];
}

interface SignatureFixture {
	id: number;
	alias_email: string;
	signature_html: string;
	signature_text: string;
	default_for: 'new' | 'reply' | 'both' | 'none';
}

const EMPTY_LOCALE: WelcomeLocale = { subject: '', body_text: '', body_html: '' };
const EN_CONTENT: WelcomeLocale = {
	subject: 'Welcome {{DisplayName}}',
	body_text: 'Open {{WebmailURL}}',
	body_html: '<p>Welcome</p>',
};
const MODIFIED_MARKER = 'Aktivierungscode';

const LONG_DE_SUBJECT =
	'Willkommen bei {{OrgName}}, {{DisplayName}} – Ihr neues Postfach wartet auf Sie und Ihre ersten Schritte zur sicheren Einrichtung';
const LONG_DE_BODY = [
	'Hallo {{DisplayName}},',
	'',
	'willkommen bei {{OrgName}}! Ihr neues Postfach {{Email}} ist eingerichtet und kann ab sofort unter {{WebmailURL}} genutzt werden. Melden Sie sich bitte mit dem Benutzernamen {{Username}} an und prüfen Sie zuerst Ihre Kontaktdaten sowie die Zustellungsverifikation in den Einstellungen.',
	'',
	'Die Datenschutzerklärung und die Nutzungsbedingungen finden Sie jederzeit in Ihrem Postfach. Bei Fragen zur Postfachbereitstellung, zur Informationssicherheit oder zur Zustellung von Nachrichten erreichen Sie unser Team unter der Adresse postfachbereitstellung-und-informationssicherheit@subdomain.example.test.',
	'',
	'Bitte beachten Sie, dass weitergeleitete Nachrichten und Anhänge ausschließlich über die verschlüsselte Verbindung abgerufen werden sollten. Wir wünschen Ihnen einen guten Start und eine erfolgreiche Zusammenarbeit.',
].join('\n');
const LONG_DE_HTML =
	'<p>Hallo {{DisplayName}}, willkommen bei {{OrgName}}.</p><p>Ihr Postfach <strong>{{Email}}</strong> ist eingerichtet. Anmeldename: {{Username}}.</p><p><a href="https://mail.example.test/einrichtung/zustellungsverifikation-und-datenschutzerklaerung">Einrichtung und Datenschutzerklärung öffnen</a></p>';

const MODIFIED_DE_SUBJECT =
	'Ihre Willkommensnachricht für {{DisplayName}} bei {{OrgName}} – bitte prüfen Sie die Ersteinrichtung und die Zustellungsverifikation in Ruhe';
const MODIFIED_DE_BODY = [
	'Hallo {{DisplayName}},',
	'',
	'vielen Dank, dass Sie {{OrgName}} für Ihre Kommunikation nutzen. Ihr neues Postfach {{Email}} ist vollständig eingerichtet und über {{WebmailURL}} erreichbar. Bitte hinterlegen Sie zunächst Ihren persönlichen Aktivierungscode in den Sicherheitseinstellungen, damit die Zustellungsverifikation abgeschlossen werden kann.',
	'',
	'Für Rückfragen zur Einrichtung, zu Weiterleitungen oder zu Anhängen erreichen Sie unser Team unter postfachbereitstellung-und-informationssicherheit@subdomain.example.test. Weitere Hinweise zu Datenschutz, Aufbewahrung und verschlüsselter Zustellung finden Sie in den Einstellungen Ihres Postfachs.',
	'',
	'Wir wünschen Ihnen eine erfolgreiche Zusammenarbeit und einen guten Start mit {{OrgName}}.',
].join('\n');
const MODIFIED_DE_HTML =
	'<p>Hallo {{DisplayName}}, willkommen bei <strong>{{OrgName}}</strong>.</p><p>Ihr Postfach {{Email}} ist eingerichtet; der Anmeldename lautet {{Username}}.</p><p><a href="https://mail.example.test/einrichtung/aktivierungscode-und-zustellungsverifikation-fuer-neue-postfaecher">Aktivierung und Zustellungsverifikation öffnen</a></p><p>Bei Fragen erreichen Sie unser Team unter postfachbereitstellung-und-informationssicherheit@subdomain.example.test.</p>';

function welcomeConfig(): WelcomeConfig {
	return {
		enabled: true,
		default_locale: 'de',
		locales: {
			en: { ...EN_CONTENT },
			zh: { ...EMPTY_LOCALE },
			de: {
				subject: LONG_DE_SUBJECT,
				body_text: LONG_DE_BODY,
				body_html: LONG_DE_HTML,
			},
		},
	};
}

const QUICK_STEP_FIXTURES: QuickStepFixture[] = [
	{
		id: 'qs-1',
		name: 'File receipt',
		icon: 'FileText',
		position: 0,
		actions: [{ type: 'mark_read' }, { type: 'categorize', params: { category: 'Receipts' } }],
	},
	{
		id: 'qs-2',
		name: 'To team',
		icon: 'Forward',
		position: 1,
		actions: [{ type: 'forward_to', params: { address: 'team@corp.test' } }],
	},
];

const TEMPLATE_FIXTURES: TemplateFixture[] = [
	{
		id: 'tpl-1',
		name: 'Order confirmation',
		subject: 'Your order is confirmed',
		bodyHtml: '<p>Thanks for shopping with us.</p>',
	},
	{
		id: 'tpl-2',
		name: 'Delivery follow-up',
		subject: 'Your order is on its way',
		bodyHtml: '<p>Track your delivery from the link below.</p>',
	},
];

function ruleFixtures(): RuleFixture[] {
	return [
		{
			id: 7,
			name: 'Forward payroll and reimbursement documents to accounting',
			enabled: true,
			priority: 10,
			runOn: 'server',
			stopProcessing: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'payroll' }],
			actions: [
				{ type: 'forward_to', params: { address: 'desk@example.test' } },
				{ type: 'discard' },
			],
		},
		{
			id: 8,
			name: 'Paused forwarding for payroll and reimbursement documents',
			enabled: false,
			priority: 20,
			runOn: 'server',
			stopProcessing: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'payroll' }],
			actions: [{ type: 'forward_to', params: { address: 'desk@example.test' } }],
		},
		{
			id: 9,
			name: 'Nested invoice review with a long stored condition',
			enabled: true,
			priority: 30,
			runOn: 'server',
			stopProcessing: false,
			conditions: [
				{
					operator: 'AND',
					conditions: [
						{ field: 'subject', op: 'contains', value: 'invoice' },
						{
							operator: 'OR',
							conditions: [
								{ field: 'from_addr', op: 'contains', value: 'billing@example.test' },
								{ field: 'body', op: 'contains', value: 'reimbursement' },
							],
						},
					],
				},
			],
			actions: [{ type: 'archive' }],
		},
		{
			id: 10,
			name: 'Editable archive rule',
			enabled: true,
			priority: 40,
			runOn: 'server',
			stopProcessing: false,
			conditions: [{ field: 'subject', op: 'contains', value: 'receipt' }],
			actions: [{ type: 'move_to', params: { folder: 'Archive' } }],
		},
	];
}

const RULE_DELIVERY_REASON =
	'This rule includes forwarding or delivery actions that this editor can’t change. Its stored conditions and actions are shown read-only below; an administrator can edit it.';
const RULE_DELIVERY_OFF_REASON =
	'This rule is off and can’t be turned on from this editor because it includes forwarding or delivery actions. Its stored conditions and actions stay read-only below; an administrator can edit or re-enable it.';
const RULE_COMPLEX_REASON =
	'This rule’s stored conditions or actions can’t be reproduced safely by this editor, so it stays read-only. Its stored conditions and actions are shown below for review.';

interface MockOptions {
	locale?: 'en' | 'de';
	welcomeConfig?: WelcomeConfig;
	quickSteps?: QuickStepFixture[];
	templates?: TemplateFixture[];
	rules?: RuleFixture[];
	signatures?: SignatureFixture[];
	signatureListGate?: Promise<void>;
	signatureListFailures?: number;
}

interface MockState {
	welcome: WelcomeConfig;
	welcomeGets: number;
	welcomePuts: unknown[];
	welcomeTests: unknown[];
	welcomeSaveStatuses: number[];
	welcomeTestStatuses: number[];
	quickSteps: QuickStepFixture[];
	quickStepGets: number;
	quickStepSetCalls: Array<Record<string, unknown>>;
	failNextQuickStepSave: boolean;
	failNextQuickStepDelete: boolean;
	templates: TemplateFixture[];
	templateListCalls: number;
	templateSetCalls: Array<Record<string, unknown>>;
	templateDeleteCalls: string[];
	failNextTemplateSave: boolean;
	failNextTemplateDelete: boolean;
	rules: RuleFixture[];
	ruleListCalls: number;
	ruleUpdateCalls: Array<{ id: number; body: Record<string, unknown> }>;
	ruleDeleteCalls: number[];
	failNextRuleDelete: boolean;
	signatures: SignatureFixture[];
	signatureListCalls: number;
	signatureListFailures: number;
	signatureListGate?: Promise<void>;
	signaturePutCalls: Array<Record<string, unknown>>;
	signatureDeleteCalls: number[];
	failNextSignatureSave: boolean;
	failNextSignatureDelete: boolean;
}

async function installMocks(page: Page, options: MockOptions = {}): Promise<MockState> {
	const state: MockState = {
		welcome: structuredClone(options.welcomeConfig ?? welcomeConfig()),
		welcomeGets: 0,
		welcomePuts: [],
		welcomeTests: [],
		welcomeSaveStatuses: [],
		welcomeTestStatuses: [],
		quickSteps: structuredClone(options.quickSteps ?? []),
		quickStepGets: 0,
		quickStepSetCalls: [],
		failNextQuickStepSave: false,
		failNextQuickStepDelete: false,
		templates: structuredClone(options.templates ?? []),
		templateListCalls: 0,
		templateSetCalls: [],
		templateDeleteCalls: [],
		failNextTemplateSave: false,
		failNextTemplateDelete: false,
		rules: structuredClone(options.rules ?? []),
		ruleListCalls: 0,
		ruleUpdateCalls: [],
		ruleDeleteCalls: [],
		failNextRuleDelete: false,
		signatures: structuredClone(options.signatures ?? []),
		signatureListCalls: 0,
		signatureListFailures: options.signatureListFailures ?? 0,
		signatureListGate: options.signatureListGate,
		signaturePutCalls: [],
		signatureDeleteCalls: [],
		failNextSignatureSave: false,
		failNextSignatureDelete: false,
	};

	const locale = options.locale ?? 'en';
	await page.addInitScript((nextLocale: string) => {
		localStorage.setItem('locale', nextLocale);
		localStorage.setItem('sj-welcome-tour:admin@test.local', '1');
		localStorage.removeItem('density');
	}, locale);

	// Every WebSocket and API surface is answered below; nothing reaches a
	// backend. The page only loads static assets from the PR static SPA server.
	await page.routeWebSocket(/\/jmap\/ws(?:\?|$)/, () => {});
	await page.route(/\/auth\/me(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				email: 'admin@test.local',
				display_name: 'Admin',
				is_admin: true,
				has_mailbox: true,
				user_id: 1,
				account_type: 'member',
				totp_enabled: true,
				delegates: [],
				impersonating: false,
			}),
		}),
	);
	await page.route(/(?:\.well-known\/jmap|\/jmap\/session)(?:\?|$)/, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				apiUrl: '/jmap',
				downloadUrl: '/blobs/{blobId}',
				uploadUrl: '/upload',
				eventSourceUrl: '/events',
				state: 'state-1',
				username: 'admin@test.local',
				accounts: { '1': { name: 'Admin', isReadOnly: false, accountCapabilities: {} } },
				primaryAccounts: { 'urn:ietf:params:jmap:mail': '1' },
				effectiveCapabilities: { apps: { mail: true, drive: true }, features: {} },
				capabilities: {
					'urn:setjoin:params:jmap:mail': {
						admin: { consoles: ['system'], permissions: ['system.config'] },
					},
				},
				branding: { name: 'Setjoin Review' },
			}),
		}),
	);

	await page.route(/^https?:\/\/[^/]+\/jmap(?:\?|$)/, async (route) => {
		const request = route.request();
		if (request.method() !== 'POST') {
			return route.fulfill({ status: 405, contentType: 'application/json', body: '{}' });
		}
		const body = request.postDataJSON() as {
			methodCalls?: Array<[string, Record<string, unknown>, string]>;
		};
		const methodResponses = (body.methodCalls ?? []).map(([name, args, callId]) => {
			const accountId = typeof args.accountId === 'string' ? args.accountId : '1';
			if (name === 'Reminder/get') {
				return [name, { accountId, list: [] }, callId];
			}
			if (name === 'QuickStep/get') {
				state.quickStepGets += 1;
				return [
					name,
					{ accountId, list: structuredClone(state.quickSteps), state: `qs-${state.quickStepGets}` },
					callId,
				];
			}
			if (name === 'QuickStep/set') {
				state.quickStepSetCalls.push(args);
				if (args.destroy === true) {
					if (state.failNextQuickStepDelete) {
						state.failNextQuickStepDelete = false;
						return [
							'error',
							{ type: 'serverFail', description: 'synthetic quick-step delete failure' },
							callId,
						];
					}
					state.quickSteps = state.quickSteps.filter((step) => step.id !== args.id);
					return [name, { accountId, destroyed: [args.id] }, callId];
				}
				if (state.failNextQuickStepSave) {
					state.failNextQuickStepSave = false;
					return [
						'error',
						{ type: 'serverFail', description: 'synthetic quick-step save failure' },
						callId,
					];
				}
				const actions = structuredClone(args.actions ?? []) as QuickStepFixture['actions'];
				let id: string;
				if (typeof args.id === 'string' && args.id) {
					id = args.id;
					state.quickSteps = state.quickSteps.map((step) =>
						step.id === id
							? {
									...step,
									name: String(args.name ?? ''),
									icon: String(args.icon ?? 'Zap'),
									actions,
								}
							: step,
					);
				} else {
					id = `qs-${state.quickSteps.length + 1}-saved`;
					state.quickSteps = [
						...state.quickSteps,
						{
							id,
							name: String(args.name ?? ''),
							icon: String(args.icon ?? 'Zap'),
							position: state.quickSteps.length,
							actions,
						},
					];
				}
				return [name, { accountId, id }, callId];
			}
			if (name === 'EmailTemplate/list') {
				state.templateListCalls += 1;
				return [
					name,
					{
						accountId,
						list: structuredClone(state.templates),
						state: `tpl-${state.templateListCalls}`,
					},
					callId,
				];
			}
			if (name === 'EmailTemplate/set') {
				state.templateSetCalls.push(args);
				if (state.failNextTemplateSave) {
					state.failNextTemplateSave = false;
					return [
						'error',
						{ type: 'serverFail', description: 'synthetic template save failure' },
						callId,
					];
				}
				const existing = state.templates.find((template) => template.name === args.name);
				const row: TemplateFixture = existing
					? {
							...existing,
							subject: String(args.subject ?? ''),
							bodyHtml: String(args.bodyHtml ?? ''),
						}
					: {
							id: `tpl-${state.templates.length + 1}-saved`,
							name: String(args.name ?? ''),
							subject: String(args.subject ?? ''),
							bodyHtml: String(args.bodyHtml ?? ''),
						};
				state.templates = existing
					? state.templates.map((template) => (template.name === args.name ? row : template))
					: [...state.templates, row];
				return [name, { accountId, created: row }, callId];
			}
			if (name === 'EmailTemplate/delete') {
				state.templateDeleteCalls.push(String(args.id));
				if (state.failNextTemplateDelete) {
					state.failNextTemplateDelete = false;
					return [
						'error',
						{ type: 'serverFail', description: 'synthetic template delete failure' },
						callId,
					];
				}
				state.templates = state.templates.filter((template) => template.id !== String(args.id));
				return [
					name,
					{ accountId, result: { deleted: true, id: String(args.id) } },
					callId,
				];
			}
			return [
				'error',
				{ type: 'unknownMethod', description: `synthetic unmocked JMAP method ${name}` },
				callId,
			];
		});
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ methodResponses }),
		});
	});

	// T65: welcome-email admin endpoints.
	await page.route(/\/api\/admin\/system\/welcome-email\/test(?:\?|$)/, (route) => {
		const body = route.request().postDataJSON() as Record<string, unknown>;
		state.welcomeTests.push(body);
		const status = state.welcomeTestStatuses.shift() ?? 202;
		if (status === 202) {
			return route.fulfill({
				status,
				contentType: 'application/json',
				body: JSON.stringify({ accepted: true }),
			});
		}
		return route.fulfill({
			status,
			contentType: 'application/json',
			body: JSON.stringify({ detail: 'synthetic welcome test rejection detail' }),
		});
	});
	await page.route(/\/api\/admin\/system\/welcome-email(?:\?|$)/, (route) => {
		const request = route.request();
		if (request.method() === 'PUT') {
			const body = request.postDataJSON() as WelcomeConfig;
			state.welcomePuts.push(body);
			const status = state.welcomeSaveStatuses.shift() ?? 204;
			if (status === 204) {
				state.welcome = structuredClone(body);
				return route.fulfill({ status: 204, body: '' });
			}
			return route.fulfill({
				status,
				contentType: 'application/json',
				body: JSON.stringify({ detail: 'synthetic welcome save rejection detail' }),
			});
		}
		state.welcomeGets += 1;
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(state.welcome),
		});
	});

	// T35: signatures REST endpoints.
	await page.route(/\/api\/settings\/signatures-list(?:\?|$)/, async (route) => {
		state.signatureListCalls += 1;
		if (state.signatureListGate) await state.signatureListGate;
		if (state.signatureListFailures > 0) {
			state.signatureListFailures -= 1;
			return route.fulfill({
				status: 400,
				contentType: 'application/json',
				body: JSON.stringify({ detail: 'synthetic signatures read failure' }),
			});
		}
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(state.signatures),
		});
	});
	await page.route(/\/api\/settings\/signatures(?:\?|$)/, (route) => {
		if (route.request().method() !== 'PUT') {
			return route.fulfill({ status: 405, contentType: 'application/json', body: '{}' });
		}
		const body = route.request().postDataJSON() as Record<string, unknown>;
		state.signaturePutCalls.push(body);
		if (state.failNextSignatureSave) {
			state.failNextSignatureSave = false;
			return route.fulfill({
				status: 400,
				contentType: 'application/json',
				body: JSON.stringify({ detail: 'synthetic signature save failure' }),
			});
		}
		const alias = String(body.alias_email ?? '');
		const existing = state.signatures.find((signature) => signature.alias_email === alias);
		const nextRole = (body.default_for ?? 'none') as SignatureFixture['default_for'];
		if (existing) {
			state.signatures = state.signatures.map((signature) =>
				signature.alias_email === alias
					? {
							...signature,
							signature_text: String(body.signature_text ?? ''),
							signature_html: String(body.signature_html ?? ''),
							default_for: nextRole,
						}
					: signature,
			);
		} else {
			const nextId = Math.max(0, ...state.signatures.map((signature) => signature.id)) + 1;
			state.signatures = [
				...state.signatures,
				{
					id: nextId,
					alias_email: alias,
					signature_text: String(body.signature_text ?? ''),
					signature_html: String(body.signature_html ?? ''),
					default_for: nextRole,
				},
			];
		}
		return route.fulfill({ status: 204, body: '' });
	});
	await page.route(/\/api\/settings\/signatures\/\d+(?:\?|$)/, (route) => {
		if (route.request().method() !== 'DELETE') {
			return route.fulfill({ status: 405, contentType: 'application/json', body: '{}' });
		}
		const id = Number(new URL(route.request().url()).pathname.split('/').pop());
		state.signatureDeleteCalls.push(id);
		if (state.failNextSignatureDelete) {
			state.failNextSignatureDelete = false;
			return route.fulfill({
				status: 400,
				contentType: 'application/json',
				body: JSON.stringify({ detail: 'synthetic signature delete failure' }),
			});
		}
		state.signatures = state.signatures.filter((signature) => signature.id !== id);
		return route.fulfill({ status: 204, body: '' });
	});

	// T34/T35: rules REST endpoints.
	await page.route(/\/api\/settings\/rules-list(?:\?|$)/, (route) => {
		state.ruleListCalls += 1;
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(state.rules),
		});
	});
	await page.route(/\/api\/settings\/rules\/\d+(?:\?|$)/, (route) => {
		const request = route.request();
		const id = Number(new URL(request.url()).pathname.split('/').pop());
		if (request.method() === 'PUT') {
			const body = request.postDataJSON() as Record<string, unknown>;
			state.ruleUpdateCalls.push({ id, body });
			state.rules = state.rules.map((rule) => (rule.id === id ? { ...rule, ...body } : rule));
			return route.fulfill({ status: 204, body: '' });
		}
		if (request.method() === 'DELETE') {
			state.ruleDeleteCalls.push(id);
			if (state.failNextRuleDelete) {
				state.failNextRuleDelete = false;
				return route.fulfill({
					status: 409,
					contentType: 'application/problem+json',
					body: JSON.stringify({
						type: 'about:blank',
						title: 'Conflict',
						status: 409,
						detail: 'Rule was changed by another session.',
					}),
				});
			}
			state.rules = state.rules.filter((rule) => rule.id !== id);
			return route.fulfill({ status: 204, body: '' });
		}
		return route.fulfill({ status: 405, contentType: 'application/json', body: '{}' });
	});

	// Background shell reads; they are not part of the asserted journeys.
	await page.route(/\/api\/user\/vip-senders(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"list":[]}' }),
	);
	await page.route(/\/api\/user\/offline\/caps(?:\?|$)/, (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: '{"allowed":false}' }),
	);
	return state;
}

async function expectNoAxeViolations(page: Page, label: string): Promise<void> {
	const results = await new AxeBuilder({ page }).include('main').withTags(WCAG_TAGS).analyze();
	const violations = results.violations.filter(
		(violation) => violation.impact !== undefined && FAILING_IMPACTS.has(violation.impact),
	);
	expect(violations, `${label} axe violations:\n${JSON.stringify(violations, null, 2)}`).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
	const report = await page.evaluate(() => {
		const win = window.innerWidth;
		const main = document.querySelector('main');
		const offenders: string[] = [];
		const scrollers: string[] = [];
		const describe = (element: Element) => {
			const cls =
				typeof element.className === 'string'
					? element.className.split(/\s+/).filter(Boolean).slice(0, 2).join('.')
					: '';
			return `${element.tagName.toLowerCase()}${cls ? `.${cls}` : ''}`;
		};
		if (main) {
			for (const element of Array.from(main.querySelectorAll('*'))) {
				if (element.closest('.sj-skip-link') || element.closest('[aria-hidden="true"]')) continue;
				const style = getComputedStyle(element);
				if (style.display === 'none' || style.visibility === 'hidden') continue;
				const rect = element.getBoundingClientRect();
				if (rect.width === 0 || rect.height === 0) continue;
				if (rect.right > win + 1 || rect.left < -1) {
					offenders.push(`${describe(element)} [${Math.round(rect.left)}..${Math.round(rect.right)}]`);
					if (offenders.length >= 8) break;
				}
			}
			for (const element of [main, ...Array.from(main.querySelectorAll('*'))]) {
				if (!(element instanceof HTMLElement)) continue;
				if (['INPUT', 'TEXTAREA', 'SELECT'].includes(element.tagName)) continue;
				if (element.closest('.sj-skip-link') || element.closest('[aria-hidden="true"]')) continue;
				const style = getComputedStyle(element);
				if (style.display === 'none' || style.visibility === 'hidden') continue;
				if (/(auto|scroll)/.test(style.overflowX) && element.scrollWidth > element.clientWidth + 1) {
					scrollers.push(`${describe(element)} ${element.clientWidth}/${element.scrollWidth}`);
				}
			}
		}
		return {
			win,
			doc: document.documentElement.scrollWidth,
			body: document.body.scrollWidth,
			hasMain: main !== null,
			offenders,
			scrollers,
		};
	});
	expect(report.hasMain, `${label}: main landmark`).toBe(true);
	expect(report.doc, `${label}: document scrollWidth`).toBeLessThanOrEqual(report.win + 1);
	expect(report.body, `${label}: body scrollWidth`).toBeLessThanOrEqual(report.win + 1);
	expect(report.offenders, `${label}: elements outside the viewport`).toEqual([]);
	expect(report.scrollers, `${label}: horizontally scrollable regions`).toEqual([]);
}

async function settleAnimations(page: Page): Promise<void> {
	await page.evaluate(async () => {
		const root = document.querySelector('main') ?? document;
		const animations = root
			.getAnimations({ subtree: true })
			.filter((animation) => {
				const timing = animation.effect?.getComputedTiming();
				return typeof timing?.endTime === 'number' && Number.isFinite(timing.endTime);
			});
		await Promise.all(animations.map((animation) => animation.finished.catch(() => undefined)));
	});
}

async function expectTouchTargets(page: Page, label: string): Promise<void> {
	// Let dialog entrance animations settle before measuring (a 0.98 scale
	// mid-animation would report 43px for a 44px control).
	await settleAnimations(page);
	const failures = await page.evaluate((minimum) => {
		const root = document.querySelector('main');
		if (!root) return ['missing main landmark'];
		const targets = new Map<Element, { rect: DOMRect; name: string; iconOnly: boolean }>();
		const nodes = Array.from(
			root.querySelectorAll(
				'button, a[href], select, textarea, input:not([type="hidden"]), summary, [role="button"], [role="switch"], [role="tab"]',
			),
		);
		for (const node of nodes) {
			if (node.closest('.sj-skip-link')) continue;
			const style = getComputedStyle(node);
			if (style.display === 'none' || style.visibility === 'hidden') continue;
			let target: Element = node;
			if (node instanceof HTMLInputElement) {
				const wrappingLabel = node.closest('label');
				if (wrappingLabel) target = wrappingLabel;
			}
			const rect = target.getBoundingClientRect();
			if (rect.width === 0 || rect.height === 0) continue;
			const name = (node.getAttribute('aria-label') || node.textContent || '')
				.trim()
				.replace(/\s+/g, ' ')
				.slice(0, 60);
			const iconOnly =
				node instanceof HTMLButtonElement && node.textContent.trim() === '';
			targets.set(target, { rect, name, iconOnly });
		}
		const small: string[] = [];
		for (const [element, { rect, name, iconOnly }] of targets) {
			if (rect.height < minimum - 0.5) {
				small.push(
					`${element.tagName.toLowerCase()} ${Math.round(rect.width)}x${Math.round(rect.height)}${name ? ` "${name}"` : ''}`,
				);
			} else if (iconOnly && rect.width < minimum - 0.5) {
				small.push(`icon button ${Math.round(rect.width)}x${Math.round(rect.height)} "${name}"`);
			}
		}
		return small;
	}, TOUCH_MIN);
	expect(failures, `${label}: touch targets below ${TOUCH_MIN}px:\n${failures.join('\n')}`).toEqual([]);
}

async function expectTouchTarget(locator: Locator, label: string, square = false): Promise<void> {
	await locator.evaluate(async (element) => {
		const animations = element
			.getAnimations({ subtree: true })
			.filter((animation) => {
				const timing = animation.effect?.getComputedTiming();
				return typeof timing?.endTime === 'number' && Number.isFinite(timing.endTime);
			});
		await Promise.all(animations.map((animation) => animation.finished.catch(() => undefined)));
	});
	const box = await locator.boundingBox();
	expect(box, `${label}: expected a bounding box`).not.toBeNull();
	expect(box!.height, `${label}: touch height`).toBeGreaterThanOrEqual(TOUCH_MIN - TOUCH_EPSILON);
	if (square) {
		expect(box!.width, `${label}: touch width`).toBeGreaterThanOrEqual(TOUCH_MIN - TOUCH_EPSILON);
	}
}

async function expectReachable(page: Page, locator: Locator, label: string): Promise<void> {
	await settleAnimations(page);
	await locator.scrollIntoViewIfNeeded();
	await expect(locator).toBeVisible();
	const geometry = await locator.evaluate((element) => {
		const rect = element.getBoundingClientRect();
		const x = rect.left + rect.width / 2;
		const y = rect.top + rect.height / 2;
		const inside = x >= 0 && y >= 0 && x <= window.innerWidth && y <= window.innerHeight;
		const hit = inside ? document.elementFromPoint(x, y) : null;
		return {
			left: rect.left,
			top: rect.top,
			right: rect.right,
			bottom: rect.bottom,
			vw: window.innerWidth,
			vh: window.innerHeight,
			covered: !hit || !(hit === element || element.contains(hit) || hit.contains(element)),
		};
	});
	expect(geometry.left, `${label}: left edge inside viewport`).toBeGreaterThanOrEqual(-1);
	expect(geometry.top, `${label}: top edge inside viewport`).toBeGreaterThanOrEqual(-1);
	expect(geometry.right, `${label}: right edge inside viewport`).toBeLessThanOrEqual(geometry.vw + 1);
	expect(geometry.bottom, `${label}: bottom edge inside viewport`).toBeLessThanOrEqual(geometry.vh + 1);
	expect(geometry.covered, `${label}: must not be obscured at its centre`).toBe(false);
}

async function expectButtonsDisjoint(page: Page, selector: string, label: string): Promise<void> {
	const boxes = await page.locator(selector).evaluateAll((nodes) =>
		nodes.map((node) => {
			const rect = node.getBoundingClientRect();
			return {
				text: (node.getAttribute('aria-label') ?? node.textContent ?? '')
					.trim()
					.replace(/\s+/g, ' ')
					.slice(0, 48),
				left: rect.left,
				top: rect.top,
				right: rect.right,
				bottom: rect.bottom,
			};
		}),
	);
	expect(boxes.length, `${label}: expected at least one button`).toBeGreaterThan(0);
	for (let i = 0; i < boxes.length; i += 1) {
		for (let j = i + 1; j < boxes.length; j += 1) {
			const a = boxes[i];
			const b = boxes[j];
			const overlapX = Math.min(a.right, b.right) - Math.max(a.left, b.left);
			const overlapY = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
			expect(
				overlapX > 0.5 && overlapY > 0.5,
				`${label}: "${a.text}" overlaps "${b.text}"`,
			).toBe(false);
		}
	}
}

async function expectToast(page: Page, text: string | RegExp): Promise<void> {
	await expect(page.locator('.sj-toast').filter({ hasText: text })).toBeVisible();
}

async function dismissToasts(page: Page): Promise<void> {
	const toasts = page.locator('.sj-toast');
	let remaining = await toasts.count();
	while (remaining > 0) {
		await toasts.first().locator('.sj-toast__x').click();
		remaining -= 1;
		await expect(toasts).toHaveCount(remaining);
	}
}

test.use({
	storageState: { cookies: [], origins: [] },
	reducedMotion: 'reduce',
	serviceWorkers: 'block',
	hasTouch: true,
	isMobile: true,
	locale: 'en-US',
	timezoneId: 'UTC',
	viewport: { width: 390, height: 900 },
});

test.describe('Welcome email editor in German @admin', () => {
	test.use({ locale: 'de-DE', viewport: { width: 390, height: 900 } });

	test('long German copy stays inside 320/390/768/1280 with reachable fields, caret, tabs and actions', async ({
		page,
	}) => {
		test.setTimeout(90_000);
		await installMocks(page, { locale: 'de' });
		for (const width of [320, 390, 768, 1280]) {
			await page.setViewportSize({ width, height: 900 });
			await page.goto('/admin/system/welcome-email');
			await expect(page.getByRole('heading', { name: 'Willkommens-E-Mail' })).toBeVisible();
			const germanTab = page.getByRole('tab', { name: /^Deutsch/ });
			const englishTab = page.getByRole('tab', { name: /^Englisch/ });
			await expect(germanTab).toHaveAttribute('aria-selected', 'false');
			await germanTab.click();
			await expect(germanTab).toHaveAttribute('aria-selected', 'true');

			const subject = page.locator('#we-subject-de');
			const body = page.locator('#we-body-de');
			const html = page.locator('#we-html-de');
			await expect(subject).toHaveValue(LONG_DE_SUBJECT);
			await expect(body).toHaveValue(LONG_DE_BODY);
			await expect(html).toHaveValue(LONG_DE_HTML);
			await expectNoHorizontalOverflow(page, `welcome de unmodified ${width}`);
			await expectNoAxeViolations(page, `welcome de unmodified ${width}`);
			await expectTouchTargets(page, `welcome de unmodified ${width}`);

			const discard = page.getByRole('button', { name: 'Änderungen verwerfen' });
			const testSend = page.getByRole('button', { name: 'Testnachricht an mich senden' });
			const save = page.getByRole('button', { name: 'Speichern' });
			await expect(discard).toBeDisabled();
			await expect(save).toBeDisabled();
			await expect(testSend).toBeEnabled();
			for (const [name, button] of [
				['discard', discard],
				['test-send', testSend],
				['save', save],
			] as const) {
				await expectReachable(page, button, `welcome ${width} unmodified ${name}`);
			}
			await expectButtonsDisjoint(page, '.we-actions-right .sj-btn', `welcome ${width} actions`);
			const stacked = await page.evaluate(() => {
				const bodyRect = document.querySelector('#we-body-de')!.getBoundingClientRect();
				const actionsRect = document.querySelector('.we-actions')!.getBoundingClientRect();
				return { bodyBottom: bodyRect.bottom, actionsTop: actionsRect.top };
			});
			expect(
				stacked.actionsTop,
				`welcome ${width}: actions must stay in flow below the body field`,
			).toBeGreaterThanOrEqual(stacked.bodyBottom - 1);

			await subject.fill(MODIFIED_DE_SUBJECT);
			await body.fill(MODIFIED_DE_BODY);
			await html.fill(MODIFIED_DE_HTML);
			await expect(page.getByText('Nicht gespeicherte Änderungen')).toBeVisible();
			await expect(discard).toBeEnabled();
			await expect(save).toBeEnabled();
			await expectNoHorizontalOverflow(page, `welcome de modified ${width}`);
			await expectNoAxeViolations(page, `welcome de modified ${width}`);
			await expectTouchTargets(page, `welcome de modified ${width}`);

			// Focus the body, select a unique word, then insert {{DisplayName}} using
			// only the keyboard. The token must replace the selection in German only
			// and return focus/caret to the same field.
			const markerIndex = MODIFIED_DE_BODY.indexOf(MODIFIED_MARKER);
			expect(markerIndex, 'modified German body marker').toBeGreaterThanOrEqual(0);
			await body.evaluate(
				(element, [start, end]) => {
					const field = element as HTMLTextAreaElement;
					field.focus();
					field.setSelectionRange(start, end);
				},
				[markerIndex, markerIndex + MODIFIED_MARKER.length],
			);
			await expect(body).toBeFocused();
			// The pointer-down handler keeps focus/selection in the body while the
			// chip click inserts at the caret (a keyboard Tab would pass through the
			// HTML textarea and make that the current field instead).
			const chip = page.locator('.we-chip').first();
			await expect(chip).toHaveAttribute('aria-label', /\{\{DisplayName\}\}/);
			await chip.click();
			await page.mouse.move(0, 0);

			const expectedBody =
				MODIFIED_DE_BODY.slice(0, markerIndex) +
				'{{DisplayName}}' +
				MODIFIED_DE_BODY.slice(markerIndex + MODIFIED_MARKER.length);
			const expectedCaret = markerIndex + '{{DisplayName}}'.length;
			await expect(body).toHaveValue(expectedBody);
			await expect(body).toBeFocused();
			const caret = await body.evaluate((element) => {
				const field = element as HTMLTextAreaElement;
				return { start: field.selectionStart, end: field.selectionEnd };
			});
			expect(caret, 'caret after placeholder insertion').toEqual({
				start: expectedCaret,
				end: expectedCaret,
			});
			await expect(
				page.locator('.sr-only[role="status"]').filter({ hasText: '{{DisplayName}} eingefügt' }),
			).toHaveText('{{DisplayName}} eingefügt');
			await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
			await expect(html).toHaveValue(MODIFIED_DE_HTML);

			// Continue the same forward Tab order: body -> html -> chip -> preview ->
			// discard -> test-send -> save. The chip toolbar keeps a single tab stop
			// and roving arrow keys; everything after it is reached by plain Tab.
			await page.keyboard.press('Tab');
			await expect(html).toBeFocused();
			await page.keyboard.press('Tab');
			await expect(chip).toBeFocused();
			await page.keyboard.press('ArrowRight');
			await expect(page.locator('.we-chip').nth(1)).toBeFocused();
			await page.keyboard.press('ArrowLeft');
			await expect(chip).toBeFocused();
			await page.keyboard.press('Tab');
			await expect(page.locator('.we-preview-source')).toBeFocused();
			await page.keyboard.press('Tab');
			await expect(discard).toBeFocused();
			await page.keyboard.press('Tab');
			await expect(testSend).toBeFocused();
			await page.keyboard.press('Tab');
			await expect(save).toBeFocused();

			for (const [name, button] of [
				['discard', discard],
				['test-send', testSend],
				['save', save],
			] as const) {
				await expectReachable(page, button, `welcome ${width} modified ${name}`);
			}
			await expectButtonsDisjoint(page, '.we-actions-right .sj-btn', `welcome ${width} modified actions`);

			// Only the active German field changed; English stays byte-for-byte intact.
			await englishTab.click();
			await expect(page.locator('#we-subject-en')).toHaveValue(EN_CONTENT.subject);
			await expect(page.locator('#we-body-en')).toHaveValue(EN_CONTENT.body_text);
			await expect(page.locator('#we-html-en')).toHaveValue(EN_CONTENT.body_html);
			await germanTab.click();
			await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
			await expect(body).toHaveValue(expectedBody);
			await expect(html).toHaveValue(MODIFIED_DE_HTML);
			await expectNoHorizontalOverflow(page, `welcome de after insertion ${width}`);

			// Discard the dirty draft so the next width reloads without a beforeunload prompt.
			await discard.click();
			const discardDialog = page.getByRole('dialog', {
				name: 'Nicht gespeicherte Änderungen verwerfen?',
			});
			await expectTouchTargets(page, `welcome ${width} discard dialog`);
			await discardDialog.getByRole('button', { name: 'Änderungen verwerfen' }).click();
			await expect(discardDialog).toHaveCount(0);
			await expect(page.getByText('Alle Änderungen gespeichert')).toBeVisible();
			await expect(subject).toHaveValue(LONG_DE_SUBJECT);
			await dismissToasts(page);
		}
	});

	test('test-send keeps the dirty German draft, failures preserve edits and save/discard receipts stay explicit', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors(
			{
				reason: 'The welcome-email test send is deliberately rejected once to prove edits survive',
				http: {
					method: 'POST',
					status: 400,
					url: /\/api\/admin\/system\/welcome-email\/test(?:\?|$)/,
				},
			},
			{
				reason: 'The welcome-email save is deliberately rejected once to prove edits survive',
				http: {
					method: 'PUT',
					status: 400,
					url: /\/api\/admin\/system\/welcome-email(?:\?|$)/,
				},
			},
		);
		const state = await installMocks(page, { locale: 'de' });
		state.welcomeTestStatuses = [202, 400];
		state.welcomeSaveStatuses = [400, 204];
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/admin/system/welcome-email');
		await expect(page.getByRole('heading', { name: 'Willkommens-E-Mail' })).toBeVisible();
		await page.getByRole('tab', { name: /^Deutsch/ }).click();

		const subject = page.locator('#we-subject-de');
		const body = page.locator('#we-body-de');
		const html = page.locator('#we-html-de');
		const save = page.getByRole('button', { name: 'Speichern' });
		const testSend = page.getByRole('button', { name: 'Testnachricht an mich senden' });
		const discard = page.getByRole('button', { name: 'Änderungen verwerfen' });
		await expect(subject).toHaveValue(LONG_DE_SUBJECT);
		await expect(body).toHaveValue(LONG_DE_BODY);
		await expect(html).toHaveValue(LONG_DE_HTML);
		await expect(page.getByText('Alle Änderungen gespeichert')).toBeVisible();
		await expect(save).toBeDisabled();
		await expect(discard).toBeDisabled();

		await subject.fill(MODIFIED_DE_SUBJECT);
		await body.fill(MODIFIED_DE_BODY);
		await html.fill(MODIFIED_DE_HTML);
		await expect(page.getByText('Nicht gespeicherte Änderungen')).toBeVisible();
		await expect(save).toBeEnabled();
		await expect(discard).toBeEnabled();

		// A successful test-send is only an accepted receipt; it must not advance
		// the saved baseline or clear the dirty German draft.
		await testSend.click();
		await expectToast(page, 'Test-E-Mail auf Deutsch für admin@test.local angenommen.');
		await expect.poll(() => state.welcomeTests.length).toBe(1);
		expect(state.welcomeTests[0]).toMatchObject({
			locale: 'de',
			subject: MODIFIED_DE_SUBJECT,
			body_text: MODIFIED_DE_BODY,
			body_html: MODIFIED_DE_HTML,
		});
		expect(state.welcomePuts).toHaveLength(0);
		await expect(page.getByText('Nicht gespeicherte Änderungen')).toBeVisible();
		await expect(page.getByText('Alle Änderungen gespeichert')).toHaveCount(0);
		await expect(save).toBeEnabled();
		await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
		await expect(page.getByRole('tab', { name: /^Deutsch/ })).toHaveAttribute(
			'aria-selected',
			'true',
		);
		await dismissToasts(page);

		// A rejected test-send names the outcome, keeps every edit and never saves.
		await testSend.click();
		await expect(
			page
				.getByRole('alert')
				.filter({
					hasText:
						'Die Test-E-Mail wurde abgelehnt und nicht gesendet. Bitte erneut versuchen.',
				}),
		).toBeVisible();
		await expect.poll(() => state.welcomeTests.length).toBe(2);
		await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
		await expect(body).toHaveValue(MODIFIED_DE_BODY);
		await expect(html).toHaveValue(MODIFIED_DE_HTML);
		await expect(save).toBeEnabled();
		await expect(discard).toBeEnabled();
		expect(state.welcomePuts).toHaveLength(0);
		await expect(page.getByText('synthetic welcome test rejection detail')).toHaveCount(0);

		// A failed save preserves the draft and leaves Save enabled for retry.
		await save.click();
		await expect.poll(() => state.welcomePuts.length).toBe(1);
		await expect(
			page
				.getByRole('alert')
				.filter({
					hasText:
						'Die Einstellungen für Willkommens-E-Mails konnten nicht gespeichert werden. Bitte erneut versuchen.',
				}),
		).toBeVisible();
		await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
		await expect(body).toHaveValue(MODIFIED_DE_BODY);
		await expect(html).toHaveValue(MODIFIED_DE_HTML);
		await expect(page.getByText('Nicht gespeicherte Änderungen')).toBeVisible();
		await expect(save).toBeEnabled();
		await expect(page.getByText('synthetic welcome save rejection detail')).toHaveCount(0);

		// Retrying the same save succeeds and only now clears dirty state.
		await save.click();
		await expect.poll(() => state.welcomePuts.length).toBe(2);
		await expectToast(page, 'Willkommens-E-Mail gespeichert');
		await expect(page.getByText('Alle Änderungen gespeichert')).toBeVisible();
		await expect(page.getByText('Nicht gespeicherte Änderungen')).toHaveCount(0);
		await expect(save).toBeDisabled();
		expect(state.welcomePuts[1]).toMatchObject({
			locales: {
				de: {
					subject: MODIFIED_DE_SUBJECT,
					body_text: MODIFIED_DE_BODY,
					body_html: MODIFIED_DE_HTML,
				},
			},
		});
		await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
		await expect(body).toHaveValue(MODIFIED_DE_BODY);
		await expect(html).toHaveValue(MODIFIED_DE_HTML);
		await dismissToasts(page);

		// Discard needs an explicit confirmation and reverts to the last save.
		await subject.fill('Kurzfristig geänderter Betreff für die Verwerfen-Prüfung');
		await expect(page.getByText('Nicht gespeicherte Änderungen')).toBeVisible();
		await discard.click();
		const discardDialog = page.getByRole('dialog', {
			name: 'Nicht gespeicherte Änderungen verwerfen?',
		});
		await expect(discardDialog).toBeVisible();
		await expect(discardDialog).toContainText(
			'Dies setzt alle Sprachen auf die zuletzt gespeicherte Version zurück.',
		);
		await discardDialog.getByRole('button', { name: 'Änderungen verwerfen' }).click();
		await expect(discardDialog).toHaveCount(0);
		await expectToast(page, 'Auf zuletzt gespeicherte Version zurückgesetzt.');
		await expect(subject).toHaveValue(MODIFIED_DE_SUBJECT);
		await expect(body).toHaveValue(MODIFIED_DE_BODY);
		await expect(html).toHaveValue(MODIFIED_DE_HTML);
		await expect(page.getByText('Alle Änderungen gespeichert')).toBeVisible();
		await expect(save).toBeDisabled();
		expect(state.welcomePuts).toHaveLength(2);
		await dismissToasts(page);
	});
});

test.describe('Settings editors review at narrow widths @admin', () => {
	test('quick steps save names the step and action, confirms success and keeps the draft on failure', async ({
		page,
	}) => {
		const state = await installMocks(page, { quickSteps: QUICK_STEP_FIXTURES });
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/quick-steps');
		await expect(page.getByText('File receipt', { exact: true })).toBeVisible();
		await expectNoHorizontalOverflow(page, 'quick steps list 390');
		await expectNoAxeViolations(page, 'quick steps list 390');
		await expectTouchTargets(page, 'quick steps list 390');

		const newButton = page.getByRole('button', { name: 'New quick step' });
		await expectTouchTarget(newButton, 'quick steps New', true);
		await newButton.click();
		await page.getByLabel('Name', { exact: true }).fill('Invoice triage');
		await page.getByRole('button', { name: 'Add action' }).click();
		await page.getByLabel('Action 2: Mark read', { exact: true }).selectOption('move_to');
		await page.getByLabel('Action 2 Folder (Move to)').fill('Archive');
		await expectTouchTargets(page, 'quick steps editor 390');
		await expectNoHorizontalOverflow(page, 'quick steps editor 390');

		await page.getByTestId('qs-save-btn').click();
		await expect.poll(() => state.quickStepSetCalls.length).toBe(1);
		expect(state.quickStepSetCalls[0]).toMatchObject({
			name: 'Invoice triage',
			actions: [
				{ type: 'mark_read' },
				{ type: 'move_to', params: { folder: 'Archive' } },
			],
		});
		await expectToast(page, 'Quick step “Invoice triage” saved.');
		await expect(page.getByTestId('qs-save-btn')).toHaveCount(0);
		const savedRow = page.locator('.sj-qs-row').filter({ hasText: 'Invoice triage' });
		await expect(savedRow).toBeVisible();
		await expect(savedRow).toContainText('Move to: Archive');
		await dismissToasts(page);

		await page.getByRole('button', { name: 'New quick step' }).click();
		await page.getByLabel('Name', { exact: true }).fill('Broken save');
		state.failNextQuickStepSave = true;
		await page.getByTestId('qs-save-btn').click();
		const alert = page
			.getByRole('alert')
			.filter({
				hasText:
					'Could not save quick step “Broken save”. Your changes were not saved; try again.',
			});
		await expect(alert).toBeVisible();
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Broken save');
		await expect(page.getByTestId('qs-save-btn')).toBeEnabled();
		await expect(page.locator('.sj-qs-name').filter({ hasText: 'Broken save' })).toHaveCount(0);
		await expect(page.getByText('synthetic quick-step save failure')).toHaveCount(0);
		expect(state.quickStepSetCalls).toHaveLength(2);
		await expectTouchTargets(page, 'quick steps save failure 390');
		await expectNoAxeViolations(page, 'quick steps save failure 390');

		// "Keep editing" on the dirty-switch prompt retains the failed draft and
		// returns focus to the Edit trigger that opened it.
		const editTrigger = page
			.locator('.sj-qs-row')
			.filter({ hasText: 'File receipt' })
			.getByRole('button', { name: 'Edit' });
		await editTrigger.click();
		const unsavedDialog = page.getByRole('dialog', { name: 'Discard unsaved changes?' });
		await expect(unsavedDialog).toBeVisible();
		await expect(unsavedDialog).toContainText(
			'Your edits have not been saved. Keep editing or discard them to open another quick step.',
		);
		await unsavedDialog.getByRole('button', { name: 'Keep editing' }).click();
		await expect(unsavedDialog).toHaveCount(0);
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Broken save');
		await expect(editTrigger).toBeFocused();
		await expect(alert).toBeVisible();
		await expectNoHorizontalOverflow(page, 'quick steps draft kept 390');
	});

	test('quick steps delete confirms an accessible record, keeps the row on cancel/failure and names success', async ({
		page,
	}) => {
		const state = await installMocks(page, { quickSteps: QUICK_STEP_FIXTURES });
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/quick-steps');
		const trigger = page.getByTestId('qs-delete-qs-2');
		await expect(trigger).toBeVisible();
		await expect(trigger).toHaveAccessibleName('Delete “To team” (ID qs-2)');
		await expectTouchTarget(trigger, 'quick steps delete trigger', true);

		await trigger.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Delete quick step?' });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText('Delete “To team” (ID qs-2)?');
		await expectTouchTargets(page, 'quick steps delete dialog 390');
		await dialog.getByRole('button', { name: 'Cancel' }).click();
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
		await expect(page.getByText('To team', { exact: true })).toBeVisible();
		expect(state.quickStepSetCalls).toHaveLength(0);

		await trigger.click();
		state.failNextQuickStepDelete = true;
		await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
		const deleteAlert = dialog.getByRole('alert');
		await expect(deleteAlert).toHaveText(
			'Could not delete quick step “To team”. The step is still listed; try again.',
		);
		await expect(dialog).toBeVisible();
		await expect(page.getByText('To team', { exact: true })).toBeVisible();
		await expect(dialog.getByRole('button', { name: 'Delete', exact: true })).toBeEnabled();
		await expect(page.getByText('synthetic quick-step delete failure')).toHaveCount(0);
		expect(state.quickStepSetCalls).toHaveLength(1);
		expect(state.quickStepSetCalls[0]).toMatchObject({ id: 'qs-2', destroy: true });

		await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
		await expect(dialog).toHaveCount(0);
		await expectToast(page, 'Quick step “To team” deleted.');
		await expect(page.getByText('To team', { exact: true })).toHaveCount(0);
		await expect(page.getByText('File receipt', { exact: true })).toBeVisible();
		expect(state.quickStepSetCalls).toHaveLength(2);
		await dismissToasts(page);
		await expectNoHorizontalOverflow(page, 'quick steps after delete 390');
		await expectNoAxeViolations(page, 'quick steps after delete 390');
	});

	test('templates save reports named success and keeps the draft on failure and unsaved switch', async ({
		page,
	}) => {
		const state = await installMocks(page, { templates: TEMPLATE_FIXTURES });
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/templates');
		await expect(page.getByText('Order confirmation', { exact: true })).toBeVisible();
		await expectNoHorizontalOverflow(page, 'templates list 390');
		await expectNoAxeViolations(page, 'templates list 390');
		await expectTouchTargets(page, 'templates list 390');

		await page.getByRole('button', { name: 'New template' }).click();
		await page.getByLabel('Name', { exact: true }).fill('Meeting follow-up');
		await page.getByLabel('Subject', { exact: true }).fill('Thanks for meeting');
		await page.getByLabel('Body', { exact: true }).fill('It was great to meet you.');
		await expectTouchTargets(page, 'templates editor 390');
		await expectNoHorizontalOverflow(page, 'templates editor 390');
		await page.getByTestId('tpl-save-btn').click();
		await expect.poll(() => state.templateSetCalls.length).toBe(1);
		expect(state.templateSetCalls[0]).toMatchObject({
			name: 'Meeting follow-up',
			subject: 'Thanks for meeting',
			bodyHtml: 'It was great to meet you.',
		});
		await expectToast(page, 'Template “Meeting follow-up” saved.');
		await expect(page.getByTestId('tpl-save-btn')).toHaveCount(0);
		await expect(page.getByText('Meeting follow-up', { exact: true })).toBeVisible();
		await dismissToasts(page);

		await page.getByRole('button', { name: 'New template' }).click();
		await page.getByLabel('Name', { exact: true }).fill('Broken template');
		await page.getByLabel('Subject', { exact: true }).fill('Never saved');
		await page.getByLabel('Body', { exact: true }).fill('Keep this draft');
		state.failNextTemplateSave = true;
		await page.getByTestId('tpl-save-btn').click();
		const alert = page
			.getByRole('alert')
			.filter({
				hasText:
					'Could not save template “Broken template”. Your changes were not saved; try again.',
			});
		await expect(alert).toBeVisible();
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Broken template');
		await expect(page.getByLabel('Subject', { exact: true })).toHaveValue('Never saved');
		await expect(page.getByLabel('Body', { exact: true })).toHaveValue('Keep this draft');
		await expect(page.getByTestId('tpl-save-btn')).toBeEnabled();
		await expect(page.getByText('Broken template', { exact: true })).toHaveCount(0);
		await expect(page.getByText('synthetic template save failure')).toHaveCount(0);
		expect(state.templateSetCalls).toHaveLength(2);
		await expectNoAxeViolations(page, 'templates save failure 390');

		const editTrigger = page
			.locator('.sj-tpl-row')
			.filter({ hasText: 'Order confirmation' })
			.getByRole('button', { name: 'Edit' });
		await editTrigger.click();
		const unsavedDialog = page.getByRole('dialog', { name: 'Unsaved changes' });
		await expect(unsavedDialog).toBeVisible();
		await unsavedDialog.getByRole('button', { name: 'Keep editing' }).click();
		await expect(unsavedDialog).toHaveCount(0);
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Broken template');
		await expect(page.getByLabel('Body', { exact: true })).toHaveValue('Keep this draft');
		await expect(editTrigger).toBeFocused();
		await expect(alert).toBeVisible();
	});

	test('templates delete confirms the exact record and keeps the row on cancel and failure', async ({
		page,
	}) => {
		const state = await installMocks(page, { templates: TEMPLATE_FIXTURES });
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/templates');
		const trigger = page.getByTestId('tpl-delete-tpl-2');
		await expect(trigger).toBeVisible();
		await expect(trigger).toHaveAccessibleName('Delete Delivery follow-up (tpl-2)');
		await expectTouchTarget(trigger, 'templates delete trigger', true);

		await trigger.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Delete' });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText('Deleting a template cannot be undone. Confirm the exact record below.');
		await expect(dialog.locator('.sj-tpl-confirm-name')).toHaveText('Delivery follow-up');
		await expect(dialog.locator('.sj-tpl-confirm-id')).toHaveText('tpl-2');
		await expectTouchTargets(page, 'templates delete dialog 390');
		await dialog.getByRole('button', { name: 'Cancel' }).click();
		await expect(dialog).toHaveCount(0);
		await expect(trigger).toBeFocused();
		await expect(page.getByText('Delivery follow-up', { exact: true })).toBeVisible();
		expect(state.templateDeleteCalls).toHaveLength(0);

		await trigger.click();
		state.failNextTemplateDelete = true;
		await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
		const failure =
			'The template “Delivery follow-up” could not be confirmed as deleted and remains in the list.';
		await expect(dialog.getByRole('alert')).toHaveText(failure);
		await expectToast(page, failure);
		await expect(dialog).toBeVisible();
		await expect(
			page.locator('.sj-tpl-row').filter({ hasText: 'Delivery follow-up' }),
		).toBeVisible();
		await expect(dialog.getByRole('button', { name: 'Delete', exact: true })).toBeEnabled();
		await expect(page.getByText('synthetic template delete failure')).toHaveCount(0);
		expect(state.templateDeleteCalls).toEqual(['tpl-2']);

		await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
		await expect(dialog).toHaveCount(0);
		await expectToast(page, 'Template “Delivery follow-up” deleted.');
		await expect(page.getByText('Delivery follow-up', { exact: true })).toHaveCount(0);
		await expect(page.getByText('Order confirmation', { exact: true })).toBeVisible();
		expect(state.templateDeleteCalls).toEqual(['tpl-2', 'tpl-2']);
		await dismissToasts(page);
		await expectNoHorizontalOverflow(page, 'templates after delete 390');
	});

	test('read-only rules link their reason to the switch and expose readable raw details at 320', async ({
		page,
	}) => {
		const rules = ruleFixtures();
		await installMocks(page, { rules });
		await page.setViewportSize({ width: 320, height: 900 });
		await page.goto('/settings/rules');
		await expect(page.getByRole('heading', { name: 'Rules' })).toBeVisible();
		await expect(page.getByText(rules[0].name, { exact: true })).toBeVisible();
		await expect(page.getByText(rules[3].name, { exact: true })).toBeVisible();

		const expectedReasons = [
			{ id: 7, reason: RULE_DELIVERY_REASON },
			{ id: 8, reason: RULE_DELIVERY_OFF_REASON },
			{ id: 9, reason: RULE_COMPLEX_REASON },
		];
		for (const { id, reason } of expectedReasons) {
			const rule = rules.find((candidate) => candidate.id === id)!;
			const entry = page.locator('.sj-rules-entry').filter({ hasText: rule.name });
			const reasonId = `rule-readonly-reason-${id}`;
			const reasonElement = entry.locator(`#${reasonId}`);
			await expect(reasonElement).toBeVisible();
			await expect(reasonElement).toHaveText(reason);
			const control = entry.getByRole('switch', { name: rule.name });
			await expect(control).toHaveAttribute('aria-describedby', reasonId);
			await expect(control).toHaveAccessibleDescription(reason);
			await expect(entry.locator('details summary')).toHaveText(
				'Stored conditions and actions',
			);
			const switchLabel = entry.locator('.sj-switch');
			await expectTouchTarget(switchLabel, `rules switch ${id}`, true);
			await expectTouchTarget(
				entry.locator('details summary'),
				`rules raw details summary ${id}`,
			);
		}
		await expect(page.getByRole('switch', { name: rules[0].name })).toBeChecked();
		await expect(page.getByRole('switch', { name: rules[0].name })).toBeEnabled();
		const paused = page.locator('.sj-rules-entry').filter({ hasText: rules[1].name });
		await expect(paused.getByRole('switch', { name: rules[1].name })).toBeDisabled();
		await expect(paused.getByRole('switch', { name: rules[1].name })).not.toBeChecked();
		await expect(paused.locator('details')).toHaveCount(1);

		// The editable rule keeps its Edit action and has no read-only reason.
		const editable = page.locator('.sj-rules-entry').filter({ hasText: rules[3].name });
		await expect(editable.getByRole('button', { name: 'Edit rule' })).toBeVisible();
		await expect(editable.getByRole('switch', { name: rules[3].name })).not.toHaveAttribute(
			'aria-describedby',
			/.+/,
		);
		await expect(editable.locator('details')).toHaveCount(0);
		await expect(
			page.getByRole('button', { name: 'New rule' }),
		).toBeVisible();
		await expectTouchTargets(page, 'rules read-only 320');
		await expectNoHorizontalOverflow(page, 'rules read-only 320');

		// Open the raw program by touch: the JSON wraps inside the row, remains in
		// the viewport and exposes a readable copy of conditions and actions.
		const firstEntry = page.locator('.sj-rules-entry').filter({ hasText: rules[0].name });
		const details = firstEntry.locator('details');
		const summary = details.locator('summary');
		await expectTouchTarget(summary, 'rules raw details summary', false);
		await summary.tap();
		await expect(details).toHaveAttribute('open', '');
		const pre = details.locator('pre');
		await expect(pre).toBeVisible();
		const raw = await pre.innerText();
		expect(raw).toContain('"conditions"');
		expect(raw).toContain('"forward_to"');
		expect(raw).toContain('"address": "desk@example.test"');
		expect(raw).toContain('"discard"');
		await expectReachable(page, pre, 'rules raw details pre');
		const readable = await pre.evaluate((element) => {
			const style = getComputedStyle(element);
			return {
				whiteSpace: style.whiteSpace,
				scrollWidth: element.scrollWidth,
				clientWidth: element.clientWidth,
			};
		});
		expect(readable.whiteSpace).toBe('pre-wrap');
		expect(readable.scrollWidth).toBeLessThanOrEqual(readable.clientWidth + 1);
		await expectNoHorizontalOverflow(page, 'rules raw details open 320');
		await expectTouchTargets(page, 'rules raw details open 320');
		await expectNoAxeViolations(page, 'rules raw details open 320');
	});

	test('rule switches toggle by keyboard and the destructive confirm keeps the row on cancel and failure', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'The rule delete is deliberately rejected once with 409 to prove the record stays',
			http: {
				method: 'DELETE',
				status: 409,
				url: /\/api\/settings\/rules\/8(?:\?|$)/,
			},
		});
		const rules = ruleFixtures();
		const state = await installMocks(page, { rules });
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/rules');
		await expect(page.getByRole('heading', { name: 'Rules' })).toBeVisible();
		const switchLabel = page
			.locator('.sj-rules-entry')
			.filter({ hasText: rules[0].name })
			.locator('.sj-switch');
		await expectTouchTarget(switchLabel, 'rules switch', true);

		// Space toggles the forwarding rule; the only write is enabled=false.
		const control = page.getByRole('switch', { name: rules[0].name });
		await control.focus();
		await expect(control).toBeFocused();
		await page.keyboard.press('Space');
		await expect.poll(() => state.ruleUpdateCalls.length).toBe(1);
		expect(state.ruleUpdateCalls[0]).toEqual({ id: 7, body: { enabled: false } });
		await expect(control).not.toBeChecked();
		await expect(control).toBeDisabled();
		await expect(control).toHaveAccessibleDescription(RULE_DELIVERY_OFF_REASON);
		await expect(control).toHaveAttribute('aria-describedby', 'rule-readonly-reason-7');
		await expect(page.getByText('Rule saved')).toHaveCount(0);
		await expectNoHorizontalOverflow(page, 'rules after keyboard toggle 390');

		const entry = page.locator('.sj-rules-entry').filter({ hasText: rules[1].name });
		const deleteTrigger = entry.getByRole('button', { name: 'Delete rule' });
		await expectTouchTarget(deleteTrigger, 'rules delete trigger', true);
		await deleteTrigger.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Delete “Paused forwarding for payroll and reimbursement documents”?' });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText(
			'Deleting this rule removes it permanently and stops it from applying to incoming mail. This cannot be undone.',
		);
		await expect(dialog).toContainText(
			'This rule includes forwarding or delivery actions, so the personal editor cannot recreate it after deletion.',
		);
		await expect(dialog).toContainText('Forward to → desk@example.test');
		await expectTouchTargets(page, 'rules delete dialog 390');
		await dialog.getByTestId('rule-delete-cancel-btn').click();
		await expect(dialog).toHaveCount(0);
		await expect(deleteTrigger).toBeFocused();
		await expect(entry.getByText(rules[1].name, { exact: true })).toBeVisible();
		expect(state.ruleDeleteCalls).toHaveLength(0);

		await deleteTrigger.click();
		state.failNextRuleDelete = true;
		await dialog.getByTestId('rule-delete-confirm-btn').click();
		await expect(dialog.getByRole('alert')).toHaveText('Rule was changed by another session.');
		await expect(dialog).toBeVisible();
		await expect(entry.getByText(rules[1].name, { exact: true })).toBeVisible();
		expect(state.ruleDeleteCalls).toEqual([8]);
		await expect(page.getByText('Rule was changed by another session.').first()).toBeVisible();

		await dialog.getByTestId('rule-delete-confirm-btn').click();
		await expect(dialog).toHaveCount(0);
		await expectToast(page, 'Rule deleted');
		await expect(page.getByText(rules[1].name, { exact: true })).toHaveCount(0);
		expect(state.ruleDeleteCalls).toEqual([8, 8]);
		await dismissToasts(page);
		await expectNoHorizontalOverflow(page, 'rules after delete 390');
		await expectNoAxeViolations(page, 'rules after delete 390');
	});

	test('signatures show visible loading status before empty and distinguish read failure with retry', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'The signatures list is deliberately rejected once to prove the failure state and retry',
			http: {
				method: 'GET',
				status: 400,
				url: /\/api\/settings\/signatures-list(?:\?|$)/,
			},
		});
		let releaseList!: () => void;
		const listGate = new Promise<void>((resolve) => {
			releaseList = resolve;
		});
		const state = await installMocks(page, {
			signatures: [],
			signatureListGate: listGate,
			signatureListFailures: 1,
		});
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/signatures');
		const loading = page.locator('.sj-sig-loading');
		await expect(loading).toBeVisible();
		await expect(loading).toHaveAttribute('role', 'status');
		await expect(loading).toHaveText('Loading signatures…');
		await expect(loading).not.toHaveAttribute('aria-hidden', 'true');
		await expect(page.locator('.sj-sig-empty')).toHaveCount(0);
		await expect.poll(() => state.signatureListCalls).toBe(1);
		releaseList();
		// The first read fails (400); the error is distinct from the empty state.
		await expect(page.locator('.sj-sig-read-error')).toBeVisible();
		await expect(page.locator('.sj-sig-read-error')).toHaveAttribute('role', 'alert');
		await expect(page.locator('.sj-sig-read-error')).toContainText(
			'Could not load signatures.',
		);
		await expect(page.locator('.sj-sig-loading')).toHaveCount(0);
		await expect(page.locator('.sj-sig-empty')).toHaveCount(0);
		const retry = page.getByTestId('sig-retry-btn');
		await expect(retry).toBeVisible();
		await expectTouchTarget(retry, 'signatures retry', true);
		await retry.click();
		await expect(page.locator('.sj-sig-empty')).toHaveText(
			'No signatures yet. Create one to add it to outgoing mail.',
		);
		await expect(page.locator('.sj-sig-read-error')).toHaveCount(0);
		await expect(page.locator('.sj-sig-loading')).toHaveCount(0);
		expect(state.signatureListCalls).toBe(2);
		await expectNoHorizontalOverflow(page, 'signatures empty 390');
		await expectNoAxeViolations(page, 'signatures empty 390');
	});

	test('signatures save failure keeps the draft and a successful retry saves and reloads the list', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'The signature save is deliberately rejected once to prove the draft survives',
			http: {
				method: 'PUT',
				status: 400,
				url: /\/api\/settings\/signatures(?:\?|$)/,
			},
		});
		const state = await installMocks(page, {
			signatures: [
				{
					id: 1,
					alias_email: 'billing@example.test',
					signature_html: '<p>Billing team</p>',
					signature_text: 'Billing team',
					default_for: 'reply',
				},
			],
		});
		await page.setViewportSize({ width: 390, height: 900 });
		await page.goto('/settings/signatures');
		await expect(page.getByText('billing@example.test', { exact: true })).toBeVisible();
		const editTrigger = page.getByRole('button', { name: 'Edit' });
		await editTrigger.click();
		const aliasField = page.getByLabel('Alias', { exact: true });
		const bodyField = page.getByLabel('Signature', { exact: true });
		await expect(aliasField).toHaveValue('billing@example.test');
		await expect(bodyField).toHaveValue('Billing team');
		await expectTouchTargets(page, 'signatures editor 390');
		await expectNoHorizontalOverflow(page, 'signatures editor 390');
		await bodyField.fill('Billing team\nMit freundlichen Grüßen – Steuerabteilung');
		state.failNextSignatureSave = true;
		await page.getByTestId('sig-save-btn').click();
		const saveAlert = page
			.getByRole('alert')
			.filter({ hasText: 'Could not save signature.' });
		await expect(saveAlert).toBeVisible();
		await expectToast(page, 'Could not save signature.');
		await expect(bodyField).toHaveValue('Billing team\nMit freundlichen Grüßen – Steuerabteilung');
		await expect(aliasField).toHaveValue('billing@example.test');
		await expect(page.getByTestId('sig-save-btn')).toBeEnabled();
		expect(state.signaturePutCalls).toHaveLength(1);
		expect(state.signaturePutCalls[0]).toMatchObject({
			alias_email: 'billing@example.test',
			signature_text: 'Billing team\nMit freundlichen Grüßen – Steuerabteilung',
			default_for: 'reply',
		});
		await expect(page.getByText('synthetic signature save failure')).toHaveCount(0);
		await dismissToasts(page);

		await page.getByTestId('sig-save-btn').click();
		await expectToast(page, 'Signature saved');
		await expect(page.getByTestId('sig-save-btn')).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Edit' })).toBeVisible();
		expect(state.signaturePutCalls).toHaveLength(2);
		expect(state.signaturePutCalls[1]).toMatchObject({
			signature_text: 'Billing team\nMit freundlichen Grüßen – Steuerabteilung',
			signature_html: '<p>Billing team<br>Mit freundlichen Grüßen – Steuerabteilung</p>',
		});
		await expect(
			page.locator('.sj-sig-preview').filter({ hasText: 'Steuerabteilung' }),
		).toBeVisible();
		await expect(
			page.locator('.sj-sig-alias').filter({ hasText: 'billing@example.test' }),
		).toBeVisible();
		await dismissToasts(page);
		await expectNoHorizontalOverflow(page, 'signatures after save 390');
		await expectNoAxeViolations(page, 'signatures after save 390');
	});

	test('signatures expose unique delete names, confirm and keep the row on cancel/failure at 320', async ({
		page,
		allowExpectedErrors,
	}) => {
		allowExpectedErrors({
			reason: 'The signature delete is deliberately rejected once to prove the row stays',
			http: {
				method: 'DELETE',
				status: 400,
				url: /\/api\/settings\/signatures\/2(?:\?|$)/,
			},
		});
		const longAlias = 'very.long.alias.for.billing.and.accounting@subdomain.example.test';
		const state = await installMocks(page, {
			signatures: [
				{
					id: 1,
					alias_email: longAlias,
					signature_html: '<p>Accounting</p>',
					signature_text:
						'Mit freundlichen Grüßen – Team Buchhaltung und Kundenbetreuung, sehr lange Signaturzeile für schmale Bildschirme',
					default_for: 'both',
				},
				{
					id: 2,
					alias_email: longAlias,
					signature_html: '<p>Support</p>',
					signature_text: 'Support team',
					default_for: 'none',
				},
				{
					id: 3,
					alias_email: 'support@example.test',
					signature_html: '<p>Support</p>',
					signature_text: 'Support',
					default_for: 'none',
				},
			],
		});
		await page.setViewportSize({ width: 320, height: 900 });
		await page.goto('/settings/signatures');
		await expect(page.locator('.sj-sig-row')).toHaveCount(3);
		await expectNoHorizontalOverflow(page, 'signatures long copy 320');
		await expectNoAxeViolations(page, 'signatures long copy 320');
		await expectTouchTargets(page, 'signatures long copy 320');

		const ambiguousOne = page.getByTestId('sig-delete-1');
		const ambiguousTwo = page.getByTestId('sig-delete-2');
		const distinct = page.getByTestId('sig-delete-3');
		await expect(ambiguousOne).toHaveAccessibleName(`Delete ${longAlias} #1`);
		await expect(ambiguousTwo).toHaveAccessibleName(`Delete ${longAlias} #2`);
		await expect(distinct).toHaveAccessibleName('Delete support@example.test');
		await expectTouchTarget(ambiguousTwo, 'signatures delete trigger', true);

		await ambiguousTwo.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Delete signature' });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText('Delete this signature?');
		await expect(dialog.locator('.sj-sig-alias')).toHaveText(longAlias);
		await expect(dialog.locator('.sj-sig-id')).toHaveText('#2');
		await expect(dialog).toContainText('Default role: No default');
		await expectTouchTargets(page, 'signatures delete dialog 320');
		await dialog.getByTestId('sig-delete-cancel-btn').click();
		await expect(dialog).toHaveCount(0);
		await expect(ambiguousTwo).toBeFocused();
		await expect(page.locator('.sj-sig-row')).toHaveCount(3);
		expect(state.signatureDeleteCalls).toHaveLength(0);

		await ambiguousTwo.click();
		state.failNextSignatureDelete = true;
		await dialog.getByTestId('sig-delete-confirm-btn').click();
		const deleteError = 'Could not delete signature.';
		await expect(dialog.getByRole('alert')).toHaveText(deleteError);
		await expectToast(page, deleteError);
		await expect(dialog).toBeVisible();
		await expect(page.locator('.sj-sig-row')).toHaveCount(3);
		expect(state.signatureDeleteCalls).toEqual([2]);
		await expect(page.getByText('synthetic signature delete failure')).toHaveCount(0);

		await dialog.getByTestId('sig-delete-confirm-btn').click();
		await expect(dialog).toHaveCount(0);
		await expect(page.locator('.sj-sig-row')).toHaveCount(2);
		await expect(ambiguousTwo).toHaveCount(0);
		await expect(ambiguousOne).toBeVisible();
		expect(state.signatureDeleteCalls).toEqual([2, 2]);
		await dismissToasts(page);
		await expectNoHorizontalOverflow(page, 'signatures after delete 320');
		await expectNoAxeViolations(page, 'signatures after delete 320');
	});

	test('long settings lists keep 320px layouts inside the viewport with 44px touch targets', async ({
		page,
	}) => {
		const longSteps: QuickStepFixture[] = [
			{
				id: 'qs-long',
				name: 'Sehr langer Name für einen Quick Step mit vielen Wörtern und Sonderzeichen – Rechnungsfreigabe für Großkunden',
				icon: 'FileText',
				position: 0,
				actions: [
					{
						type: 'forward_to',
						params: {
							address: 'very.long.recipient.address.for.invoices@subdomain.example.test',
						},
					},
					{
						type: 'categorize',
						params: { category: 'Rechnungen und Belege für das Geschäftsjahr 2026' },
					},
				],
			},
		];
		const longTemplates: TemplateFixture[] = [
			{
				id: 'tpl-long',
				name: 'Sehr lange Vorlage für die Beantwortung von Kundenanfragen zu Rechnungen und Zustellungen',
				subject:
					'Ihre Anfrage zu Rechnung und Zustellung – ausführliche Antwort mit allen notwendigen Angaben',
				bodyHtml:
					'<p>Sehr geehrte Kundin, sehr geehrter Kunde, vielen Dank für Ihre Anfrage.</p>',
			},
		];
		await installMocks(page, { quickSteps: longSteps, templates: longTemplates });
		await page.setViewportSize({ width: 320, height: 900 });

		await page.goto('/settings/quick-steps');
		await expect(page.getByText(longSteps[0].name, { exact: true })).toBeVisible();
		await expectNoHorizontalOverflow(page, 'long quick steps 320');
		await expectTouchTargets(page, 'long quick steps 320');
		await expectNoAxeViolations(page, 'long quick steps 320');
		const stepRow = page.locator('.sj-qs-row');
		for (const button of await stepRow.getByRole('button').all()) {
			await expectTouchTarget(button, 'long quick steps row action', true);
		}

		await page.goto('/settings/templates');
		await expect(page.getByText(longTemplates[0].name, { exact: true })).toBeVisible();
		await expectNoHorizontalOverflow(page, 'long templates 320');
		await expectTouchTargets(page, 'long templates 320');
		await expectNoAxeViolations(page, 'long templates 320');
		await expect(
			page.getByTestId('tpl-delete-tpl-long'),
		).toBeInViewport();
		await expectReachable(
			page,
			page.getByTestId('tpl-delete-tpl-long'),
			'long template delete action',
		);
	});
});
