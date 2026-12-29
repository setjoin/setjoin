import { describe, expect, it, vi } from 'vitest';
import {
	assessScriptsConnectors, summarizeScriptsConnectors, type AutomationBehavior, type AutomationSample
} from './scriptsConnectorsAssessment';

// Fixture identifiers only. No observations from Office or a live service.
const behavior: AutomationBehavior = {
	trigger: 'manual', inputs: 'fixture-column', output: 'sum-42', returnType: 'number',
	retry: 'none', offline: 'local', replay: 'same-result', revocation: 'stopped'
};
const script: AutomationSample = {
	id: 'script-01', kind: 'office-script', destination: 'workbook', egress: 'none', sandbox: 'workbook-only',
	secrets: 'none', reproducibility: 'pinned-deterministic', service: 'offline',
	sampleApproval: 'approved', adminApproval: 'approved', userConsent: 'approved',
	egressApproval: 'pending', reference: behavior, candidate: { ...behavior }
};
const remote = { ...behavior, trigger: 'schedule', retry: 'backoff-2', offline: 'stopped' };
const connector: AutomationSample = {
	...script, id: 'flow-01', kind: 'cloud-connector', destination: 'connector-provider', egress: 'selected-inputs',
	sandbox: 'isolated-service', secrets: 'managed-reference', service: 'available',
	egressApproval: 'approved', reference: remote, candidate: { ...remote }
};
const calculation = { ...remote, trigger: 'recalculate', retry: 'none', returnType: 'array' };
const python: AutomationSample = {
	...connector, id: 'python-01', kind: 'python-in-excel', destination: 'python-service', secrets: 'none',
	reference: calculation, candidate: { ...calculation }
};

describe('synthetic scripts, cloud flows and Python calculations', () => {
	it('separates a local rewrite from service dependencies and never authorizes execution', () => {
		const cloudScript: AutomationSample = { ...connector, kind: 'office-script', destination: 'script-service' };
		for (const sample of [script, cloudScript, connector, python]) {
			const item = assessScriptsConnectors(sample);
			expect(item).toMatchObject({
				sample, classification: sample === script ? 'local-equivalent' : 'cloud-required',
				review: 'synthetic-match', differences: [], missing: [],
				originalRetention: 'retain-inert', originalCompatibility: 'unverified',
				canExecute: false, canTransfer: false, canAccessSystem: false
			});
			expect(item.gates.includes('egressApproval')).toBe(sample !== script);
		}
	});

	it('rejects prohibited, unknown and contradictory paths even with approvals', () => {
		const cases: AutomationSample[] = [
			{ ...script, kind: 'cloud-connector' }, { ...script, kind: 'python-in-excel' },
			{ ...connector, destination: 'unknown' }, { ...python, destination: 'connector-provider' },
			{ ...script, secrets: 'managed-reference' }, { ...script, egress: 'selected-inputs' },
			{ ...connector, egress: 'none' }, { ...connector, egress: 'whole-workbook' },
			{ ...connector, egress: 'unknown' }, { ...connector, sandbox: 'system-access' },
			{ ...python, sandbox: 'unknown' }, { ...python, secrets: 'embedded' },
			{ ...python, secrets: 'unknown' }
		];
		for (const sample of cases) {
			expect(assessScriptsConnectors(sample)).toMatchObject({
				classification: 'unsupported', review: 'blocked', canTransfer: false, canAccessSystem: false
			});
		}
	});

	it('keeps each approval independent and suppresses unauthorized sample evidence', () => {
		for (const gate of ['sampleApproval', 'adminApproval', 'userConsent', 'egressApproval'] as const) {
			for (const decision of ['pending', 'denied', 'revoked'] as const) {
				const item = assessScriptsConnectors({ ...connector, [gate]: decision });
				expect(item.review).toBe(decision === 'pending' ? 'pending' : 'blocked');
				expect(item.originalRetention).toBe('retain-inert');
				if (gate === 'sampleApproval') {
					expect(item.sample).toMatchObject({ reference: null, candidate: null });
					expect(item.missing).toHaveLength(8);
				}
			}
		}
	});

	it('keeps cloud review pending without a service and never fills in a missing result', () => {
		for (const service of ['offline', 'unavailable', 'unknown'] as const) {
			expect(assessScriptsConnectors({ ...python, service })).toMatchObject({
				classification: 'cloud-required', review: 'pending', canTransfer: false, canExecute: false
			});
			const item = assessScriptsConnectors({ ...connector, service, candidate: null });
			expect(item.sample.candidate).toBeNull();
			expect(item.missing).toHaveLength(8);
			expect(item.differences).toEqual([]);
		}
	});

	it('does not infer reproducibility from a single matching result', () => {
		for (const reproducibility of ['unpinned', 'volatile', 'unknown'] as const) {
			expect(assessScriptsConnectors({ ...python, reproducibility }).review).toBe('pending');
		}
	});

	it('reports each changed field separately from missing observations on either side', () => {
		for (const key of Object.keys(behavior)) {
			const changed = { ...behavior, [key]: 'different' };
			const item = assessScriptsConnectors({ ...script, candidate: changed });
			expect(item).toMatchObject({
				sample: { reference: behavior, candidate: changed },
				differences: [key], missing: [], review: 'blocked'
			});
			for (const side of ['reference', 'candidate'] as const) {
				const incomplete = { ...script, [side]: { ...behavior, [key]: null } };
				expect(assessScriptsConnectors(incomplete)).toMatchObject({
					differences: [], missing: [key], review: 'pending'
				});
			}
		}
	});

	it('rejects extra fields, accessors, invalid choices and non-token fixture data', () => {
		const getter = vi.fn(() => 'unexpected');
		const bad = [
			Object.defineProperty({ ...script }, 'id', { get: getter }),
			{ ...script, candidate: Object.defineProperty({ ...behavior }, 'trigger', { get: getter }) },
			{ ...script, credentials: 'forbidden' }, { ...script, reference: { ...behavior, code: getter } },
			{ ...script, id: 'a\u0000b' }, { ...script, id: 'x\n' }, { ...script, id: '' },
			{ ...script, candidate: { ...behavior, output: 'a\u0085b' } },
			{ ...script, reference: { ...behavior, inputs: 'https://example.invalid' } },
			{ ...script, adminApproval: 'yes' }, { ...script, kind: 'other' }
		];
		for (const sample of bad) expect(() => assessScriptsConnectors(sample as AutomationSample)).toThrow(TypeError);
		expect(getter).not.toHaveBeenCalled();
	});

	it('freezes detached snapshots including the review details', () => {
		const candidate = { ...behavior };
		const source = { ...script, candidate };
		const item = assessScriptsConnectors(source);
		candidate.output = 'later';
		source.id = 'modified';
		expect(item.sample).toEqual(script);
		for (const value of [
			item, item.sample, item.sample.reference, item.sample.candidate, item.gates, item.missing, item.differences
		]) expect(Object.isFrozen(value)).toBe(true);
	});

	it('explains risks, gaps and limitations in three languages without echoing fixture data', () => {
		const item = assessScriptsConnectors({
			...connector, candidate: { ...remote, retry: 'none', output: null }, egressApproval: 'revoked'
		});
		for (const [locale, ...phrases] of [
			['en', 'Cloud service required', 'Connector provider', 'Selected inputs', 'Isolated service', 'Managed secret',
				'Declared deterministic', 'Revoked', 'Differences — Retry', 'Missing evidence — Output', 'Compatibility unverified'],
			['zh', '需云服务', '连接器提供方', '选定输入', '隔离服务', '托管凭据', '版本固定', '已撤销', '差异 — 重试', '缺少证据 — 输出', '兼容性未实测'],
			['de', 'Clouddienst erforderlich', 'Konnektoranbieter', 'Ausgewählte Eingaben', 'Isolierter Dienst', 'verwaltete Zugangsdaten',
				'deterministisch', 'Widerrufen', 'Abweichungen — Wiederholungsversuch', 'Fehlende Nachweise — Ausgabe',
				'Kompatibilität ungeprüft']
		] as const) {
			const summary = summarizeScriptsConnectors(item, locale);
			for (const phrase of phrases) expect(summary).toContain(phrase);
			expect(summary).not.toContain(connector.id);
			expect(summary).not.toContain(remote.inputs);
		}
	});
});
