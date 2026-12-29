import { describe, expect, it, vi } from 'vitest';
import { SvelteSet } from 'svelte/reactivity';
import {
	comVstoReasonLabel, inspectComVsto, recordComVstoExit,
	type ComVstoReview, type ComVstoSample, type ComVstoTarget
} from './comVstoBoundary';

// Independent synthetic descriptions. No Office installation or package bytes.
const com: ComVstoSample = {
	id: 'fixture-01', sha256: 'a'.repeat(64), kind: 'com', version: '1.0.2',
	host: 'Excel', officeVersion: '16.0.10', processBits: 32, progId: 'Example.Totals',
	dependencies: ['native-com', 'helper-1.2'], permissions: ['document.read'],
	hooks: ['ribbon-command', 'IDTExtensibility2', 'Office.ObjectModel']
};
const vsto: ComVstoSample = {
	...com, id: 'fixture-02', sha256: 'b'.repeat(64), kind: 'vsto', processBits: 64,
	progId: 'Example.Pane', dependencies: ['vsto-4', 'netfx-4.8'],
	hooks: ['task-pane', 'ThisAddIn.Startup', 'VSTO.CustomTaskPanes']
};
const lab = {
	environment: 'isolated-windows-office', host: 'Excel', officeVersion: '16.0.10', processBits: 32,
	registration: 'user-com', progId: 'Example.Totals', dependencies: ['native-com', 'helper-1.2'],
	restorePoint: 'snapshot-07'
} as const satisfies ComVstoTarget;
const managedLab = {
	...lab, processBits: 64, registration: 'user-vsto', progId: 'Example.Pane',
	dependencies: ['vsto-4', 'netfx-4.8']
} as const satisfies ComVstoTarget;

function review(expected: ComVstoSample = com): ComVstoReview {
	return { expected, approval: 'approved-synthetic', signature: 'trusted', grants: ['document.read'] };
}

describe('COM/VSTO inventory and refusal policy', () => {
	for (const environment of ['browser', 'electron'] as const) {
		it('refuses original loading and execution in ' + environment + ' even for web-only hooks', () => {
			for (const sample of [com, vsto, { ...com, hooks: ['task-pane'] }]) {
				const result = inspectComVsto(sample, { environment }, review(sample));
				expect(result).toMatchObject({
					status: 'inventory-only', loadAllowed: false, executionAllowed: false,
					blockers: ['webHost'], originalCompatibility: 'unverified', restorePoint: null
				});
				expect(result.diagnostics).toContain('unverified');
			}
		});
	}

	it('separates potential web hooks from native interfaces even for matching isolated profiles', () => {
		expect(inspectComVsto(com, lab, review())).toMatchObject({
			status: 'isolated-trial-candidate', loadAllowed: false, executionAllowed: false,
			sample: com, blockers: [], diagnostics: ['nativeOnly', 'unverified'],
			webEquivalents: ['ribbon-command'], nativeOnly: ['IDTExtensibility2', 'Office.ObjectModel']
		});
		expect(inspectComVsto(vsto, managedLab, review(vsto))).toMatchObject({
			status: 'isolated-trial-candidate', loadAllowed: false, executionAllowed: false,
			sample: vsto, originalCompatibility: 'unverified', webEquivalents: ['task-pane'],
			nativeOnly: ['ThisAddIn.Startup', 'VSTO.CustomTaskPanes']
		});
	});

	it('keeps production Office and unapproved originals at inventory', () => {
		expect(inspectComVsto(com, { environment: 'production-office' }, review()).blockers).toEqual(['isolation']);
		expect(inspectComVsto(com, lab).blockers).toEqual(['approval', 'signature']);
		for (const approval of ['pending', 'denied', 'revoked'] as const) {
			expect(inspectComVsto(com, lab, { ...review(), approval }).blockers).toEqual(['approval']);
		}
		for (const signature of ['unknown', 'untrusted', 'unsigned'] as const) {
			expect(inspectComVsto(com, lab, { ...review(), signature }).blockers).toEqual(['signature']);
		}
	});

	it('binds the independent review to the exact original and all of its declarations', () => {
		for (const change of [
			{ id: 'other' }, { sha256: 'c'.repeat(64) }, { kind: 'vsto' }, { version: '1.0.3' },
			{ host: 'Word' }, { officeVersion: '16.0.11' }, { processBits: 64 }, { progId: 'Other.Id' },
			{ dependencies: ['native-com'] }, { hooks: ['ribbon-command'] }, { permissions: [] }
		]) {
			const result = inspectComVsto({ ...com, ...change }, lab, review());
			expect(result.status).toBe('inventory-only');
			expect(result.blockers).toContain('changed');
		}
	});

	it('blocks unknown APIs and out-of-scope permissions even alongside recognized hooks', () => {
		const sample = { ...com, hooks: [...com.hooks, 'Unknown.Startup'], permissions: ['content.send', 'registry.write'] };
		const result = inspectComVsto(sample, lab, review(sample));
		expect(result).toMatchObject({
			status: 'inventory-only', blockers: ['unknownHook', 'permission'], unknownHooks: ['Unknown.Startup']
		});
		expect(inspectComVsto(com, lab, { ...review(), grants: [] }).blockers).toEqual(['permission']);
		expect(() => recordComVstoExit(result, 'review-web-replacement', 'decision-1')).toThrow(TypeError);
	});

	it('reports independent Office, registration, recovery and dependency failures together', () => {
		const result = inspectComVsto(com, {
			...lab, host: 'Word', officeVersion: '16.0.11', processBits: 64, registration: 'machine',
			restorePoint: null, dependencies: ['native-com', 'helper-1.3']
		}, review());
		expect(result).toMatchObject({
			status: 'inventory-only', blockers: ['host', 'version', 'bitness', 'registration', 'restore', 'dependency'],
			missingDependencies: ['helper-1.2'], restorePoint: null
		});
		for (const change of [{ progId: 'Other.Id' }, { registration: 'missing' }, { registration: 'user-vsto' }] as const) {
			expect(inspectComVsto(com, { ...lab, ...change }, review()).blockers).toEqual(['registration']);
		}
	});

	it('requires both VSTO and Framework runtimes even if the description omits one', () => {
		for (const dependencies of [['vsto-4'], ['netfx-4.8'], ['native-com']]) {
			const incomplete = { ...vsto, dependencies };
			expect(inspectComVsto(incomplete, managedLab, review(incomplete)).blockers).toContain('runtime');
			expect(inspectComVsto(vsto, { ...managedLab, dependencies }, review(vsto)).blockers).toContain('runtime');
		}
		const managed = { ...com, dependencies: ['netfx-4.8'] };
		expect(inspectComVsto(managed, { ...lab, dependencies: managed.dependencies }, review(managed)).blockers).toEqual([]);
		const mixed = { ...com, hooks: vsto.hooks };
		expect(inspectComVsto(mixed, lab, review(mixed)).blockers).toContain('runtime');
	});

	it('refuses malformed or self-authorizing data without invoking package accessors or iterators', () => {
		const callback = vi.fn();
		const getter = Object.defineProperty({ ...com }, 'id', { get: callback });
		const hooks = Object.defineProperty(['task-pane'], Symbol.iterator, { value: callback });
		for (const input of [
			null, {}, getter, { ...com, hooks }, { ...com, kind: 'office-js' }, { ...com, kind: 'unknown' },
			{ ...com, approval: 'approved-synthetic' }, { ...com, sha256: 'a' }, { ...com, version: '1.x' },
			{ ...com, progId: 'invalid\nname' }, { ...com, id: 'x\u0085y' }, { ...com, processBits: '32' },
			{ ...com, hooks: [] }, { ...com, hooks: ['task-pane', 'task-pane'] }, { ...com, permissions: Array(1) }
		]) {
			expect(inspectComVsto(input, lab, review())).toMatchObject({
				status: 'inventory-only', sample: null, blockers: ['invalidPackage']
			});
		}
		expect(callback).not.toHaveBeenCalled();
	});

	it('preserves a frozen exit record without claiming restoration or credit for a replacement', () => {
		const hooks = [...com.hooks];
		const inspection = inspectComVsto({ ...com, hooks }, lab, review());
		const exit = recordComVstoExit(inspection, 'review-web-replacement', 'decision-7');
		hooks.length = 0;
		expect(exit).toMatchObject({
			decisionId: 'decision-7', decision: 'review-web-replacement', originalPolicy: 'keep-inactive',
			restoration: 'restore-isolated-baseline-and-verify', productionOffice: 'leave-unchanged',
			inspection: { sample: com, restorePoint: 'snapshot-07', originalCompatibility: 'unverified' }
		});
		for (const value of [exit, inspection, inspection.sample, inspection.sample?.hooks, inspection.blockers,
			inspection.webEquivalents, inspection.nativeOnly, inspection.diagnostics]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		const onlyNative = { ...com, hooks: ['COM.Activation'] };
		const blocked = inspectComVsto(onlyNative, { environment: 'electron' }, review(onlyNative));
		expect(() => recordComVstoExit(blocked, 'review-web-replacement', 'decision-8')).toThrow(TypeError);
		expect(() => recordComVstoExit(blocked, 'retire', 'bad\rref')).toThrow(TypeError);
		for (const decision of ['retain-inactive', 'retire'] as const) {
			expect(recordComVstoExit(blocked, decision, 'decision-9')).toMatchObject({ decision, restoration: 'no-trial' });
		}
	});

	it('explains web refusal, native-only APIs and unverified compatibility in all three languages', () => {
		const { diagnostics } = inspectComVsto(vsto, { environment: 'browser' }, review(vsto));
		expect(diagnostics).toEqual(['webHost', 'nativeOnly', 'unverified']);
		for (const code of diagnostics) {
			const messages = (['en', 'zh', 'de'] as const).map(locale => comVstoReasonLabel(code, locale));
			expect(new SvelteSet(messages).size).toBe(3);
			expect(messages[1]).toMatch(/\p{Script=Han}/u);
		}
		expect(comVstoReasonLabel('webHost', 'en')).toContain('cannot load or run');
		expect(comVstoReasonLabel('unverified', 'zh')).toContain('不能证明原件兼容');
		expect(comVstoReasonLabel('unverified', 'de')).toContain('keine Kompatibilität');
	});
});
