import { describe, expect, it } from 'vitest';
import {
	changeWorkload, defaults, inspectWorkload, requirements, services, setAvailability, workloadKeys,
	type Preview
} from './workloads';

const meet = 'feature.meet';
const recording = 'feature.meet_recording';
const enable = { key: recording, enabled: true, confirmed: true };
const cycle = { ...requirements, [meet]: ['LiveKit', recording] };

describe('workload dependency preview', () => {
	it('starts off and requires explicit confirmation even with every prerequisite satisfied', () => {
		expect(defaults).toStrictEqual([]);
		expect(Object.keys(requirements)).toStrictEqual(workloadKeys);
		expect(workloadKeys).toHaveLength(11);
		for (const key of workloadKeys) {
			const ready: Preview = [...services, ...workloadKeys.filter(name => name !== key)];
			const request = { key, enabled: true };
			const denied = { ok: false, error: 'confirmation' };
			expect(changeWorkload(ready, request)).toStrictEqual(denied);
			expect(changeWorkload(ready, { ...request, confirmed: false })).toStrictEqual(denied);
			expect(changeWorkload(ready, { ...request, confirmed: true }))
				.toStrictEqual({ ok: true, next: [...ready, key] });
		}
	});

	it.each(['', 'feature.meet ', 'feature.imap', 'meet.guest_access', 'LiveKit', 'feature.drive',
		'constructor', '__proto__', 'feature.meet_unregistered'])('rejects %s in either direction', key => {
		for (const enabled of [false, true]) {
			expect(changeWorkload(defaults, { key, enabled, confirmed: true }))
				.toStrictEqual({ ok: false, error: 'unknown' });
		}
	});

	it('orders shared prerequisites once and checks through an enabled parent', () => {
		const graph = { ...requirements, [recording]: [...requirements[recording], 'LiveKit'] };
		const active: Preview = [meet, 'Valkey'];
		expect(inspectWorkload(active, recording, graph)).toStrictEqual({
			ok: true, required: ['LiveKit', meet, 'Egress', 'Valkey'], missing: ['LiveKit', 'Egress']
		});
		expect(changeWorkload(active, enable, graph)).toStrictEqual({ ok: false, error: 'missing' });
	});

	it('rejects each missing hard dependency without automatically enabling it', () => {
		const ready: Preview = ['LiveKit', meet, 'Egress', 'Valkey'];
		for (const dependency of ready) {
			const active = ready.filter(name => name !== dependency);
			expect(inspectWorkload(active, recording)).toStrictEqual({
				ok: true, required: ready, missing: [dependency]
			});
			expect(changeWorkload(active, enable)).toStrictEqual({ ok: false, error: 'missing' });
		}
	});

	it.each([
		['feature.meet_document_presentation', ['feature.drive']],
		['feature.meet_captions', ['FunASR']],
		['feature.meet_semantic_recording', ['FunASR']],
		['feature.meet_local_recording', []],
		['feature.office_editing', ['Collabora']],
		['feature.office_local_open', ['Collabora']],
		['feature.office_managed_delivery', ['Collabora']]
	] as const)('reports the specific requirements of %s', (key, missing) => {
		expect(inspectWorkload(['LiveKit', meet], key)).toMatchObject({ ok: true, missing });
	});

	it('rejects unknown catalog entries and nested references, absent definitions and truncated edges', () => {
		const unknown = { ok: false, error: 'unknown' };
		const missing = { ok: false, error: 'missingDefinition' };
		expect(changeWorkload([], enable, { ...requirements, extra: [] })).toStrictEqual(unknown);
		expect(changeWorkload([], enable, { ...requirements, [meet]: ['other'] })).toStrictEqual(unknown);
		expect(changeWorkload([], enable, { [recording]: requirements[recording] })).toStrictEqual(missing);
		expect(changeWorkload([], enable, { ...requirements, [meet]: [] })).toStrictEqual(missing);
	});

	it('rejects direct and indirect cycles even when every node appears active', () => {
		const active: Preview = [meet, recording, ...services];
		const self = { ...requirements, [recording]: [recording] };
		for (const graph of [cycle, self]) {
			expect(changeWorkload(active, enable, graph)).toStrictEqual({ ok: false, error: 'cycle' });
		}
	});

	it('disables immediately despite invalid dependencies, preserving unrelated switches and the input', () => {
		const active = Object.freeze([meet, recording, 'feature.notes'] as const);
		for (const graph of [cycle, { ...requirements, [meet]: ['unknown'] }, { [recording]: [meet] }]) {
			expect(changeWorkload(active, { key: meet, enabled: false }, graph))
				.toStrictEqual({ ok: true, next: ['feature.notes'] });
		}
		expect(active).toStrictEqual([meet, recording, 'feature.notes']);
	});

	it('turns dependents off transitively and never re-enables them on service recovery', () => {
		const active: Preview = ['LiveKit', meet, recording, 'Egress', 'Valkey', 'feature.notes'];
		const down = setAvailability(active, 'LiveKit', false);
		expect(down).toStrictEqual(['Egress', 'Valkey', 'feature.notes']);
		expect(setAvailability(down, 'LiveKit', true))
			.toStrictEqual(['Egress', 'Valkey', 'feature.notes', 'LiveKit']);
		expect(setAvailability(active, 'Egress', false))
			.toStrictEqual(['LiveKit', meet, 'Valkey', 'feature.notes']);
	});
});
