import { describe, expect, it } from 'vitest';
import {
	previewHandoff,
	querySiteCapabilities,
	type HandoffRequest,
	type VirtualAdapter,
	type VirtualProvider
} from './telephonyRoomsContract';

const provider = {
	kind: 'virtual',
	siteRef: 'site-east',
	providerRef: 'provider-alpha',
	scope: ['telephony', 'emergency-calling', 'meeting-room'],
	roomDeviceRefs: ['device-cedar']
} as const satisfies VirtualProvider;

const adapter = { provider, failure: 'rejected' } as const satisfies VirtualAdapter;
const phone = {
	requestRef: 'request-demo',
	siteRef: provider.siteRef,
	providerRef: provider.providerRef,
	capability: 'telephony'
} as const satisfies HandoffRequest;
const room = {
	...phone,
	capability: 'meeting-room',
	deviceRef: 'device-cedar'
} as const satisfies HandoffRequest;
const emergency = { ...phone, capability: 'emergency-calling' } as const satisfies HandoffRequest;

describe('G23 synthetic site declarations', () => {
	it('exposes no provider or devices for missing, foreign or malformed configuration', () => {
		const fixtures: readonly (VirtualProvider | null)[] = [
			null,
			{ ...provider, siteRef: 'site-west' },
			{ ...provider, providerRef: ' ' },
			{ ...provider, scope: [] },
			{ ...provider, roomDeviceRefs: ['device-cedar', 'device-bad\nref'] }
		];
		for (const fixture of fixtures) {
			const site = querySiteCapabilities('site-east', fixture);
			expect(site).toEqual({
				siteRef: 'site-east',
				status: 'unconfigured',
				providerRef: null,
				available: false,
				scope: [],
				roomDeviceRefs: []
			});
			expect(Object.isFrozen(site)).toBe(true);
			expect(Object.isFrozen(site.scope)).toBe(true);
			expect(Object.isFrozen(site.roomDeviceRefs)).toBe(true);
		}
	});

	it('snapshots responsibility without enabling service or retaining mutable input', () => {
		const scope = [...provider.scope, ...provider.scope];
		const roomDeviceRefs = ['device-cedar', 'device-cedar'];
		const site = querySiteCapabilities('site-east', { ...provider, scope, roomDeviceRefs });
		scope.length = 0;
		roomDeviceRefs.push('device-other');
		expect(site).toEqual({
			siteRef: 'site-east',
			status: 'declared',
			providerRef: 'provider-alpha',
			available: false,
			scope: ['telephony', 'emergency-calling', 'meeting-room'],
			roomDeviceRefs: ['device-cedar']
		});
		expect(Object.isFrozen(site)).toBe(true);
		expect(Object.isFrozen(site.scope)).toBe(true);
		expect(Object.isFrozen(site.roomDeviceRefs)).toBe(true);
	});

	it('hides room references outside the declared scope', () => {
		const limited = { ...provider, scope: ['telephony'] } as const;
		const site = querySiteCapabilities('site-east', limited);
		expect(site.scope).toEqual(['telephony']);
		expect(site.roomDeviceRefs).toEqual([]);
		expect(previewHandoff(room, { ...adapter, provider: limited })).toMatchObject({
			status: 'refused', reason: 'outside-scope'
		});
	});
});

describe('G23 failure-only handoff preview', () => {
	it('refuses unconfigured requests before considering an adapter failure', () => {
		for (const request of [phone, room, emergency]) {
			const receipt = previewHandoff(request);
			expect(receipt).toEqual({
				requestRef: 'request-demo',
				status: 'refused',
				reason: 'unconfigured',
				fallback: request === emergency ? 'use-independent-emergency-service' : 'contact-site-admin'
			});
			expect(Object.isFrozen(receipt)).toBe(true);
		}
	});

	it('never hands off an emergency even when its provider declares responsibility', () => {
		expect(previewHandoff(emergency, adapter)).toEqual({
			requestRef: 'request-demo',
			status: 'refused',
			reason: 'emergency-disabled',
			fallback: 'use-independent-emergency-service'
		});
	});

	it('binds the device to the requested site and provider', () => {
		expect(previewHandoff({ ...room, siteRef: 'site-west' }, adapter)).toMatchObject({
			status: 'refused', reason: 'unconfigured'
		});
		expect(previewHandoff({ ...room, providerRef: 'provider-old' }, adapter)).toMatchObject({
			status: 'refused', reason: 'provider-mismatch'
		});
		expect(previewHandoff({ ...room, deviceRef: 'device-other' }, adapter)).toMatchObject({
			status: 'refused', reason: 'unknown-device'
		});
	});

	it('returns only a failure and manual fallback for eligible virtual requests', () => {
		for (const [request, failure] of [[phone, 'rejected'], [room, 'timeout']] as const) {
			const receipt = previewHandoff(request, { provider, failure });
			expect(receipt).toEqual({
				requestRef: 'request-demo',
				status: 'failed',
				reason: failure,
				fallback: 'contact-site-admin'
			});
			expect(Object.isFrozen(receipt)).toBe(true);
		}
	});

	it('discards a malformed correlation reference and keeps emergency guidance', () => {
		expect(previewHandoff({ ...emergency, requestRef: 'bad ref' }, adapter)).toEqual({
			requestRef: null,
			status: 'refused',
			reason: 'invalid-request',
			fallback: 'use-independent-emergency-service'
		});
	});

	it('rejects a success claim from a malformed fixture', () => {
		const malformed = { provider, failure: 'connected' } as unknown as VirtualAdapter;
		expect(previewHandoff(phone, malformed)).toEqual({
			requestRef: 'request-demo',
			status: 'failed',
			reason: 'invalid-response',
			fallback: 'contact-site-admin'
		});
	});
});
