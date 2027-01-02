import { describe, it, expect, vi, afterEach } from 'vitest';
import { attachDeviceProofHeaders } from './deviceProof';

afterEach(() => {
	delete (window as unknown as { setjoinNative?: unknown }).setjoinNative;
});

describe('attachDeviceProofHeaders', () => {
	it('attaches X-Device-* when the bridge advertises deviceProof', async () => {
		(window as unknown as { setjoinNative: unknown }).setjoinNative = {
			version: 2,
			capabilities: ['deviceProof'],
			deviceProof: vi.fn(async () => ({ hmac: 'abc123' })),
			secureStore: { get: async () => 'dev-7' }
		};
		const h = new Headers();
		await attachDeviceProofHeaders(h);
		expect(h.get('X-Device-HMAC')).toBe('abc123');
		expect(h.get('X-Device-ID')).toBe('dev-7');
		expect(h.has('X-Device-Timestamp')).toBe(true);
	});

	it('attaches nothing in a plain browser (no bridge)', async () => {
		const h = new Headers();
		await attachDeviceProofHeaders(h);
		expect(h.has('X-Device-HMAC')).toBe(false);
	});

	it.each([undefined, 42, '', ' ', 'abc\r\ndef', 'abc\u0000def'])('leaves headers intact for invalid HMAC %j', async (hmac) => {
		const deviceProof = vi.fn(async () => ({ hmac }));
		(window as unknown as { setjoinNative: unknown }).setjoinNative = {
			version: 2, capabilities: ['deviceProof'], deviceProof,
			secureStore: { get: async () => 'dev-7' },
		};
		const headers = new Headers({ Accept: 'application/json' });
		await expect(attachDeviceProofHeaders(headers)).resolves.toBeUndefined();
		expect(deviceProof).toHaveBeenCalledOnce();
		expect([...headers]).toEqual([['accept', 'application/json']]);
	});

	it.each(['read', 'sign'])('drops a proof when the bridge disappears during %s', async (stage) => {
		const deviceProof = vi.fn(async () => {
			if (stage === 'sign') delete window.setjoinNative;
			return { hmac: 'abc123' };
		});
		(window as unknown as { setjoinNative: unknown }).setjoinNative = {
			version: 2, capabilities: ['deviceProof'], deviceProof,
			secureStore: { get: async () => {
				if (stage === 'read') delete window.setjoinNative;
				return 'dev-7';
			} },
		};
		const headers = new Headers();
		await attachDeviceProofHeaders(headers);
		expect(deviceProof).toHaveBeenCalledTimes(stage === 'read' ? 0 : 1);
		expect([...headers]).toEqual([]);
	});

	it('drops a proof when the same bridge switches secure stores during signing', async () => {
		const bridge = {
			version: 2, capabilities: ['deviceProof'],
			secureStore: { get: async () => 'dev-7' },
			deviceProof: vi.fn(async () => {
				bridge.secureStore = { get: async () => 'dev-8' };
				return { hmac: 'abc123' };
			}),
		};
		(window as unknown as { setjoinNative: unknown }).setjoinNative = bridge;
		const headers = new Headers();
		await attachDeviceProofHeaders(headers);
		expect(bridge.deviceProof).toHaveBeenCalledWith({ deviceId: 'dev-7', timestamp: expect.any(String) });
		expect([...headers]).toEqual([]);
	});

	it.each(['read', 'sign'])('drops a proof when the same bridge loses its capability during %s', async (stage) => {
		const capabilities = ['deviceProof'];
		const deviceProof = vi.fn(async () => {
			if (stage === 'sign') capabilities.length = 0;
			return { hmac: 'abc123' };
		});
		(window as unknown as { setjoinNative: unknown }).setjoinNative = {
			version: 2, capabilities, deviceProof,
			secureStore: { get: async () => {
				if (stage === 'read') capabilities.length = 0;
				return 'dev-7';
			} },
		};
		const headers = new Headers();
		await attachDeviceProofHeaders(headers);
		expect(deviceProof).toHaveBeenCalledTimes(stage === 'read' ? 0 : 1);
		expect([...headers]).toEqual([]);
	});

	it('swallows vault errors and attaches no headers (vault corruption resilience)', async () => {
		(window as unknown as { setjoinNative: unknown }).setjoinNative = {
			version: 2,
			capabilities: ['deviceProof'],
			deviceProof: vi.fn(async () => { throw new Error('i64 parse error: invalid device_id'); }),
			secureStore: { get: async () => 'bad-id' }
		};
		const h = new Headers();
		await expect(attachDeviceProofHeaders(h)).resolves.toBeUndefined();
		expect(h.has('X-Device-HMAC')).toBe(false);
	});
});
