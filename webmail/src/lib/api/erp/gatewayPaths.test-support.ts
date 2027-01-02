import { readFileSync } from 'node:fs';
import { expect } from 'vitest';
import { isErpApiPath, type ErpApiPath } from './shared-types';

// #1934/PATH. These are incompatible bindings, never live route defaults.
// The router selects the direct POST. The gateway rejects the API alias
// before admission (setjoind/src/stage_b/erp.rs).
export async function expectGatewayPathGap<T extends Record<string, ErpApiPath>>(
	migration: 30 | 31 | 32 | 33 | 34,
	routes: T,
	probe: keyof T & string,
	invoke: (bindings: T) => Promise<unknown>,
	send: { mockRejectedValueOnce(reason: unknown): unknown }
) {
	const catalog = readFileSync('../server/crates/edge-contract/src/erp_api_contract.rs', 'utf8');
	const reducers = Array.from(catalog.matchAll(/^\s*(\d+),\s*"(erp_\w+)",/gm))
		.filter(([, version]) => Number(version) === migration)
		.map(([, , reducer]) => reducer);
	expect(reducers.sort()).toStrictEqual(Object.keys(routes).sort());

	const paths = reducers.map(reducer => ({
		reducer, direct: `/erp/${reducer}`, prefixed: `/api/erp/${reducer}`
	}));
	for (const { direct, prefixed } of paths) {
		expect(isErpApiPath(direct), direct).toBe(false);
		expect(isErpApiPath(prefixed), prefixed).toBe(true);
	}

	// Exercise a real command per client with the same DTO and capability.
	// Stop at the mocked transport so a dispatched path cannot imply success.
	const pair = paths.find(({ reducer }) => reducer === probe);
	if (!pair) throw new Error(`Missing reducer ${probe}`);
	const error = migration === 31 ? 'Invalid accounting route' : 'Invalid ERP route';
	await expect(invoke({ ...routes, [probe]: pair.direct })).rejects.toThrow(error);
	expect(send).not.toHaveBeenCalled();
	const stop = new DOMException('Transport reached', 'AbortError');
	send.mockRejectedValueOnce(stop);
	await expect(invoke({ ...routes, [probe]: pair.prefixed })).rejects.toBe(stop);
	expect(send).toHaveBeenCalledExactlyOnceWith(pair.prefixed, expect.objectContaining({ method: 'POST' }));
}
