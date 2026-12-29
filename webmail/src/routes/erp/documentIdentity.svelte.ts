// Svelte 5.56 can wrap one document in several proxies. It checks for its
// private target symbol before wrapping. Verify that round trip on a local
// object, and use the target only for identity, never for reading panel data.
function stateTargetKey() {
	let key: symbol | undefined;
	const target = new Proxy({}, {
		has(_, prop) {
			if (typeof prop === 'symbol') key = prop;
			return false;
		}
	});
	const wrapped = $state(target);
	return key && Object.is(Reflect.get(wrapped, key), target) ? key : undefined;
}

const targetKey = stateTargetKey();
export function documentIdentity(record: object): object | undefined {
	if (!targetKey || typeof record !== 'object') return;
	if (!(targetKey in record)) return record;
	// A Svelte proxy exposes the target virtually, never as an own or inherited property.
	if (Object.hasOwn(record, targetKey) || Object.getPrototypeOf(record) !== Object.prototype
		|| targetKey in Object.prototype) return;
	const target: unknown = Reflect.get(record, targetKey);
	if (target && typeof target === 'object') return target;
}
