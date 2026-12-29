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
	const proto = Array.isArray(record) ? Array.prototype : Object.prototype;
	if (Object.hasOwn(record, targetKey) || Object.getPrototypeOf(record) !== proto
		|| targetKey in proto) return;
	const target: unknown = Reflect.get(record, targetKey);
	if (target && typeof target === 'object') return target;
}

// A cycle can produce a fresh proxy at every step. Siblings can share a raw
// record, but separate reactive views of that record must each be validated.
export function isPlainData(snapshot: unknown): boolean {
	const path: object[] = [];
	const checked = new WeakSet<object>();
	function visit(value: unknown): boolean {
		if (value === null || typeof value !== 'object') return typeof value !== 'function';
		const proto = Object.getPrototypeOf(value);
		if (Array.isArray(value) ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) return false;
		const identity = typeof window === 'undefined' ? value : documentIdentity(value);
		if (!identity || path.includes(identity)) return false;
		const raw = Object.is(identity, value);
		if (raw && checked.has(identity)) return true;
		path.push(identity);
		for (const key of Object.getOwnPropertyNames(value)) {
			const desc = Object.getOwnPropertyDescriptor(value, key);
			if (!desc || !Object.hasOwn(desc, 'value') || !visit(Reflect.get(value, key))) return false;
		}
		path.pop();
		if (raw) checked.add(identity);
		return true;
	}
	return visit(snapshot);
}
