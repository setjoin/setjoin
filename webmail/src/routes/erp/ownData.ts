function dataProperty(source: object, key: PropertyKey) {
	const desc = Object.getOwnPropertyDescriptor(source, key);
	if (!desc) {
		// Track additions without reading a possibly inherited getter.
		Reflect.ownKeys(source);
		return undefined;
	}
	return Object.hasOwn(desc, 'value') ? desc : undefined;
}

// Descriptors exclude inherited fields and accessors. Read through the host
// proxy as well so Svelte tracks changes without requiring a new props object.
export function ownData<T extends object, K extends keyof T>(source: T | null | undefined, key: K): T[K] | undefined {
	if (!source || typeof source !== 'object') return undefined;
	return dataProperty(source, key) ? source[key] : undefined;
}

export function routeEnabled(data?: { enabled?: unknown }): boolean {
	if (!data || typeof data !== 'object') return false;
	const flag = dataProperty(data, 'enabled');
	return !!flag && data.enabled === true && flag.value === true;
}

export function isAccessDenied(failure: unknown): boolean {
	const status = failure && typeof failure === 'object' && 'status' in failure
		? ownData(failure, 'status') : undefined;
	return status === 401 || status === 403;
}
