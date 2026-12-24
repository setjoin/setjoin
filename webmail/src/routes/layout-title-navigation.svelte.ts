// Reactive `$app/state` stand-in for the same-mount navigation title test.
// The shared vitest.setup mock is a plain object, so mutating its pathname
// cannot notify Svelte. This rune-backed page lets one mounted Layout observe
// real in-app navigation (including browser back/forward) without remounting.
import { SvelteURLSearchParams } from 'svelte/reactivity';

export const navigationPage = $state({
	url: { pathname: '/inbox', searchParams: new SvelteURLSearchParams(), hash: '' },
	params: {},
	route: { id: '/inbox' },
	status: 200,
	error: null as { message: string } | null,
	data: {},
});
