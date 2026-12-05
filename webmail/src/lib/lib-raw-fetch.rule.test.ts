import { RuleTester } from 'eslint';
import {
	libRawFetchRule,
	// eslint.config.mjs is a plain .mjs config module (allowJs:false — no types).
	// @ts-expect-error — untyped .mjs import
} from '../../eslint.config.mjs';

const tester = new RuleTester();

tester.run('lib-raw-fetch/no-new-raw-fetch', libRawFetchRule, {
	valid: [
		{
			code: 'await fetch("/x");',
			filename: '/proj/src/lib/http.ts',
		},
		{
			code: 'await fetch("/auth/session/token");',
			filename: '/proj/src/lib/auth/dpop.ts',
		},
		{
			code: 'await fetch("/shell-manifest.json");',
			filename: '/proj/src/lib/native/sw-coordinator.ts',
		},
		{
			code: 'await fetch("/x");',
			filename: '/proj/src/service-worker.ts',
		},
		{
			code: 'vi.stubGlobal("fetch", vi.fn()); await fetch("/x");',
			filename: '/proj/src/lib/components/PersonCard.test.ts',
		},
		{
			code: 'await typedFetch("/auth/me/org-chart");',
			filename: '/proj/src/lib/components/PersonCard.svelte',
		},
	],
	invalid: [
		{
			code: 'await fetch("/api/foo");',
			filename: '/proj/src/lib/offline/profile.ts',
			errors: [{ messageId: 'noRawFetch' }],
		},
		{
			code: 'window.fetch("/api/foo");',
			filename: '/proj/src/lib/components/OrgChart.svelte',
			errors: [{ messageId: 'noRawFetch' }],
		},
		{
			code: 'globalThis.fetch("/api/foo", { method: "POST" });',
			filename: '/proj/src/lib/push/subscribe.ts',
			errors: [{ messageId: 'noRawFetch' }],
		},
	],
});
