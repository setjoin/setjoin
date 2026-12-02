import { RuleTester } from 'eslint';
// eslint.config.mjs is a plain .mjs config module (allowJs:false — no types).
// @ts-expect-error — untyped .mjs import
import { noAriaLabelDomQueryRule } from '../../eslint.config.mjs';

const tester = new RuleTester();

const PROD_FILE = '/proj/src/lib/components/CommandPalette.svelte';
const ROUTE_FILE = '/proj/src/routes/inbox/+page.svelte';
const TEST_FILE = '/proj/src/lib/components/AppRail.test.ts';

tester.run('webmail-i18n/no-aria-label-dom-query', noAriaLabelDomQueryRule, {
	valid: [
		{
			code: 'document.querySelector("input[data-mail-search]");',
			filename: PROD_FILE,
		},
		{
			code: 'el.closest("[data-dialog-root]");',
			filename: ROUTE_FILE,
		},
		{
			// Setting or reading the attribute via getAttribute/setAttribute is fine.
			code: 'btn.getAttribute("aria-label");',
			filename: PROD_FILE,
		},
		{
			// Component/E2E tests may query accessible labels directly.
			code: 'container.querySelector("[aria-label=\\"Search mail\\"]");',
			filename: TEST_FILE,
		},
	],
	invalid: [
		{
			code: 'document.querySelector(\'input[aria-label="Search mail"]\');',
			filename: PROD_FILE,
			errors: [{ messageId: 'noAriaLabelSelector' }],
		},
		{
			code: 'root.querySelectorAll("[ aria-label ^= \'Close\' ]");',
			filename: ROUTE_FILE,
			errors: [{ messageId: 'noAriaLabelSelector' }],
		},
		{
			code: 'target.closest(`[aria-label="${label}"]`);',
			filename: PROD_FILE,
			errors: [{ messageId: 'noAriaLabelSelector' }],
		},
		{
			code: 'target.matches("[aria-label]");',
			filename: PROD_FILE,
			errors: [{ messageId: 'noAriaLabelSelector' }],
		},
	],
});
