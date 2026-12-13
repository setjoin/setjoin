import { expect, it } from 'vitest';
import { loadNativeBinding } from './native';

it('fails before startup when a packaged module lacks the v2 attachment bindings', () => {
	// A loadable module without the v2 exports simulates a mismatched package.
	expect(() => loadNativeBinding('node:path')).toThrow(/attachment cache/);
});
