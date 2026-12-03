import { describe, it, expect } from 'vitest';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

describe('vite dev server proxy (#693)', () => {
	it('proxies /api alongside JMAP, well-known, auth, blobs, and admin prefixes', async () => {
		const here = dirname(fileURLToPath(import.meta.url));
		const configUrl = pathToFileURL(join(here, '../../vite.config.js')).href;
		const mod = (await import(configUrl)) as {
			default: (env: { mode: string; command: string }) => {
				server?: { proxy?: Record<string, string> };
			};
		};
		const config = mod.default({ mode: 'development', command: 'serve' });
		const proxy = config.server?.proxy ?? {};

		expect(proxy['/api']).toBe('http://localhost:8080');
		expect(proxy['/jmap']).toBe('http://localhost:8080');
		expect(proxy['/.well-known']).toBe('http://localhost:8080');
		expect(proxy['/auth']).toBe('http://localhost:8080');
		expect(proxy['/blobs']).toBe('http://localhost:8080');
		expect(proxy['/admin']).toBe('http://localhost:8080');
	});
});
