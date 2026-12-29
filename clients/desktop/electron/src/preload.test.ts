import { afterEach, expect, it, vi } from 'vitest';
import { buildBridge } from './bridge';
import { APP_ORIGIN_ARGUMENT } from './security/ipc-origin';

const expose = vi.hoisted(() => vi.fn());
const invoke = vi.hoisted(() => vi.fn());
vi.mock('electron', () => ({
	contextBridge: { exposeInMainWorld: expose },
	ipcRenderer: { invoke },
}));

const entry = 'file:///app/index.html';
const ready = vi.fn();

async function load(href: string, mainFrame: boolean, origins: string[]) {
	vi.resetModules();
	vi.stubGlobal('window', { location: { href }, dispatchEvent: ready });
	vi.stubGlobal('process', {
		...process,
		isMainFrame: mainFrame,
		argv: ['electron', ...origins.map(origin => APP_ORIGIN_ARGUMENT + origin)],
	});
	await import('./preload');
}

afterEach(() => {
	vi.unstubAllGlobals();
	vi.clearAllMocks();
});

it('exposes only the audited bridge and routes picker requests without a renderer path', async () => {
	await load(entry + '?lang=en#/inbox', true, [entry]);
	expect(expose).toHaveBeenCalledExactlyOnceWith('setjoinNative', expect.any(Object));
	const bridge = expose.mock.calls[0][1] as ReturnType<typeof buildBridge>;
	expect(Object.keys(bridge).sort()).toEqual(Object.keys(buildBridge(invoke)).sort());
	for (const name of ['invoke', 'send', 'on', 'ipcRenderer', 'shell', 'fs', 'require']) {
		expect(bridge).not.toHaveProperty(name);
	}
	expect(ready).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ type: 'setjoin-native-ready' }));
	await bridge.pickFile('chosen.txt');
	expect(invoke).toHaveBeenCalledExactlyOnceWith('pick_file');
});

it('keeps the bridge and ready signal out of untrusted or ambiguous contexts', async () => {
	await load(entry, false, [entry]);
	await load(entry + '.bak', true, [entry]);
	await load('https://other.example', true, [entry]);
	await load(entry, true, []);
	await load(entry, true, [entry, entry]);
	expect(expose).not.toHaveBeenCalled();
	expect(ready).not.toHaveBeenCalled();
	expect(invoke).not.toHaveBeenCalled();
});
