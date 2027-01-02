//! Preload: expose `window.setjoinNative` via contextBridge over ipcRenderer.
//! Runs in the isolated preload context (contextIsolation:true, sandbox:true).
//! The bridge shape lives in `bridge.ts` (electron-free, unit-tested); this file
//! is only the electron wiring + the ready-event dispatch.

import { contextBridge, ipcRenderer } from 'electron';
import { buildBridge } from './bridge';
import { APP_ORIGIN_ARGUMENT, isSenderAllowed } from './security/ipc-origin';

const invoke = (channel: string, ...args: unknown[]): Promise<unknown> =>
	ipcRenderer.invoke(channel, ...args);

const origins = process.argv
	.filter(arg => arg.startsWith(APP_ORIGIN_ARGUMENT))
	.map(arg => arg.slice(APP_ORIGIN_ARGUMENT.length));
if (process.isMainFrame && origins.length === 1 && isSenderAllowed(window.location.href, origins)) {
	contextBridge.exposeInMainWorld('setjoinNative', buildBridge(invoke));
	window.dispatchEvent(new Event('setjoin-native-ready'));
}
