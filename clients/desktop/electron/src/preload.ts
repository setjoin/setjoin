//! Preload: expose `window.setjoinNative` via contextBridge over ipcRenderer.
//! Runs in the isolated preload context (contextIsolation:true, sandbox:true).
//! The bridge shape lives in `bridge.ts` (electron-free, unit-tested); this file
//! is only the electron wiring + the ready-event dispatch.

import { contextBridge, ipcRenderer } from 'electron';
import { buildBridge } from './bridge';

const invoke = (channel: string, ...args: unknown[]): Promise<unknown> =>
	ipcRenderer.invoke(channel, ...args);

contextBridge.exposeInMainWorld('setjoinNative', buildBridge(invoke));

// Signal the webmail facade that the native shell is present.
window.dispatchEvent(new Event('setjoin-native-ready'));
