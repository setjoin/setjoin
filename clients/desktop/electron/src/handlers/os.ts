//! OS-capability handlers: notify, pick_file, open_external, including the
//! `external_url_allowed` scheme allowlist.
//!
//! The platform effects (show a notification, open a file dialog, hand a URL to
//! the OS opener) are INJECTED so this module is electron-free and unit testable.
//! main.ts supplies the electron-backed implementations.

import { readNetworkCost } from './networkCost';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import type { HandlerMap } from './db';

/** Check the literal form too. URL repairs missing slashes and discards some
 * controls, while the OS opener receives the original string. */
export function externalUrlAllowed(url: unknown): url is string {
	if (typeof url !== 'string' || /[\s\p{Cc}\\"]/u.test(url)) return false;
	try {
		const parsed = new URL(url);
		if (/[\p{Cc}\\]/u.test(decodeURIComponent(url))) return false;
		if (parsed.protocol === 'mailto:') {
			// share() composes a message without a recipient.
			return !/^mailto:\//i.test(url) && !parsed.host && !parsed.hash &&
				(!!parsed.pathname || parsed.searchParams.has('subject') || parsed.searchParams.has('body'));
		}
		return /^https?:\/\/[^/?#@]+(?:[/?#]|$)/i.test(url) &&
			!!parsed.hostname && !parsed.username && !parsed.password;
	} catch {
		return false;
	}
}

// ponytail: Node has no stdlib mime lookup; a tiny extension map covers the
// common attachment types a file dialog returns. Unknown → octet-stream (the
// renderer's File just needs a plausible type; the bytes are what matter).
const MIME_BY_EXT: Record<string, string> = {
	'.pdf': 'application/pdf',
	'.png': 'image/png',
	'.jpg': 'image/jpeg',
	'.jpeg': 'image/jpeg',
	'.gif': 'image/gif',
	'.txt': 'text/plain',
	'.csv': 'text/csv',
	'.json': 'application/json',
	'.zip': 'application/zip',
	'.doc': 'application/msword',
	'.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
	'.xls': 'application/vnd.ms-excel',
	'.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
};

export function mimeForFile(name: string): string {
	return MIME_BY_EXT[path.extname(name).toLowerCase()] ?? 'application/octet-stream';
}

/** The file-dialog result the renderer reconstructs into a `File`. */
export interface PickedFile {
	name: string;
	type: string;
	dataBase64: string;
}

/** Platform effects injected by main.ts (electron-backed in production). */
export interface OsDeps {
	showNotification(title: string, body: string): void;
	/** Open the native file picker; resolve to the chosen path or null on cancel. */
	pickFilePath(): Promise<string | null>;
	/** Hand an already-allowlisted URL to the OS opener. */
	openExternalUrl(url: string): Promise<void>;
}

export function makeOsHandlers(deps: OsDeps): HandlerMap {
	return {
		network_cost: () => readNetworkCost(),
		notify: (title: unknown, body: unknown) => {
			if (typeof title !== 'string' || !title || (body !== undefined && typeof body !== 'string')) {
				throw new Error('notify: invalid arguments');
			}
			deps.showNotification(title, body ?? '');
		},

		pick_file: async (): Promise<PickedFile | null> => {
			const filePath = await deps.pickFilePath();
			if (!filePath) return null;
			const buf = await fs.readFile(filePath);
			const name = path.basename(filePath) || 'file';
			return { name, type: mimeForFile(name), dataBase64: buf.toString('base64') };
		},

		open_external: async (url: unknown) => {
			if (!externalUrlAllowed(url)) {
				throw new Error('open_external: URL not allowed');
			}
			await deps.openExternalUrl(url);
		},
	} as HandlerMap;
}
