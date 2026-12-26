import { lstat, realpath } from "node:fs/promises";
import path from "node:path";
import { isProxy } from "node:util/types";

export const MAX_DOWNLOAD_FILENAME_BYTES = 255;
export const MAX_DOWNLOAD_PATH_BYTES = 4095;

const unsafeText = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const device = /^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9]|lpt[0-9]) *(?:\.|$)/i;
const executable = new Set(
	[
		"bat cmd com cpl dll drv exe hta inf ins isp lnk msc msi msp mst ocx pif reg scf scr sys url",
		"chm diagcab library-ms search-ms searchconnector-ms xll",
		"appinstaller appx appxbundle msix msixbundle application gadget settingcontent-ms",
		"js jse mjs cjs ps1 ps1xml ps2 ps2xml psd1 psm1 psc1 psc2 sct vb vbe vbs ws wsc wsf wsh",
		"apk app appimage bin deb desktop dmg img iso jar jnlp mpkg pkg rpm run vhd vhdx workflow",
		"action applescript bash command csh fish ksh pl py pyw rb scpt sh webloc zsh",
	]
		.join(" ")
		.split(" "),
);

function bounded(value: unknown, bytes: number): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= bytes &&
		Buffer.byteLength(value) <= bytes &&
		!unsafeText.test(value)
	);
}

function safeLeaf(name: string, allowExecutables: boolean): boolean {
	if (
		name !== name.trim() ||
		name.startsWith(".") ||
		name.endsWith(".") ||
		name.includes("..") ||
		/[<>:"/\\|?*]/.test(name) ||
		device.test(name)
	) {
		return false;
	}
	const dot = name.lastIndexOf(".");
	return allowExecutables || dot < 0 || !executable.has(name.slice(dot + 1).toLowerCase());
}

function downloadRoot(directory: unknown): string | null {
	if (!bounded(directory, MAX_DOWNLOAD_PATH_BYTES)) return null;
	// Reject drive-relative, UNC and device paths, even if Node considers them absolute.
	const native = process.platform === "win32" ? directory.replaceAll("/", "\\") : directory;
	if (process.platform === "win32" ? !/^[A-Za-z]:\\/.test(native) : !native.startsWith("/")) {
		return null;
	}
	const root = path.resolve(native);
	// Reject dot segments before a filesystem lookup can give them different symlink semantics.
	if (native !== root && native !== root + path.sep) return null;
	return root === path.parse(root).root ? null : root;
}

function ownData(record: object, key: string): unknown {
	const descriptor = Object.getOwnPropertyDescriptor(record, key);
	return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

function executablePolicy(options: unknown): boolean | null {
	if (
		typeof options !== "object" ||
		options === null ||
		isProxy(options) ||
		Object.getPrototypeOf(options) !== Object.prototype ||
		ownData(options, "enabled") !== true
	) {
		return null;
	}
	const keys = Reflect.ownKeys(options);
	if (keys.length === 1) return false;
	const optIn = ownData(options, "allowExecutables");
	return keys.length === 2 && typeof optIn === "boolean" ? optIn : null;
}

/**
 * ADR-013, main only. Bind a trusted, canonical local directory and policy outside IPC.
 * Pass the final decoded filename. Never expose the resulting path on the bridge.
 * This check cannot reserve a name. Keep the directory under main's control and
 * create the file exclusively (wx) without reinterpreting the returned path.
 */
export function createOfflineDownloadPathGuard(
	directory: string,
	options: { enabled?: boolean; allowExecutables?: boolean } = {},
) {
	const allowExecutables = executablePolicy(options);
	const root = downloadRoot(directory);

	async function resolve(...args: [filename: unknown]): Promise<string | null> {
		const [name] = args;
		if (
			root === null ||
			allowExecutables === null ||
			args.length !== 1 ||
			!bounded(name, MAX_DOWNLOAD_FILENAME_BYTES) ||
			!safeLeaf(name, allowExecutables) ||
			!safeLeaf(name.normalize("NFKC"), allowExecutables)
		) {
			return null;
		}

		const target = path.resolve(root, name);
		if (
			Buffer.byteLength(target) > MAX_DOWNLOAD_PATH_BYTES ||
			path.relative(root, target) !== name
		) {
			return null;
		}
		try {
			if ((await realpath(root)) !== root || !(await lstat(root)).isDirectory()) return null;
		} catch {
			return null;
		}
		// Only a missing leaf is admissible. lstat also sees dangling links.
		try {
			await lstat(target);
			return null;
		} catch (error) {
			return typeof error === "object" &&
				error !== null &&
				!isProxy(error) &&
				ownData(error, "code") === "ENOENT"
				? target
				: null;
		}
	}

	return Object.freeze({ resolve });
}
