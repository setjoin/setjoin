import { isProxy } from "node:util/types";
import {
	createOfflineDownloadPathGuard,
	MAX_DOWNLOAD_FILENAME_BYTES,
} from "./offlineDownloadPathGuard";

// Match the offline attachment cache ceilings. Main may tighten either limit.
export const MAX_DOWNLOAD_FILE_BYTES = 8 * 1024 * 1024;
export const MAX_DOWNLOAD_TOTAL_BYTES = 64 * 1024 * 1024;

export interface OfflineDownloadOptions {
	readonly enabled?: boolean;
	readonly maxFileBytes?: number;
	readonly maxTotalBytes?: number;
}

export interface OfflineDownloadRequest {
	readonly filename: string;
	readonly bytes: number;
	readonly offline: boolean;
	readonly dlpRestricted: boolean;
}

const DENY = Object.freeze({ allowed: false } as const);

function allow(savePath: string, bytes: number) {
	return Object.freeze({ allowed: true, savePath, bytes } as const);
}

export type OfflineDownloadDecision = typeof DENY | ReturnType<typeof allow>;

function plain(value: unknown): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		!Array.isArray(value) &&
		!ArrayBuffer.isView(value) &&
		Object.getPrototypeOf(value) === Object.prototype
	);
}

function own(record: object, key: string): unknown {
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable === true && Object.hasOwn(field, "value") ? field.value : undefined;
}

function positiveBytes(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function limits(options: unknown) {
	if (!plain(options) || own(options, "enabled") !== true) return null;
	let file = MAX_DOWNLOAD_FILE_BYTES;
	let total = MAX_DOWNLOAD_TOTAL_BYTES;
	for (const key of Reflect.ownKeys(options)) {
		if (key === "enabled") continue;
		if (key !== "maxFileBytes" && key !== "maxTotalBytes") return null;
		const value = own(options, key);
		if (!positiveBytes(value)) return null;
		if (key === "maxFileBytes") file = value;
		else total = value;
	}
	if (file > MAX_DOWNLOAD_FILE_BYTES || total > MAX_DOWNLOAD_TOTAL_BYTES) return null;
	if (Object.hasOwn(options, "maxFileBytes") && file > total) return null;
	return { file, total };
}

// Additional interpreters, active documents and launchers beyond the shared path blocklist.
const activeExtensions = new Set(
	[
		"appref-ms bas cab hlp iqy its rdp shb shs theme themepack vxd",
		"docm dotm xlsm xltm xlam pptm potm ppam ppsm sldm",
		"ahk au3 cgi dart groovy htm html htc jsx lua perl php php3 php4 php5 phtml pyc pyo pyz",
		"scptd svg svgz swift tcl tcsh ts tsx vba vsmacros wasm xhtml xsl xslt",
	]
		.join(" ")
		.split(" "),
);

// The path guard checks both spellings for devices, traversal and executable
// suffixes. Apply the stricter single-extension rule to compatibility dots too.
function safeSuffix(value: unknown): value is string {
	if (
		typeof value !== "string" ||
		value.length > MAX_DOWNLOAD_FILENAME_BYTES ||
		/\p{Default_Ignorable_Code_Point}/u.test(value)
	) {
		return false;
	}
	const name = value.normalize("NFKC");
	if (/%[0-9a-f]{2}|[∕⁄⧵。｡]/i.test(name)) return false;
	const dot = name.indexOf(".");
	if (dot < 0) return true;
	const extension = name.slice(dot + 1);
	return (
		dot === name.lastIndexOf(".") &&
		/^[a-zA-Z0-9_-]+$/.test(extension) &&
		!activeExtensions.has(extension.toLowerCase())
	);
}

/**
 * ADR-013 main only. Bind one guard per authenticated account session to a trusted
 * local directory. Main supplies the final decoded leaf, verified size, connectivity
 * and DLP state after authorization. Never accept renderer policy or usage totals.
 * Charge each approval once. Create exclusively (wx) at the returned path, enforce
 * the approved byte count while writing and keep the decision off the bridge.
 */
export function createOfflineDownloadGuard(
	...config: [directory: string, options?: OfflineDownloadOptions]
) {
	const policy = config.length === 2 ? limits(config[1]) : null;
	const paths = policy && createOfflineDownloadPathGuard(config[0], { enabled: true });
	let used = 0;

	async function decide(...args: [request: unknown]): Promise<OfflineDownloadDecision> {
		const request = args[0];
		if (!policy || !paths || args.length !== 1 || !plain(request)) return DENY;
		const offline = own(request, "offline");
		const restricted = own(request, "dlpRestricted");
		const bytes = own(request, "bytes");
		if (
			typeof offline !== "boolean" ||
			typeof restricted !== "boolean" ||
			(offline && restricted) ||
			!positiveBytes(bytes) ||
			bytes > policy.file ||
			bytes > policy.total - used ||
			Reflect.ownKeys(request).length !== 4
		) {
			return DENY;
		}
		const filename = own(request, "filename");
		if (!safeSuffix(filename)) return DENY;

		// Keep executable overrides out of the path policy. Recheck remaining bytes
		// after I/O so simultaneous resolutions cannot spend the same allowance.
		const savePath = await paths.resolve(filename);
		if (savePath === null || bytes > policy.total - used) return DENY;
		used += bytes;
		return allow(savePath, bytes);
	}

	return Object.freeze({ decide });
}
