import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	createOfflineDownloadGuard,
	MAX_DOWNLOAD_FILE_BYTES,
	MAX_DOWNLOAD_TOTAL_BYTES,
	type OfflineDownloadDecision,
	type OfflineDownloadRequest,
} from "./offlineDownloadGuard";

const fs = vi.hoisted(() => ({
	realpath: vi.fn<(file: string) => Promise<string>>(),
	lstat: vi.fn<(file: string) => Promise<{ isDirectory(): boolean }>>(),
}));
vi.mock("node:fs/promises", () => fs);

const root = path.join(process.platform === "win32" ? "D:\\" : "/", "Downloads");
const enabled = { enabled: true } as const;
const request = {
	filename: "private-marker.pdf",
	bytes: 1,
	offline: true,
	dlpRestricted: false,
} satisfies OfflineDownloadRequest;

beforeEach(() => {
	fs.realpath.mockReset().mockImplementation(async (file) => file);
	fs.lstat.mockReset().mockImplementation(async (file) => {
		if (file === root) return { isDirectory: () => true };
		throw Object.assign(new Error(file), { code: "ENOENT" });
	});
});

function denied(result: OfflineDownloadDecision) {
	expect(result).toStrictEqual({ allowed: false });
	expect(Reflect.ownKeys(result)).toEqual(["allowed"]);
	expect(Object.isFrozen(result)).toBe(true);
}

describe("ADR-013 offline download admission", () => {
	it("requires explicit opt-in and rejects extra fields or arguments", async () => {
		for (const args of [
			[],
			[root],
			[root, undefined],
			[root, null],
			[root, {}],
			[root, { enabled: false }],
			[root, { enabled: 1 }],
			[root, { enabled: "true" }],
			[root, Object.create(enabled)],
			[root, Object.assign(Object.create(null), enabled)],
			[root, Object.defineProperty({}, "enabled", { value: true })],
			[root, Object.defineProperty({ ...enabled }, "hidden", { value: true })],
			[root, { ...enabled, [Symbol()]: true }],
			[root, { ...enabled, allowExecutables: true }],
			[root, enabled, true],
		]) {
			denied(await Reflect.apply(createOfflineDownloadGuard, null, args).decide(request));
		}
		const { decide } = createOfflineDownloadGuard(root, enabled);
		denied(await Reflect.apply(decide, null, []));
		denied(await Reflect.apply(decide, null, [request, true]));
		for (const input of [
			null,
			undefined,
			[request],
			Object.create(request),
			Object.assign(Object.create(null), request),
			Object.defineProperty({ ...request }, "hidden", { value: true }),
			{ ...request, [Symbol()]: 1 },
			{ ...request, savePath: root },
			{ ...request, totalBytes: 0 },
			{ ...request, filename: undefined },
			{ ...request, offline: 0 },
			{ ...request, dlpRestricted: "false" },
			{ filename: request.filename, bytes: 1 },
		]) {
			denied(await decide(input));
		}
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("rejects proxies, accessors and coercion hooks without running them", async () => {
		const trap = vi.fn((): never => {
			throw new Error("private-marker");
		});
		const traps = {
			get: trap,
			ownKeys: trap,
			getPrototypeOf: trap,
			getOwnPropertyDescriptor: trap,
		};
		const accessor = { enumerable: true, get: trap };
		const revoked = Proxy.revocable(request, traps);
		revoked.revoke();
		for (const options of [
			new Proxy(enabled, traps),
			Object.defineProperty({}, "enabled", accessor),
			Object.defineProperty({ ...enabled }, "maxFileBytes", accessor),
			Object.defineProperty({ ...enabled }, "maxTotalBytes", { value: 5 }),
		]) {
			denied(await createOfflineDownloadGuard(root, options).decide(request));
		}
		const { decide } = createOfflineDownloadGuard(root, enabled);
		for (const input of [
			revoked.proxy,
			new Proxy(request, traps),
			{ ...request, filename: { toString: trap } },
			{ ...request, bytes: { valueOf: trap } },
		]) {
			denied(await decide(input));
		}
		for (const key of Object.keys(request)) {
			denied(await decide(Object.defineProperty({ ...request }, key, accessor)));
			denied(await decide(Object.defineProperty({ ...request }, key, { enumerable: false })));
		}
		expect(trap).not.toHaveBeenCalled();
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("snapshots the policy and request and freezes the approved path and size", async () => {
		const options = { enabled: true, maxFileBytes: 2, maxTotalBytes: 2 };
		const guard = createOfflineDownloadGuard(root, options);
		options.enabled = false;
		options.maxTotalBytes = 9;
		const input = { ...request, filename: "预算 (3).xlsx", bytes: 2 };
		const pending = guard.decide(input);
		input.filename = "other.exe";
		input.bytes = 1;
		const result = await pending;
		expect(result).toStrictEqual({
			allowed: true,
			savePath: path.join(root, "预算 (3).xlsx"),
			bytes: 2,
		});
		expect(Object.isFrozen(guard)).toBe(true);
		expect(Object.isFrozen(result)).toBe(true);
		denied(await guard.decide(request));
	});

	it("blocks offline restricted files before lookup and admits the other DLP states", async () => {
		const { decide } = createOfflineDownloadGuard(root, { ...enabled, maxTotalBytes: 3 });
		denied(await decide({ ...request, dlpRestricted: true }));
		expect(fs.realpath).not.toHaveBeenCalled();
		expect((await decide(Object.freeze({ ...request }))).allowed).toBe(true);
		expect((await decide({ ...request, offline: false })).allowed).toBe(true);
		expect((await decide({ ...request, offline: false, dlpRestricted: true })).allowed).toBe(true);
	});
});

describe("offline download save path", () => {
	it("rejects traversal, device aliases, invisible characters and oversized leaves", async () => {
		const { decide } = createOfflineDownloadGuard(root, enabled);
		for (const filename of [
			"",
			".",
			"..",
			".hidden",
			"../file",
			"..\\file",
			"folder/file",
			"folder\\file",
			"/absolute",
			"C:relative",
			"C:\\absolute",
			"\\\\server\\file",
			"file.txt:stream",
			"%2e%2e%2ffile",
			"dir／name",
			"dir∕name",
			"file.",
			"file ",
			" file",
			"CON",
			"nUl.txt",
			"COM1",
			"com¹.pdf",
			"LPT9 .txt",
			"conout$.txt",
			"ＡＵＸ.pdf",
			"界".repeat(86),
			"x".repeat(100_000),
		]) {
			denied(await decide({ ...request, filename }));
		}
		for (const mark of [
			"\0",
			"\r",
			"\n",
			"\t",
			"\u0085",
			"\u00ad",
			"\u034f",
			"\u180e",
			"\u200b",
			"\u2028",
			"\u2029",
			"\u202e",
			"\u2066",
			"\ufeff",
			"\ud800",
			"\u{e0061}",
			"\u{e0100}",
		]) {
			denied(await decide({ ...request, filename: `re${mark}port.pdf` }));
		}
		expect(fs.realpath).not.toHaveBeenCalled();
		for (const filename of ["README", "com10.txt", "界".repeat(85)]) {
			expect((await decide({ ...request, filename })).allowed).toBe(true);
		}
	});

	it("blocks launchers, scripts, shortcuts and every double extension before lookup", async () => {
		const { decide } = createOfflineDownloadGuard(root, enabled);
		for (const suffix of [
			"EXE",
			"bat",
			"cmd",
			"Com",
			"dll",
			"msi",
			"scr",
			"hta",
			"ps1",
			"vbs",
			"js",
			"jar",
			"lnk",
			"URL",
			"scf",
			"appref-ms",
			"desktop",
			"webloc",
			"command",
			"sh",
			"py",
			"php",
			"dmg",
			"AppImage",
			"docm",
			"html",
			"ｅｘｅ",
			"exe ",
			" exe",
			"pdf.exe",
			"ExE.pdf",
			"pdf．lnk",
			"lnk。pdf",
			"tar.gz",
			"txt.pdf",
		]) {
			denied(await decide({ ...request, filename: `report.${suffix}` }));
		}
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("denies unsafe roots, redirects, occupied leaves and private native errors without charge", async () => {
		for (const directory of ["relative", `${root}/../other`, path.parse(root).root]) {
			denied(await createOfflineDownloadGuard(directory, enabled).decide(request));
		}
		expect(fs.realpath).not.toHaveBeenCalled();
		const { decide } = createOfflineDownloadGuard(root, { ...enabled, maxTotalBytes: 1 });
		fs.realpath.mockResolvedValueOnce(`${root}-other`);
		denied(await decide(request));
		fs.lstat
			.mockResolvedValueOnce({ isDirectory: () => true })
			.mockResolvedValueOnce({ isDirectory: () => false });
		denied(await decide(request));
		const error = Object.assign(new Error(path.join(root, request.filename)), { code: "EACCES" });
		fs.lstat.mockResolvedValueOnce({ isDirectory: () => true }).mockRejectedValueOnce(error);
		denied(await decide(request));
		expect((await decide(request)).allowed).toBe(true);
	});
});

describe("offline download budget", () => {
	it("rejects invalid limits and sizes without rounding or defaulting", async () => {
		const { decide } = createOfflineDownloadGuard(root, enabled);
		for (const value of [undefined, null, "1", -1, -0, 0, 1.5, NaN, Infinity, 2 ** 53]) {
			denied(await decide({ ...request, bytes: value }));
			for (const key of ["maxFileBytes", "maxTotalBytes"]) {
				const guard = createOfflineDownloadGuard(root, { ...enabled, [key]: value });
				denied(await guard.decide(request));
			}
		}
		for (const limits of [
			{ maxFileBytes: 3, maxTotalBytes: 2 },
			{ maxFileBytes: MAX_DOWNLOAD_FILE_BYTES + 1 },
			{ maxTotalBytes: MAX_DOWNLOAD_TOTAL_BYTES + 1 },
		]) {
			denied(await createOfflineDownloadGuard(root, { ...enabled, ...limits }).decide(request));
		}
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("admits exactly the default single and cumulative caps per guard", async () => {
		const { decide } = createOfflineDownloadGuard(root, enabled);
		denied(await decide({ ...request, bytes: MAX_DOWNLOAD_FILE_BYTES + 1 }));
		expect(fs.realpath).not.toHaveBeenCalled();
		for (let used = 0; used < MAX_DOWNLOAD_TOTAL_BYTES; used += MAX_DOWNLOAD_FILE_BYTES) {
			expect((await decide({ ...request, bytes: MAX_DOWNLOAD_FILE_BYTES })).allowed).toBe(true);
		}
		fs.realpath.mockClear();
		denied(await decide(request));
		expect(fs.realpath).not.toHaveBeenCalled();
		expect((await createOfflineDownloadGuard(root, enabled).decide(request)).allowed).toBe(true);
	});

	it("cannot spend the remaining budget twice across concurrent path checks", async () => {
		const { decide } = createOfflineDownloadGuard(root, {
			...enabled,
			maxFileBytes: 3,
			maxTotalBytes: 4,
		});
		denied(await decide({ ...request, bytes: 4 }));
		const results = await Promise.all([
			decide({ ...request, bytes: 3 }),
			decide({ ...request, filename: "other.pdf", bytes: 3 }),
		]);
		expect(results.filter((result) => result.allowed)).toHaveLength(1);
		expect((await decide(request)).allowed).toBe(true);
		denied(await decide(request));
	});
});
