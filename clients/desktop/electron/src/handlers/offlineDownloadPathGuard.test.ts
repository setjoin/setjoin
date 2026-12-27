import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	createOfflineDownloadPathGuard,
	MAX_DOWNLOAD_FILENAME_BYTES,
	MAX_DOWNLOAD_PATH_BYTES,
} from "./offlineDownloadPathGuard";

const fs = vi.hoisted(() => ({
	realpath: vi.fn<(file: string) => Promise<string>>(),
	lstat: vi.fn<(file: string) => Promise<{ isDirectory(): boolean }>>(),
}));
vi.mock("node:fs/promises", () => fs);

const root = path.join(process.platform === "win32" ? "D:\\" : "/", "Downloads");
const enabled = { enabled: true };
const missing = Object.assign(new Error("private-marker"), { code: "ENOENT" });

beforeEach(() => {
	fs.realpath.mockReset().mockImplementation(async (file) => file);
	fs.lstat.mockReset().mockImplementation(async (file) => {
		if (file === root) return { isDirectory: () => true };
		throw missing;
	});
});

describe("offline download filename", () => {
	it("preserves a single portable filename exactly under the bound directory", async () => {
		const guard = createOfflineDownloadPathGuard(root + path.sep, enabled);
		expect(Object.isFrozen(guard)).toBe(true);
		for (const name of [
			"README",
			"预算 (3).xlsx",
			"cafe\u0301 ☕.pdf",
			"archive.tar.gz",
			"com10.txt",
		]) {
			expect(await guard.resolve(name)).toBe(path.join(root, name));
		}
	});

	it("rejects absolute, nested, ambiguous and stream names before filesystem access", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		for (const name of [
			"",
			" ",
			".",
			"..",
			".profile",
			"file..txt",
			"../outside",
			"..\\outside",
			"dir/name",
			"dir\\name",
			"/absolute",
			"C:relative",
			"C:\\absolute",
			"\\\\server\\share\\name",
			"\\\\?\\C:\\name",
			"report.txt:payload",
			"report?.txt",
			"file.",
			"file ",
			"file.\u00a0",
			"dir／file",
			"．．file",
		]) {
			expect(await guard.resolve(name)).toBeNull();
		}
		expect(fs.realpath).not.toHaveBeenCalled();
		expect(fs.lstat).not.toHaveBeenCalled();
	});

	it("rejects device stems on every host, including aliases and multiple suffixes", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		const devices = ["CON", "prn", "Aux", "nUl", "CONIN$", "conout$", "CLOCK$", "COM¹", "LPT²"];
		for (let i = 1; i <= 9; i++) devices.push(`Com${i}`, `lPt${i}`);
		for (const device of devices) {
			expect(await guard.resolve(device)).toBeNull();
			expect(await guard.resolve(`${device} .tar.gz`)).toBeNull();
			expect(await guard.resolve(`${device}.txt`)).toBeNull();
		}
	});

	it("rejects controls, format marks, line separators and lone surrogates", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		for (const char of [
			"\0",
			"\r",
			"\n",
			"\t",
			"\u007f",
			"\u0085",
			"\u061c",
			"\u200b",
			"\u200f",
			"\u2028",
			"\u2029",
			"\u202e",
			"\u2066",
			"\u2069",
			"\ufeff",
			"\ud800",
			"\udfff",
		]) {
			expect(await guard.resolve(`re${char}port.pdf`)).toBeNull();
		}
	});

	it("caps UTF-8 bytes without truncating a suffix or splitting Unicode", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		const name = "界".repeat(85);
		expect(Buffer.byteLength(name)).toBe(MAX_DOWNLOAD_FILENAME_BYTES);
		expect(await guard.resolve(name)).toBe(path.join(root, name));
		expect(await guard.resolve(`${name}a`)).toBeNull();
		expect(await guard.resolve("x".repeat(100_000))).toBeNull();
	});

	it("never coerces a renderer value or accepts a second argument", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		const trap = vi.fn(() => {
			throw new Error("private-marker");
		});
		for (const name of [
			null,
			undefined,
			42,
			["safe"],
			{ toString: trap },
			new Proxy({}, { get: trap }),
		]) {
			expect(await guard.resolve(name)).toBeNull();
		}
		expect(await Reflect.apply(guard.resolve, null, ["safe", true])).toBeNull();
		expect(trap).not.toHaveBeenCalled();
		expect(fs.realpath).not.toHaveBeenCalled();
	});
});

describe("offline download policy", () => {
	it("defaults off and rejects malformed policy without invoking accessors or proxies", async () => {
		const getter = vi.fn(() => true);
		for (const policy of [
			undefined,
			null,
			{},
			{ enabled: false },
			{ enabled: "true" },
			{ enabled: true, allowExecutables: 1 },
			{ enabled: true, allowExecutables: "true" },
			{ enabled: true, extra: true },
			Object.create(enabled),
			Object.defineProperty({}, "enabled", { get: getter }),
			Object.defineProperty({ ...enabled }, "allowExecutables", { get: getter }),
			new Proxy(enabled, { get: getter }),
		]) {
			const guard = createOfflineDownloadPathGuard(root, policy);
			expect(await guard.resolve("report.pdf")).toBeNull();
		}
		expect(getter).not.toHaveBeenCalled();
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("snapshots explicit opt-in and never relaxes path or device checks", async () => {
		const policy = { enabled: true, allowExecutables: false };
		const denied = createOfflineDownloadPathGuard(root, policy);
		policy.allowExecutables = true;
		const allowed = createOfflineDownloadPathGuard(root, policy);
		const standard = createOfflineDownloadPathGuard(root, enabled);
		for (const ext of [
			"EXE",
			"bat",
			"Cmd",
			"com",
			"msi",
			"scr",
			"ps1",
			"vbs",
			"js",
			"jar",
			"lnk",
			"url",
			"chm",
			"diagcab",
			"library-ms",
			"search-ms",
			"searchconnector-ms",
			"xll",
			"sh",
			"desktop",
			"AppImage",
			"command",
			"dmg",
			"pkg",
			"ｅｘｅ",
		]) {
			const name = `report.pdf.${ext}`;
			expect(await standard.resolve(name)).toBeNull();
			expect(await denied.resolve(name)).toBeNull();
			expect(await allowed.resolve(name)).toBe(path.join(root, name));
		}
		for (const name of ["../run.exe", "NUL.exe", "run.exe.", "run.exe ", "run.exe:stream"]) {
			expect(await allowed.resolve(name)).toBeNull();
		}
	});
});

describe("offline download containment", () => {
	it("rejects filesystem roots before filesystem access", async () => {
		for (const directory of ["/", "D:\\"]) {
			expect(await createOfflineDownloadPathGuard(directory, enabled).resolve("x")).toBeNull();
		}
		expect(fs.realpath).not.toHaveBeenCalled();
		expect(fs.lstat).not.toHaveBeenCalled();
	});

	it("requires an absolute canonical local directory and bounds the full path", async () => {
		for (const directory of [
			"",
			"relative",
			"C:relative",
			"\\\\server\\share",
			`${root}/../other`,
			`${root}\0`,
			`${root}\u202e`,
			root + "x".repeat(MAX_DOWNLOAD_PATH_BYTES),
			root.padEnd(MAX_DOWNLOAD_PATH_BYTES - 1, "x"),
		]) {
			expect(await createOfflineDownloadPathGuard(directory, enabled).resolve("x")).toBeNull();
		}
		expect(fs.realpath).not.toHaveBeenCalled();
	});

	it("rechecks the root and denies redirects, missing directories and non-directories", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		expect(await guard.resolve("x")).toBe(path.join(root, "x"));
		fs.realpath.mockResolvedValueOnce(`${root}-other`);
		expect(await guard.resolve("x")).toBeNull();
		fs.realpath.mockRejectedValueOnce(missing);
		expect(await guard.resolve("x")).toBeNull();
		fs.lstat.mockRejectedValueOnce(missing);
		expect(await guard.resolve("x")).toBeNull();
		fs.lstat.mockResolvedValueOnce({ isDirectory: () => false });
		expect(await guard.resolve("x")).toBeNull();
	});

	it("denies occupied leaves including dangling links and suppresses native errors", async () => {
		const guard = createOfflineDownloadPathGuard(root, enabled);
		fs.lstat
			.mockResolvedValueOnce({ isDirectory: () => true })
			.mockResolvedValueOnce({ isDirectory: () => false });
		expect(await guard.resolve("link")).toBeNull();
		expect(fs.lstat).toHaveBeenLastCalledWith(path.join(root, "link"));
		const error = Object.assign(new Error(path.join(root, "private-marker")), { code: "EACCES" });
		fs.lstat.mockResolvedValueOnce({ isDirectory: () => true }).mockRejectedValueOnce(error);
		expect(await guard.resolve("private-marker")).toBeNull();
		const getter = vi.fn(() => "ENOENT");
		fs.lstat
			.mockResolvedValueOnce({ isDirectory: () => true })
			.mockRejectedValueOnce(Object.defineProperty({}, "code", { get: getter }));
		expect(await guard.resolve("private-marker")).toBeNull();
		expect(getter).not.toHaveBeenCalled();
		fs.realpath.mockRejectedValueOnce(error);
		expect(await guard.resolve("private-marker")).toBeNull();
	});
});
