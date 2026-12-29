import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, expect, it, vi } from 'vitest';

const { build, flipAppFuses, getCurrentFuseWire } = vi.hoisted(() => ({
	build: vi.fn(),
	flipAppFuses: vi.fn(),
	getCurrentFuseWire: vi.fn(),
}));
vi.mock('esbuild', () => ({ build }));
vi.mock('../dist/security/fuses.js', () => ({ flipAppFuses, FUSE_CONFIG: { 0: false } }));
vi.mock('@electron/fuses', async (importOriginal) => ({
	...(await importOriginal()),
	getCurrentFuseWire,
}));

const argv = process.argv;
afterEach(() => {
	process.argv = argv;
	vi.restoreAllMocks();
	vi.clearAllMocks();
	vi.resetModules();
});

it('anchors all four builds to the Electron package regardless of the invocation directory', async () => {
	await import('./bundle.mjs');
	const root = fileURLToPath(new URL('../', import.meta.url));
	expect(build).toHaveBeenCalledTimes(4);
	for (const [options] of build.mock.calls) {
		expect(options.absWorkingDir).toBe(root);
	}
});

const appOutDir = path.join('release files', 'unpacked');
const packager = { appInfo: { productFilename: 'SetJoin' }, executableName: 'setjoin' };

it.each([
	['darwin', 'SetJoin.app'],
	['win32', 'SetJoin.exe'],
	['linux', 'setjoin'],
])('targets the packaged %s fuse wire with spaces in the output path', async (platform, file) => {
	const { default: afterPack } = await import('./flip-fuses.mjs');
	await afterPack({ appOutDir, electronPlatformName: platform, packager });
	expect(flipAppFuses).toHaveBeenCalledExactlyOnceWith(path.join(appOutDir, file));
});

it('rejects inherited property names as unknown platforms before flipping', async () => {
	const { default: afterPack } = await import('./flip-fuses.mjs');
	await expect(afterPack({ appOutDir, electronPlatformName: 'constructor', packager }))
		.rejects.toThrow('flip-fuses: unknown platform constructor');
	expect(flipAppFuses).not.toHaveBeenCalled();
});

async function verify(...args) {
	process.argv = ['node', 'verify-fuses.mjs', ...args];
	vi.spyOn(console, 'error').mockImplementation(() => {});
	vi.spyOn(console, 'log').mockImplementation(() => {});
	vi.spyOn(process, 'exit').mockImplementation((code) => {
		throw new Error(`exit ${code}`);
	});
	await import('./verify-fuses.mjs');
}

it.each([
	{ args: [] },
	{ args: ['release', 'files/setjoin'] },
])('exits with usage status before reading a missing or split path ($args)', async ({ args }) => {
	await expect(verify(...args)).rejects.toThrow(/^exit 2$/);
	expect(getCurrentFuseWire).not.toHaveBeenCalled();
});

it('reads a single path containing spaces intact', async () => {
	const binary = path.join(appOutDir, 'setjoin');
	getCurrentFuseWire.mockResolvedValueOnce({ 0: 48 });
	await verify(binary);
	expect(getCurrentFuseWire).toHaveBeenCalledExactlyOnceWith(binary);
});

it('exits with drift status for a mismatched fuse on a valid path', async () => {
	getCurrentFuseWire.mockResolvedValueOnce({ 0: 49 });
	await expect(verify(path.join(appOutDir, 'setjoin'))).rejects.toThrow(/^exit 1$/);
});
