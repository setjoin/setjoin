import { describe, expect, it, vi } from 'vitest';
import { createLocalOfficeLauncher } from './local.js';

describe('local Office application routing', () => {
	it.each([
		['report.docx', 'Microsoft Word'],
		['budget.xlsx', 'Microsoft Excel'],
		['briefing.pptx', 'Microsoft PowerPoint'],
	] as const)('routes %s to its matching Microsoft macOS application', async (file, app) => {
		const launches: Array<[string, string[]]> = [];
		const launcher = createLocalOfficeLauncher(
			'darwin',
			async (pathname) => pathname === `/Applications/${app}.app`,
			async (command, args) => { launches.push([command, args]); },
		);
		await launcher.open('microsoft-office', `/mirror/${file}`);
		expect(launches).toEqual([['/usr/bin/open', ['-a', app, `/mirror/${file}`]]]);
	});

	it.each([
		['report.docx', '/usr/bin/wps'],
		['budget.xlsx', '/usr/bin/et'],
		['briefing.pptx', '/usr/bin/wpp'],
	] as const)('routes %s to its matching Linux WPS editor', async (file, command) => {
		const run = vi.fn(async () => undefined);
		const launcher = createLocalOfficeLauncher('linux', async () => true, run);
		await launcher.open('wps-office', `/mirror/${file}`);
		expect(run).toHaveBeenCalledExactlyOnceWith(command, [`/mirror/${file}`]);
	});

	it('refuses a spreadsheet when only WPS Writer is installed on Linux', async () => {
		const run = vi.fn(async () => undefined);
		const launcher = createLocalOfficeLauncher('linux', async pathname => pathname === '/usr/bin/wps', run);
		await expect(launcher.open('wps-office', '/mirror/budget.xlsx')).rejects.toThrow('application is not installed');
		expect(run).not.toHaveBeenCalled();
	});

	it('routes Windows presentations to POWERPNT rather than Word', async () => {
		const run = vi.fn(async () => undefined);
		const launcher = createLocalOfficeLauncher(
			'win32',
			async (pathname) => pathname.endsWith('POWERPNT.EXE'),
			run,
		);
		await launcher.open('microsoft-office', 'C:\\mirror\\briefing.pptx');
		expect(run).toHaveBeenCalledWith(expect.stringMatching(/POWERPNT\.EXE$/), ['C:\\mirror\\briefing.pptx']);
	});

	it.each([
		['linux', 'microsoft-office', '/mirror/report.docx'],
		['win32', 'libreoffice', 'C:\\mirror\\report.docx'],
	] as const)('skips foreign executable paths on %s', async (platform, appId, file) => {
		const run = vi.fn(async () => undefined);
		const launcher = createLocalOfficeLauncher(platform, async () => true, run);
		expect((await launcher.available()).map(app => app.id)).not.toContain(appId);
		await expect(launcher.open(appId, file)).rejects.toThrow('application is not installed');
		expect(run).not.toHaveBeenCalled();
	});

	it('does not invoke a generic application for a non-Office extension', async () => {
		const run = vi.fn(async () => undefined);
		const launcher = createLocalOfficeLauncher('linux', async () => true, run);
		await expect(launcher.open('libreoffice', '/mirror/readme.txt')).rejects.toThrow('unsupported Office file family');
		expect(run).not.toHaveBeenCalled();
	});
});
