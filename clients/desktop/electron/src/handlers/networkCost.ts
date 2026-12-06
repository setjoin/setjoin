import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { promisify } from 'node:util';

type Cost = 'unmetered' | 'metered' | 'unknown';
const exec = promisify(execFile);
const query = async (program: string, args: string[]) =>
	(await exec(program, args, { timeout: 1500, maxBuffer: 32768, windowsHide: true })).stdout.trim();

// Only positive OS evidence admits an unmetered-only policy. The renderer
// supplies no executable, arguments, host, interface name, or environment.
export async function readNetworkCost(platform = process.platform, run = query): Promise<Cost> {
	try {
		if (platform === 'linux') {
			const result = await run('/usr/bin/busctl', ['--system', 'get-property',
				'org.freedesktop.NetworkManager', '/org/freedesktop/NetworkManager',
				'org.freedesktop.NetworkManager', 'Metered']);
			if (result === 'u 1' || result === 'u 3') return 'metered';
			if (result === 'u 2' || result === 'u 4') return 'unmetered';
		}
		if (platform === 'win32' && process.env.SystemRoot) {
			const shell = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
			const cost = await run(shell, ['-NoProfile', '-NonInteractive', '-Command',
				'[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile().GetConnectionCost().NetworkCostType.ToString()']);
			if (cost === 'Unrestricted') return 'unmetered';
			if (cost === 'Variable' || cost === 'Fixed') return 'metered';
		}
		if (platform === 'darwin') {
			const route = await run('/sbin/route', ['-n', 'get', 'default']);
			const iface = /^\s*interface:\s*([a-z]+\d+)\s*$/m.exec(route)?.[1];
			if (iface) {
				const details = await run('/sbin/ifconfig', ['-v', iface]);
				if (/\b(?:EXPENSIVE|CONSTRAINED)\b/.test(details)) return 'metered';
				if (/\beflags=[\da-f]+</i.test(details)) return 'unmetered';
			}
		}
	} catch { /* Platforms without a readable cost provider return unknown. */ }
	return 'unknown';
}
